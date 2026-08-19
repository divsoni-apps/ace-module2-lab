/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import net from 'node:net'
import dns from 'node:dns/promises'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isSafeIpv4 (a: number, b: number, c: number, d: number): boolean {
  if (a === 127) return false
  if (a === 10) return false
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 192 && b === 168) return false
  if (a === 169 && b === 254) return false
  if (a === 0) return false
  return true
}

function expandIPv6 (ip: string): number[] | null {
  const parts = ip.split(':')
  if (parts.length < 3 || parts.length > 9) return null

  const doubleColonIndex = ip.indexOf('::')
  if (doubleColonIndex !== -1) {
    if (ip.lastIndexOf('::') !== doubleColonIndex) return null
    const left = ip.slice(0, doubleColonIndex).split(':').filter(Boolean)
    const right = ip.slice(doubleColonIndex + 2).split(':').filter(Boolean)
    const middleCount = 8 - (left.length + right.length)
    if (middleCount < 0) return null
    const middle = Array(middleCount).fill('0')
    const fullParts = [...left, ...middle, ...right]
    return fullParts.map(x => parseInt(x, 16))
  } else {
    if (parts.length !== 8) return null
    return parts.map(x => parseInt(x, 16))
  }
}

function isSafeIp (ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(num => parseInt(num, 10))
    if (parts.length !== 4 || parts.some(isNaN)) {
      return false
    }
    return isSafeIpv4(parts[0], parts[1], parts[2], parts[3])
  }

  if (net.isIPv6(ip)) {
    if (ip.includes('.')) {
      const lastColon = ip.lastIndexOf(':')
      if (lastColon !== -1) {
        const ipv4Part = ip.slice(lastColon + 1)
        if (net.isIPv4(ipv4Part)) {
          return isSafeIp(ipv4Part)
        }
      }
    }

    const blocks = expandIPv6(ip)
    if (blocks === null || blocks.some(isNaN)) return false

    if (blocks[7] === 1 && blocks.slice(0, 7).every(x => x === 0)) return false
    if (blocks.every(x => x === 0)) return false
    if ((blocks[0] & 0xffc0) === 0xfe80) return false
    if ((blocks[0] & 0xfe00) === 0xfc00) return false

    if (blocks.slice(0, 5).every(x => x === 0) && blocks[5] === 0xffff) {
      const a = (blocks[6] >> 8) & 0xff
      const b = blocks[6] & 0xff
      const c = (blocks[7] >> 8) & 0xff
      const d = blocks[7] & 0xff
      return isSafeIpv4(a, b, c, d)
    }

    return true
  }

  return false
}

async function isSafeUrl (urlString: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlString)

    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }

    const hostname = parsedUrl.hostname.replace(/^\[|\]$/g, '')
    if (hostname === '') {
      return false
    }

    const hostnameLower = hostname.toLowerCase()

    if (hostnameLower === 'localhost' || hostnameLower === 'localhost.localdomain') {
      return false
    }

    // Resolve hostname
    let ip: string
    try {
      const lookupResult = await dns.lookup(hostname)
      ip = lookupResult.address
    } catch {
      return false
    }

    return isSafeIp(ip)
  } catch {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        if (!await isSafeUrl(url)) {
          res.status(400)
          next(new Error('Blocked illegal activity'))
          return
        }
        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
