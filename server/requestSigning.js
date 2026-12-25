// 请求签名 + 防重放
// 前端在"换码/登录"成功后拿到 { accessToken, signingSecret },
// signingSecret 只在这一次登录响应里下发、绑定到这个 session。
// 之后每个请求都带 X-Timestamp / X-Nonce / X-Signature 三个头。
import crypto from 'node:crypto'

const MAX_SKEW_MS = 60 * 1000 // 允许 60 秒时钟误差,超过视为重放/过期

function canonicalSignPath(rawUrl = '') {
  const s = String(rawUrl || '')
  if (!s) return '/'
  if (s.startsWith('http://') || s.startsWith('https://')) {
    try {
      const u = new URL(s)
      return (u.pathname || '/') + (u.search || '')
    } catch {}
  }
  const hashIdx = s.indexOf('#')
  const clean = hashIdx >= 0 ? s.slice(0, hashIdx) : s
  return clean.startsWith('/') ? clean : `/${clean}`
}

export function makeRequestSigning({ redis }) {
  function sign(secret, method, path, body, timestamp, nonce) {
    const payload = `${String(method).toUpperCase()}\n${canonicalSignPath(path)}\n${body}\n${timestamp}\n${nonce}`
    return crypto.createHmac('sha256', secret).update(payload).digest('hex')
  }

  // Express 中间件: 先校验时间戳和签名，通过后再原子写入 nonce，避免伪造请求消耗合法 nonce
  function middleware({ resolveSecret }) {
    return async (req, res, next) => {
      const tsHeader = req.header('X-Timestamp')
      const nonce = (req.header('X-Nonce') || '').trim()
      const sig = (req.header('X-Signature') || '').trim()
      if (!tsHeader || !nonce || !sig || nonce.length < 4 || nonce.length > 64 || !/^[A-Za-z0-9._:-]+$/.test(nonce)) {
        return res.status(401).json({ error: 'MISSING_SIGNATURE' })
      }
      const ts = Number(tsHeader)
      if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > MAX_SKEW_MS) {
        return res.status(401).json({ error: 'STALE_REQUEST' })
      }

      const secret = await resolveSecret(req)
      if (!secret) return res.status(401).json({ error: 'NO_SESSION' })

      const expected = sign(secret, req.method, req.originalUrl, rawBody(req), tsHeader, nonce)
      if (!timingSafeEqualHex(expected, sig)) {
        return res.status(401).json({ error: 'BAD_SIGNATURE' })
      }

      const nonceKey = `nonce:${nonce}`
      const isNew = await redis.set(nonceKey, '1', 'PX', MAX_SKEW_MS * 2, 'NX')
      if (!isNew) return res.status(401).json({ error: 'REPLAYED_REQUEST' })
      next()
    }
  }

  return { sign, middleware }
}

function rawBody(req) {
  if (typeof req.rawBody === 'string') return req.rawBody
  if (typeof req.raw === 'string') return req.raw
  return JSON.stringify(req.body || {})
}

function timingSafeEqualHex(expectedHex, receivedHex) {
  if (!/^[0-9a-f]+$/i.test(receivedHex)) return false
  const ba = Buffer.from(expectedHex, 'hex')
  const bb = Buffer.from(receivedHex, 'hex')
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb)
}
