// 请求签名 + 跨实例原子 Nonce 防重放 (P1)
// 1. 统一规范化签名路径 (Method 大写 + pathname + search，剥离域名与 fragment)。
// 2. 严格校验 64 位十六进制 HMAC-SHA256 签名，通过后调用 store.setNx 原子抢占 Nonce（按会话密钥摘要域隔离防碰撞）。
import crypto from 'node:crypto'
import { canonicalUrlPath } from './networkTrust.js'

const MAX_SKEW_MS = 60 * 1000

export function makeRequestSigning({ store = null, redis }) {
  const kvRedis = redis || store?.redis

  function sign(secret, method, path, body, timestamp, nonce) {
    const payload = `${String(method).toUpperCase()}\n${canonicalUrlPath(path)}\n${body}\n${timestamp}\n${nonce}`
    return crypto.createHmac('sha256', secret).update(payload).digest('hex')
  }

  async function claimNonceAtomically(nonceKey, ttlMs) {
    if (store && typeof store.setNx === 'function') {
      return Boolean(await store.setNx(nonceKey, '1', ttlMs))
    }
    const ok = await kvRedis.set(nonceKey, '1', 'PX', ttlMs, 'NX')
    return Boolean(ok)
  }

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
      if (!timingSafeEqualHex64(expected, sig)) {
        return res.status(401).json({ error: 'BAD_SIGNATURE' })
      }

      const scopeTag = crypto.createHash('sha256').update(String(secret)).digest('hex').slice(0, 12)
      const nonceKey = `nonce:${scopeTag}:${nonce}`
      const isNew = await claimNonceAtomically(nonceKey, MAX_SKEW_MS * 2)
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

function timingSafeEqualHex64(expectedHex, receivedHex) {
  if (typeof receivedHex !== 'string' || !/^[0-9a-f]{64}$/i.test(receivedHex)) return false
  const ba = Buffer.from(expectedHex, 'hex')
  const bb = Buffer.from(receivedHex, 'hex')
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb)
}
