// 可复用全栈 Web 防御服务端套件 (Express 4/5 通用)
// 一键集成：源站防绕过、真实 IP 信任链、严格安全响应头、四层限流与全局熔断、
// ECDH P-256 一次性握手、动态难度 SHA-256 PoW 算力证明、AES-256-GCM 双向信封加密、HMAC+Nonce 防重放、防 CSRF 与零堆栈泄露错误处理。
import crypto from 'node:crypto'
import { createMemoryDefenseStore } from './storeAdapter.js'
import { makePayloadCrypto } from '../../server/payloadCrypto.js'
import { makeRequestSigning } from '../../server/requestSigning.js'
import { makeRateLimiter } from '../../server/rateLimiter.js'

function safeEqualString(a, b) {
  if (!b) return false
  const h1 = crypto.createHash('sha256').update(String(a || '')).digest()
  const h2 = crypto.createHash('sha256').update(String(b)).digest()
  return crypto.timingSafeEqual(h1, h2)
}

function sanitizeIp(raw) {
  if (!raw || typeof raw !== 'string') return ''
  const first = raw.split(',')[0].trim()
  return /^[0-9a-fA-F:.]{3,45}$/.test(first) ? first : ''
}

export function createWebDefenseKit({
  store = createMemoryDefenseStore(),
  originSecret = process.env.ORIGIN_SECRET || '',
  powBits = Number(process.env.POW_BITS ?? 15),
  enforceEncrypted = true,
  healthPaths = ['/api/health']
} = {}) {
  const payloadCrypto = makePayloadCrypto({ store, defaultPowBits: powBits })
  const signing = makeRequestSigning({ redis: store.redis })
  const limiter = makeRateLimiter({ redis: store.redis, resolveIp: req => req.clientIp || req.ip || 'unknown' })

  // 1. 源站防绕过 + 真实客户端 IP 提取中间件
  function originGuard(req, res, next) {
    const gotSecret = req.get('x-origin-secret') || ''
    const verified = originSecret ? safeEqualString(gotSecret, originSecret) : false
    if (originSecret && !healthPaths.includes(req.path) && !verified) {
      return res.status(403).json({ error: 'ORIGIN_FORBIDDEN' })
    }
    const edgeIp = verified ? sanitizeIp(req.get('x-client-ip') || req.get('cf-connecting-ip')) : ''
    req.clientIp = edgeIp || sanitizeIp(req.ip) || 'unknown'
    next()
  }

  // 2. 全套安全响应头中间件
  function securityHeaders(req, res, next) {
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('X-Frame-Options', 'DENY')
    res.setHeader('Referrer-Policy', 'no-referrer')
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()')
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin')
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin')
    if (req.secure || (req.get('x-forwarded-proto') || '').includes('https') || process.env.NODE_ENV === 'production') {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    }
    if (req.path.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate')
    }
    next()
  }

  // 3. 严格 JSON Content-Type 校验中间件
  function requireJsonContentType(req, res, next) {
    if (['POST', 'PUT', 'PATCH'].includes(req.method)) {
      if (!(req.get('content-type') || '').toLowerCase().includes('application/json')) {
        return res.status(415).json({ error: 'UNSUPPORTED_MEDIA_TYPE' })
      }
    }
    next()
  }

  // 4. ECDH P-256 一次性握手 + 动态难度 PoW 路由处理器
  async function handshakeHandler(req, res) {
    const gFails = await limiter.getGlobalFailures('auth_login')
    const dynamicBits = powBits <= 0 ? 0 : (gFails >= 10 ? Math.min(20, powBits + 3) : powBits)
    const result = payloadCrypto.createHandshake(req.body?.pub, req.clientIp, dynamicBits)
    if (!result.ok) return res.status(400).json({ error: result.reason })
    res.json(result)
  }

  // 5. 一次性握手密文信封包装器（用于登录/换牌接口：阅后即焚 hid + 校验 PoW + 双向 AES-256-GCM）
  function withHandshakeEnvelope(handler) {
    return async (req, res, next) => {
      try {
        const hid = (req.get('x-envelope-id') || '').trim()
        const powNonce = (req.get('x-pow-nonce') || '').trim()
        const isEnc = Boolean(hid && req.body && typeof req.body.iv === 'string' && typeof req.body.e === 'string')
        if (!isEnc) {
          if (enforceEncrypted) return res.status(400).json({ error: 'ENCRYPTION_REQUIRED' })
          req.plainBody = req.body || {}
          res.sendEnvelope = data => res.json(data)
          return await handler(req, res, next)
        }
        const consumed = payloadCrypto.consumeHandshakeKey(hid, req.clientIp, powNonce)
        if (!consumed.ok) {
          return res.status(consumed.reason === 'POW_INVALID' ? 403 : 401).json({ error: consumed.reason })
        }
        const aadBase = `${req.method}\n${req.originalUrl}\n${hid}`
        try {
          req.plainBody = payloadCrypto.decryptJson(consumed.keyBuf, req.body, `REQ\n${aadBase}`)
        } catch {
          return res.status(400).json({ error: 'BAD_ENCRYPTED_PAYLOAD' })
        }
        res.sendEnvelope = data => res.json(payloadCrypto.encryptJson(consumed.keyBuf, data, `RES\n${aadBase}`))
        await handler(req, res, next)
      } catch (err) {
        next(err)
      }
    }
  }

  // 6. 会话级 HMAC 签名防重放 + 双向 AES-256-GCM 业务接口中间件链
  function protectBusinessRoute({ resolveSecret, resolveSessionId = req => req.auth?.sid || '', rateLimit }) {
    const chain = [
      signing.middleware({ resolveSecret }),
      ...(rateLimit ? [limiter.middleware(rateLimit)] : []),
      (req, res, next) => {
        const ts = req.get('x-timestamp') || ''
        const nonce = req.get('x-nonce') || ''
        const aadBase = `${req.method}\n${req.originalUrl}\n${ts}\n${nonce}`
        const isEnc = req.get('x-payload-enc') === 'aes-256-gcm' ||
          Boolean(req.body && typeof req.body.iv === 'string' && typeof req.body.e === 'string')

        if (!isEnc) {
          if (enforceEncrypted) return res.status(400).json({ error: 'ENCRYPTION_REQUIRED' })
          req.plainBody = req.body || {}
          res.sendEnvelope = data => res.json(data)
          return next()
        }

        return Promise.resolve(resolveSecret(req)).then(secret => {
          const dataKey = payloadCrypto.deriveSessionDataKey(secret, resolveSessionId(req))
          if (!dataKey) return res.status(401).json({ error: 'SESSION_EXPIRED' })
          try {
            req.plainBody = payloadCrypto.decryptJson(dataKey, req.body, `REQ\n${aadBase}`)
          } catch {
            return res.status(400).json({ error: 'BAD_ENCRYPTED_PAYLOAD' })
          }
          res.sendEnvelope = data => res.json(payloadCrypto.encryptJson(dataKey, data, `RES\n${aadBase}`))
          next()
        }).catch(next)
      }
    ]
    return chain
  }

  // 7. 跨层反向代理兼容的防 CSRF 中间件
  function requireCsrf(customHeader = 'x-admin-action') {
    return (req, res, next) => {
      if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next()
      if (req.get(customHeader) !== '1') return res.status(403).json({ error: 'CSRF_BLOCKED' })
      const sfs = (req.get('sec-fetch-site') || '').toLowerCase()
      if (sfs && sfs !== 'same-origin' && sfs !== 'none') {
        return res.status(403).json({ error: 'CSRF_BLOCKED' })
      }
      next()
    }
  }

  // 8. 零堆栈泄露全局异常兜底中间件
  function safeErrorHandler(err, req, res, next) {
    if (res.headersSent) return next(err)
    if (err?.type === 'entity.too.large') return res.status(413).json({ error: 'PAYLOAD_TOO_LARGE' })
    if (err instanceof SyntaxError || err?.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'INVALID_JSON' })
    }
    res.status(500).json({ error: 'INTERNAL_ERROR' })
  }

  return {
    store,
    payloadCrypto,
    signing,
    limiter,
    originGuard,
    securityHeaders,
    requireJsonContentType,
    handshakeHandler,
    withHandshakeEnvelope,
    protectBusinessRoute,
    requireCsrf,
    safeErrorHandler
  }
}
