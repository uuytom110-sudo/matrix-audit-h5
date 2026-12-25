// 可复用全栈 Web 防御与抗 AI 爆破服务端套件 (Express 4/5 通用)
// 一键集成：源站防绕过、真实 IP 与 C 段子网信任链、严格安全响应头、自动化爬虫/跨站写拦截、
// 五维限流与波次指数熔断、防离线预囤积 ECDH P-256 一次性握手、四维自适应 SHA-256 PoW 算力证明、
// 蜜罐诱捕即时封禁、AES-256-GCM 双向信封加密、HMAC+Nonce 防重放、防 CSRF 与零堆栈泄露错误处理。
import crypto from 'node:crypto'
import { createMemoryDefenseStore } from './storeAdapter.js'
import { makePayloadCrypto } from '../../server/payloadCrypto.js'
import { makeRequestSigning } from '../../server/requestSigning.js'
import { makeRateLimiter, extractSubnet } from '../../server/rateLimiter.js'

const BOT_UA_RE = /\b(sqlmap|nikto|nuclei|masscan|zgrab|python-requests|python-urllib|aiohttp|httpx|go-http-client|scrapy|curl\/|wget\/)\b|headlesschrome|phantomjs|puppeteer|playwright|selenium/i

const INJECTION_TRAP_RE = /(?:\bunion\s+(?:all\s+)?select\b|['"]\s*or\s+['"]?\d+['"]?\s*=\s*['"]?\d+|\bor\s+1\s*=\s*1\b|--\s*$|;\s*drop\s+|<script\b|\$\{jndi:|\.\.\/)/i

const DEFAULT_CANARIES = [
  'DEMO-2026',
  'TEST-2026',
  'ADMIN-8888',
  'VIP-8888',
  'CK-0000-0000-0000-0000-0000',
  'SEC-0000-0000-0000-0000-0000'
]

export function safeEqualString(a, b) {
  if (!b) return false
  const h1 = crypto.createHash('sha256').update(String(a || '')).digest()
  const h2 = crypto.createHash('sha256').update(String(b)).digest()
  return crypto.timingSafeEqual(h1, h2)
}

export function sanitizeIp(raw) {
  if (!raw || typeof raw !== 'string') return ''
  const first = raw.split(',')[0].trim()
  return /^[0-9a-fA-F:.]{3,45}$/.test(first) ? first : ''
}

export function canonicalUrlPath(rawUrl = '') {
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

// 分级蜜罐识别：区分高危注入攻击 (injection -> 封 30 分钟 + 子网联防) 与普通演示诱饵码 (canary -> 封 5 分钟单 IP，不连坐同 Wi-Fi 子网)
export function classifyHoneypotCredential(rawInput, extraCanaries = []) {
  if (typeof rawInput !== 'string') return { matched: false, kind: '', banSec: 0, affectSubnet: false }
  const trimmed = rawInput.trim()
  if (!trimmed) return { matched: false, kind: '', banSec: 0, affectSubnet: false }
  if (INJECTION_TRAP_RE.test(trimmed)) {
    return { matched: true, kind: 'injection', banSec: 1800, affectSubnet: true }
  }
  const envCanaries = (process.env.CANARY_CODES || '')
    .split(',')
    .map(s => s.trim().toUpperCase())
    .filter(Boolean)
  const upper = trimmed.toUpperCase()
  // 用户显式配置的 CANARY_CODES 或全 0 枚举特征码按高确信度扫描处理；DEMO-2026 / TEST-2026 等常见词按防误伤轻度档处理
  const highConfidenceCanaries = new Set([
    'CK-0000-0000-0000-0000-0000',
    'SEC-0000-0000-0000-0000-0000',
    ...envCanaries,
    ...extraCanaries.map(s => String(s).toUpperCase())
  ])
  if (highConfidenceCanaries.has(upper)) {
    return { matched: true, kind: 'scanner_canary', banSec: 1800, affectSubnet: true }
  }
  if (DEFAULT_CANARIES.includes(upper)) {
    return { matched: true, kind: 'demo_canary', banSec: 300, affectSubnet: false }
  }
  return { matched: false, kind: '', banSec: 0, affectSubnet: false }
}

export function isHoneypotCredential(rawInput, extraCanaries = []) {
  return classifyHoneypotCredential(rawInput, extraCanaries).matched
}

export function progressiveJitter(fails = 1) {
  if (process.env.NODE_ENV === 'test') return Promise.resolve()
  const [min, max] = fails >= 3 ? [900, 1450] : fails === 2 ? [400, 720] : [130, 270]
  return new Promise(r => setTimeout(r, crypto.randomInt(min, max)))
}

export function createWebDefenseKit({
  store = createMemoryDefenseStore(),
  originSecret = process.env.ORIGIN_SECRET || '',
  requireOriginSecret = process.env.REQUIRE_ORIGIN_SECRET === 'true',
  powBits = Number(process.env.POW_BITS ?? 16),
  maxPowBits = 21,
  maxPendingHandshakes = Number(process.env.MAX_PENDING_HANDSHAKES) || 4,
  enforceEncrypted = true,
  blockBotUa = process.env.BLOCK_BOT_UA !== 'false',
  defaultCsp = '',
  healthPaths = ['/api/health']
} = {}) {
  const resolveOriginSecret = () => (typeof originSecret === 'function' ? originSecret() : originSecret) || ''
  const resolveRequireOrigin = () =>
    typeof requireOriginSecret === 'function' ? Boolean(requireOriginSecret()) : Boolean(requireOriginSecret)
  const payloadCrypto = makePayloadCrypto({ store, defaultPowBits: powBits, maxPendingPerIp: maxPendingHandshakes })
  const signing = makeRequestSigning({ redis: store.redis })
  const limiter = makeRateLimiter({ redis: store.redis, resolveIp: req => req.clientIp || req.ip || 'unknown' })

  // 1. 源站防绕过（支持强制闭锁模式 REQUIRE_ORIGIN_SECRET=true，未配密钥直接拒绝放行）+ 真实客户端 IP 与子网提取
  function originGuard(req, res, next) {
    const expected = resolveOriginSecret()
    const mustVerify = Boolean(expected) || resolveRequireOrigin()
    const gotSecret = req.get('x-origin-secret') || ''
    const verified = expected ? safeEqualString(gotSecret, expected) : false
    if (mustVerify && !healthPaths.includes(req.path) && !verified) {
      return res.status(403).json({ error: 'ORIGIN_FORBIDDEN' })
    }
    const edgeIp = verified ? sanitizeIp(req.get('x-client-ip') || req.get('cf-connecting-ip')) : ''
    req.clientIp = edgeIp || sanitizeIp(req.ip) || 'unknown'
    req.clientSubnet = extractSubnet(req.clientIp)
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
      res.setHeader('Pragma', 'no-cache')
    } else if (defaultCsp && !req.path.startsWith('/admin')) {
      res.setHeader('Content-Security-Policy', defaultCsp)
    }
    next()
  }

  // 3. API 写接口防护：强制 JSON Content-Type + 跨站 Sec-Fetch-Site 阻断 + 自动化脚本 UA 识别拦截
  function apiWriteGuard(req, res, next) {
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      if (['POST', 'PUT', 'PATCH'].includes(req.method)) {
        const ct = (req.get('content-type') || '').toLowerCase()
        if (!ct.includes('application/json')) {
          return res.status(415).json({ error: 'UNSUPPORTED_MEDIA_TYPE' })
        }
      }
      const sfs = (req.get('sec-fetch-site') || '').toLowerCase()
      if (sfs && sfs !== 'same-origin' && sfs !== 'none') {
        return res.status(403).json({ error: 'CSRF_BLOCKED' })
      }
      const fullPath = req.originalUrl || req.path || ''
      if (blockBotUa && /\/(auth|admin)\b/.test(fullPath)) {
        const ua = req.get('user-agent') || ''
        if (BOT_UA_RE.test(ua)) {
          return res.status(403).json({ error: 'BOT_DETECTED' })
        }
      }
    }
    next()
  }

  // 兼容旧别名
  const requireJsonContentType = apiWriteGuard

  // 4. 四维自适应 PoW 算力难度评估（单 IP 失败阶梯 + C 段子网聚合 + 全局攻击波次 + 脚本请求头异常度）
  async function computeAdaptivePowBits(req, { ipFailKey = '', globalScope = 'auth_login' } = {}) {
    if (powBits <= 0) return 0
    const { ipFails, subnetFails, globalFails, globalWaves } = await limiter.getFailureSignals({
      key: ipFailKey,
      ip: req.clientIp,
      globalScope
    })
    const ipBonus = ipFails >= 3 ? 4 : ipFails === 2 ? 2 : ipFails === 1 ? 1 : 0
    const subBonus = subnetFails >= 7 ? 4 : subnetFails >= 3 ? 2 : 0
    const globalBonus = globalFails >= 20 || globalWaves >= 2
      ? 4
      : (globalFails >= 8 || globalWaves >= 1 ? 3 : globalFails >= 4 ? 1 : 0)
    const missingBrowserLang = process.env.NODE_ENV !== 'test' && !req.get('accept-language') ? 2 : 0

    return Math.min(maxPowBits, powBits + Math.max(ipBonus, subBonus) + globalBonus + missingBrowserLang)
  }

  // 5. ECDH P-256 一次性握手 + 锁定前置拦截 + 动态难度 PoW 路由处理器
  function createHandshakeHandler({ ipFailKeyPrefix = 'loginfail:', globalScope = 'auth_login' } = {}) {
    return async (req, res) => {
      const ipFailKey = `${ipFailKeyPrefix}${req.clientIp}`
      if (await limiter.isLocked(ipFailKey, globalScope, req.clientIp)) {
        return res.status(429).json({ error: 'RATE_LIMITED', retryAfter: 60 })
      }
      const dynamicBits = await computeAdaptivePowBits(req, { ipFailKey, globalScope })
      const result = payloadCrypto.createHandshake(req.body?.pub, req.clientIp, dynamicBits, {
        ua: req.get('user-agent') || ''
      })
      if (!result.ok) {
        if (result.retryAfter) res.set('Retry-After', String(result.retryAfter))
        return res.status(result.status || 400).json({
          error: result.reason,
          ...(result.retryAfter ? { retryAfter: result.retryAfter } : {})
        })
      }
      res.json({
        hid: result.hid,
        srvPub: result.srvPub,
        powSalt: result.powSalt,
        powBits: result.powBits,
        expiresIn: result.expiresIn
      })
    }
  }

  const handshakeHandler = createHandshakeHandler()

  // 6. 一次性握手密文信封解包与加密响应辅助函数
  function unwrapHandshakeBody(req, res) {
    const hid = (req.get('x-envelope-id') || '').trim()
    const powNonce = (req.get('x-pow-nonce') || '').trim()
    const isEnc = Boolean(hid && req.body && typeof req.body.iv === 'string' && typeof req.body.e === 'string')
    if (!isEnc) {
      if (enforceEncrypted) {
        res.status(400).json({ error: 'ENCRYPTION_REQUIRED' })
        return null
      }
      return { data: req.body || {}, keyBuf: null, aadBase: '' }
    }
    const consumed = payloadCrypto.consumeHandshakeKey(hid, req.clientIp, powNonce, {
      ua: req.get('user-agent') || ''
    })
    if (!consumed.ok) {
      res.status(consumed.reason === 'POW_INVALID' ? 403 : 401).json({ error: consumed.reason })
      return null
    }
    const aadBase = `${req.method.toUpperCase()}\n${canonicalUrlPath(req.originalUrl)}\n${hid}`
    try {
      const data = payloadCrypto.decryptJson(consumed.keyBuf, req.body, `REQ\n${aadBase}`)
      return { data, keyBuf: consumed.keyBuf, aadBase }
    } catch {
      res.status(400).json({ error: 'BAD_ENCRYPTED_PAYLOAD' })
      return null
    }
  }

  function sendEnvelopeOrJson(res, payload, keyBuf, aadBase) {
    if (!keyBuf) return res.json(payload)
    return res.json(payloadCrypto.encryptJson(keyBuf, payload, `RES\n${aadBase}`))
  }

  function withHandshakeEnvelope(handler) {
    return async (req, res, next) => {
      try {
        const unwrapped = unwrapHandshakeBody(req, res)
        if (!unwrapped) return
        req.plainBody = unwrapped.data
        res.sendEnvelope = data => sendEnvelopeOrJson(res, data, unwrapped.keyBuf, unwrapped.aadBase)
        await handler(req, res, next)
      } catch (err) {
        next(err)
      }
    }
  }

  // 7. 会话级 HMAC 签名防重放 + 双向 AES-256-GCM 业务接口中间件链
  function protectBusinessRoute({ resolveSecret, resolveSessionId = req => req.auth?.sid || '', rateLimit }) {
    return [
      signing.middleware({ resolveSecret }),
      ...(rateLimit ? [limiter.middleware(rateLimit)] : []),
      (req, res, next) => {
        const ts = req.get('x-timestamp') || ''
        const nonce = req.get('x-nonce') || ''
        const aadBase = `${req.method.toUpperCase()}\n${canonicalUrlPath(req.originalUrl)}\n${ts}\n${nonce}`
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
  }

  // 8. 跨层反向代理兼容的防 CSRF 中间件（支持 Sec-Fetch-Site + Origin 多层 Host 回退）
  function requireCsrf(customHeader = 'x-admin-action', { allowedHosts = [] } = {}) {
    return (req, res, next) => {
      if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next()
      if (req.get(customHeader) !== '1') return res.status(403).json({ error: 'CSRF_BLOCKED' })
      const sfs = (req.get('sec-fetch-site') || '').toLowerCase()
      if (sfs && sfs !== 'same-origin' && sfs !== 'none') {
        return res.status(403).json({ error: 'CSRF_BLOCKED' })
      }
      if (!sfs) {
        const origin = req.get('origin')
        if (origin) {
          let originHost = ''
          try { originHost = new URL(origin).host } catch { return res.status(403).json({ error: 'CSRF_BLOCKED' }) }
          const candidates = [
            ...(req.get('x-edge-host') || '').split(','),
            ...(req.get('x-forwarded-host') || '').split(','),
            req.get('host') || '',
            ...allowedHosts
          ].map(s => s.trim()).filter(Boolean)
          if (!originHost || !candidates.includes(originHost)) {
            return res.status(403).json({ error: 'CSRF_BLOCKED' })
          }
        }
      }
      next()
    }
  }

  // 9. 零堆栈泄露全局异常兜底中间件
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
    apiWriteGuard,
    requireJsonContentType,
    computeAdaptivePowBits,
    createHandshakeHandler,
    handshakeHandler,
    unwrapHandshakeBody,
    sendEnvelopeOrJson,
    withHandshakeEnvelope,
    protectBusinessRoute,
    requireCsrf,
    safeErrorHandler
  }
}
