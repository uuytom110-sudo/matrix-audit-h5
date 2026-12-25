// 可复用全栈 Web 防御服务端核心套件 v3.0 (Express 4/5 与原生 HTTP 通用，零强制外部依赖)
// 环环相扣架构 (P0 -> P1 -> P2)：
// - P0 边界闭锁与代理信任链：生产环境默认强制 ORIGIN_SECRET；校验直连 Socket 可信代理网段 + 可选 HMAC 边缘请求签名证明 (X-Edge-Sig)；原子无竞态握手配额。
// - P1 统一共享状态引擎：无缝切换 Memory / SQLite / 零依赖原生 Redis (REDIS_URL)，原子核销握手与 Nonce，RFC 4291 精准 IPv6/IPv4 子网统计。
// - P2 浏览器纵深安全：零 unsafe-inline 动态 Nonce CSP 生成器、HMAC 会话绑定型防 CSRF 令牌 + Fetch Metadata 双重校验、控制字符/HTML/Script 安全净化器。
import crypto from 'node:crypto'
import { createMemoryDefenseStore, createRedisDefenseStore } from './storeAdapter.js'
import { makePayloadCrypto } from '../../server/payloadCrypto.js'
import { makeRequestSigning } from '../../server/requestSigning.js'
import { makeRateLimiter } from '../../server/rateLimiter.js'
import {
  safeEqualString,
  canonicalUrlPath,
  canonicalizeIp,
  isPrivateOrIngressPeer,
  extractCanonicalSubnet,
  signEdgeProof,
  verifyEdgeProof
} from '../../server/networkTrust.js'

export {
  safeEqualString,
  canonicalUrlPath,
  canonicalizeIp,
  canonicalizeIp as sanitizeIp,
  isPrivateOrIngressPeer,
  extractCanonicalSubnet,
  signEdgeProof,
  verifyEdgeProof
}

const AUTOMATION_UA_RE = /\b(nikto|nuclei|masscan|zgrab|python-requests|python-urllib|aiohttp|httpx|go-http-client|scrapy|curl\/|wget\/)\b|headlesschrome|phantomjs|puppeteer|playwright|selenium/i

// 结构化异常特征检测（覆盖常见语法闭合与脚本标签特征，不依赖外部 WAF）
const STRUCTURED_PROBE_RE = /(?:\bunion\s+(?:all\s+)?select\b|['"]\s*or\s+['"]?\d+['"]?\s*=\s*['"]?\d+|\bor\s+1\s*=\s*1\b|--\s*$|;\s*drop\s+|<script\b|\$\{jndi:|\.\.\/)/i

const DEFAULT_CANARIES = [
  'DEMO-2026',
  'TEST-2026',
  'ADMIN-8888',
  'VIP-8888',
  'CK-0000-0000-0000-0000-0000',
  'SEC-0000-0000-0000-0000-0000'
]

// ==================== P2: XSS 输入净化与安全输出编码工具 ====================
const UNSAFE_CTRL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g
const HTML_ESCAPE_MAP = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
  '/': '&#x2F;'
}

export function sanitizePlainText(input, maxLen = 128) {
  if (typeof input !== 'string') return ''
  const cleaned = input.replace(UNSAFE_CTRL_RE, '').trim()
  return maxLen > 0 ? cleaned.slice(0, maxLen) : cleaned
}

export function escapeHtml(input = '') {
  return String(input).replace(/[&<>"'/]/g, ch => HTML_ESCAPE_MAP[ch])
}

export function safeJsonForHtml(data) {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029')
}

export function buildStrictNonceCsp(nonce, { allowDataImg = true, upgradeHttps = false } = {}) {
  const directives = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}'`,
    `style-src 'self' 'nonce-${nonce}'`,
    `img-src 'self'${allowDataImg ? ' data:' : ''}`,
    "font-src 'self'",
    "connect-src 'self'",
    "worker-src 'none'",
    "frame-src 'none'",
    "media-src 'none'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'"
  ]
  if (upgradeHttps) directives.push('upgrade-insecure-requests')
  return directives.join('; ')
}

// ==================== P2: 加密学绑定型防 CSRF 令牌器 ====================
export function createCsrfTokenService({ secret, ttlSec = 7200 }) {
  const keyBuf = Buffer.from(
    crypto.hkdfSync('sha256', Buffer.from(String(secret), 'utf8'), Buffer.alloc(0), Buffer.from('web-defense-csrf-v1', 'utf8'), 32)
  )

  function issue(bindingId = 'anon') {
    const exp = Date.now() + ttlSec * 1000
    const nonce = crypto.randomBytes(12).toString('base64url')
    const mac = crypto
      .createHmac('sha256', keyBuf)
      .update(`CSRF-V1|${bindingId}|${exp}|${nonce}`)
      .digest('base64url')
    return `${exp}.${nonce}.${mac}`
  }

  function verify(token, bindingId = 'anon') {
    if (typeof token !== 'string' || token.length < 24 || token.length > 160) return false
    const parts = token.split('.')
    if (parts.length !== 3) return false
    const [expStr, nonce, mac] = parts
    const exp = Number(expStr)
    if (!Number.isFinite(exp) || Date.now() > exp || !nonce || !mac) return false
    const expected = crypto
      .createHmac('sha256', keyBuf)
      .update(`CSRF-V1|${bindingId}|${expStr}|${nonce}`)
      .digest()
    let got
    try { got = Buffer.from(mac, 'base64url') } catch { return false }
    return got.length === expected.length && crypto.timingSafeEqual(expected, got)
  }

  return { issue, verify }
}

// 分级蜜罐识别
export function classifyHoneypotCredential(rawInput, extraCanaries = []) {
  if (typeof rawInput !== 'string') return { matched: false, kind: '', banSec: 0, affectSubnet: false }
  const trimmed = sanitizePlainText(rawInput, 128)
  if (!trimmed) return { matched: false, kind: '', banSec: 0, affectSubnet: false }
  if (STRUCTURED_PROBE_RE.test(trimmed)) {
    return { matched: true, kind: 'injection', banSec: 1800, affectSubnet: true }
  }
  const envCanaries = (process.env.CANARY_CODES || '')
    .split(',')
    .map(s => s.trim().toUpperCase())
    .filter(Boolean)
  const upper = trimmed.toUpperCase()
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
  store,
  redisUrl = process.env.REDIS_URL || '',
  originSecret = process.env.ORIGIN_SECRET || '',
  // P0: 生产环境 (NODE_ENV=production) 默认强制要求 ORIGIN_SECRET，关闭默认放行（除非显式设置 REQUIRE_ORIGIN_SECRET=false）
  requireOriginSecret = process.env.REQUIRE_ORIGIN_SECRET !== 'false' &&
    (process.env.REQUIRE_ORIGIN_SECRET === 'true' || process.env.NODE_ENV === 'production'),
  requireSignedEdge = process.env.REQUIRE_SIGNED_EDGE === 'true',
  trustedProxyIps = (process.env.TRUSTED_PROXY_IPS || '').split(',').map(s => s.trim()).filter(Boolean),
  powBits = Number(process.env.POW_BITS ?? 16),
  maxPowBits = 21,
  maxPendingHandshakes = Number(process.env.MAX_PENDING_HANDSHAKES) || 4,
  enforceEncrypted = true,
  blockBotUa = process.env.BLOCK_BOT_UA !== 'false',
  csrfSecret = '',
  defaultCsp = '',
  healthPaths = ['/api/health']
} = {}) {
  const activeStore = store || (redisUrl ? createRedisDefenseStore(redisUrl) : createMemoryDefenseStore())
  const resolveOriginSecret = () => (typeof originSecret === 'function' ? originSecret() : originSecret) || ''
  const resolveRequireOrigin = () =>
    typeof requireOriginSecret === 'function' ? Boolean(requireOriginSecret()) : Boolean(requireOriginSecret)
  const resolveRequireSignedEdge = () =>
    typeof requireSignedEdge === 'function' ? Boolean(requireSignedEdge()) : Boolean(requireSignedEdge)

  const payloadCrypto = makePayloadCrypto({ store: activeStore, defaultPowBits: powBits, maxPendingPerIp: maxPendingHandshakes })
  const signing = makeRequestSigning({ store: activeStore, redis: activeStore.redis })
  const limiter = makeRateLimiter({
    store: activeStore,
    redis: activeStore.redis,
    resolveIp: req => req.clientIp || req.ip || 'unknown'
  })
  const csrfTokens = csrfSecret ? createCsrfTokenService({ secret: csrfSecret }) : null

  // 1. P0 源站强制闭锁 + 严格代理信任链 + HMAC 边缘请求签名校验 + 规范化 IP/子网提取
  function originGuard(req, res, next) {
    const expected = resolveOriginSecret()
    const mustVerify = Boolean(expected) || resolveRequireOrigin()
    const mustSignEdge = resolveRequireSignedEdge()

    const socketPeerIp = canonicalizeIp(req.socket?.remoteAddress || req.ip || '')
    const peerIsTrustedProxy = isPrivateOrIngressPeer(socketPeerIp, trustedProxyIps)

    const gotSecret = req.get('x-origin-secret') || ''
    let originVerified = Boolean(expected) && safeEqualString(gotSecret, expected)

    const rawEdgeIp = req.get('x-client-ip') || req.get('cf-connecting-ip') || ''
    const edgeTs = req.get('x-edge-ts') || ''
    const edgeSig = req.get('x-edge-sig') || ''

    // 若携带了边缘 HMAC 签名或开启强制边缘签名校验，则必须验证 (Method + Path + IP + Timestamp) 签名，防篡改与重放
    if (originVerified && (mustSignEdge || edgeSig || edgeTs)) {
      const sigOk = verifyEdgeProof(expected, {
        method: req.method,
        path: req.originalUrl || req.url || req.path,
        clientIp: rawEdgeIp,
        timestamp: edgeTs,
        signature: edgeSig
      })
      if (!sigOk) originVerified = false
    }

    // 仅当直连 Socket 来自可信代理网段且边缘密钥（含签名）验证通过时，才信任边缘透传头
    const proxyChainTrusted = peerIsTrustedProxy && originVerified
    req.proxyTrusted = proxyChainTrusted

    if ((mustVerify || mustSignEdge) && !healthPaths.includes(req.path) && !proxyChainTrusted) {
      return res.status(403).json({ error: 'ORIGIN_FORBIDDEN' })
    }

    const verifiedEdgeIp = proxyChainTrusted ? canonicalizeIp(rawEdgeIp) : ''
    const fallbackIp = peerIsTrustedProxy ? canonicalizeIp(req.ip) : ''
    req.clientIp = verifiedEdgeIp || socketPeerIp || fallbackIp || 'unknown'
    req.clientSubnet = extractCanonicalSubnet(req.clientIp)
    next()
  }

  // 2. P2 全套浏览器纵深安全响应头中间件
  function securityHeaders(req, res, next) {
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('X-Frame-Options', 'DENY')
    res.setHeader('Referrer-Policy', 'no-referrer')
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()')
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin')
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin')
    res.setHeader('Origin-Agent-Cluster', '?1')
    res.setHeader('X-Permitted-Cross-Domain-Policies', 'none')
    res.setHeader('X-DNS-Prefetch-Control', 'off')

    const trustedHttps = req.secure || (req.proxyTrusted && (req.get('x-forwarded-proto') || '').toLowerCase() === 'https')
    if (trustedHttps || process.env.NODE_ENV === 'production') {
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

  // 3. API 写接口防护：强制 JSON Content-Type + 跨站 Sec-Fetch-Site 阻断 + 自动化工具 UA 识别拦截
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
        if (AUTOMATION_UA_RE.test(ua)) {
          return res.status(403).json({ error: 'BOT_DETECTED' })
        }
      }
    }
    next()
  }

  const requireJsonContentType = apiWriteGuard

  // 4. 四维自适应 PoW 算力难度评估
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

  // 5. ECDH P-256 一次性握手 + 锁定前置拦截 + 异步共享配额锁 + 动态难度 PoW 路由处理器
  function createHandshakeHandler({ ipFailKeyPrefix = 'loginfail:', globalScope = 'auth_login' } = {}) {
    return async (req, res, next) => {
      try {
        const ipFailKey = `${ipFailKeyPrefix}${req.clientIp}`
        if (await limiter.isLocked(ipFailKey, globalScope, req.clientIp)) {
          return res.status(429).json({ error: 'RATE_LIMITED', retryAfter: 60 })
        }
        const dynamicBits = await computeAdaptivePowBits(req, { ipFailKey, globalScope })
        const result = await payloadCrypto.createHandshake(req.body?.pub, req.clientIp, dynamicBits, {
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
      } catch (err) {
        next(err)
      }
    }
  }

  const handshakeHandler = createHandshakeHandler()

  // 6. 一次性握手密文信封异步解包（支持同步 SQLite/Memory 与异步跨实例 Redis）
  async function unwrapHandshakeBody(req, res) {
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
    const consumed = await payloadCrypto.consumeHandshakeKey(hid, req.clientIp, powNonce, {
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
        const unwrapped = await unwrapHandshakeBody(req, res)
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

  // 8. P2 三重防 CSRF 中间件（自定义意图头 + Sec-Fetch-Site/可信 Origin 校验 + 可选 HMAC 会话绑定型 X-CSRF-Token）
  function requireCsrf(customHeader = 'x-admin-action', {
    allowedHosts = [],
    tokenService = csrfTokens,
    resolveBindings = null
  } = {}) {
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
          const trustedProxyHeaders = req.proxyTrusted
            ? [
                ...(req.get('x-edge-host') || '').split(','),
                ...(req.get('x-forwarded-host') || '').split(',')
              ]
            : []
          const candidates = [
            ...trustedProxyHeaders,
            req.get('host') || '',
            ...allowedHosts
          ].map(s => s.trim()).filter(Boolean)
          if (!originHost || !candidates.includes(originHost)) {
            return res.status(403).json({ error: 'CSRF_BLOCKED' })
          }
        }
      }

      if (tokenService && typeof resolveBindings === 'function') {
        const csrfHeader = (req.get('x-csrf-token') || '').trim()
        if (!csrfHeader) return res.status(403).json({ error: 'CSRF_BLOCKED' })
        const rawBindings = resolveBindings(req)
        const bindings = (Array.isArray(rawBindings) ? rawBindings : [rawBindings]).filter(Boolean)
        if (!bindings.length || !bindings.some(b => tokenService.verify(csrfHeader, b))) {
          return res.status(403).json({ error: 'CSRF_BLOCKED' })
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
    store: activeStore,
    payloadCrypto,
    signing,
    limiter,
    csrfTokens,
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
