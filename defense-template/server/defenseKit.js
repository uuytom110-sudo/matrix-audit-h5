// web-defense-template v2.3 Unified — 融合轻量化全栈防御装配层
// 融合特性：
// - P0: 生产态 fail-closed（ORIGIN_SECRET/SESSION_KEYS 长度与占位符校验）、代理 CIDR 白名单、/api/health 内网隔离、密钥永不上线路 X-Edge-Auth
// - P1: 8 原语统一异步存储（Cluster 兼容单键 Lua + ZSET 握手配额 + PINNED 淘汰）、O(1) 双窗加权由窄到宽短路限流、IPv6 /64+/48 规范化
// - P2: 纯 AEAD (AES-256-GCM) 零冗余双向信道、只读会话防并发复活、严格 Nonce CSP（默认禁用 unsafe-inline）、会话绑定 CSRF 与原型链清洗
// - 分级蜜罐 (Tiered Honeypot): 高置信度探针即时封禁 30m 并联动子网警戒；公开演示码误输仅单 IP 短时冷却 5m，避免共享网络误伤
import crypto from 'node:crypto'
import { createMemoryDefenseStore } from './store.js'
import { makeHandshake, openChannel, uaTag } from './primitives/envelope.js'
import { makeRateLimiter, limits } from './primitives/rateLimiter.js'
import { cleanIp, ipKey, extractSubnet, verifyEdge, isIpInCidrs, INTERNAL_CIDRS } from './primitives/net.js'
import { makeKeyring, makeSessions } from './primitives/sessions.js'
import { STRICT_CSP, makeSecurityHeaders, makeCsrf, pickFields, sanitizeJsonDeep } from './primitives/web.js'

export {
  escapeHtml,
  jsonForScript,
  safeHref,
  pickFields,
  sanitizeJsonDeep,
  sanitizePlainText,
  safeEqualString,
  buildStrictNonceCsp,
  STRICT_CSP,
  STRICT_CSP as DEFAULT_CSP,
  API_CSP
} from './primitives/web.js'
export { cleanIp, ipKey, extractSubnet, isIpInCidrs, INTERNAL_CIDRS, canonicalUrlPath, signEdge, verifyEdge } from './primitives/net.js'
export { makeKeyring, makeSessions } from './primitives/sessions.js'
export { makeRateLimiter, limits } from './primitives/rateLimiter.js'
export { openChannel, verifyPow, uaTag } from './primitives/envelope.js'

const BOT_UA_RE = /\b(sqlmap|nikto|nuclei|masscan|zgrab|python-requests|python-urllib|aiohttp|httpx|go-http-client|scrapy|curl\/|wget\/)\b|headlesschrome|phantomjs|puppeteer|playwright|selenium/i
const PROBE_TRAP_RE = new RegExp(
  [
    '\\bunion\\s+(?:all\\s+)?select\\b',
    '[\'"]\\s*or\\s*[\'"]?\\d+[\'"]?\\s*=\\s*[\'"]?\\d+',
    '\\bor\\s+1\\s*=\\s*1\\b',
    '--\\s*$',
    ';\\s*drop\\s+',
    '<script\\b',
    '\\$\\{jndi:',
    '\\.\\.\\/'
  ].join('|'),
  'i'
)
const WEAK_PLACEHOLDER_RE = /^(replace|changeme|default|secret|password|test|dev|example|placeholder|123456)/i
const HIGH_CONFIDENCE_CANARIES = ['ADMIN-8888', 'VIP-8888', 'CK-0000-0000-0000-0000-0000', 'SEC-0000-0000-0000-0000-0000']
const DEMO_TYPO_CANARIES = ['DEMO-2026', 'TEST-2026']
const MAX_SKEW_MS = 60000

export function classifyHoneypotCredential(input) {
  const value = typeof input === 'string' ? input.trim() : ''
  if (!value) return { matched: false }
  if (PROBE_TRAP_RE.test(value)) {
    return { matched: true, kind: 'probe', banSec: 1800, subnetWeight: 4 }
  }
  const upper = value.toUpperCase()
  const extraCanaries = (process.env.CANARY_CODES || '').split(',').map(s => s.trim().toUpperCase()).filter(Boolean)
  if (HIGH_CONFIDENCE_CANARIES.includes(upper) || extraCanaries.includes(upper)) {
    return { matched: true, kind: 'canary', banSec: 1800, subnetWeight: 4 }
  }
  if (DEMO_TYPO_CANARIES.includes(upper)) {
    return { matched: true, kind: 'demo_typo', banSec: 300, subnetWeight: 0 }
  }
  return { matched: false }
}

export function isHoneypotCredential(input) {
  return classifyHoneypotCredential(input).matched
}

export function progressiveJitter(fails = 1) {
  if (process.env.NODE_ENV === 'test') return Promise.resolve()
  const [min, max] = fails >= 3 ? [900, 1450] : fails === 2 ? [400, 720] : [130, 270]
  return new Promise(r => setTimeout(r, crypto.randomInt(min, max)))
}

export function createWebDefenseKit({
  store = createMemoryDefenseStore(),
  originSecret = process.env.ORIGIN_SECRET || '',
  keyring = process.env.SESSION_KEYS || '',
  requireEdge = process.env.NODE_ENV === 'production',
  trustedProxies = null,
  trustExpressIp = false,
  powBits = Number(process.env.POW_BITS ?? 16),
  maxPowBits = 21,
  maxPendingHandshakes = Number(process.env.MAX_PENDING_HANDSHAKES) || 4,
  blockBotUa = process.env.BLOCK_BOT_UA !== 'false',
  csp = STRICT_CSP,
  allowInlineStyle = false,
  cspReportOnly = false,
  rateLimits = limits,
  healthPaths = ['/api/health'],
  healthAllowedCidrs = INTERNAL_CIDRS,
  validateSubject = null,
  deferEdgeCheck = false
} = {}) {
  const parseSecrets = raw => String(raw || '').split(',').map(x => x.trim()).filter(Boolean)
  const validSecrets = list => list.length > 0 && !list.some(x => x.length < 32 || WEAK_PLACEHOLDER_RE.test(x))
  const staticSecrets = typeof originSecret === 'function' ? parseSecrets(originSecret()) : parseSecrets(originSecret)
  const getEdgeSecrets = typeof originSecret === 'function'
    ? () => parseSecrets(originSecret())
    : () => staticSecrets
  const getRequireEdge = typeof requireEdge === 'function' ? requireEdge : () => Boolean(requireEdge)

  const production = process.env.NODE_ENV === 'production'
  if (!deferEdgeCheck && getRequireEdge() && !staticSecrets.length) throw new Error('ORIGIN_SECRET_REQUIRED')
  if (staticSecrets.some(x => x.length < 32 || WEAK_PLACEHOLDER_RE.test(x))) throw new Error('ORIGIN_SECRET_INVALID')
  if (!deferEdgeCheck && production && !keyring) throw new Error('SESSION_KEYS_REQUIRED')
  if (!Number.isInteger(powBits) || powBits < 0 || powBits > 22) throw new Error('POW_BITS_INVALID')
  if (production && store.kind === 'memory') {
    console.warn('[defense] 内存存储仅适用于单实例；多实例部署请使用 createRedisDefenseStore')
  }

  const ring = makeKeyring(keyring || `dev:${crypto.randomBytes(32).toString('hex')}`)
  const sessions = makeSessions({ store, keyring: ring, validateSubject })
  const handshake = makeHandshake({ store, maxPending: maxPendingHandshakes })
  const limiter = makeRateLimiter({ store })
  const { issueCsrfToken, verifyCsrfToken, requireCsrf } = makeCsrf({ keyring: ring })
  const securityHeaders = makeSecurityHeaders({ csp, allowInlineStyle, reportOnly: cspReportOnly })
  const failKey = (req, prefix = 'loginfail:') => `${prefix}${ipKey(req.clientIp)}`
  const wrap = fn => async (req, res, next) => { try { await fn(req, res, next) } catch (err) { next(err) } }
  const getH = (req, k) => req.get?.(k) || req.headers?.[k.toLowerCase()] || ''

  // 1. P0 信任链起点：代理 CIDR 白名单 + 边缘 HMAC 签名校验 + /api/health 内网隔离
  function originGuard(req, res, next) {
    const edgeSecrets = getEdgeSecrets()
    const enforceEdge = getRequireEdge() || edgeSecrets.length > 0
    const peerIp = cleanIp(req.socket?.remoteAddress || '')
    const peerAllowed = trustedProxies === null ? true : isIpInCidrs(peerIp, trustedProxies)
    const edge = (validSecrets(edgeSecrets) && peerAllowed) ? verifyEdge(edgeSecrets, req) : null
    const pathname = req.path || (req.url || '').split('?')[0]

    if (healthPaths.includes(pathname)) {
      const internalOk = peerIp ? isIpInCidrs(peerIp, healthAllowedCidrs) : false
      if (enforceEdge && !edge && !internalOk) {
        return res.status(403).json({ error: 'ORIGIN_FORBIDDEN' })
      }
      req.clientIp = edge?.ip || peerIp || 'unknown'
      req.clientSubnet = extractSubnet(req.clientIp)
      req.edgeHost = edge?.host || ''
      req.edgeAuthenticated = Boolean(edge)
      return next()
    }

    if (enforceEdge && !edge) {
      return res.status(403).json({ error: 'ORIGIN_FORBIDDEN' })
    }
    req.clientIp = edge?.ip || cleanIp(trustExpressIp ? req.ip : peerIp) || 'unknown'
    req.clientSubnet = extractSubnet(req.clientIp)
    req.edgeHost = edge?.host || ''
    req.edgeAuthenticated = Boolean(edge)
    next()
  }

  // 2. 写接口防护：强制 JSON、Fetch Metadata 跨站拦截、认证路径拦截自动化 UA
  function apiWriteGuard(req, res, next) {
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next()
    if (req.method !== 'DELETE' && !String(getH(req, 'content-type')).toLowerCase().includes('application/json')) {
      return res.status(415).json({ error: 'UNSUPPORTED_MEDIA_TYPE' })
    }
    const site = String(getH(req, 'sec-fetch-site')).toLowerCase()
    if (site && site !== 'same-origin' && site !== 'none') return res.status(403).json({ error: 'CSRF_BLOCKED' })
    if (blockBotUa && /\/(auth|admin)\b/.test(req.originalUrl || req.url || '') && BOT_UA_RE.test(String(getH(req, 'user-agent')))) {
      return res.status(403).json({ error: 'BOT_DETECTED' })
    }
    next()
  }

  // 3. 四维自适应 PoW
  async function powFor(req, { failPrefix = 'loginfail:', scope = 'auth' } = {}) {
    if (powBits <= 0) return 0
    const { ipFails, subnetFails, globalFails, waves } = await limiter.signals(failKey(req, failPrefix), req.clientIp, scope)
    const local = Math.max(ipFails >= 3 ? 4 : ipFails, subnetFails >= 7 ? 4 : subnetFails >= 3 ? 2 : 0)
    const global = globalFails >= 20 || waves >= 2 ? 4 : globalFails >= 8 || waves >= 1 ? 3 : globalFails >= 4 ? 1 : 0
    const odd = process.env.NODE_ENV !== 'test' && !getH(req, 'accept-language') ? 2 : 0
    return Math.min(maxPowBits, powBits + local + global + odd)
  }

  function createHandshakeHandler({ failPrefix = 'loginfail:', scope = 'auth' } = {}) {
    return wrap(async (req, res) => {
      if (await limiter.isLocked(failKey(req, failPrefix), req.clientIp, scope)) {
        res.set?.('Retry-After', '60') || res.setHeader?.('Retry-After', '60')
        return res.status(429).json({ error: 'RATE_LIMITED', retryAfter: 60 })
      }
      const { status = 200, ...body } = await handshake.create(req.body?.pub, {
        ip: req.clientIp,
        ua: getH(req, 'user-agent'),
        bits: await powFor(req, { failPrefix, scope })
      })
      if (body.retryAfter) res.set?.('Retry-After', String(body.retryAfter)) || res.setHeader?.('Retry-After', String(body.retryAfter))
      res.status(status).json(body)
    })
  }

  const handshakeHandler = [limiter.middleware(rateLimits.handshake), createHandshakeHandler()]

  // 4. 一次性握手纯 AEAD 密文信道（自动清洗原型链污染）
  const withHandshakeEnvelope = handler => wrap(async (req, res, next) => {
    const hid = String(getH(req, 'x-envelope-id')).trim()
    const hs = await handshake.consume(hid, { ip: req.clientIp, ua: getH(req, 'user-agent'), pow: getH(req, 'x-pow-nonce') })
    if (!hs.key) return res.status(hs.status).json({ error: hs.error })
    const channel = openChannel(hs.key, req, hid)
    if (!channel) return res.status(400).json({ error: 'BAD_ENCRYPTED_PAYLOAD' })
    req.plainBody = sanitizeJsonDeep(channel.data)
    res.sendEnvelope = data => res.json(channel.seal(data))
    await handler(req, res, next)
  })

  // 5. 登录（二次复查锁定防预取绕过 + 分级蜜罐）与刷新
  function loginHandler(authenticate, { field = 'token', scope = 'auth', globalMax = 30, tiers } = {}) {
    return [limiter.middleware(rateLimits.login), withHandshakeEnvelope(async (req, res) => {
      const key = failKey(req)
      const reject = retryAfter => {
        res.set?.('Retry-After', String(retryAfter)) || res.setHeader?.('Retry-After', String(retryAfter))
        return res.status(429).json({ error: 'RATE_LIMITED', retryAfter })
      }
      if (await limiter.isLocked(key, req.clientIp, scope)) return reject(60)
      const input = pickFields(req.plainBody, { [field]: { max: 256 } })
      if (!input) return res.status(400).json({ error: 'INVALID_INPUT' })
      const trap = classifyHoneypotCredential(input[field])
      if (trap.matched) {
        await limiter.ban(key, { ip: req.clientIp, scope, sec: trap.banSec, subnetWeight: trap.subnetWeight })
        return reject(trap.banSec)
      }
      const sub = await authenticate(input[field], req)
      if (!sub) {
        const { fails, lock } = await limiter.recordFailure(key, { ip: req.clientIp, scope, globalMax, tiers })
        await progressiveJitter(fails)
        return lock ? reject(lock) : res.status(401).json({ error: 'INVALID_CREDENTIALS' })
      }
      await limiter.clear(key)
      res.sendEnvelope(await sessions.issue(sub))
    })]
  }

  const refreshHandler = [limiter.middleware(rateLimits.refresh || rateLimits.login), withHandshakeEnvelope(async (req, res) => {
    const next = await sessions.refresh(String(req.plainBody?.refreshToken || ''))
    if (!next) return res.status(401).json({ error: 'SESSION_EXPIRED' })
    res.sendEnvelope(next)
  })]

  // 6. 业务接口链：会话 → 由窄到宽短路限流 → AEAD 认证解密 → 原子防重放 → 原型链清洗
  function protectBusinessRoute({
    session = sessions.requireSession,
    resolveKey = null,
    resolveSessionId = null,
    rateLimit = null
  } = {}) {
    return [
      ...(session ? [session] : []),
      ...(rateLimit ? [limiter.middleware(rateLimit)] : []),
      wrap(async (req, res, next) => {
        const ts = String(getH(req, 'x-timestamp'))
        if (!(Math.abs(Date.now() - Number(ts)) <= MAX_SKEW_MS)) return res.status(401).json({ error: 'STALE_REQUEST' })
        const key = resolveKey ? await resolveKey(req) : req.sessionKey
        const sid = resolveSessionId ? await resolveSessionId(req) : req.auth?.sid
        if (!key || !sid) return res.status(401).json({ error: 'SESSION_EXPIRED' })
        const channel = openChannel(key, req, ts)
        if (!channel) return res.status(400).json({ error: 'BAD_ENCRYPTED_PAYLOAD' })
        if (!(await store.setNx(`seen:${sid}:${channel.iv}`, 1, (MAX_SKEW_MS * 2) / 1000 + 1))) {
          return res.status(401).json({ error: 'REPLAYED_REQUEST' })
        }
        req.plainBody = sanitizeJsonDeep(channel.data)
        res.sendEnvelope = data => res.json(channel.seal(data))
        next()
      })
    ]
  }

  function safeErrorHandler(err, req, res, next) {
    if (res.headersSent) return next(err)
    const [status, error] = err?.code === 'STATE_UNAVAILABLE' ? [503, 'STATE_UNAVAILABLE']
      : err?.type === 'entity.too.large' ? [413, 'PAYLOAD_TOO_LARGE']
        : err?.type === 'entity.parse.failed' ? [400, 'INVALID_JSON'] : [500, 'INTERNAL_ERROR']
    res.status(status).json({ error })
  }

  // 7. 固化安全中间件装配顺序
  function mount(app, express, { authenticate, loginOptions } = {}) {
    app.disable?.('x-powered-by')
    app.use(securityHeaders)
    app.use(originGuard)
    app.use('/api', apiWriteGuard)
    if (express?.json) app.use(express.json({ limit: '48kb' }))
    app.post('/api/auth/handshake', ...handshakeHandler)
    app.post('/api/auth/login', ...loginHandler(authenticate, loginOptions))
    app.post('/api/auth/refresh', ...refreshHandler)
    app.post('/api/auth/logout', ...protectBusinessRoute(), wrap(async (req, res) => {
      await sessions.revoke(req.auth.sid)
      res.sendEnvelope({ ok: true })
    }))
  }

  return {
    store,
    keyring: ring,
    sessions,
    handshake,
    limiter,
    originGuard,
    securityHeaders,
    apiWriteGuard,
    powFor,
    createHandshakeHandler,
    handshakeHandler,
    withHandshakeEnvelope,
    loginHandler,
    refreshHandler,
    protectBusinessRoute,
    issueCsrfToken,
    verifyCsrfToken,
    requireCsrf,
    safeErrorHandler,
    mount
  }
}
