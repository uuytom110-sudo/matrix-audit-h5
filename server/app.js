import express from 'express'
import crypto from 'node:crypto'
import jwt from 'jsonwebtoken'
import fs from 'node:fs'
import path from 'node:path'
import { appendFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { defaultStore } from './store.js'
import { makeTokenService } from './tokenService.js'
import { makeRequestSigning } from './requestSigning.js'
import { makeRateLimiter, limits } from './rateLimiter.js'
import { makeRiskControl } from './riskControl.js'
import { makePayloadCrypto } from './payloadCrypto.js'
import { generateReportRecords } from './mockEngine.js'
import { rules, checkAccount } from '../src/rules.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT_DIR = path.resolve(__dirname, '..')
const DIST_DIR = path.join(ROOT_DIR, 'dist')
const ADMIN_HTML = path.join(__dirname, 'admin', 'index.html')

function parseCookies(cookieHeader = '') {
  const out = {}
  for (const part of String(cookieHeader).split(';')) {
    const idx = part.indexOf('=')
    if (idx <= 0) continue
    const k = part.slice(0, idx).trim()
    const v = part.slice(idx + 1).trim()
    try { out[k] = decodeURIComponent(v) } catch { out[k] = v }
  }
  return out
}

function safeEqualString(input, expected) {
  if (!expected) return false
  const h1 = crypto.createHash('sha256').update(String(input || '')).digest()
  const h2 = crypto.createHash('sha256').update(String(expected)).digest()
  return crypto.timingSafeEqual(h1, h2)
}

function deriveSubKey(baseSecret, contextInfo) {
  return Buffer.from(
    crypto.hkdfSync('sha256', Buffer.from(String(baseSecret), 'utf8'), Buffer.alloc(0), Buffer.from(contextInfo, 'utf8'), 32)
  ).toString('hex')
}

function sanitizeIp(raw) {
  if (!raw || typeof raw !== 'string') return ''
  const first = raw.split(',')[0].trim()
  if (/^[0-9a-fA-F:.]{3,45}$/.test(first)) return first
  return ''
}

const sleepJitter = () =>
  process.env.NODE_ENV === 'test'
    ? Promise.resolve()
    : new Promise(r => setTimeout(r, crypto.randomInt(120, 280)))

export function createApp({
  store = defaultStore,
  signingKey,
  adminSigningKey,
  kid,
  adminPassword,
  originSecret,
  enforceEncrypted,
  customLimits
} = {}) {
  const baseSecret = signingKey || process.env.SIGN_SECRET || process.env.JWT_KEY || crypto.randomBytes(32).toString('hex')
  const userJwtKey = deriveSubKey(baseSecret, 'matrix-user-jwt-v1')
  const adminJwtKey = adminSigningKey || (process.env.ADMIN_SIGN_SECRET
    ? deriveSubKey(process.env.ADMIN_SIGN_SECRET, 'matrix-admin-jwt-v1')
    : deriveSubKey(baseSecret, 'matrix-admin-jwt-v1'))

  const keyId = kid || process.env.JWT_KID || 'v1'
  const maxSessions = Number(process.env.MAX_SESSIONS) || 3
  const rateLimits = customLimits || limits
  const auditFile = process.env.AUDIT_FILE || path.join(__dirname, 'data', 'audit.log')
  const getAdminPass = () => adminPassword ?? process.env.ADMIN_PASSWORD ?? ''
  const getOriginSecret = () => originSecret ?? process.env.ORIGIN_SECRET ?? ''
  const requireEncrypted = enforceEncrypted ?? (process.env.ENFORCE_ENCRYPTED_PAYLOAD !== 'false')
  const globalAdminFailLimit = Number(process.env.GLOBAL_ADMIN_FAIL_PER_MIN) || 12
  const globalLoginFailLimit = Number(process.env.GLOBAL_LOGIN_FAIL_PER_MIN) || 40

  const alert = e => console.warn('[ALERT]', JSON.stringify(e))
  const fail = (res, status, error, extra = {}) => res.status(status).json({ error, ...extra })

  const tokens = makeTokenService({ db: store.db, signingKey: userJwtKey, kid: keyId })
  const signing = makeRequestSigning({ redis: store.redis })
  const limiter = makeRateLimiter({ redis: store.redis, resolveIp: req => req.clientIp || req.ip || 'unknown' })
  const risk = makeRiskControl({ redis: store.redis, db: store.db, alert })
  const payloadCrypto = makePayloadCrypto({ store })

  const app = express()
  app.disable('x-powered-by')

  // 默认仅信任紧邻容器的 1 层网关（防止未配 ORIGIN_SECRET 时直连源站伪造 X-Forwarded-For 轮换 IP）
  const trustHops = Number(process.env.TRUST_PROXY_HOPS)
  if (Number.isInteger(trustHops) && trustHops >= 1) {
    app.set('trust proxy', trustHops)
  } else if (process.env.TRUST_PROXY === 'true' || process.env.TRUST_PROXY === '1') {
    app.set('trust proxy', 1)
  }

  // 1. 源站防直连绕过与可信客户端 IP 解析
  app.use((req, res, next) => {
    const expectedOriginSecret = getOriginSecret()
    const gotOriginSecret = req.get('x-origin-secret') || ''
    const originVerified = expectedOriginSecret ? safeEqualString(gotOriginSecret, expectedOriginSecret) : false

    if (expectedOriginSecret && req.path !== '/api/health' && !originVerified) {
      return fail(res, 403, 'ORIGIN_FORBIDDEN')
    }

    // 仅在边缘共享密钥验证通过时信任边缘透传的真实客户端 IP
    const edgeIp = originVerified ? sanitizeIp(req.get('x-client-ip') || req.get('cf-connecting-ip')) : ''
    req.clientIp = edgeIp || sanitizeIp(req.ip) || 'unknown'
    next()
  })

  // 2. API 写接口强制校验 Content-Type: application/json
  app.use('/api', (req, res, next) => {
    if (['POST', 'PUT', 'PATCH'].includes(req.method)) {
      const ct = (req.get('content-type') || '').toLowerCase()
      if (!ct.includes('application/json')) {
        return fail(res, 415, 'UNSUPPORTED_MEDIA_TYPE')
      }
    }
    next()
  })

  app.use(express.json({
    limit: '16kb',
    strict: true,
    verify: (req, _, buf) => {
      req.rawBody = buf.toString('utf8')
    }
  }))

  // 3. 全量防御性安全响应头
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('X-Frame-Options', 'DENY')
    res.setHeader('Referrer-Policy', 'no-referrer')
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()')
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin')
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin')

    const isHttps = req.secure || (req.get('x-forwarded-proto') || '').includes('https')
    if (isHttps || process.env.NODE_ENV === 'production') {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    }

    if (req.path.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate')
      res.setHeader('Pragma', 'no-cache')
    } else if (!req.path.startsWith('/admin')) {
      res.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"
      )
    }
    next()
  })

  function requireAuth(req, res, next) {
    const authHeader = req.get('authorization') || ''
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : ''
    if (!token || token.length > 1024) return fail(res, 401, 'SESSION_EXPIRED')
    const { ok, payload, session, reason } = tokens.verifyAccessToken(token)
    if (!ok) return fail(res, 401, reason || 'SESSION_EXPIRED')
    req.auth = payload
    req.session = session
    next()
  }

  function requireAdminCsrf(req, res, next) {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next()
    if (req.get('x-admin-action') !== '1') {
      return fail(res, 403, 'CSRF_BLOCKED')
    }
    const secFetchSite = (req.get('sec-fetch-site') || '').toLowerCase()
    if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
      return fail(res, 403, 'CSRF_BLOCKED')
    }
    if (!secFetchSite) {
      const origin = req.get('origin')
      if (origin) {
        let originHost = ''
        try { originHost = new URL(origin).host } catch { return fail(res, 403, 'CSRF_BLOCKED') }
        const extraAllowed = (process.env.ALLOWED_HOSTS || '')
          .split(',')
          .map(s => s.trim())
          .filter(Boolean)
        const candidates = [
          ...(req.get('x-edge-host') || '').split(','),
          ...(req.get('x-forwarded-host') || '').split(','),
          req.get('host') || '',
          ...extraAllowed
        ].map(s => s.trim()).filter(Boolean)
        if (!originHost || !candidates.includes(originHost)) {
          return fail(res, 403, 'CSRF_BLOCKED')
        }
      }
    }
    next()
  }

  function extractAdminToken(req) {
    const authHeader = req.get('authorization') || ''
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : ''
    const cookies = parseCookies(req.get('cookie'))
    return bearer || cookies.admin_session || ''
  }

  function requireAdmin(req, res, next) {
    const rawToken = extractAdminToken(req)
    if (!rawToken || rawToken.length > 1024) return fail(res, 401, 'ADMIN_UNAUTHORIZED')
    try {
      const payload = jwt.verify(rawToken, adminJwtKey, { algorithms: ['HS256'] })
      if (payload?.role !== 'admin' || !payload?.jti) {
        return fail(res, 401, 'ADMIN_UNAUTHORIZED')
      }
      if (!store.get(`admin:sess:${payload.jti}`)) {
        return fail(res, 401, 'ADMIN_UNAUTHORIZED')
      }
      req.admin = payload
      next()
    } catch {
      return fail(res, 401, 'ADMIN_UNAUTHORIZED')
    }
  }

  function unwrapHandshakeBody(req, res) {
    const hid = (req.get('x-envelope-id') || '').trim()
    const powNonce = (req.get('x-pow-nonce') || '').trim()
    const isEncrypted = Boolean(hid && req.body && typeof req.body.iv === 'string' && typeof req.body.e === 'string')
    if (!isEncrypted) {
      if (requireEncrypted) {
        fail(res, 400, 'ENCRYPTION_REQUIRED')
        return null
      }
      return { data: req.body || {}, keyBuf: null, aadBase: '' }
    }
    const consumed = payloadCrypto.consumeHandshakeKey(hid, req.clientIp, powNonce)
    if (!consumed.ok) {
      fail(res, consumed.reason === 'POW_INVALID' ? 403 : 401, consumed.reason)
      return null
    }
    const { keyBuf } = consumed
    const aadBase = `${req.method}\n${req.originalUrl}\n${hid}`
    try {
      const data = payloadCrypto.decryptJson(keyBuf, req.body, `REQ\n${aadBase}`)
      return { data, keyBuf, aadBase }
    } catch {
      fail(res, 400, 'BAD_ENCRYPTED_PAYLOAD')
      return null
    }
  }

  function sendEnvelopeOrJson(res, payload, keyBuf, aadBase) {
    if (!keyBuf) return res.json(payload)
    return res.json(payloadCrypto.encryptJson(keyBuf, payload, `RES\n${aadBase}`))
  }

  app.get('/api/health', (_, res) => {
    res.json({ ok: true, env: process.env.NODE_ENV || 'development', time: Date.now() })
  })

  // ==================== ECDH 一次性密钥协商 + 动态难度 SHA-256 PoW 接口 ====================
  const basePowBits = process.env.POW_BITS !== undefined ? Number(process.env.POW_BITS) : 15
  app.post('/api/auth/handshake', limiter.middleware(rateLimits.handshake), async (req, res) => {
    const gFails = await limiter.getGlobalFailures('user_login')
    // 当全局出现密集试探时，自动抬升算力证明难度，压制代理池并发
    const dynamicBits = basePowBits <= 0 ? 0 : (gFails >= 10 ? Math.min(20, basePowBits + 3) : basePowBits)
    const result = payloadCrypto.createHandshake(req.body?.pub, req.clientIp, dynamicBits)
    if (!result.ok) return fail(res, 400, result.reason)
    res.json({
      hid: result.hid,
      srvPub: result.srvPub,
      powSalt: result.powSalt,
      powBits: result.powBits,
      expiresIn: result.expiresIn
    })
  })

  // ==================== 业务鉴权与查询接口 ====================

  app.post('/api/auth/login', limiter.middleware(rateLimits.login), async (req, res) => {
    const ipFailKey = `loginfail:${req.clientIp}`
    if (await limiter.isLocked(ipFailKey, 'user_login')) {
      return fail(res, 429, 'RATE_LIMITED')
    }

    const unwrapped = unwrapHandshakeBody(req, res)
    if (!unwrapped) return
    const { data: bodyData, keyBuf, aadBase } = unwrapped

    const rawCode = bodyData?.authCode
    if (typeof rawCode !== 'string' || !rawCode.trim() || rawCode.length > 64) {
      const { lockoutSec, lockedNow } = await limiter.recordLoginFailure(ipFailKey, {
        globalScope: 'user_login',
        globalMaxPerMin: globalLoginFailLimit
      })
      if (lockoutSec > 0) res.set('Retry-After', String(lockoutSec))
      await sleepJitter()
      if (lockedNow) return fail(res, 429, 'RATE_LIMITED', { retryAfter: lockoutSec || 60 })
      return fail(res, 401, 'INVALID_CREDENTIALS')
    }

    const authCode = rawCode.trim()
    const lookup = store.db.findEmployeeByAuthCode(authCode)
    if (!lookup.ok) {
      const { lockoutSec, lockedNow } = await limiter.recordLoginFailure(ipFailKey, {
        globalScope: 'user_login',
        globalMaxPerMin: globalLoginFailLimit
      })
      if (lockoutSec > 0) res.set('Retry-After', String(lockoutSec))
      await sleepJitter()
      if (lockedNow) {
        return fail(res, 429, 'RATE_LIMITED', { retryAfter: lockoutSec || 60 })
      }
      if (lookup.reason === 'TOKEN_EXHAUSTED' || lookup.reason === 'TOKEN_DISABLED' || lookup.reason === 'TOKEN_EXPIRED') {
        return fail(res, 403, lookup.reason)
      }
      return fail(res, 401, 'INVALID_CREDENTIALS')
    }

    await limiter.clearLoginFailures(ipFailKey)

    const { employee, card } = lookup
    const issued = tokens.issueTokens(employee.id, 'query', {
      ip: req.clientIp,
      userAgent: (req.get('user-agent') || '').slice(0, 256),
      tokenCode: card.code
    })

    const revoked = store.db.enforceSessionLimit(employee.id, maxSessions)
    if (revoked > 0) {
      await alert({ type: 'SESSION_LIMIT', employeeId: employee.id, revoked })
    }
    await risk.checkImpossibleTravel(employee.id, { ip: req.clientIp, geo: req.geo })

    sendEnvelopeOrJson(res, {
      accessToken: issued.accessToken,
      refreshToken: issued.refreshToken,
      sessionId: issued.sessionId,
      expiresIn: issued.expiresIn,
      signingSecret: issued.signingSecret,
      remainingUses: Math.max(0, card.max_uses - card.used_count)
    }, keyBuf, aadBase)
  })

  app.post('/api/auth/refresh', limiter.middleware(rateLimits.refresh), async (req, res) => {
    const unwrapped = unwrapHandshakeBody(req, res)
    if (!unwrapped) return
    const { data: bodyData, keyBuf, aadBase } = unwrapped

    const refreshToken = typeof bodyData?.refreshToken === 'string' ? bodyData.refreshToken.slice(0, 256) : ''
    const result = await tokens.rotateRefreshToken(refreshToken, {
      ip: req.clientIp,
      userAgent: (req.get('user-agent') || '').slice(0, 256)
    })
    if (!result.ok) {
      if (result.reason === 'REUSE_DETECTED') {
        await alert({ type: 'REFRESH_REUSE', familyId: result.familyId, employeeId: result.employeeId })
      }
      return fail(res, 401, 'SESSION_EXPIRED')
    }
    sendEnvelopeOrJson(res, {
      accessToken: result.accessToken,
      refreshToken: result.refreshToken,
      sessionId: result.sessionId,
      expiresIn: result.expiresIn,
      signingSecret: result.signingSecret
    }, keyBuf, aadBase)
  })

  app.post(
    '/api/query/submit',
    requireAuth,
    signing.middleware({ resolveSecret: req => store.db.getSessionSecret(req.auth.sid) }),
    limiter.middleware(rateLimits.submitQuery),
    async (req, res) => {
      const ts = req.get('x-timestamp') || ''
      const nonce = req.get('x-nonce') || ''
      const isEncrypted = req.get('x-payload-enc') === 'aes-256-gcm' ||
        Boolean(req.body && typeof req.body.iv === 'string' && typeof req.body.e === 'string')

      let queryInput = req.body || {}
      let sessionKeyBuf = null
      const aadBase = `${req.method}\n${req.originalUrl}\n${ts}\n${nonce}`

      if (isEncrypted) {
        sessionKeyBuf = payloadCrypto.deriveSessionDataKey(req.session.signingSecret, req.auth.sid)
        if (!sessionKeyBuf) return fail(res, 401, 'SESSION_EXPIRED')
        try {
          queryInput = payloadCrypto.decryptJson(sessionKeyBuf, req.body, `REQ\n${aadBase}`)
        } catch {
          return fail(res, 400, 'BAD_ENCRYPTED_PAYLOAD')
        }
      } else if (requireEncrypted) {
        return fail(res, 400, 'ENCRYPTION_REQUIRED')
      }

      const { platform, account } = queryInput || {}
      if (
        typeof platform !== 'string' ||
        !Object.hasOwn(rules, platform) ||
        typeof account !== 'string' ||
        account.length > 32 ||
        checkAccount(platform, account, true)
      ) {
        return fail(res, 400, 'BAD_ACCOUNT')
      }

      const cleanAccount = account.trim()
      const employeeId = req.auth.sub
      const cardCode = req.session?.cardCode || req.auth?.tc || ''

      const consumed = store.db.consumeCardKey(cardCode)
      if (!consumed.ok) {
        return fail(res, 403, consumed.reason)
      }

      try {
        await risk.auditQuery({
          employeeId,
          sessionId: req.auth.sid,
          tokenCode: cardCode,
          platform,
          account: cleanAccount,
          ip: req.clientIp
        })
        if (auditFile) {
          fs.mkdirSync(path.dirname(path.resolve(auditFile)), { recursive: true })
          await appendFile(
            auditFile,
            JSON.stringify({
              at: new Date().toISOString(),
              employee: employeeId,
              sid: req.auth.sid,
              cardCode,
              platform,
              account: cleanAccount,
              remainingUses: consumed.remainingUses,
              ip: req.clientIp
            }) + '\n'
          )
        }
      } catch {
        return fail(res, 500, 'AUDIT_FAILED')
      }

      const anomaly = await risk.checkQueryVolumeAnomaly(employeeId)
      const records = generateReportRecords(platform, cleanAccount)
      const delayMs = process.env.NODE_ENV === 'test'
        ? 10
        : (cleanAccount.toLowerCase().includes('timeout') ? 20000 : (anomaly.anomaly ? 1200 : 500))

      setTimeout(() => {
        const responseData = {
          taskId: crypto.randomUUID(),
          platform,
          account: cleanAccount,
          records,
          remainingUses: consumed.remainingUses
        }
        sendEnvelopeOrJson(res, responseData, sessionKeyBuf, aadBase)
      }, delayMs)
    }
  )

  // ==================== 网页管理后台接口 (/api/admin/*) ====================

  const adminLoginLimits = rateLimits.adminLogin || rateLimits.login
  app.post('/api/admin/login', requireAdminCsrf, limiter.middleware(adminLoginLimits), async (req, res) => {
    const adminPass = getAdminPass()
    if (!adminPass) {
      return fail(res, 503, 'ADMIN_NOT_CONFIGURED')
    }
    const failKey = `adminfail:${req.clientIp}`
    if (await limiter.isLocked(failKey, 'admin_login')) {
      return fail(res, 429, 'RATE_LIMITED')
    }
    const rawPass = req.body?.password
    if (typeof rawPass !== 'string' || !rawPass || rawPass.length > 128 || !safeEqualString(rawPass, adminPass)) {
      const { lockoutSec } = await limiter.recordLoginFailure(failKey, {
        globalScope: 'admin_login',
        globalMaxPerMin: globalAdminFailLimit,
        strict: true
      })
      if (lockoutSec > 0) res.set('Retry-After', String(lockoutSec))
      await alert({ type: 'ADMIN_LOGIN_FAILED', ip: req.clientIp })
      await sleepJitter()
      return fail(res, 401, 'INVALID_ADMIN_PASSWORD')
    }
    await limiter.clearLoginFailures(failKey)

    const ttlSec = 12 * 3600
    const jti = crypto.randomUUID()
    store.set(`admin:sess:${jti}`, { ip: req.clientIp, at: Date.now() }, ttlSec)

    const token = jwt.sign({ role: 'admin', jti }, adminJwtKey, {
      expiresIn: ttlSec,
      algorithm: 'HS256',
      keyid: `${keyId}-admin`
    })
    const isSecure = req.secure || (req.get('x-forwarded-proto') || '').includes('https')
    res.setHeader(
      'Set-Cookie',
      `admin_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${ttlSec}${isSecure ? '; Secure' : ''}`
    )
    res.json({ ok: true, token, expiresIn: ttlSec })
  })

  app.post('/api/admin/logout', requireAdminCsrf, (req, res) => {
    const rawToken = extractAdminToken(req)
    if (rawToken) {
      try {
        const payload = jwt.verify(rawToken, adminJwtKey, { algorithms: ['HS256'] })
        if (payload?.jti) store.del(`admin:sess:${payload.jti}`)
      } catch {}
    }
    res.setHeader('Set-Cookie', 'admin_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0')
    res.json({ ok: true })
  })

  app.get('/api/admin/me', requireAdmin, (_, res) => {
    res.json({ ok: true, role: 'admin' })
  })

  app.get('/api/admin/cards', requireAdmin, (req, res) => {
    const status = String(req.query.status || '').toUpperCase().slice(0, 16)
    const search = String(req.query.search || '').slice(0, 64)
    const data = store.db.listCardKeys({ status, search })
    res.json(data)
  })

  app.post('/api/admin/cards/generate', requireAdminCsrf, requireAdmin, (req, res) => {
    const count = Math.min(200, Math.max(1, Math.floor(Number(req.body?.count) || 10)))
    const maxUses = Math.min(10000, Math.max(1, Math.floor(Number(req.body?.maxUses) || 5)))
    const days = Math.min(3650, Math.max(0, Number(req.body?.days ?? 30)))
    const prefix = String(req.body?.prefix || 'CK').trim().slice(0, 8) || 'CK'
    const created = store.db.createCardKeys({ count, maxUses, days, prefix })
    res.status(201).json({ ok: true, count: created.length, items: created })
  })

  app.patch('/api/admin/cards/:id', requireAdminCsrf, requireAdmin, (req, res) => {
    const status = String(req.body?.status || '').toUpperCase()
    if (!['ACTIVE', 'DISABLED'].includes(status)) {
      return fail(res, 400, 'INVALID_STATUS')
    }
    const updated = store.db.updateCardKeyStatus(req.params.id, status)
    if (!updated) return fail(res, 404, 'CARD_NOT_FOUND')
    res.json({ ok: true, item: updated })
  })

  app.delete('/api/admin/cards/:id', requireAdminCsrf, requireAdmin, (req, res) => {
    const deleted = store.db.deleteCardKey(req.params.id)
    if (!deleted) return fail(res, 404, 'CARD_NOT_FOUND')
    res.json({ ok: true })
  })

  app.use('/api', (_, res) => fail(res, 404, 'NOT_FOUND'))

  // ==================== 独立网页后台页面 (/admin，带动态 CSP Nonce) ====================
  app.get(['/admin', '/admin/{*splat}'], (req, res) => {
    res.setHeader('Cache-Control', 'no-store')
    if (!fs.existsSync(ADMIN_HTML)) {
      return res.status(404).send('Admin UI not found')
    }
    const cspNonce = crypto.randomBytes(16).toString('base64')
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'self'; script-src 'self' 'nonce-${cspNonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'`
    )
    const html = fs.readFileSync(ADMIN_HTML, 'utf8').replace('__CSP_NONCE__', cspNonce)
    res.type('html').send(html)
  })

  // ==================== 生产静态资源托管与 SPA 回退 ====================
  if (fs.existsSync(DIST_DIR)) {
    app.use(express.static(DIST_DIR, { maxAge: '1h', index: false }))
    app.get('/{*splat}', (req, res, next) => {
      if (req.path.startsWith('/api') || req.path.startsWith('/admin')) return next()
      res.sendFile(path.join(DIST_DIR, 'index.html'))
    })
  }

  // 4. 安全兜底全局错误处理中间件（禁止向客户端暴露堆栈或系统路径）
  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err)
    if (err?.type === 'entity.too.large') {
      return fail(res, 413, 'PAYLOAD_TOO_LARGE')
    }
    if (err instanceof SyntaxError || err?.type === 'entity.parse.failed') {
      return fail(res, 400, 'INVALID_JSON')
    }
    return fail(res, 500, 'INTERNAL_ERROR')
  })

  return app
}

export const app = createApp()
