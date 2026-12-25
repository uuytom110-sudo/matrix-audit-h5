import express from 'express'
import crypto from 'node:crypto'
import jwt from 'jsonwebtoken'
import fs from 'node:fs'
import path from 'node:path'
import { appendFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { defaultStore } from './store.js'
import { makeTokenService } from './tokenService.js'
import { limits } from './rateLimiter.js'
import { makeRiskControl } from './riskControl.js'
import { generateReportRecords } from './mockEngine.js'
import { rules, checkAccount } from '../src/rules.js'
import { hashUaFingerprint } from './payloadCrypto.js'
import {
  createWebDefenseKit,
  safeEqualString,
  classifyHoneypotCredential,
  progressiveJitter
} from '../defense-template/server/defenseKit.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT_DIR = path.resolve(__dirname, '..')
const DIST_DIR = path.join(ROOT_DIR, 'dist')
const ADMIN_HTML = path.join(__dirname, 'admin', 'index.html')

const FRONTEND_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"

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

function deriveSubKey(baseSecret, contextInfo) {
  return Buffer.from(
    crypto.hkdfSync('sha256', Buffer.from(String(baseSecret), 'utf8'), Buffer.alloc(0), Buffer.from(contextInfo, 'utf8'), 32)
  ).toString('hex')
}

export function createApp({
  store = defaultStore,
  signingKey,
  adminSigningKey,
  kid,
  adminPassword,
  originSecret,
  requireOriginSecret,
  enforceEncrypted,
  customLimits
} = {}) {
  const baseSecret = signingKey || process.env.SIGN_SECRET || process.env.JWT_KEY || crypto.randomBytes(32).toString('hex')
  const userJwtKey = deriveSubKey(baseSecret, 'matrix-user-jwt-v1')
  const adminJwtKey = adminSigningKey || (process.env.ADMIN_SIGN_SECRET
    ? deriveSubKey(process.env.ADMIN_SIGN_SECRET, 'matrix-admin-jwt-v1')
    : deriveSubKey(baseSecret, 'matrix-admin-jwt-v1'))
  const outputSeedKey = deriveSubKey(process.env.OUTPUT_SEED_SECRET || baseSecret, 'matrix-output-seed-v1')
  const parsedAnchor = process.env.OUTPUT_ANCHOR_ISO ? Date.parse(process.env.OUTPUT_ANCHOR_ISO) : NaN
  const outputAnchorMs = Number.isFinite(parsedAnchor) ? parsedAnchor : undefined

  const keyId = kid || process.env.JWT_KID || 'v1'
  const maxSessions = Number(process.env.MAX_SESSIONS) || 3
  const rateLimits = customLimits || limits
  const auditFile = process.env.AUDIT_FILE || path.join(__dirname, 'data', 'audit.log')
  if (auditFile) {
    fs.mkdirSync(path.dirname(path.resolve(auditFile)), { recursive: true })
  }

  const getAdminPass = () => adminPassword ?? process.env.ADMIN_PASSWORD ?? ''
  const getOriginSecret = () => originSecret ?? process.env.ORIGIN_SECRET ?? ''
  const getRequireOrigin = () =>
    requireOriginSecret ?? (process.env.REQUIRE_ORIGIN_SECRET === 'true')
  const requireEncrypted = enforceEncrypted ?? (process.env.ENFORCE_ENCRYPTED_PAYLOAD !== 'false')
  const basePowBits = process.env.POW_BITS !== undefined ? Number(process.env.POW_BITS) : 16
  const globalAdminFailLimit = Number(process.env.GLOBAL_ADMIN_FAIL_PER_MIN) || 12
  const globalLoginFailLimit = Number(process.env.GLOBAL_LOGIN_FAIL_PER_MIN) || 40
  const extraAllowedHosts = (process.env.ALLOWED_HOSTS || '').split(',').map(s => s.trim()).filter(Boolean)

  const alert = e => console.warn('[ALERT]', JSON.stringify(e))
  const fail = (res, status, error, extra = {}) => res.status(status).json({ error, ...extra })

  // 直接复用 defense-template 单源安全核心套件，零重复防御中间件代码
  const defense = createWebDefenseKit({
    store,
    originSecret: getOriginSecret,
    requireOriginSecret: getRequireOrigin,
    powBits: basePowBits,
    enforceEncrypted: requireEncrypted,
    defaultCsp: FRONTEND_CSP,
    healthPaths: ['/api/health']
  })
  const { limiter } = defense

  const tokens = makeTokenService({ db: store.db, signingKey: userJwtKey, kid: keyId })
  const risk = makeRiskControl({ redis: store.redis, db: store.db, alert })

  const app = express()
  app.disable('x-powered-by')

  const trustHops = Number(process.env.TRUST_PROXY_HOPS)
  if (Number.isInteger(trustHops) && trustHops >= 1) {
    app.set('trust proxy', trustHops)
  } else if (process.env.TRUST_PROXY === 'true' || process.env.TRUST_PROXY === '1') {
    app.set('trust proxy', 1)
  }

  app.use(defense.originGuard)
  app.use('/api', defense.apiWriteGuard)
  app.use(express.json({
    limit: '16kb',
    strict: true,
    verify: (req, _, buf) => {
      req.rawBody = buf.toString('utf8')
    }
  }))
  app.use(defense.securityHeaders)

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

  const requireAdminCsrf = defense.requireCsrf('x-admin-action', { allowedHosts: extraAllowedHosts })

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
      const savedSess = payload?.role === 'admin' && payload?.jti ? store.get(`admin:sess:${payload.jti}`) : null
      if (!savedSess) {
        return fail(res, 401, 'ADMIN_UNAUTHORIZED')
      }
      if (savedSess.ua && hashUaFingerprint(req.get('user-agent') || '') !== savedSess.ua) {
        return fail(res, 401, 'ADMIN_UNAUTHORIZED')
      }
      req.admin = payload
      next()
    } catch {
      return fail(res, 401, 'ADMIN_UNAUTHORIZED')
    }
  }

  app.get('/api/health', (_, res) => {
    res.json({ ok: true, env: process.env.NODE_ENV || 'development', time: Date.now() })
  })

  // ==================== ECDH 一次性密钥协商 + 四维自适应 SHA-256 PoW 接口 ====================
  app.post(
    '/api/auth/handshake',
    limiter.middleware(rateLimits.handshake),
    defense.createHandshakeHandler({ ipFailKeyPrefix: 'loginfail:', globalScope: 'user_login' })
  )

  // ==================== 业务鉴权与查询接口 ====================
  app.post('/api/auth/login', limiter.middleware(rateLimits.login), async (req, res) => {
    const ipFailKey = `loginfail:${req.clientIp}`
    if (await limiter.isLocked(ipFailKey, 'user_login', req.clientIp)) {
      return fail(res, 429, 'RATE_LIMITED')
    }

    const unwrapped = defense.unwrapHandshakeBody(req, res)
    if (!unwrapped) return
    const { data: bodyData, keyBuf, aadBase } = unwrapped

    const rawCode = bodyData?.authCode
    if (typeof rawCode !== 'string' || !rawCode.trim() || rawCode.length > 64) {
      const { fails, lockoutSec, lockedNow } = await limiter.recordLoginFailure(ipFailKey, {
        ip: req.clientIp,
        globalScope: 'user_login',
        globalMaxPerMin: globalLoginFailLimit
      })
      if (lockoutSec > 0) res.set('Retry-After', String(lockoutSec))
      await progressiveJitter(fails)
      if (lockedNow) return fail(res, 429, 'RATE_LIMITED', { retryAfter: lockoutSec || 60 })
      return fail(res, 401, 'INVALID_CREDENTIALS')
    }

    const authCode = rawCode.trim()
    const lookup = store.db.findEmployeeByAuthCode(authCode)
    if (!lookup.ok) {
      // 分级蜜罐金丝雀诱捕：注入载荷/全0扫描码封 30 分钟并联动子网；DEMO-2026 等常见演示词仅短封单 IP 5 分钟，防止连坐共用 Wi-Fi 子网
      const trap = classifyHoneypotCredential(authCode)
      if (trap.matched) {
        const { lockoutSec } = await limiter.tripHoneypot(ipFailKey, {
          ip: req.clientIp,
          globalScope: 'user_login',
          banSec: trap.banSec,
          affectSubnet: trap.affectSubnet
        })
        res.set('Retry-After', String(lockoutSec))
        await alert({ type: 'HONEYPOT_TRIPPED', kind: trap.kind, ip: req.clientIp, sample: authCode.slice(0, 24) })
        await progressiveJitter(3)
        return fail(res, 429, 'RATE_LIMITED', { retryAfter: lockoutSec })
      }

      const { fails, lockoutSec, lockedNow } = await limiter.recordLoginFailure(ipFailKey, {
        ip: req.clientIp,
        globalScope: 'user_login',
        globalMaxPerMin: globalLoginFailLimit
      })
      if (lockoutSec > 0) res.set('Retry-After', String(lockoutSec))
      await progressiveJitter(fails)
      if (lockedNow) {
        return fail(res, 429, 'RATE_LIMITED', { retryAfter: lockoutSec || 60 })
      }
      // 零侧信道保护：仅首次单点输入向真实用户提示已耗尽/已过期；第 2 次及以上连续试探统一抹平为 401 防枚举
      if (fails <= 1 && (lookup.reason === 'TOKEN_EXHAUSTED' || lookup.reason === 'TOKEN_DISABLED' || lookup.reason === 'TOKEN_EXPIRED')) {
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

    defense.sendEnvelopeOrJson(res, {
      accessToken: issued.accessToken,
      refreshToken: issued.refreshToken,
      sessionId: issued.sessionId,
      expiresIn: issued.expiresIn,
      signingSecret: issued.signingSecret,
      remainingUses: Math.max(0, card.max_uses - card.used_count)
    }, keyBuf, aadBase)
  })

  app.post('/api/auth/refresh', limiter.middleware(rateLimits.refresh), defense.withHandshakeEnvelope(async (req, res) => {
    const refreshToken = typeof req.plainBody?.refreshToken === 'string' ? req.plainBody.refreshToken.slice(0, 256) : ''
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
    res.sendEnvelope({
      accessToken: result.accessToken,
      refreshToken: result.refreshToken,
      sessionId: result.sessionId,
      expiresIn: result.expiresIn,
      signingSecret: result.signingSecret
    })
  }))

  app.post(
    '/api/query/submit',
    requireAuth,
    ...defense.protectBusinessRoute({
      resolveSecret: req => store.db.getSessionSecret(req.auth.sid),
      resolveSessionId: req => req.auth.sid,
      rateLimit: rateLimits.submitQuery
    }),
    async (req, res) => {
      const { platform, account } = req.plainBody || {}
      if (
        typeof platform !== 'string' ||
        !Object.hasOwn(rules, platform) ||
        typeof account !== 'string' ||
        account.length > 32 ||
        checkAccount(platform, account, true)
      ) {
        return fail(res, 400, 'BAD_ACCOUNT')
      }

      const rawClean = account.trim()
      const cleanAccount = rules[platform]?.lower ? rawClean.toLowerCase() : rawClean
      const employeeId = req.auth.sub
      const cardCode = req.session?.cardCode || ''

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
            }) + '\n',
            { mode: 0o600 }
          )
        }
      } catch {
        return fail(res, 500, 'AUDIT_FAILED')
      }

      const anomaly = await risk.checkQueryVolumeAnomaly(employeeId)
      const seedHex = crypto
        .createHmac('sha256', outputSeedKey)
        .update(`${platform}:${cleanAccount.toLowerCase()}`)
        .digest('hex')
      const records = generateReportRecords(platform, cleanAccount, {
        seedHex,
        anchorMs: outputAnchorMs
      })
      const delayMs = process.env.NODE_ENV === 'test'
        ? 10
        : (anomaly.anomaly ? 1200 : 500)

      setTimeout(() => {
        if (res.writableEnded || res.destroyed) return
        res.sendEnvelope({
          taskId: crypto.randomUUID(),
          platform,
          account: cleanAccount,
          records,
          remainingUses: consumed.remainingUses
        })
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
    if (await limiter.isLocked(failKey, 'admin_login', req.clientIp)) {
      return fail(res, 429, 'RATE_LIMITED')
    }
    const rawPass = req.body?.password
    if (typeof rawPass !== 'string' || !rawPass || rawPass.length > 128 || !safeEqualString(rawPass, adminPass)) {
      const { fails, lockoutSec, lockedNow } = await limiter.recordLoginFailure(failKey, {
        ip: req.clientIp,
        globalScope: 'admin_login',
        globalMaxPerMin: globalAdminFailLimit,
        strict: true
      })
      if (lockoutSec > 0) res.set('Retry-After', String(lockoutSec))
      await alert({ type: 'ADMIN_LOGIN_FAILED', ip: req.clientIp })
      await progressiveJitter(fails)
      if (lockedNow) return fail(res, 429, 'RATE_LIMITED', { retryAfter: lockoutSec || 180 })
      return fail(res, 401, 'INVALID_ADMIN_PASSWORD')
    }
    await limiter.clearLoginFailures(failKey)

    const ttlSec = 12 * 3600
    const jti = crypto.randomUUID()
    store.set(
      `admin:sess:${jti}`,
      { ip: req.clientIp, ua: hashUaFingerprint(req.get('user-agent') || ''), at: Date.now() },
      ttlSec
    )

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
    // 严格通过 HttpOnly Cookie 下发管理员令牌，不在 JSON 响应体中回传明文 token
    res.json({ ok: true, expiresIn: ttlSec })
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
    res.json(store.db.listCardKeys({ status, search }))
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
    app.use(express.static(DIST_DIR, { maxAge: '1h', index: false, dotfiles: 'deny' }))
    app.get('/{*splat}', (req, res, next) => {
      if (req.path.startsWith('/api') || req.path.startsWith('/admin')) return next()
      res.sendFile(path.join(DIST_DIR, 'index.html'))
    })
  }

  app.use(defense.safeErrorHandler)

  return app
}

export const app = createApp()
