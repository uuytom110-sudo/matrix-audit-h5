import express from 'express'
import crypto from 'node:crypto'
import jwt from 'jsonwebtoken'
import fs from 'node:fs'
import path from 'node:path'
import { appendFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { defaultStore } from './store.js'
import {
  makeTokenService,
  buildJwtKeyRing,
  verifyJwtWithKeyRing,
  deriveHkdfHex
} from './tokenService.js'
import { makeRiskControl } from './riskControl.js'
import { generateReportRecords } from './mockEngine.js'
import { rules, checkAccount } from '../src/rules.js'
import { createRedisDefenseStore } from '../defense-template/server/store.js'
import {
  createWebDefenseKit,
  limits as baseLimits,
  ipKey,
  uaTag,
  safeEqualString,
  classifyHoneypotCredential,
  progressiveJitter,
  sanitizePlainText,
  buildStrictNonceCsp
} from '../defense-template/server/defenseKit.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT_DIR = path.resolve(__dirname, '..')
const DIST_DIR = path.join(ROOT_DIR, 'dist')
const ADMIN_HTML = path.join(__dirname, 'admin', 'index.html')

const FRONTEND_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; worker-src 'none'; frame-src 'none'; manifest-src 'self'; media-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"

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

function buildAppRateLimits() {
  const r = (envVal, fallback, windowSec = 60) => ({ limit: Number(envVal) || fallback, windowSec })
  return {
    handshake: {
      perIp: r(process.env.RATE_HANDSHAKE_PER_IP, baseLimits.handshake.perIp.limit),
      perSubnet: r(process.env.RATE_HANDSHAKE_PER_SUBNET, baseLimits.handshake.perSubnet.limit),
      global: r(process.env.RATE_HANDSHAKE_GLOBAL, baseLimits.handshake.global.limit)
    },
    login: {
      perIp: r(process.env.RATE_LOGIN_PER_IP, baseLimits.login.perIp.limit),
      perSubnet: r(process.env.RATE_LOGIN_PER_SUBNET, baseLimits.login.perSubnet.limit),
      perAccount: baseLimits.login.perAccount,
      global: r(process.env.RATE_LOGIN_GLOBAL, baseLimits.login.global.limit)
    },
    adminLogin: {
      perIp: r(process.env.RATE_ADMIN_LOGIN_PER_IP, baseLimits.adminLogin.perIp.limit),
      perSubnet: r(process.env.RATE_ADMIN_LOGIN_PER_SUBNET, baseLimits.adminLogin.perSubnet.limit),
      global: r(process.env.RATE_ADMIN_LOGIN_GLOBAL, baseLimits.adminLogin.global.limit)
    },
    refresh: {
      perIp: r(process.env.RATE_REFRESH_PER_IP, baseLimits.refresh.perIp.limit),
      global: r(process.env.RATE_REFRESH_GLOBAL, baseLimits.refresh.global.limit)
    },
    submitQuery: {
      perIp: r(process.env.RATE_QUERY_PER_IP, baseLimits.submitQuery.perIp.limit),
      perSubnet: r(process.env.RATE_QUERY_PER_SUBNET, baseLimits.submitQuery.perSubnet.limit),
      perAccount: r(process.env.RATE_QUERY_PER_ACCT, baseLimits.submitQuery.perAccount.limit),
      perRoute: r(process.env.RATE_QUERY_PER_ROUTE, baseLimits.submitQuery.perRoute.limit),
      global: r(process.env.RATE_QUERY_GLOBAL, baseLimits.submitQuery.global.limit)
    }
  }
}

export function createApp({
  store = defaultStore,
  stateStore = null,
  redisUrl = process.env.REDIS_URL || '',
  signingKey,
  userKeyRing,
  adminSigningKey,
  adminKeyRing,
  kid,
  adminPassword,
  originSecret,
  requireOriginSecret,
  trustedProxies = null,
  customLimits
} = {}) {
  const baseSecret = signingKey || process.env.SIGN_SECRET || process.env.JWT_KEY || crypto.randomBytes(32).toString('hex')
  const keyId = kid || process.env.JWT_KID || 'v1'

  const userJwtPrimary = deriveHkdfHex(baseSecret, 'matrix-user-jwt-v1')
  const adminBaseSecret = adminSigningKey || process.env.ADMIN_SIGN_SECRET || baseSecret
  const adminRing = buildJwtKeyRing({
    primarySecret: deriveHkdfHex(adminBaseSecret, 'matrix-admin-jwt-v1'),
    primaryKid: `${keyId}-admin`,
    keyRing: adminKeyRing,
    rawKeyRing: process.env.ADMIN_SIGN_SECRETS || '',
    contextInfo: 'matrix-admin-jwt-v1'
  })
  const defenseKeyring = process.env.SESSION_KEYS || adminRing.keys
  const outputSeedKey = deriveHkdfHex(process.env.OUTPUT_SEED_SECRET || baseSecret, 'matrix-output-seed-v1')
  const parsedAnchor = process.env.OUTPUT_ANCHOR_ISO ? Date.parse(process.env.OUTPUT_ANCHOR_ISO) : NaN
  const outputAnchorMs = Number.isFinite(parsedAnchor) ? parsedAnchor : undefined

  const maxSessions = Number(process.env.MAX_SESSIONS) || 3
  const adminIdleTtlSec = Number(process.env.ADMIN_IDLE_TTL_SEC) || 7200
  const rateLimits = customLimits || buildAppRateLimits()
  const auditFile = process.env.AUDIT_FILE || path.join(__dirname, 'data', 'audit.log')
  if (auditFile) {
    fs.mkdirSync(path.dirname(path.resolve(auditFile)), { recursive: true })
  }

  const getAdminPass = () => adminPassword ?? process.env.ADMIN_PASSWORD ?? ''
  const getOriginSecret = () => originSecret ?? process.env.ORIGIN_SECRET ?? ''
  const getRequireOrigin = () => {
    if (requireOriginSecret !== undefined) return Boolean(requireOriginSecret)
    if (process.env.REQUIRE_ORIGIN_SECRET === 'false') return false
    return process.env.REQUIRE_ORIGIN_SECRET === 'true' || process.env.NODE_ENV === 'production'
  }

  const basePowBits = process.env.POW_BITS !== undefined ? Number(process.env.POW_BITS) : 16
  const globalAdminFailLimit = Number(process.env.GLOBAL_ADMIN_FAIL_PER_MIN) || 12
  const globalLoginFailLimit = Number(process.env.GLOBAL_LOGIN_FAIL_PER_MIN) || 40
  const extraAllowedHosts = (process.env.ALLOWED_HOSTS || '').split(',').map(s => s.trim()).filter(Boolean)
  const envProxies = (process.env.TRUSTED_PROXIES || '').split(',').map(s => s.trim()).filter(Boolean)
  const effectiveTrustedProxies = trustedProxies ?? (envProxies.length ? envProxies : null)

  if (getRequireOrigin() && !getOriginSecret()) {
    console.warn('[SECURITY] Production fail-closed active: ORIGIN_SECRET is not set; non-health requests will return 403 ORIGIN_FORBIDDEN.')
  }

  const alert = e => console.warn('[ALERT]', JSON.stringify(e))
  const fail = (res, status, error, extra = {}) => res.status(status).json({ error, ...extra })

  const sharedStateStore = stateStore || (redisUrl ? createRedisDefenseStore(redisUrl) : store)

  const defense = createWebDefenseKit({
    store: sharedStateStore,
    originSecret: getOriginSecret,
    keyring: defenseKeyring,
    requireEdge: getRequireOrigin,
    trustedProxies: effectiveTrustedProxies,
    powBits: basePowBits,
    csp: FRONTEND_CSP,
    rateLimits,
    healthPaths: ['/api/health'],
    deferEdgeCheck: true
  })
  const { limiter } = defense

  const tokens = makeTokenService({
    db: store.db,
    signingKey: userJwtPrimary,
    kid: keyId,
    keyRing: userKeyRing,
    rawKeyRing: process.env.SIGN_SECRETS || ''
  })
  const risk = makeRiskControl({ store: sharedStateStore, db: store.db, alert })

  const app = express()
  app.disable('x-powered-by')
  app.use(defense.securityHeaders)
  app.use(defense.originGuard)
  app.use('/api', defense.apiWriteGuard)
  app.use(express.json({ limit: '32kb', strict: true }))

  function requireAuth(req, res, next) {
    const authHeader = req.get('authorization') || ''
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : ''
    if (!token || token.length > 1024) return fail(res, 401, 'SESSION_EXPIRED')
    const { ok, payload, session, sessionKey, reason } = tokens.verifyAccessToken(token)
    if (!ok) return fail(res, 401, reason || 'SESSION_EXPIRED')
    req.auth = payload
    req.session = session
    req.sessionKey = sessionKey
    next()
  }

  function extractAdminToken(req) {
    const authHeader = req.get('authorization') || ''
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : ''
    const cookies = parseCookies(req.get('cookie'))
    return bearer || cookies.admin_session || ''
  }

  function decodeVerifiedAdminJwt(req) {
    const rawToken = extractAdminToken(req)
    if (!rawToken) return null
    const verified = verifyJwtWithKeyRing(rawToken, adminRing)
    if (!verified.ok || verified.payload?.role !== 'admin' || !verified.payload?.jti) return null
    return verified.payload
  }

  function resolveAdminCsrfBindings(req) {
    const bindings = []
    const adminPayload = decodeVerifiedAdminJwt(req)
    if (adminPayload?.jti) {
      bindings.push(`sess:${adminPayload.jti}`)
    }
    if (req.path === '/api/admin/login') {
      const cookies = parseCookies(req.get('cookie'))
      const seed = cookies.admin_csrf_seed || ''
      if (/^[0-9a-f]{32}$/i.test(seed)) {
        bindings.push(`pre:${seed}`)
      }
    }
    return bindings
  }

  const requireAdminCsrf = defense.requireCsrf('x-admin-action', {
    allowedHosts: extraAllowedHosts,
    resolveBindings: resolveAdminCsrfBindings
  })

  async function getAdminEpoch() {
    return Number(await sharedStateStore.get('admin:epoch')) || 0
  }

  async function requireAdmin(req, res, next) {
    const payload = decodeVerifiedAdminJwt(req)
    if (!payload) return fail(res, 401, 'ADMIN_UNAUTHORIZED')
    try {
      const [savedSess, currentEpoch] = await Promise.all([
        sharedStateStore.get(`admin:sess:${payload.jti}`),
        getAdminEpoch()
      ])
      if (!savedSess) return fail(res, 401, 'ADMIN_UNAUTHORIZED')
      if ((Number(savedSess.epoch) || 0) < currentEpoch) {
        await sharedStateStore.del(`admin:sess:${payload.jti}`)
        return fail(res, 401, 'ADMIN_UNAUTHORIZED')
      }
      if (savedSess.ua && uaTag(req.get('user-agent') || '') !== savedSess.ua) {
        return fail(res, 401, 'ADMIN_UNAUTHORIZED')
      }
      const now = Date.now()
      if (savedSess.lastActiveAt && now - savedSess.lastActiveAt > adminIdleTtlSec * 1000) {
        await sharedStateStore.del(`admin:sess:${payload.jti}`)
        return fail(res, 401, 'ADMIN_UNAUTHORIZED')
      }
      const remSec = Math.max(60, (payload.exp || Math.floor(now / 1000) + 3600) - Math.floor(now / 1000))
      if (!savedSess.lastActiveAt || now - savedSess.lastActiveAt > 30000) {
        await sharedStateStore.set(`admin:sess:${payload.jti}`, { ...savedSess, lastActiveAt: now }, remSec)
      }
      req.admin = payload
      next()
    } catch {
      return fail(res, 401, 'ADMIN_UNAUTHORIZED')
    }
  }

  function ensurePreauthSeedCookie(req, res) {
    const cookies = parseCookies(req.get('cookie'))
    let seed = cookies.admin_csrf_seed || ''
    if (!/^[0-9a-f]{32}$/i.test(seed)) {
      seed = crypto.randomBytes(16).toString('hex')
    }
    const isSecure = req.secure || (req.edgeAuthenticated && (req.get('x-forwarded-proto') || '').toLowerCase() === 'https')
    res.append(
      'Set-Cookie',
      `admin_csrf_seed=${seed}; HttpOnly; SameSite=Strict; Path=/; Max-Age=7200${isSecure ? '; Secure' : ''}`
    )
    return seed
  }

  app.get('/api/health', (_, res) => {
    res.json({ ok: true, env: process.env.NODE_ENV || 'development', time: Date.now() })
  })

  // ==================== ECDH 一次性密钥协商 + 四维自适应 SHA-256 PoW 接口 ====================
  app.post(
    '/api/auth/handshake',
    limiter.middleware(rateLimits.handshake),
    defense.createHandshakeHandler({ failPrefix: 'loginfail:', scope: 'user_login' })
  )

  // ==================== 业务鉴权与纯 AEAD 查询接口 ====================
  app.post(
    '/api/auth/login',
    limiter.middleware(rateLimits.login),
    defense.withHandshakeEnvelope(async (req, res) => {
      const ipFailKey = `loginfail:${ipKey(req.clientIp)}`
      if (await limiter.isLocked(ipFailKey, req.clientIp, 'user_login')) {
        res.set('Retry-After', '60')
        return fail(res, 429, 'RATE_LIMITED', { retryAfter: 60 })
      }

      const authCode = sanitizePlainText(req.plainBody?.authCode, 80)
      if (!authCode || authCode.length > 64) {
        const { fails, lock } = await limiter.recordFailure(ipFailKey, {
          ip: req.clientIp,
          scope: 'user_login',
          globalMax: globalLoginFailLimit
        })
        if (lock > 0) res.set('Retry-After', String(lock))
        await progressiveJitter(fails)
        if (lock) return fail(res, 429, 'RATE_LIMITED', { retryAfter: lock })
        return fail(res, 401, 'INVALID_CREDENTIALS')
      }

      const lookup = store.db.findEmployeeByAuthCode(authCode)
      if (!lookup.ok) {
        const trap = classifyHoneypotCredential(authCode)
        if (trap.matched) {
          const { lock } = await limiter.ban(ipFailKey, {
            ip: req.clientIp,
            scope: 'user_login',
            sec: trap.banSec,
            subnetWeight: trap.subnetWeight
          })
          res.set('Retry-After', String(lock))
          await alert({ type: 'HONEYPOT_TRIPPED', kind: trap.kind, ip: req.clientIp, sample: authCode.slice(0, 24) })
          await progressiveJitter(3)
          return fail(res, 429, 'RATE_LIMITED', { retryAfter: lock })
        }

        const { fails, lock } = await limiter.recordFailure(ipFailKey, {
          ip: req.clientIp,
          scope: 'user_login',
          globalMax: globalLoginFailLimit
        })
        if (lock > 0) res.set('Retry-After', String(lock))
        await progressiveJitter(fails)
        if (lock) {
          return fail(res, 429, 'RATE_LIMITED', { retryAfter: lock })
        }
        if (fails <= 1 && (lookup.reason === 'TOKEN_EXHAUSTED' || lookup.reason === 'TOKEN_DISABLED' || lookup.reason === 'TOKEN_EXPIRED')) {
          return fail(res, 403, lookup.reason)
        }
        return fail(res, 401, 'INVALID_CREDENTIALS')
      }

      await limiter.clear(ipFailKey)

      const { employee, card } = lookup
      const issued = tokens.issueTokens(employee.id, 'query', {
        ip: req.clientIp,
        userAgent: sanitizePlainText(req.get('user-agent') || '', 256),
        tokenCode: card.code
      })

      const revoked = store.db.enforceSessionLimit(employee.id, maxSessions)
      if (revoked > 0) {
        await alert({ type: 'SESSION_LIMIT', employeeId: employee.id, revoked })
      }
      await risk.checkImpossibleTravel(employee.id, { ip: req.clientIp, geo: req.geo })

      res.sendEnvelope({
        accessToken: issued.accessToken,
        refreshToken: issued.refreshToken,
        sessionId: issued.sessionId,
        expiresIn: issued.expiresIn,
        sessionKey: issued.sessionKey,
        remainingUses: Math.max(0, card.max_uses - card.used_count)
      })
    })
  )

  app.post('/api/auth/refresh', limiter.middleware(rateLimits.refresh), defense.withHandshakeEnvelope(async (req, res) => {
    const refreshToken = sanitizePlainText(req.plainBody?.refreshToken, 256)
    const result = await tokens.rotateRefreshToken(refreshToken, {
      ip: req.clientIp,
      userAgent: sanitizePlainText(req.get('user-agent') || '', 256)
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
      sessionKey: result.sessionKey
    })
  }))

  app.post(
    '/api/auth/logout',
    ...defense.protectBusinessRoute({ session: requireAuth }),
    async (req, res) => {
      tokens.revokeFamily(req.auth.fid || req.auth.sid)
      res.sendEnvelope({ ok: true })
    }
  )

  app.post(
    '/api/query/submit',
    ...defense.protectBusinessRoute({
      session: requireAuth,
      rateLimit: rateLimits.submitQuery
    }),
    async (req, res) => {
      const platform = sanitizePlainText(req.plainBody?.platform, 24)
      const rawAccount = typeof req.plainBody?.account === 'string' ? req.plainBody.account : ''
      const cleanInputAccount = sanitizePlainText(rawAccount, 40)

      if (
        !platform ||
        !Object.hasOwn(rules, platform) ||
        !cleanInputAccount ||
        cleanInputAccount.length !== rawAccount.trim().length ||
        cleanInputAccount.length > 32 ||
        checkAccount(platform, cleanInputAccount, true)
      ) {
        return fail(res, 400, 'BAD_ACCOUNT')
      }

      const cleanAccount = rules[platform]?.lower ? cleanInputAccount.toLowerCase() : cleanInputAccount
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
    const failKey = `adminfail:${ipKey(req.clientIp)}`
    if (await limiter.isLocked(failKey, req.clientIp, 'admin_login')) {
      return fail(res, 429, 'RATE_LIMITED')
    }
    const rawPass = req.body?.password
    if (typeof rawPass !== 'string' || !rawPass || rawPass.length > 128 || !safeEqualString(rawPass, adminPass)) {
      const { fails, lock } = await limiter.recordFailure(failKey, {
        ip: req.clientIp,
        scope: 'admin_login',
        globalMax: globalAdminFailLimit,
        subnetMax: 6,
        tiers: [[5, 900], [3, 180]]
      })
      if (lock > 0) res.set('Retry-After', String(lock))
      await alert({ type: 'ADMIN_LOGIN_FAILED', ip: req.clientIp })
      await progressiveJitter(fails)
      if (lock) return fail(res, 429, 'RATE_LIMITED', { retryAfter: lock })
      return fail(res, 401, 'INVALID_ADMIN_PASSWORD')
    }
    await limiter.clear(failKey)

    const prevPayload = decodeVerifiedAdminJwt(req)
    if (prevPayload?.jti) {
      await sharedStateStore.del(`admin:sess:${prevPayload.jti}`)
    }

    const ttlSec = 12 * 3600
    const jti = crypto.randomUUID()
    const now = Date.now()
    const epoch = await getAdminEpoch()
    await sharedStateStore.set(
      `admin:sess:${jti}`,
      { ip: req.clientIp, ua: uaTag(req.get('user-agent') || ''), at: now, lastActiveAt: now, epoch },
      ttlSec
    )

    const token = jwt.sign({ role: 'admin', jti }, adminRing.keys[adminRing.activeKid], {
      expiresIn: ttlSec,
      algorithm: 'HS256',
      keyid: adminRing.activeKid
    })
    const isSecure = req.secure || (req.edgeAuthenticated && (req.get('x-forwarded-proto') || '').toLowerCase() === 'https')
    res.setHeader(
      'Set-Cookie',
      `admin_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${ttlSec}${isSecure ? '; Secure' : ''}`
    )
    const sessionCsrfToken = defense.issueCsrfToken(`sess:${jti}`)
    res.json({ ok: true, expiresIn: ttlSec, csrfToken: sessionCsrfToken })
  })

  app.post('/api/admin/logout', requireAdminCsrf, async (req, res) => {
    const payload = decodeVerifiedAdminJwt(req)
    if (payload?.jti) {
      await sharedStateStore.del(`admin:sess:${payload.jti}`)
    }
    const seed = ensurePreauthSeedCookie(req, res)
    res.append('Set-Cookie', 'admin_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0')
    res.json({ ok: true, csrfToken: defense.issueCsrfToken(`pre:${seed}`) })
  })

  app.post('/api/admin/sessions/revoke-all', requireAdminCsrf, requireAdmin, async (req, res) => {
    const nextEpoch = (await getAdminEpoch()) + 1
    await sharedStateStore.set('admin:epoch', nextEpoch, 30 * 86400)
    await sharedStateStore.del(`admin:sess:${req.admin.jti}`)
    const seed = ensurePreauthSeedCookie(req, res)
    res.append('Set-Cookie', 'admin_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0')
    await alert({ type: 'ADMIN_REVOKE_ALL', ip: req.clientIp, epoch: nextEpoch })
    res.json({ ok: true, epoch: nextEpoch, csrfToken: defense.issueCsrfToken(`pre:${seed}`) })
  })

  app.get('/api/admin/me', requireAdmin, (req, res) => {
    res.json({
      ok: true,
      role: 'admin',
      csrfToken: defense.issueCsrfToken(`sess:${req.admin.jti}`)
    })
  })

  app.get('/api/admin/cards', requireAdmin, (req, res) => {
    const status = sanitizePlainText(String(req.query.status || ''), 16).toUpperCase()
    const search = sanitizePlainText(String(req.query.search || ''), 64)
    res.json(store.db.listCardKeys({ status, search }))
  })

  app.post('/api/admin/cards/generate', requireAdminCsrf, requireAdmin, (req, res) => {
    const count = Math.min(200, Math.max(1, Math.floor(Number(req.body?.count) || 10)))
    const maxUses = Math.min(10000, Math.max(1, Math.floor(Number(req.body?.maxUses) || 5)))
    const days = Math.min(3650, Math.max(0, Number(req.body?.days ?? 30)))
    const prefix = sanitizePlainText(String(req.body?.prefix || 'CK'), 8) || 'CK'
    const created = store.db.createCardKeys({ count, maxUses, days, prefix })
    res.status(201).json({ ok: true, count: created.length, items: created })
  })

  app.patch('/api/admin/cards/:id', requireAdminCsrf, requireAdmin, (req, res) => {
    const status = sanitizePlainText(String(req.body?.status || ''), 16).toUpperCase()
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

  // ==================== 独立网页后台页面 (/admin，零 unsafe-inline 动态 Nonce CSP + 加密 CSRF 种子) ====================
  app.get(['/admin', '/admin/{*splat}'], (req, res) => {
    res.setHeader('Cache-Control', 'no-store')
    if (!fs.existsSync(ADMIN_HTML)) {
      return res.status(404).send('Admin UI not found')
    }
    const cspNonce = crypto.randomBytes(16).toString('base64')
    const activeAdmin = decodeVerifiedAdminJwt(req)
    let pageCsrfToken = ''
    if (activeAdmin?.jti) {
      pageCsrfToken = defense.issueCsrfToken(`sess:${activeAdmin.jti}`)
    } else {
      const seed = ensurePreauthSeedCookie(req, res)
      pageCsrfToken = defense.issueCsrfToken(`pre:${seed}`)
    }

    const upgradeHttps = req.secure || (req.edgeAuthenticated && (req.get('x-forwarded-proto') || '').toLowerCase() === 'https')
    res.setHeader('Content-Security-Policy', buildStrictNonceCsp(cspNonce, { allowDataImg: true, upgradeHttps }))

    const html = fs.readFileSync(ADMIN_HTML, 'utf8')
      .replaceAll('__CSP_NONCE__', cspNonce)
      .replace('__CSRF_TOKEN__', pageCsrfToken)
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
