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

function safePasswordEqual(input, expected) {
  if (!expected) return false
  const h1 = crypto.createHash('sha256').update(String(input || '')).digest()
  const h2 = crypto.createHash('sha256').update(String(expected)).digest()
  return crypto.timingSafeEqual(h1, h2)
}

export function createApp({ store = defaultStore, signingKey, kid, adminPassword, customLimits } = {}) {
  const key = signingKey || process.env.SIGN_SECRET || process.env.JWT_KEY || crypto.randomBytes(32).toString('hex')
  const keyId = kid || process.env.JWT_KID || 'v1'
  const maxSessions = Number(process.env.MAX_SESSIONS) || 3
  const rateLimits = customLimits || limits
  const auditFile = process.env.AUDIT_FILE || path.join(__dirname, 'data', 'audit.log')
  const getAdminPass = () => adminPassword ?? process.env.ADMIN_PASSWORD ?? ''

  const alert = e => console.warn('[ALERT]', JSON.stringify(e))
  const fail = (res, status, error, extra = {}) => res.status(status).json({ error, ...extra })

  const tokens = makeTokenService({ db: store.db, signingKey: key, kid: keyId })
  const signing = makeRequestSigning({ redis: store.redis })
  const limiter = makeRateLimiter({ redis: store.redis })
  const risk = makeRiskControl({ redis: store.redis, db: store.db, alert })

  const app = express()
  if (process.env.TRUST_PROXY === 'true' || process.env.TRUST_PROXY === '1') {
    app.set('trust proxy', 1)
  }

  app.use(express.json({
    limit: '16kb',
    verify: (req, _, buf) => {
      req.rawBody = buf.toString('utf8')
    }
  }))

  // 基础安全响应头
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('X-Frame-Options', 'DENY')
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin')
    next()
  })

  function requireAuth(req, res, next) {
    const authHeader = req.get('authorization') || ''
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : ''
    const { ok, payload, session, reason } = tokens.verifyAccessToken(token)
    if (!ok) return fail(res, 401, reason || 'SESSION_EXPIRED')
    req.auth = payload
    req.session = session
    next()
  }

  function requireAdmin(req, res, next) {
    const authHeader = req.get('authorization') || ''
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : ''
    const cookies = parseCookies(req.get('cookie'))
    const rawToken = bearer || cookies.admin_session || ''
    if (!rawToken) return fail(res, 401, 'ADMIN_UNAUTHORIZED')
    try {
      const payload = jwt.verify(rawToken, key, { algorithms: ['HS256'] })
      if (payload?.role !== 'admin') return fail(res, 401, 'ADMIN_UNAUTHORIZED')
      req.admin = payload
      next()
    } catch {
      return fail(res, 401, 'ADMIN_UNAUTHORIZED')
    }
  }

  // 健康检查
  app.get('/api/health', (_, res) => {
    res.json({ ok: true, env: process.env.NODE_ENV || 'development', time: Date.now() })
  })

  // ==================== 业务鉴权与查询接口 ====================

  // 卡密登录/换取临时会话: 限流 -> 失败锁定检查 -> SQLite card_keys 校验 -> 并发会话控制 -> 签发短效令牌 + 会话签名密钥
  app.post('/api/auth/login', limiter.middleware({ perIp: rateLimits.login.perIp }), async (req, res) => {
    const ipFailKey = `loginfail:${req.ip}`
    if (await limiter.isLocked(ipFailKey)) {
      return fail(res, 429, 'RATE_LIMITED')
    }

    const authCode = String(req.body?.authCode || '').trim()
    const lookup = store.db.findEmployeeByAuthCode(authCode)
    if (!lookup.ok) {
      if (lookup.reason === 'TOKEN_EXHAUSTED' || lookup.reason === 'TOKEN_DISABLED' || lookup.reason === 'TOKEN_EXPIRED') {
        return fail(res, 403, lookup.reason)
      }
      const { lockoutSec } = await limiter.recordLoginFailure(ipFailKey)
      if (lockoutSec > 0) res.set('Retry-After', String(lockoutSec))
      return fail(res, 401, 'INVALID_CREDENTIALS')
    }

    await limiter.clearLoginFailures(ipFailKey)

    const { employee, card } = lookup
    const issued = tokens.issueTokens(employee.id, 'query', {
      ip: req.ip,
      userAgent: req.get('user-agent') || '',
      tokenCode: card.code
    })

    const revoked = store.db.enforceSessionLimit(employee.id, maxSessions)
    if (revoked > 0) {
      await alert({ type: 'SESSION_LIMIT', employeeId: employee.id, revoked })
    }
    await risk.checkImpossibleTravel(employee.id, { ip: req.ip, geo: req.geo })

    res.json({
      accessToken: issued.accessToken,
      refreshToken: issued.refreshToken,
      expiresIn: issued.expiresIn,
      signingSecret: issued.signingSecret,
      remainingUses: Math.max(0, card.max_uses - card.used_count)
    })
  })

  // 刷新令牌: 限流 -> 一次性轮换 -> 复用则吊销整个家族
  app.post('/api/auth/refresh', limiter.middleware({ perIp: rateLimits.refresh.perIp }), async (req, res) => {
    const refreshToken = String(req.body?.refreshToken || '')
    const result = await tokens.rotateRefreshToken(refreshToken, {
      ip: req.ip,
      userAgent: req.get('user-agent') || ''
    })
    if (!result.ok) {
      if (result.reason === 'REUSE_DETECTED') {
        await alert({ type: 'REFRESH_REUSE', familyId: result.familyId, employeeId: result.employeeId })
      }
      return fail(res, 401, 'SESSION_EXPIRED')
    }
    res.json({
      accessToken: result.accessToken,
      refreshToken: result.refreshToken,
      expiresIn: result.expiresIn,
      signingSecret: result.signingSecret
    })
  })

  // 业务查询接口: 鉴权 -> 签名校验(防重放) -> 三层限流 -> 账号格式校验 -> 事务原子核销 -> 风控与审计 -> 多平台动态记录
  app.post(
    '/api/query/submit',
    requireAuth,
    signing.middleware({ resolveSecret: req => store.db.getSessionSecret(req.auth.sid) }),
    limiter.middleware(rateLimits.submitQuery),
    async (req, res) => {
      const { platform, account } = req.body || {}
      if (!Object.hasOwn(rules, platform) || typeof account !== 'string' || checkAccount(platform, account, true)) {
        return fail(res, 400, 'BAD_ACCOUNT')
      }

      const cleanAccount = account.trim()
      const employeeId = req.auth.sub
      const cardCode = req.session?.cardCode || req.auth?.tc || ''

      // 原子事务扣减卡密可用次数
      const consumed = store.db.consumeCardKey(cardCode)
      if (!consumed.ok) {
        return fail(res, 403, consumed.reason)
      }

      // 审计落库 + 可选审计文件
      try {
        await risk.auditQuery({
          employeeId,
          sessionId: req.auth.sid,
          tokenCode: cardCode,
          platform,
          account: cleanAccount,
          ip: req.ip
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
              ip: req.ip
            }) + '\n'
          )
        }
      } catch {
        return fail(res, 500, 'AUDIT_FAILED')
      }

      const anomaly = await risk.checkQueryVolumeAnomaly(employeeId)
      res.set('X-Remaining-Uses', String(consumed.remainingUses))

      const records = generateReportRecords(platform, cleanAccount)
      const delayMs = process.env.NODE_ENV === 'test'
        ? 10
        : (cleanAccount.toLowerCase().includes('timeout') ? 20000 : (anomaly.anomaly ? 1200 : 500))

      setTimeout(() => {
        res.json({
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

  app.post('/api/admin/login', limiter.middleware({ perIp: rateLimits.login.perIp }), async (req, res) => {
    const adminPass = getAdminPass()
    if (!adminPass) {
      return fail(res, 503, 'ADMIN_NOT_CONFIGURED')
    }
    const failKey = `adminfail:${req.ip}`
    if (await limiter.isLocked(failKey)) {
      return fail(res, 429, 'RATE_LIMITED')
    }
    const password = String(req.body?.password || '')
    if (!safePasswordEqual(password, adminPass)) {
      const { lockoutSec } = await limiter.recordLoginFailure(failKey)
      if (lockoutSec > 0) res.set('Retry-After', String(lockoutSec))
      return fail(res, 401, 'INVALID_ADMIN_PASSWORD')
    }
    await limiter.clearLoginFailures(failKey)

    const ttlSec = 12 * 3600
    const token = jwt.sign({ role: 'admin', jti: crypto.randomUUID() }, key, {
      expiresIn: ttlSec,
      algorithm: 'HS256',
      keyid: keyId
    })
    const isSecure = req.secure || req.get('x-forwarded-proto') === 'https'
    res.setHeader(
      'Set-Cookie',
      `admin_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${ttlSec}${isSecure ? '; Secure' : ''}`
    )
    res.json({ ok: true, token, expiresIn: ttlSec })
  })

  app.post('/api/admin/logout', (_, res) => {
    res.setHeader('Set-Cookie', 'admin_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0')
    res.json({ ok: true })
  })

  app.get('/api/admin/me', requireAdmin, (_, res) => {
    res.json({ ok: true, role: 'admin' })
  })

  app.get('/api/admin/cards', requireAdmin, (req, res) => {
    const status = String(req.query.status || '').toUpperCase()
    const search = String(req.query.search || '')
    const data = store.db.listCardKeys({ status, search })
    res.json(data)
  })

  app.post('/api/admin/cards/generate', requireAdmin, (req, res) => {
    const count = Math.min(200, Math.max(1, Math.floor(Number(req.body?.count) || 10)))
    const maxUses = Math.min(10000, Math.max(1, Math.floor(Number(req.body?.maxUses) || 5)))
    const days = Math.min(3650, Math.max(0, Number(req.body?.days ?? 30)))
    const prefix = String(req.body?.prefix || 'CK').trim() || 'CK'
    const created = store.db.createCardKeys({ count, maxUses, days, prefix })
    res.status(201).json({ ok: true, count: created.length, items: created })
  })

  app.patch('/api/admin/cards/:id', requireAdmin, (req, res) => {
    const status = String(req.body?.status || '').toUpperCase()
    if (!['ACTIVE', 'DISABLED'].includes(status)) {
      return fail(res, 400, 'INVALID_STATUS')
    }
    const updated = store.db.updateCardKeyStatus(req.params.id, status)
    if (!updated) return fail(res, 404, 'CARD_NOT_FOUND')
    res.json({ ok: true, item: updated })
  })

  app.delete('/api/admin/cards/:id', requireAdmin, (req, res) => {
    const deleted = store.db.deleteCardKey(req.params.id)
    if (!deleted) return fail(res, 404, 'CARD_NOT_FOUND')
    res.json({ ok: true })
  })

  // API 404 兜底（避免返回 HTML）
  app.use('/api', (_, res) => fail(res, 404, 'NOT_FOUND'))

  // ==================== 独立网页后台页面 (/admin) ====================
  app.get(['/admin', '/admin/{*splat}'], (req, res) => {
    res.setHeader('Cache-Control', 'no-store')
    if (fs.existsSync(ADMIN_HTML)) {
      return res.sendFile(ADMIN_HTML)
    }
    res.status(404).send('Admin UI not found')
  })

  // ==================== 生产静态资源托管与 SPA 回退 ====================
  if (fs.existsSync(DIST_DIR)) {
    app.use(express.static(DIST_DIR, { maxAge: '1h', index: false }))
    app.get('/{*splat}', (req, res, next) => {
      if (req.path.startsWith('/api') || req.path.startsWith('/admin')) return next()
      res.sendFile(path.join(DIST_DIR, 'index.html'))
    })
  }

  return app
}

export const app = createApp()
