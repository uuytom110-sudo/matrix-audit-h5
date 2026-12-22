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
  // 密钥加密学隔离：即便未单独配置 ADMIN_SIGN_SECRET，也通过 HKDF 派生出互不相通的用户密钥与管理员密钥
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

  const alert = e => console.warn('[ALERT]', JSON.stringify(e))
  const fail = (res, status, error, extra = {}) => res.status(status).json({ error, ...extra })

  const tokens = makeTokenService({ db: store.db, signingKey: userJwtKey, kid: keyId })
  const signing = makeRequestSigning({ redis: store.redis })
  const limiter = makeRateLimiter({ redis: store.redis, resolveIp: req => req.clientIp || req.ip || 'unknown' })
  const risk = makeRiskControl({ redis: store.redis, db: store.db, alert })
  const payloadCrypto = makePayloadCrypto({ store })

  const app = express()
  const trustHops = Number(process.env.TRUST_PROXY_HOPS)
  if (Number.isInteger(trustHops) && trustHops >= 1) {
    app.set('trust proxy', trustHops)
  } else if (process.env.TRUST_PROXY === 'true' || process.env.TRUST_PROXY === '1') {
    // 默认适配 Cloudflare Worker -> 容器网关 -> Express 两跳代理
    app.set('trust proxy', 2)
  }

  // 1. 源站防直连绕过与可信客户端 IP 解析
  app.use((req, res, next) => {
    const expectedOriginSecret = getOriginSecret()
    const gotOriginSecret = req.get('x-origin-secret') || ''
    const originVerified = expectedOriginSecret ? safeEqualString(gotOriginSecret, expectedOriginSecret) : false

    // 若配置了 ORIGIN_SECRET，除容器内部健康检查 /api/health 外，拒绝所有未经过边缘 Worker 的源站直连请求
    if (expectedOriginSecret && req.path !== '/api/health' && !originVerified) {
      return fail(res, 403, 'ORIGIN_FORBIDDEN')
    }

    // 仅在边缘密文头校验通过时优先信任边缘透传的真实客户端 IP，防止客户端伪造 X-Forwarded-For 绕过限流/锁定
    const edgeIp = originVerified ? sanitizeIp(req.get('x-client-ip') || req.get('cf-connecting-ip')) : ''
    req.clientIp = edgeIp || sanitizeIp(req.ip) || 'unknown'
    next()
  })

  app.use(express.json({
    limit: '16kb',
    verify: (req, _, buf) => {
      req.rawBody = buf.toString('utf8')
    }
  }))

  // 2. 全量防御性响应头 (HSTS / CSP / Frame / MIME / Permissions / COOP / CORP)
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

    // 业务与后台 API 禁止任何中间缓存
    if (req.path.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate')
      res.setHeader('Pragma', 'no-cache')
    } else if (!req.path.startsWith('/admin')) {
      // 前端 H5 严格 CSP（生产构建无内联脚本）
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
    const { ok, payload, session, reason } = tokens.verifyAccessToken(token)
    if (!ok) return fail(res, 401, reason || 'SESSION_EXPIRED')
    req.auth = payload
    req.session = session
    next()
  }

  // 后台 CSRF 防护：强制要求自定义头 X-Admin-Action: 1（跨站表单无法伪造，且服务端未开 CORS）
  // 同时结合浏览器不可伪造的 Sec-Fetch-Site 头，兼容 Cloudflare Worker -> SnapDeploy 双层反向代理改写 Host 的场景
  function requireAdminCsrf(req, res, next) {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next()
    if (req.get('x-admin-action') !== '1') {
      return fail(res, 403, 'CSRF_BLOCKED')
    }
    const secFetchSite = (req.get('sec-fetch-site') || '').toLowerCase()
    if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
      return fail(res, 403, 'CSRF_BLOCKED')
    }
    // 若无 Sec-Fetch-Site 但携带了 Origin，则校验 Origin 是否属于当前 Host / X-Edge-Host / ALLOWED_ORIGINS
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
    if (!rawToken) return fail(res, 401, 'ADMIN_UNAUTHORIZED')
    try {
      const payload = jwt.verify(rawToken, adminJwtKey, { algorithms: ['HS256'] })
      if (payload?.role !== 'admin' || !payload?.jti) {
        return fail(res, 401, 'ADMIN_UNAUTHORIZED')
      }
      // 校验服务端有状态会话（登出后立即失效）
      if (!store.get(`admin:sess:${payload.jti}`)) {
        return fail(res, 401, 'ADMIN_UNAUTHORIZED')
      }
      req.admin = payload
      next()
    } catch {
      return fail(res, 401, 'ADMIN_UNAUTHORIZED')
    }
  }

  // 解析握手加密信封（用于 /api/auth/login 与 /api/auth/refresh）
  function unwrapHandshakeBody(req, res) {
    const hid = (req.get('x-envelope-id') || '').trim()
    const isEncrypted = Boolean(hid && req.body && typeof req.body.iv === 'string' && typeof req.body.e === 'string')
    if (!isEncrypted) {
      if (requireEncrypted) {
        fail(res, 400, 'ENCRYPTION_REQUIRED')
        return null
      }
      return { data: req.body || {}, keyBuf: null, aadBase: '' }
    }
    const keyBuf = payloadCrypto.getHandshakeKey(hid)
    if (!keyBuf) {
      fail(res, 401, 'HANDSHAKE_EXPIRED')
      return null
    }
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

  // 健康检查
  app.get('/api/health', (_, res) => {
    res.json({ ok: true, env: process.env.NODE_ENV || 'development', time: Date.now() })
  })

  // ==================== 防抓包 ECDH 密钥协商接口 ====================
  app.post('/api/auth/handshake', limiter.middleware({ perIp: rateLimits.handshake.perIp }), (req, res) => {
    const result = payloadCrypto.createHandshake(req.body?.pub)
    if (!result.ok) return fail(res, 400, result.reason)
    res.json({ hid: result.hid, srvPub: result.srvPub, expiresIn: result.expiresIn })
  })

  // ==================== 业务鉴权与查询接口 ====================

  // 卡密登录/换取临时会话（全程 AES-256-GCM 密文传输，抓包不可见卡密与 signingSecret）
  app.post('/api/auth/login', limiter.middleware({ perIp: rateLimits.login.perIp }), async (req, res) => {
    const ipFailKey = `loginfail:${req.clientIp}`
    if (await limiter.isLocked(ipFailKey)) {
      return fail(res, 429, 'RATE_LIMITED')
    }

    const unwrapped = unwrapHandshakeBody(req, res)
    if (!unwrapped) return
    const { data: bodyData, keyBuf, aadBase } = unwrapped

    const authCode = String(bodyData?.authCode || '').trim()
    const lookup = store.db.findEmployeeByAuthCode(authCode)
    if (!lookup.ok) {
      // 无论卡密不存在、耗尽或禁用，均计入 IP 失败退避，防止利用 403 不锁定来批量枚举有效卡密
      const { lockoutSec } = await limiter.recordLoginFailure(ipFailKey)
      if (lockoutSec > 0) res.set('Retry-After', String(lockoutSec))
      if (lookup.reason === 'TOKEN_EXHAUSTED' || lookup.reason === 'TOKEN_DISABLED' || lookup.reason === 'TOKEN_EXPIRED') {
        return fail(res, 403, lookup.reason)
      }
      return fail(res, 401, 'INVALID_CREDENTIALS')
    }

    await limiter.clearLoginFailures(ipFailKey)

    const { employee, card } = lookup
    const issued = tokens.issueTokens(employee.id, 'query', {
      ip: req.clientIp,
      userAgent: req.get('user-agent') || '',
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

  // 刷新令牌（支持 ECDH 信封加密，复用即吊销整条家族）
  app.post('/api/auth/refresh', limiter.middleware({ perIp: rateLimits.refresh.perIp }), async (req, res) => {
    const unwrapped = unwrapHandshakeBody(req, res)
    if (!unwrapped) return
    const { data: bodyData, keyBuf, aadBase } = unwrapped

    const refreshToken = String(bodyData?.refreshToken || '')
    const result = await tokens.rotateRefreshToken(refreshToken, {
      ip: req.clientIp,
      userAgent: req.get('user-agent') || ''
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

  // 业务查询接口: 鉴权 -> HMAC签名+Nonce防重放(签在密文包上) -> 三层限流 -> AES-256-GCM 解密 -> 事务扣次 -> 审计 -> 密文返回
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

  app.post('/api/admin/login', requireAdminCsrf, limiter.middleware({ perIp: rateLimits.login.perIp }), async (req, res) => {
    const adminPass = getAdminPass()
    if (!adminPass) {
      return fail(res, 503, 'ADMIN_NOT_CONFIGURED')
    }
    const failKey = `adminfail:${req.clientIp}`
    if (await limiter.isLocked(failKey)) {
      return fail(res, 429, 'RATE_LIMITED')
    }
    const password = String(req.body?.password || '')
    if (!safeEqualString(password, adminPass)) {
      const { lockoutSec } = await limiter.recordLoginFailure(failKey)
      if (lockoutSec > 0) res.set('Retry-After', String(lockoutSec))
      return fail(res, 401, 'INVALID_ADMIN_PASSWORD')
    }
    await limiter.clearLoginFailures(failKey)

    const ttlSec = 12 * 3600
    const jti = crypto.randomUUID()
    // 写入服务端有状态会话（支持服务端即时吊销）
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
    const status = String(req.query.status || '').toUpperCase()
    const search = String(req.query.search || '')
    const data = store.db.listCardKeys({ status, search })
    res.json(data)
  })

  app.post('/api/admin/cards/generate', requireAdminCsrf, requireAdmin, (req, res) => {
    const count = Math.min(200, Math.max(1, Math.floor(Number(req.body?.count) || 10)))
    const maxUses = Math.min(10000, Math.max(1, Math.floor(Number(req.body?.maxUses) || 5)))
    const days = Math.min(3650, Math.max(0, Number(req.body?.days ?? 30)))
    const prefix = String(req.body?.prefix || 'CK').trim() || 'CK'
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

  // API 404 兜底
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

  return app
}

export const app = createApp()
