// 令牌签发、多密钥环平滑轮换 (kid Keyring Rotation)、一次性原子轮换与会话家族吊销 (P2)
// 支持通过 SIGN_SECRETS="v2:new_secret,v1:old_secret" 或 keyRing 对象配置多版本密钥：
// - 新令牌始终使用 activeKid (首个最新密钥) 签发；
// - 验签时严格按白名单查找 JWT Header 中的 kid，实现零停机平滑轮换与旧密钥即时退役。
import jwt from 'jsonwebtoken'
import crypto from 'node:crypto'

const ACCESS_TTL = Number(process.env.ACCESS_TTL_SEC) || 10 * 60
const REFRESH_TTL = Number(process.env.REFRESH_TTL_SEC) || 7 * 24 * 3600

export function deriveHkdfHex(secret, contextInfo) {
  return Buffer.from(
    crypto.hkdfSync('sha256', Buffer.from(String(secret), 'utf8'), Buffer.alloc(0), Buffer.from(contextInfo, 'utf8'), 32)
  ).toString('hex')
}

export function buildJwtKeyRing({
  primarySecret,
  primaryKid = 'v1',
  rawKeyRing = '',
  keyRing = null,
  contextInfo = 'jwt-keyring-v1'
}) {
  const keys = Object.create(null)
  let activeKid = ''

  if (keyRing && typeof keyRing === 'object') {
    for (const [k, sec] of Object.entries(keyRing)) {
      const cleanKid = String(k || '').trim()
      if (!cleanKid || !sec) continue
      keys[cleanKid] = deriveHkdfHex(sec, `${contextInfo}:${cleanKid}`)
      if (!activeKid) activeKid = cleanKid
    }
  }

  if (typeof rawKeyRing === 'string' && rawKeyRing.trim()) {
    for (const entry of rawKeyRing.split(',')) {
      const idx = entry.indexOf(':')
      if (idx <= 0) continue
      const k = entry.slice(0, idx).trim()
      const sec = entry.slice(idx + 1).trim()
      if (!k || !sec) continue
      keys[k] = deriveHkdfHex(sec, `${contextInfo}:${k}`)
      if (!activeKid) activeKid = k
    }
  }

  if (primarySecret) {
    const k = String(primaryKid || 'v1').trim() || 'v1'
    if (!Object.hasOwn(keys, k)) {
      // 保持单密钥场景确定性兼容
      keys[k] = /^[0-9a-f]{64}$/i.test(primarySecret)
        ? primarySecret
        : deriveHkdfHex(primarySecret, `${contextInfo}:${k}`)
    }
    if (!activeKid) activeKid = k
  }

  return { activeKid, keys }
}

export function verifyJwtWithKeyRing(token, ring) {
  if (!token || typeof token !== 'string' || token.length > 1024) {
    return { ok: false, reason: 'INVALID_TOKEN' }
  }
  const decoded = jwt.decode(token, { complete: true })
  const headerKid = decoded?.header?.kid
  if (!headerKid || typeof headerKid !== 'string' || !Object.hasOwn(ring.keys, headerKid)) {
    return { ok: false, reason: 'UNKNOWN_KID' }
  }
  try {
    const payload = jwt.verify(token, ring.keys[headerKid], { algorithms: ['HS256'] })
    return { ok: true, payload, kid: headerKid }
  } catch (e) {
    return { ok: false, reason: 'SESSION_EXPIRED', detail: e.name }
  }
}

export function makeTokenService({
  db,
  signingKey,
  kid = 'v1',
  keyRing = null,
  rawKeyRing = process.env.SIGN_SECRETS || ''
}) {
  const ring = buildJwtKeyRing({
    primarySecret: signingKey,
    primaryKid: kid,
    keyRing,
    rawKeyRing,
    contextInfo: 'matrix-user-jwt-v1'
  })

  function issueTokens(employeeId, scope = 'query', meta = {}) {
    const sessionId = crypto.randomUUID()
    const familyId = meta.familyId || sessionId
    const signingSecret = meta.signingSecret || crypto.randomBytes(32).toString('base64url')
    const tokenCode = meta.tokenCode || ''
    const accessToken = jwt.sign(
      { sub: employeeId, scope, sid: sessionId, fid: familyId },
      ring.keys[ring.activeKid],
      { expiresIn: ACCESS_TTL, algorithm: 'HS256', keyid: ring.activeKid }
    )
    const refreshToken = crypto.randomBytes(32).toString('base64url')
    const refreshHash = hash(refreshToken)
    db.insertRefreshSession({
      sessionId,
      familyId,
      employeeId,
      tokenCode,
      scope,
      refreshHash,
      signingSecret,
      createdAt: Date.now(),
      expiresAt: Date.now() + REFRESH_TTL * 1000,
      ip: meta.ip || '',
      userAgent: meta.userAgent || ''
    })
    return {
      accessToken,
      refreshToken,
      expiresIn: ACCESS_TTL,
      signingSecret,
      sessionId,
      familyId,
      kid: ring.activeKid
    }
  }

  function verifyAccessToken(token) {
    const verified = verifyJwtWithKeyRing(token, ring)
    if (!verified.ok) {
      return { ok: false, reason: 'SESSION_EXPIRED', detail: verified.detail || verified.reason }
    }
    const active = db.getActiveSession(verified.payload.sid)
    if (!active) return { ok: false, reason: 'SESSION_EXPIRED' }
    return { ok: true, payload: verified.payload, session: active, kid: verified.kid }
  }

  async function rotateRefreshToken(oldRefreshToken, meta = {}) {
    if (!oldRefreshToken || typeof oldRefreshToken !== 'string') {
      return { ok: false, reason: 'SESSION_EXPIRED' }
    }
    const oldHash = hash(oldRefreshToken)
    const session = await db.findByRefreshHash(oldHash)
    if (!session) return { ok: false, reason: 'SESSION_EXPIRED' }
    if (session.revoked || session.expiresAt <= Date.now()) {
      await db.revokeFamily(session.familyId)
      return { ok: false, reason: 'REUSE_DETECTED', familyId: session.familyId, employeeId: session.employeeId }
    }

    const revokedChanges = await db.revokeSession(session.sessionId)
    if (revokedChanges !== 1) {
      await db.revokeFamily(session.familyId)
      return { ok: false, reason: 'REUSE_DETECTED', familyId: session.familyId, employeeId: session.employeeId }
    }

    if (typeof db.validateCardKey === 'function' && session.cardCode) {
      const cardCheck = db.validateCardKey(session.cardCode)
      if (!cardCheck.ok) {
        await db.revokeFamily(session.familyId)
        return { ok: false, reason: cardCheck.reason || 'SESSION_EXPIRED' }
      }
    }

    const issued = issueTokens(session.employeeId, session.scope, {
      ...meta,
      familyId: session.familyId,
      tokenCode: session.cardCode || session.tokenCode,
      signingSecret: session.signingSecret
    })
    return { ok: true, ...issued }
  }

  function revokeSession(sessionId) { return db.revokeSession(sessionId) }
  function revokeFamily(familyId) { return db.revokeFamily(sessionId) }
  function revokeAllForEmployee(employeeId) { return db.revokeAllForEmployee(employeeId) }

  return {
    ring,
    issueTokens,
    verifyAccessToken,
    rotateRefreshToken,
    revokeSession,
    revokeFamily: familyId => db.revokeFamily(familyId),
    revokeAllForEmployee
  }
}

function hash(token) { return crypto.createHash('sha256').update(token).digest('hex') }
