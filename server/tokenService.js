// 令牌签发、多密钥环平滑轮换 (kid Keyring Rotation)、实时会话密钥派生（永不落库）与会话家族吊销
// - 新令牌始终使用 activeKid (首个最新密钥) 签发；验签时严格按白名单查找 JWT Header 中的 kid。
// - 会话 AES-256-GCM 密钥 (sessionKey) 由密钥环 HMAC(ring[kid], "session\n" + sid + "\n" + sha256(accessToken)) 实时派生，数据库零会话密钥存储。
import jwt from 'jsonwebtoken'
import crypto from 'node:crypto'

const ACCESS_TTL = Number(process.env.ACCESS_TTL_SEC) || 10 * 60
const REFRESH_TTL = Number(process.env.REFRESH_TTL_SEC) || 7 * 24 * 3600

export function deriveHkdfHex(secret, contextInfo) {
  return Buffer.from(
    crypto.hkdfSync('sha256', Buffer.from(String(secret), 'utf8'), Buffer.alloc(0), Buffer.from(contextInfo, 'utf8'), 32)
  ).toString('hex')
}

const shaB64u = s => crypto.createHash('sha256').update(String(s)).digest('base64url')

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

  const deriveSessionKey = (kidName, sessionId, accessToken) =>
    crypto.createHmac('sha256', ring.keys[kidName]).update(`session\n${sessionId}\n${shaB64u(accessToken)}`).digest('base64url')

  function issueTokens(employeeId, scope = 'query', meta = {}) {
    const sessionId = crypto.randomUUID()
    const familyId = meta.familyId || sessionId
    const tokenCode = meta.tokenCode || ''
    const accessToken = jwt.sign(
      { sub: employeeId, scope, sid: sessionId, fid: familyId },
      ring.keys[ring.activeKid],
      { expiresIn: ACCESS_TTL, algorithm: 'HS256', keyid: ring.activeKid }
    )
    const sessionKey = deriveSessionKey(ring.activeKid, sessionId, accessToken)
    const refreshToken = crypto.randomBytes(32).toString('base64url')
    const refreshHash = hash(refreshToken)
    db.insertRefreshSession({
      sessionId,
      familyId,
      employeeId,
      tokenCode,
      scope,
      refreshHash,
      signingSecret: 'derived',
      createdAt: Date.now(),
      expiresAt: Date.now() + REFRESH_TTL * 1000,
      ip: meta.ip || '',
      userAgent: meta.userAgent || ''
    })
    return {
      accessToken,
      refreshToken,
      expiresIn: ACCESS_TTL,
      sessionKey,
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
    const sessionKeyB64 = deriveSessionKey(verified.kid, verified.payload.sid, token)
    return {
      ok: true,
      payload: verified.payload,
      session: active,
      kid: verified.kid,
      sessionKey: Buffer.from(sessionKeyB64, 'base64url')
    }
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
      tokenCode: session.cardCode || session.tokenCode
    })
    return { ok: true, ...issued }
  }

  return {
    ring,
    issueTokens,
    verifyAccessToken,
    rotateRefreshToken,
    revokeSession: sessionId => db.revokeSession(sessionId),
    revokeFamily: familyId => db.revokeFamily(familyId),
    revokeAllForEmployee: employeeId => db.revokeAllForEmployee(employeeId)
  }
}

function hash(token) { return crypto.createHash('sha256').update(token).digest('hex') }
