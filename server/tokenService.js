// 令牌签发、校验、原子轮换与吊销（零敏感凭证写入 JWT 明文段）
import jwt from 'jsonwebtoken'
import crypto from 'node:crypto'

const ACCESS_TTL = Number(process.env.ACCESS_TTL_SEC) || 10 * 60          // access token 默认 10 分钟
const REFRESH_TTL = Number(process.env.REFRESH_TTL_SEC) || 7 * 24 * 3600  // refresh token 默认 7 天（一次性原子轮换）

export function makeTokenService({ db, signingKey, kid = 'v1' }) {
  function issueTokens(employeeId, scope = 'query', meta = {}) {
    const sessionId = crypto.randomUUID()
    const familyId = meta.familyId || sessionId
    const signingSecret = meta.signingSecret || crypto.randomBytes(32).toString('base64url')
    const tokenCode = meta.tokenCode || ''
    // JWT Payload 仅携带会话标识，不写入原始卡密，防止 HTTP Authorization 头 Base64 解码泄露卡密
    const accessToken = jwt.sign(
      { sub: employeeId, scope, sid: sessionId, fid: familyId },
      signingKey,
      { expiresIn: ACCESS_TTL, algorithm: 'HS256', keyid: kid }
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
    return { accessToken, refreshToken, expiresIn: ACCESS_TTL, signingSecret, sessionId, familyId }
  }

  function verifyAccessToken(token) {
    if (!token) return { ok: false, reason: 'SESSION_EXPIRED' }
    try {
      const payload = jwt.verify(token, signingKey, { algorithms: ['HS256'] })
      const active = db.getActiveSession(payload.sid)
      if (!active) return { ok: false, reason: 'SESSION_EXPIRED' }
      return { ok: true, payload, session: active }
    } catch (e) {
      return { ok: false, reason: 'SESSION_EXPIRED', detail: e.name }
    }
  }

  // 一次性原子轮换：仅首个请求可将 revoked 从 0 更新为 1；并发重放或关联卡密已失效时立即吊销会话家族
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
  function revokeFamily(familyId) { return db.revokeFamily(familyId) }
  function revokeAllForEmployee(employeeId) { return db.revokeAllForEmployee(employeeId) }

  return { issueTokens, verifyAccessToken, rotateRefreshToken, revokeSession, revokeFamily, revokeAllForEmployee }
}

function hash(token) { return crypto.createHash('sha256').update(token).digest('hex') }
