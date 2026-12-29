// 只读会话与多密钥无感轮换：
// - 会话记录 sess:${sid} 签发后只读不改，吊销即删除，并发刷新无法“复活”已吊销会话。
// - 每个访问令牌由密钥环实时派生独立 AES-256 密钥，会话加密密钥永不落库。
// - 刷新令牌一次性原子核销 (setNx rtused:${h})，旧令牌复用即吊销整条会话；支持 validateSubject 实时复核业务凭证状态。
import crypto from 'node:crypto'

const sha = s => crypto.createHash('sha256').update(String(s)).digest('base64url')
const random = () => crypto.randomBytes(32).toString('base64url')

// "k2:<至少32字符>,k1:<...>"（或 { k2: '...', k1: '...' }），首个为当前签发密钥
export function makeKeyring(spec) {
  const entries = spec && typeof spec === 'object'
    ? Object.entries(spec).map(([k, v]) => [String(k).trim(), String(v || '').trim()])
    : String(spec).split(',').map(pair => {
        const i = pair.indexOf(':')
        return [pair.slice(0, i).trim(), i < 1 ? '' : pair.slice(i + 1).trim()]
      })
  const keys = new Map(entries.map(([kid, secret]) => {
    if (!kid || !/^[\w-]+$/.test(kid) || secret.length < 32) throw new Error('KEYRING_INVALID')
    return [kid, secret]
  }))
  const active = keys.keys().next().value
  if (!active) throw new Error('KEYRING_INVALID')
  return {
    active,
    listKids: () => [...keys.keys()],
    mac: (kid, text) => (keys.has(kid) ? crypto.createHmac('sha256', keys.get(kid)).update(text).digest('base64url') : '')
  }
}

export function makeSessions({ store, keyring, accessTtl = 600, refreshTtl = 7 * 86400, validateSubject = null }) {
  const keyOf = (kid, sid, tokenHash) => keyring.mac(kid, `session\n${sid}\n${tokenHash}`)
  const revoke = sid => store.del(`sess:${sid}`)

  async function grant(sid) {
    const accessToken = random(), refreshToken = random(), h = sha(accessToken), kid = keyring.active
    await Promise.all([
      store.set(`at:${h}`, { sid, kid }, accessTtl),
      store.set(`rt:${sha(refreshToken)}`, { sid, kid }, refreshTtl)
    ])
    return { accessToken, refreshToken, sessionKey: keyOf(kid, sid, h), expiresIn: accessTtl }
  }

  async function issue(sub, meta = null) {
    const sid = crypto.randomUUID()
    await store.set(`sess:${sid}`, meta ? { sub, meta } : { sub }, refreshTtl)
    return grant(sid)
  }

  async function authenticate(accessToken) {
    const h = sha(accessToken || '')
    const t = await store.get(`at:${h}`)
    const s = t && (await store.get(`sess:${t.sid}`))
    const key = s && keyOf(t.kid, t.sid, h)
    return key ? { sid: t.sid, sub: s.sub, meta: s.meta || null, key: Buffer.from(key, 'base64url') } : null
  }

  async function refresh(refreshToken) {
    const h = sha(refreshToken || '')
    const t = await store.get(`rt:${h}`)
    if (!t) return null
    if (!(await store.setNx(`rtused:${h}`, 1, refreshTtl))) {
      await revoke(t.sid)
      return null
    }
    const s = await store.get(`sess:${t.sid}`)
    if (!s || !keyring.mac(t.kid, 'probe')) return null
    if (typeof validateSubject === 'function' && !(await validateSubject(s.sub, s))) {
      await revoke(t.sid)
      return null
    }
    return grant(t.sid)
  }

  async function requireSession(req, res, next) {
    try {
      const authHeader = req.get?.('authorization') || req.headers?.['authorization'] || ''
      const auth = await authenticate(String(authHeader).replace(/^Bearer /, ''))
      if (!auth) return res.status(401).json({ error: 'SESSION_EXPIRED' })
      req.auth = { sid: auth.sid, sub: auth.sub, meta: auth.meta }
      req.sessionKey = auth.key
      next()
    } catch (err) { next(err) }
  }

  return { issue, authenticate, refresh, revoke, requireSession }
}
