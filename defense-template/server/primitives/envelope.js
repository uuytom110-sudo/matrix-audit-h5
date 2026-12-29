// 唯一的密码学通道：AES-256-GCM 同时负责保密与认证（纯 AEAD，零冗余 HMAC 叠加）。
// 请求 AAD 绑定 REQ + 方法 + 规范化路径 + stamp；响应 AAD 绑定 RES + 请求 AAD + 请求 IV（防响应互换）。
import crypto from 'node:crypto'
import { ipKey, canonicalUrlPath } from './net.js'

const INFO = 'matrix-envelope-hs-v1'
const sha256 = data => crypto.createHash('sha256').update(data).digest()
export const uaTag = ua => sha256(String(ua || '').slice(0, 256)).toString('hex').slice(0, 16)

export function hasLeadingZeroBits(buf, bits) {
  for (let i = 0; bits > 0; i++, bits -= 8) {
    if (bits >= 8 ? buf[i] !== 0 : buf[i] >>> (8 - bits) !== 0) return false
  }
  return true
}

export const verifyPow = (salt, hid, nonce, bits) =>
  !bits || (typeof nonce === 'string' && nonce.length > 0 && nonce.length <= 32 && hasLeadingZeroBits(sha256(`${salt}:${hid}:${nonce}`), bits))

export function openChannel(key, req, stamp) {
  const { iv, e } = req.body || {}
  if (!key || typeof iv !== 'string' || typeof e !== 'string' || iv.length > 32 || e.length > 32768) return null
  const keyBuf = Buffer.isBuffer(key) ? key : Buffer.from(String(key), 'base64url')
  if (keyBuf.length !== 32) return null
  const nonce = Buffer.from(iv, 'base64url'), box = Buffer.from(e, 'base64url')
  if (nonce.length !== 12 || box.length < 17) return null
  const aad = `${String(req.method || 'POST').toUpperCase()}\n${canonicalUrlPath(req.originalUrl || req.url)}\n${stamp}`
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', keyBuf, nonce)
    d.setAAD(Buffer.from(`REQ\n${aad}`))
    d.setAuthTag(box.subarray(-16))
    const data = JSON.parse(Buffer.concat([d.update(box.subarray(0, -16)), d.final()]))
    const id = nonce.toString('base64url')
    return {
      iv: id,
      data,
      seal(payload) {
        const out = crypto.randomBytes(12)
        const c = crypto.createCipheriv('aes-256-gcm', keyBuf, out)
        c.setAAD(Buffer.from(`RES\n${aad}\n${id}`))
        const body = Buffer.concat([c.update(JSON.stringify(payload)), c.final(), c.getAuthTag()])
        return { iv: out.toString('base64url'), e: body.toString('base64url') }
      }
    }
  } catch {
    return null
  }
}

export function makeHandshake({ store, maxPending, ttl = 60 }) {
  const quota = ip => `hsq:${ipKey(ip)}`

  async function create(pubB64, { ip, ua, bits }) {
    const pub = Buffer.from(typeof pubB64 === 'string' && pubB64.length <= 128 ? pubB64 : '', 'base64url')
    if (pub.length !== 65 || pub[0] !== 4) return { status: 400, error: 'BAD_HANDSHAKE' }
    // 先校验椭圆曲线公钥合法性，非法点零存储 RTT 直接拒绝，绝不污染配额
    let srvPub, shared
    try {
      const ecdh = crypto.createECDH('prime256v1')
      srvPub = ecdh.generateKeys()
      shared = ecdh.computeSecret(pub)
    } catch {
      return { status: 400, error: 'BAD_HANDSHAKE' }
    }
    const hid = crypto.randomUUID()
    if (maxPending > 0 && !(await store.admit(quota(ip), hid, maxPending, ttl))) {
      return { status: 429, error: 'HANDSHAKE_FLOOD', retryAfter: 30 }
    }
    const key = crypto.hkdfSync('sha256', shared, sha256(Buffer.concat([pub, srvPub])), INFO + hid, 32)
    const powSalt = crypto.randomBytes(16).toString('hex')
    await store.set(`hs:${hid}`, { key: Buffer.from(key).toString('base64url'), ip, ua: uaTag(ua), powSalt, bits }, ttl)
    return { hid, srvPub: srvPub.toString('base64url'), powSalt, powBits: bits, expiresIn: ttl }
  }

  async function consume(hid, { ip, ua, pow }) {
    const hs = hid && hid.length <= 64 ? await store.take(`hs:${hid}`) : null
    if (hs) await store.release(quota(hs.ip), hid)
    if (!hs || hs.ip !== ip || hs.ua !== uaTag(ua)) return { status: 401, error: 'HANDSHAKE_EXPIRED' }
    if (!verifyPow(hs.powSalt, hid, pow, hs.bits)) return { status: 403, error: 'POW_INVALID' }
    return { key: Buffer.from(hs.key, 'base64url') }
  }

  return { create, consume }
}
