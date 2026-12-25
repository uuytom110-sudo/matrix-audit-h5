// 应用层防抓包信封加密 + 一次性原子握手销毁 + 跨实例零竞态配额锁 + 动态难度 SHA-256 PoW
// 环环相扣特性 (P0 + P1)：
// 1. 严格单次握手 (1 hid = 1 request)：基于 store.take() 单步事务/Lua 原子读取即销毁，多线程与多实例并发下仅首个请求成功。
// 2. 零竞态握手并发配额 (store.acquireQuota)：单步原子“检查+递增+设TTL”，彻底消除并发先读后写超发窗口。
// 3. 规范化 IP + UA 指纹强制上下文绑定：自动归一 IPv4/IPv6 表示，严防跨代理转交或置空请求头绕过。
// 4. 同构同步/异步存储自适应：无缝支持进程内 Memory、单机 SQLite 与多实例异步 Redis。
import crypto from 'node:crypto'
import { canonicalizeIp } from './networkTrust.js'

const HANDSHAKE_TTL_SEC = 60
const HKDF_INFO_HANDSHAKE = Buffer.from('matrix-envelope-hs-v1', 'utf8')
const HKDF_INFO_SESSION = Buffer.from('matrix-envelope-sess-v1', 'utf8')

function chain(val, fn) {
  return val && typeof val.then === 'function' ? val.then(fn) : fn(val)
}

export function hasLeadingZeroBits(buf, bits) {
  if (bits <= 0) return true
  const fullBytes = bits >>> 3
  const remBits = bits & 7
  for (let i = 0; i < fullBytes; i++) {
    if (buf[i] !== 0) return false
  }
  if (remBits > 0) {
    const mask = 0xff << (8 - remBits)
    if ((buf[fullBytes] & mask) !== 0) return false
  }
  return true
}

export function verifyPowStamp(powSalt, hid, nonceStr, bits) {
  if (!bits || bits <= 0) return true
  if (typeof nonceStr !== 'string' || !nonceStr || nonceStr.length > 32) return false
  const digest = crypto.createHash('sha256').update(`${powSalt}:${hid}:${nonceStr}`).digest()
  return hasLeadingZeroBits(digest, bits)
}

export function solvePowStampSync(powSalt, hid, bits) {
  if (!bits || bits <= 0) return '0'
  const prefix = `${powSalt}:${hid}:`
  for (let n = 0; ; n++) {
    const s = n.toString(36)
    const digest = crypto.createHash('sha256').update(prefix + s).digest()
    if (hasLeadingZeroBits(digest, bits)) return s
  }
}

export function hashUaFingerprint(ua = '') {
  if (!ua) return ''
  return crypto.createHash('sha256').update(String(ua).slice(0, 256)).digest('hex').slice(0, 16)
}

// 校验未压缩 P-256 公钥是否落在 NIST P-256 (secp256r1) 有效椭圆曲线上（由 OpenSSL 底层 computeSecret 执行曲线点校验）
export function makePayloadCrypto({
  store,
  defaultPowBits = Number(process.env.POW_BITS ?? 16),
  maxPendingPerIp = Number(process.env.MAX_PENDING_HANDSHAKES) || 4
}) {
  function normPeerIp(rawIp) {
    return canonicalizeIp(rawIp) || String(rawIp || '').trim()
  }

  function releasePending(ip) {
    if (!ip || maxPendingPerIp <= 0) return null
    const pKey = `hspend:${ip}`
    if (typeof store.releaseQuota === 'function') return store.releaseQuota(pKey)
    if (typeof store.decr === 'function') return store.decr(pKey)
    return chain(store.get(pKey), cur => {
      const n = Number(cur) || 0
      return n <= 1 ? store.del(pKey) : store.set(pKey, n - 1, HANDSHAKE_TTL_SEC)
    })
  }

  function acquirePending(ip) {
    if (!ip || maxPendingPerIp <= 0) return { ok: true, ttlSec: HANDSHAKE_TTL_SEC }
    const pKey = `hspend:${ip}`
    if (typeof store.acquireQuota === 'function') {
      return store.acquireQuota(pKey, maxPendingPerIp, HANDSHAKE_TTL_SEC)
    }
    return chain(store.incr(pKey, HANDSHAKE_TTL_SEC), next => {
      if (next > maxPendingPerIp) {
        return chain(releasePending(ip), () => ({ ok: false, ttlSec: 30 }))
      }
      return { ok: true, ttlSec: HANDSHAKE_TTL_SEC }
    })
  }

  function createHandshake(clientPubB64, clientIp = '', powBits = defaultPowBits, { ua = '' } = {}) {
    if (!clientPubB64 || typeof clientPubB64 !== 'string' || clientPubB64.length > 128) {
      return { ok: false, status: 400, reason: 'BAD_HANDSHAKE' }
    }

    let clientPub
    try {
      clientPub = Buffer.from(clientPubB64, 'base64url')
      if (clientPub.length !== 65 || clientPub[0] !== 0x04) {
        return { ok: false, status: 400, reason: 'BAD_HANDSHAKE' }
      }
    } catch {
      return { ok: false, status: 400, reason: 'BAD_HANDSHAKE' }
    }

    // 先验证客户端椭圆曲线公钥数学合法性，再申请并发配额，避免畸形公钥消耗或滞留正常配额
    let serverPub, sharedSecret
    try {
      const ecdh = crypto.createECDH('prime256v1')
      serverPub = ecdh.generateKeys()
      sharedSecret = ecdh.computeSecret(clientPub)
    } catch {
      return { ok: false, status: 400, reason: 'BAD_HANDSHAKE' }
    }

    const boundIp = normPeerIp(clientIp)
    return chain(acquirePending(boundIp), quota => {
      if (!quota?.ok) {
        return {
          ok: false,
          status: 429,
          reason: 'HANDSHAKE_FLOOD',
          retryAfter: quota?.ttlSec || 30
        }
      }

      try {
        const hid = crypto.randomUUID()
        const powSalt = crypto.randomBytes(16).toString('hex')
        const bits = Math.min(22, Math.max(0, Math.floor(Number(powBits) ?? defaultPowBits)))
        const salt = crypto.createHash('sha256').update(Buffer.concat([clientPub, serverPub])).digest()
        const aesKey = Buffer.from(
          crypto.hkdfSync('sha256', sharedSecret, salt, Buffer.concat([HKDF_INFO_HANDSHAKE, Buffer.from(hid, 'utf8')]), 32)
        )

        const setRes = store.set(
          `hs:${hid}`,
          {
            key: aesKey.toString('base64url'),
            ip: boundIp,
            ua: hashUaFingerprint(ua),
            powSalt,
            powBits: bits
          },
          HANDSHAKE_TTL_SEC
        )

        return chain(setRes, () => ({
          ok: true,
          hid,
          srvPub: serverPub.toString('base64url'),
          powSalt,
          powBits: bits,
          expiresIn: HANDSHAKE_TTL_SEC
        }))
      } catch {
        return chain(releasePending(boundIp), () => ({ ok: false, status: 400, reason: 'BAD_HANDSHAKE' }))
      }
    })
  }

  function consumeHandshakeKey(hid, clientIp = '', powNonce = '', { ua = '' } = {}) {
    if (!hid || typeof hid !== 'string' || hid.length > 64) {
      return { ok: false, reason: 'HANDSHAKE_EXPIRED' }
    }
    const cacheKey = `hs:${hid}`
    const takeOp = typeof store.take === 'function'
      ? store.take(cacheKey)
      : chain(store.get(cacheKey), v => chain(store.del(cacheKey), () => v))

    return chain(takeOp, entry => {
      if (!entry?.key) {
        return { ok: false, reason: 'HANDSHAKE_EXPIRED' }
      }
      const boundIp = normPeerIp(clientIp)
      return chain(releasePending(entry.ip), () => {
        if (entry.ip && boundIp !== entry.ip) {
          return { ok: false, reason: 'HANDSHAKE_EXPIRED' }
        }
        if (entry.ua && hashUaFingerprint(ua) !== entry.ua) {
          return { ok: false, reason: 'HANDSHAKE_EXPIRED' }
        }
        if (entry.powBits > 0 && !verifyPowStamp(entry.powSalt, hid, powNonce, entry.powBits)) {
          return { ok: false, reason: 'POW_INVALID' }
        }
        return { ok: true, keyBuf: Buffer.from(entry.key, 'base64url') }
      })
    })
  }

  function deriveSessionDataKey(signingSecret, sessionId = '') {
    if (!signingSecret) return null
    return Buffer.from(
      crypto.hkdfSync('sha256', Buffer.from(signingSecret, 'utf8'), Buffer.from(sessionId, 'utf8'), HKDF_INFO_SESSION, 32)
    )
  }

  function encryptJson(keyBuf, data, aadText = '') {
    const iv = crypto.randomBytes(12)
    const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv)
    if (aadText) cipher.setAAD(Buffer.from(aadText, 'utf8'))
    const plaintext = Buffer.from(JSON.stringify(data), 'utf8')
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()])
    const tag = cipher.getAuthTag()
    const combined = Buffer.concat([encrypted, tag])
    return {
      v: 1,
      iv: iv.toString('base64url'),
      e: combined.toString('base64url')
    }
  }

  function decryptJson(keyBuf, envelope, aadText = '') {
    if (!envelope || typeof envelope.iv !== 'string' || typeof envelope.e !== 'string') {
      throw new Error('INVALID_ENVELOPE')
    }
    if (envelope.iv.length > 32 || envelope.e.length > 32768) {
      throw new Error('INVALID_ENVELOPE')
    }
    const iv = Buffer.from(envelope.iv, 'base64url')
    const combined = Buffer.from(envelope.e, 'base64url')
    if (iv.length !== 12 || combined.length < 17) {
      throw new Error('INVALID_ENVELOPE')
    }
    const ciphertext = combined.subarray(0, combined.length - 16)
    const tag = combined.subarray(combined.length - 16)
    const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv)
    if (aadText) decipher.setAAD(Buffer.from(aadText, 'utf8'))
    decipher.setAuthTag(tag)
    const plainBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()])
    return JSON.parse(plainBuf.toString('utf8'))
  }

  return {
    createHandshake,
    consumeHandshakeKey,
    deriveSessionDataKey,
    encryptJson,
    decryptJson
  }
}
