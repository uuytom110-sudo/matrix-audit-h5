// 应用层防抓包信封加密 + 一次性原子握手销毁 + 动态难度 SHA-256 工作量证明 (Hashcash PoW)
// 核心防爆破特性：
// 1. 严格单次握手 (1 hid = 1 次登录/刷新尝试)：基于 SQLite 事务原子读取并立即销毁，多线程复用同一握手密钥直接失效。
// 2. 服务端零成本校验 SHA-256 算力戳 (X-PoW-Nonce)：正常浏览器耗时仅几十毫秒，自动化并发爆破脚本算力成本呈指数级放大，且全局异常时自动提升难度。
import crypto from 'node:crypto'

const HANDSHAKE_TTL_SEC = 180 // 一次性握手有效期 3 分钟
const HKDF_INFO_HANDSHAKE = Buffer.from('matrix-envelope-hs-v1', 'utf8')
const HKDF_INFO_SESSION = Buffer.from('matrix-envelope-sess-v1', 'utf8')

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

// 供自动化冒烟测试与服务端基准校验使用的同步求解器
export function solvePowStampSync(powSalt, hid, bits) {
  if (!bits || bits <= 0) return '0'
  const prefix = `${powSalt}:${hid}:`
  for (let n = 0; ; n++) {
    const s = n.toString(36)
    const digest = crypto.createHash('sha256').update(prefix + s).digest()
    if (hasLeadingZeroBits(digest, bits)) return s
  }
}

export function makePayloadCrypto({ store, defaultPowBits = Number(process.env.POW_BITS) || 15 }) {
  function createHandshake(clientPubB64, clientIp = '', powBits = defaultPowBits) {
    if (!clientPubB64 || typeof clientPubB64 !== 'string' || clientPubB64.length > 128) {
      return { ok: false, reason: 'BAD_HANDSHAKE' }
    }
    let clientPub
    try {
      clientPub = Buffer.from(clientPubB64, 'base64url')
      if (clientPub.length !== 65 || clientPub[0] !== 0x04) {
        return { ok: false, reason: 'BAD_HANDSHAKE' }
      }
    } catch {
      return { ok: false, reason: 'BAD_HANDSHAKE' }
    }

    try {
      const ecdh = crypto.createECDH('prime256v1')
      const serverPub = ecdh.generateKeys()
      const sharedSecret = ecdh.computeSecret(clientPub)
      const hid = crypto.randomUUID()
      const powSalt = crypto.randomBytes(16).toString('hex')
      const bits = Math.min(22, Math.max(0, Math.floor(Number(powBits) ?? defaultPowBits)))
      const salt = crypto.createHash('sha256').update(Buffer.concat([clientPub, serverPub])).digest()
      const aesKey = Buffer.from(
        crypto.hkdfSync('sha256', sharedSecret, salt, Buffer.concat([HKDF_INFO_HANDSHAKE, Buffer.from(hid, 'utf8')]), 32)
      )

      store.set(
        `hs:${hid}`,
        {
          key: aesKey.toString('base64url'),
          ip: clientIp || '',
          powSalt,
          powBits: bits
        },
        HANDSHAKE_TTL_SEC
      )
      return {
        ok: true,
        hid,
        srvPub: serverPub.toString('base64url'),
        powSalt,
        powBits: bits,
        expiresIn: HANDSHAKE_TTL_SEC
      }
    } catch {
      return { ok: false, reason: 'BAD_HANDSHAKE' }
    }
  }

  // 一次性原子核销握手通道 + 校验客户端 IP 与 SHA-256 算力证明
  function consumeHandshakeKey(hid, clientIp = '', powNonce = '') {
    if (!hid || typeof hid !== 'string' || hid.length > 64) {
      return { ok: false, reason: 'HANDSHAKE_EXPIRED' }
    }
    const cacheKey = `hs:${hid}`
    // 优先使用 SQLite 事务原子读取并删除（多线程并发下仅首个请求可拿到 entry，彻底封死复用 hid 爆破）
    const entry = typeof store.take === 'function'
      ? store.take(cacheKey)
      : (() => { const v = store.get(cacheKey); store.del(cacheKey); return v })()

    if (!entry?.key) {
      return { ok: false, reason: 'HANDSHAKE_EXPIRED' }
    }
    if (entry.ip && clientIp && entry.ip !== clientIp) {
      return { ok: false, reason: 'HANDSHAKE_EXPIRED' }
    }
    if (entry.powBits > 0 && !verifyPowStamp(entry.powSalt, hid, powNonce, entry.powBits)) {
      return { ok: false, reason: 'POW_INVALID' }
    }
    return { ok: true, keyBuf: Buffer.from(entry.key, 'base64url') }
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
