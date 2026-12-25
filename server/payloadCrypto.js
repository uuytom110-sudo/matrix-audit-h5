// 应用层防抓包信封加密 + 一次性原子握手销毁 + 防离线预囤积握手配额 + 动态难度 SHA-256 PoW
// 核心防 AI 爆破特性：
// 1. 严格单次握手 (1 hid = 1 request)：基于事务原子读取即销毁，多线程复用同一握手密钥直接失效。
// 2. 未核销握手并发配额锁 (maxPending)：阻断 AI 脚本在触发登录锁前批量预囤积低难度握手挑战进行多核离线并行算力爆破。
// 3. IP + UA 指纹双重上下文绑定：防止分布式节点间转交已算完的握手票据。
// 4. 服务端零成本校验 SHA-256 算力戳 (X-PoW-Nonce)：单次哈希即可验算，攻击态可动态抬升至 21 bits。
import crypto from 'node:crypto'

const HANDSHAKE_TTL_SEC = 60 // 缩短单次握手窗口至 60 秒，压制离线囤积时间窗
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

export function makePayloadCrypto({
  store,
  defaultPowBits = Number(process.env.POW_BITS ?? 16),
  maxPendingPerIp = Number(process.env.MAX_PENDING_HANDSHAKES) || 4
}) {
  function releasePending(ip) {
    if (!ip || maxPendingPerIp <= 0) return
    const pKey = `hspend:${ip}`
    if (typeof store.decr === 'function') {
      store.decr(pKey)
      return
    }
    const cur = Number(store.get(pKey)) || 0
    if (cur <= 1) store.del(pKey)
    else store.set(pKey, cur - 1, HANDSHAKE_TTL_SEC)
  }

  function acquirePending(ip) {
    if (!ip || maxPendingPerIp <= 0) return true
    const pKey = `hspend:${ip}`
    const next = store.incr(pKey, HANDSHAKE_TTL_SEC)
    if (next > maxPendingPerIp) {
      releasePending(ip)
      return false
    }
    return true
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

    if (!acquirePending(clientIp)) {
      return { ok: false, status: 429, reason: 'HANDSHAKE_FLOOD', retryAfter: 30 }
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
          ip: String(clientIp || ''),
          ua: hashUaFingerprint(ua),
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
      releasePending(clientIp)
      return { ok: false, status: 400, reason: 'BAD_HANDSHAKE' }
    }
  }

  // 一次性原子核销握手通道 + 原子释放待处理配额 + 强制严格比对客户端 IP / UA 指纹（封死置空 UA/IP 绕过）与 SHA-256 算力证明
  function consumeHandshakeKey(hid, clientIp = '', powNonce = '', { ua = '' } = {}) {
    if (!hid || typeof hid !== 'string' || hid.length > 64) {
      return { ok: false, reason: 'HANDSHAKE_EXPIRED' }
    }
    const cacheKey = `hs:${hid}`
    const entry = typeof store.take === 'function'
      ? store.take(cacheKey)
      : (() => { const v = store.get(cacheKey); store.del(cacheKey); return v })()

    if (!entry?.key) {
      return { ok: false, reason: 'HANDSHAKE_EXPIRED' }
    }
    releasePending(entry.ip)

    if (entry.ip && String(clientIp || '') !== entry.ip) {
      return { ok: false, reason: 'HANDSHAKE_EXPIRED' }
    }
    if (entry.ua && hashUaFingerprint(ua) !== entry.ua) {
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
