// 应用层防抓包信封加密模块 (ECDH P-256 + HKDF-SHA256 + AES-256-GCM)
// 即使客户端安装了抓包根证书 (Charles / Fiddler / mitmproxy / Reqable)，
// 抓包工具中也只能看到随机密文 { iv, e }，无法看到明文卡密、签名密钥、查询账号与返回记录，
// 且通过 GCM AAD 绑定请求上下文 (Method + Path + Timestamp + Nonce)，篡改任意字节均会被拒绝。
import crypto from 'node:crypto'

const HANDSHAKE_TTL_SEC = 15 * 60 // 握手通道有效期 15 分钟
const HKDF_INFO_HANDSHAKE = Buffer.from('matrix-envelope-hs-v1', 'utf8')
const HKDF_INFO_SESSION = Buffer.from('matrix-envelope-sess-v1', 'utf8')

export function makePayloadCrypto({ store }) {
  // 处理客户端 ECDH P-256 临时公钥握手，派生一次性通道密钥
  function createHandshake(clientPubB64) {
    if (!clientPubB64 || typeof clientPubB64 !== 'string') {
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
      const salt = crypto.createHash('sha256').update(Buffer.concat([clientPub, serverPub])).digest()
      const aesKey = Buffer.from(
        crypto.hkdfSync('sha256', sharedSecret, salt, Buffer.concat([HKDF_INFO_HANDSHAKE, Buffer.from(hid, 'utf8')]), 32)
      )

      store.set(`hs:${hid}`, { key: aesKey.toString('base64url'), at: Date.now() }, HANDSHAKE_TTL_SEC)
      return {
        ok: true,
        hid,
        srvPub: serverPub.toString('base64url'),
        expiresIn: HANDSHAKE_TTL_SEC
      }
    } catch {
      return { ok: false, reason: 'BAD_HANDSHAKE' }
    }
  }

  function getHandshakeKey(hid) {
    if (!hid || typeof hid !== 'string') return null
    const entry = store.get(`hs:${hid}`)
    if (!entry?.key) return null
    return Buffer.from(entry.key, 'base64url')
  }

  // 由会话 signingSecret 派生独立的会话数据加密密钥（与 HMAC 签名密钥加密学隔离）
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
    // WebCrypto AES-GCM 标准格式：ciphertext || 16-byte authTag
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
    getHandshakeKey,
    deriveSessionDataKey,
    encryptJson,
    decryptJson
  }
}
