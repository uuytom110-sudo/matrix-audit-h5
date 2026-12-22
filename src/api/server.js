import { QueryError } from './errors.js'
import {
  nativeFetch,
  nativeCrypto,
  nativeSubtle,
  nativeJsonStringify,
  nativeJsonParse
} from '../utils/antiDebug.js'

let handshake = null // { hid, key: CryptoKey(non-extractable), expiresAt }
let session = null   // { accessToken, refreshToken, sessionId, signingSecret, dataKey: CryptoKey(non-extractable), authCode, expiresAt }

const enc = new TextEncoder()
const dec = new TextDecoder()
const HKDF_INFO_HANDSHAKE = 'matrix-envelope-hs-v1'
const HKDF_INFO_SESSION = 'matrix-envelope-sess-v1'

const messages = {
  INVALID_CREDENTIALS: '卡密无效或不存在，请核对后重试',
  TOKEN_EXHAUSTED: '该卡密可用次数已用尽，请更换新卡密',
  TOKEN_DISABLED: '该卡密已被禁用，请联系管理员处理',
  TOKEN_EXPIRED: '该卡密已过期，请更换有效卡密',
  RATE_LIMITED: '请求过于频繁，请稍后再试',
  RISK_BLOCKED: '当前请求触发风控拦截，请稍后再试',
  ORIGIN_FORBIDDEN: '访问来源受限，请通过官方域名访问',
  ENCRYPTION_REQUIRED: '安全加密通道未就绪，请刷新页面重试',
  HANDSHAKE_EXPIRED: '安全通道已过期，正在重新建立连接',
  BAD_ENCRYPTED_PAYLOAD: '加密数据包校验失败，请刷新页面重试',
  BAD_HANDSHAKE: '安全密钥协商失败，请使用现代 HTTPS 浏览器访问',
  MISSING_SIGNATURE: '请求签名缺失，请刷新页面后重试',
  STALE_REQUEST: '请求时间戳已过期，请校准设备时间后重试',
  BAD_SIGNATURE: '请求签名校验失败，请刷新页面后重试',
  REPLAYED_REQUEST: '检测到重复请求，请勿重复提交',
  NO_SESSION: '会话已失效，正在重新校验',
  SESSION_EXPIRED: '登录状态已失效，正在重新校验',
  BAD_ACCOUNT: '账号格式不正确，请检查后重试',
  AUDIT_FAILED: '审计记录写入异常，请稍后重试',
  NOT_FOUND: '接口不存在'
}

const RETRYABLE_CODES = new Set([
  'SESSION_EXPIRED',
  'NO_SESSION',
  'HANDSHAKE_EXPIRED',
  'TokenExpiredError',
  'JsonWebTokenError'
])

function toBase64Url(bytes) {
  let bin = ''
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i])
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function fromBase64Url(str) {
  const pad = '='.repeat((4 - (str.length % 4)) % 4)
  const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/')
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length)
  out.set(a, 0)
  out.set(b, a.length)
  return out
}

function assertWebCrypto() {
  if (!nativeSubtle || !nativeCrypto) {
    throw new QueryError('CRYPTO_UNAVAILABLE', '当前环境不支持安全加密通道，请使用 HTTPS 访问')
  }
}

async function rawPost(path, bodyStr, signal, headers = {}) {
  const doFetch = nativeFetch || fetch
  const res = await doFetch(path, {
    method: 'POST',
    signal,
    body: bodyStr,
    headers: { 'Content-Type': 'application/json', ...headers }
  })
  const text = await res.text()
  let data = {}
  try { data = text ? nativeJsonParse(text) : {} } catch {}
  if (!res.ok) {
    const code = data.error || (res.status === 429 ? 'RATE_LIMITED' : 'SERVER')
    let msg = messages[code] || '服务异常，请稍后重试'
    if (code === 'RATE_LIMITED') {
      const retryAfter = data.retryAfter || res.headers.get('Retry-After')
      if (retryAfter) msg = `请求过于频繁，请 ${retryAfter} 秒后再试`
    }
    throw new QueryError(code, msg)
  }
  return data
}

// AES-256-GCM 密封与解封（密钥全程 non-extractable，绑定请求上下文 AAD）
async function sealEnvelope(aesKey, obj, aadText) {
  const iv = new Uint8Array(12)
  nativeCrypto.getRandomValues(iv)
  const plaintext = enc.encode(nativeJsonStringify(obj))
  const additionalData = enc.encode(aadText)
  const cipherBuf = await nativeSubtle.encrypt(
    { name: 'AES-GCM', iv, additionalData },
    aesKey,
    plaintext
  )
  return { v: 1, iv: toBase64Url(iv), e: toBase64Url(cipherBuf) }
}

async function openEnvelope(aesKey, envelope, aadText) {
  if (!envelope || typeof envelope.iv !== 'string' || typeof envelope.e !== 'string') {
    throw new QueryError('BAD_ENCRYPTED_PAYLOAD', messages.BAD_ENCRYPTED_PAYLOAD)
  }
  const iv = fromBase64Url(envelope.iv)
  const cipherBytes = fromBase64Url(envelope.e)
  const additionalData = enc.encode(aadText)
  try {
    const plainBuf = await nativeSubtle.decrypt(
      { name: 'AES-GCM', iv, additionalData },
      aesKey,
      cipherBytes
    )
    return nativeJsonParse(dec.decode(plainBuf))
  } catch {
    throw new QueryError('BAD_ENCRYPTED_PAYLOAD', messages.BAD_ENCRYPTED_PAYLOAD)
  }
}

// 1. 建立 ECDH P-256 临时密钥协商通道（防抓包明文泄露登录卡密与 signingSecret）
async function ensureHandshake(signal) {
  assertWebCrypto()
  if (handshake && Date.now() < handshake.expiresAt) return handshake

  const kp = await nativeSubtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
  const clientPubBytes = new Uint8Array(await nativeSubtle.exportKey('raw', kp.publicKey))
  const res = await rawPost('/api/auth/handshake', nativeJsonStringify({ pub: toBase64Url(clientPubBytes) }), signal)

  const serverPubBytes = fromBase64Url(res.srvPub)
  const serverPubKey = await nativeSubtle.importKey(
    'raw',
    serverPubBytes,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  )
  const sharedBits = await nativeSubtle.deriveBits({ name: 'ECDH', public: serverPubKey }, kp.privateKey, 256)
  const saltBuf = await nativeSubtle.digest('SHA-256', concatBytes(clientPubBytes, serverPubBytes))
  const hkdfBase = await nativeSubtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey'])
  const infoBytes = enc.encode(HKDF_INFO_HANDSHAKE + res.hid)
  const key = await nativeSubtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: saltBuf, info: infoBytes },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  )

  handshake = {
    hid: res.hid,
    key,
    expiresAt: Date.now() + Math.max(30, (res.expiresIn || 900) - 60) * 1000
  }
  return handshake
}

async function deriveSessionKeys(signingSecret, sessionId) {
  const secretBytes = enc.encode(signingSecret)
  const hmacKey = await nativeSubtle.importKey(
    'raw',
    secretBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  )
  const hkdfBase = await nativeSubtle.importKey('raw', secretBytes, 'HKDF', false, ['deriveKey'])
  const dataKey = await nativeSubtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode(sessionId || ''),
      info: enc.encode(HKDF_INFO_SESSION)
    },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  )
  return { hmacKey, dataKey }
}

async function signHmac(hmacKey, text) {
  const mac = await nativeSubtle.sign('HMAC', hmacKey, enc.encode(text))
  return [...new Uint8Array(mac)].map(b => b.toString(16).padStart(2, '0')).join('')
}

function makeNonce() {
  if (typeof nativeCrypto?.randomUUID === 'function') return nativeCrypto.randomUUID()
  const bytes = new Uint8Array(16)
  nativeCrypto.getRandomValues(bytes)
  return [...bytes].map(b => b.toString(16).padStart(2, '0')).join('')
}

async function handshakePost(path, payloadObj, signal) {
  const hs = await ensureHandshake(signal)
  const aadBase = `POST\n${path}\n${hs.hid}`
  const sealedReq = await sealEnvelope(hs.key, payloadObj, `REQ\n${aadBase}`)
  const rawRes = await rawPost(path, nativeJsonStringify(sealedReq), signal, {
    'X-Envelope-Id': hs.hid
  })
  return openEnvelope(hs.key, rawRes, `RES\n${aadBase}`)
}

async function ensureSession(authCode, signal) {
  if (session?.authCode !== authCode) session = null
  if (session && Date.now() < session.expiresAt) return

  if (session?.refreshToken) {
    try {
      const r = await handshakePost('/api/auth/refresh', { refreshToken: session.refreshToken }, signal)
      const signingSecret = r.signingSecret || session.signingSecret
      const keys = await deriveSessionKeys(signingSecret, r.sessionId)
      session = {
        ...session,
        ...r,
        signingSecret,
        ...keys,
        expiresAt: Date.now() + Math.max(10, (r.expiresIn || 600) - 30) * 1000
      }
      return
    } catch (e) {
      if (signal?.aborted) throw e
      if (e.code === 'HANDSHAKE_EXPIRED') handshake = null
      session = null
    }
  }

  let r
  try {
    r = await handshakePost('/api/auth/login', { authCode }, signal)
  } catch (e) {
    if (e.code === 'HANDSHAKE_EXPIRED') {
      handshake = null
      r = await handshakePost('/api/auth/login', { authCode }, signal)
    } else {
      throw e
    }
  }

  const keys = await deriveSessionKeys(r.signingSecret, r.sessionId)
  session = {
    ...r,
    authCode,
    ...keys,
    expiresAt: Date.now() + Math.max(10, (r.expiresIn || 600) - 30) * 1000
  }
}

export async function serverRequest({ platform, authCode, account }, signal, retried = false) {
  await ensureSession(authCode, signal)
  const path = '/api/query/submit'
  const ts = String(Date.now())
  const nonce = makeNonce()
  const aadBase = `POST\n${path}\n${ts}\n${nonce}`

  // 先将业务请求体加密为密文信封，再对整包密文进行 HMAC 签名
  const sealedBody = await sealEnvelope(session.dataKey, { platform, account }, `REQ\n${aadBase}`)
  const bodyStr = nativeJsonStringify(sealedBody)
  const signature = await signHmac(session.hmacKey, ['POST', path, bodyStr, ts, nonce].join('\n'))

  try {
    const encryptedRes = await rawPost(path, bodyStr, signal, {
      Authorization: `Bearer ${session.accessToken}`,
      'X-Timestamp': ts,
      'X-Nonce': nonce,
      'X-Signature': signature,
      'X-Payload-Enc': 'aes-256-gcm'
    })
    return await openEnvelope(session.dataKey, encryptedRes, `RES\n${aadBase}`)
  } catch (e) {
    if (!RETRYABLE_CODES.has(e.code) || retried) throw e
    if (e.code === 'HANDSHAKE_EXPIRED') handshake = null
    session = null
    return serverRequest({ platform, authCode, account }, signal, true)
  }
}
