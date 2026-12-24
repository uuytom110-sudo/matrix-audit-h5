// 框架无关 (Vue / React / Next / Vanilla JS 通用) 浏览器防抓包安全通信客户端 SDK
// 内置：原生 fetch/WebCrypto 早期快照防 Hook、一次性 ECDH P-256 握手、非阻塞 SHA-256 PoW 求解、
// AES-256-GCM 双向密文信封、HMAC-SHA256 签名防重放与自动会话刷新。
import { solvePowStamp } from '../../src/utils/powSolver.js'

const g = typeof globalThis !== 'undefined' ? globalThis : window
const nativeFetch = typeof g.fetch === 'function' ? g.fetch.bind(g) : null
const nativeCrypto = g.crypto || null
const nativeSubtle = g.crypto?.subtle || null
const nativeStringify = JSON.stringify
const nativeParse = JSON.parse

const enc = new TextEncoder()
const dec = new TextDecoder()
const HKDF_INFO_HS = 'matrix-envelope-hs-v1'
const HKDF_INFO_SESS = 'matrix-envelope-sess-v1'

function toB64Url(bytes) {
  let bin = ''
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i])
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function fromB64Url(str) {
  const pad = '='.repeat((4 - (str.length % 4)) % 4)
  const bin = atob((str + pad).replace(/-/g, '+').replace(/_/g, '/'))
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

export function createSecureApiClient({
  baseUrl = '',
  handshakePath = '/api/auth/handshake',
  loginPath = '/api/auth/login',
  refreshPath = '/api/auth/refresh'
} = {}) {
  let session = null

  async function rawPost(path, bodyStr, signal, headers = {}) {
    const res = await (nativeFetch || fetch)(baseUrl + path, {
      method: 'POST',
      signal,
      body: bodyStr,
      headers: { 'Content-Type': 'application/json', ...headers }
    })
    const text = await res.text()
    let data = {}
    try { data = text ? nativeParse(text) : {} } catch {}
    if (!res.ok) {
      const err = new Error(data.error || `HTTP_${res.status}`)
      err.code = data.error || 'SERVER_ERROR'
      err.status = res.status
      err.retryAfter = data.retryAfter || res.headers.get('Retry-After')
      throw err
    }
    return data
  }

  async function seal(key, obj, aad) {
    const iv = new Uint8Array(12)
    nativeCrypto.getRandomValues(iv)
    const ct = await nativeSubtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, enc.encode(nativeStringify(obj)))
    return { v: 1, iv: toB64Url(iv), e: toB64Url(ct) }
  }

  async function open(key, envObj, aad) {
    const pt = await nativeSubtle.decrypt(
      { name: 'AES-GCM', iv: fromB64Url(envObj.iv), additionalData: enc.encode(aad) },
      key,
      fromB64Url(envObj.e)
    )
    return nativeParse(dec.decode(pt))
  }

  async function oneTimeHandshake(signal) {
    const kp = await nativeSubtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
    const cPub = new Uint8Array(await nativeSubtle.exportKey('raw', kp.publicKey))
    const hs = await rawPost(handshakePath, nativeStringify({ pub: toB64Url(cPub) }), signal)
    const sPub = fromB64Url(hs.srvPub)
    const sKey = await nativeSubtle.importKey('raw', sPub, { name: 'ECDH', namedCurve: 'P-256' }, false, [])
    const bits = await nativeSubtle.deriveBits({ name: 'ECDH', public: sKey }, kp.privateKey, 256)
    const salt = await nativeSubtle.digest('SHA-256', concatBytes(cPub, sPub))
    const hkdf = await nativeSubtle.importKey('raw', bits, 'HKDF', false, ['deriveKey'])
    const key = await nativeSubtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(HKDF_INFO_HS + hs.hid) },
      hkdf,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    )
    const powNonce = await solvePowStamp(hs.powSalt || '', hs.hid, Number(hs.powBits) || 0, signal)
    return { hid: hs.hid, key, powNonce }
  }

  async function handshakeRequest(path, payload, signal) {
    const hs = await oneTimeHandshake(signal)
    const aad = `POST\n${path}\n${hs.hid}`
    const sealed = await seal(hs.key, payload, `REQ\n${aad}`)
    const res = await rawPost(path, nativeStringify(sealed), signal, {
      'X-Envelope-Id': hs.hid,
      'X-PoW-Nonce': hs.powNonce
    })
    return open(hs.key, res, `RES\n${aad}`)
  }

  async function bindSession(rawSession) {
    const secretBytes = enc.encode(rawSession.signingSecret)
    const hmacKey = await nativeSubtle.importKey('raw', secretBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
    const hkdf = await nativeSubtle.importKey('raw', secretBytes, 'HKDF', false, ['deriveKey'])
    const dataKey = await nativeSubtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: enc.encode(rawSession.sessionId || ''), info: enc.encode(HKDF_INFO_SESS) },
      hkdf,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    )
    session = {
      ...rawSession,
      hmacKey,
      dataKey,
      expiresAt: Date.now() + Math.max(10, (rawSession.expiresIn || 600) - 30) * 1000
    }
    return session
  }

  async function login(credentialsObj, signal) {
    const r = await handshakeRequest(loginPath, credentialsObj, signal)
    return bindSession(r)
  }

  async function postEncrypted(path, payloadObj, signal) {
    if (!session || Date.now() >= session.expiresAt) {
      if (session?.refreshToken) {
        const r = await handshakeRequest(refreshPath, { refreshToken: session.refreshToken }, signal)
        await bindSession({ ...session, ...r })
      } else {
        throw new Error('NO_ACTIVE_SESSION')
      }
    }
    const ts = String(Date.now())
    const nonce = nativeCrypto.randomUUID()
    const aad = `POST\n${path}\n${ts}\n${nonce}`
    const sealed = await seal(session.dataKey, payloadObj, `REQ\n${aad}`)
    const bodyStr = nativeStringify(sealed)
    const mac = await nativeSubtle.sign('HMAC', session.hmacKey, enc.encode(['POST', path, bodyStr, ts, nonce].join('\n')))
    const sig = [...new Uint8Array(mac)].map(b => b.toString(16).padStart(2, '0')).join('')

    const encRes = await rawPost(path, bodyStr, signal, {
      Authorization: `Bearer ${session.accessToken}`,
      'X-Timestamp': ts,
      'X-Nonce': nonce,
      'X-Signature': sig,
      'X-Payload-Enc': 'aes-256-gcm'
    })
    return open(session.dataKey, encRes, `RES\n${aad}`)
  }

  return { login, postEncrypted, clearSession: () => { session = null } }
}
