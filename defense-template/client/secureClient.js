// 浏览器安全通信 SDK (v2.3 Unified)：
// 纯 AEAD (AES-256-GCM) 单通道（响应 AAD 绑定请求 IV 防掉包）+ 一次性 ECDH/PoW + 单飞刷新锁 + CSRF 令牌透传 + Node 18/20+ 兼容
import { solvePowStamp } from './utils/powSolver.js'

const g = globalThis
const nativeFetch = g.fetch?.bind(g)
const nativeCrypto = g.crypto || null
const { stringify, parse } = JSON
const enc = new TextEncoder()
const dec = new TextDecoder()
const ECDH = { name: 'ECDH', namedCurve: 'P-256' }
const H_CT = 'Content-Type'
const H_CSRF = 'X-CSRF-Token'
const H_ENV = 'X-Envelope-Id'
const H_POW = 'X-PoW-Nonce'
const H_TS = 'X-Timestamp'

const toB64 = buf => btoa(Array.from(new Uint8Array(buf), c => String.fromCharCode(c)).join(''))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const fromB64 = s => {
  const pad = '='.repeat((4 - (s.length % 4)) % 4)
  return Uint8Array.from(atob((s + pad).replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
}
const canonicalPath = p => {
  const s = String(p || '/').split('#')[0] || '/'
  return s.startsWith('/') ? s : `/${s}`
}
const failure = (code, status = 0, retryAfter = null) => Object.assign(new Error(code), { code, status, retryAfter })

export function createSecureApiClient({
  baseUrl = '',
  handshakePath = '/api/auth/handshake',
  loginPath = '/api/auth/login',
  refreshPath = '/api/auth/refresh',
  getCsrfToken = null,
  fetchImpl = null,
  cryptoImpl = null
} = {}) {
  let session = null
  let pending = null // 单飞锁：并发调用共享同一次登录/刷新，防止旧刷新令牌并发复用导致整条会话被误吊销

  function getCrypto() {
    const c = cryptoImpl || nativeCrypto || globalThis.crypto
    if (!c?.subtle || !c?.getRandomValues) throw failure('CRYPTO_UNAVAILABLE')
    return c
  }

  async function post(path, body, signal, headers = {}) {
    const normPath = canonicalPath(path)
    const csrfToken = typeof getCsrfToken === 'function' ? getCsrfToken() : ''
    const res = await (fetchImpl || nativeFetch || fetch)(baseUrl + normPath, {
      method: 'POST',
      credentials: 'same-origin',
      signal,
      body: stringify(body),
      headers: {
        [H_CT]: 'application/json',
        ...(csrfToken ? { [H_CSRF]: csrfToken } : {}),
        ...headers
      }
    })
    let data = {}
    try { data = parse(await res.text()) } catch {}
    if (!res.ok) {
      throw failure(data.error || (res.status === 429 ? 'RATE_LIMITED' : 'SERVER'), res.status, data.retryAfter || res.headers.get('Retry-After'))
    }
    return data
  }

  async function exchange(key, path, stamp, payload, headers, signal) {
    const c = getCrypto()
    const normPath = canonicalPath(path)
    const aad = `POST\n${normPath}\n${stamp}`
    const iv = c.getRandomValues(new Uint8Array(12))
    const sealed = await c.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(`REQ\n${aad}`) }, key, enc.encode(stringify(payload)))
    const id = toB64(iv)
    const res = await post(normPath, { iv: id, e: toB64(sealed) }, signal, headers)
    try {
      const plain = await c.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(res.iv), additionalData: enc.encode(`RES\n${aad}\n${id}`) }, key, fromB64(res.e))
      return parse(dec.decode(plain))
    } catch {
      throw failure('BAD_ENCRYPTED_PAYLOAD')
    }
  }

  async function handshakeRequest(path, payload, signal) {
    const c = getCrypto()
    const pair = await c.subtle.generateKey(ECDH, false, ['deriveBits'])
    const mine = new Uint8Array(await c.subtle.exportKey('raw', pair.publicKey))
    const hs = await post(handshakePath, { pub: toB64(mine) }, signal)
    const theirs = fromB64(hs.srvPub)
    const shared = await c.subtle.deriveBits({ name: 'ECDH', public: await c.subtle.importKey('raw', theirs, ECDH, false, []) }, pair.privateKey, 256)
    const salt = await c.subtle.digest('SHA-256', new Uint8Array([...mine, ...theirs]))
    const root = await c.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey'])
    const key = await c.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('matrix-envelope-hs-v1' + hs.hid) },
      root, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
    const pow = await solvePowStamp(hs.powSalt, hs.hid, hs.powBits, signal)
    return exchange(key, path, hs.hid, payload, { [H_ENV]: hs.hid, [H_POW]: pow }, signal)
  }

  async function bind({ sessionKey, signingSecret, expiresIn, ...tokens }, credentialKey) {
    const c = getCrypto()
    const rawKey = sessionKey || signingSecret
    if (!rawKey) throw failure('BAD_ENCRYPTED_PAYLOAD')
    session = {
      ...tokens,
      credentialKey,
      key: await c.subtle.importKey('raw', fromB64(rawKey), 'AES-GCM', false, ['encrypt', 'decrypt']),
      expiresAt: Date.now() + Math.max(10, (Number(expiresIn) || 600) - 30) * 1000
    }
    return session
  }

  const login = async (credentials, signal, credentialKey = '') =>
    bind(await handshakeRequest(loginPath, credentials, signal), credentialKey)

  async function establish(credentials, credentialKey) {
    if (session?.refreshToken) {
      try {
        return await bind(await handshakeRequest(refreshPath, { refreshToken: session.refreshToken }), credentialKey)
      } catch {
        session = null
      }
    }
    if (!credentials) throw failure('NO_ACTIVE_SESSION')
    return login(credentials, undefined, credentialKey)
  }

  async function ensureSession(credentials, signal, credentialKey = '') {
    if (signal?.aborted) throw failure('ABORTED')
    if (credentialKey && session && session.credentialKey !== credentialKey) session = null
    if (session && Date.now() < session.expiresAt) return session
    if (pending?.credentialKey !== credentialKey) {
      const job = { credentialKey }
      job.promise = establish(credentials, credentialKey).finally(() => { if (pending === job) pending = null })
      pending = job
    }
    return pending.promise
  }

  async function postEncrypted(path, payload, signalOrOpts, retried = false) {
    const opts = signalOrOpts && !('aborted' in signalOrOpts) ? signalOrOpts : { signal: signalOrOpts }
    const { signal, credentials, credentialKey = '' } = opts || {}
    const current = await ensureSession(credentials, signal, credentialKey)
    const ts = String(Date.now())
    try {
      return await exchange(current.key, path, ts, payload, { Authorization: `Bearer ${current.accessToken}`, [H_TS]: ts }, signal)
    } catch (e) {
      if (!credentials || e.code !== 'SESSION_EXPIRED' || retried) throw e
      if (session === current) session = null
      return postEncrypted(path, payload, signalOrOpts, true)
    }
  }

  return { login, ensureSession, postEncrypted, getSession: () => session, clearSession: () => { session = null } }
}
