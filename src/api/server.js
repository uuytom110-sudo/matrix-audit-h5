import { QueryError } from './errors'

let session = null // 只放内存，刷新页面即失效
const enc = new TextEncoder()

const messages = {
  INVALID_CREDENTIALS: '卡密无效或不存在，请核对后重试',
  TOKEN_EXHAUSTED: '该卡密可用次数已用尽，请更换新卡密',
  TOKEN_DISABLED: '该卡密已被禁用，请联系管理员处理',
  TOKEN_EXPIRED: '该卡密已过期，请更换有效卡密',
  RATE_LIMITED: '请求过于频繁，请稍后再试',
  RISK_BLOCKED: '当前请求触发风控拦截，请稍后再试',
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

const SESSION_ERROR_CODES = new Set([
  'SESSION_EXPIRED',
  'NO_SESSION',
  'TokenExpiredError',
  'JsonWebTokenError'
])

async function post(path, body, signal, headers = {}) {
  const res = await fetch(path, {
    method: 'POST',
    signal,
    body,
    headers: { 'Content-Type': 'application/json', ...headers }
  })
  const data = await res.json().catch(() => ({}))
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

async function sign(secret, text) {
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  )
  const mac = await crypto.subtle.sign('HMAC', key, enc.encode(text))
  return [...new Uint8Array(mac)].map(b => b.toString(16).padStart(2, '0')).join('')
}

function makeNonce() {
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID()
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return [...bytes].map(b => b.toString(16).padStart(2, '0')).join('')
}

async function ensureSession(authCode, signal) {
  if (session?.authCode !== authCode) session = null
  if (session && Date.now() < session.expiresAt) return
  if (session) {
    try {
      const r = await post('/api/auth/refresh', JSON.stringify({ refreshToken: session.refreshToken }), signal)
      session = {
        ...session,
        ...r,
        signingSecret: r.signingSecret || session.signingSecret,
        expiresAt: Date.now() + Math.max(10, (r.expiresIn || 600) - 30) * 1000
      }
      return
    } catch (e) {
      if (signal?.aborted) throw e
      session = null
    }
  }
  const r = await post('/api/auth/login', JSON.stringify({ authCode }), signal)
  session = {
    ...r,
    authCode,
    expiresAt: Date.now() + Math.max(10, (r.expiresIn || 600) - 30) * 1000
  }
}

export async function serverRequest({ platform, authCode, account }, signal, retried = false) {
  await ensureSession(authCode, signal)
  const path = '/api/query/submit'
  const body = JSON.stringify({ platform, account })
  const ts = String(Date.now())
  const nonce = makeNonce()
  const signature = await sign(session.signingSecret, ['POST', path, body, ts, nonce].join('\n'))

  try {
    return await post(path, body, signal, {
      Authorization: `Bearer ${session.accessToken}`,
      'X-Timestamp': ts,
      'X-Nonce': nonce,
      'X-Signature': signature
    })
  } catch (e) {
    if (!SESSION_ERROR_CODES.has(e.code) || retried) throw e
    session = null
    return serverRequest({ platform, authCode, account }, signal, true)
  }
}
