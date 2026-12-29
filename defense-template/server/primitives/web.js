// 浏览器侧纵深防御：严格 Nonce CSP（默认禁用 unsafe-inline）、会话绑定签名 CSRF、XSS 编码与原型链清洗
import crypto from 'node:crypto'

export const STRICT_CSP = "default-src 'none'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'nonce-{nonce}'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"
export const API_CSP = "default-src 'none'; frame-ancestors 'none'"

export function buildStrictNonceCsp(nonce, { allowDataImg = true, upgradeHttps = false } = {}) {
  const directives = [
    "default-src 'none'",
    `script-src 'self' 'nonce-${nonce}'`,
    `style-src 'self' 'nonce-${nonce}'`,
    allowDataImg ? "img-src 'self' data:" : "img-src 'self'",
    "font-src 'self' data:",
    "connect-src 'self'",
    "manifest-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "object-src 'none'"
  ]
  if (upgradeHttps) directives.push('upgrade-insecure-requests')
  return directives.join('; ')
}

export function makeSecurityHeaders({ csp = STRICT_CSP, allowInlineStyle = false, reportOnly = false } = {}) {
  const effectiveCsp = allowInlineStyle ? csp.replace("style-src 'self' 'nonce-{nonce}'", "style-src 'self' 'unsafe-inline'") : csp
  return (req, res, next) => {
    const setH = (k, v) => (res.setHeader ? res.setHeader(k, v) : res.set(k, v))
    setH('X-Content-Type-Options', 'nosniff')
    setH('X-Frame-Options', 'DENY')
    setH('Referrer-Policy', 'no-referrer')
    setH('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()')
    setH('Cross-Origin-Opener-Policy', 'same-origin')
    setH('Cross-Origin-Resource-Policy', 'same-origin')
    setH('Origin-Agent-Cluster', '?1')
    setH('X-Permitted-Cross-Domain-Policies', 'none')
    const proto = String(req.get?.('x-forwarded-proto') || req.headers?.['x-forwarded-proto'] || '')
    if (req.secure || proto.includes('https') || process.env.NODE_ENV === 'production') {
      setH('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    }
    const pathname = req.path || (req.url || '').split('?')[0]
    if (pathname.startsWith('/api/')) {
      setH('Cache-Control', 'no-store')
      setH('Content-Security-Policy', API_CSP)
    } else if (effectiveCsp) {
      if (!res.locals) res.locals = {}
      res.locals.cspNonce = crypto.randomBytes(16).toString('base64')
      setH(reportOnly ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy', effectiveCsp.replaceAll('{nonce}', res.locals.cspNonce))
    }
    next()
  }
}

export function safeEqualString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  const ha = crypto.createHash('sha256').update(a).digest()
  const hb = crypto.createHash('sha256').update(b).digest()
  return crypto.timingSafeEqual(ha, hb) && a.length === b.length
}

// 无状态、绑定会话的签名 CSRF 令牌 + 同源校验。Host 优先仅采信经边缘签名的 req.edgeHost
export function makeCsrf({ keyring }) {
  const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b))
  const tag = (kid, sid, rand) => keyring.mac(kid, `csrf\n${sid}\n${rand}`)
  const issueCsrfToken = sid => {
    const rand = crypto.randomBytes(16).toString('base64url')
    return `${keyring.active}.${rand}.${tag(keyring.active, sid, rand)}`
  }
  const verifyCsrfToken = (rawToken, bindings) => {
    const [kid, rand, sig] = String(rawToken || '').split('.')
    if (!kid || !rand || !sig) return false
    const list = Array.isArray(bindings) ? bindings.filter(Boolean) : (bindings ? [bindings] : [])
    return list.some(sid => {
      const expected = tag(kid, sid, rand)
      return Boolean(expected) && same(sig, expected)
    })
  }
  function requireCsrf(customHeader = 'x-admin-action', { allowedHosts = [], sessionId = null, resolveBindings = null } = {}) {
    return (req, res, next) => {
      if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next()
      const block = () => res.status(403).json({ error: 'CSRF_BLOCKED' })
      const getH = k => req.get?.(k) || req.headers?.[k.toLowerCase()]
      if (customHeader && getH(customHeader) !== '1') return block()
      const sfs = getH('sec-fetch-site')
      if (sfs && sfs !== 'same-origin' && sfs !== 'none') return block()
      const origin = getH('origin')
      if (origin) {
        let host
        try { host = new URL(origin).host } catch { return block() }
        if (![req.edgeHost || getH('host'), ...allowedHosts].filter(Boolean).includes(host)) return block()
      }
      if (sessionId || resolveBindings) {
        const bindings = resolveBindings ? resolveBindings(req) : sessionId(req)
        if (!verifyCsrfToken(getH('x-csrf-token'), bindings)) return block()
      }
      next()
    }
  }
  return { issueCsrfToken, verifyCsrfToken, requireCsrf }
}

const HTML = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }
const CONTROL_BIDI_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype'])

export const escapeHtml = v => String(v ?? '').replace(/[&<>"']/g, c => HTML[c])
export const jsonForScript = v => JSON.stringify(v ?? null).replace(/[<>&\u2028\u2029]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'))
export function safeHref(v) {
  const s = String(v ?? '').trim()
  return /^(https?:\/\/|mailto:|\/(?![\/\\])|#)/i.test(s) && !/[\u0000-\u001f]/.test(s) ? s : '#'
}

export function sanitizePlainText(val, maxLen = 128) {
  if (typeof val !== 'string') return ''
  return val.replace(CONTROL_BIDI_RE, '').trim().slice(0, maxLen)
}

export function pickFields(input, schema) {
  if (!input || typeof input !== 'object') return null
  const out = {}
  for (const [name, { max = 256, pattern, optional = false }] of Object.entries(schema)) {
    const v = Object.prototype.hasOwnProperty.call(input, name) ? input[name] : undefined
    if (v === undefined && optional) continue
    if (typeof v !== 'string' || !v || v.length > max || CONTROL_BIDI_RE.test(v)) return null
    if (pattern && !pattern.test(v)) return null
    out[name] = v
  }
  return out
}

export function sanitizeJsonDeep(val, depth = 0) {
  if (depth > 12 || val === null || val === undefined) return val
  if (typeof val === 'string') return val.replace(CONTROL_BIDI_RE, '').slice(0, 16384)
  if (typeof val === 'number' || typeof val === 'boolean') return val
  if (Array.isArray(val)) return val.map(x => sanitizeJsonDeep(x, depth + 1))
  if (typeof val === 'object') {
    const out = Object.create(null)
    for (const [k, v] of Object.entries(val)) {
      if (!DANGEROUS_KEYS.has(k)) out[k] = sanitizeJsonDeep(v, depth + 1)
    }
    return Object.assign({}, out)
  }
  return undefined
}
