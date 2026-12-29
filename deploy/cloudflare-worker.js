// Cloudflare Worker 边缘抗 AI 爆破网关 (v2.3 Unified)
// 1. 强制校验 env.ORIGIN_SECRET (>=32 位，支持逗号分隔双密钥平滑轮换)，密钥本身永不上线路（只发送 X-Edge-Auth: v1.<ts>.<hmac>）
// 2. 修复 new URL('//evil.com/x', base) 主机覆写漏洞，剥离全部可伪造代理头
// 3. 边缘路径/方法/UA/跨站拦截 + Isolate 内存 IP/子网限流（IPv4 /24、IPv6 /48 与源站严格对齐）+ 休眠容器自动唤醒

const SUBDOMAIN = 'REPLACE_WITH_YOUR_CONTAINER_SUBDOMAIN'
const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PATCH', 'DELETE', 'OPTIONS'])
const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const BLOCKED_PATH_RE = /(\/\.(env|git|svn|aws|ssh|vscode|htaccess|DS_Store)|\/(wp-admin|wp-login|phpmyadmin|cgi-bin|actuator|vendor|swagger|api-docs|graphql|server-status|debug)\b|\.(php|asp|aspx|jsp|sql|bak|zip|tar|gz|yml|yaml|ini|log)$)/i
const BOT_UA_RE = /\b(sqlmap|nikto|nuclei|masscan|zgrab|python-requests|python-urllib|aiohttp|httpx|go-http-client|scrapy|curl\/|wget\/)\b|headlesschrome|phantomjs|puppeteer|playwright|selenium/i
const STRIP_HEADERS = ['X-Client-IP', 'X-Origin-Secret', 'X-Edge-Auth', 'X-Edge-Host', 'X-Forwarded-Host', 'X-Forwarded-For', 'X-Real-IP', 'Forwarded', 'True-Client-IP']

const EDGE_BUCKETS = new Map()
const enc = new TextEncoder()
let cachedSecret = ''
let cachedKey = null

function normalizeEdgeIp(raw) {
  let s = String(raw || '').trim()
  if (!s) return ''
  if (s.startsWith('[')) {
    const close = s.indexOf(']')
    if (close > 1) s = s.slice(1, close)
  }
  return s.split('%')[0].toLowerCase().replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/, '')
}

function getSubnet(ip) {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/)
  if (m) return `${m[1]}.${m[2]}.${m[3]}.0/24`
  if (!ip.includes(':')) return ''
  const [head, tail = ''] = ip.split('::')
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : []
  return [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b].slice(0, 3).join(':') + '::/48'
}

async function signEdge(secret, parts) {
  const subtle = globalThis.crypto.subtle
  if (cachedSecret !== secret || !cachedKey) {
    cachedKey = await subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
    cachedSecret = secret
  }
  const mac = await subtle.sign('HMAC', cachedKey, enc.encode(['v1', ...parts].join('\n')))
  return `v1.${parts[0]}.${[...new Uint8Array(mac)].map(b => b.toString(16).padStart(2, '0')).join('')}`
}

function edgeRateHit(key, limit, windowMs = 60000) {
  const now = Date.now()
  if (EDGE_BUCKETS.size > 2048) {
    for (const [k, v] of EDGE_BUCKETS) if (v.exp <= now || EDGE_BUCKETS.size > 1536) EDGE_BUCKETS.delete(k)
  }
  const cur = EDGE_BUCKETS.get(key)
  if (!cur || cur.exp <= now) { EDGE_BUCKETS.set(key, { cnt: 1, exp: now + windowMs }); return true }
  cur.cnt += 1
  return cur.cnt <= limit
}

function jsonError(status, error, extraHeaders = {}) {
  return new Response(JSON.stringify({ error }), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders }
  })
}

const WAKE_HTML = `<!doctype html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>正在连接服务...</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f7f9;font-family:-apple-system,"PingFang SC",sans-serif;color:#0f172a}.box{background:#fff;padding:28px 24px;border-radius:20px;box-shadow:0 8px 28px rgba(15,23,42,.08);text-align:center;max-width:320px;width:90%}.sp{width:34px;height:34px;border:3px solid #e2e8f0;border-top-color:#07c160;border-radius:50%;margin:0 auto 14px;animation:r .8s linear infinite}@keyframes r{to{transform:rotate(360deg)}}h3{margin:0 0 8px;font-size:17px}p{margin:0;font-size:13px;color:#64748b;line-height:1.6}</style></head><body><div class="box"><div class="sp"></div><h3>正在唤醒监控节点</h3><p id="t">服务正在冷启动，预计需要 30–60 秒，就绪后自动进入页面...</p></div><script>let s=0;setInterval(()=>{s++;document.getElementById('t').textContent='服务正在启动中（已等待 '+s+' 秒），就绪后自动跳转...'},1000);async function check(){try{const r=await fetch('/api/health',{cache:'no-store'});if(r.ok)return location.reload()}catch{}setTimeout(check,3000)}setTimeout(check,3000)</script></body></html>`

export default {
  async fetch(request, env, ctx) {
    if (!ALLOWED_METHODS.has(request.method)) return new Response('Method Not Allowed', { status: 405 })
    const incomingUrl = new URL(request.url)
    const pathname = incomingUrl.pathname
    if (BLOCKED_PATH_RE.test(pathname)) {
      return new Response('Not Found', { status: 404, headers: { 'Cache-Control': 'public, max-age=600' } })
    }

    const clientIp = normalizeEdgeIp(request.headers.get('CF-Connecting-IP') || '')
    if (pathname.startsWith('/api/') && WRITE_METHODS.has(request.method)) {
      const sfs = (request.headers.get('Sec-Fetch-Site') || '').toLowerCase()
      if (sfs && sfs !== 'same-origin' && sfs !== 'none') return jsonError(403, 'CSRF_BLOCKED')
      if (request.method !== 'DELETE' && !(request.headers.get('Content-Type') || '').toLowerCase().includes('application/json')) {
        return jsonError(415, 'UNSUPPORTED_MEDIA_TYPE')
      }
      if (pathname.startsWith('/api/auth/') || pathname.startsWith('/api/admin/')) {
        if (BOT_UA_RE.test(request.headers.get('User-Agent') || '')) return jsonError(403, 'BOT_DETECTED')
        if (clientIp) {
          const isAdminAuth = pathname.startsWith('/api/admin/login')
          const ipOk = edgeRateHit(`ip:${isAdminAuth ? 'adm' : 'auth'}:${clientIp}`, isAdminAuth ? 8 : 24)
          const subnet = getSubnet(clientIp)
          const subOk = !subnet || edgeRateHit(`sub:${isAdminAuth ? 'adm' : 'auth'}:${subnet}`, isAdminAuth ? 16 : 60)
          if (!ipOk || !subOk) return jsonError(429, 'RATE_LIMITED', { 'Retry-After': '60' })
        }
      }
    }

    const secret = (env?.ORIGIN_SECRET || '').split(',')[0].trim()
    if (secret.length < 32) return jsonError(500, 'EDGE_MISCONFIGURED')

    const sub = env?.CONTAINER_SUBDOMAIN || SUBDOMAIN
    const targetUrl = new URL(env?.ORIGIN_URL || `https://${sub}.containers.snapdeploy.app`)
    const wakeApi = `https://snapdeploy.dev/api/public/wake/${sub}`
    const url = new URL(targetUrl.origin + pathname + incomingUrl.search)

    const headers = new Headers(request.headers)
    for (const h of STRIP_HEADERS) headers.delete(h)
    headers.set('Host', targetUrl.host)
    headers.set('X-Edge-Host', incomingUrl.host)
    headers.set('X-Forwarded-Proto', incomingUrl.protocol.replace(':', ''))
    if (clientIp) {
      headers.set('X-Client-IP', clientIp)
      headers.set('X-Edge-Auth', await signEdge(secret, [Date.now(), clientIp, request.method.toUpperCase(), url.pathname + url.search, incomingUrl.host]))
    }

    const hasBody = request.method !== 'GET' && request.method !== 'HEAD' && request.body != null
    const res = await fetch(url.toString(), {
      method: request.method,
      headers,
      body: hasBody ? request.body : undefined,
      ...(hasBody ? { duplex: 'half' } : {}),
      redirect: 'manual'
    })

    if (res.status === 503) {
      ctx?.waitUntil?.(fetch(wakeApi, { method: 'POST', headers: { 'Content-Type': 'application/json' } }).catch(() => {}))
      if (request.method === 'GET' && (request.headers.get('accept') || '').includes('text/html')) {
        return new Response(WAKE_HTML, { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } })
      }
    }
    return res
  }
}
