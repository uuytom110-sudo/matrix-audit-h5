// Cloudflare Worker 边缘防御网关 + HMAC 源站签名证明 + 零 KV 内存防洪限流 + 休眠容器自动唤醒脚本
// 环环相扣特性（100% 兼容 Cloudflare Free 免费套餐）：
// 1. P0 源站强认证信任链：注入 X-Origin-Secret，并自动对 (Method + Path + 真实客户端 IP + 时间戳) 计算 HMAC-SHA256 签名 (X-Edge-Ts / X-Edge-Sig)，防止中间节点篡改 IP 或重放。
// 2. 边缘零成本扫描拦截：常见探测路径在边缘直接 404，不唤醒后端容器。
// 3. 边缘反自动化与跨站护盾：边缘 POP 直接拦截非浏览器工具 UA、非 JSON 写请求与跨站 Sec-Fetch-Site。
// 4. 边缘 Isolate 内存防洪限流：单节点内存滑动计数拦截单 IP 与同子网 (/24 & /64) 高频鉴权洪泛。

const SUBDOMAIN = 'REPLACE_WITH_YOUR_CONTAINER_SUBDOMAIN'

const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PATCH', 'DELETE', 'OPTIONS'])
const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const BLOCKED_PATH_RE = /(\/\.(env|git|svn|aws|ssh|vscode|htaccess|DS_Store)|\/(wp-admin|wp-login|phpmyadmin|cgi-bin|actuator|vendor|swagger|api-docs|graphql|server-status|debug)\b|\.(php|asp|aspx|jsp|sql|bak|zip|tar|gz|yml|yaml|ini|log)$)/i
const AUTOMATION_UA_RE = /\b(nikto|nuclei|masscan|zgrab|python-requests|python-urllib|aiohttp|httpx|go-http-client|scrapy|curl\/|wget\/)\b|headlesschrome|phantomjs|puppeteer|playwright|selenium/i

const EDGE_BUCKETS = new Map()
const enc = new TextEncoder()
let cachedHmacKey = null
let cachedSecretRaw = ''

function getSubnet(ip) {
  const clean = ip.replace(/^::ffff:/i, '')
  const m = clean.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/)
  if (m) return `${m[1]}.${m[2]}.${m[3]}.0/24`
  if (clean.includes(':')) return clean.toLowerCase().split(':').slice(0, 4).join(':') + '::/64'
  return ''
}

function edgeRateHit(key, limit, windowMs = 60000) {
  const now = Date.now()
  if (EDGE_BUCKETS.size > 2048) {
    for (const [k, v] of EDGE_BUCKETS) {
      if (v.exp <= now || EDGE_BUCKETS.size > 1536) EDGE_BUCKETS.delete(k)
    }
  }
  const cur = EDGE_BUCKETS.get(key)
  if (!cur || cur.exp <= now) {
    EDGE_BUCKETS.set(key, { cnt: 1, exp: now + windowMs })
    return true
  }
  cur.cnt += 1
  return cur.cnt <= limit
}

async function signEdgeRequest(secret, method, pathWithSearch, clientIp, ts) {
  if (cachedSecretRaw !== secret || !cachedHmacKey) {
    cachedHmacKey = await crypto.subtle.importKey(
      'raw',
      enc.encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    )
    cachedSecretRaw = secret
  }
  const normIp = clientIp.replace(/^::ffff:/i, '').trim()
  const payload = `EDGE-V1\n${method.toUpperCase()}\n${pathWithSearch}\n${normIp}\n${ts}`
  const mac = await crypto.subtle.sign('HMAC', cachedHmacKey, enc.encode(payload))
  return [...new Uint8Array(mac)].map(b => b.toString(16).padStart(2, '0')).join('')
}

function jsonError(status, error, extraHeaders = {}) {
  return new Response(JSON.stringify({ error }), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders }
  })
}

const WAKE_HTML = `<!doctype html>
<html lang="zh-CN"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>正在连接服务...</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f7f9;font-family:-apple-system,"PingFang SC",sans-serif;color:#0f172a}
  .box{background:#fff;padding:28px 24px;border-radius:20px;box-shadow:0 8px 28px rgba(15,23,42,.08);text-align:center;max-width:320px;width:90%}
  .sp{width:34px;height:34px;border:3px solid #e2e8f0;border-top-color:#07c160;border-radius:50%;margin:0 auto 14px;animation:r .8s linear infinite}
  @keyframes r{to{transform:rotate(360deg)}}
  h3{margin:0 0 8px;font-size:17px}
  p{margin:0;font-size:13px;color:#64748b;line-height:1.6}
</style></head><body><div class="box">
  <div class="sp"></div>
  <h3>正在唤醒监控节点</h3>
  <p id="t">服务正在冷启动，预计需要 30–60 秒，就绪后自动进入页面...</p>
</div><script>
  let s = 0
  setInterval(() => {
    s++
    document.getElementById('t').textContent = '服务正在启动中（已等待 ' + s + ' 秒），就绪后自动跳转...'
  }, 1000)
  async function check() {
    try {
      const r = await fetch('/api/health', { cache: 'no-store' })
      if (r.ok) return location.reload()
    } catch {}
    setTimeout(check, 3000)
  }
  setTimeout(check, 3000)
</script></body></html>`

export default {
  async fetch(request, env, ctx) {
    if (!ALLOWED_METHODS.has(request.method)) {
      return new Response('Method Not Allowed', { status: 405 })
    }

    const incomingUrl = new URL(request.url)
    const pathname = incomingUrl.pathname
    const pathWithSearch = pathname + incomingUrl.search

    if (BLOCKED_PATH_RE.test(pathname)) {
      return new Response('Not Found', { status: 404, headers: { 'Cache-Control': 'public, max-age=600' } })
    }

    const clientIp = (request.headers.get('CF-Connecting-IP') || '').trim()

    if (pathname.startsWith('/api/') && WRITE_METHODS.has(request.method)) {
      const sfs = (request.headers.get('Sec-Fetch-Site') || '').toLowerCase()
      if (sfs && sfs !== 'same-origin' && sfs !== 'none') {
        return jsonError(403, 'CSRF_BLOCKED')
      }
      if (request.method !== 'DELETE') {
        const ct = (request.headers.get('Content-Type') || '').toLowerCase()
        if (!ct.includes('application/json')) {
          return jsonError(415, 'UNSUPPORTED_MEDIA_TYPE')
        }
      }
      if (pathname.startsWith('/api/auth/') || pathname.startsWith('/api/admin/')) {
        const ua = request.headers.get('User-Agent') || ''
        if (AUTOMATION_UA_RE.test(ua)) {
          return jsonError(403, 'BOT_DETECTED')
        }
        if (clientIp) {
          const isAdminAuth = pathname.startsWith('/api/admin/login')
          const ipOk = edgeRateHit(`ip:${isAdminAuth ? 'adm' : 'auth'}:${clientIp}`, isAdminAuth ? 8 : 24)
          const subnet = getSubnet(clientIp)
          const subOk = !subnet || edgeRateHit(`sub:${isAdminAuth ? 'adm' : 'auth'}:${subnet}`, isAdminAuth ? 16 : 60)
          if (!ipOk || !subOk) {
            return jsonError(429, 'RATE_LIMITED', { 'Retry-After': '60' })
          }
        }
      }
    }

    const sub = env?.CONTAINER_SUBDOMAIN || SUBDOMAIN
    const targetUrl = new URL(`https://${sub}.containers.snapdeploy.app`)
    const wakeApi = `https://snapdeploy.dev/api/public/wake/${sub}`
    const url = new URL(pathWithSearch, targetUrl)

    // 剥离一切外部伪造代理头，重新注入经过 HMAC 签名的可信边缘身份
    const headers = new Headers(request.headers)
    headers.delete('X-Client-IP')
    headers.delete('X-Origin-Secret')
    headers.delete('X-Edge-Ts')
    headers.delete('X-Edge-Sig')
    headers.set('Host', targetUrl.host)
    headers.set('X-Edge-Host', incomingUrl.host)
    headers.set('X-Forwarded-Host', incomingUrl.host)
    headers.set('X-Forwarded-Proto', incomingUrl.protocol.replace(':', ''))
    if (clientIp) headers.set('X-Client-IP', clientIp)

    if (env?.ORIGIN_SECRET) {
      const ts = String(Date.now())
      const sig = await signEdgeRequest(env.ORIGIN_SECRET, request.method, pathWithSearch, clientIp, ts)
      headers.set('X-Origin-Secret', env.ORIGIN_SECRET)
      headers.set('X-Edge-Ts', ts)
      headers.set('X-Edge-Sig', sig)
    }

    const res = await fetch(url.toString(), {
      method: request.method,
      headers,
      body: request.method === 'GET' || request.method === 'HEAD' ? undefined : request.body,
      redirect: 'manual'
    })

    if (res.status === 503) {
      ctx.waitUntil(
        fetch(wakeApi, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' }
        }).catch(() => {})
      )
      const accept = request.headers.get('accept') || ''
      if (request.method === 'GET' && accept.includes('text/html')) {
        return new Response(WAKE_HTML, {
          status: 503,
          headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }
        })
      }
    }

    return res
  }
}
