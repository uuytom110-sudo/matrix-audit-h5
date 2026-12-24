// Cloudflare Worker 边缘抗 AI 爆破网关 + 扫描器零成本拦截 + 休眠容器自动唤醒脚本
// 特点（100% 兼容 Cloudflare Free 免费套餐，无需绑定 KV / Durable Objects）：
// 1. 边缘路径与方法白名单：常见漏洞扫描路径 (/.env, /.git, /wp-admin, /swagger, *.php 等) 在边缘直接 404，不唤醒后端容器。
// 2. 边缘反自动化与跨站护盾：在边缘 POP 节点直接拦截常见爆破脚本 UA、非 JSON 写请求与跨站 Sec-Fetch-Site，零后端算力消耗。
// 3. 边缘 Isolate 内存防洪限流：单节点内存滑动计数拦截单 IP 与同 C 段 /24 高频鉴权洪泛，超限直接在边缘返回 429。
// 4. 源站防绕过信任链：剥离客户端伪造头，注入真实 CF-Connecting-IP (X-Client-IP) 与共享密钥 (X-Origin-Secret)。

const SUBDOMAIN = 'REPLACE_WITH_YOUR_CONTAINER_SUBDOMAIN'

const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PATCH', 'DELETE', 'OPTIONS'])
const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const BLOCKED_PATH_RE = /(\/\.(env|git|svn|aws|ssh|vscode|htaccess|DS_Store)|\/(wp-admin|wp-login|phpmyadmin|cgi-bin|actuator|vendor|swagger|api-docs|graphql|server-status|debug)\b|\.(php|asp|aspx|jsp|sql|bak|zip|tar|gz|yml|yaml|ini|log)$)/i
const BOT_UA_RE = /\b(sqlmap|nikto|nuclei|masscan|zgrab|python-requests|python-urllib|aiohttp|httpx|go-http-client|scrapy|curl\/|wget\/)\b|headlesschrome|phantomjs|puppeteer|playwright|selenium/i

// 边缘 Isolate 内存轻量限流桶（上限 2048 键自动淘汰，零外部存储依赖）
const EDGE_BUCKETS = new Map()

function getSubnet(ip) {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/)
  if (m) return `${m[1]}.${m[2]}.${m[3]}.0/24`
  if (ip.includes(':')) return ip.split(':').slice(0, 4).join(':') + '::/64'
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
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f7f9;font-family:-applesystem,"PingFang SC",sans-serif;color:#0f172a}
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

    // 1. 边缘直接拦截自动化漏洞扫描路径
    if (BLOCKED_PATH_RE.test(pathname)) {
      return new Response('Not Found', { status: 404, headers: { 'Cache-Control': 'public, max-age=600' } })
    }

    const clientIp = request.headers.get('CF-Connecting-IP') || ''

    // 2. API 边缘写保护与抗 AI 爆破前置过滤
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
        if (BOT_UA_RE.test(ua)) {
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
    const url = new URL(pathname + incomingUrl.search, targetUrl)

    // 3. 净化请求头并注入可信边缘身份
    const headers = new Headers(request.headers)
    headers.delete('X-Client-IP')
    headers.delete('X-Origin-Secret')
    headers.set('Host', targetUrl.host)
    headers.set('X-Edge-Host', incomingUrl.host)
    headers.set('X-Forwarded-Host', incomingUrl.host)
    if (clientIp) headers.set('X-Client-IP', clientIp)
    if (env?.ORIGIN_SECRET) headers.set('X-Origin-Secret', env.ORIGIN_SECRET)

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
