// Cloudflare Worker 边缘防御 + 扫描路径边缘拦截 + 休眠容器自动唤醒脚本
// 特点：
// 1. 边缘路径与方法白名单：常见自动化扫描路径 (/.env, /.git, /wp-admin, *.php 等) 在边缘直接返回 404，不唤醒也不消耗后端容器资源。
// 2. 注入真实客户端 IP (X-Client-IP) 与源站共享密钥 (X-Origin-Secret)。

const SUBDOMAIN = 'REPLACE_WITH_YOUR_CONTAINER_SUBDOMAIN'
const TARGET = `https://${SUBDOMAIN}.containers.snapdeploy.app`
const WAKE_API = `https://snapdeploy.dev/api/public/wake/${SUBDOMAIN}`

const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PATCH', 'DELETE', 'OPTIONS'])
const BLOCKED_PATH_RE = /(\/\.(env|git|svn|htaccess|DS_Store)|\/(wp-admin|wp-login|phpmyadmin|cgi-bin|actuator|vendor)\b|\.(php|asp|aspx|jsp|sql|bak|zip|tar|gz)$)/i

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
    // 边缘直接拦截常见自动化扫描路径，避免唤醒后端容器
    if (BLOCKED_PATH_RE.test(incomingUrl.pathname)) {
      return new Response('Not Found', { status: 404, headers: { 'Cache-Control': 'public, max-age=300' } })
    }

    const targetUrl = new URL(TARGET)
    const url = new URL(incomingUrl.pathname + incomingUrl.search, targetUrl)

    const headers = new Headers(request.headers)
    headers.set('Host', targetUrl.host)
    headers.set('X-Edge-Host', incomingUrl.host)
    headers.set('X-Forwarded-Host', incomingUrl.host)

    const clientIp = request.headers.get('CF-Connecting-IP') || ''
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
        fetch(WAKE_API, {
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
