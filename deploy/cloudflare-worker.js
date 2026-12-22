// Cloudflare Worker 边缘反向代理 + 休眠容器自动唤醒脚本
// 用法：在 Cloudflare Workers 中粘贴本代码，将 SUBDOMAIN 替换为实际容器子域名，
// 并在 Worker -> Domains 中绑定自定义域名（如 app.yourdomain.com）。
// 若启用源站防直连保护，在 Worker Variables 和容器环境变量中同时配置相同的 ORIGIN_SECRET。

const SUBDOMAIN = 'REPLACE_WITH_YOUR_CONTAINER_SUBDOMAIN'
const TARGET = `https://${SUBDOMAIN}.containers.snapdeploy.app`
const WAKE_API = `https://snapdeploy.dev/api/public/wake/${SUBDOMAIN}`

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
    const incomingUrl = new URL(request.url)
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
