// 正式《账号安全投诉与风控记录核查报告单》确定性元数据与离线独立 HTML 导出器
const PLATFORM_META = {
  wechat: ['微信 (WeChat)', 'WECHAT TRUST & SAFETY AUDIT', '微信平台安全风控合规同步中心', '微信安全风控合规核验中心', '#07c160'],
  qq: ['腾讯 QQ', 'TENCENT QQ SECURITY AUDIT', 'QQ 平台安全风控合规同步中心', 'QQ安全风控合规核验中心', '#0099ff'],
  douyin: ['抖音 (Douyin)', 'DOUYIN CONTENT RISK AUDIT', '抖音社区安全与风控合规同步中心', '抖音社区安全风控核验中心', '#fe2c55'],
  kuaishou: ['快手 (Kuaishou)', 'KUAISHOU TRUST & SAFETY AUDIT', '快手社区安全风控合规同步中心', '快手社区安全风控核验中心', '#ff4906'],
  xiaohongshu: ['小红书 (RED)', 'XIAOHONGSHU COMMUNITY AUDIT', '小红书社区合规与风控同步中心', '小红书社区合规核验专用章', '#ff2442']
}

const HTML_ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => HTML_ESC[c])
const pad2 = n => String(n).padStart(2, '0')

function fmtBeijing(ms) {
  const d = new Date(ms + 8 * 3600 * 1000)
  return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}`
}

export function computeDigestHex(text) {
  let h1 = 0xdeadbeef ^ text.length, h2 = 0x41c6ce57 ^ text.length
  let h3 = 0x9e3779b9 ^ text.length, h4 = 0x85ebca6b ^ text.length
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i)
    h1 = Math.imul(h1 ^ ch, 2654435761); h2 = Math.imul(h2 ^ ch, 1597334677)
    h3 = Math.imul(h3 ^ (ch << 3), 2246822519); h4 = Math.imul(h4 ^ (ch << 5), 3266489917)
  }
  const hex = n => (n >>> 0).toString(16).padStart(8, '0')
  return (hex(h1) + hex(h2) + hex(h3) + hex(h4) + hex(h1 ^ h3) + hex(h2 ^ h4) + hex(h1 + h4) + hex(h2 + h3)).toUpperCase()
}

export function buildWatermarkDataUri(centerName) {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="250" height="175"><g transform="rotate(-24 125 88)" fill="#0f172a" fill-opacity="0.038" font-family="sans-serif" font-size="11.5" font-weight="600"><text x="12" y="68">${esc(centerName)}</text><text x="20" y="132">INTERNAL AUDIT · 仅供授权核验</text></g></svg>`
  return `url("data:image/svg+xml;utf8,${encodeURIComponent(svg)}")`
}

export function buildAuditReportModel({ platform, account, records = [] }) {
  const key = platform?.key || 'wechat'
  const [full, en, center, seal, color] = PLATFORM_META[key] || PLATFORM_META.wechat
  const now = Date.now(), issuedAt = fmtBeijing(now), endDay = issuedAt.slice(0, 10)
  const startDay = fmtBeijing(now - 29 * 86400 * 1000).slice(0, 10)
  const count = records.length
  const [riskDot, riskText] = count === 0
    ? ['#10b981', '正常 · 未见异常投诉信号']
    : count <= 2
      ? ['#0284c7', '低度关注 · 常规被动交互留痕']
      : count <= 5
        ? ['#d97706', '中度关注 · 建议规范近期交互']
        : ['#dc2626', '高度关注 · 存在集中投诉信号']

  const digestHex = computeDigestHex(JSON.stringify([key, String(account || '').toLowerCase(), records.map(x => [x.recordNo, x.time])]))
  const codePrefix = (records[0]?.recordNo || '').split('-')[0] || `${key.slice(0, 3).toUpperCase()}A`
  const serialNo = `RPT-${codePrefix}-${endDay.replace(/-/g, '')}-${digestHex.slice(0, 6)}`
  const summary = count === 0
    ? `经 ${center} 多节点日志交叉比对与投诉通道回溯核验，目标账号（${account}）在当前 30 日统计周期内运行状态平稳，未检索到有效投诉工单或风控异常触发记录。`
    : `经 ${center} 多节点日志交叉比对与关系链回溯核验，目标账号（${account}）在当前统计周期内共检索到 ${count} 条关联投诉/风控留痕记录。全部记录均已完成来源通道校验与发起方隐私强脱敏归档，具体工单明细如下：`

  return {
    full, en, center, seal, color,
    accountLabel: `目标${platform?.accountLabel || '账号'}`,
    account: String(account || ''),
    records, count,
    countText: count ? `共 ${count} 条有效记录` : '0 条（未检测到异常）',
    periodText: `${startDay} 至 ${endDay}`,
    issuedAt,
    sealDate: endDay.replace(/-/g, '.'),
    serialNo, riskDot, riskText, summary, digestHex,
    watermarkUri: buildWatermarkDataUri(center)
  }
}

export function exportPaperElementAsHtml(paperNode, model) {
  if (!paperNode) return
  const styles = Array.from(document.querySelectorAll('style,link[rel="stylesheet"]'))
    .map(n => (n.tagName === 'STYLE' ? `<style>${n.textContent}</style>` : ''))
    .join('')
  const serialized = new XMLSerializer().serializeToString(paperNode)
  const doc = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>核查报告单 - ${esc(model.account)}</title>${styles}<style>body{margin:0;padding:20px 10px;background:#eef1f5}@media print{body{background:#fff;padding:0}.dl-bar{display:none!important}.report-paper{max-width:100%!important;border:none!important;box-shadow:none!important}}</style></head><body><div class="dl-bar" style="max-width:760px;margin:0 auto 12px;display:flex;justify-content:space-between;align-items:center;background:#fff;padding:8px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:12px"><span>账号安全投诉与风控记录核查档案单</span><button onclick="window.print()" style="background:#0f172a;color:#fff;border:0;padding:6px 12px;border-radius:6px;cursor:pointer;font-weight:600">打印 / 另存 PDF</button></div>${serialized}</body></html>`
  const url = URL.createObjectURL(new Blob([doc], { type: 'text/html;charset=utf-8' }))
  const a = document.createElement('a')
  a.href = url
  a.download = `核查报告单_${model.account || 'report'}.html`
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1500)
}
