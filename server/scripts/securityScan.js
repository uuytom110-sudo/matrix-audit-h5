// P3 验证体系 (4)：零依赖自动化静态安全、运行期基线与构建产物合规扫描器
import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { createWebDefenseKit, STRICT_CSP } from '../../defense-template/server/defenseKit.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(__dirname, '../..')

let issues = 0
function audit(name, ok, detail = '') {
  console.log(ok ? 'PASS [SecScan]' : 'FAIL [SecScan]', name, detail ? `(${detail})` : '')
  if (!ok) {
    issues++
    process.exitCode = 1
  }
}

function walkFiles(dir, exts) {
  const out = []
  if (!fs.existsSync(dir)) return out
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) out.push(...walkFiles(full, exts))
    else if (exts.some(e => entry.name.endsWith(e))) out.push(full)
  }
  return out
}

// 1. 扫描前端 Vue/JS、边缘 Worker 与后台 HTML 是否存在危险动态执行、DOM 注入或明文边缘密钥头
const uiAndRuntimeFiles = [
  ...walkFiles(path.join(ROOT, 'src'), ['.js', '.vue']),
  ...walkFiles(path.join(ROOT, 'defense-template'), ['.js']),
  path.join(ROOT, 'deploy/cloudflare-worker.js'),
  path.join(ROOT, 'server/admin/index.html')
]
const unsafeSinks = []
for (const file of uiAndRuntimeFiles) {
  const rel = path.relative(ROOT, file)
  const text = fs.readFileSync(file, 'utf8')
  const stripped = text.replace(/\/\/.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '')
  if (/(?<!\.)\beval\s*\(/.test(stripped) || /\bnew\s+Function\s*\(/.test(stripped)) unsafeSinks.push(`${rel}:eval/Function`)
  if (/\.(innerHTML|outerHTML)\s*=/.test(stripped) || /\bdocument\.write\s*\(/.test(stripped) || /\bv-html\s*=/.test(stripped)) {
    unsafeSinks.push(`${rel}:unsafeDOM`)
  }
  if (/\.set\s*\(\s*['"]x-origin-secret['"]/i.test(stripped)) {
    unsafeSinks.push(`${rel}:plaintextOriginHeader`)
  }
}
audit('前端/边缘网关/后台零 eval / innerHTML / v-html 危险注入点且零明文 X-Origin-Secret 传输', unsafeSinks.length === 0, unsafeSinks.join(', '))

// 2. 扫描 /admin HTML 是否彻底移除了内联 style="..." 属性（保障 style-src 零 unsafe-inline CSP 不报错）
const adminHtml = fs.readFileSync(path.join(ROOT, 'server/admin/index.html'), 'utf8')
const hasInlineStyleAttr = /\sstyle\s*=\s*["']/i.test(adminHtml)
const hasStyleNonce = /<style\s+nonce="__CSP_NONCE__"/i.test(adminHtml)
const hasScriptNonce = /<script\s+nonce="__CSP_NONCE__"/i.test(adminHtml)
audit('/admin 页面零内联 style 属性且脚本/样式全部绑定动态 Nonce', !hasInlineStyleAttr && hasStyleNonce && hasScriptNonce)

// 3. 运行期安全基线校验（STRICT_CSP 默认零 unsafe-inline + 生产态 fail-closed）
let failClosedOk = !/unsafe-inline|unsafe-eval/i.test(STRICT_CSP)
const prevEnv = process.env.NODE_ENV
try {
  process.env.NODE_ENV = 'production'
  let threwMissing = false, threwWeak = false
  try { createWebDefenseKit({ originSecret: '', keyring: 'k1:' + 'a'.repeat(64) }) } catch { threwMissing = true }
  try { createWebDefenseKit({ originSecret: 'replace-with-placeholder-0123456789abcdef', keyring: 'k1:' + 'a'.repeat(64) }) } catch { threwWeak = true }
  failClosedOk = failClosedOk && threwMissing && threwWeak
} finally {
  process.env.NODE_ENV = prevEnv
}
audit('防御核心 STRICT_CSP 零 unsafe-inline 且生产态默认 fail-closed 强校验通过', failClosedOk)

// 4. 扫描 Dockerfile 最小权限配置 (非 root 运行 + 剥离 devDependencies)
const dockerfile = fs.readFileSync(path.join(ROOT, 'Dockerfile'), 'utf8')
audit(
  'Dockerfile 已启用非特权 USER node 且生产镜像剥离开发依赖',
  /^\s*USER\s+node\b/m.test(dockerfile) && dockerfile.includes('npm prune --omit=dev')
)

// 5. 扫描 Git 追踪列表零敏感文件泄露
const tracked = execFileSync('git', ['ls-files'], { cwd: ROOT }).toString('utf8').trim().split('\n').filter(Boolean)
const leakedFiles = tracked.filter(f =>
  f === '.env' ||
  f === 'tokens.txt' ||
  f.endsWith('.db') ||
  f.endsWith('.db-wal') ||
  f.endsWith('.log')
)
audit('Git 版本库追踪列表零敏感凭证/数据库/日志文件', leakedFiles.length === 0, leakedFiles.join(', '))

// 6. 扫描生产构建产物 dist/ 轻量化预算、零 SourceMap 与关键协议头混淆隐匿度
const distAssets = path.join(ROOT, 'dist/assets')
if (fs.existsSync(distAssets)) {
  const files = fs.readdirSync(distAssets)
  const maps = files.filter(f => f.endsWith('.map'))
  const jsFiles = files.filter(f => f.endsWith('.js'))
  let totalBytes = 0
  let allJs = ''
  for (const f of jsFiles) {
    const buf = fs.readFileSync(path.join(distAssets, f))
    totalBytes += buf.length
    allJs += buf.toString('utf8')
  }
  const hiddenTokens = ['X-Envelope-Id', 'X-PoW-Nonce', 'X-Timestamp', '/api/auth/handshake', 'matrix-envelope-hs-v1', 'WXJC']
  const exposed = hiddenTokens.filter(t => allJs.includes(t))
  audit(
    '生产构建产物轻量化 (<175KB，含零依赖 PDF/长图直出引擎)、零 SourceMap 且加密协议头/词库 100% 隐匿',
    maps.length === 0 && totalBytes > 0 && totalBytes < 175 * 1024 && exposed.length === 0,
    `${(totalBytes / 1024).toFixed(1)}KB`
  )
}

if (issues === 0) {
  console.log('AUTOMATED SECURITY SCAN PASSED WITH 0 ISSUES!')
}
