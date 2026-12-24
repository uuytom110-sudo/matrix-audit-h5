# 通用全栈 Web 防御与防抓包复用模板 (`web-defense-template`)

本模板从生产实战项目中提炼，解耦了全部业务逻辑，可**开箱即用接入任意 Node.js (Express) + 前端 (Vue / React / Next / 原生 JS) 项目**，一站式提供防抓包明文泄露、防自动化脚本穷举、防重放篡改、防源站绕过与防 XSS/CSRF 能力。

---

## 模块清单

```text
defense-template/
├── server/
│   ├── defenseKit.js       # 服务端一键防御套件（源站校验、安全头、四层限流、一次性ECDH+PoW、AES-256-GCM、HMAC防重放、防CSRF）
│   └── storeAdapter.js     # 存储适配器（内置零依赖内存版 + better-sqlite3 持久化版）
├── client/
│   └── secureClient.js     # 框架无关的前端加密通信 SDK（早期原生API快照、自动PoW算力求解、全密文请求/响应）
└── README.md               # 5 分钟接入文档
```
*(配套边缘代理脚本见仓库 `deploy/cloudflare-worker.js`，基础密码学原语见 `server/payloadCrypto.js`、`server/requestSigning.js`、`server/rateLimiter.js` 与 `src/utils/powSolver.js`；独立打包版压缩包已包含全部所需依赖文件。)*

---

## 防御体系架构（7 层纵深防御）

1. **边缘层（Cloudflare Worker）**：拦截 `/.env`、`/.git`、`/wp-admin`、`*.php` 等扫描流量；透传真实 `CF-Connecting-IP` 为 `X-Client-IP`，并注入 `X-Origin-Secret` 锁死容器源站，彻底杜绝绕过 CDN 直连源站与伪造 `X-Forwarded-For`。
2. **一次性阅后即焚 ECDH 握手（`1 hid = 1 request`）**：每次登录/刷新均需独立协商 P-256 临时密钥，服务端使用数据库事务**读取即删除**，多线程并发脚本无法复用握手密钥。
3. **动态难度 SHA-256 工作量证明（Hashcash PoW）**：每次握手下发随机盐与前导零难度（默认 `15 bits`，正常手机非阻塞求解约 `50–180ms`；当全局出现密集异常失败时自动升至 `18–20 bits`），服务端仅需 1 次哈希即可校验，压制代理池并发穷举。
4. **应用层双向密文信封（AES-256-GCM + AAD 上下文绑定）**：请求体与响应体均为 `{ v: 1, iv, e }` 随机密文，即使客户端安装 HTTPS 抓包根证书（Charles / Fiddler / Reqable / mitmproxy），也看不到明文凭证或业务数据。
5. **会话级 HMAC-SHA256 签名 + 60s 时间窗 + 原子 Nonce**：对整包密文签名并记录一次性 `X-Nonce`，任何重放或单字节篡改均返回 `400/401`。
6. **四层限流 + 即时锁定 + 全局熔断**：覆盖 `全局 -> 单 IP -> 单账号 -> 单路由`，连续第 4 次认证失败当场触发 `429` 锁定，全局失败达阈值自动触发跨 IP 熔断。
7. **Web 纵深防护与构建混淆**：`CSP`（含后台动态随机 Nonce）、`HSTS`、`COOP/CORP`、`Sec-Fetch-Site` 防 CSRF、零堆栈泄露全局错误处理；前端生产态搭配 `vite-plugin-javascript-obfuscator`（RC4 字符串数组加密 + 分片）。

---

## 5 分钟快速接入示例

### 1. 服务端（Express）

```javascript
import express from 'express'
import { createWebDefenseKit } from './defense-template/server/defenseKit.js'
import { createMemoryDefenseStore } from './defense-template/server/storeAdapter.js'

const app = express()
app.disable('x-powered-by')
app.set('trust proxy', 1)

const defense = createWebDefenseKit({
  store: createMemoryDefenseStore(), // 生产环境可换为 createSqliteDefenseStore(sqlite)
  originSecret: process.env.ORIGIN_SECRET || '',
  powBits: 15,
  enforceEncrypted: true
})

app.use(defense.originGuard)
app.use(defense.securityHeaders)
app.use('/api', defense.requireJsonContentType)
app.use(express.json({ limit: '16kb', verify: (req, _, buf) => { req.rawBody = buf.toString('utf8') } }))

// 1) 挂载一次性 ECDH + PoW 握手接口
app.post('/api/auth/handshake', defense.handshakeHandler)

// 2) 挂载全密文登录接口（req.plainBody 为自动解密后的明文，res.sendEnvelope 自动加密响应）
app.post('/api/auth/login', defense.withHandshakeEnvelope(async (req, res) => {
  const { token } = req.plainBody
  // ...校验你的用户密码或卡密，生成 sessionId 与 signingSecret...
  res.sendEnvelope({ accessToken: '...', sessionId: 's1', signingSecret: '...', expiresIn: 600 })
}))

// 3) 保护核心业务接口（自动验签 + 防重放 + 限流 + 双向加解密）
app.post(
  '/api/order/query',
  requireJwtAuth, // 你自己的 JWT 校验中间件，挂载 req.auth.sid
  ...defense.protectBusinessRoute({
    resolveSecret: req => getSessionSecretFromDb(req.auth.sid),
    rateLimit: { perIp: { limit: 20, windowSec: 60 } }
  }),
  async (req, res) => {
    const { orderNo } = req.plainBody
    res.sendEnvelope({ orderNo, status: 'PAID' })
  }
)

app.use(defense.safeErrorHandler)
app.listen(8787)
```

### 2. 前端（Vue / React / 任意浏览器项目）

```javascript
import { createSecureApiClient } from './defense-template/client/secureClient.js'

const api = createSecureApiClient()

// 1) 登录（自动完成一次性 ECDH 握手 + 非阻塞 SHA-256 PoW + 密文换取会话）
await api.login({ token: 'USER-INPUT-KEY' })

// 2) 调用受保护的业务接口（自动 AES-256-GCM 加密 + HMAC 签名 + 密文响应解密）
const data = await api.postEncrypted('/api/order/query', { orderNo: '20261224001' })
```
