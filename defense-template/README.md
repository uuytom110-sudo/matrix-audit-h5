# 通用全栈轻量化抗 AI 爆破与防抓包复用模板 (`web-defense-template` v2.0)

本模板从生产高对抗项目中提炼，采用**极简零冗余单源设计**，解耦全部业务逻辑，可**5 分钟开箱即用接入任意 Node.js (Express 4/5) + 前端 (Vue / React / Next / 原生 JS) 项目**，一站式提供防抓包明文泄露、防 AI Agent 自动化逆向爆破、防代理池并发穷举、防重放篡改、防源站绕过与防 XSS/CSRF 能力。

---

## 模块清单

```text
defense-template/
├── server/
│   ├── defenseKit.js       # 服务端一键防御核心（源站校验、五维限流、防预囤积ECDH+四维PoW、蜜罐诱捕、爬虫UA阻断、AES-256-GCM、HMAC防重放）
│   └── storeAdapter.js     # 存储适配器（内置零外部依赖内存版 + better-sqlite3 持久化事务版）
├── client/
│   └── secureClient.js     # 框架无关的前端轻量加密通信 SDK（早期原生API快照、零分配Midstate极速PoW、全密文信封与自动刷新重试）
└── README.md               # 5 分钟接入与配置指南
```
*(配套 Cloudflare 免费版零 KV 边缘限流与扫描拦截脚本见 `deploy/cloudflare-worker.js`；独立打包版 `web-defense-template.zip` 已内置全部底层原语与边缘脚本，解压即可直接引入。)*

---

## 9 层抗 AI 爆破与轻量化纵深防御体系

1. **Cloudflare Worker 边缘零成本防洪网关**：边缘直接 `404` 拦截 `/.env`、`/.git`、`/wp-admin`、`/swagger`、`*.php` 等扫描流量；利用 Isolate 内存滑动窗口在边缘 POP 节点直接拦截单 IP 与 `/24` 子网高频鉴权洪泛、爆破工具 UA 及跨站写请求，零后端算力消耗；剥离伪造头并注入可信 `X-Client-IP` 与 `X-Origin-Secret`。
2. **一次性阅后即焚 ECDH 握手 + 防离线预囤积配额锁**：`1 hid = 1 request` 事务级读取即销毁（封死多线程复用握手密钥）；单 IP 未核销握手上限默认 `4` 个（60s 窗口），**彻底阻断 AI 脚本在触发登录锁前批量囤积低难度握手进行多核离线并行算力爆破**；同时强绑定 `IP + UA 指纹`，防止跨代理节点转交票据。
3. **零分配首块预计算 + 四维自适应 SHA-256 PoW**：前端采用 256B 定长缓冲原地求解 + 首块 64B Midstate 预计算（热循环**零堆内存分配**，正常手机 16-bit 仅需 `~30–60ms`）；服务端根据 `单 IP 失败阶梯 + C 段子网失败数 + 全局攻击波次 + 请求头异常度` 四维实时动态抬升算力难度至最高 `21 bits`（算力成本暴增 32–64 倍），且处于锁定态时在握手层直接前置拒绝。
4. **蜜罐金丝雀诱捕（Honeypot Tripwire）与零侧信道抹平**：AI 自动化脚本试探常见诱饵码（如生产未启用的 `DEMO-2026`、`TEST-2026`、`CK-0000-...`）或 SQLi/XSS/JNDI 注入载荷时，**首包即刻封禁该 IP 30 分钟**并抬升所属 `/24` 子网警戒值；连续第 2 次起统一抹平卡密耗尽/过期状态码为 `401`，消除状态枚举侧信道。
5. **五维限流 + C 段子网联防 + 连续波次指数熔断**：覆盖 `全局 -> 子网 (/24 IPv4, /64 IPv6) -> 单 IP -> 单账号 -> 单路由`，连续第 4 次错码当场 `429`（后台第 3 次当场 `429`），全局连续遭遇攻击波次时自动按 `60s -> 180s -> 300s` 指数延长跨网段熔断并叠加阶梯焦油坑延迟。
6. **应用层双向密文信封（AES-256-GCM + AAD 绑定）**：请求与响应全程 `{ v: 1, iv, e }` 随机密文传输，安装 HTTPS 抓包根证书亦无法窥探明文凭证或业务返回。
7. **会话级 HMAC-SHA256 签名 + 60s 时间窗 + 严格边界 Nonce**：整包密文签名校验并原子记录定长 `X-Nonce`，杜绝重放、篡改与超大 Header 膨胀攻击。
8. **自动化特征与 Fetch Metadata 护盾**：API 写接口强制校验 `application/json`（415）、阻断跨站 `Sec-Fetch-Site`（403），并自动识别拦截 `python-requests`、`HeadlessChrome`、`Playwright`、`Puppeteer`、`sqlmap`、`curl` 等爆破环境（403 `BOT_DETECTED`）。
9. **聚合级单次安全块混淆（前端体积直降 38%+）**：通过 Rollup `manualChunks` 将全部安全通信模块聚合为单一 `sec` 块后统一执行 1 次 RC4 字符串数组 + `transformObjectKeys` 对象键加密（连 `X-Envelope-Id` / `X-PoW-Nonce` 等请求头名均被彻底隐匿），消除多文件重复注入 RC4 解密器的体积膨胀，同时释放 `powSolver` 原生 TypedArray JIT 极速算力。

---

## 5 分钟快速接入示例

### 1. 服务端（Express 4 / 5）

```javascript
import express from 'express'
import { createWebDefenseKit, isHoneypotCredential, progressiveJitter } from './defense-template/server/defenseKit.js'
import { createMemoryDefenseStore } from './defense-template/server/storeAdapter.js'

const app = express()
app.disable('x-powered-by')
app.set('trust proxy', 1)

const defense = createWebDefenseKit({
  store: createMemoryDefenseStore(), // 生产持久化可换为 createSqliteDefenseStore(sqlite)
  originSecret: process.env.ORIGIN_SECRET || '',
  powBits: 16,
  enforceEncrypted: true
})

app.use(defense.originGuard)
app.use('/api', defense.apiWriteGuard)
app.use(express.json({ limit: '16kb', verify: (req, _, buf) => { req.rawBody = buf.toString('utf8') } }))
app.use(defense.securityHeaders)

// 1) 挂载一次性 ECDH + 四维自适应 PoW 握手接口（锁定态自动前置拒绝）
app.post('/api/auth/handshake', defense.handshakeHandler)

// 2) 挂载全密文登录接口（内置蜜罐诱捕 + 失败阶梯锁定）
app.post('/api/auth/login', defense.withHandshakeEnvelope(async (req, res) => {
  const { token } = req.plainBody
  const ipKey = `loginfail:${req.clientIp}`
  if (!(await verifyYourUserToken(token))) {
    if (isHoneypotCredential(token)) {
      await defense.limiter.tripHoneypot(ipKey, { ip: req.clientIp, globalScope: 'auth_login' })
      return res.status(429).json({ error: 'RATE_LIMITED', retryAfter: 1800 })
    }
    const { fails, lockoutSec, lockedNow } = await defense.limiter.recordLoginFailure(ipKey, {
      ip: req.clientIp,
      globalScope: 'auth_login',
      globalMaxPerMin: 30
    })
    await progressiveJitter(fails)
    if (lockedNow) return res.status(429).json({ error: 'RATE_LIMITED', retryAfter: lockoutSec })
    return res.status(401).json({ error: 'INVALID_CREDENTIALS' })
  }
  await defense.limiter.clearLoginFailures(ipKey)
  res.sendEnvelope({ accessToken: '...', sessionId: 's1', signingSecret: '...', expiresIn: 600 })
}))

// 3) 保护核心业务接口（自动验签 + 防重放 + 五维限流 + 双向 AES-256-GCM 加解密）
app.post(
  '/api/order/query',
  requireJwtAuth,
  ...defense.protectBusinessRoute({
    resolveSecret: req => getSessionSecretFromDb(req.auth.sid),
    rateLimit: { perIp: { limit: 20, windowSec: 60 } }
  }),
  async (req, res) => {
    res.sendEnvelope({ orderNo: req.plainBody.orderNo, status: 'PAID' })
  }
)

app.use(defense.safeErrorHandler)
app.listen(8787)
```

### 2. 前端（Vue / React / 任意浏览器项目）

```javascript
import { createSecureApiClient } from './defense-template/client/secureClient.js'

const api = createSecureApiClient()

// 支持一键托管会话（自动完成一次性 ECDH 握手 + 零分配 SHA-256 PoW + 密文登录 + 过期透明刷新重试）
const data = await api.postEncrypted(
  '/api/order/query',
  { orderNo: '20261224001' },
  { credentials: { token: 'USER-INPUT-KEY' }, credentialKey: 'USER-INPUT-KEY' }
)
```
