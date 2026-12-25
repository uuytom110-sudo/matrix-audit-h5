# 通用全栈轻量化 Web 安全防御模块 (`web-defense-template` v3.0)

本模块遵循**环环相扣、零强制外部依赖（Zero-Bloat）**设计理念，将网络边界信任链（P0）、跨实例原子共享状态（P1）、浏览器纵深安全与密钥轮换（P2）以及自动化协议/并发/集群验证体系（P3）有机咬合为一体，可 **5 分钟无缝接入任意 Node.js (Express 4/5 或原生 HTTP) + 前端 (Vue / React / Next / 原生 JS) 项目**。

---

## 环环相扣的四阶架构体系 (P0 → P3)

1. **P0 基础安全边界与代理信任链 (`networkTrust.js` + `originGuard`)**
   - **生产环境默认强制闭锁**：`NODE_ENV=production` 下默认强制校验 `ORIGIN_SECRET`（未配置或校验不通过一律拒绝非健康检查请求，消除漏配默认放行隐患）。
   - **严格代理信任链 + HMAC 边缘签名证明**：仅当直连 Socket 来自可信私网/网关网段**且**通过 `X-Origin-Secret`（及可选防重放 `X-Edge-Ts` + `X-Edge-Sig` HMAC-SHA256 边缘请求证明）时，才采信边缘 `X-Client-IP` 与 `X-Forwarded-Proto`。
   - **零竞态原子握手配额 (`acquireQuota`)**：先验证 ECDH P-256 公钥曲线点合法性，再单步原子执行“配额检查 + 递增 + TTL”，彻底消除并发超发竞争与畸形公钥占坑。
2. **P1 同构共享状态引擎 (`storeAdapter.js`)**
   - **三模同构原子接口**：统一提供 `Memory`（零依赖内存）、`SQLite`（单机事务）与 `Redis`（**内置 ~100 行原生 `node:net` RESP2 客户端 + 4 段单往返原子 Lua 脚本**，无需额外安装 `ioredis` 包即可通过 `REDIS_URL` 实现多实例水平扩容，亦兼容外部 `ioredis` / `node-redis` 实例）。
   - **精准 IP 与子网归并**：自动剥离 `::ffff:` 映射前缀并按 RFC 4291 将压缩态 IPv6 完整展开为 128-bit 标准组，精确统计 `/24` IPv4 与 `/64` IPv6 子网限流及失败退避。
3. **P2 浏览器纵深安全与平滑密钥轮换 (`defenseKit.js`)**
   - **脚本与样式双零 `unsafe-inline` CSP**：`buildStrictNonceCsp(nonce)` 对 `script-src` 与 `style-src` 同步强制动态随机 Nonce，配合 `COOP/CORP`、`Origin-Agent-Cluster`、`HSTS` 构建严密浏览器沙箱。
   - **三重防 CSRF (`createCsrfTokenService` + `requireCsrf`)**：同时校验自定义意图头、`Sec-Fetch-Site` / 可信 `Origin` 以及基于 HKDF 派生的**会话绑定型 HMAC-SHA256 `X-CSRF-Token`**（跨阶段/跨会话不可复用）。
   - **XSS 输入输出安全**：内置 `sanitizePlainText`（剥离控制字符与 Unicode BiDi 双向覆盖符）、`escapeHtml` 与 `safeJsonForHtml`（防止 `</script>` 闭合逃逸）。
4. **P3 五维自动化验证体系 (`npm test`)**
   - 覆盖 **单元测试与代理边界测试**、**密码学协议单比特篡改与非法曲线点测试**、**40 并发配额与抢扣压力测试**、**基于真实 TCP RESP2 Redis 协议的双实例集群联防验证** 以及 **静态与构建产物安全扫描**。

---

## 快速接入示例

### 1. 服务端（单机内存/SQLite 或多实例 Redis 一键切换）

```javascript
import express from 'express'
import { createWebDefenseKit, classifyHoneypotCredential, progressiveJitter } from './server/defenseKit.js'

const app = express()
app.disable('x-powered-by')
app.set('trust proxy', 1)

// 配置 REDIS_URL 时自动启用跨实例原生 Redis Lua 原子共享状态；未配置时默认零依赖内存模式
const defense = createWebDefenseKit({
  redisUrl: process.env.REDIS_URL || '',
  originSecret: process.env.ORIGIN_SECRET,
  powBits: 16,
  enforceEncrypted: true
})

app.use(defense.originGuard)
app.use('/api', defense.apiWriteGuard)
app.use(express.json({ limit: '16kb', verify: (req, _, buf) => { req.rawBody = buf.toString('utf8') } }))
app.use(defense.securityHeaders)

app.post('/api/auth/handshake', defense.handshakeHandler)

app.post('/api/auth/login', defense.withHandshakeEnvelope(async (req, res) => {
  const { token } = req.plainBody
  const ipKey = `loginfail:${req.clientIp}`
  if (!(await verifyUserCredential(token))) {
    const trap = classifyHoneypotCredential(token)
    if (trap.matched) {
      await defense.limiter.tripHoneypot(ipKey, { ip: req.clientIp, banSec: trap.banSec, affectSubnet: trap.affectSubnet })
      return res.status(429).json({ error: 'RATE_LIMITED', retryAfter: trap.banSec })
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

app.post(
  '/api/order/query',
  requireJwtAuth,
  ...defense.protectBusinessRoute({
    resolveSecret: req => getSessionSecret(req.auth.sid),
    rateLimit: { perIp: { limit: 20, windowSec: 60 } }
  }),
  (req, res) => res.sendEnvelope({ orderNo: req.plainBody.orderNo, status: 'PAID' })
)

app.use(defense.safeErrorHandler)
app.listen(8787)
```

### 2. 前端（框架无关轻量加密 SDK）

```javascript
import { createSecureApiClient } from './client/secureClient.js'

const api = createSecureApiClient()
const data = await api.postEncrypted(
  '/api/order/query?region=cn',
  { orderNo: '20261225001' },
  { credentials: { token: 'USER-KEY' }, credentialKey: 'USER-KEY' }
)
```
