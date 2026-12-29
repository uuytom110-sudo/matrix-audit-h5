# web-defense-template v2.3 (Unified)

零必选运行期依赖、~1,300 行核心代码的轻量级全栈 Web 抗抓包与抗 AI 自动化防御套件。融合 `v2.1-Lite`、`v2.2 Unified` 与生产实战加固版本的全部所长，完整覆盖 **P0–P3** 全栈安全防线。

## 核心融合特性

| 阶段 | 核心机制 | 解决的安全痛点 |
|---|---|---|
| **P0 安全边界** | 生产态 fail-closed（强制校验 `ORIGIN_SECRET` >= 32 位与 `SESSION_KEYS`，拒绝弱占位符）、代理 CIDR 白名单、`X-Edge-Auth` 零密钥上线路 HMAC 证明、`/api/health` 内网/容器网段 (`100.64.0.0/10`) 隔离、Worker 路径构造防 `//evil.com` Host 覆盖 | 杜绝默认配置放行、源站直连绕过、代理头伪造与共享密钥明文暴露 |
| **P1 状态与限流** | 8 原语统一异步存储（Memory `PINNED` 关键键防驱逐 / SQLite `IMMEDIATE` 事务 / Redis Cluster 兼容单键 Lua + `GETDEL` + 服务端 `TIME`）、内置零依赖 RESP2 TCP/TLS Redis 客户端、`O(1)` 双窗加权由窄到宽短路限流、IPv6 `/64` 个体 + `/48` 子网及十六进制 IPv4 映射地址规范化、分级蜜罐封禁 | 消除跨实例竞态、节点时钟偏差、高 QPS 滑动日志膨胀、单 IP 打爆全局配额与共享网络蜜罐误伤 |
| **P2 协议与浏览器** | 纯 AEAD (`AES-256-GCM`) 零冗余双向加密信道（请求绑定 `REQ\nMethod\nPath\nStamp`，响应绑定 `RES\n...\nReqIV` 防响应掉包）、只读 `sess:${sid}` 防并发刷新复活、会话加密密钥实时派生永不落库、多密钥环 (`kid`) 平滑轮换、客户端单飞刷新锁、默认零 `unsafe-inline` Nonce CSP、会话绑定 CSRF、`sanitizeJsonDeep` 原型链污染清洗 | 消除双重签名冗余与 `rawBody` 内存开销、并发刷新状态竞争、Base64 变形重放、XSS/CSRF 与响应互换 |
| **P3 验证体系** | 单元测试 + WebCrypto/Node 密码学互操作测试 + 真实 Client → Worker → 双实例共享 Redis 端到端并发压测 + 自动化静态/运行期安全扫描 (`NO_PLAINTEXT_EDGE_HEADER` 等) + GitHub Actions Redis 7 CI | 全链路离线一键可测，CI 自动验证真实 Redis 7 |

## 快速验证

```bash
npm test
npm run security:scan
```

## 生产最小接入示例

```js
import express from 'express'
import { createWebDefenseKit } from 'web-defense-template/server'
import { createRedisDefenseStore } from 'web-defense-template/store'

const store = createRedisDefenseStore(process.env.REDIS_URL)

const defense = createWebDefenseKit({
  store,
  originSecret: process.env.ORIGIN_SECRET, // >= 32 字符，支持 "new_secret,old_secret" 无感轮换
  keyring: process.env.SESSION_KEYS,       // 例如 "k2:<64hex>,k1:<64hex>"
  trustedProxies: ['10.0.0.0/8', '100.64.0.0/10', '172.16.0.0/12'] // 可选：仅信任边缘/内网代理网段
})

const app = express()
defense.mount(app, express, {
  authenticate: async (token) => (token === 'valid-secret' ? 'user-1' : null)
})

app.post('/api/profile', ...defense.protectBusinessRoute(), (req, res) => {
  res.sendEnvelope({ user: req.auth.sub, echo: req.plainBody })
})

app.use(defense.safeErrorHandler)
```

## 目录结构

- `edge/cloudflare-worker.js`：Cloudflare Worker 边缘网关（零密钥上线路 `X-Edge-Auth`、敏感头剥离、防路径 Host 覆盖、边缘 IP/子网限流、容器休眠自动唤醒）
- `server/store.js`：8 原语统一异步状态存储（Memory / SQLite / Redis Cluster 单键 Lua）
- `server/primitives/`：
  - `net.js`：IP 清洗（含十六进制 IPv4-mapped IPv6）、IPv6 `/64`+`/48` 映射、CIDR 匹配、`signEdge`/`verifyEdge`
  - `envelope.js`：一次性 ECDH P-256 + HKDF + SHA-256 PoW 握手、纯 AEAD `AES-256-GCM` 双向信道
  - `rateLimiter.js`：`O(1)` 双窗加权五维由窄到宽短路限流、渐进退避与分级蜜罐封禁
  - `sessions.js`：只读不可变会话、多密钥环无感轮换、加密密钥实时派生、刷新令牌复用检测
  - `web.js`：严格动态 Nonce CSP、会话绑定 HMAC CSRF、XSS 编码与 `sanitizeJsonDeep` 原型链清洗
  - `redisClient.js`：零外部依赖 RESP2 TCP/TLS (`redis://` / `rediss://`) 轻量客户端
- `server/defenseKit.js`：统一装配入口与 `mount()` 固化中间件顺序
- `client/secureClient.js` & `client/utils/powSolver.js`：纯 AEAD 浏览器/Node SDK、单飞登录/刷新锁与零分配 midstate SHA-256 PoW 求解器
- `test/` & `scripts/security-scan.js` & `.github/workflows/ci.yml`：单元/密码学/多实例 E2E 压测与静态+运行期安全基线扫描
