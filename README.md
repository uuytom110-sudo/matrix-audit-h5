# 多平台账号举报查询系统（单体全栈加固版 v2.3 Unified）

基于 **Vue 3 + Vite + Tailwind CSS + Express 5 + better-sqlite3** 构建的单体可一键部署全栈应用，单源复用 [`defense-template/`](./defense-template) 纯 AEAD 抗抓包与抗 AI 爆破安全套件，内置 **ECDH P-256 + AES-256-GCM 纯 AEAD 双向加密**、**零密钥上线路 `X-Edge-Auth` 边缘证明**、**SQLite `BEGIN IMMEDIATE` 事务级卡密核销**、**确定性稳定报告引擎** 与 **独立网页卡密管理后台 (`/admin`)**。

---

## 目录结构

```text
├── defense-template/          # 单源共用的全栈轻量化防抓包与抗 AI 爆破核心套件 (v2.3 Unified)
│   ├── client/
│   │   ├── secureClient.js    # 纯 AEAD 前端通信 SDK（响应绑定请求 IV 防掉包 + 单飞刷新锁 + CSRF 透传）
│   │   └── utils/powSolver.js # 零堆分配 + 首块 Midstate 预计算非阻塞 SHA-256 PoW 求解器
│   └── server/
│       ├── defenseKit.js      # 统一安全防线装配层（源站校验、自适应 PoW、纯 AEAD 信道、分级蜜罐）
│       ├── store.js           # 8 原语统一异步状态存储（Memory PINNED / SQLite IMMEDIATE / Redis Cluster 单键 Lua）
│       └── primitives/        # net / envelope / rateLimiter / sessions / web / redisClient 六大零依赖原语
├── deploy/
│   └── cloudflare-worker.js   # Cloudflare Worker 边缘网关（X-Edge-Auth 零密钥上线路 HMAC、防路径覆写、边缘限流、休眠自动唤醒）
├── server/
│   ├── admin/
│   │   └── index.html         # 独立网页卡密管理后台（纯 DOM 渲染 + 脚本/样式双零 unsafe-inline 动态 Nonce CSP）
│   ├── scripts/
│   │   ├── genTokens.js       # CLI 批量生成 80-bit 高熵卡密脚本（写入 SQLite 并以 0o600 导出 tokens.txt）
│   │   └── securityScan.js    # 自动化静态代码、运行期 fail-closed 与生产构建产物合规扫描器
│   ├── tests/
│   │   ├── protocolAndUnit.test.js       # 代理边界、IPv6 /64+/48、密钥轮换与纯 AEAD 密码学协议单元测试
│   │   └── concurrencyAndCluster.test.js # 高并发压测与真实 TCP RESP2 Redis 双实例集群联防测试
│   ├── app.js                 # Express 业务路由与管理后台接口（单源复用 defense-template）
│   ├── index.js               # 服务启动入口
│   ├── mockEngine.js          # 五大平台（微信/QQ/抖音/快手/小红书）HKDF 加盐确定性稳定报告生成引擎
│   ├── riskControl.js         # 并发会话控制、查询突增告警与审计入库
│   ├── smoke.js               # 21 项全链路安全、产出层稳定性与抗 AI 爆破端到端回归测试
│   ├── store.js               # SQLite (WAL + IMMEDIATE 事务) 卡密核销、会话持久化与统一 KV 存储
│   └── tokenService.js        # 多密钥环 (kid) JWT + 会话密钥实时派生（永不落库）+ 一次性 Refresh 轮换
├── src/
│   ├── api/                   # 轻量业务请求适配器（单源复用 defense-template/client/secureClient.js）
│   ├── components/            # 五平台切换栏、查询表单、9 步进度弹窗、严格时间倒序流式结果弹窗
│   ├── utils/                 # 原生 API 快照锁定 (antiDebug.js) 与单源 PoW 导出
│   ├── App.vue / main.js      # 前端主视图与入口
│   ├── platforms.js / rules.js# 五大平台主题配置与前后端共用账号校验规则
│   └── style.css              # Tailwind 与液态玻璃动效样式
├── .env.example               # 环境变量配置模板
├── Dockerfile                 # 生产单容器镜像（非特权 USER node + 自动剔除 devDependencies）
└── vite.config.js             # 聚合安全块单次 RC4 + 对象键混淆（总 JS ~140KB / Gzip ~60KB，零协议头暴露）
```

---

## 核心安全、稳定性与轻量化特性

1. **纯 AEAD 零冗余双向加密 + 单飞刷新锁（ECDH P-256 + AES-256-GCM）**
   - 摒弃冗余的双重 HMAC 签名与 `rawBody` 内存缓冲，单次 `AES-256-GCM` 同时完成保密与认证：请求 AAD 绑定 `REQ\nMethod\nPath\nStamp`，响应 AAD 绑定 `RES\nMethod\nPath\nStamp\nReqIV`（彻底阻断响应互换攻击）；会话加密密钥由密钥环实时派生、**数据库中零加密密钥落库**。
   - 客户端内置**单飞 (`pending`) 刷新/登录锁**，并发请求共享同一次握手与刷新；前端聚合 `sec` 安全块单次混淆，总 JS 仅 `~140KB`。
2. **零密钥上线路边缘信任链（`X-Edge-Auth` + CIDR 边界 + 内网健康检查隔离）**
   - Cloudflare Worker 对 `时间戳 + 客户端 IP + 方法 + 路径 + Host` 计算 HMAC 签名（`X-Edge-Auth: v1.<ts>.<hmac>`），`ORIGIN_SECRET` **本身永不在网络传输中出现**，支持逗号分隔双密钥无感轮换；`/api/health` 仅对边缘签名或容器内网 CIDR (`127.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` 等) 开放。
3. **跨实例 Cluster 兼容共享状态与 `O(1)` 由窄到宽短路限流**
   - 统一 8 原语存储契约，支持单机 SQLite `BEGIN IMMEDIATE` 事务与零外部依赖 RESP2 TCP/TLS Redis（全部单键 Lua + `GETDEL` + ZSET 服务端 `TIME`）；`O(1)` 双窗加权计数按 `perIp -> perSubnet -> perAccount -> perRoute -> global` 逐层短路（单 IP 洪泛绝不消耗全局额度），IPv6 按 `/64` 个体与 `/48` 子网归并防廉价地址池轮换。
   - **分级蜜罐**：高确信度扫描探针首包封禁 30 分钟并单次原子 `+4` 抬升子网警戒；公开演示码 (`DEMO-2026`) 误输仅单 IP 冷却 5 分钟，零误伤同网段正常用户。
4. **确定性稳定产出与 80-bit 高熵卡密原子核销**
   - 同一平台与账号跨会话、跨大小写反复查询返回 100% 一致的记录（基于 HKDF 服务端盐值 + `xoshiro128**` + 北京时间锚点），严格最新时间在前；SQLite `IMMEDIATE` 事务保证并发抢扣单次卡密零超扣。

---

## 快速启动与验证

```bash
npm install
npm run build
npm test
```

生产环境变量说明详见 [`.env.example`](./.env.example)，边缘网关部署脚本详见 [`deploy/cloudflare-worker.js`](./deploy/cloudflare-worker.js)。
