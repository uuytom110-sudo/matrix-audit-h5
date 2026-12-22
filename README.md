# 多平台账号举报查询系统（单体全栈加固版）

基于 **Vue 3 + Vite + Tailwind CSS + Express 5 + better-sqlite3** 构建的单体可一键部署全栈应用，内置 **ECDH + AES-256-GCM 应用层防抓包加密**、**SQLite 事务级卡密核销** 与 **独立网页卡密管理后台 (`/admin`)**。

---

## 目录结构

```text
├── deploy/
│   └── cloudflare-worker.js   # Cloudflare Worker 边缘反代与休眠容器自动唤醒脚本模板
├── server/
│   ├── admin/
│   │   └── index.html         # 独立网页卡密管理后台（纯 DOM 渲染 + 动态 Nonce CSP）
│   ├── scripts/
│   │   └── genTokens.js       # CLI 批量生成卡密脚本（写入 SQLite 并导出 tokens.txt）
│   ├── app.js                 # Express 核心路由、防抓包加解密网关、后台 API 与静态托管
│   ├── index.js               # 服务启动入口
│   ├── mockEngine.js          # 多平台（微信/QQ/抖音/快手/小红书）0–10 条随机抖动与强遮挡数据引擎
│   ├── payloadCrypto.js       # ECDH P-256 + HKDF-SHA256 + AES-256-GCM 双向信封加密模块
│   ├── rateLimiter.js         # IP / 账号 / 接口三层限流与阶梯退避锁定
│   ├── requestSigning.js      # HMAC-SHA256 签名 + 60s 时间窗 + 原子 Nonce 防重放
│   ├── riskControl.js         # 并发会话控制、查询突增告警与审计入库
│   ├── smoke.js               # 23 项全链路自动化安全与业务冒烟测试
│   ├── store.js               # SQLite (WAL 模式) 持久化存储与原子事务扣次
│   └── tokenService.js        # 短效 JWT + 一次性 Refresh Token 轮换（复用即家族吊销）
├── src/
│   ├── api/
│   │   ├── errors.js          # 统一错误类型
│   │   ├── mock.js            # 仅本地开发 (DEV) 动态加载的 Mock 请求器（生产构建自动剥离）
│   │   ├── query.js           # 查询调度与超时控制
│   │   ├── records.js         # 仅本地开发 (DEV) 使用的示例生成器（生产构建自动剥离）
│   │   └── server.js          # WebCrypto ECDH + AES-256-GCM 密文通信与 HMAC 签名客户端
│   ├── components/            # 平台切换栏、查询表单、9 步进度弹窗、流式结果弹窗
│   ├── utils/
│   │   └── antiDebug.js       # 原生 fetch/WebCrypto 早期快照锁定与生产态快捷键防护
│   ├── App.vue                # 前端主视图
│   ├── main.js                # 前端挂载入口
│   ├── platforms.js           # 四大平台主题与文案配置
│   ├── rules.js               # 前后端共用的平台账号格式校验规则
│   └── style.css              # Tailwind 与液态玻璃动效样式
├── .dockerignore
├── .env.example               # 环境变量配置说明模板
├── .gitignore
├── Dockerfile                 # 生产单容器镜像（自动构建前端并剔除 devDependencies）
├── package.json
└── vite.config.js             # 生产构建无 sourcemap、清 console/debugger、JS 代码混淆
```

---

## 核心安全特性

1. **防 HTTPS 抓包明文泄露（ECDH + AES-256-GCM）**
   - 前端通过 WebCrypto 生成不可导出（`extractable: false`）的 ECDH P-256 临时密钥对，与 `/api/auth/handshake` 协商会话密钥。
   - `/api/auth/login`、`/api/auth/refresh`、`/api/query/submit` 请求体与响应体全程密文信封 `{ v: 1, iv, e }` 传输，GCM AAD 绑定请求上下文；默认开启 `ENFORCE_ENCRYPTED_PAYLOAD=true`，拒绝明文 JSON 直调。
   - 生产打包自动彻底剥离（Tree-shake）本地开发用的 `mock.js` 与 `records.js`，反编译前端 JS 亦无任何模拟词库。
2. **防重放与防篡改**
   - 每次查询均对密文包计算会话级 `HMAC-SHA256` 签名（`X-Signature`），校验 `±60s` 时间窗（`X-Timestamp`）及一次性原子 `X-Nonce`。
3. **双模式卡密管理与事务核销**
   - SQLite `card_keys` 表事务级原子扣次，耗尽自动转 `EXHAUSTED`。
   - 支持 CLI 批量生码（`npm run gen:tokens`）与 `/admin` 网页后台在线批量生成、一键复制、启停与删除。
4. **纵深 Web 防护**
   - 用户与管理员 JWT 密钥通过 HKDF 加密学隔离；后台会话服务端有状态存储，退出登录即时吊销。
   - `/admin` 采用纯 DOM 渲染 + 每次请求动态随机 Nonce CSP + `SameSite=Strict; HttpOnly` Cookie + `Sec-Fetch-Site` / `X-Admin-Action` 防 CSRF。
   - 支持 `ORIGIN_SECRET` 锁定边缘 Cloudflare Worker，防止绕过边缘层直连容器源站或伪造 `X-Forwarded-For`。

---

## 快速启动与部署

### 1. 本地安装与自检
```bash
npm install
cp .env.example .env   # 修改 SIGN_SECRET 与 ADMIN_PASSWORD

# 运行 23 项全链路安全与业务冒烟测试
npm run test:server
```

### 2. 开发模式
```bash
# 纯前端界面预览（默认演示卡密 DEMO-2026）
npm run dev

# 前后端完整加密联调
npm run server      # 终端 1：启动后端 (127.0.0.1:8787)
npm run dev:full    # 终端 2：启动前端 Vite 代理至后端
```

### 3. CLI 批量生成卡密（可选）
```bash
node server/scripts/genTokens.js --count 20 --uses 5 --days 30
```

### 4. 生产构建与单端口启动
```bash
npm run build
npm start
```
启动后单端口同时提供：
- 用户查询首页：`http://localhost:8787/`
- 卡密管理后台：`http://localhost:8787/admin`
- 健康检查接口：`http://localhost:8787/api/health`

### 5. Docker / 云容器一键部署
仓库根目录已内置 `Dockerfile`，在容器平台（如 SnapDeploy / Render / 自有 VPS）导入 GitHub 仓库并配置环境变量 `SIGN_SECRET` 与 `ADMIN_PASSWORD` 即可运行；如需通过 Cloudflare 自定义域名反向代理，参见 `deploy/cloudflare-worker.js`。
