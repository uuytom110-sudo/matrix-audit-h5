# 多平台账号举报查询系统（单体全栈加固版）

基于 **Vue 3 + Vite + Tailwind CSS + Express 5 + better-sqlite3** 构建的单体可一键部署全栈应用，内置 **ECDH + AES-256-GCM 应用层防抓包加密**、**SQLite 事务级卡密核销** 与 **独立网页卡密管理后台 (`/admin`)**。

---

## 目录结构

```text
├── defense-template/          # 可独立提取复用的全栈轻量化防抓包与抗 AI 爆破核心套件（项目自身单源共用）
│   ├── client/secureClient.js # 框架无关前端加密通信 SDK（原生 API 快照、零分配 PoW、双向密文与透明重试）
│   ├── server/defenseKit.js   # Express 一键防御套件（源站校验、五维限流、自适应 PoW、蜜罐诱捕、爬虫阻断）
│   └── server/storeAdapter.js # 零依赖内存 / better-sqlite3 持久化存储适配器
├── deploy/
│   └── cloudflare-worker.js   # Cloudflare Worker 边缘零成本限流、扫描器/爬虫拦截与休眠容器自动唤醒脚本
├── server/
│   ├── admin/
│   │   └── index.html         # 独立网页卡密管理后台（纯 DOM 渲染 + 动态 Nonce CSP）
│   ├── scripts/
│   │   └── genTokens.js       # CLI 批量生成 80-bit 高熵卡密脚本（写入 SQLite 并导出 tokens.txt）
│   ├── app.js                 # Express 业务路由与后台接口（单源复用 defense-template 核心）
│   ├── index.js               # 服务启动入口
│   ├── mockEngine.js          # 五大平台（微信/QQ/抖音/快手/小红书）0–10 条随机抖动与强遮挡单源数据引擎
│   ├── payloadCrypto.js       # 一次性阅后即焚 ECDH + 防预囤积配额锁 + SHA-256 PoW + AES-256-GCM 模块
│   ├── rateLimiter.js         # 全局/子网(/24)/IP/账号/接口五维限流、波次指数熔断与蜜罐封禁
│   ├── requestSigning.js      # HMAC-SHA256 签名 + 60s 时间窗 + 严格定长原子 Nonce 防重放
│   ├── riskControl.js         # 并发会话控制、查询突增告警与审计入库
│   ├── smoke.js               # 27 项全链路自动化安全、轻量化与抗 AI 爆破冒烟测试
│   ├── store.js               # SQLite (WAL 模式) 持久化存储、原子事务扣次与过期数据自动回收
│   └── tokenService.js        # 短效 JWT + 一次性 Refresh Token 轮换（复用即家族吊销）
├── src/
│   ├── api/                   # 轻量业务请求调度与错误提示映射（单源复用 secureClient 与 mockEngine）
│   ├── components/            # 五平台切换栏、查询表单、9 步进度弹窗、流式结果弹窗
│   ├── utils/
│   │   ├── antiDebug.js       # 原生 fetch/WebCrypto 早期快照锁定与生产态反调试防护（兼容严格 CSP）
│   │   └── powSolver.js       # 零堆内存分配 + 首块 Midstate 预计算极速非阻塞 SHA-256 PoW 求解器
│   ├── App.vue                # 前端主视图
│   ├── main.js                # 前端挂载入口
│   ├── platforms.js           # 五大平台（微信/QQ/抖音/快手/小红书）主题与文案配置
│   ├── rules.js               # 前后端共用的平台账号格式校验规则
│   └── style.css              # Tailwind 与液态玻璃动效样式
├── .dockerignore
├── .env.example               # 环境变量配置说明模板
├── .gitignore
├── Dockerfile                 # 生产单容器镜像（自动构建前端并剔除 devDependencies）
├── package.json
└── vite.config.js             # 聚合安全块单次 RC4 + 对象键混淆（总 JS 仅 ~141KB / Gzip ~61KB，零敏感头明文）
```

---

## 核心安全与轻量化抗 AI 爆破特性

1. **防 HTTPS 抓包明文泄露 + 聚合轻量化混淆（ECDH + AES-256-GCM）**
   - 每次登录/刷新均独立协商一次性阅后即焚 ECDH P-256 密钥（`1 hid = 1 request` 事务读取即销毁，封死多线程复用握手密钥），业务接口全程 `{ v: 1, iv, e }` 双向密文信封传输。
   - 前端将全部安全通信模块聚合为单一 `sec` 块执行单次 RC4 + `transformObjectKeys` 混淆（隐匿全部接口路径与 `X-Envelope-Id` / `X-PoW-Nonce` 等自定义协议头），总 JS 从 `226KB` 压降至 `141KB`（Gzip `61.2KB`，缩减超 `41%`），且 100% 树摇剥离开发 Mock 代码。
2. **多维抗 AI 自动化爆破（极速零分配 PoW + 子网联防 + 防囤积锁 + 蜜罐诱捕）**
   - 前端首块预计算零分配求解器 16-bit 仅需 `~50ms`；服务端根据 `单 IP 失败 + /24 子网失败 + 全局波次 + 请求头异常度` 四维动态抬升难度至最高 `21 bits`，并在单 IP 未核销握手达 `4` 个时直接阻断离线预囤积。
   - 内置自动化工具 UA（`python-requests`、`HeadlessChrome`、`Playwright`、`curl` 等）与跨站 `Sec-Fetch-Site` 前置拦截；命中 SQLi 载荷或生产未启用的蜜罐诱饵码（如 `DEMO-2026`）**首包即封禁 30 分钟**；连续试探自动抹平卡密状态码消除枚举侧信道。
3. **80-bit 高熵卡密与事务级零超扣核销**
   - 默认生成 `PREFIX-XXXX-XXXX-XXXX-XXXX-XXXX`（80-bit 随机熵）卡密，SQLite 事务级原子扣次，多线程并发抢扣零竞态。
4. **纵深 Web 与边缘防护**
   - 用户与管理员 JWT 密钥通过 HKDF 隔离，后台退出即时服务端吊销；`/admin` 动态随机 Nonce CSP + `SameSite=Strict; HttpOnly` Cookie + 防 CSRF。
   - 配套 Cloudflare Worker 边缘 Isolate 零成本内存防洪限流 + `ORIGIN_SECRET` 锁死源站防直连绕过。

---

## 快速启动与部署

### 1. 本地安装与自检
```bash
npm install
cp .env.example .env   # 修改 SIGN_SECRET 与 ADMIN_PASSWORD

# 运行 27 项全链路安全、轻量化与抗 AI 爆破冒烟测试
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
