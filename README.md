# 矩阵号合规巡检(整合版)
只看界面:`npm install && npm run dev`(浏览器 Mock,授权码 DEMO-2026)

前后端联调:终端一 `npm run server`,终端二 `npm run dev:full`,用 localhost 打开。
联调时只能查 `server/config.js` 名单里的账号,如 demo_wechat_01、demo_dy_01、demo_ks_0001、demo_xhs_01。

服务端自测:`npm run test:server`

## 上线前必须做
- 内存存储换成 Redis 和数据库;JWT_KEY 用环境变量固定
- 授权码接员工系统,只存哈希;矩阵号名单从资产表读取
- 全程 HTTPS(浏览器签名接口在非 localhost 的 http 下不可用)
- 反向代理后配置可信代理,否则按 IP 的限流会把所有人算成一个
- 告警接飞书/企业微信;异地登录检测需要 IP 归属数据,本版未实现
- 删除 records.js 里的演示数据,接真实数据源
