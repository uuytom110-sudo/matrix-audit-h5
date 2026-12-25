FROM node:22-bookworm-slim AS base

WORKDIR /app

# 复制依赖清单并安装
COPY package.json package-lock.json* ./
RUN npm ci

# 复制项目源码并执行生产构建（生成混淆后的 dist/），随后剔除全部开发依赖减少运行时体积
COPY . .
RUN npm run build && npm prune --omit=dev

# 确保 SQLite 数据目录存在并授权给非特权 node 用户（避免以 root 权限运行容器进程）
RUN mkdir -p /app/server/data && chown -R node:node /app

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8787
ENV TRUST_PROXY=true
ENV TRUST_PROXY_HOPS=1
ENV ENFORCE_ENCRYPTED_PAYLOAD=true
ENV DB_PATH=/app/server/data/app.db
ENV AUDIT_FILE=/app/server/data/audit.log

USER node

EXPOSE 8787

CMD ["npm", "start"]
