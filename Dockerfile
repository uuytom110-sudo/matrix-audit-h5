FROM node:22-bookworm-slim AS base

WORKDIR /app

# 复制依赖清单并安装
COPY package.json package-lock.json* ./
RUN npm ci

# 复制项目源码并执行生产构建（生成混淆后的 dist/），随后剔除全部开发依赖减少攻击面
COPY . .
RUN npm run build && npm prune --omit=dev

# 确保 SQLite 数据目录存在
RUN mkdir -p /app/server/data

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8787
ENV TRUST_PROXY=true
ENV TRUST_PROXY_HOPS=2
ENV ENFORCE_ENCRYPTED_PAYLOAD=true
ENV DB_PATH=/app/server/data/app.db
ENV AUDIT_FILE=/app/server/data/audit.log

EXPOSE 8787

CMD ["npm", "start"]
