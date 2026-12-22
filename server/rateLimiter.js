// 三层限流: IP 级(防扫段) + 账号级(防单个授权码被盗后狂刷) + 接口级(查询接口比状态轮询贵得多)
// 基于存储适配器 (SQLite kv_store 或 Redis) 实现固定窗口计数
export function makeRateLimiter({ redis }) {
  async function hit(key, limit, windowSec) {
    const count = await redis.incr(key)
    if (count === 1) await redis.expire(key, windowSec)
    return { allowed: count <= limit, count, limit }
  }

  function middleware({ perIp, perAccount, perRoute }) {
    return async (req, res, next) => {
      const ip = req.ip
      const employeeId = req.auth?.sub
      const route = req.route?.path || req.path

      const checks = [
        perIp && hit(`rl:ip:${ip}`, perIp.limit, perIp.windowSec),
        employeeId && perAccount && hit(`rl:acct:${employeeId}`, perAccount.limit, perAccount.windowSec),
        perRoute && hit(`rl:route:${route}:${employeeId || ip}`, perRoute.limit, perRoute.windowSec),
      ].filter(Boolean)

      const results = await Promise.all(checks)
      const blocked = results.find(r => !r.allowed)
      if (blocked) {
        const retryAfter = perRoute?.windowSec || perAccount?.windowSec || perIp?.windowSec || 60
        res.set('Retry-After', String(retryAfter))
        return res.status(429).json({ error: 'RATE_LIMITED', retryAfter })
      }
      next()
    }
  }

  // 登录失败专用: 阶梯退避锁定
  async function recordLoginFailure(key) {
    const fails = await redis.incr(key)
    await redis.expire(key, 3600)
    const lockoutSec = fails >= 10 ? 300 : fails >= 5 ? 30 : 0
    if (lockoutSec > 0) {
      await redis.set(`lock:${key}`, '1', 'EX', lockoutSec)
    }
    return { fails, lockoutSec }
  }

  async function isLocked(key) {
    return Boolean(await redis.get(`lock:${key}`))
  }

  async function clearLoginFailures(key) {
    await redis.del(key)
    await redis.del(`lock:${key}`)
  }

  return { middleware, recordLoginFailure, isLocked, clearLoginFailures }
}

// 默认限流配置（支持通过环境变量覆盖，便于生产调整和压测/冒烟测试）
const envInt = (name, fallback) => {
  const v = Number(process.env[name])
  return Number.isFinite(v) && v > 0 ? Math.floor(v) : fallback
}

export const limits = {
  login: {
    perIp: { limit: envInt('RATE_LOGIN_PER_IP', 20), windowSec: 60 },
    perAccount: { limit: envInt('RATE_LOGIN_PER_ACCT', 10), windowSec: 60 }
  },
  refresh: {
    perIp: { limit: envInt('RATE_REFRESH_PER_IP', 30), windowSec: 60 }
  },
  submitQuery: {
    perIp: { limit: envInt('RATE_QUERY_PER_IP', 30), windowSec: 60 },
    perAccount: { limit: envInt('RATE_QUERY_PER_ACCT', 10), windowSec: 60 },
    perRoute: { limit: envInt('RATE_QUERY_PER_ROUTE', 10), windowSec: 60 }
  },
  statusPoll: {
    perIp: { limit: 300, windowSec: 60 },
    perAccount: { limit: 120, windowSec: 60 }
  },
}
