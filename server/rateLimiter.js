// 三层限流: IP 级(防扫段) + 账号级(防单个卡密被盗后狂刷) + 接口级(查询接口高成本保护)
// 基于存储适配器 (SQLite kv_store 或 Redis) 实现固定窗口计数，使用经过可信校验的 req.clientIp
export function makeRateLimiter({ redis, resolveIp = req => req.clientIp || req.ip || 'unknown' }) {
  async function hit(key, limit, windowSec) {
    const count = await redis.incr(key)
    if (count === 1) await redis.expire(key, windowSec)
    return { allowed: count <= limit, count, limit }
  }

  function middleware({ perIp, perAccount, perRoute }) {
    return async (req, res, next) => {
      const ip = resolveIp(req)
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

  // 登录与探测失败专用: 阶梯退避锁定（防暴力穷举与卡密状态枚举）
  async function recordLoginFailure(key) {
    const fails = await redis.incr(key)
    if (fails === 1) await redis.expire(key, 3600)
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

const envInt = (name, fallback) => {
  const v = Number(process.env[name])
  return Number.isFinite(v) && v > 0 ? Math.floor(v) : fallback
}

export const limits = {
  handshake: {
    perIp: { limit: envInt('RATE_HANDSHAKE_PER_IP', 30), windowSec: 60 }
  },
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
