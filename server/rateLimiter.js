// 四层限流与全局熔断防护:
// 1. 全局级 (防分布式代理池多 IP 并发穷举)
// 2. IP 级 (防单源高频扫描)
// 3. 账号级 (防单卡密并发滥用)
// 4. 接口级 (保护高成本业务接口)
export function makeRateLimiter({ redis, resolveIp = req => req.clientIp || req.ip || 'unknown' }) {
  async function hit(key, limit, windowSec) {
    const count = await redis.incr(key)
    if (count === 1) await redis.expire(key, windowSec)
    return { allowed: count <= limit, count, limit, windowSec }
  }

  function middleware({ globalLimit, perIp, perAccount, perRoute }) {
    return async (req, res, next) => {
      const ip = resolveIp(req)
      const employeeId = req.auth?.sub
      const route = req.route?.path || req.path

      const checks = [
        globalLimit && hit(`rl:global:${route}`, globalLimit.limit, globalLimit.windowSec),
        perIp && hit(`rl:ip:${route}:${ip}`, perIp.limit, perIp.windowSec),
        employeeId && perAccount && hit(`rl:acct:${employeeId}`, perAccount.limit, perAccount.windowSec),
        perRoute && hit(`rl:route:${route}:${employeeId || ip}`, perRoute.limit, perRoute.windowSec),
      ].filter(Boolean)

      const results = await Promise.all(checks)
      const blocked = results.find(r => !r.allowed)
      if (blocked) {
        const retryAfter = blocked.windowSec || 60
        res.set('Retry-After', String(retryAfter))
        return res.status(429).json({ error: 'RATE_LIMITED', retryAfter })
      }
      next()
    }
  }

  // 登录与后台鉴权失败退避：第 4 次失败当场锁定并返回 lockedNow=true（后台第 3 次当场锁定），同时统计全局失败熔断
  async function recordLoginFailure(key, { globalScope = '', globalMaxPerMin = 0, strict = false } = {}) {
    const fails = await redis.incr(key)
    if (fails === 1) await redis.expire(key, 3600)

    const lockoutSec = strict
      ? (fails >= 5 ? 900 : fails >= 3 ? 180 : 0)
      : (fails >= 8 ? 600 : fails >= 4 ? 90 : 0)

    if (lockoutSec > 0) {
      await redis.set(`lock:${key}`, '1', 'EX', lockoutSec)
    }

    let globalLocked = false
    if (globalScope && globalMaxPerMin > 0) {
      const gKey = `gfail:${globalScope}`
      const gFails = await redis.incr(gKey)
      if (gFails === 1) await redis.expire(gKey, 60)
      if (gFails >= globalMaxPerMin) {
        await redis.set(`glock:${globalScope}`, '1', 'EX', 60)
        globalLocked = true
      }
    }

    return { fails, lockoutSec, lockedNow: lockoutSec > 0 || globalLocked }
  }

  async function getGlobalFailures(globalScope) {
    if (!globalScope) return 0
    return Number(await redis.get(`gfail:${globalScope}`)) || 0
  }

  async function isLocked(key, globalScope = '') {
    if (await redis.get(`lock:${key}`)) return true
    if (globalScope && (await redis.get(`glock:${globalScope}`))) return true
    return false
  }

  async function clearLoginFailures(key) {
    await redis.del(key)
    await redis.del(`lock:${key}`)
  }

  return { middleware, recordLoginFailure, getGlobalFailures, isLocked, clearLoginFailures }
}

const envInt = (name, fallback) => {
  const v = Number(process.env[name])
  return Number.isFinite(v) && v > 0 ? Math.floor(v) : fallback
}

export const limits = {
  handshake: {
    globalLimit: { limit: envInt('RATE_HANDSHAKE_GLOBAL', 180), windowSec: 60 },
    perIp: { limit: envInt('RATE_HANDSHAKE_PER_IP', 20), windowSec: 60 }
  },
  login: {
    globalLimit: { limit: envInt('RATE_LOGIN_GLOBAL', 120), windowSec: 60 },
    perIp: { limit: envInt('RATE_LOGIN_PER_IP', 12), windowSec: 60 },
    perAccount: { limit: envInt('RATE_LOGIN_PER_ACCT', 8), windowSec: 60 }
  },
  adminLogin: {
    globalLimit: { limit: envInt('RATE_ADMIN_GLOBAL', 20), windowSec: 60 },
    perIp: { limit: envInt('RATE_ADMIN_PER_IP', 5), windowSec: 60 }
  },
  refresh: {
    globalLimit: { limit: envInt('RATE_REFRESH_GLOBAL', 180), windowSec: 60 },
    perIp: { limit: envInt('RATE_REFRESH_PER_IP', 20), windowSec: 60 }
  },
  submitQuery: {
    globalLimit: { limit: envInt('RATE_QUERY_GLOBAL', 200), windowSec: 60 },
    perIp: { limit: envInt('RATE_QUERY_PER_IP', 25), windowSec: 60 },
    perAccount: { limit: envInt('RATE_QUERY_PER_ACCT', 10), windowSec: 60 },
    perRoute: { limit: envInt('RATE_QUERY_PER_ROUTE', 10), windowSec: 60 }
  },
  statusPoll: {
    perIp: { limit: 300, windowSec: 60 },
    perAccount: { limit: 120, windowSec: 60 }
  },
}
