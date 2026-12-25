// 五维跨实例原子限流、RFC 4291 IPv6/IPv4 精准子网统计、指数波次熔断与分级蜜罐核心 (P1)
// 环环相扣特性：
// 1. 接入 networkTrust 规范化 IP 与 128-bit 完整展开的 /64 IPv6 & /24 IPv4 子网统计，封死压缩态/映射态 IP 变体绕过。
// 2. 优先调用 store.incrWindow() 单步原子 Lua/事务计数，确保多实例共享 Redis 下零过期竞态并返回精确剩余 Retry-After。
import { canonicalizeIp, extractCanonicalSubnet } from './networkTrust.js'

export const extractSubnet = extractCanonicalSubnet

export function makeRateLimiter({
  store = null,
  redis,
  resolveIp = req => req.clientIp || req.ip || 'unknown'
}) {
  const kvRedis = redis || store?.redis

  async function atomicIncrWindow(key, windowSec) {
    if (store && typeof store.incrWindow === 'function') {
      return await store.incrWindow(key, windowSec)
    }
    const count = await kvRedis.incr(key)
    if (count === 1) await kvRedis.expire(key, windowSec)
    return { count, ttlSec: windowSec }
  }

  async function hit(key, limit, windowSec) {
    const { count, ttlSec } = await atomicIncrWindow(key, windowSec)
    return { allowed: count <= limit, count, limit, windowSec, retryAfter: ttlSec || windowSec }
  }

  function normIpKey(rawIp) {
    return canonicalizeIp(rawIp) || String(rawIp || 'unknown').trim()
  }

  function middleware({ globalLimit, perSubnet, perIp, perAccount, perRoute }) {
    return async (req, res, next) => {
      const ip = normIpKey(resolveIp(req))
      const subnet = req.clientSubnet ?? extractCanonicalSubnet(ip)
      const employeeId = req.auth?.sub
      const route = req.route?.path || req.path

      const checks = [
        globalLimit && hit(`rl:global:${route}`, globalLimit.limit, globalLimit.windowSec),
        perSubnet && subnet && hit(`rl:sub:${route}:${subnet}`, perSubnet.limit, perSubnet.windowSec),
        perIp && hit(`rl:ip:${route}:${ip}`, perIp.limit, perIp.windowSec),
        employeeId && perAccount && hit(`rl:acct:${employeeId}`, perAccount.limit, perAccount.windowSec),
        perRoute && hit(`rl:route:${route}:${employeeId || ip}`, perRoute.limit, perRoute.windowSec)
      ].filter(Boolean)

      const results = await Promise.all(checks)
      const blocked = results.find(r => !r.allowed)
      if (blocked) {
        const retryAfter = blocked.retryAfter || blocked.windowSec || 60
        res.set('Retry-After', String(retryAfter))
        return res.status(429).json({ error: 'RATE_LIMITED', retryAfter })
      }
      next()
    }
  }

  async function recordLoginFailure(key, {
    ip = '',
    globalScope = '',
    globalMaxPerMin = 0,
    subnetMaxFails = Number(process.env.SUBNET_LOGIN_FAIL_LIMIT) || 12,
    strict = false
  } = {}) {
    const { count: fails } = await atomicIncrWindow(key, 3600)

    let lockoutSec = strict
      ? (fails >= 5 ? 900 : fails >= 3 ? 180 : 0)
      : (fails >= 8 ? 600 : fails >= 4 ? 90 : 0)

    if (lockoutSec > 0) {
      await kvRedis.set(`lock:${key}`, '1', 'EX', lockoutSec)
    }

    let subnetFails = 0
    let subnetLocked = false
    const subnet = extractCanonicalSubnet(ip)
    const scopeTag = globalScope || (strict ? 'admin_login' : 'user_login')
    if (subnet) {
      const sKey = `sfail:${scopeTag}:${subnet}`
      const subWin = await atomicIncrWindow(sKey, 600)
      subnetFails = subWin.count
      const sThreshold = strict ? 6 : subnetMaxFails
      if (sThreshold > 0 && subnetFails >= sThreshold) {
        const sLockSec = strict ? 600 : 180
        await kvRedis.set(`slock:${scopeTag}:${subnet}`, '1', 'EX', sLockSec)
        subnetLocked = true
        lockoutSec = Math.max(lockoutSec, sLockSec)
      }
    }

    let globalLocked = false
    if (globalScope && globalMaxPerMin > 0) {
      const gKey = `gfail:${globalScope}`
      const { count: gFails } = await atomicIncrWindow(gKey, 60)
      if (gFails >= globalMaxPerMin) {
        const wKey = `gwave:${globalScope}`
        const { count: wave } = await atomicIncrWindow(wKey, 900)
        const gLockSec = wave >= 3 ? 300 : wave === 2 ? 180 : 60
        await kvRedis.set(`glock:${globalScope}`, '1', 'EX', gLockSec)
        globalLocked = true
        lockoutSec = Math.max(lockoutSec, gLockSec)
      }
    }

    return {
      fails,
      subnetFails,
      lockoutSec,
      lockedNow: lockoutSec > 0 || subnetLocked || globalLocked
    }
  }

  async function tripHoneypot(key, {
    ip = '',
    globalScope = 'user_login',
    banSec = 1800,
    affectSubnet = true
  } = {}) {
    await kvRedis.set(`lock:${key}`, '1', 'EX', banSec)
    if (affectSubnet) {
      const subnet = extractCanonicalSubnet(ip)
      if (subnet) {
        const sKey = `sfail:${globalScope}:${subnet}`
        for (let i = 0; i < 4; i++) {
          await atomicIncrWindow(sKey, 600)
        }
      }
    }
    if (globalScope) {
      await atomicIncrWindow(`gfail:${globalScope}`, 60)
    }
    return { lockoutSec: banSec, lockedNow: true }
  }

  async function getGlobalFailures(globalScope) {
    if (!globalScope) return 0
    return Number(await kvRedis.get(`gfail:${globalScope}`)) || 0
  }

  async function getFailureSignals({ key = '', ip = '', globalScope = '' } = {}) {
    const subnet = extractCanonicalSubnet(ip)
    const scopeTag = globalScope || 'user_login'
    const [ipRaw, subRaw, gRaw, wRaw] = await Promise.all([
      key ? kvRedis.get(key) : null,
      subnet ? kvRedis.get(`sfail:${scopeTag}:${subnet}`) : null,
      globalScope ? kvRedis.get(`gfail:${globalScope}`) : null,
      globalScope ? kvRedis.get(`gwave:${globalScope}`) : null
    ])
    return {
      ipFails: Number(ipRaw) || 0,
      subnetFails: Number(subRaw) || 0,
      globalFails: Number(gRaw) || 0,
      globalWaves: Number(wRaw) || 0
    }
  }

  async function isLocked(key, globalScope = '', ip = '') {
    if (key && (await kvRedis.get(`lock:${key}`))) return true
    const subnet = extractCanonicalSubnet(ip)
    const scopeTag = globalScope || 'user_login'
    if (subnet && (await kvRedis.get(`slock:${scopeTag}:${subnet}`))) return true
    if (globalScope && (await kvRedis.get(`glock:${globalScope}`))) return true
    return false
  }

  async function clearLoginFailures(key) {
    await kvRedis.del(key)
    await kvRedis.del(`lock:${key}`)
  }

  return {
    middleware,
    recordLoginFailure,
    tripHoneypot,
    getGlobalFailures,
    getFailureSignals,
    isLocked,
    clearLoginFailures
  }
}

const envInt = (name, fallback) => {
  const v = Number(process.env[name])
  return Number.isFinite(v) && v > 0 ? Math.floor(v) : fallback
}

export const limits = {
  handshake: {
    globalLimit: { limit: envInt('RATE_HANDSHAKE_GLOBAL', 180), windowSec: 60 },
    perSubnet: { limit: envInt('RATE_HANDSHAKE_PER_SUBNET', 45), windowSec: 60 },
    perIp: { limit: envInt('RATE_HANDSHAKE_PER_IP', 18), windowSec: 60 }
  },
  login: {
    globalLimit: { limit: envInt('RATE_LOGIN_GLOBAL', 120), windowSec: 60 },
    perSubnet: { limit: envInt('RATE_LOGIN_PER_SUBNET', 35), windowSec: 60 },
    perIp: { limit: envInt('RATE_LOGIN_PER_IP', 12), windowSec: 60 },
    perAccount: { limit: envInt('RATE_LOGIN_PER_ACCT', 8), windowSec: 60 }
  },
  adminLogin: {
    globalLimit: { limit: envInt('RATE_ADMIN_GLOBAL', 20), windowSec: 60 },
    perSubnet: { limit: envInt('RATE_ADMIN_PER_SUBNET', 10), windowSec: 60 },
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
  }
}
