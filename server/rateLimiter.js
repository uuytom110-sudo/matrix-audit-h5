// 五维限流、C 段子网联防、指数波次全局熔断与蜜罐即时封禁核心:
// 1. 全局级 (防分布式海量代理池跨网段并发穷举 + 连续攻击波次指数退避)
// 2. 子网级 (/24 IPv4 & /64 IPv6 聚合统计，压制同机房/住宅代理段轮换 IP)
// 3. IP 级 (防单源高频扫描，连续第 4 次错码当场 429 锁定)
// 4. 账号级 (防单卡密并发滥用)
// 5. 接口级 + 蜜罐诱捕 (触碰 SQLi/金丝雀诱饵卡密首包封禁 30 分钟)

export function extractSubnet(rawIp = '') {
  const ip = String(rawIp || '').trim().toLowerCase()
  if (!ip || ip === 'unknown' || ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1') {
    return ''
  }
  const v4Match = ip.replace(/^::ffff:/, '').match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/)
  if (v4Match) {
    return `v4:${v4Match[1]}.${v4Match[2]}.${v4Match[3]}.0/24`
  }
  if (ip.includes(':')) {
    const parts = ip.split(':').filter(Boolean)
    return `v6:${parts.slice(0, 4).join(':')}::/64`
  }
  return ''
}

export function makeRateLimiter({ redis, resolveIp = req => req.clientIp || req.ip || 'unknown' }) {
  async function hit(key, limit, windowSec) {
    const count = await redis.incr(key)
    if (count === 1) await redis.expire(key, windowSec)
    return { allowed: count <= limit, count, limit, windowSec }
  }

  function middleware({ globalLimit, perSubnet, perIp, perAccount, perRoute }) {
    return async (req, res, next) => {
      const ip = resolveIp(req)
      const subnet = req.clientSubnet ?? extractSubnet(ip)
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
        const retryAfter = blocked.windowSec || 60
        res.set('Retry-After', String(retryAfter))
        return res.status(429).json({ error: 'RATE_LIMITED', retryAfter })
      }
      next()
    }
  }

  // 登录与后台鉴权失败退避：单 IP 阶梯锁定 + C 段子网聚合锁定 + 全局攻击波次指数熔断
  async function recordLoginFailure(key, {
    ip = '',
    globalScope = '',
    globalMaxPerMin = 0,
    subnetMaxFails = Number(process.env.SUBNET_LOGIN_FAIL_LIMIT) || 12,
    strict = false
  } = {}) {
    const fails = await redis.incr(key)
    if (fails === 1) await redis.expire(key, 3600)

    let lockoutSec = strict
      ? (fails >= 5 ? 900 : fails >= 3 ? 180 : 0)
      : (fails >= 8 ? 600 : fails >= 4 ? 90 : 0)

    if (lockoutSec > 0) {
      await redis.set(`lock:${key}`, '1', 'EX', lockoutSec)
    }

    let subnetFails = 0
    let subnetLocked = false
    const subnet = extractSubnet(ip)
    const scopeTag = globalScope || (strict ? 'admin_login' : 'user_login')
    if (subnet) {
      const sKey = `sfail:${scopeTag}:${subnet}`
      subnetFails = await redis.incr(sKey)
      if (subnetFails === 1) await redis.expire(sKey, 600)
      const sThreshold = strict ? 6 : subnetMaxFails
      if (sThreshold > 0 && subnetFails >= sThreshold) {
        const sLockSec = strict ? 600 : 180
        await redis.set(`slock:${scopeTag}:${subnet}`, '1', 'EX', sLockSec)
        subnetLocked = true
        lockoutSec = Math.max(lockoutSec, sLockSec)
      }
    }

    let globalLocked = false
    if (globalScope && globalMaxPerMin > 0) {
      const gKey = `gfail:${globalScope}`
      const gFails = await redis.incr(gKey)
      if (gFails === 1) await redis.expire(gKey, 60)
      if (gFails >= globalMaxPerMin) {
        const wKey = `gwave:${globalScope}`
        const wave = await redis.incr(wKey)
        if (wave === 1) await redis.expire(wKey, 900)
        const gLockSec = wave >= 3 ? 300 : wave === 2 ? 180 : 60
        await redis.set(`glock:${globalScope}`, '1', 'EX', gLockSec)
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

  // 蜜罐诱捕分级即时封禁：高危注入载荷首包封禁 30 分钟并抬升子网警戒；普通演示诱饵码仅短封单 IP（默认 300s）且不连坐共用 Wi-Fi 子网
  async function tripHoneypot(key, {
    ip = '',
    globalScope = 'user_login',
    banSec = 1800,
    affectSubnet = true
  } = {}) {
    await redis.set(`lock:${key}`, '1', 'EX', banSec)
    if (affectSubnet) {
      const subnet = extractSubnet(ip)
      if (subnet) {
        const sKey = `sfail:${globalScope}:${subnet}`
        for (let i = 0; i < 4; i++) {
          const c = await redis.incr(sKey)
          if (c === 1) await redis.expire(sKey, 600)
        }
      }
    }
    if (globalScope) {
      const gKey = `gfail:${globalScope}`
      const c = await redis.incr(gKey)
      if (c === 1) await redis.expire(gKey, 60)
    }
    return { lockoutSec: banSec, lockedNow: true }
  }

  async function getGlobalFailures(globalScope) {
    if (!globalScope) return 0
    return Number(await redis.get(`gfail:${globalScope}`)) || 0
  }

  async function getFailureSignals({ key = '', ip = '', globalScope = '' } = {}) {
    const subnet = extractSubnet(ip)
    const scopeTag = globalScope || 'user_login'
    const [ipRaw, subRaw, gRaw, wRaw] = await Promise.all([
      key ? redis.get(key) : null,
      subnet ? redis.get(`sfail:${scopeTag}:${subnet}`) : null,
      globalScope ? redis.get(`gfail:${globalScope}`) : null,
      globalScope ? redis.get(`gwave:${globalScope}`) : null
    ])
    return {
      ipFails: Number(ipRaw) || 0,
      subnetFails: Number(subRaw) || 0,
      globalFails: Number(gRaw) || 0,
      globalWaves: Number(wRaw) || 0
    }
  }

  async function isLocked(key, globalScope = '', ip = '') {
    if (key && (await redis.get(`lock:${key}`))) return true
    const subnet = extractSubnet(ip)
    const scopeTag = globalScope || 'user_login'
    if (subnet && (await redis.get(`slock:${scopeTag}:${subnet}`))) return true
    if (globalScope && (await redis.get(`glock:${globalScope}`))) return true
    return false
  }

  async function clearLoginFailures(key) {
    await redis.del(key)
    await redis.del(`lock:${key}`)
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
