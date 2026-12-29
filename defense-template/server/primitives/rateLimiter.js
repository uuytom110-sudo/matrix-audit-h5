// 高并发跨实例五维限流 + 渐进退避锁定 + 分级蜜罐封禁：
// 1. 双窗加权计数（O(1) 空间，消除固定窗 2 倍边界突发，高 QPS 全局限流零 UUID 膨胀）
// 2. 由窄到宽逐层短路（perIp -> perSubnet -> perAccount -> perRoute -> global，单 IP 洪泛绝不消耗全局额度）
// 3. 分级蜜罐封禁支持单次原子增量（1 RTT 抬升子网警戒值，低置信度误输不误伤同子网）
import { ipKey, extractSubnet } from './net.js'
export { extractSubnet }

const rule = (limit, windowSec = 60) => ({ limit, windowSec })
export const limits = {
  handshake: { perIp: rule(18), perSubnet: rule(45), global: rule(180) },
  login: { perIp: rule(12), perSubnet: rule(35), perAccount: rule(8), global: rule(120) },
  adminLogin: { perIp: rule(5), perSubnet: rule(10), global: rule(20) },
  refresh: { perIp: rule(20), global: rule(180) },
  submitQuery: { perIp: rule(12), perSubnet: rule(40), perAccount: rule(25), perRoute: rule(20), global: rule(160) }
}

export function makeRateLimiter({ store, resolveIp = req => req.clientIp || 'unknown' }) {
  async function hit(key, { limit, windowSec }) {
    const ms = windowSec * 1000, now = Date.now(), w = Math.floor(now / ms)
    const cur = await store.incr(`rl:${key}:${w}`, windowSec * 2)
    const prev = Number(await store.get(`rl:${key}:${w - 1}`)) || 0
    return cur + prev * (1 - (now % ms) / ms) <= limit
  }

  function middleware({ perIp, perSubnet, perAccount, perRoute, global, globalLimit } = {}) {
    const gRule = global || globalLimit
    return async (req, res, next) => {
      try {
        const ip = resolveIp(req), id = ipKey(ip), subnet = extractSubnet(ip), user = req.auth?.sub
        const path = `${req.baseUrl || ''}${req.route?.path || req.path || (req.url || '').split('?')[0]}`
        const layers = [
          [perIp, `ip:${path}:${id}`],
          [subnet && perSubnet, `sub:${path}:${subnet}`],
          [user && perAccount, `acct:${user}`],
          [perRoute, `route:${path}:${user || id}`],
          [gRule, `all:${path}`]
        ]
        for (const [r, key] of layers) {
          if (r && !(await hit(key, r))) {
            res.set?.('Retry-After', String(r.windowSec)) || res.setHeader?.('Retry-After', String(r.windowSec))
            return res.status(429).json({ error: 'RATE_LIMITED', retryAfter: r.windowSec })
          }
        }
        next()
      } catch (err) { next(err) }
    }
  }

  async function recordFailure(key, { ip = '', scope = 'auth', globalMax = 0, subnetMax = 12, tiers = [[8, 600], [4, 90]] } = {}) {
    const fails = await store.incr(key, 3600)
    let lock = tiers.find(([n]) => fails >= n)?.[1] || 0
    if (lock) await store.set(`lock:${key}`, 1, lock)
    const subnet = extractSubnet(ip)
    if (subnet && (await store.incr(`sfail:${scope}:${subnet}`, 600)) >= subnetMax) {
      await store.set(`slock:${scope}:${subnet}`, 1, 180)
      lock = Math.max(lock, 180)
    }
    if (globalMax > 0 && (await store.incr(`gfail:${scope}`, 60)) >= globalMax) {
      const wave = await store.incr(`gwave:${scope}`, 900)
      const sec = [60, 180, 300][Math.min(wave, 3) - 1]
      await store.set(`glock:${scope}`, 1, sec)
      lock = Math.max(lock, sec)
    }
    return { fails, lock }
  }

  async function ban(key, { ip = '', scope = 'auth', sec = 1800, subnetWeight = 4 } = {}) {
    const subnet = extractSubnet(ip)
    await Promise.all([
      store.set(`lock:${key}`, 1, sec),
      subnet && subnetWeight > 0 && store.incr(`sfail:${scope}:${subnet}`, 600, subnetWeight),
      store.incr(`gfail:${scope}`, 60, 1)
    ])
    return { lock: sec }
  }

  async function signals(key, ip, scope = 'auth') {
    const subnet = extractSubnet(ip)
    const [ipFails, subnetFails, globalFails, waves] = await Promise.all(
      [key, subnet && `sfail:${scope}:${subnet}`, `gfail:${scope}`, `gwave:${scope}`]
        .map(async k => (k ? Number(await store.get(k)) || 0 : 0)))
    return { ipFails, subnetFails, globalFails, waves }
  }

  async function isLocked(key, ip = '', scope = 'auth') {
    const subnet = extractSubnet(ip)
    return Boolean((await store.get(`lock:${key}`)) || (await store.get(`glock:${scope}`)) ||
      (subnet && (await store.get(`slock:${scope}:${subnet}`))))
  }

  const clear = async key => { await Promise.all([store.del(key), store.del(`lock:${key}`)]) }

  return { hit, middleware, recordFailure, ban, signals, isLocked, clear }
}
