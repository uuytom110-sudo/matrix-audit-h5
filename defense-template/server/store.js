// 唯一状态契约：所有防线（握手、防重放、限流、锁定、会话）只使用以下 8 个原子操作。
//   get / set / setNx / take / del / incr(首次创建定 TTL，支持 delta) / admit / release
// 内存与 SQLite 共用 localStore；Redis 全部单键 Lua + GETDEL（天然兼容 Redis Cluster，使用服务端 TIME）。
import { createLightweightRedisClient } from './primitives/redisClient.js'

function localStore(kv, atomic) {
  const live = k => {
    const row = kv.read(k)
    if (row && row.exp <= Date.now()) { kv.remove(k); return null }
    return row
  }
  const put = (k, v, ttlSec) => kv.write(k, v, Date.now() + ttlSec * 1000)
  const ops = {
    get: k => live(k)?.v ?? null,
    set: (k, v, ttl) => put(k, v, ttl),
    setNx: (k, v, ttl) => (live(k) ? false : (put(k, v, ttl), true)),
    take: k => { const v = live(k)?.v ?? null; kv.remove(k); return v },
    del: k => kv.remove(k),
    incr: (k, ttl, delta = 1) => {
      const row = live(k)
      const n = (row ? Number(row.v) : 0) + delta
      kv.write(k, n, row ? row.exp : Date.now() + ttl * 1000)
      return n
    },
    // 滑动窗口准入：[到期时间, 成员] 按插入顺序排列，过期项从队首弹出，绝无计数器漂移
    admit: (k, member, max, ttl) => {
      const now = Date.now(), list = live(k)?.v || []
      while (list.length && list[0][0] <= now) list.shift()
      if (list.length >= max) return false
      list.push([now + ttl * 1000, member])
      put(k, list, ttl)
      return true
    },
    release: (k, member) => {
      const row = live(k)
      if (row) kv.write(k, row.v.filter(x => x[1] !== member), row.exp)
    }
  }
  return Object.fromEntries(Object.entries(ops).map(([name, fn]) => [name, async (...a) => atomic(() => fn(...a))]))
}

// 单实例内存版：容量超限时先清过期，再淘汰最旧的非安全关键键（保护锁定/会话/防重放/后台状态键）
export function createMemoryDefenseStore({ maxKeys = 50000 } = {}) {
  const map = new Map()
  const PINNED = /^(lock|slock|glock|sess|rtused|seen|admin):/
  const evict = () => {
    const now = Date.now()
    for (const [k, r] of map) if (r.exp <= now) map.delete(k)
    for (const k of map.keys()) {
      if (map.size <= maxKeys * 0.9) break
      if (!PINNED.test(k)) map.delete(k)
    }
  }
  return {
    kind: 'memory',
    ...localStore({
      read: k => map.get(k) || null,
      write: (k, v, exp) => { if (map.size >= maxKeys && !map.has(k)) evict(); map.set(k, { v, exp }) },
      remove: k => map.delete(k)
    }, fn => fn())
  }
}

// 单机持久化版（better-sqlite3 IMMEDIATE 事务，防多进程升级死锁）
export function createSqliteDefenseStore(db, { table = 'defense_kv' } = {}) {
  if (!/^[a-zA-Z_]\w*$/.test(table)) throw new Error('INVALID_SQLITE_TABLE')
  db.exec(`
    CREATE TABLE IF NOT EXISTS ${table} (key TEXT PRIMARY KEY, value TEXT NOT NULL, expires_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_${table}_exp ON ${table}(expires_at);
  `)
  const sel = db.prepare(`SELECT value, expires_at FROM ${table} WHERE key = ?`)
  const up = db.prepare(`INSERT INTO ${table} VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at`)
  const del = db.prepare(`DELETE FROM ${table} WHERE key = ?`)
  const prune = db.prepare(`DELETE FROM ${table} WHERE expires_at <= ?`)
  const tx = db.transaction(fn => fn())
  let n = 0
  return {
    kind: 'sqlite',
    ...localStore({
      read: k => { const r = sel.get(k); return r ? { v: JSON.parse(r.value), exp: r.expires_at } : null },
      write: (k, v, exp) => { if (++n % 200 === 0) prune.run(Date.now()); up.run(k, JSON.stringify(v), exp) },
      remove: k => del.run(k).changes > 0
    }, fn => tx.immediate(fn))
  }
}

const LUA_INCR = `local d=tonumber(ARGV[2])
local n=redis.call('INCRBY',KEYS[1],d)
if n==d or redis.call('PTTL',KEYS[1])<0 then redis.call('PEXPIRE',KEYS[1],ARGV[1]) end
return n`

// 单键 ZSET + Redis 服务端 TIME：消除多实例时钟偏差，兼容 Redis Cluster
const LUA_ADMIT = `local t=redis.call('TIME')
local now=t[1]*1000+math.floor(t[2]/1000)
redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',now)
if redis.call('ZCARD',KEYS[1])>=tonumber(ARGV[2]) then return 0 end
redis.call('ZADD',KEYS[1],now+tonumber(ARGV[3]),ARGV[1])
redis.call('PEXPIRE',KEYS[1],ARGV[3])
return 1`

// 零依赖 Redis 存储适配器：
// - 直接传 URL 字符串: createRedisDefenseStore('redis://127.0.0.1:6379')
// - 内置轻量客户端 / node-redis: client.sendCommand(args)
// - ioredis: client.call(...args)
// 需要 Redis >= 6.2 (GETDEL)。Redis 故障时 fail-closed 抛 STATE_UNAVAILABLE (503)
export function createRedisDefenseStore(sendOrClientOrUrl, { prefix = 'wd:', connectTimeoutMs = 5000 } = {}) {
  let ownedClient = null
  const target = typeof sendOrClientOrUrl === 'string'
    ? (ownedClient = createLightweightRedisClient({ url: sendOrClientOrUrl, connectTimeoutMs }))
    : sendOrClientOrUrl

  const send = typeof target === 'function'
    ? target
    : typeof target?.sendCommand === 'function'
      ? args => target.sendCommand(args)
      : args => target.call(...args)

  const run = async (...args) => {
    try { return await send(args.map(String)) } catch (cause) {
      throw Object.assign(new Error('STATE_UNAVAILABLE', { cause }), { code: 'STATE_UNAVAILABLE' })
    }
  }
  const k = key => prefix + key
  const parse = s => (s == null ? null : JSON.parse(s))
  return {
    kind: 'redis',
    client: ownedClient || target,
    get: async key => parse(await run('GET', k(key))),
    set: async (key, v, ttl) => { await run('SET', k(key), JSON.stringify(v), 'PX', Math.max(1000, Math.ceil(ttl * 1000))) },
    setNx: async (key, v, ttl) => (await run('SET', k(key), JSON.stringify(v), 'PX', Math.max(1000, Math.ceil(ttl * 1000)), 'NX')) != null,
    take: async key => parse(await run('GETDEL', k(key))),
    del: async key => { await run('DEL', k(key)) },
    incr: async (key, ttl, delta = 1) => Number(await run('EVAL', LUA_INCR, 1, k(key), Math.max(1000, Math.ceil(ttl * 1000)), delta)),
    admit: async (key, member, max, ttl) => Number(await run('EVAL', LUA_ADMIT, 1, k(key), member, max, Math.max(1000, Math.ceil(ttl * 1000)))) === 1,
    release: async (key, member) => { await run('ZREM', k(key), member) },
    close: async () => { if (ownedClient) await ownedClient.quit() }
  }
}
