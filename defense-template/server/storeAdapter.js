// 通用轻量化共享状态存储引擎 (零强制外部依赖)
// 统一提供三套同构原子存储适配器：
// 1. createMemoryDefenseStore()       — 进程内零依赖内存模式
// 2. createSqliteDefenseStore(sqlite) — 单机事务持久化模式 (better-sqlite3)
// 3. createRedisDefenseStore(client)  — 多实例共享 Redis 模式 (内置零依赖 node:net RESP2 客户端 + 原子 Lua 脚本，亦兼容 ioredis / node-redis)
import net from 'node:net'
import tls from 'node:tls'

// ==================== 零外部依赖原生 RESP2 TCP Redis 客户端 (~100 行) ====================
function encodeRespCommand(args) {
  let out = `*${args.length}\r\n`
  for (const raw of args) {
    const str = String(raw ?? '')
    out += `$${Buffer.byteLength(str, 'utf8')}\r\n${str}\r\n`
  }
  return out
}

function parseRespValue(buf, offset = 0) {
  if (offset >= buf.length) return null
  const prefix = buf[offset]
  const lineEnd = buf.indexOf('\r\n', offset)
  if (lineEnd === -1) return null

  // +Simple String / -Error / :Integer
  if (prefix === 0x2b) {
    return { value: buf.toString('utf8', offset + 1, lineEnd), next: lineEnd + 2 }
  }
  if (prefix === 0x2d) {
    const err = new Error(buf.toString('utf8', offset + 1, lineEnd))
    return { error: err, next: lineEnd + 2 }
  }
  if (prefix === 0x3a) {
    return { value: Number(buf.toString('utf8', offset + 1, lineEnd)), next: lineEnd + 2 }
  }
  // $Bulk String
  if (prefix === 0x24) {
    const len = Number(buf.toString('utf8', offset + 1, lineEnd))
    if (len < 0) return { value: null, next: lineEnd + 2 }
    const bodyStart = lineEnd + 2
    const bodyEnd = bodyStart + len
    if (buf.length < bodyEnd + 2) return null
    return { value: buf.toString('utf8', bodyStart, bodyEnd), next: bodyEnd + 2 }
  }
  // *Array
  if (prefix === 0x2a) {
    const count = Number(buf.toString('utf8', offset + 1, lineEnd))
    if (count < 0) return { value: null, next: lineEnd + 2 }
    const arr = []
    let cursor = lineEnd + 2
    for (let i = 0; i < count; i++) {
      const item = parseRespValue(buf, cursor)
      if (!item) return null
      if (item.error) return item
      arr.push(item.value)
      cursor = item.next
    }
    return { value: arr, next: cursor }
  }
  return { error: new Error('INVALID_RESP_FRAME'), next: buf.length }
}

export function connectLiteRedis(redisUrl = 'redis://127.0.0.1:6379') {
  const u = new URL(redisUrl)
  const useTls = u.protocol === 'rediss:'
  const host = u.hostname || '127.0.0.1'
  const port = Number(u.port) || 6379
  const password = u.password ? decodeURIComponent(u.password) : ''
  const username = u.username ? decodeURIComponent(u.username) : ''
  const dbIndex = u.pathname && u.pathname.length > 1 ? Number(u.pathname.slice(1)) : 0

  let socket = null
  let rxBuf = Buffer.alloc(0)
  let inflight = []
  let connectPromise = null
  let closed = false

  function rejectAll(err) {
    const pending = inflight
    inflight = []
    for (const item of pending) item.reject(err)
  }

  function onData(chunk) {
    rxBuf = rxBuf.length === 0 ? chunk : Buffer.concat([rxBuf, chunk])
    while (inflight.length > 0 && rxBuf.length > 0) {
      const parsed = parseRespValue(rxBuf, 0)
      if (!parsed) break
      rxBuf = rxBuf.subarray(parsed.next)
      const waiter = inflight.shift()
      if (parsed.error) waiter.reject(parsed.error)
      else waiter.resolve(parsed.value)
    }
  }

  function writeDirect(args) {
    return new Promise((resolve, reject) => {
      inflight.push({ resolve, reject })
      socket.write(encodeRespCommand(args))
    })
  }

  function ensureConnected() {
    if (closed) return Promise.reject(new Error('REDIS_CLOSED'))
    if (connectPromise) return connectPromise
    connectPromise = new Promise((resolve, reject) => {
      const s = useTls ? tls.connect({ host, port, servername: host }) : net.createConnection({ host, port })
      socket = s
      s.setNoDelay(true)
      s.on('data', onData)
      s.on('error', err => {
        connectPromise = null
        rejectAll(err)
        reject(err)
      })
      s.on('close', () => {
        connectPromise = null
        if (!closed) rejectAll(new Error('REDIS_CONNECTION_LOST'))
      })
      s.once(useTls ? 'secureConnect' : 'connect', async () => {
        try {
          if (password) {
            const authArgs = username ? ['AUTH', username, password] : ['AUTH', password]
            await writeDirect(authArgs)
          }
          if (dbIndex > 0) {
            await writeDirect(['SELECT', String(dbIndex)])
          }
          resolve(s)
        } catch (e) {
          reject(e)
        }
      })
    })
    return connectPromise
  }

  async function sendCommand(...args) {
    await ensureConnected()
    return writeDirect(args)
  }

  async function close() {
    closed = true
    if (socket) {
      socket.destroy()
      socket = null
    }
  }

  return { sendCommand, close }
}

// ==================== 1. 内存原子存储适配器 ====================
export function createMemoryDefenseStore() {
  const map = new Map()
  let ops = 0

  function prune() {
    if (++ops % 200 !== 0) return
    const now = Date.now()
    for (const [k, v] of map.entries()) {
      if (v.exp <= now) map.delete(k)
    }
  }

  function get(key) {
    prune()
    const item = map.get(key)
    if (!item) return undefined
    if (item.exp <= Date.now()) {
      map.delete(key)
      return undefined
    }
    return item.val
  }

  function set(key, val, ttlSec = 60) {
    prune()
    map.set(key, { val, exp: Date.now() + ttlSec * 1000 })
    return true
  }

  function take(key) {
    const val = get(key)
    map.delete(key)
    return val
  }

  function del(key) {
    return map.delete(key)
  }

  function setNx(key, val, ttlMs = 60000) {
    if (get(key) !== undefined) return false
    map.set(key, { val, exp: Date.now() + ttlMs })
    return true
  }

  function incrWindow(key, windowSec = 60) {
    const now = Date.now()
    const item = map.get(key)
    if (!item || item.exp <= now) {
      const exp = now + windowSec * 1000
      map.set(key, { val: 1, exp })
      return { count: 1, ttlSec: windowSec }
    }
    item.val = (Number(item.val) || 0) + 1
    return { count: item.val, ttlSec: Math.max(1, Math.ceil((item.exp - now) / 1000)) }
  }

  function acquireQuota(key, maxLimit, ttlSec = 60) {
    const now = Date.now()
    const item = map.get(key)
    const cur = item && item.exp > now ? (Number(item.val) || 0) : 0
    if (cur >= maxLimit) {
      const ttl = item && item.exp > now ? Math.max(1, Math.ceil((item.exp - now) / 1000)) : ttlSec
      return { ok: false, count: cur, ttlSec: ttl }
    }
    if (!item || item.exp <= now) {
      map.set(key, { val: 1, exp: now + ttlSec * 1000 })
      return { ok: true, count: 1, ttlSec }
    }
    item.val = cur + 1
    return { ok: true, count: item.val, ttlSec: Math.max(1, Math.ceil((item.exp - now) / 1000)) }
  }

  function releaseQuota(key) {
    const item = map.get(key)
    if (!item || item.exp <= Date.now()) {
      map.delete(key)
      return 0
    }
    const next = (Number(item.val) || 0) - 1
    if (next <= 0) {
      map.delete(key)
      return 0
    }
    item.val = next
    return next
  }

  function incr(key, windowSec = 60) {
    return incrWindow(key, windowSec).count
  }

  function decr(key) {
    return releaseQuota(key)
  }

  function expire(key, ttlSec) {
    const item = map.get(key)
    if (!item || item.exp <= Date.now()) return false
    item.exp = Date.now() + ttlSec * 1000
    return true
  }

  const redis = {
    async get(key) {
      const v = get(key)
      return v === undefined ? null : (typeof v === 'string' ? v : JSON.stringify(v))
    },
    async set(key, value, ...args) {
      let ttlMs = 60000
      let nx = false
      for (let i = 0; i < args.length; i++) {
        const f = String(args[i]).toUpperCase()
        if (f === 'PX') ttlMs = Number(args[++i]) || ttlMs
        else if (f === 'EX') ttlMs = (Number(args[++i]) || 60) * 1000
        else if (f === 'NX') nx = true
      }
      if (nx) return setNx(key, String(value), ttlMs) ? 'OK' : null
      map.set(key, { val: String(value), exp: Date.now() + ttlMs })
      return 'OK'
    },
    async incr(key) { return incr(key, 60) },
    async expire(key, sec) { return expire(key, sec) ? 1 : 0 },
    async del(key) { return del(key) ? 1 : 0 }
  }

  return {
    mode: 'memory',
    get, set, take, del, setNx, incrWindow, acquireQuota, releaseQuota, incr, decr, expire, redis,
    close: async () => {}
  }
}

// ==================== 2. SQLite 事务原子存储适配器 ====================
export function createSqliteDefenseStore(sqlite) {
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS defense_kv (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_defense_kv_exp ON defense_kv(expires_at);
  `)

  const stmtGet = sqlite.prepare('SELECT value, expires_at FROM defense_kv WHERE key = ?')
  const stmtSet = sqlite.prepare(`
    INSERT INTO defense_kv (key, value, expires_at) VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at
  `)
  const stmtSetNx = sqlite.prepare('INSERT OR IGNORE INTO defense_kv (key, value, expires_at) VALUES (?, ?, ?)')
  const stmtDel = sqlite.prepare('DELETE FROM defense_kv WHERE key = ?')
  const stmtPrune = sqlite.prepare('DELETE FROM defense_kv WHERE expires_at <= ?')

  let ops = 0
  const prune = () => { if (++ops % 200 === 0) stmtPrune.run(Date.now()) }

  const takeTx = sqlite.transaction((key) => {
    const row = stmtGet.get(key)
    if (!row) return undefined
    stmtDel.run(key)
    if (row.expires_at <= Date.now()) return undefined
    try { return JSON.parse(row.value) } catch { return row.value }
  })

  const incrWinTx = sqlite.transaction((key, windowSec) => {
    const now = Date.now()
    const row = stmtGet.get(key)
    if (!row || row.expires_at <= now) {
      stmtSet.run(key, '1', now + windowSec * 1000)
      return { count: 1, ttlSec: windowSec }
    }
    const next = (Number(row.value) || 0) + 1
    stmtSet.run(key, String(next), row.expires_at)
    return { count: next, ttlSec: Math.max(1, Math.ceil((row.expires_at - now) / 1000)) }
  })

  const acquireQuotaTx = sqlite.transaction((key, maxLimit, ttlSec) => {
    const now = Date.now()
    const row = stmtGet.get(key)
    const active = row && row.expires_at > now
    const cur = active ? (Number(row.value) || 0) : 0
    if (cur >= maxLimit) {
      const ttl = active ? Math.max(1, Math.ceil((row.expires_at - now) / 1000)) : ttlSec
      return { ok: false, count: cur, ttlSec: ttl }
    }
    if (!active) {
      stmtSet.run(key, '1', now + ttlSec * 1000)
      return { ok: true, count: 1, ttlSec }
    }
    const next = cur + 1
    stmtSet.run(key, String(next), row.expires_at)
    return { ok: true, count: next, ttlSec: Math.max(1, Math.ceil((row.expires_at - now) / 1000)) }
  })

  const decrTx = sqlite.transaction((key) => {
    const now = Date.now()
    const row = stmtGet.get(key)
    if (!row || row.expires_at <= now) {
      if (row) stmtDel.run(key)
      return 0
    }
    const next = (Number(row.value) || 0) - 1
    if (next <= 0) {
      stmtDel.run(key)
      return 0
    }
    stmtSet.run(key, String(next), row.expires_at)
    return next
  })

  const setNxTx = sqlite.transaction((key, val, ttlMs) => {
    const now = Date.now()
    const row = stmtGet.get(key)
    if (row && row.expires_at <= now) stmtDel.run(key)
    return stmtSetNx.run(key, String(val), now + ttlMs).changes > 0
  })

  function get(key) {
    prune()
    const row = stmtGet.get(key)
    if (!row) return undefined
    if (row.expires_at <= Date.now()) { stmtDel.run(key); return undefined }
    try { return JSON.parse(row.value) } catch { return row.value }
  }

  function set(key, val, ttlSec = 60) {
    prune()
    stmtSet.run(key, JSON.stringify(val), Date.now() + ttlSec * 1000)
    return true
  }

  function take(key) { prune(); return takeTx(key) }
  function del(key) { return stmtDel.run(key).changes > 0 }
  function setNx(key, val, ttlMs = 60000) { prune(); return setNxTx(key, val, ttlMs) }
  function incrWindow(key, windowSec = 60) { prune(); return incrWinTx(key, windowSec) }
  function acquireQuota(key, maxLimit, ttlSec = 60) { prune(); return acquireQuotaTx(key, maxLimit, ttlSec) }
  function releaseQuota(key) { prune(); return decrTx(key) }
  function incr(key, windowSec = 60) { return incrWindow(key, windowSec).count }
  function decr(key) { return decrTx(key) }
  function expire(key, sec) {
    const row = stmtGet.get(key)
    if (!row || row.expires_at <= Date.now()) return false
    stmtSet.run(key, row.value, Date.now() + sec * 1000)
    return true
  }

  const redis = {
    async get(key) {
      const v = get(key)
      return v === undefined ? null : (typeof v === 'string' ? v : JSON.stringify(v))
    },
    async set(key, value, ...args) {
      let ttlMs = 60000, nx = false
      for (let i = 0; i < args.length; i++) {
        const f = String(args[i]).toUpperCase()
        if (f === 'PX') ttlMs = Number(args[++i]) || ttlMs
        else if (f === 'EX') ttlMs = (Number(args[++i]) || 60) * 1000
        else if (f === 'NX') nx = true
      }
      if (nx) return setNxTx(key, value, ttlMs) ? 'OK' : null
      stmtSet.run(key, String(value), Date.now() + ttlMs)
      return 'OK'
    },
    async incr(key) { return incrWindow(key, 60).count },
    async expire(key, sec) { return expire(key, sec) ? 1 : 0 },
    async del(key) { return stmtDel.run(key).changes }
  }

  return {
    mode: 'sqlite',
    get, set, take, del, setNx, incrWindow, acquireQuota, releaseQuota, incr, decr, expire, redis,
    close: async () => {}
  }
}

// ==================== 3. Redis 跨实例共享原子存储适配器 (Lua 单往返原子脚本) ====================
const LUA_TAKE = `
local v = redis.call('GET', KEYS[1])
if v then redis.call('DEL', KEYS[1]) end
return v
`

const LUA_INCR_WIN = `
local c = redis.call('INCR', KEYS[1])
local ttl = tonumber(ARGV[1])
if c == 1 then redis.call('PEXPIRE', KEYS[1], ttl) end
local pttl = redis.call('PTTL', KEYS[1])
if pttl < 0 then redis.call('PEXPIRE', KEYS[1], ttl); pttl = ttl end
return {c, pttl}
`

const LUA_ACQUIRE_QUOTA = `
local cur = tonumber(redis.call('GET', KEYS[1]) or '0')
local max = tonumber(ARGV[1])
local ttl = tonumber(ARGV[2])
if cur >= max then
  local pttl = redis.call('PTTL', KEYS[1])
  if pttl < 0 then pttl = ttl end
  return {0, cur, pttl}
end
local c = redis.call('INCR', KEYS[1])
if c == 1 then redis.call('PEXPIRE', KEYS[1], ttl) end
local pttl = redis.call('PTTL', KEYS[1])
if pttl < 0 then redis.call('PEXPIRE', KEYS[1], ttl); pttl = ttl end
return {1, c, pttl}
`

const LUA_RELEASE_QUOTA = `
local cur = tonumber(redis.call('GET', KEYS[1]) or '0')
if cur <= 1 then redis.call('DEL', KEYS[1]); return 0 end
return redis.call('DECR', KEYS[1])
`

export function createRedisDefenseStore(clientOrUrl, { prefix = 'def:' } = {}) {
  const ownsClient = typeof clientOrUrl === 'string'
  const rawClient = ownsClient ? connectLiteRedis(clientOrUrl) : clientOrUrl
  const k = key => `${prefix}${key}`

  // 兼容 connectLiteRedis / node-redis v4 / ioredis 三种调用签名
  async function execCmd(...args) {
    if (typeof rawClient.sendCommand === 'function') {
      // connectLiteRedis 接收 (...args)，node-redis v4 接收 ([...args])
      if (rawClient.sendCommand.length === 1 && !ownsClient) {
        return rawClient.sendCommand(args.map(String))
      }
      return rawClient.sendCommand(...args)
    }
    if (typeof rawClient.call === 'function') {
      return rawClient.call(...args)
    }
    const [cmd, ...rest] = args
    return rawClient[String(cmd).toLowerCase()](...rest)
  }

  function parseVal(raw) {
    if (raw === null || raw === undefined) return undefined
    try { return JSON.parse(raw) } catch { return raw }
  }

  async function get(key) {
    const raw = await execCmd('GET', k(key))
    return parseVal(raw)
  }

  async function set(key, val, ttlSec = 60) {
    const ms = Math.max(1, Math.round(ttlSec * 1000))
    await execCmd('SET', k(key), JSON.stringify(val), 'PX', String(ms))
    return true
  }

  async function take(key) {
    const raw = await execCmd('EVAL', LUA_TAKE, '1', k(key))
    return parseVal(raw)
  }

  async function del(key) {
    const n = await execCmd('DEL', k(key))
    return Number(n) > 0
  }

  async function setNx(key, val, ttlMs = 60000) {
    const res = await execCmd('SET', k(key), String(val), 'PX', String(Math.max(1, Math.round(ttlMs))), 'NX')
    return res === 'OK'
  }

  async function incrWindow(key, windowSec = 60) {
    const ttlMs = Math.max(1000, Math.round(windowSec * 1000))
    const res = await execCmd('EVAL', LUA_INCR_WIN, '1', k(key), String(ttlMs))
    const count = Number(res?.[0]) || 1
    const pttl = Number(res?.[1]) || ttlMs
    return { count, ttlSec: Math.max(1, Math.ceil(pttl / 1000)) }
  }

  async function acquireQuota(key, maxLimit, ttlSec = 60) {
    const ttlMs = Math.max(1000, Math.round(ttlSec * 1000))
    const res = await execCmd('EVAL', LUA_ACQUIRE_QUOTA, '1', k(key), String(maxLimit), String(ttlMs))
    const ok = Number(res?.[0]) === 1
    const count = Number(res?.[1]) || 0
    const pttl = Number(res?.[2]) || ttlMs
    return { ok, count, ttlSec: Math.max(1, Math.ceil(pttl / 1000)) }
  }

  async function releaseQuota(key) {
    const rem = await execCmd('EVAL', LUA_RELEASE_QUOTA, '1', k(key))
    return Number(rem) || 0
  }

  async function incr(key, windowSec = 60) {
    const r = await incrWindow(key, windowSec)
    return r.count
  }

  async function decr(key) {
    return releaseQuota(key)
  }

  async function expire(key, sec) {
    const n = await execCmd('PEXPIRE', k(key), String(Math.max(1, Math.round(sec * 1000))))
    return Number(n) === 1
  }

  const redis = {
    async get(key) {
      const raw = await execCmd('GET', k(key))
      return raw === undefined ? null : raw
    },
    async set(key, value, ...args) {
      return execCmd('SET', k(key), String(value), ...args.map(String))
    },
    async incr(key) {
      const r = await incrWindow(key, 60)
      return r.count
    },
    async expire(key, sec) {
      return (await expire(key, sec)) ? 1 : 0
    },
    async del(key) {
      return Number(await execCmd('DEL', k(key))) || 0
    }
  }

  async function close() {
    if (ownsClient && typeof rawClient.close === 'function') {
      await rawClient.close()
    }
  }

  return {
    mode: 'redis',
    get, set, take, del, setNx, incrWindow, acquireQuota, releaseQuota, incr, decr, expire, redis,
    close
  }
}
