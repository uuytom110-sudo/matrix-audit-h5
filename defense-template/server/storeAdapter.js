// 通用存储适配器：开箱即用支持内存模式（零外部依赖）或接入 better-sqlite3 持久化模式
// 提供原子单次读取销毁 take()、原子 NX 防重放 setNx() 与固定窗口计数 incr()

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

  function incr(key, windowSec = 60) {
    const now = Date.now()
    const item = map.get(key)
    if (!item || item.exp <= now) {
      map.set(key, { val: 1, exp: now + windowSec * 1000 })
      return 1
    }
    item.val = (Number(item.val) || 0) + 1
    return item.val
  }

  function decr(key) {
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

  function expire(key, ttlSec) {
    const item = map.get(key)
    if (!item || item.exp <= Date.now()) return false
    item.exp = Date.now() + ttlSec * 1000
    return true
  }

  const redis = {
    async get(key) {
      const v = get(key)
      return v === undefined ? null : String(v)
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
      if (nx) {
        if (get(key) !== undefined) return null
        map.set(key, { val: String(value), exp: Date.now() + ttlMs })
        return 'OK'
      }
      map.set(key, { val: String(value), exp: Date.now() + ttlMs })
      return 'OK'
    },
    async incr(key) { return incr(key, 60) },
    async expire(key, sec) { return expire(key, sec) ? 1 : 0 },
    async del(key) { return del(key) ? 1 : 0 }
  }

  return { get, set, take, del, incr, decr, expire, redis }
}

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

  const incrTx = sqlite.transaction((key, windowSec) => {
    const now = Date.now()
    const row = stmtGet.get(key)
    if (!row || row.expires_at <= now) {
      stmtSet.run(key, '1', now + windowSec * 1000)
      return 1
    }
    const next = (Number(row.value) || 0) + 1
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

  function take(key) { prune(); return takeTx(key) }
  function del(key) { return stmtDel.run(key).changes > 0 }
  function incr(key, windowSec = 60) { prune(); return incrTx(key, windowSec) }
  function decr(key) { prune(); return decrTx(key) }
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
    async incr(key) { return incrTx(key, 60) },
    async expire(key, sec) { return expire(key, sec) ? 1 : 0 },
    async del(key) { return stmtDel.run(key).changes }
  }

  return { get, set, take, del, incr, decr, expire, redis }
}
