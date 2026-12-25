// 基于 SQLite (better-sqlite3) 的持久化存储
// 默认数据库路径: server/data/app.db，启动时自动建表
import Database from 'better-sqlite3'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const DEFAULT_DB_PATH = path.join(__dirname, 'data', 'app.db')

export function createStore(dbPath = process.env.DB_PATH || DEFAULT_DB_PATH) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true })
  }

  const sqlite = new Database(dbPath)
  sqlite.pragma('journal_mode = WAL')
  sqlite.pragma('busy_timeout = 5000')
  sqlite.pragma('foreign_keys = ON')

  // 启动自动建表：card_keys / refresh_sessions / kv_store / audit_logs
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS card_keys (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      code TEXT NOT NULL UNIQUE,
      max_uses INTEGER NOT NULL DEFAULT 1,
      used_count INTEGER NOT NULL DEFAULT 0,
      expires_at INTEGER,
      status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE', 'EXHAUSTED', 'DISABLED')),
      created_at INTEGER NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_card_keys_code ON card_keys(code);

    CREATE TABLE IF NOT EXISTS refresh_sessions (
      session_id TEXT PRIMARY KEY,
      family_id TEXT NOT NULL,
      employee_id TEXT NOT NULL,
      card_code TEXT NOT NULL,
      scope TEXT NOT NULL DEFAULT 'query',
      refresh_hash TEXT NOT NULL UNIQUE,
      signing_secret TEXT NOT NULL,
      ip TEXT,
      user_agent TEXT,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_refresh_sessions_family ON refresh_sessions(family_id);
    CREATE INDEX IF NOT EXISTS idx_refresh_sessions_emp ON refresh_sessions(employee_id);

    CREATE TABLE IF NOT EXISTS kv_store (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_kv_expires ON kv_store(expires_at);

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      employee_id TEXT NOT NULL,
      session_id TEXT,
      card_code TEXT,
      platform TEXT,
      account TEXT,
      ip TEXT,
      at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_audit_emp_at ON audit_logs(employee_id, at);
  `)

  // 可选初始化演示卡密（仅在 SEED_DEMO_TOKEN=true 时写入）
  if (process.env.SEED_DEMO_TOKEN === 'true') {
    const existing = sqlite.prepare('SELECT id FROM card_keys WHERE code = ?').get('DEMO-2026')
    if (!existing) {
      sqlite.prepare(`
        INSERT INTO card_keys (code, max_uses, used_count, expires_at, status, created_at)
        VALUES ('DEMO-2026', 1000, 0, ?, 'ACTIVE', ?)
      `).run(Date.now() + 365 * 86400 * 1000, Date.now())
    }
  }

  // ---------- KV / Redis 兼容层（限流、Nonce 防重放、登录退避、异地位置缓存） ----------
  const stmtKvGet = sqlite.prepare('SELECT value, expires_at FROM kv_store WHERE key = ?')
  const stmtKvSet = sqlite.prepare(`
    INSERT INTO kv_store (key, value, expires_at) VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at
  `)
  const stmtKvDel = sqlite.prepare('DELETE FROM kv_store WHERE key = ?')
  const stmtKvPrune = sqlite.prepare('DELETE FROM kv_store WHERE expires_at <= ?')
  const stmtKvSetNx = sqlite.prepare(`
    INSERT OR IGNORE INTO kv_store (key, value, expires_at) VALUES (?, ?, ?)
  `)

  const stmtSessionPrune = sqlite.prepare(
    'DELETE FROM refresh_sessions WHERE expires_at <= ? OR (revoked = 1 AND created_at <= ?)'
  )

  let ops = 0
  function maybePrune() {
    const n = ++ops
    if (n % 150 === 0) {
      const now = Date.now()
      stmtKvPrune.run(now)
      if (n % 600 === 0) stmtSessionPrune.run(now, now - 86400 * 1000)
    }
  }

  const kvIncrTx = sqlite.transaction((key, windowSec) => {
    const now = Date.now()
    const row = stmtKvGet.get(key)
    if (!row || row.expires_at <= now) {
      const exp = now + windowSec * 1000
      stmtKvSet.run(key, '1', exp)
      return 1
    }
    const next = (Number(row.value) || 0) + 1
    stmtKvSet.run(key, String(next), row.expires_at)
    return next
  })

  const kvSetNxTx = sqlite.transaction((key, value, ttlMs) => {
    const now = Date.now()
    const existing = stmtKvGet.get(key)
    if (existing && existing.expires_at <= now) {
      stmtKvDel.run(key)
    }
    const info = stmtKvSetNx.run(key, String(value), now + ttlMs)
    return info.changes > 0
  })

  function get(key) {
    maybePrune()
    const row = stmtKvGet.get(key)
    if (!row) return undefined
    if (row.expires_at <= Date.now()) {
      stmtKvDel.run(key)
      return undefined
    }
    try { return JSON.parse(row.value) } catch { return row.value }
  }

  function set(key, value, ttlSec) {
    maybePrune()
    const exp = Date.now() + ttlSec * 1000
    stmtKvSet.run(key, JSON.stringify(value), exp)
    return true
  }

  const kvTakeTx = sqlite.transaction((key) => {
    const row = stmtKvGet.get(key)
    if (!row) return undefined
    stmtKvDel.run(key)
    if (row.expires_at <= Date.now()) return undefined
    try { return JSON.parse(row.value) } catch { return row.value }
  })

  function take(key) {
    maybePrune()
    return kvTakeTx(key)
  }

  function del(key) {
    stmtKvDel.run(key)
    return true
  }

  const kvDecrTx = sqlite.transaction((key) => {
    const now = Date.now()
    const row = stmtKvGet.get(key)
    if (!row || row.expires_at <= now) {
      if (row) stmtKvDel.run(key)
      return 0
    }
    const next = (Number(row.value) || 0) - 1
    if (next <= 0) {
      stmtKvDel.run(key)
      return 0
    }
    stmtKvSet.run(key, String(next), row.expires_at)
    return next
  })

  const kvIncrWindowTx = sqlite.transaction((key, windowSec) => {
    const now = Date.now()
    const row = stmtKvGet.get(key)
    if (!row || row.expires_at <= now) {
      const exp = now + windowSec * 1000
      stmtKvSet.run(key, '1', exp)
      return { count: 1, ttlSec: windowSec }
    }
    const next = (Number(row.value) || 0) + 1
    stmtKvSet.run(key, String(next), row.expires_at)
    return { count: next, ttlSec: Math.max(1, Math.ceil((row.expires_at - now) / 1000)) }
  })

  const kvAcquireQuotaTx = sqlite.transaction((key, maxLimit, ttlSec) => {
    const now = Date.now()
    const row = stmtKvGet.get(key)
    const active = row && row.expires_at > now
    const cur = active ? (Number(row.value) || 0) : 0
    if (cur >= maxLimit) {
      const ttl = active ? Math.max(1, Math.ceil((row.expires_at - now) / 1000)) : ttlSec
      return { ok: false, count: cur, ttlSec: ttl }
    }
    if (!active) {
      stmtKvSet.run(key, '1', now + ttlSec * 1000)
      return { ok: true, count: 1, ttlSec }
    }
    const next = cur + 1
    stmtKvSet.run(key, String(next), row.expires_at)
    return { ok: true, count: next, ttlSec: Math.max(1, Math.ceil((row.expires_at - now) / 1000)) }
  })

  function setNx(key, value, ttlMs = 60000) {
    maybePrune()
    return kvSetNxTx(key, value, ttlMs)
  }

  function incrWindow(key, windowSec = 60) {
    maybePrune()
    return kvIncrWindowTx(key, windowSec)
  }

  function acquireQuota(key, maxLimit, ttlSec = 60) {
    maybePrune()
    return kvAcquireQuotaTx(key, maxLimit, ttlSec)
  }

  function releaseQuota(key) {
    maybePrune()
    return kvDecrTx(key)
  }

  function decr(key) {
    maybePrune()
    return kvDecrTx(key)
  }

  function incr(key, windowSec = 60) {
    maybePrune()
    return kvIncrTx(key, windowSec)
  }

  function expire(key, ttlSec) {
    const row = stmtKvGet.get(key)
    if (!row || row.expires_at <= Date.now()) return false
    stmtKvSet.run(key, row.value, Date.now() + ttlSec * 1000)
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
        const flag = String(args[i]).toUpperCase()
        if (flag === 'PX') { ttlMs = Number(args[++i]) || ttlMs }
        else if (flag === 'EX') { ttlMs = (Number(args[++i]) || 60) * 1000 }
        else if (flag === 'NX') { nx = true }
      }
      if (nx) {
        return kvSetNxTx(key, value, ttlMs) ? 'OK' : null
      }
      stmtKvSet.run(key, String(value), Date.now() + ttlMs)
      return 'OK'
    },
    async incr(key) {
      return kvIncrTx(key, 60)
    },
    async expire(key, sec) {
      return expire(key, sec) ? 1 : 0
    },
    async del(key) {
      return stmtKvDel.run(key).changes
    }
  }

  // ---------- 卡密表（card_keys）持久化与事务原子核销 ----------
  const stmtFindCard = sqlite.prepare('SELECT * FROM card_keys WHERE code = ?')
  const stmtFindCardById = sqlite.prepare('SELECT * FROM card_keys WHERE id = ?')
  const stmtInsertCard = sqlite.prepare(`
    INSERT INTO card_keys (code, max_uses, used_count, expires_at, status, created_at)
    VALUES (?, ?, 0, ?, 'ACTIVE', ?)
  `)
  const stmtConsumeCard = sqlite.prepare(`
    UPDATE card_keys
    SET used_count = used_count + 1,
        status = CASE WHEN used_count + 1 >= max_uses THEN 'EXHAUSTED' ELSE status END
    WHERE id = ?
      AND status = 'ACTIVE'
      AND used_count < max_uses
      AND (expires_at IS NULL OR expires_at > ?)
  `)
  const stmtMarkExhausted = sqlite.prepare(`
    UPDATE card_keys SET status = 'EXHAUSTED' WHERE id = ? AND status = 'ACTIVE' AND used_count >= max_uses
  `)
  const stmtUpdateCardStatus = sqlite.prepare('UPDATE card_keys SET status = ? WHERE id = ?')
  const stmtDeleteCard = sqlite.prepare('DELETE FROM card_keys WHERE id = ?')

  function findCardKey(code) {
    if (!code || typeof code !== 'string') return null
    return stmtFindCard.get(code.trim()) || null
  }

  function findCardKeyById(id) {
    return stmtFindCardById.get(Number(id)) || null
  }

  function validateCardKey(code) {
    const card = findCardKey(code)
    if (!card) return { ok: false, reason: 'INVALID_CREDENTIALS' }
    if (card.status === 'DISABLED') return { ok: false, reason: 'TOKEN_DISABLED' }
    if (card.status === 'EXHAUSTED' || card.used_count >= card.max_uses) {
      if (card.status === 'ACTIVE') stmtMarkExhausted.run(card.id)
      return { ok: false, reason: 'TOKEN_EXHAUSTED' }
    }
    if (card.expires_at && card.expires_at <= Date.now()) {
      return { ok: false, reason: 'TOKEN_EXPIRED' }
    }
    return { ok: true, card }
  }

  // 数据库事务保证原子性扣减
  const consumeCardKeyTx = sqlite.transaction((code) => {
    const card = findCardKey(code)
    if (!card) return { ok: false, reason: 'INVALID_CREDENTIALS' }
    if (card.status === 'DISABLED') return { ok: false, reason: 'TOKEN_DISABLED' }
    if (card.expires_at && card.expires_at <= Date.now()) {
      return { ok: false, reason: 'TOKEN_EXPIRED' }
    }
    if (card.status === 'EXHAUSTED' || card.used_count >= card.max_uses) {
      if (card.status === 'ACTIVE') stmtMarkExhausted.run(card.id)
      return { ok: false, reason: 'TOKEN_EXHAUSTED' }
    }

    const res = stmtConsumeCard.run(card.id, Date.now())
    if (res.changes !== 1) {
      return { ok: false, reason: 'TOKEN_EXHAUSTED' }
    }
    const updated = stmtFindCard.get(card.code)
    return {
      ok: true,
      card: updated,
      remainingUses: Math.max(0, updated.max_uses - updated.used_count)
    }
  })

  function consumeCardKey(code) {
    return consumeCardKeyTx(code)
  }

  const createCardKeysTx = sqlite.transaction(({ count, maxUses, days, prefix = 'CK' }) => {
    const now = Date.now()
    const expiresAt = days > 0 ? now + days * 86400 * 1000 : null
    const cleanPrefix = String(prefix || 'CK').replace(/[^A-Za-z0-9]/g, '').toUpperCase().slice(0, 8) || 'CK'
    const created = []
    for (let i = 0; i < count; i++) {
      let code
      for (let attempt = 0; attempt < 10; attempt++) {
        const rand = crypto.randomBytes(10).toString('hex').toUpperCase()
        code = `${cleanPrefix}-${rand.slice(0, 4)}-${rand.slice(4, 8)}-${rand.slice(8, 12)}-${rand.slice(12, 16)}-${rand.slice(16, 20)}`
        if (!stmtFindCard.get(code)) break
      }
      const info = stmtInsertCard.run(code, maxUses, expiresAt, now)
      created.push({
        id: Number(info.lastInsertRowid),
        code,
        max_uses: maxUses,
        used_count: 0,
        expires_at: expiresAt,
        status: 'ACTIVE',
        created_at: now
      })
    }
    return created
  })

  function createCardKeys(opts) {
    return createCardKeysTx(opts)
  }

  function listCardKeys({ status = '', search = '', limit = 500 } = {}) {
    const where = []
    const params = []
    if (status && ['ACTIVE', 'EXHAUSTED', 'DISABLED'].includes(status)) {
      where.push('status = ?')
      params.push(status)
    }
    if (search && search.trim()) {
      const escaped = search.trim().replace(/[\\%_]/g, '\\$&')
      where.push("code LIKE ? ESCAPE '\\'")
      params.push(`%${escaped}%`)
    }
    const sql = `SELECT * FROM card_keys ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY id DESC LIMIT ?`
    params.push(Math.min(1000, Math.max(1, Number(limit) || 500)))
    const items = sqlite.prepare(sql).all(...params)
    const stats = sqlite.prepare(`
      SELECT
        COUNT(*) AS total,
        SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END) AS active,
        SUM(CASE WHEN status = 'EXHAUSTED' THEN 1 ELSE 0 END) AS exhausted,
        SUM(CASE WHEN status = 'DISABLED' THEN 1 ELSE 0 END) AS disabled,
        COALESCE(SUM(used_count), 0) AS totalUsed
      FROM card_keys
    `).get()
    return { items, stats }
  }

  function updateCardKeyStatus(id, nextStatus) {
    const card = findCardKeyById(id)
    if (!card) return null
    if (!['ACTIVE', 'DISABLED'].includes(nextStatus)) return null
    const resolved = nextStatus === 'ACTIVE' && card.used_count >= card.max_uses ? 'EXHAUSTED' : nextStatus
    stmtUpdateCardStatus.run(resolved, card.id)
    if (resolved === 'DISABLED') {
      sqlite.prepare('UPDATE refresh_sessions SET revoked = 1 WHERE card_code = ?').run(card.code)
    }
    return findCardKeyById(card.id)
  }

  function deleteCardKey(id) {
    const card = findCardKeyById(id)
    if (!card) return false
    sqlite.prepare('UPDATE refresh_sessions SET revoked = 1 WHERE card_code = ?').run(card.code)
    return stmtDeleteCard.run(card.id).changes > 0
  }

  // ---------- 会话（refresh_sessions）与审计（audit_logs） ----------
  const stmtInsertSession = sqlite.prepare(`
    INSERT INTO refresh_sessions
      (session_id, family_id, employee_id, card_code, scope, refresh_hash, signing_secret, ip, user_agent, revoked, created_at, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
  `)
  const stmtFindByHash = sqlite.prepare('SELECT * FROM refresh_sessions WHERE refresh_hash = ?')
  const stmtFindSession = sqlite.prepare('SELECT * FROM refresh_sessions WHERE session_id = ?')
  const stmtRevokeSession = sqlite.prepare('UPDATE refresh_sessions SET revoked = 1 WHERE session_id = ? AND revoked = 0')
  const stmtRevokeFamily = sqlite.prepare('UPDATE refresh_sessions SET revoked = 1 WHERE family_id = ?')
  const stmtRevokeAllEmp = sqlite.prepare('UPDATE refresh_sessions SET revoked = 1 WHERE employee_id = ?')
  const stmtCountActive = sqlite.prepare(`
    SELECT COUNT(*) AS cnt FROM refresh_sessions
    WHERE employee_id = ? AND revoked = 0 AND expires_at > ?
  `)
  const stmtInsertAudit = sqlite.prepare(`
    INSERT INTO audit_logs (employee_id, session_id, card_code, platform, account, ip, at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `)
  const stmtAvgQueries = sqlite.prepare(`
    SELECT COUNT(*) AS cnt FROM audit_logs WHERE employee_id = ? AND at >= ?
  `)

  const db = {
    findCardKey,
    findCardKeyById,
    validateCardKey,
    consumeCardKey,
    createCardKeys,
    listCardKeys,
    updateCardKeyStatus,
    deleteCardKey,

    // 兼容别名
    findAuthToken: findCardKey,
    validateAuthToken: validateCardKey,
    consumeAuthToken: consumeCardKey,
    createAuthTokens: createCardKeys,

    findEmployeeByAuthCode(code) {
      const check = validateCardKey(code)
      if (!check.ok) return { ok: false, reason: check.reason }
      return {
        ok: true,
        employee: { id: `card:${check.card.id}` },
        card: check.card
      }
    },

    insertRefreshSession({
      sessionId, familyId, employeeId, cardCode = '', tokenCode = '', scope = 'query',
      refreshHash, signingSecret, ip = '', userAgent = '',
      createdAt = Date.now(), expiresAt = Date.now() + 7 * 86400 * 1000
    }) {
      stmtInsertSession.run(
        sessionId,
        familyId || sessionId,
        employeeId,
        cardCode || tokenCode,
        typeof scope === 'string' ? scope : JSON.stringify(scope),
        refreshHash,
        signingSecret,
        ip || '',
        userAgent || '',
        createdAt,
        expiresAt
      )
    },

    findByRefreshHash(refreshHash) {
      const row = stmtFindByHash.get(refreshHash)
      return row ? mapSession(row) : null
    },

    getActiveSession(sessionId) {
      const row = stmtFindSession.get(sessionId)
      if (!row || row.revoked || row.expires_at <= Date.now()) return null
      return mapSession(row)
    },

    getSessionSecret(sessionId) {
      const row = stmtFindSession.get(sessionId)
      if (!row || row.revoked || row.expires_at <= Date.now()) return null
      return row.signing_secret
    },

    revokeSession(sessionId) {
      return stmtRevokeSession.run(sessionId).changes
    },

    revokeFamily(familyId) {
      return stmtRevokeFamily.run(familyId).changes
    },

    revokeAllForEmployee(employeeId) {
      return stmtRevokeAllEmp.run(employeeId).changes
    },

    countActiveSessions(employeeId) {
      return stmtCountActive.get(employeeId, Date.now()).cnt
    },

    enforceSessionLimit(employeeId, maxSessions = 3) {
      const rows = sqlite.prepare(`
        SELECT session_id, family_id FROM refresh_sessions
        WHERE employee_id = ? AND revoked = 0 AND expires_at > ?
        ORDER BY created_at ASC
      `).all(employeeId, Date.now())
      let revokedCount = 0
      while (rows.length > maxSessions) {
        const oldest = rows.shift()
        stmtRevokeFamily.run(oldest.family_id)
        revokedCount++
      }
      return revokedCount
    },

    getAverageDailyQueries(employeeId, days = 7) {
      const since = Date.now() - days * 86400 * 1000
      const total = stmtAvgQueries.get(employeeId, since).cnt
      return Math.ceil(total / days)
    },

    insertAuditLog({ employeeId, sessionId, cardCode = '', tokenCode = '', platform, account, ip = '', at = Date.now() }) {
      stmtInsertAudit.run(employeeId, sessionId || '', cardCode || tokenCode || '', platform || '', account || '', ip || '', at)
    },

    getLastLoginLocation(employeeId) {
      return get(`geo:last:${employeeId}`) || null
    },

    setLastLoginLocation(employeeId, payload) {
      set(`geo:last:${employeeId}`, payload, 30 * 86400)
    }
  }

  function close() {
    sqlite.close()
  }

  return {
    mode: 'sqlite',
    sqlite, redis, db, get, set, take, del, setNx, incrWindow, acquireQuota, releaseQuota, incr, decr, expire, close, dbPath
  }
}

function mapSession(row) {
  return {
    sessionId: row.session_id,
    familyId: row.family_id,
    employeeId: row.employee_id,
    cardCode: row.card_code,
    tokenCode: row.card_code,
    scope: row.scope,
    refreshHash: row.refresh_hash,
    signingSecret: row.signing_secret,
    ip: row.ip,
    userAgent: row.user_agent,
    revoked: Boolean(row.revoked),
    createdAt: row.created_at,
    expiresAt: row.expires_at
  }
}

export const defaultStore = createStore()
export const get = defaultStore.get
export const set = defaultStore.set
export const take = defaultStore.take
export const del = defaultStore.del
export const incr = defaultStore.incr
export const decr = defaultStore.decr
export const expire = defaultStore.expire
export const redis = defaultStore.redis
export const db = defaultStore.db
export const sqlite = defaultStore.sqlite
