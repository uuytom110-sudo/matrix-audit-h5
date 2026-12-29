// 异常信号记录 + 风控动作（统一接入 8 原语共享状态存储 store，跨 SQLite / Redis 一致生效）
export function makeRiskControl({ store, db, alert }) {
  async function checkConcurrentSessions(employeeId, maxSessions = 3) {
    const active = await db.countActiveSessions(employeeId)
    if (active > maxSessions) {
      await alert({ type: 'CONCURRENT_SESSION_LIMIT', employeeId, active })
      return false
    }
    return true
  }

  async function checkQueryVolumeAnomaly(employeeId) {
    const key = `qvol:${employeeId}:${todayKey()}`
    const today = await store.incr(key, 86400)
    const baseline = (await db.getAverageDailyQueries(employeeId, 7)) || 20
    if (today > baseline * 5) {
      await alert({ type: 'QUERY_VOLUME_SPIKE', employeeId, today, baseline })
      return { anomaly: true, factor: today / baseline }
    }
    return { anomaly: false }
  }

  async function checkImpossibleTravel(employeeId, { ip, geo }) {
    if (!geo || (!geo.city && !geo.country)) return { flagged: false }
    const last = await db.getLastLoginLocation(employeeId)
    await db.setLastLoginLocation(employeeId, { ip, geo, at: Date.now() })
    if (!last?.geo) return { flagged: false }
    const hoursSince = (Date.now() - last.at) / 3600000
    const movedFar = geo.city !== last.geo.city && geo.country !== last.geo.country
    if (movedFar && hoursSince < 2) {
      await alert({ type: 'IMPOSSIBLE_TRAVEL', employeeId, from: last.geo, to: geo, hoursSince })
      return { flagged: true }
    }
    return { flagged: false }
  }

  async function auditQuery({ employeeId, sessionId, tokenCode, platform, account, owned = true, ip }) {
    await db.insertAuditLog({ employeeId, sessionId, tokenCode, platform, account, owned, ip, at: Date.now() })
  }

  return { checkConcurrentSessions, checkQueryVolumeAnomaly, checkImpossibleTravel, auditQuery }
}

function todayKey() { return new Date().toISOString().slice(0, 10) }
