// 异常信号记录 + 风控动作。不做"设备指纹对抗",只做粗粒度、对正常用户无感的信号采集。
export function makeRiskControl({ redis, db, alert /* (event) => 通知飞书/企业微信群 */ }) {

  // 并发会话上限: 同一员工同时存在太多活跃 refresh session, 触发告警
  async function checkConcurrentSessions(employeeId, maxSessions = 3) {
    const active = await db.countActiveSessions(employeeId)
    if (active > maxSessions) {
      await alert({ type: 'CONCURRENT_SESSION_LIMIT', employeeId, active })
      return false
    }
    return true
  }

  // 查询量突增: 和该员工过去 7 天的日均查询量比, 超过阈值倍数就先告警/标记降级
  async function checkQueryVolumeAnomaly(employeeId) {
    const key = `qvol:${employeeId}:${todayKey()}`
    const today = await redis.incr(key)
    if (today === 1) await redis.expire(key, 86400)
    const baseline = (await db.getAverageDailyQueries(employeeId, 7)) || 20
    if (today > baseline * 5) {
      await alert({ type: 'QUERY_VOLUME_SPIKE', employeeId, today, baseline })
      return { anomaly: true, factor: today / baseline }
    }
    return { anomaly: false }
  }

  // 粗粒度异地检测: 只比较"城市/国家是否和上次登录差异很大 + 时间间隔短"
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

  // 每次查询都落审计日志（SQLite audit_logs 表）
  async function auditQuery({ employeeId, sessionId, tokenCode, platform, account, owned = true, ip }) {
    await db.insertAuditLog({ employeeId, sessionId, tokenCode, platform, account, owned, ip, at: Date.now() })
  }

  return { checkConcurrentSessions, checkQueryVolumeAnomaly, checkImpossibleTravel, auditQuery }
}

function todayKey() { return new Date().toISOString().slice(0, 10) }
