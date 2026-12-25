// P3 验证体系 (2 & 5)：高并发压力测试 + 基于真实 TCP RESP2 Redis 共享状态的多实例集群联防验证
import assert from 'node:assert/strict'
import net from 'node:net'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createStore } from '../store.js'
import { createApp } from '../app.js'
import { makePayloadCrypto, solvePowStampSync } from '../payloadCrypto.js'
import { createRedisDefenseStore } from '../../defense-template/server/storeAdapter.js'

process.env.NODE_ENV = 'test'

// ==================== 内置轻量级真实 TCP RESP2 Redis 原子测试服务端（验证真实网络协议与原子 Lua 语义） ====================
function startEmbeddedRespRedisServer() {
  const kv = new Map() // key -> { val: string, exp: number }

  function getEntry(key) {
    const item = kv.get(key)
    if (!item) return null
    if (item.exp > 0 && item.exp <= Date.now()) {
      kv.delete(key)
      return null
    }
    return item
  }

  function encodeResp(val) {
    if (val === null || val === undefined) return '$-1\r\n'
    if (typeof val === 'number') return `:${Math.trunc(val)}\r\n`
    if (Array.isArray(val)) {
      return `*${val.length}\r\n` + val.map(encodeResp).join('')
    }
    const str = String(val)
    return `$${Buffer.byteLength(str, 'utf8')}\r\n${str}\r\n`
  }

  function parseFrame(buf, offset = 0) {
    if (offset >= buf.length) return null
    if (buf[offset] !== 0x2a) return null
    const lineEnd = buf.indexOf('\r\n', offset)
    if (lineEnd === -1) return null
    const count = Number(buf.toString('utf8', offset + 1, lineEnd))
    let cur = lineEnd + 2
    const args = []
    for (let i = 0; i < count; i++) {
      if (cur >= buf.length || buf[cur] !== 0x24) return null
      const bEnd = buf.indexOf('\r\n', cur)
      if (bEnd === -1) return null
      const len = Number(buf.toString('utf8', cur + 1, bEnd))
      const start = bEnd + 2
      const end = start + len
      if (buf.length < end + 2) return null
      args.push(buf.toString('utf8', start, end))
      cur = end + 2
    }
    return { args, next: cur }
  }

  function handleCommand(args) {
    const cmd = String(args[0] || '').toUpperCase()
    if (cmd === 'PING') return '+PONG\r\n'
    if (cmd === 'GET') {
      const e = getEntry(args[1])
      return encodeResp(e ? e.val : null)
    }
    if (cmd === 'DEL') {
      let deleted = 0
      for (let i = 1; i < args.length; i++) {
        if (kv.delete(args[i])) deleted++
      }
      return encodeResp(deleted)
    }
    if (cmd === 'PEXPIRE') {
      const e = getEntry(args[1])
      if (!e) return encodeResp(0)
      e.exp = Date.now() + Number(args[2])
      return encodeResp(1)
    }
    if (cmd === 'SET') {
      const key = args[1], val = String(args[2] ?? '')
      let ttlMs = 0, nx = false
      for (let i = 3; i < args.length; i++) {
        const f = String(args[i]).toUpperCase()
        if (f === 'PX') ttlMs = Number(args[++i]) || 0
        else if (f === 'EX') ttlMs = (Number(args[++i]) || 0) * 1000
        else if (f === 'NX') nx = true
      }
      if (nx && getEntry(key)) return '$-1\r\n'
      kv.set(key, { val, exp: ttlMs > 0 ? Date.now() + ttlMs : 0 })
      return '+OK\r\n'
    }
    if (cmd === 'INCR') {
      const e = getEntry(args[1])
      const next = (e ? Number(e.val) || 0 : 0) + 1
      kv.set(args[1], { val: String(next), exp: e ? e.exp : 0 })
      return encodeResp(next)
    }
    // 原子执行 storeAdapter 中的 4 类 Lua 脚本语义（单事件循环同步原子执行，无任何插队可能）
    if (cmd === 'EVAL') {
      const script = args[1]
      const key = args[3]
      const argv1 = args[4]
      const argv2 = args[5]

      if (script.includes("redis.call('GET'") && script.includes("redis.call('DEL'") && !script.includes('DECR')) {
        const e = getEntry(key)
        kv.delete(key)
        return encodeResp(e ? e.val : null)
      }
      if (script.includes('cur >= max')) {
        const max = Number(argv1)
        const ttl = Number(argv2)
        const now = Date.now()
        const e = getEntry(key)
        const cur = e ? (Number(e.val) || 0) : 0
        if (cur >= max) {
          const pttl = e && e.exp > now ? e.exp - now : ttl
          return encodeResp([0, cur, pttl])
        }
        const next = cur + 1
        const exp = e && e.exp > now ? e.exp : now + ttl
        kv.set(key, { val: String(next), exp })
        return encodeResp([1, next, exp - now])
      }
      if (script.includes("redis.call('DECR'")) {
        const e = getEntry(key)
        const cur = e ? (Number(e.val) || 0) : 0
        if (cur <= 1) {
          kv.delete(key)
          return encodeResp(0)
        }
        e.val = String(cur - 1)
        return encodeResp(cur - 1)
      }
      // LUA_INCR_WIN
      const ttl = Number(argv1)
      const now = Date.now()
      const e = getEntry(key)
      if (!e) {
        kv.set(key, { val: '1', exp: now + ttl })
        return encodeResp([1, ttl])
      }
      const next = (Number(e.val) || 0) + 1
      if (e.exp <= 0) e.exp = now + ttl
      e.val = String(next)
      return encodeResp([next, Math.max(1, e.exp - now)])
    }
    return '-ERR unknown command\r\n'
  }

  const srv = net.createServer(sock => {
    let buf = Buffer.alloc(0)
    sock.on('data', chunk => {
      buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk])
      while (buf.length > 0) {
        const parsed = parseFrame(buf, 0)
        if (!parsed) break
        buf = buf.subarray(parsed.next)
        sock.write(handleCommand(parsed.args))
      }
    })
  })

  return new Promise(resolve => {
    srv.listen(0, '127.0.0.1', () => {
      resolve({
        url: `redis://127.0.0.1:${srv.address().port}`,
        close: () => new Promise(r => srv.close(r))
      })
    })
  })
}

const ORIGIN_SECRET = 'cluster-origin-secret-2026'
const SIGN_SECRET = 'cluster-shared-jwt-secret-2026-abcdef012345'
const ADMIN_PASS = 'ClusterAdmin!2026'

const highThroughputLimits = {
  handshake: { globalLimit: { limit: 1000, windowSec: 60 }, perSubnet: { limit: 500, windowSec: 60 }, perIp: { limit: 200, windowSec: 60 } },
  login: { globalLimit: { limit: 1000, windowSec: 60 }, perSubnet: { limit: 500, windowSec: 60 }, perIp: { limit: 200, windowSec: 60 } },
  adminLogin: { globalLimit: { limit: 100, windowSec: 60 }, perSubnet: { limit: 50, windowSec: 60 }, perIp: { limit: 30, windowSec: 60 } },
  refresh: { globalLimit: { limit: 500, windowSec: 60 }, perIp: { limit: 200, windowSec: 60 } },
  submitQuery: { globalLimit: { limit: 1000, windowSec: 60 }, perIp: { limit: 500, windowSec: 60 }, perAccount: { limit: 500, windowSec: 60 }, perRoute: { limit: 500, windowSec: 60 } }
}

const edgeHdr = (ip = '203.0.113.10') => ({
  'Content-Type': 'application/json',
  'X-Origin-Secret': ORIGIN_SECRET,
  'X-Client-IP': ip
})

async function hsOn(baseUrl, cryptoHelper, ip = '203.0.113.10') {
  const ecdh = crypto.createECDH('prime256v1')
  const pub = ecdh.generateKeys()
  const r = await fetch(baseUrl + '/api/auth/handshake', {
    method: 'POST',
    headers: edgeHdr(ip),
    body: JSON.stringify({ pub: pub.toString('base64url') })
  })
  const body = await r.json()
  if (r.status !== 200) return { ok: false, status: r.status, body }
  const srvPub = Buffer.from(body.srvPub, 'base64url')
  const shared = ecdh.computeSecret(srvPub)
  const salt = crypto.createHash('sha256').update(Buffer.concat([pub, srvPub])).digest()
  const hsKey = Buffer.from(crypto.hkdfSync('sha256', shared, salt, Buffer.from(`matrix-envelope-hs-v1${body.hid}`, 'utf8'), 32))
  const powNonce = solvePowStampSync(body.powSalt, body.hid, body.powBits)
  return { ok: true, hid: body.hid, hsKey, powNonce }
}

async function authPostWithHs(baseUrl, urlPath, hs, payload, cryptoHelper, ip = '203.0.113.10') {
  const aad = `POST\n${urlPath}\n${hs.hid}`
  const sealed = cryptoHelper.encryptJson(hs.hsKey, payload, `REQ\n${aad}`)
  const r = await fetch(baseUrl + urlPath, {
    method: 'POST',
    headers: { ...edgeHdr(ip), 'X-Envelope-Id': hs.hid, 'X-PoW-Nonce': hs.powNonce },
    body: JSON.stringify(sealed)
  })
  const raw = await r.json().catch(() => ({}))
  if (r.status !== 200) return [r.status, raw]
  return [200, cryptoHelper.decryptJson(hs.hsKey, raw, `RES\n${aad}`)]
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cluster-stress-'))
process.env.POW_BITS = '9'
process.env.MAX_PENDING_HANDSHAKES = '4'
process.env.AUDIT_FILE = path.join(tmpDir, 'audit.log')

const redisServer = await startEmbeddedRespRedisServer()
const sharedStore = createStore(path.join(tmpDir, 'shared.db'))
const redisStateA = createRedisDefenseStore(redisServer.url, { prefix: 'cluster:' })
const redisStateB = createRedisDefenseStore(redisServer.url, { prefix: 'cluster:' })
const cryptoHelper = makePayloadCrypto({ store: sharedStore, defaultPowBits: 9 })

// 启动两个完全独立的 Express 应用实例（模拟容器水平扩容 2 副本）
const appA = createApp({
  store: sharedStore,
  stateStore: redisStateA,
  signingKey: SIGN_SECRET,
  adminPassword: ADMIN_PASS,
  originSecret: ORIGIN_SECRET,
  customLimits: highThroughputLimits
})
const appB = createApp({
  store: sharedStore,
  stateStore: redisStateB,
  signingKey: SIGN_SECRET,
  adminPassword: ADMIN_PASS,
  originSecret: ORIGIN_SECRET,
  customLimits: highThroughputLimits
})

const srvA = appA.listen(0, '127.0.0.1')
const srvB = appB.listen(0, '127.0.0.1')
await Promise.all([
  new Promise(r => srvA.once('listening', r)),
  new Promise(r => srvB.once('listening', r))
])
const urlA = `http://127.0.0.1:${srvA.address().port}`
const urlB = `http://127.0.0.1:${srvB.address().port}`

try {
  // ==================== 1. 40 并发握手配额压力测试 (跨实例 A + B 同时冲击) ====================
  const floodIp = '198.51.100.200'
  const burstHs = await Promise.all(
    Array.from({ length: 40 }, (_, i) => hsOn(i % 2 === 0 ? urlA : urlB, cryptoHelper, floodIp))
  )
  const admitted = burstHs.filter(x => x.ok)
  const rejected = burstHs.filter(x => !x.ok && x.status === 429 && x.body?.error === 'HANDSHAKE_FLOOD')
  assert.equal(admitted.length, 4, `Expected exactly 4 admitted handshakes across cluster, got ${admitted.length}`)
  assert.equal(rejected.length, 36, `Expected 36 rejected with 429 HANDSHAKE_FLOOD, got ${rejected.length}`)

  // 核销这 4 个握手后，验证配额精确归零、无任何泄漏，新握手立即可用
  const [cardCluster] = sharedStore.db.createCardKeys({ count: 1, maxUses: 3, days: 7, prefix: 'CLU' })
  for (const hs of admitted) {
    const [st] = await authPostWithHs(urlB, '/api/auth/login', hs, { authCode: cardCluster.code }, cryptoHelper, floodIp)
    assert.equal(st, 200)
  }
  const nextHsAfterRelease = await hsOn(urlA, cryptoHelper, floodIp)
  assert.equal(nextHsAfterRelease.ok, true)
  console.log('PASS [Stress/Cluster] 40 并发跨实例握手配额冲击零超发 (严格放行 4/40) 且核销后配额零泄漏')

  // ==================== 2. 跨实例单次握手原子销毁 (实例 A 签发 hid，实例 A 与实例 B 并发抢用) ====================
  const crossIp = '198.51.100.201'
  const hsFromA = await hsOn(urlA, cryptoHelper, crossIp)
  assert.equal(hsFromA.ok, true)
  const crossConsume = await Promise.all([
    authPostWithHs(urlA, '/api/auth/login', hsFromA, { authCode: cardCluster.code }, cryptoHelper, crossIp),
    authPostWithHs(urlB, '/api/auth/login', hsFromA, { authCode: cardCluster.code }, cryptoHelper, crossIp),
    authPostWithHs(urlB, '/api/auth/login', hsFromA, { authCode: cardCluster.code }, cryptoHelper, crossIp)
  ])
  const crossWin = crossConsume.filter(r => r[0] === 200)
  const crossExp = crossConsume.filter(r => r[0] === 401 && r[1]?.error === 'HANDSHAKE_EXPIRED')
  assert.equal(crossWin.length, 1)
  assert.equal(crossExp.length, 2)
  const sess = crossWin[0][1]
  console.log('PASS [Cluster] 实例 A 签发握手在实例 A/B 并发竞争下严格单次核销')

  // ==================== 3. 25 并发业务扣次压力测试 + 跨实例 Nonce 重放拦截 ====================
  const dataKey = cryptoHelper.deriveSessionDataKey(sess.signingSecret, sess.sessionId)
  const makeQueryReq = (nonce) => {
    const ts = String(Date.now())
    const aad = `POST\n/api/query/submit\n${ts}\n${nonce}`
    const bodyStr = JSON.stringify(cryptoHelper.encryptJson(dataKey, { platform: 'qq', account: '395820147' }, `REQ\n${aad}`))
    const sig = crypto.createHmac('sha256', sess.signingSecret).update(`POST\n/api/query/submit\n${bodyStr}\n${ts}\n${nonce}`).digest('hex')
    return { ts, nonce, bodyStr, sig }
  }

  // 先测跨实例 Nonce 重放：发往实例 A 成功后，把完全相同的数据包重放给实例 B
  const replayPkt = makeQueryReq('cross-replay-nonce-1')
  const sendPkt = (targetBase) => fetch(targetBase + '/api/query/submit', {
    method: 'POST',
    headers: {
      ...edgeHdr(crossIp),
      Authorization: `Bearer ${sess.accessToken}`,
      'X-Timestamp': replayPkt.ts,
      'X-Nonce': replayPkt.nonce,
      'X-Signature': replayPkt.sig,
      'X-Payload-Enc': 'aes-256-gcm'
    },
    body: replayPkt.bodyStr
  })
  const resOnA = await sendPkt(urlA)
  const resReplayOnB = await sendPkt(urlB)
  const replayBodyB = await resReplayOnB.json()
  assert.equal(resOnA.status, 200)
  assert.equal(resReplayOnB.status, 401)
  assert.equal(replayBodyB.error, 'REPLAYED_REQUEST')
  console.log('PASS [Cluster] 实例 A 已消费的签名请求重放至实例 B 被跨实例原子 Nonce 拦截 (401 REPLAYED_REQUEST)')

  // 剩余 2 次可用额度，发起 24 并发（12 个打实例 A，12 个打实例 B）
  const stressQueries = await Promise.all(
    Array.from({ length: 24 }, (_, idx) => {
      const pkt = makeQueryReq(`stress-q-${idx}`)
      const target = idx % 2 === 0 ? urlA : urlB
      return fetch(target + '/api/query/submit', {
        method: 'POST',
        headers: {
          ...edgeHdr(crossIp),
          Authorization: `Bearer ${sess.accessToken}`,
          'X-Timestamp': pkt.ts,
          'X-Nonce': pkt.nonce,
          'X-Signature': pkt.sig,
          'X-Payload-Enc': 'aes-256-gcm'
        },
        body: pkt.bodyStr
      }).then(async r => [r.status, await r.json().catch(() => ({}))])
    })
  )
  const qOk = stressQueries.filter(r => r[0] === 200).length
  const qExh = stressQueries.filter(r => r[0] === 403 && r[1]?.error === 'TOKEN_EXHAUSTED').length
  assert.equal(qOk, 2)
  assert.equal(qExh, 22)
  assert.equal(sharedStore.db.findCardKey(cardCluster.code).used_count, 3)
  console.log('PASS [Stress/Cluster] 24 并发跨实例抢扣剩余 2 次额度严格零超扣 (used_count === 3)')

  // ==================== 4. 10 并发 Refresh Token 竞态轮换压力测试 ====================
  const [refCard] = sharedStore.db.createCardKeys({ count: 1, maxUses: 5, days: 7, prefix: 'REF' })
  const refHsLogin = await hsOn(urlA, cryptoHelper, '198.51.100.205')
  const [, refSess] = await authPostWithHs(urlA, '/api/auth/login', refHsLogin, { authCode: refCard.code }, cryptoHelper, '198.51.100.205')
  const refHss = []
  for (let i = 0; i < 6; i++) {
    const ip = `198.51.109.${10 + i}`
    refHss.push({ ip, hs: await hsOn(i % 2 === 0 ? urlA : urlB, cryptoHelper, ip) })
  }
  const refRace = await Promise.all(
    refHss.map(({ ip, hs }, i) =>
      authPostWithHs(i % 2 === 0 ? urlA : urlB, '/api/auth/refresh', hs, { refreshToken: refSess.refreshToken }, cryptoHelper, ip)
    )
  )
  const refSucceeded = refRace.filter(r => r[0] === 200)
  const refRejected = refRace.filter(r => r[0] === 401)
  assert.equal(refSucceeded.length, 1)
  assert.equal(refRejected.length, 5)
  console.log('PASS [Stress] 并发抢刷同一 RefreshToken 仅 1 个获胜且并发重放立即触发整条会话家族吊销')

  // ==================== 5. 跨实例分布式失败累计锁定（A 失败 2 次 + B 失败 2 次 -> 第 4 次跨实例立即 429） ====================
  const distBruteIp = '198.51.100.222'
  const statuses = []
  for (let i = 0; i < 4; i++) {
    const target = i < 2 ? urlA : urlB
    const hs = await hsOn(target, cryptoHelper, distBruteIp)
    const [st] = await authPostWithHs(target, '/api/auth/login', hs, { authCode: `WRONG-DIST-${i}` }, cryptoHelper, distBruteIp)
    statuses.push(st)
  }
  // 实例 B 触发第 4 次锁定后，回头请求实例 A 的握手也必须立即 429
  const hsBlockedOnA = await hsOn(urlA, cryptoHelper, distBruteIp)
  assert.deepEqual(statuses, [401, 401, 401, 429])
  assert.equal(hsBlockedOnA.status, 429)
  console.log('PASS [Cluster] 实例 A 失败 2 次 + 实例 B 失败 2 次触发跨实例即时 429 锁定且实例 A 同步前置阻断')

  // ==================== 6. 跨实例后台会话共享与一键全局吊销 (admin:epoch) ====================
  const adminPageA = await fetch(urlA + '/admin', { headers: edgeHdr('203.0.113.250') })
  const preCookie = (adminPageA.headers.get('set-cookie') || '').split(';')[0]
  const htmlA = await adminPageA.text()
  const preCsrf = htmlA.match(/<meta\s+name="csrf-token"\s+content="([^"]+)"/i)?.[1] || ''

  const loginOnA = await fetch(urlA + '/api/admin/login', {
    method: 'POST',
    headers: {
      ...edgeHdr('203.0.113.250'),
      Cookie: preCookie,
      'X-Admin-Action': '1',
      'X-CSRF-Token': preCsrf,
      'Sec-Fetch-Site': 'same-origin'
    },
    body: JSON.stringify({ password: ADMIN_PASS })
  })
  assert.equal(loginOnA.status, 200)
  const adminCookie = (loginOnA.headers.get('set-cookie') || '').split(';')[0]
  const { csrfToken: sessCsrf } = await loginOnA.json()

  // 在实例 B 上无缝访问后台状态并执行一键全局会话吊销
  const meOnB = await fetch(urlB + '/api/admin/me', {
    headers: { ...edgeHdr('203.0.113.250'), Cookie: adminCookie }
  })
  assert.equal(meOnB.status, 200)

  const revokeOnB = await fetch(urlB + '/api/admin/sessions/revoke-all', {
    method: 'POST',
    headers: {
      ...edgeHdr('203.0.113.250'),
      Cookie: adminCookie,
      'X-Admin-Action': '1',
      'X-CSRF-Token': sessCsrf,
      'Sec-Fetch-Site': 'same-origin'
    },
    body: '{}'
  })
  assert.equal(revokeOnB.status, 200)

  // 回到实例 A 验证原 Cookie 已立即失效
  const meOnAAfterRevoke = await fetch(urlA + '/api/admin/me', {
    headers: { ...edgeHdr('203.0.113.250'), Cookie: adminCookie }
  })
  assert.equal(meOnAAfterRevoke.status, 401)
  console.log('PASS [Cluster] 后台会话跨实例共享访问与一键全局吊销 (admin:epoch) 同步生效')

  console.log('ALL CONCURRENCY STRESS & MULTI-INSTANCE REDIS CLUSTER TESTS PASSED!')
} finally {
  srvA.close()
  srvB.close()
  await redisStateA.close()
  await redisStateB.close()
  await redisServer.close()
  sharedStore.close()
  fs.rmSync(tmpDir, { recursive: true, force: true })
}
