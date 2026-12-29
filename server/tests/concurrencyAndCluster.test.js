// P3 验证体系 (2 & 5)：高并发压力测试 + 基于真实 TCP RESP2 Redis (单键 Lua + ZSET 服务端 TIME) 的双实例集群联防验证
import assert from 'node:assert/strict'
import net from 'node:net'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createStore } from '../store.js'
import { createApp } from '../app.js'
import { createRedisDefenseStore } from '../../defense-template/server/store.js'
import { signEdge } from '../../defense-template/server/defenseKit.js'
import { solvePowStamp } from '../../src/utils/powSolver.js'

process.env.NODE_ENV = 'test'

// ==================== 内置轻量级真实 TCP RESP2 Redis 原子测试服务端（支持 GETDEL + LUA_INCR + ZSET LUA_ADMIT） ====================
async function startEmbeddedRespRedisServer() {
  const kv = new Map()
  const zsets = new Map()

  const liveKv = k => {
    const r = kv.get(k)
    if (!r) return null
    if (r.exp !== null && r.exp <= Date.now()) { kv.delete(k); return null }
    return r
  }

  const liveZset = k => {
    const r = zsets.get(k)
    if (!r) return null
    if (r.exp !== null && r.exp <= Date.now()) { zsets.delete(k); return null }
    return r
  }

  function encodeResp(val) {
    if (val === null || val === undefined) return '$-1\r\n'
    if (typeof val === 'number') return `:${Math.trunc(val)}\r\n`
    if (val instanceof Error) return `-ERR ${val.message}\r\n`
    if (val && val._simple) return `+${val._simple}\r\n`
    const s = String(val)
    return `$${Buffer.byteLength(s, 'utf8')}\r\n${s}\r\n`
  }

  function parseCommands(buf) {
    const cmds = []
    let off = 0
    while (off < buf.length) {
      if (buf[off] !== 42) break
      const lineEnd = buf.indexOf('\r\n', off)
      if (lineEnd === -1) break
      const argc = Number(buf.subarray(off + 1, lineEnd).toString('utf8'))
      let cur = lineEnd + 2
      const args = []
      let complete = true
      for (let i = 0; i < argc; i++) {
        if (cur >= buf.length || buf[cur] !== 36) { complete = false; break }
        const lenEnd = buf.indexOf('\r\n', cur)
        if (lenEnd === -1) { complete = false; break }
        const len = Number(buf.subarray(cur + 1, lenEnd).toString('utf8'))
        const dataStart = lenEnd + 2, dataEnd = dataStart + len
        if (dataEnd + 2 > buf.length) { complete = false; break }
        args.push(buf.subarray(dataStart, dataEnd).toString('utf8'))
        cur = dataEnd + 2
      }
      if (!complete) break
      cmds.push(args)
      off = cur
    }
    return { cmds, rest: buf.subarray(off) }
  }

  function exec(args) {
    const cmd = String(args[0] || '').toUpperCase()
    if (cmd === 'PING') return { _simple: 'PONG' }
    if (cmd === 'QUIT') return { _simple: 'OK' }
    if (cmd === 'GET') return liveKv(args[1])?.value ?? null
    if (cmd === 'GETDEL') {
      const r = liveKv(args[1])
      kv.delete(args[1])
      return r?.value ?? null
    }
    if (cmd === 'DEL') {
      let n = 0
      for (let i = 1; i < args.length; i++) {
        if (kv.delete(args[i])) n++
        if (zsets.delete(args[i])) n++
      }
      return n
    }
    if (cmd === 'SET') {
      const key = args[1], val = args[2]
      let exp = null, nx = false
      for (let i = 3; i < args.length; i++) {
        const flag = String(args[i]).toUpperCase()
        if (flag === 'PX') exp = Date.now() + Number(args[++i])
        else if (flag === 'EX') exp = Date.now() + Number(args[++i]) * 1000
        else if (flag === 'NX') nx = true
      }
      if (nx && liveKv(key)) return null
      kv.set(key, { value: val, exp })
      return { _simple: 'OK' }
    }
    if (cmd === 'ZREM') {
      const z = liveZset(args[1])
      if (!z) return 0
      let removed = 0
      for (let i = 2; i < args.length; i++) if (z.members.delete(args[i])) removed++
      return removed
    }
    if (cmd === 'EVAL') {
      const script = args[1], numKeys = Number(args[2]), key = args[3], argv = args.slice(3 + numKeys)
      if (script.includes('INCRBY')) {
        const ttlMs = Number(argv[0]), delta = Number(argv[1] ?? 1)
        const cur = liveKv(key)
        const next = (cur ? Number(cur.value) : 0) + delta
        const exp = (cur && cur.exp !== null && next !== delta) ? cur.exp : Date.now() + ttlMs
        kv.set(key, { value: String(next), exp })
        return next
      }
      if (script.includes('ZREMRANGEBYSCORE')) {
        const member = argv[0], max = Number(argv[1]), ttlMs = Number(argv[2]), now = Date.now()
        let z = liveZset(key)
        if (!z) { z = { members: new Map(), exp: null }; zsets.set(key, z) }
        for (const [m, score] of z.members) if (score <= now) z.members.delete(m)
        if (z.members.size >= max) return 0
        z.members.set(member, now + ttlMs)
        z.exp = now + ttlMs
        return 1
      }
      return new Error('UNSUPPORTED_EVAL')
    }
    return new Error(`UNSUPPORTED_CMD ${cmd}`)
  }

  const sockets = new Set()
  const server = net.createServer(sock => {
    sockets.add(sock)
    let buf = Buffer.alloc(0)
    sock.on('data', chunk => {
      buf = Buffer.concat([buf, chunk])
      const { cmds, rest } = parseCommands(buf)
      buf = rest
      for (const a of cmds) {
        sock.write(encodeResp(exec(a)))
        if (String(a[0] || '').toUpperCase() === 'QUIT') sock.end()
      }
    })
    sock.on('close', () => sockets.delete(sock))
  })
  await new Promise(r => server.listen(0, '127.0.0.1', r))
  return {
    url: `redis://127.0.0.1:${server.address().port}`,
    close: () => new Promise(r => { for (const s of sockets) s.destroy(); server.close(r) })
  }
}

const ORIGIN_SECRET = 'cluster-origin-hmac-secret-2026-0123456789abcdef'
const SIGN_SECRET = 'cluster-shared-jwt-secret-2026-abcdef0123456789'
const ADMIN_PASS = 'ClusterAdmin!2026'

const highThroughputLimits = {
  handshake: { global: { limit: 1000, windowSec: 60 }, perSubnet: { limit: 500, windowSec: 60 }, perIp: { limit: 200, windowSec: 60 } },
  login: { global: { limit: 1000, windowSec: 60 }, perSubnet: { limit: 500, windowSec: 60 }, perIp: { limit: 200, windowSec: 60 } },
  adminLogin: { global: { limit: 100, windowSec: 60 }, perSubnet: { limit: 50, windowSec: 60 }, perIp: { limit: 30, windowSec: 60 } },
  refresh: { global: { limit: 500, windowSec: 60 }, perIp: { limit: 200, windowSec: 60 } },
  submitQuery: { global: { limit: 1000, windowSec: 60 }, perIp: { limit: 500, windowSec: 60 }, perAccount: { limit: 500, windowSec: 60 }, perRoute: { limit: 500, windowSec: 60 } }
}

function edgeHdr(method, urlPath, ip = '203.0.113.10', host = 'app.example.com') {
  return {
    'Content-Type': 'application/json',
    'X-Client-IP': ip,
    'X-Edge-Host': host,
    'X-Edge-Auth': signEdge(ORIGIN_SECRET, { ip, method, url: urlPath, host })
  }
}

function sealAead(keyBuf, aad, obj) {
  const iv = crypto.randomBytes(12)
  const c = crypto.createCipheriv('aes-256-gcm', keyBuf, iv)
  c.setAAD(Buffer.from(`REQ\n${aad}`))
  const box = Buffer.concat([c.update(JSON.stringify(obj)), c.final(), c.getAuthTag()])
  return { iv: iv.toString('base64url'), e: box.toString('base64url') }
}

function openAead(keyBuf, aad, reqIvB64, resObj) {
  const d = crypto.createDecipheriv('aes-256-gcm', keyBuf, Buffer.from(resObj.iv, 'base64url'))
  d.setAAD(Buffer.from(`RES\n${aad}\n${reqIvB64}`))
  const box = Buffer.from(resObj.e, 'base64url')
  d.setAuthTag(box.subarray(-16))
  return JSON.parse(Buffer.concat([d.update(box.subarray(0, -16)), d.final()]).toString('utf8'))
}

async function hsOn(baseUrl, ip = '203.0.113.10') {
  const ecdh = crypto.createECDH('prime256v1')
  const pub = ecdh.generateKeys()
  const r = await fetch(baseUrl + '/api/auth/handshake', {
    method: 'POST',
    headers: edgeHdr('POST', '/api/auth/handshake', ip),
    body: JSON.stringify({ pub: pub.toString('base64url') })
  })
  const body = await r.json()
  if (r.status !== 200) return { ok: false, status: r.status, body }
  const srvPub = Buffer.from(body.srvPub, 'base64url')
  const shared = ecdh.computeSecret(srvPub)
  const salt = crypto.createHash('sha256').update(Buffer.concat([pub, srvPub])).digest()
  const hsKey = Buffer.from(crypto.hkdfSync('sha256', shared, salt, Buffer.from(`matrix-envelope-hs-v1${body.hid}`, 'utf8'), 32))
  const powNonce = await solvePowStamp(body.powSalt, body.hid, body.powBits)
  return { ok: true, hid: body.hid, hsKey, powNonce }
}

async function authPostWithHs(baseUrl, urlPath, hs, payload, ip = '203.0.113.10') {
  const aad = `POST\n${urlPath}\n${hs.hid}`
  const sealed = sealAead(hs.hsKey, aad, payload)
  const r = await fetch(baseUrl + urlPath, {
    method: 'POST',
    headers: { ...edgeHdr('POST', urlPath, ip), 'X-Envelope-Id': hs.hid, 'X-PoW-Nonce': hs.powNonce },
    body: JSON.stringify(sealed)
  })
  const raw = await r.json().catch(() => ({}))
  if (r.status !== 200) return [r.status, raw]
  return [200, openAead(hs.hsKey, aad, sealed.iv, raw)]
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cluster-stress-'))
process.env.POW_BITS = '8'
process.env.MAX_PENDING_HANDSHAKES = '4'
process.env.AUDIT_FILE = path.join(tmpDir, 'audit.log')

const redisServer = await startEmbeddedRespRedisServer()
const sharedStore = createStore(path.join(tmpDir, 'shared.db'))
const redisStateA = createRedisDefenseStore(redisServer.url, { prefix: 'cluster:' })
const redisStateB = createRedisDefenseStore(redisServer.url, { prefix: 'cluster:' })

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
  // ==================== 1. 40 并发握手配额压力测试 (跨实例 A + B ZSET 滑动窗口同时冲击) ====================
  const floodIp = '198.51.100.200'
  const burstHs = await Promise.all(
    Array.from({ length: 40 }, (_, i) => hsOn(i % 2 === 0 ? urlA : urlB, floodIp))
  )
  const admitted = burstHs.filter(x => x.ok)
  const rejected = burstHs.filter(x => !x.ok && x.status === 429 && x.body?.error === 'HANDSHAKE_FLOOD')
  assert.equal(admitted.length, 4, `Expected exactly 4 admitted handshakes across cluster, got ${admitted.length}`)
  assert.equal(rejected.length, 36, `Expected 36 rejected with 429 HANDSHAKE_FLOOD, got ${rejected.length}`)

  const [cardCluster] = sharedStore.db.createCardKeys({ count: 1, maxUses: 3, days: 7, prefix: 'CLU' })
  for (const hs of admitted) {
    const [st] = await authPostWithHs(urlB, '/api/auth/login', hs, { authCode: cardCluster.code }, floodIp)
    assert.equal(st, 200)
  }
  const nextHsAfterRelease = await hsOn(urlA, floodIp)
  assert.equal(nextHsAfterRelease.ok, true)
  console.log('PASS [Stress/Cluster] 40 并发跨实例 ZSET 握手配额冲击零超发 (严格放行 4/40) 且核销后配额零泄漏')

  // ==================== 2. 跨实例单次握手 GETDEL 原子销毁 ====================
  const crossIp = '198.51.100.201'
  const hsFromA = await hsOn(urlA, crossIp)
  assert.equal(hsFromA.ok, true)
  const crossConsume = await Promise.all([
    authPostWithHs(urlA, '/api/auth/login', hsFromA, { authCode: cardCluster.code }, crossIp),
    authPostWithHs(urlB, '/api/auth/login', hsFromA, { authCode: cardCluster.code }, crossIp),
    authPostWithHs(urlB, '/api/auth/login', hsFromA, { authCode: cardCluster.code }, crossIp)
  ])
  const crossWin = crossConsume.filter(r => r[0] === 200)
  const crossExp = crossConsume.filter(r => r[0] === 401 && r[1]?.error === 'HANDSHAKE_EXPIRED')
  assert.equal(crossWin.length, 1)
  assert.equal(crossExp.length, 2)
  const sess = crossWin[0][1]
  console.log('PASS [Cluster] 实例 A 签发握手在实例 A/B 并发竞争下经 GETDEL 严格单次核销')

  // ==================== 3. 24 并发纯 AEAD 业务扣次压力测试 + 跨实例 IV 重放拦截 ====================
  const keyBuf = Buffer.from(sess.sessionKey, 'base64url')
  const makeQueryPkt = () => {
    const ts = String(Date.now())
    const aad = `POST\n/api/query/submit\n${ts}`
    const sealed = sealAead(keyBuf, aad, { platform: 'qq', account: '395820147' })
    return { ts, bodyStr: JSON.stringify(sealed) }
  }

  const replayPkt = makeQueryPkt()
  const sendPkt = targetBase => fetch(targetBase + '/api/query/submit', {
    method: 'POST',
    headers: {
      ...edgeHdr('POST', '/api/query/submit', crossIp),
      Authorization: `Bearer ${sess.accessToken}`,
      'X-Timestamp': replayPkt.ts
    },
    body: replayPkt.bodyStr
  })
  const resOnA = await sendPkt(urlA)
  const resReplayOnB = await sendPkt(urlB)
  const replayBodyB = await resReplayOnB.json()
  assert.equal(resOnA.status, 200)
  assert.equal(resReplayOnB.status, 401)
  assert.equal(replayBodyB.error, 'REPLAYED_REQUEST')
  console.log('PASS [Cluster] 实例 A 已消费的纯 AEAD 请求重放至实例 B 被跨实例原子 seen:sid:iv 拦截 (401 REPLAYED_REQUEST)')

  const stressQueries = await Promise.all(
    Array.from({ length: 24 }, (_, idx) => {
      const pkt = makeQueryPkt()
      const target = idx % 2 === 0 ? urlA : urlB
      return fetch(target + '/api/query/submit', {
        method: 'POST',
        headers: {
          ...edgeHdr('POST', '/api/query/submit', crossIp),
          Authorization: `Bearer ${sess.accessToken}`,
          'X-Timestamp': pkt.ts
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

  // ==================== 4. 6 并发 Refresh Token 竞态轮换压力测试 ====================
  const [refCard] = sharedStore.db.createCardKeys({ count: 1, maxUses: 5, days: 7, prefix: 'REF' })
  const refHsLogin = await hsOn(urlA, '198.51.100.205')
  const [, refSess] = await authPostWithHs(urlA, '/api/auth/login', refHsLogin, { authCode: refCard.code }, '198.51.100.205')
  const refHss = []
  for (let i = 0; i < 6; i++) {
    const ip = `198.51.109.${10 + i}`
    refHss.push({ ip, hs: await hsOn(i % 2 === 0 ? urlA : urlB, ip) })
  }
  const refRace = await Promise.all(
    refHss.map(({ ip, hs }, i) =>
      authPostWithHs(i % 2 === 0 ? urlA : urlB, '/api/auth/refresh', hs, { refreshToken: refSess.refreshToken }, ip)
    )
  )
  assert.equal(refRace.filter(r => r[0] === 200).length, 1)
  assert.equal(refRace.filter(r => r[0] === 401).length, 5)
  console.log('PASS [Stress] 并发抢刷同一 RefreshToken 仅 1 个获胜且并发重放立即触发整条会话家族吊销')

  // ==================== 5. 跨实例分布式失败累计锁定（A 失败 2 次 + B 失败 2 次 -> 第 4 次跨实例立即 429） ====================
  const distBruteIp = '198.51.100.222'
  const statuses = []
  for (let i = 0; i < 4; i++) {
    const target = i < 2 ? urlA : urlB
    const hs = await hsOn(target, distBruteIp)
    const [st] = await authPostWithHs(target, '/api/auth/login', hs, { authCode: `WRONG-DIST-${i}` }, distBruteIp)
    statuses.push(st)
  }
  const hsBlockedOnA = await hsOn(urlA, distBruteIp)
  assert.deepEqual(statuses, [401, 401, 401, 429])
  assert.equal(hsBlockedOnA.status, 429)
  console.log('PASS [Cluster] 实例 A 失败 2 次 + 实例 B 失败 2 次触发跨实例即时 429 锁定且实例 A 同步前置阻断')

  // ==================== 6. 跨实例后台会话共享与一键全局吊销 (admin:epoch) ====================
  const adminPageA = await fetch(urlA + '/admin', { headers: edgeHdr('GET', '/admin', '203.0.113.250') })
  const preCookie = (adminPageA.headers.get('set-cookie') || '').split(';')[0]
  const htmlA = await adminPageA.text()
  const preCsrf = htmlA.match(/<meta\s+name="csrf-token"\s+content="([^"]+)"/i)?.[1] || ''

  const loginOnA = await fetch(urlA + '/api/admin/login', {
    method: 'POST',
    headers: {
      ...edgeHdr('POST', '/api/admin/login', '203.0.113.250'),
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

  const meOnB = await fetch(urlB + '/api/admin/me', {
    headers: { ...edgeHdr('GET', '/api/admin/me', '203.0.113.250'), Cookie: adminCookie }
  })
  assert.equal(meOnB.status, 200)

  const revokeOnB = await fetch(urlB + '/api/admin/sessions/revoke-all', {
    method: 'POST',
    headers: {
      ...edgeHdr('POST', '/api/admin/sessions/revoke-all', '203.0.113.250'),
      Cookie: adminCookie,
      'X-Admin-Action': '1',
      'X-CSRF-Token': sessCsrf,
      'Sec-Fetch-Site': 'same-origin'
    },
    body: '{}'
  })
  assert.equal(revokeOnB.status, 200)

  const meOnAAfterRevoke = await fetch(urlA + '/api/admin/me', {
    headers: { ...edgeHdr('GET', '/api/admin/me', '203.0.113.250'), Cookie: adminCookie }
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
