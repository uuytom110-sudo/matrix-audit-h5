// P3 验证体系 (1 & 3)：单元测试、CIDR 代理信任边界、零密钥上线路 X-Edge-Auth 与纯 AEAD 密码学协议测试套件
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import express from 'express'
import {
  createWebDefenseKit,
  cleanIp,
  ipKey,
  extractSubnet,
  isIpInCidrs,
  INTERNAL_CIDRS,
  signEdge,
  verifyEdge,
  openChannel,
  verifyPow,
  makeKeyring,
  makeSessions,
  makeRateLimiter,
  sanitizePlainText,
  sanitizeJsonDeep,
  escapeHtml,
  jsonForScript,
  safeHref,
  buildStrictNonceCsp
} from '../../defense-template/server/defenseKit.js'
import { makeHandshake } from '../../defense-template/server/primitives/envelope.js'
import { createMemoryDefenseStore } from '../../defense-template/server/store.js'
import { solvePowStamp } from '../../src/utils/powSolver.js'
import worker from '../../deploy/cloudflare-worker.js'
import {
  makeTokenService,
  buildJwtKeyRing,
  verifyJwtWithKeyRing
} from '../tokenService.js'

const VALID_ORIGIN = 'a9f8e7d6c5b4a39281716151413121110fedcba9876543210'
const VALID_KEYS = `k2:${'2'.repeat(64)},k1:${'1'.repeat(64)}`

let passed = 0
async function test(name, fn) {
  await fn()
  passed++
  console.log('PASS [Unit/Crypto]', name)
}

// ==================== 1. IP 规范化、IPv6 /64+/48 归并、CIDR 白名单与零密钥上线路 X-Edge-Auth ====================
await test('IPv4 / 十六进制映射 IPv6 / IPv6 /64 个体与 /48 子网精确归并及内网 CIDR 匹配', () => {
  assert.equal(cleanIp('203.0.113.45'), '203.0.113.45')
  assert.equal(cleanIp('::ffff:203.0.113.45'), '203.0.113.45')
  assert.equal(cleanIp('0000:0000:0000:0000:0000:ffff:cb00:712d'), '203.0.113.45')
  assert.equal(cleanIp('[2001:DB8::1]:8443'), '2001:db8::1')
  assert.equal(cleanIp('999.0.0.1'), '')

  assert.equal(ipKey('2001:db8:abcd:1234::1'), '2001:db8:abcd:1234::/64')
  assert.equal(ipKey('2001:0DB8:ABCD:1234:ffff:eeee:dddd:cccc'), '2001:db8:abcd:1234::/64')
  assert.equal(extractSubnet('2001:db8:abcd:1234::1'), 'v6:2001:db8:abcd::/48')
  assert.equal(extractSubnet('::ffff:198.51.100.77'), 'v4:198.51.100.0/24')
  assert.equal(extractSubnet('127.0.0.1'), '')
  assert.equal(extractSubnet('::1'), '')

  assert.equal(isIpInCidrs('127.0.0.1', INTERNAL_CIDRS), true)
  assert.equal(isIpInCidrs('10.24.0.5', INTERNAL_CIDRS), true)
  assert.equal(isIpInCidrs('100.64.12.9', INTERNAL_CIDRS), true)
  assert.equal(isIpInCidrs('198.51.100.25', INTERNAL_CIDRS), false)
})

await test('零密钥上线路 X-Edge-Auth (v1.<ts>.<hmac>) 防 IP/路径篡改、支持双密钥平滑轮换与 Worker 安全转发', async () => {
  const newSecret = '1111222233334444555566667777888899990000aaaabbbb'
  const oldSecret = 'ffffeeddddccccbbbbaaaa99998888777766665555444433'
  const sig = signEdge(oldSecret, {
    ip: '::ffff:203.0.113.88',
    method: 'POST',
    url: '/api/auth/login?v=1',
    host: 'app.example.com'
  })

  const verified = verifyEdge([newSecret, oldSecret], {
    method: 'POST',
    url: '/api/auth/login?v=1#frag',
    headers: {
      'x-edge-auth': sig,
      'x-client-ip': '203.0.113.88',
      'x-edge-host': 'app.example.com'
    }
  })
  assert.deepEqual(verified, { ip: '203.0.113.88', host: 'app.example.com' })

  assert.equal(verifyEdge([newSecret, oldSecret], {
    method: 'POST',
    url: '/api/auth/login?v=1',
    headers: { 'x-edge-auth': sig, 'x-client-ip': '203.0.113.89', 'x-edge-host': 'app.example.com' }
  }), null)

  assert.equal(verifyEdge([newSecret, oldSecret], {
    method: 'POST',
    url: '/api/admin/login',
    headers: { 'x-edge-auth': sig, 'x-client-ip': '203.0.113.88', 'x-edge-host': 'app.example.com' }
  }), null)

  // Worker 防双斜杠 Host 覆盖并剥离外部伪造头
  const prevFetch = globalThis.fetch
  let capturedUrl = '', capturedHeaders = null
  globalThis.fetch = async (input, init) => {
    capturedUrl = typeof input === 'string' ? input : input.url
    capturedHeaders = Object.fromEntries(new Headers(init?.headers || input?.headers).entries())
    return new Response('ok', { status: 200 })
  }
  try {
    const req = new Request('https://edge.example.com//other-host.invalid/api/test?k=1', {
      method: 'POST',
      headers: {
        'cf-connecting-ip': '203.0.113.77',
        'x-forwarded-for': '1.1.1.1',
        'x-origin-secret': 'spoof',
        'content-type': 'application/json'
      },
      body: '{}'
    })
    const res = await worker.fetch(req, { ORIGIN_URL: 'https://origin.internal:8443', ORIGIN_SECRET: `${newSecret},${oldSecret}` })
    assert.equal(res.status, 200)
    assert.equal(new URL(capturedUrl).origin, 'https://origin.internal:8443')
    assert.equal(capturedHeaders['x-origin-secret'], undefined)
    assert.equal(capturedHeaders['x-forwarded-for'], undefined)
    assert.ok(capturedHeaders['x-edge-auth'].startsWith('v1.'))
  } finally {
    globalThis.fetch = prevFetch
  }
})

await test('P0 生产态 fail-closed 强校验、CIDR 代理边界与 /api/health 内网隔离', async () => {
  const prevEnv = process.env.NODE_ENV
  process.env.NODE_ENV = 'production'
  try {
    assert.throws(() => createWebDefenseKit({ originSecret: '', keyring: VALID_KEYS }), /ORIGIN_SECRET_REQUIRED/)
    assert.throws(() => createWebDefenseKit({ originSecret: 'short', keyring: VALID_KEYS }), /ORIGIN_SECRET_INVALID/)
    assert.throws(() => createWebDefenseKit({ originSecret: 'replace-with-placeholder-0123456789abcdef', keyring: VALID_KEYS }), /ORIGIN_SECRET_INVALID/)
    assert.throws(() => createWebDefenseKit({ originSecret: VALID_ORIGIN, keyring: '' }), /SESSION_KEYS_REQUIRED/)
  } finally {
    process.env.NODE_ENV = prevEnv
  }

  const app = express()
  const kit = createWebDefenseKit({
    originSecret: VALID_ORIGIN,
    keyring: VALID_KEYS,
    requireEdge: true,
    trustedProxies: ['127.0.0.1/32']
  })
  app.use(kit.originGuard)
  app.get('/api/health', (_, res) => res.json({ ok: true }))
  app.post('/api/ping', (req, res) => res.json({ ip: req.clientIp, sub: req.clientSubnet, host: req.edgeHost }))
  const srv = app.listen(0, '127.0.0.1')
  await new Promise(r => srv.once('listening', r))
  const u = `http://127.0.0.1:${srv.address().port}`

  const healthOk = await fetch(u + '/api/health')
  assert.equal(healthOk.status, 200)

  const unsignedPing = await fetch(u + '/api/ping', { method: 'POST', headers: { 'X-Client-IP': '198.51.100.42' } })
  assert.equal(unsignedPing.status, 403)

  const sig = signEdge(VALID_ORIGIN, { ip: '2001:db8:abcd:1234::99', method: 'POST', url: '/api/ping', host: 'app.example.com' })
  const signedPing = await fetch(u + '/api/ping', {
    method: 'POST',
    headers: { 'X-Edge-Auth': sig, 'X-Client-IP': '2001:db8:abcd:1234::99', 'X-Edge-Host': 'app.example.com' }
  })
  const signedBody = await signedPing.json()
  srv.close()
  assert.equal(signedPing.status, 200)
  assert.equal(signedBody.ip, '2001:db8:abcd:1234::99')
  assert.equal(signedBody.sub, 'v6:2001:db8:abcd::/48')
  assert.equal(signedBody.host, 'app.example.com')
})

// ==================== 2. P1 O(1) 由窄到宽短路限流 + P2 浏览器安全与实时派生会话密钥 ====================
await test('O(1) 双窗加权由窄到宽短路限流（单 IP 洪泛不消耗全局配额）', async () => {
  const store = createMemoryDefenseStore()
  const limiter = makeRateLimiter({ store })
  const mw = limiter.middleware({ perIp: { limit: 2, windowSec: 60 }, global: { limit: 4, windowSec: 60 } })
  const hit = ip => new Promise(resolve => {
    let st = 200
    const res = { setHeader: () => {}, status: c => { st = c; return res }, json: () => resolve(st) }
    mw({ clientIp: ip, path: '/api/query/submit' }, res, () => resolve(200))
  })
  for (let i = 0; i < 12; i++) await hit('198.51.100.1')
  assert.equal(await hit('203.0.113.10'), 200)
  assert.equal(await hit('203.0.113.11'), 200)
})

await test('输出编码、原型链污染清洗、零内联 CSP、会话绑定 CSRF 与实时派生非落库会话密钥', async () => {
  assert.equal(sanitizePlainText('  wx_user\u0000\u0007\u202E_01  ', 32), 'wx_user_01')
  assert.equal(escapeHtml('<b>"tag"</b>').includes('<'), false)
  assert.equal(jsonForScript({ tag: '</script>', sep: '\u2028\u2029&' }).includes('</script>'), false)
  assert.equal(safeHref('data:text/plain,1'), '#')
  assert.equal(safeHref('https://example.com/ok'), 'https://example.com/ok')

  const polluted = JSON.parse('{"a":1,"__proto__":{"bad":true},"sub":{"constructor":{"bad":1},"k":"v"}}')
  const clean = sanitizeJsonDeep(polluted)
  assert.equal(Object.prototype.hasOwnProperty.call(clean, '__proto__'), false)
  assert.equal(Object.prototype.hasOwnProperty.call(clean.sub, 'constructor'), false)
  assert.equal(clean.sub.k, 'v')

  const csp = buildStrictNonceCsp('AbCdEf123456==', { upgradeHttps: true })
  assert.equal(csp.includes('unsafe-inline'), false)
  assert.equal(csp.includes("script-src 'self' 'nonce-AbCdEf123456=='"), true)
  assert.equal(csp.includes("style-src 'self' 'nonce-AbCdEf123456=='"), true)

  // JWT 多密钥环轮换 + 会话加密密钥实时派生（SQLite 表中 signingSecret 仅存 'derived'，永不落库）
  const dbRows = new Map()
  const mockDb = {
    insertRefreshSession: row => dbRows.set(row.sessionId, { ...row, revoked: false }),
    getActiveSession: sid => dbRows.get(sid) || null,
    findByRefreshHash: () => null,
    revokeSession: () => 1,
    revokeFamily: () => 1,
    revokeAllForEmployee: () => 1
  }
  const svcV1 = makeTokenService({ db: mockDb, rawKeyRing: 'v1:old-key-secret-2025-abcdef0123456789' })
  const issuedV1 = svcV1.issueTokens('emp:1')
  assert.equal(dbRows.get(issuedV1.sessionId).signingSecret, 'derived')
  assert.equal(Buffer.from(issuedV1.sessionKey, 'base64url').length, 32)

  const svcDual = makeTokenService({ db: mockDb, rawKeyRing: 'v2:new-key-secret-2026-abcdef0123456789,v1:old-key-secret-2025-abcdef0123456789' })
  const v1Check = svcDual.verifyAccessToken(issuedV1.accessToken)
  assert.equal(v1Check.ok, true)
  assert.equal(v1Check.sessionKey.toString('base64url'), issuedV1.sessionKey)

  const svcV2Only = makeTokenService({ db: mockDb, rawKeyRing: 'v2:new-key-secret-2026-abcdef0123456789' })
  assert.equal(svcV2Only.verifyAccessToken(issuedV1.accessToken).ok, false)
  const ring = buildJwtKeyRing({ rawKeyRing: 'v2:new-key-secret-2026-abcdef0123456789' })
  assert.equal(verifyJwtWithKeyRing(issuedV1.accessToken, ring).reason, 'UNKNOWN_KID')

  // 独立模板只读会话验证
  const mem = createMemoryDefenseStore()
  const tplSessions = makeSessions({ store: mem, keyring: makeKeyring(VALID_KEYS) })
  const s = await tplSessions.issue('user-1')
  const rot = await tplSessions.refresh(s.refreshToken)
  assert.ok(rot.accessToken)
  assert.equal(await tplSessions.refresh(s.refreshToken), null)
  assert.equal(await tplSessions.authenticate(rot.accessToken), null)
})

// ==================== 3. P3 纯 AEAD 密码学协议边界测试 (ECDH / AES-256-GCM / HKDF / PoW) ====================
await test('ECDH P-256 非法曲线点零配额损耗、纯 AEAD 响应 IV 绑定防掉包与零分配 Midstate PoW 跨端验证', async () => {
  const mem = createMemoryDefenseStore()
  const hs = makeHandshake({ store: mem, maxPending: 2 })

  const offCurve = Buffer.alloc(65, 0x11)
  offCurve[0] = 0x04
  const compressed = Buffer.alloc(33, 0x02)
  for (let i = 0; i < 6; i++) {
    assert.equal((await hs.create(offCurve.toString('base64url'), { ip: '203.0.113.70', ua: 'UA', bits: 8 })).status, 400)
    assert.equal((await hs.create(compressed.toString('base64url'), { ip: '203.0.113.70', ua: 'UA', bits: 8 })).status, 400)
  }

  const ecdh = crypto.createECDH('prime256v1')
  const pub = ecdh.generateKeys()
  const created = await hs.create(pub.toString('base64url'), { ip: '203.0.113.70', ua: 'UA', bits: 12 })
  assert.ok(created.hid)

  const nonce = await solvePowStamp(created.powSalt, created.hid, 12)
  assert.equal(verifyPow(created.powSalt, created.hid, nonce, 12), true)

  const consumed = await hs.consume(created.hid, { ip: '203.0.113.70', ua: 'UA', pow: nonce })
  assert.ok(consumed.key)

  const iv = crypto.randomBytes(12)
  const aad = `POST\n/api/query/submit\n${created.hid}`
  const cipher = crypto.createCipheriv('aes-256-gcm', consumed.key, iv)
  cipher.setAAD(Buffer.from(`REQ\n${aad}`))
  const box = Buffer.concat([cipher.update(JSON.stringify({ platform: 'wechat', account: 'wx_test01' })), cipher.final(), cipher.getAuthTag()])
  const body = { iv: iv.toString('base64url'), e: box.toString('base64url') }

  // AAD 篡改或密文篡改均必须返回 null
  assert.equal(openChannel(consumed.key, { method: 'POST', url: '/api/other', body }, created.hid), null)
  const tampered = Buffer.from(box)
  tampered[0] ^= 0x01
  assert.equal(openChannel(consumed.key, { method: 'POST', url: '/api/query/submit', body: { iv: body.iv, e: tampered.toString('base64url') } }, created.hid), null)

  const ch = openChannel(consumed.key, { method: 'POST', url: '/api/query/submit', body }, created.hid)
  assert.equal(ch.data.account, 'wx_test01')
  const sealedRes = ch.seal({ ok: true })
  const resBuf = Buffer.from(sealedRes.e, 'base64url')
  const decipher = crypto.createDecipheriv('aes-256-gcm', consumed.key, Buffer.from(sealedRes.iv, 'base64url'))
  decipher.setAAD(Buffer.from(`RES\n${aad}\n${body.iv}`))
  decipher.setAuthTag(resBuf.subarray(-16))
  const plainRes = JSON.parse(Buffer.concat([decipher.update(resBuf.subarray(0, -16)), decipher.final()]).toString('utf8'))
  assert.deepEqual(plainRes, { ok: true })
})

console.log(`ALL ${passed} PROTOCOL & UNIT TESTS PASSED!`)
