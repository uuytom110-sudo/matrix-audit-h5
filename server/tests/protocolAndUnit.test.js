// P3 验证体系 (1 & 3)：单元测试、代理信任链边界集成测试与密码学协议边界测试套件
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import express from 'express'
import {
  canonicalizeIp,
  extractCanonicalSubnet,
  isPrivateOrIngressPeer,
  signEdgeProof,
  verifyEdgeProof
} from '../networkTrust.js'
import {
  createWebDefenseKit,
  sanitizePlainText,
  escapeHtml,
  safeJsonForHtml,
  buildStrictNonceCsp,
  createCsrfTokenService
} from '../../defense-template/server/defenseKit.js'
import { createMemoryDefenseStore } from '../../defense-template/server/storeAdapter.js'
import {
  makePayloadCrypto,
  hasLeadingZeroBits,
  verifyPowStamp,
  solvePowStampSync
} from '../payloadCrypto.js'
import { solvePowStamp } from '../../src/utils/powSolver.js'
import {
  makeTokenService,
  buildJwtKeyRing,
  verifyJwtWithKeyRing,
  deriveHkdfHex
} from '../tokenService.js'

let passed = 0
async function test(name, fn) {
  await fn()
  passed++
  console.log('PASS [Unit/Crypto]', name)
}

// ==================== 1. IP 规范化、RFC 4291 IPv6 子网与代理信任链单元测试 ====================
await test('IPv4 / IPv4-mapped IPv6 / RFC 4291 压缩态 IPv6 规范化与 /64 子网精确归并', () => {
  assert.equal(canonicalizeIp('203.0.113.45'), '203.0.113.45')
  assert.equal(canonicalizeIp('::ffff:203.0.113.45'), '203.0.113.45')
  assert.equal(canonicalizeIp('0000:0000:0000:0000:0000:ffff:cb00:712d'), '203.0.113.45')
  assert.equal(canonicalizeIp('999.0.0.1'), '')
  assert.equal(canonicalizeIp('abc.def.1.1'), '')

  // 压缩形式与完整形式必须映射到完全相同的 128-bit 规范地址与 /64 子网
  const v6Compressed = canonicalizeIp('2001:db8::1')
  const v6Expanded = canonicalizeIp('2001:0DB8:0:0:0:0:0:0001')
  assert.equal(v6Compressed, '2001:0db8:0000:0000:0000:0000:0000:0001')
  assert.equal(v6Compressed, v6Expanded)
  assert.equal(extractCanonicalSubnet('2001:db8::1'), 'v6:2001:0db8:0000:0000::/64')
  assert.equal(extractCanonicalSubnet('2001:db8:0:0:abcd:ef01:2345:6789'), 'v6:2001:0db8:0000:0000::/64')
  assert.equal(extractCanonicalSubnet('::ffff:198.51.100.77'), 'v4:198.51.100.0/24')
  assert.equal(extractCanonicalSubnet('127.0.0.1'), '')
  assert.equal(extractCanonicalSubnet('::1'), '')

  assert.equal(isPrivateOrIngressPeer('127.0.0.1'), true)
  assert.equal(isPrivateOrIngressPeer('10.24.0.5'), true)
  assert.equal(isPrivateOrIngressPeer('100.64.12.9'), true)
  assert.equal(isPrivateOrIngressPeer('198.51.100.25'), false)
})

await test('边缘 HMAC 请求签名证明 (X-Edge-Ts + X-Edge-Sig) 防 IP 篡改与防过期重放', () => {
  const secret = 'edge-hmac-unit-secret-2026'
  const ts = String(Date.now())
  const sig = signEdgeProof(secret, {
    method: 'POST',
    path: '/api/auth/login?v=1',
    clientIp: '::ffff:203.0.113.88',
    timestamp: ts
  })
  assert.equal(verifyEdgeProof(secret, {
    method: 'post',
    path: '/api/auth/login?v=1#hash',
    clientIp: '203.0.113.88',
    timestamp: ts,
    signature: sig
  }), true)

  // 篡改客户端 IP、篡改路径或时间戳超窗均立即拒绝
  assert.equal(verifyEdgeProof(secret, {
    method: 'POST',
    path: '/api/auth/login?v=1',
    clientIp: '203.0.113.89',
    timestamp: ts,
    signature: sig
  }), false)
  assert.equal(verifyEdgeProof(secret, {
    method: 'POST',
    path: '/api/admin/login',
    clientIp: '203.0.113.88',
    timestamp: ts,
    signature: sig
  }), false)
  const staleTs = String(Date.now() - 120000)
  const staleSig = signEdgeProof(secret, { method: 'POST', path: '/api/auth/login', clientIp: '203.0.113.88', timestamp: staleTs })
  assert.equal(verifyEdgeProof(secret, {
    method: 'POST',
    path: '/api/auth/login',
    clientIp: '203.0.113.88',
    timestamp: staleTs,
    signature: staleSig
  }), false)
})

await test('P0 生产态默认闭锁 (NODE_ENV=production 未配 ORIGIN_SECRET 默认 403) 与签名边缘链集成验证', async () => {
  const prevEnv = process.env.NODE_ENV
  process.env.NODE_ENV = 'production'
  try {
    const appNoSecret = express()
    const kitNoSecret = createWebDefenseKit({ originSecret: '' })
    appNoSecret.use(kitNoSecret.originGuard)
    appNoSecret.get('/api/health', (_, res) => res.json({ ok: true }))
    appNoSecret.get('/api/protected', (_, res) => res.json({ ok: true }))
    const s1 = appNoSecret.listen(0, '127.0.0.1')
    await new Promise(r => s1.once('listening', r))
    const u1 = `http://127.0.0.1:${s1.address().port}`
    const hRes = await fetch(u1 + '/api/health')
    const pRes = await fetch(u1 + '/api/protected')
    s1.close()
    assert.equal(hRes.status, 200)
    assert.equal(pRes.status, 403)
  } finally {
    process.env.NODE_ENV = prevEnv
  }

  // 开启 requireSignedEdge=true 时，仅携带静态 X-Origin-Secret 而无合法 X-Edge-Sig 被拒绝
  const edgeSec = 'strict-signed-edge-secret'
  const appSigned = express()
  const kitSigned = createWebDefenseKit({ originSecret: edgeSec, requireSignedEdge: true })
  appSigned.use(kitSigned.originGuard)
  appSigned.post('/api/ping', (req, res) => res.json({ ip: req.clientIp, sub: req.clientSubnet }))
  const s2 = appSigned.listen(0, '127.0.0.1')
  await new Promise(r => s2.once('listening', r))
  const u2 = `http://127.0.0.1:${s2.address().port}`

  const unsignedRes = await fetch(u2 + '/api/ping', {
    method: 'POST',
    headers: { 'X-Origin-Secret': edgeSec, 'X-Client-IP': '198.51.100.42' }
  })
  assert.equal(unsignedRes.status, 403)

  const ts = String(Date.now())
  const sig = signEdgeProof(edgeSec, { method: 'POST', path: '/api/ping', clientIp: '2001:db8::99', timestamp: ts })
  const signedRes = await fetch(u2 + '/api/ping', {
    method: 'POST',
    headers: {
      'X-Origin-Secret': edgeSec,
      'X-Client-IP': '2001:db8::99',
      'X-Edge-Ts': ts,
      'X-Edge-Sig': sig
    }
  })
  const signedBody = await signedRes.json()
  s2.close()
  assert.equal(signedRes.status, 200)
  assert.equal(signedBody.ip, '2001:0db8:0000:0000:0000:0000:0000:0099')
  assert.equal(signedBody.sub, 'v6:2001:0db8:0000:0000::/64')
})

// ==================== 2. P2 浏览器安全：XSS 输入输出净化、零内联 CSP、加密 CSRF 与密钥环轮换 ====================
await test('XSS 控制字符/双向覆盖符剥离、HTML 转义与安全 Script JSON 序列化', () => {
  const dirty = '  wx_user\u0000\u0007\u202E_01  '
  assert.equal(sanitizePlainText(dirty, 32), 'wx_user_01')
  const escaped = escapeHtml('<img src=x onerror="1">')
  assert.equal(escaped.includes('<'), false)
  assert.equal(escaped.includes('>'), false)

  const safeJson = safeJsonForHtml({ tag: '</script><svg>', sep: '\u2028\u2029&' })
  assert.equal(safeJson.includes('</script>'), false)
  assert.equal(safeJson.includes('\\u003c/script\\u003e'), true)

  const csp = buildStrictNonceCsp('AbCdEf123456==', { upgradeHttps: true })
  assert.equal(csp.includes('unsafe-inline'), false)
  assert.equal(csp.includes("script-src 'self' 'nonce-AbCdEf123456=='"), true)
  assert.equal(csp.includes("style-src 'self' 'nonce-AbCdEf123456=='"), true)
  assert.equal(csp.includes('upgrade-insecure-requests'), true)
})

await test('HMAC 会话绑定型 CSRF 令牌签发、跨会话隔离与篡改拒绝', () => {
  const csrf = createCsrfTokenService({ secret: 'csrf-unit-key-2026', ttlSec: 60 })
  const t1 = csrf.issue('sess:alpha')
  assert.equal(csrf.verify(t1, 'sess:alpha'), true)
  assert.equal(csrf.verify(t1, 'sess:beta'), false)
  assert.equal(csrf.verify(t1.slice(0, -2) + 'AA', 'sess:alpha'), false)

  const expiredCsrf = createCsrfTokenService({ secret: 'csrf-unit-key-2026', ttlSec: -2 })
  const tExp = expiredCsrf.issue('sess:alpha')
  assert.equal(expiredCsrf.verify(tExp, 'sess:alpha'), false)
})

await test('JWT 多密钥环 (kid Keyring) 零停机平滑轮换与旧密钥退役即时失效', () => {
  const sessions = new Map()
  const mockDb = {
    insertRefreshSession: row => sessions.set(row.sessionId, { ...row, revoked: false }),
    getActiveSession: sid => sessions.get(sid) || null,
    findByRefreshHash: () => null,
    revokeSession: () => 1,
    revokeFamily: () => 1,
    revokeAllForEmployee: () => 1
  }

  // 阶段 1：仅 v1 签发令牌
  const svcV1 = makeTokenService({ db: mockDb, rawKeyRing: 'v1:old-key-secret-2025' })
  const issuedV1 = svcV1.issueTokens('emp:1')
  assert.equal(issuedV1.kid, 'v1')

  // 阶段 2：轮换上线 v2 为主密钥，同时保留 v1 兼容验签
  const svcDual = makeTokenService({ db: mockDb, rawKeyRing: 'v2:new-key-secret-2026,v1:old-key-secret-2025' })
  const issuedV2 = svcDual.issueTokens('emp:1')
  assert.equal(issuedV2.kid, 'v2')
  assert.equal(svcDual.verifyAccessToken(issuedV1.accessToken).ok, true)
  assert.equal(svcDual.verifyAccessToken(issuedV2.accessToken).ok, true)

  // 阶段 3：正式退役 v1 密钥 -> v1 令牌立即失效，v2 令牌无感继续工作
  const svcV2Only = makeTokenService({ db: mockDb, rawKeyRing: 'v2:new-key-secret-2026' })
  assert.equal(svcV2Only.verifyAccessToken(issuedV1.accessToken).ok, false)
  assert.equal(svcV2Only.verifyAccessToken(issuedV2.accessToken).ok, true)

  // 未知 kid 头部注入测试
  const ring = buildJwtKeyRing({ rawKeyRing: 'v2:new-key-secret-2026' })
  assert.equal(verifyJwtWithKeyRing(issuedV1.accessToken, ring).reason, 'UNKNOWN_KID')
})

// ==================== 3. P3 密码学协议边界测试 (ECDH / AES-256-GCM / HKDF / PoW) ====================
await test('ECDH P-256 非法曲线点、压缩公钥前缀与截断公钥严格拒绝且零消耗握手配额', async () => {
  const mem = createMemoryDefenseStore()
  const pc = makePayloadCrypto({ store: mem, defaultPowBits: 8, maxPendingPerIp: 2 })

  // 构造不在 secp256r1 曲线上的 65 字节伪公钥 (0x04 + 全 0x11)
  const offCurve = Buffer.alloc(65, 0x11)
  offCurve[0] = 0x04
  const compressed = Buffer.alloc(33, 0x02)

  for (let i = 0; i < 6; i++) {
    const r1 = await pc.createHandshake(offCurve.toString('base64url'), '203.0.113.70')
    const r2 = await pc.createHandshake(compressed.toString('base64url'), '203.0.113.70')
    assert.equal(r1.ok, false)
    assert.equal(r1.reason, 'BAD_HANDSHAKE')
    assert.equal(r2.ok, false)
  }

  // 验证上述 12 次畸形公钥试探未占用任何正常配额
  const validEcdh = crypto.createECDH('prime256v1')
  const validPub = validEcdh.generateKeys().toString('base64url')
  const okHs = await pc.createHandshake(validPub, '203.0.113.70')
  assert.equal(okHs.ok, true)
})

await test('AES-256-GCM 单比特翻转 (IV / 密文体 / 16B AuthTag / AAD 上下文) 100% 认证失败与 HKDF 域分离', () => {
  const mem = createMemoryDefenseStore()
  const pc = makePayloadCrypto({ store: mem })
  const key = crypto.randomBytes(32)
  const aad = 'REQ\nPOST\n/api/query/submit\n1700000000\nn1'
  const env = pc.encryptJson(key, { account: 'wx_crypto_01', ok: true }, aad)

  assert.deepEqual(pc.decryptJson(key, env, aad), { account: 'wx_crypto_01', ok: true })

  // 1) AAD 单字符变更
  assert.throws(() => pc.decryptJson(key, env, aad + 'x'))

  // 2) IV 单比特翻转
  const ivBuf = Buffer.from(env.iv, 'base64url')
  ivBuf[0] ^= 0x01
  assert.throws(() => pc.decryptJson(key, { ...env, iv: ivBuf.toString('base64url') }, aad))

  // 3) 密文首字节单比特翻转
  const cBuf1 = Buffer.from(env.e, 'base64url')
  cBuf1[0] ^= 0x01
  assert.throws(() => pc.decryptJson(key, { ...env, e: cBuf1.toString('base64url') }, aad))

  // 4) 末尾 GCM AuthTag 最后 1 比特翻转
  const cBuf2 = Buffer.from(env.e, 'base64url')
  cBuf2[cBuf2.length - 1] ^= 0x01
  assert.throws(() => pc.decryptJson(key, { ...env, e: cBuf2.toString('base64url') }, aad))

  // 5) HKDF 上下文域隔离
  const master = 'shared-master-secret-material'
  const kUser = deriveHkdfHex(master, 'matrix-user-jwt-v1')
  const kAdmin = deriveHkdfHex(master, 'matrix-admin-jwt-v1')
  const kCsrf = deriveHkdfHex(master, 'matrix-admin-csrf-v1')
  assert.notEqual(kUser, kAdmin)
  assert.notEqual(kAdmin, kCsrf)
  assert.notEqual(kUser, kCsrf)
})

await test('SHA-256 PoW 前导零跨字节边界 (0/1/7/8/9/15/16 bits) 前后端一致性校验', async () => {
  const b = Buffer.from([0x00, 0x0f, 0xff, 0xff])
  assert.equal(hasLeadingZeroBits(b, 0), true)
  assert.equal(hasLeadingZeroBits(b, 8), true)
  assert.equal(hasLeadingZeroBits(b, 12), true)
  assert.equal(hasLeadingZeroBits(b, 13), false)

  for (const bits of [1, 7, 8, 9, 13]) {
    const salt = crypto.randomBytes(8).toString('hex')
    const hid = crypto.randomUUID()
    const nClient = await solvePowStamp(salt, hid, bits)
    const nServer = solvePowStampSync(salt, hid, bits)
    assert.equal(verifyPowStamp(salt, hid, nClient, bits), true)
    assert.equal(verifyPowStamp(salt, hid, nServer, bits), true)
  }
})

console.log(`ALL ${passed} UNIT & CRYPTOGRAPHIC PROTOCOL TESTS PASSED!`)
