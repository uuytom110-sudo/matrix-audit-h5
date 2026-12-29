import crypto from 'node:crypto'
import jwt from 'jsonwebtoken'
import express from 'express'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

// 全链路安全与抗爆破回归测试套件 (v2.3 Unified: 纯 AEAD + 零密钥上线路 X-Edge-Auth)
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardened-smoke-'))
const dbPath = path.join(tmpDir, 'smoke.db')
process.env.DB_PATH = dbPath
process.env.AUDIT_FILE = path.join(tmpDir, 'audit.log')
process.env.NODE_ENV = 'test'
process.env.SEED_DEMO_TOKEN = 'false'
process.env.SIGN_SECRET = 'smoke-user-master-secret-0123456789abcdef'
process.env.ADMIN_SIGN_SECRET = 'smoke-admin-master-secret-fedcba9876543210'
process.env.ADMIN_PASSWORD = 'SmokeAdminPass!2026'
process.env.ORIGIN_SECRET = 'edge-worker-hmac-secret-2026-0123456789abcdef'
process.env.POW_BITS = '11'
process.env.RATE_QUERY_PER_ROUTE = '6'
process.env.RATE_QUERY_PER_ACCT = '6'
process.env.RATE_QUERY_PER_IP = '50'
process.env.RATE_LOGIN_PER_IP = '40'
process.env.GLOBAL_LOGIN_FAIL_PER_MIN = '15'

const { createStore } = await import('./store.js')
const { createApp } = await import('./app.js')
const { signEdge, verifyPow } = await import('../defense-template/server/defenseKit.js')
const { solvePowStamp } = await import('../src/utils/powSolver.js')

const store = createStore(dbPath)
const app = createApp({
  store,
  adminPassword: process.env.ADMIN_PASSWORD,
  originSecret: process.env.ORIGIN_SECRET
})
const srv = app.listen(0, '127.0.0.1')
await new Promise(resolve => srv.once('listening', resolve))
const base = `http://127.0.0.1:${srv.address().port}`

const edgeHeaders = (method, urlPath, ip = '203.0.113.10', host = 'app.example.com') => ({
  'X-Client-IP': ip,
  'X-Edge-Host': host,
  'X-Edge-Auth': signEdge(process.env.ORIGIN_SECRET, { ip, method, url: urlPath, host })
})

const reqJson = async (method, urlPath, obj, headers = {}, ip = '203.0.113.10') => {
  const opts = {
    method,
    headers: { 'Content-Type': 'application/json', ...edgeHeaders(method, urlPath, ip), ...headers }
  }
  if (obj !== undefined) opts.body = JSON.stringify(obj)
  const r = await fetch(base + urlPath, opts)
  return [r.status, await r.json().catch(() => ({})), r.headers]
}

function sealAead(keyBuf, aad, payload) {
  const iv = crypto.randomBytes(12)
  const c = crypto.createCipheriv('aes-256-gcm', keyBuf, iv)
  c.setAAD(Buffer.from(`REQ\n${aad}`))
  const box = Buffer.concat([c.update(JSON.stringify(payload)), c.final(), c.getAuthTag()])
  return { iv: iv.toString('base64url'), e: box.toString('base64url') }
}

function openAead(keyBuf, aad, reqIvB64, resObj) {
  const d = crypto.createDecipheriv('aes-256-gcm', keyBuf, Buffer.from(resObj.iv, 'base64url'))
  d.setAAD(Buffer.from(`RES\n${aad}\n${reqIvB64}`))
  const box = Buffer.from(resObj.e, 'base64url')
  d.setAuthTag(box.subarray(-16))
  return JSON.parse(Buffer.concat([d.update(box.subarray(0, -16)), d.final()]).toString('utf8'))
}

async function performOneTimeHandshake(ip = '203.0.113.10') {
  const ecdh = crypto.createECDH('prime256v1')
  const clientPub = ecdh.generateKeys()
  const [st, res] = await reqJson('POST', '/api/auth/handshake', { pub: clientPub.toString('base64url') }, {}, ip)
  if (st !== 200) throw new Error(`Handshake failed: ${st}`)
  const srvPub = Buffer.from(res.srvPub, 'base64url')
  const shared = ecdh.computeSecret(srvPub)
  const salt = crypto.createHash('sha256').update(Buffer.concat([clientPub, srvPub])).digest()
  const hsKey = Buffer.from(
    crypto.hkdfSync('sha256', shared, salt, Buffer.from(`matrix-envelope-hs-v1${res.hid}`, 'utf8'), 32)
  )
  const powNonce = await solvePowStamp(res.powSalt, res.hid, res.powBits)
  return { hid: res.hid, hsKey, powNonce, powBits: res.powBits }
}

async function encryptedAuthPost(urlPath, payload, ip = '203.0.113.10', customHs = null, badPow = false) {
  const hs = customHs || await performOneTimeHandshake(ip)
  const aad = `POST\n${urlPath}\n${hs.hid}`
  const sealed = sealAead(hs.hsKey, aad, payload)
  const [st, rawBody, headers] = await reqJson('POST', urlPath, sealed, {
    'X-Envelope-Id': hs.hid,
    'X-PoW-Nonce': badPow ? 'invalid_pow_nonce' : hs.powNonce
  }, ip)
  if (st !== 200) return [st, rawBody, headers]
  const isCipherOnWire = Boolean(rawBody?.iv && rawBody?.e && !rawBody.accessToken && !rawBody.sessionKey)
  const opened = openAead(hs.hsKey, aad, sealed.iv, rawBody)
  return [st, opened, headers, isCipherOnWire]
}

async function encryptedBusinessQuery(sess, platform, account, {
  ts = String(Date.now()),
  customEnvelope = null,
  tamperCipher = false,
  tamperTsHeader = null,
  ip = '203.0.113.10'
} = {}) {
  const urlPath = '/api/query/submit'
  const aad = `POST\n${urlPath}\n${ts}`
  const keyBuf = Buffer.from(sess.sessionKey, 'base64url')
  const sealed = customEnvelope ? { ...customEnvelope } : sealAead(keyBuf, aad, { platform, account })
  if (tamperCipher) {
    sealed.e = sealed.e.slice(0, -2) + (sealed.e.endsWith('AA') ? 'BB' : 'AA')
  }
  const r = await fetch(base + urlPath, {
    method: 'POST',
    body: JSON.stringify(sealed),
    headers: {
      'Content-Type': 'application/json',
      ...edgeHeaders('POST', urlPath, ip),
      Authorization: `Bearer ${sess.accessToken}`,
      'X-Timestamp': tamperTsHeader || ts
    }
  })
  const rawJson = await r.json().catch(() => ({}))
  if (r.status !== 200) return [r.status, rawJson, false, sealed, ts]
  const wireIsEncrypted = Boolean(rawJson?.iv && rawJson?.e && !rawJson.records)
  const opened = openAead(keyBuf, aad, sealed.iv, rawJson)
  return [r.status, opened, wireIsEncrypted, sealed, ts]
}

const check = (name, ok, detail = '') => {
  console.log(ok ? 'PASS' : 'FAIL', name, detail ? `(${detail})` : '')
  if (!ok) process.exitCode = 1
}

try {
  // 1. 源站直连防绕过、拒绝旧式明文 X-Origin-Secret 头且隐藏 x-powered-by 指纹
  const directHealth = await fetch(base + '/api/health')
  check(
    '容器内网健康检查放行且已隐藏 x-powered-by: Express 指纹',
    directHealth.status === 200 && !directHealth.headers.get('x-powered-by')
  )

  const directBypass = await fetch(base + '/api/admin/cards')
  const plaintextHeaderAttempt = await fetch(base + '/api/admin/cards', {
    headers: { 'X-Origin-Secret': process.env.ORIGIN_SECRET, 'X-Client-IP': '203.0.113.10' }
  })
  check(
    '绕过边缘直连源站及明文 X-Origin-Secret 试探均被拦截 (403 ORIGIN_FORBIDDEN)',
    directBypass.status === 403 && plaintextHeaderAttempt.status === 403
  )

  // 2. Content-Type 严格校验与畸形 JSON 零堆栈泄露校验
  const badCtRes = await fetch(base + '/api/auth/handshake', {
    method: 'POST',
    headers: { ...edgeHeaders('POST', '/api/auth/handshake'), 'Content-Type': 'text/plain' },
    body: 'hello'
  })
  check('非 JSON Content-Type 写请求被拦截 (415)', badCtRes.status === 415)

  const badJsonRes = await fetch(base + '/api/auth/handshake', {
    method: 'POST',
    headers: { ...edgeHeaders('POST', '/api/auth/handshake'), 'Content-Type': 'application/json' },
    body: '{bad-json'
  })
  const badJsonText = await badJsonRes.text()
  check('畸形 JSON 返回干净错误且无任何堆栈路径泄露', badJsonRes.status === 400 && badJsonText === '{"error":"INVALID_JSON"}')

  // 3. /admin 零 unsafe-inline 动态 Nonce CSP、三重加密 CSRF 与密钥隔离
  const adminPageRes = await fetch(base + '/admin', { headers: edgeHeaders('GET', '/admin') })
  const adminCsp = adminPageRes.headers.get('content-security-policy') || ''
  const preSeedCookie = (adminPageRes.headers.get('set-cookie') || '').split(';')[0]
  const adminHtml = await adminPageRes.text()
  const preCsrfToken = adminHtml.match(/<meta\s+name="csrf-token"\s+content="([^"]+)"/i)?.[1] || ''
  check(
    '/admin 启用脚本与样式双零 unsafe-inline 动态 Nonce CSP 且下发加密 CSRF 令牌',
    adminPageRes.status === 200 &&
      adminCsp.includes("script-src 'self' 'nonce-") &&
      adminCsp.includes("style-src 'self' 'nonce-") &&
      !adminCsp.includes('unsafe-inline') &&
      !adminHtml.includes('innerHTML') &&
      Boolean(preSeedCookie && preCsrfToken)
  )

  const [noCsrfStatus] = await reqJson('POST', '/api/admin/login', { password: process.env.ADMIN_PASSWORD })
  const [noTokenStatus] = await reqJson(
    'POST',
    '/api/admin/login',
    { password: process.env.ADMIN_PASSWORD },
    { 'X-Admin-Action': '1', Cookie: preSeedCookie, 'Sec-Fetch-Site': 'same-origin' }
  )
  const [crossOriginStatus] = await reqJson(
    'POST',
    '/api/admin/login',
    { password: process.env.ADMIN_PASSWORD },
    {
      'X-Admin-Action': '1',
      'X-CSRF-Token': preCsrfToken,
      Cookie: preSeedCookie,
      Origin: 'https://external-site.example',
      'Sec-Fetch-Site': 'cross-site'
    }
  )
  check('后台写接口三重 CSRF (意图头 + Fetch Metadata + HMAC Token) 拦截生效 (403)', noCsrfStatus === 403 && noTokenStatus === 403 && crossOriginStatus === 403)

  const [adminLoginStatus, adminLoginBody, adminHeaders] = await reqJson(
    'POST',
    '/api/admin/login',
    { password: process.env.ADMIN_PASSWORD },
    {
      'X-Admin-Action': '1',
      'X-CSRF-Token': preCsrfToken,
      Cookie: preSeedCookie,
      Origin: 'https://app.example.com',
      'X-Forwarded-Host': 'spoofed.internal',
      'Sec-Fetch-Site': 'same-origin'
    }
  )
  const adminCookie = (adminHeaders.get('set-cookie') || '').split(';')[0]
  const sessionCsrfToken = adminLoginBody.csrfToken || ''
  check(
    '后台登录下发 HttpOnly + SameSite=Strict Cookie 与会话绑定 CSRF 令牌且不暴露明文 JWT',
    adminLoginStatus === 200 && Boolean(adminCookie && sessionCsrfToken) && adminLoginBody.token === undefined
  )

  const forgedAdminJwt = jwt.sign({ role: 'admin', jti: crypto.randomUUID() }, process.env.SIGN_SECRET, { algorithm: 'HS256' })
  const [forgedStatus] = await reqJson('GET', '/api/admin/cards', undefined, { Authorization: `Bearer ${forgedAdminJwt}` })
  check('用户密钥无法伪造管理员令牌 (密钥隔离生效)', forgedStatus === 401)

  const [uaMismatchAdminSt] = await reqJson('GET', '/api/admin/cards', undefined, {
    Cookie: adminCookie,
    'User-Agent': 'DifferentClient/9.9'
  })
  check('后台会话 Cookie 在异构 User-Agent 环境下被拒绝复用 (401)', uaMismatchAdminSt === 401)

  // 4. 批量生成 80-bit 高熵卡密 + 旧预登录 CSRF 令牌在登录态不可越权复用 + LIKE 通配符安全转义
  const [stalePreCsrfSt] = await reqJson(
    'POST',
    '/api/admin/cards/generate',
    { count: 1, maxUses: 1, days: 1, prefix: 'SEC' },
    { Cookie: `${adminCookie}; ${preSeedCookie}`, 'X-Admin-Action': '1', 'X-CSRF-Token': preCsrfToken }
  )
  const adminAuthHeaders = { Cookie: adminCookie, 'X-Admin-Action': '1', 'X-CSRF-Token': sessionCsrfToken }
  const [genStatus, genBody] = await reqJson(
    'POST',
    '/api/admin/cards/generate',
    { count: 2, maxUses: 2, days: 30, prefix: 'SEC' },
    adminAuthHeaders
  )
  const card1 = genBody.items?.[0]
  const [, wildcardSearchBody] = await reqJson('GET', '/api/admin/cards?search=%25', undefined, adminAuthHeaders)
  check(
    '后台生成 80-bit 高熵卡密、阻断跨阶段 CSRF 复用且搜索框 %/_ 通配符已严格转义',
    stalePreCsrfSt === 403 && genStatus === 201 && /^SEC(-[0-9A-F]{4}){5}$/.test(card1?.code) && (wildcardSearchBody.items || []).length === 0,
    card1?.code
  )

  // 5. 针对性防爆破校验：伪造 PoW 拦截 + 3 线程并发复用同一握手 hid 被一次性销毁拦截
  const [badPowSt, badPowBody] = await encryptedAuthPost('/api/auth/login', { authCode: card1.code }, '203.0.113.10', null, true)
  check('缺少或伪造 SHA-256 PoW 算力戳直接拦截 (403 POW_INVALID)', badPowSt === 403 && badPowBody.error === 'POW_INVALID')

  const sharedHs = await performOneTimeHandshake('203.0.113.20')
  const reuseResults = await Promise.all([
    encryptedAuthPost('/api/auth/login', { authCode: card1.code }, '203.0.113.20', sharedHs),
    encryptedAuthPost('/api/auth/login', { authCode: card1.code }, '203.0.113.20', sharedHs),
    encryptedAuthPost('/api/auth/login', { authCode: card1.code }, '203.0.113.20', sharedHs)
  ])
  const okCount = reuseResults.filter(r => r[0] === 200).length
  const expiredCount = reuseResults.filter(r => r[0] === 401 && r[1]?.error === 'HANDSHAKE_EXPIRED').length
  check('3 线程并发复用同一握手密钥仅 1 个通过、其余 2 个立即失效 (封死复用 hid 爆破)', okCount === 1 && expiredCount === 2)

  // 6. 纯 AEAD 登录（校验 JWT 无卡密泄露且数据库零会话密钥存储）+ 密文查询 + 并发核销最后 1 次卡密零竞态测试
  const [encLoginSt, s1, , loginWireEncrypted] = await encryptedAuthPost('/api/auth/login', { authCode: card1.code })
  const decodedClaims = jwt.decode(s1.accessToken) || {}
  const jwtNoCardLeak = !decodedClaims.tc && !JSON.stringify(decodedClaims).includes(card1.code)
  const dbSessRow = store.db.getActiveSession(s1.sessionId)
  check(
    '一次性 ECDH + PoW + 纯 AEAD 登录成功，JWT 零卡密泄露且数据库会话密钥永不落库',
    encLoginSt === 200 && loginWireEncrypted && Boolean(s1.accessToken) && jwtNoCardLeak && dbSessRow?.signingSecret === 'derived'
  )

  const [q1St, q1Body, queryWireEncrypted, q1Sealed, q1Ts] = await encryptedBusinessQuery(s1, 'wechat', 'wx_test_808')
  check('纯 AEAD 双向密文查询成功（响应绑定请求 IV）且剩余次数扣为 1', q1St === 200 && queryWireEncrypted && q1Body.remainingUses === 1)

  const [raceCard] = store.db.createCardKeys({ count: 1, maxUses: 1, days: 7, prefix: 'RACE' })
  const [, raceSess] = await encryptedAuthPost('/api/auth/login', { authCode: raceCard.code }, '203.0.113.55')
  const raceResponses = await Promise.all(
    Array.from({ length: 5 }, () =>
      encryptedBusinessQuery(raceSess, 'qq', '384920156', { ip: '203.0.113.55' })
    )
  )
  const raceSuccess = raceResponses.filter(r => r[0] === 200).length
  const raceExhausted = raceResponses.filter(r => r[0] === 403 && r[1]?.error === 'TOKEN_EXHAUSTED').length
  const finalRaceRow = store.db.findCardKey(raceCard.code)
  const [exhaustedRefreshSt] = await encryptedAuthPost('/api/auth/refresh', { refreshToken: raceSess.refreshToken }, '203.0.113.55')
  check(
    '多线程并发抢扣单次卡密零超扣且耗尽后禁止通过 Refresh 续签新令牌',
    raceSuccess === 1 && raceExhausted === 4 && finalRaceRow.used_count === 1 && finalRaceRow.status === 'EXHAUSTED' && exhaustedRefreshSt === 401
  )

  // 7. 纯 AEAD 密文篡改、AAD 时间戳篡改、Base64 IV 变形重放拦截与 Refresh 复用吊销
  const [tamperSt, tamperBody] = await encryptedBusinessQuery(s1, 'wechat', 'wx_test_808', { tamperCipher: true })
  const [badAadSt, badAadBody] = await encryptedBusinessQuery(s1, 'wechat', 'wx_test_808', {
    ts: q1Ts,
    tamperTsHeader: String(Number(q1Ts) + 1),
    customEnvelope: q1Sealed
  })
  const [replaySt, replayBody] = await encryptedBusinessQuery(s1, 'wechat', 'wx_test_808', {
    ts: q1Ts,
    customEnvelope: { ...q1Sealed, iv: q1Sealed.iv + '=' }
  })
  check(
    '纯 AEAD 篡改密文 / 篡改 AAD 时间戳 / Base64 变形 IV 重放全部拦截',
    tamperSt === 400 && tamperBody.error === 'BAD_ENCRYPTED_PAYLOAD' &&
    badAadSt === 400 && badAadBody.error === 'BAD_ENCRYPTED_PAYLOAD' &&
    replaySt === 401 && replayBody.error === 'REPLAYED_REQUEST'
  )

  const [r1St, r1] = await encryptedAuthPost('/api/auth/refresh', { refreshToken: s1.refreshToken })
  const [r2St] = await encryptedAuthPost('/api/auth/refresh', { refreshToken: s1.refreshToken })
  const [r3St] = await encryptedAuthPost('/api/auth/refresh', { refreshToken: r1.refreshToken })
  check('密文 Refresh 轮换正常且复用触发整条家族吊销', r1St === 200 && r2St === 401 && r3St === 401)

  // 8. 连续第 4 次失败当场返回 429
  const bruteIp = '198.51.100.88'
  const bruteStatuses = []
  for (let i = 0; i < 4; i++) {
    const [st] = await encryptedAuthPost('/api/auth/login', { authCode: `WRONG-${i}` }, bruteIp)
    bruteStatuses.push(st)
  }
  check('连续第 4 次错码当场触发 429 锁定 (不再允许连续 5 次无 429)', bruteStatuses[3] === 429, bruteStatuses.join(','))

  // 9. 多节点轮换 IP 高频试探：触发动态 PoW 难度自动升级 + 全局跨网段 429 熔断
  let sawElevatedPow = false
  let sawGlobalLock = false
  for (let i = 0; i < 16; i++) {
    const rotatingIp = `198.51.101.${10 + i}`
    const hs = await performOneTimeHandshake(rotatingIp)
    if (hs.powBits > 11) sawElevatedPow = true
    const [st] = await encryptedAuthPost('/api/auth/login', { authCode: `PROXY-GUESS-${i}` }, rotatingIp, hs)
    if (st === 429) {
      sawGlobalLock = true
      break
    }
  }
  const [globalHsBlockSt] = await reqJson('POST', '/api/auth/handshake', { pub: 'AA' }, {}, '203.0.199.99')
  check(
    '多节点轮换 IP 试探触发动态算力难度抬升与全局跨网段 429 熔断',
    sawElevatedPow && sawGlobalLock && globalHsBlockSt === 429
  )
  await store.del('glock:user_login')
  await store.del('gfail:user_login')
  await store.del('gwave:user_login')

  // 10. 后台登出服务端即时吊销
  const savedAdminToken = decodeURIComponent(adminCookie.split('=').slice(1).join('='))
  await reqJson('POST', '/api/admin/logout', {}, adminAuthHeaders)
  const [afterLogoutSt] = await reqJson('GET', '/api/admin/cards', undefined, { Authorization: `Bearer ${savedAdminToken}` })
  check('后台登出后原 Cookie 令牌服务端即时吊销失效 (401)', afterLogoutSt === 401)

  // 11. 验证提取的可复用防御模板 (defense-template) mount() + 单飞客户端开箱即用
  const { createWebDefenseKit } = await import('../defense-template/server/defenseKit.js')
  const { createSecureApiClient } = await import('../defense-template/client/secureClient.js')
  const tplApp = express()
  const tplKit = createWebDefenseKit({ powBits: 8, originSecret: '', requireEdge: false })
  let tplLogins = 0
  tplKit.mount(tplApp, express, {
    authenticate: async token => { tplLogins++; return token === 'TPL-OK' ? 'tpl-user' : null }
  })
  tplApp.post('/api/demo/echo', ...tplKit.protectBusinessRoute(), (req, res) => {
    res.sendEnvelope({ echoed: req.plainBody.msg, sub: req.auth.sub, ok: true })
  })
  const tplSrv = tplApp.listen(0, '127.0.0.1')
  await new Promise(r => tplSrv.once('listening', r))
  const tplClient = createSecureApiClient({ baseUrl: `http://127.0.0.1:${tplSrv.address().port}` })
  const tplOpts = { credentials: { token: 'TPL-OK' }, credentialKey: 'TPL-OK' }
  const [tplRes1, tplRes2, tplRes3] = await Promise.all([
    tplClient.postEncrypted('/api/demo/echo', { msg: 'm1' }, tplOpts),
    tplClient.postEncrypted('/api/demo/echo', { msg: 'm2' }, tplOpts),
    tplClient.postEncrypted('/api/demo/echo', { msg: 'm3' }, tplOpts)
  ])
  tplSrv.close()
  check(
    '可复用防御模板 mount() 一键装配与客户端单飞锁并发联调通过',
    tplLogins === 1 && tplRes1.echoed === 'm1' && tplRes2.echoed === 'm2' && tplRes3.echoed === 'm3'
  )

  // 12. 自动化脚本 UA (python-requests / HeadlessChrome) 与跨站 Sec-Fetch-Site 前置阻断
  const [pyBotSt, pyBotBody] = await reqJson('POST', '/api/auth/handshake', { pub: 'test' }, {
    'User-Agent': 'python-requests/2.31.0'
  }, '198.51.102.10')
  const [hlBotSt, hlBotBody] = await reqJson('POST', '/api/auth/handshake', { pub: 'test' }, {
    'User-Agent': 'Mozilla/5.0 HeadlessChrome/124.0.0.0'
  }, '198.51.102.11')
  const [xSiteSt, xSiteBody] = await reqJson('POST', '/api/auth/handshake', { pub: 'test' }, {
    'Sec-Fetch-Site': 'cross-site'
  }, '198.51.102.12')
  check(
    '自动化爆破工具 UA 与跨站 Sec-Fetch-Site 写请求被前置拦截 (403)',
    pyBotSt === 403 && pyBotBody.error === 'BOT_DETECTED' &&
    hlBotSt === 403 && hlBotBody.error === 'BOT_DETECTED' &&
    xSiteSt === 403 && xSiteBody.error === 'CSRF_BLOCKED'
  )

  // 13. 防 AI 脚本离线批量预囤积低难度握手票据 (HANDSHAKE_FLOOD 滑动窗口配额锁)
  const stockpileIp = '198.51.102.50'
  const stockpileStatuses = []
  for (let i = 0; i < 5; i++) {
    const ecdh = crypto.createECDH('prime256v1')
    const pub = ecdh.generateKeys().toString('base64url')
    const [st, body] = await reqJson('POST', '/api/auth/handshake', { pub }, {}, stockpileIp)
    stockpileStatuses.push(`${st}:${body.error || 'OK'}`)
  }
  check(
    '单 IP 连续预囤积未核销握手在第 5 个被即时阻断 (429 HANDSHAKE_FLOOD)',
    stockpileStatuses.slice(0, 4).every(s => s === '200:OK') && stockpileStatuses[4] === '429:HANDSHAKE_FLOOD',
    stockpileStatuses.join(', ')
  )

  // 14. 分级蜜罐金丝雀诱捕：DEMO-2026 短封单 IP 5 分钟且不连坐同 /24 子网；高危探针封 30 分钟并联动子网警戒 +4
  const honeyIp = '198.51.103.77'
  const [honeySt, , honeyHeaders] = await encryptedAuthPost('/api/auth/login', { authCode: 'DEMO-2026' }, honeyIp)
  const [lockedHsSt, lockedHsBody] = await reqJson('POST', '/api/auth/handshake', { pub: 'AA' }, {}, honeyIp)
  const demoSubnetSignals = await store.get('sfail:user_login:v4:198.51.103.0/24')
  check(
    '触碰普通演示诱饵码 (DEMO-2026) 仅短封单 IP 5 分钟且零连坐同 /24 子网',
    honeySt === 429 && Number(honeyHeaders.get('retry-after')) === 300 &&
    lockedHsSt === 429 && lockedHsBody.error === 'RATE_LIMITED' &&
    !demoSubnetSignals
  )

  const highCanaryIp = '198.51.105.88'
  const [canarySt, , canaryHeaders] = await encryptedAuthPost('/api/auth/login', { authCode: 'ADMIN-8888' }, highCanaryIp)
  const canarySubnetSignals = Number(await store.get('sfail:user_login:v4:198.51.105.0/24')) || 0
  check(
    '高确信度蜜罐诱饵码触发首包封禁 30 分钟并单次原子抬升子网警戒 +4',
    canarySt === 429 && Number(canaryHeaders.get('retry-after')) >= 1800 && canarySubnetSignals >= 4
  )

  // 15. 跨节点转交或故意置空 User-Agent 绕过握手上下文绑定均被严格拦截
  const relayHs = await performOneTimeHandshake('198.51.104.10')
  const [relaySt, relayBody] = await encryptedAuthPost('/api/auth/login', { authCode: card1.code }, '198.51.104.11', relayHs)
  const uaStripIp = '198.51.104.22'
  const ecdhUa = crypto.createECDH('prime256v1')
  const pubUa = ecdhUa.generateKeys()
  const [, hsUaRes] = await reqJson('POST', '/api/auth/handshake', { pub: pubUa.toString('base64url') }, {
    'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)'
  }, uaStripIp)
  const srvPubUa = Buffer.from(hsUaRes.srvPub, 'base64url')
  const sharedUa = ecdhUa.computeSecret(srvPubUa)
  const saltUa = crypto.createHash('sha256').update(Buffer.concat([pubUa, srvPubUa])).digest()
  const hsKeyUa = Buffer.from(crypto.hkdfSync('sha256', sharedUa, saltUa, Buffer.from(`matrix-envelope-hs-v1${hsUaRes.hid}`, 'utf8'), 32))
  const powUa = await solvePowStamp(hsUaRes.powSalt, hsUaRes.hid, hsUaRes.powBits)
  const sealedUa = sealAead(hsKeyUa, `POST\n/api/auth/login\n${hsUaRes.hid}`, { authCode: card1.code })
  const stripUaFetch = await fetch(base + '/api/auth/login', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...edgeHeaders('POST', '/api/auth/login', uaStripIp),
      'User-Agent': '',
      'X-Envelope-Id': hsUaRes.hid,
      'X-PoW-Nonce': powUa
    },
    body: JSON.stringify(sealedUa)
  })
  const stripUaBody = await stripUaFetch.json().catch(() => ({}))
  check(
    '跨 IP 转交握手票据及登录时置空 User-Agent 绕过均被拦截 (401 HANDSHAKE_EXPIRED)',
    relaySt === 401 && relayBody.error === 'HANDSHAKE_EXPIRED' &&
    stripUaFetch.status === 401 && stripUaBody.error === 'HANDSHAKE_EXPIRED'
  )

  // 16. 前端零分配 Midstate PoW 求解器与服务端验算跨端一致性基准校验
  const benchSalt = crypto.randomBytes(16).toString('hex')
  const benchHid = crypto.randomUUID()
  const t0 = performance.now()
  const solvedNonce = await solvePowStamp(benchSalt, benchHid, 16)
  const elapsedMs = Math.round(performance.now() - t0)
  check(
    '前端零分配首块预计算 16-bit PoW 求解器与服务端验算一致且高速完成',
    verifyPow(benchSalt, benchHid, solvedNonce, 16) && elapsedMs < 500,
    `${elapsedMs}ms`
  )

  // 17. 生产构建产物轻量化与零协议头/零词库/零 SourceMap 泄露校验
  const distAssetsDir = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', 'dist', 'assets')
  if (fs.existsSync(distAssetsDir)) {
    const assetFiles = fs.readdirSync(distAssetsDir)
    const hasMap = assetFiles.some(f => f.endsWith('.map'))
    const jsFiles = assetFiles.filter(f => f.endsWith('.js'))
    let totalJsBytes = 0
    let combinedJs = ''
    for (const f of jsFiles) {
      const content = fs.readFileSync(path.join(distAssetsDir, f), 'utf8')
      totalJsBytes += Buffer.byteLength(content)
      combinedJs += content
    }
    const noLeaks = !['WXJC', 'QQJC', '/api/auth/handshake', 'X-Envelope-Id', 'X-PoW-Nonce', 'eval(', 'Function(']
      .some(token => combinedJs.includes(token))
    check(
      '前端生产包轻量化 (<175KB，含零依赖 PDF/长图直出引擎) 且零词库/零协议头/零 eval/零 SourceMap 泄露',
      !hasMap && totalJsBytes > 0 && totalJsBytes < 175 * 1024 && noLeaks,
      `${(totalJsBytes / 1024).toFixed(1)}KB`
    )
  }

  // 18. 产出层稳定性测试：同一账号跨会话/换大小写反复查询结果 100% 字节级一致（含时间、举报人、单号、ID）
  const [stabCard] = store.db.createCardKeys({ count: 1, maxUses: 10, days: 7, prefix: 'STAB' })
  const [, stabSess] = await encryptedAuthPost('/api/auth/login', { authCode: stabCard.code }, '203.0.113.66')
  const [stA, resA] = await encryptedBusinessQuery(stabSess, 'wechat', 'Wx_Stable_8899', { ip: '203.0.113.66' })
  const [stB, resB] = await encryptedBusinessQuery(stabSess, 'wechat', 'wx_stable_8899', { ip: '203.0.113.66' })
  const sameRecords = stA === 200 && stB === 200 &&
    resA.account === 'wx_stable_8899' &&
    resB.account === 'wx_stable_8899' &&
    JSON.stringify(resA.records) === JSON.stringify(resB.records)
  check(
    '同一账号跨次/换大小写查询产出数据 100% 稳定零漂移',
    sameRecords,
    `records=${resA.records?.length}`
  )

  // 19. 产出层时间倒序与流水号一致性校验（严格最新在前、绝无未来时间）
  const { generateReportRecords } = await import('./mockEngine.js')
  let multiRecords = []
  for (let i = 0; i < 30; i++) {
    const candidate = generateReportRecords('qq', String(380000000 + i), { seedHex: crypto.createHash('sha256').update(`t:${i}`).digest('hex') })
    if (candidate.length >= 3) { multiRecords = candidate; break }
  }
  let strictlyDesc = multiRecords.length >= 3
  for (let i = 1; i < multiRecords.length; i++) {
    if (!(multiRecords[i - 1].time > multiRecords[i].time)) strictlyDesc = false
  }
  const latestNoSeq = multiRecords[0]?.recordNo?.split('-')[2]
  const oldestNoSeq = multiRecords[multiRecords.length - 1]?.recordNo?.split('-')[2]
  check(
    '产出记录严格按北京时间倒序排列且流水号顺序对齐',
    strictlyDesc && latestNoSeq === String(multiRecords.length).padStart(3, '0') && oldestNoSeq === '001',
    `${multiRecords[0]?.time} -> ${multiRecords[multiRecords.length - 1]?.time}`
  )

  // 20. 已清除 empty / timeout 调试后门（不再触发强制 0 条或 20s 慢速挂起）
  const tBackdoor = performance.now()
  const [toSt] = await encryptedBusinessQuery(stabSess, 'wechat', 'timeout_check99', { ip: '203.0.113.66' })
  const toMs = Math.round(performance.now() - tBackdoor)
  let nonEmptyHit = false
  for (let i = 0; i < 15; i++) {
    const recs = generateReportRecords('wechat', `empty_real_${i}`, { seedHex: crypto.createHash('sha256').update(`emp:${i}`).digest('hex') })
    if (recs.length > 0) { nonEmptyHit = true; break }
  }
  check('生产环境已彻底清除 empty / timeout 测试后门 (无 20s 慢速 DoS)', toSt === 200 && toMs < 1000 && nonEmptyHit, `${toMs}ms`)

  // 21. 验证 REQUIRE_ORIGIN_SECRET 强制闭锁模式与前后端带 Query + Fragment 参数统一规范化 AAD
  const closedApp = createApp({ store, originSecret: '', requireOriginSecret: true })
  const closedSrv = closedApp.listen(0, '127.0.0.1')
  await new Promise(r => closedSrv.once('listening', r))
  const closedBase = `http://127.0.0.1:${closedSrv.address().port}`
  const closedHealth = await fetch(closedBase + '/api/health')
  const closedApi = await fetch(closedBase + '/api/auth/handshake', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}'
  })
  closedSrv.close()
  check(
    'REQUIRE_ORIGIN_SECRET=true 强制闭锁模式下即使忘配密钥也默认拒绝非健康检查直连 (403)',
    closedHealth.status === 200 && closedApi.status === 403
  )

  const qsApp = express()
  const qsKit = createWebDefenseKit({ powBits: 6, originSecret: '', requireEdge: false })
  qsKit.mount(qsApp, express, { authenticate: async () => 'qs-user' })
  qsApp.post('/api/demo/search', ...qsKit.protectBusinessRoute(), (req, res) => {
    res.sendEnvelope({ q: req.query.tag, v: req.plainBody.v })
  })
  const qsSrv = qsApp.listen(0, '127.0.0.1')
  await new Promise(r => qsSrv.once('listening', r))
  const qsClient = createSecureApiClient({ baseUrl: `http://127.0.0.1:${qsSrv.address().port}` })
  const qsOut = await qsClient.postEncrypted('/api/demo/search?tag=alpha&page=2#frag', { v: 42 }, { credentials: { token: '1' } })
  qsSrv.close()
  check('前后端带 Query 参数与 Fragment 的统一规范纯 AEAD AAD 加密解密一致通过', qsOut.q === 'alpha' && qsOut.v === 42)
} finally {
  srv.close()
  store.close()
  fs.rmSync(tmpDir, { recursive: true, force: true })
}
