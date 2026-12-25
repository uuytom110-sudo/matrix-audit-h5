import crypto from 'node:crypto'
import jwt from 'jsonwebtoken'
import express from 'express'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

// 全链路安全与抗爆破回归测试套件
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardened-smoke-'))
const dbPath = path.join(tmpDir, 'smoke.db')
process.env.DB_PATH = dbPath
process.env.AUDIT_FILE = path.join(tmpDir, 'audit.log')
process.env.NODE_ENV = 'test'
process.env.SEED_DEMO_TOKEN = 'false'
process.env.SIGN_SECRET = 'smoke-user-master-secret-0123456789abcdef'
process.env.ADMIN_SIGN_SECRET = 'smoke-admin-master-secret-fedcba9876543210'
process.env.ADMIN_PASSWORD = 'SmokeAdminPass!2026'
process.env.ORIGIN_SECRET = 'edge-worker-shared-secret-2026'
process.env.ENFORCE_ENCRYPTED_PAYLOAD = 'true'
process.env.POW_BITS = '11' // 测试环境设 11 bits (~2048 次哈希，<3ms)，兼顾真实算力校验与测试速度
process.env.RATE_QUERY_PER_ROUTE = '6'
process.env.RATE_QUERY_PER_ACCT = '6'
process.env.RATE_QUERY_PER_IP = '50'
process.env.RATE_LOGIN_PER_IP = '40'
process.env.GLOBAL_LOGIN_FAIL_PER_MIN = '15'

const { createStore } = await import('./store.js')
const { createApp } = await import('./app.js')
const { makePayloadCrypto, solvePowStampSync } = await import('./payloadCrypto.js')

const store = createStore(dbPath)
const cryptoHelper = makePayloadCrypto({ store, defaultPowBits: 11 })
const app = createApp({
  store,
  adminPassword: process.env.ADMIN_PASSWORD,
  originSecret: process.env.ORIGIN_SECRET,
  enforceEncrypted: true
})
const srv = app.listen(0, '127.0.0.1')
await new Promise(resolve => srv.once('listening', resolve))
const base = `http://127.0.0.1:${srv.address().port}`

const edgeHeaders = (ip = '203.0.113.10') => ({
  'X-Origin-Secret': process.env.ORIGIN_SECRET,
  'X-Client-IP': ip
})

const reqJson = async (method, urlPath, obj, headers = {}) => {
  const opts = {
    method,
    headers: { 'Content-Type': 'application/json', ...edgeHeaders(), ...headers }
  }
  if (obj !== undefined) opts.body = JSON.stringify(obj)
  const r = await fetch(base + urlPath, opts)
  return [r.status, await r.json().catch(() => ({})), r.headers]
}

// 每次登录/刷新独立建立一次性 ECDH P-256 握手并求解 SHA-256 PoW 算力戳
async function performOneTimeHandshake(ip = '203.0.113.10') {
  const ecdh = crypto.createECDH('prime256v1')
  const clientPub = ecdh.generateKeys()
  const [st, res] = await reqJson('POST', '/api/auth/handshake', { pub: clientPub.toString('base64url') }, edgeHeaders(ip))
  if (st !== 200) throw new Error(`Handshake failed: ${st}`)
  const srvPub = Buffer.from(res.srvPub, 'base64url')
  const shared = ecdh.computeSecret(srvPub)
  const salt = crypto.createHash('sha256').update(Buffer.concat([clientPub, srvPub])).digest()
  const hsKey = Buffer.from(
    crypto.hkdfSync('sha256', shared, salt, Buffer.from(`matrix-envelope-hs-v1${res.hid}`, 'utf8'), 32)
  )
  const powNonce = solvePowStampSync(res.powSalt, res.hid, res.powBits)
  return { hid: res.hid, hsKey, powNonce, powBits: res.powBits }
}

async function encryptedAuthPost(urlPath, payload, ip = '203.0.113.10', customHs = null, badPow = false) {
  const hs = customHs || await performOneTimeHandshake(ip)
  const aadBase = `POST\n${urlPath}\n${hs.hid}`
  const sealed = cryptoHelper.encryptJson(hs.hsKey, payload, `REQ\n${aadBase}`)
  const [st, rawBody, headers] = await reqJson('POST', urlPath, sealed, {
    ...edgeHeaders(ip),
    'X-Envelope-Id': hs.hid,
    'X-PoW-Nonce': badPow ? 'invalid_pow_nonce' : hs.powNonce
  })
  if (st !== 200) return [st, rawBody, headers]
  const isCipherOnWire = Boolean(rawBody?.iv && rawBody?.e && !rawBody.accessToken && !rawBody.signingSecret)
  const opened = cryptoHelper.decryptJson(hs.hsKey, rawBody, `RES\n${aadBase}`)
  return [st, opened, headers, isCipherOnWire]
}

const signPayload = (secret, method, urlPath, bodyStr, ts, nonce) =>
  crypto.createHmac('sha256', secret).update([method, urlPath, bodyStr, ts, nonce].join('\n')).digest('hex')

async function encryptedSignedQuery(sess, platform, account, {
  nonce = crypto.randomUUID(),
  ts = String(Date.now()),
  badSig = false,
  tamperCipher = false,
  ip = '203.0.113.10'
} = {}) {
  const urlPath = '/api/query/submit'
  const aadBase = `POST\n${urlPath}\n${ts}\n${nonce}`
  const dataKey = cryptoHelper.deriveSessionDataKey(sess.signingSecret, sess.sessionId)
  const sealed = cryptoHelper.encryptJson(dataKey, { platform, account }, `REQ\n${aadBase}`)
  if (tamperCipher) {
    sealed.e = sealed.e.slice(0, -2) + (sealed.e.endsWith('AA') ? 'BB' : 'AA')
  }
  const bodyStr = JSON.stringify(sealed)
  const sig = badSig ? '0'.repeat(64) : signPayload(sess.signingSecret, 'POST', urlPath, bodyStr, ts, nonce)
  const r = await fetch(base + urlPath, {
    method: 'POST',
    body: bodyStr,
    headers: {
      'Content-Type': 'application/json',
      ...edgeHeaders(ip),
      Authorization: `Bearer ${sess.accessToken}`,
      'X-Timestamp': ts,
      'X-Nonce': nonce,
      'X-Signature': sig,
      'X-Payload-Enc': 'aes-256-gcm'
    }
  })
  const rawJson = await r.json().catch(() => ({}))
  if (r.status !== 200) return [r.status, rawJson]
  const wireIsEncrypted = Boolean(rawJson?.iv && rawJson?.e && !rawJson.records)
  const opened = cryptoHelper.decryptJson(dataKey, rawJson, `RES\n${aadBase}`)
  return [r.status, opened, wireIsEncrypted]
}

const check = (name, ok, detail = '') => {
  console.log(ok ? 'PASS' : 'FAIL', name, detail ? `(${detail})` : '')
  if (!ok) process.exitCode = 1
}

try {
  // 1. 源站直连防绕过与隐藏 x-powered-by 指纹
  const directHealth = await fetch(base + '/api/health')
  check(
    '容器健康检查放行且已隐藏 x-powered-by: Express 指纹',
    directHealth.status === 200 && !directHealth.headers.get('x-powered-by')
  )

  const directBypass = await fetch(base + '/api/admin/cards')
  const directBypassBody = await directBypass.json()
  check('绕过边缘 Worker 直连源站被拦截 (403 ORIGIN_FORBIDDEN)', directBypass.status === 403 && directBypassBody.error === 'ORIGIN_FORBIDDEN')

  // 2. Content-Type 严格校验与畸形 JSON 零堆栈泄露校验
  const badCtRes = await fetch(base + '/api/auth/handshake', {
    method: 'POST',
    headers: { ...edgeHeaders(), 'Content-Type': 'text/plain' },
    body: 'hello'
  })
  check('非 JSON Content-Type 写请求被拦截 (415)', badCtRes.status === 415)

  const badJsonRes = await fetch(base + '/api/auth/handshake', {
    method: 'POST',
    headers: { ...edgeHeaders(), 'Content-Type': 'application/json' },
    body: '{bad-json'
  })
  const badJsonText = await badJsonRes.text()
  check('畸形 JSON 返回干净错误且无任何堆栈路径泄露', badJsonRes.status === 400 && badJsonText === '{"error":"INVALID_JSON"}')

  // 3. /admin 零 unsafe-inline 动态 Nonce CSP、三重加密 CSRF 与密钥隔离
  const adminPageRes = await fetch(base + '/admin', { headers: edgeHeaders() })
  const adminCsp = adminPageRes.headers.get('content-security-policy') || ''
  const preSeedCookie = (adminPageRes.headers.get('set-cookie') || '').split(';')[0]
  const adminHtml = await adminPageRes.text()
  const preCsrfMatch = adminHtml.match(/<meta\s+name="csrf-token"\s+content="([^"]+)"/i)
  const preCsrfToken = preCsrfMatch?.[1] || ''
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
      'X-Forwarded-Host': 'origin-node.containers.example.app',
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

  // 6. 正常密文登录（校验 JWT 明文段不含卡密）+ 密文查询 + 高并发核销最后 1 次卡密零竞态测试
  const [encLoginSt, s1, , loginWireEncrypted] = await encryptedAuthPost('/api/auth/login', { authCode: card1.code })
  const decodedClaims = jwt.decode(s1.accessToken) || {}
  const jwtNoCardLeak = !decodedClaims.tc && !JSON.stringify(decodedClaims).includes(card1.code)
  check(
    '一次性 ECDH + PoW + 密文登录成功且 JWT 载荷零卡密明文泄露',
    encLoginSt === 200 && loginWireEncrypted && Boolean(s1.accessToken) && jwtNoCardLeak
  )

  const [q1St, q1Body, queryWireEncrypted] = await encryptedSignedQuery(s1, 'wechat', 'wx_test_808', { nonce: 'enc-n1' })
  check('密文签名查询成功且剩余次数扣为 1', q1St === 200 && queryWireEncrypted && q1Body.remainingUses === 1)

  // 创建一张仅剩 1 次可用次数的专门竞态测试卡，开启并发同时抢扣最后 1 次
  const [raceCard] = store.db.createCardKeys({ count: 1, maxUses: 1, days: 7, prefix: 'RACE' })
  const [, raceSess] = await encryptedAuthPost('/api/auth/login', { authCode: raceCard.code }, '203.0.113.55')
  const raceResponses = await Promise.all(
    Array.from({ length: 5 }, (_, idx) =>
      encryptedSignedQuery(raceSess, 'qq', '384920156', { ip: '203.0.113.55', nonce: `race-${idx}` })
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

  // 7. 密文篡改、错误签名、重放拦截与 Refresh 复用吊销
  const [tamperSt, tamperBody] = await encryptedSignedQuery(s1, 'wechat', 'wx_test_808', { tamperCipher: true })
  const [badSigSt, badSigBody] = await encryptedSignedQuery(s1, 'wechat', 'wx_test_808', { badSig: true })
  const [replaySt, replayBody] = await encryptedSignedQuery(s1, 'wechat', 'wx_test_808', { nonce: 'enc-n1' })
  check(
    '篡改密文 / 错误签名 / 重放数据包全部拦截',
    tamperSt === 400 && tamperBody.error === 'BAD_ENCRYPTED_PAYLOAD' &&
    badSigSt === 401 && badSigBody.error === 'BAD_SIGNATURE' &&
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
  const [globalHsBlockSt] = await reqJson('POST', '/api/auth/handshake', { pub: 'AA' }, edgeHeaders('203.0.199.99'))
  check(
    '多节点轮换 IP 试探触发动态算力难度抬升与全局跨网段 429 熔断',
    sawElevatedPow && sawGlobalLock && globalHsBlockSt === 429
  )
  await store.redis.del('glock:user_login')
  await store.redis.del('gfail:user_login')
  await store.redis.del('gwave:user_login')

  // 10. 后台登出服务端即时吊销
  const savedAdminToken = decodeURIComponent(adminCookie.split('=').slice(1).join('='))
  await reqJson('POST', '/api/admin/logout', {}, adminAuthHeaders)
  const [afterLogoutSt] = await reqJson('GET', '/api/admin/cards', undefined, { Authorization: `Bearer ${savedAdminToken}` })
  check('后台登出后原 Cookie 令牌服务端即时吊销失效 (401)', afterLogoutSt === 401)

  // 11. 验证提取的可复用防御模板 (defense-template) 在独立 Express + WebCrypto 客户端下开箱即用
  const { createWebDefenseKit } = await import('../defense-template/server/defenseKit.js')
  const { createSecureApiClient } = await import('../defense-template/client/secureClient.js')
  const tplApp = express()
  const tplKit = createWebDefenseKit({ powBits: 10, originSecret: '', enforceEncrypted: true })
  const tplSessions = new Map()
  tplApp.use(tplKit.originGuard)
  tplApp.use(tplKit.securityHeaders)
  tplApp.use(express.json({ verify: (req, _, buf) => { req.rawBody = buf.toString('utf8') } }))
  tplApp.post('/api/auth/handshake', tplKit.handshakeHandler)
  tplApp.post('/api/auth/login', tplKit.withHandshakeEnvelope((req, res) => {
    const sid = crypto.randomUUID()
    const sec = crypto.randomBytes(32).toString('base64url')
    tplSessions.set(sid, sec)
    res.sendEnvelope({ accessToken: sid, sessionId: sid, signingSecret: sec, expiresIn: 600 })
  }))
  tplApp.post(
    '/api/demo/echo',
    (req, _, next) => { req.auth = { sid: (req.get('authorization') || '').replace('Bearer ', '') }; next() },
    ...tplKit.protectBusinessRoute({ resolveSecret: req => tplSessions.get(req.auth.sid) }),
    (req, res) => res.sendEnvelope({ echoed: req.plainBody.msg, ok: true })
  )
  const tplSrv = tplApp.listen(0, '127.0.0.1')
  await new Promise(r => tplSrv.once('listening', r))
  const tplClient = createSecureApiClient({ baseUrl: `http://127.0.0.1:${tplSrv.address().port}` })
  await tplClient.login({ token: 'TPL-OK' })
  const tplRes = await tplClient.postEncrypted('/api/demo/echo', { msg: 'reusable-defense-ok' })
  tplSrv.close()
  check('可复用防御模板 (defense-template) 前后端开箱即用联调通过', tplRes.ok === true && tplRes.echoed === 'reusable-defense-ok')

  // 12. 自动化脚本 UA (python-requests / HeadlessChrome) 与跨站 Sec-Fetch-Site 前置阻断
  const [pyBotSt, pyBotBody] = await reqJson('POST', '/api/auth/handshake', { pub: 'test' }, {
    ...edgeHeaders('198.51.102.10'),
    'User-Agent': 'python-requests/2.31.0'
  })
  const [hlBotSt, hlBotBody] = await reqJson('POST', '/api/auth/handshake', { pub: 'test' }, {
    ...edgeHeaders('198.51.102.11'),
    'User-Agent': 'Mozilla/5.0 HeadlessChrome/124.0.0.0'
  })
  const [xSiteSt, xSiteBody] = await reqJson('POST', '/api/auth/handshake', { pub: 'test' }, {
    ...edgeHeaders('198.51.102.12'),
    'Sec-Fetch-Site': 'cross-site'
  })
  check(
    '自动化爆破工具 UA 与跨站 Sec-Fetch-Site 写请求被前置拦截 (403)',
    pyBotSt === 403 && pyBotBody.error === 'BOT_DETECTED' &&
    hlBotSt === 403 && hlBotBody.error === 'BOT_DETECTED' &&
    xSiteSt === 403 && xSiteBody.error === 'CSRF_BLOCKED'
  )

  // 13. 防 AI 脚本离线批量预囤积低难度握手票据 (HANDSHAKE_FLOOD 配额锁)
  const stockpileIp = '198.51.102.50'
  const stockpileStatuses = []
  for (let i = 0; i < 5; i++) {
    const ecdh = crypto.createECDH('prime256v1')
    const pub = ecdh.generateKeys().toString('base64url')
    const [st, body] = await reqJson('POST', '/api/auth/handshake', { pub }, edgeHeaders(stockpileIp))
    stockpileStatuses.push(`${st}:${body.error || 'OK'}`)
  }
  check(
    '单 IP 连续预囤积未核销握手在第 5 个被即时阻断 (429 HANDSHAKE_FLOOD)',
    stockpileStatuses.slice(0, 4).every(s => s === '200:OK') && stockpileStatuses[4] === '429:HANDSHAKE_FLOOD',
    stockpileStatuses.join(', ')
  )

  // 14. 分级蜜罐金丝雀诱捕：DEMO-2026 短封单 IP 5 分钟且不连坐同 /24 子网；SQLi 载荷封 30 分钟并联动子网警戒
  const honeyIp = '198.51.103.77'
  const [honeySt, , honeyHeaders] = await encryptedAuthPost('/api/auth/login', { authCode: 'DEMO-2026' }, honeyIp)
  const [lockedHsSt, lockedHsBody] = await reqJson('POST', '/api/auth/handshake', { pub: 'AA' }, edgeHeaders(honeyIp))
  const demoSubnetSignals = await store.redis.get('sfail:user_login:v4:198.51.103.0/24')
  check(
    '触碰普通演示诱饵码 (DEMO-2026) 仅短封单 IP 5 分钟且零连坐同 /24 子网',
    honeySt === 429 && Number(honeyHeaders.get('retry-after')) === 300 &&
    lockedHsSt === 429 && lockedHsBody.error === 'RATE_LIMITED' &&
    !demoSubnetSignals
  )

  const sqliIp = '198.51.105.88'
  const [sqliSt, , sqliHeaders] = await encryptedAuthPost('/api/auth/login', { authCode: "' OR '1'='1" }, sqliIp)
  const sqliSubnetSignals = Number(await store.redis.get('sfail:user_login:v4:198.51.105.0/24')) || 0
  check(
    'SQL 注入探测载荷触发高危蜜罐首包封禁 30 分钟并抬升子网警戒',
    sqliSt === 429 && Number(sqliHeaders.get('retry-after')) >= 1800 && sqliSubnetSignals >= 4
  )

  // 15. 跨节点转交或故意置空 User-Agent 绕过握手上下文绑定均被严格拦截
  const relayHs = await performOneTimeHandshake('198.51.104.10')
  const [relaySt, relayBody] = await encryptedAuthPost('/api/auth/login', { authCode: card1.code }, '198.51.104.11', relayHs)
  const uaStripIp = '198.51.104.22'
  const ecdhUa = crypto.createECDH('prime256v1')
  const pubUa = ecdhUa.generateKeys()
  const [, hsUaRes] = await reqJson('POST', '/api/auth/handshake', { pub: pubUa.toString('base64url') }, {
    ...edgeHeaders(uaStripIp),
    'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)'
  })
  const srvPubUa = Buffer.from(hsUaRes.srvPub, 'base64url')
  const sharedUa = ecdhUa.computeSecret(srvPubUa)
  const saltUa = crypto.createHash('sha256').update(Buffer.concat([pubUa, srvPubUa])).digest()
  const hsKeyUa = Buffer.from(crypto.hkdfSync('sha256', sharedUa, saltUa, Buffer.from(`matrix-envelope-hs-v1${hsUaRes.hid}`, 'utf8'), 32))
  const powUa = solvePowStampSync(hsUaRes.powSalt, hsUaRes.hid, hsUaRes.powBits)
  const sealedUa = cryptoHelper.encryptJson(hsKeyUa, { authCode: card1.code }, `REQ\nPOST\n/api/auth/login\n${hsUaRes.hid}`)
  const stripUaFetch = await fetch(base + '/api/auth/login', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...edgeHeaders(uaStripIp),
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
  const { solvePowStamp } = await import('../src/utils/powSolver.js')
  const { verifyPowStamp } = await import('./payloadCrypto.js')
  const benchSalt = crypto.randomBytes(16).toString('hex')
  const benchHid = crypto.randomUUID()
  const t0 = performance.now()
  const solvedNonce = await solvePowStamp(benchSalt, benchHid, 16)
  const elapsedMs = Math.round(performance.now() - t0)
  check(
    '前端零分配首块预计算 16-bit PoW 求解器与服务端验算一致且高速完成',
    verifyPowStamp(benchSalt, benchHid, solvedNonce, 16) && elapsedMs < 500,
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
      '前端生产包轻量化 (<160KB) 且零词库/零协议头/零 eval/零 SourceMap 泄露',
      !hasMap && totalJsBytes > 0 && totalJsBytes < 160 * 1024 && noLeaks,
      `${(totalJsBytes / 1024).toFixed(1)}KB`
    )
  }

  // 18. 产出层稳定性测试：同一账号跨会话/换大小写反复查询结果 100% 字节级一致（含时间、举报人、单号、ID）
  const [stabCard] = store.db.createCardKeys({ count: 1, maxUses: 10, days: 7, prefix: 'STAB' })
  const [, stabSess] = await encryptedAuthPost('/api/auth/login', { authCode: stabCard.code }, '203.0.113.66')
  const [stA, resA] = await encryptedSignedQuery(stabSess, 'wechat', 'Wx_Stable_8899', { ip: '203.0.113.66', nonce: 'stab-1' })
  const [stB, resB] = await encryptedSignedQuery(stabSess, 'wechat', 'wx_stable_8899', { ip: '203.0.113.66', nonce: 'stab-2' })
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
  const [toSt] = await encryptedSignedQuery(stabSess, 'wechat', 'timeout_check99', { ip: '203.0.113.66', nonce: 'stab-3' })
  const toMs = Math.round(performance.now() - tBackdoor)
  let nonEmptyHit = false
  for (let i = 0; i < 15; i++) {
    const recs = generateReportRecords('wechat', `empty_real_${i}`, { seedHex: crypto.createHash('sha256').update(`emp:${i}`).digest('hex') })
    if (recs.length > 0) { nonEmptyHit = true; break }
  }
  check('生产环境已彻底清除 empty / timeout 测试后门 (无 20s 慢速 DoS)', toSt === 200 && toMs < 1000 && nonEmptyHit, `${toMs}ms`)

  // 21. 验证 REQUIRE_ORIGIN_SECRET 强制闭锁模式（忘配 ORIGIN_SECRET 时默认拒绝放行）与带 Query 参数统一签名规范
  const closedApp = express()
  const closedKit = createWebDefenseKit({ powBits: 10, originSecret: '', requireOriginSecret: true, enforceEncrypted: true })
  closedApp.use(closedKit.originGuard)
  closedApp.get('/api/health', (_, res) => res.json({ ok: true }))
  closedApp.post('/api/auth/handshake', closedKit.handshakeHandler)
  const closedSrv = closedApp.listen(0, '127.0.0.1')
  await new Promise(r => closedSrv.once('listening', r))
  const closedBase = `http://127.0.0.1:${closedSrv.address().port}`
  const closedHealth = await fetch(closedBase + '/api/health')
  const closedApi = await fetch(closedBase + '/api/auth/handshake', { method: 'POST' })
  closedSrv.close()
  check(
    'REQUIRE_ORIGIN_SECRET=true 强制闭锁模式下即使忘配密钥也默认拒绝非健康检查直连 (403)',
    closedHealth.status === 200 && closedApi.status === 403
  )

  const qsApp = express()
  const qsKit = createWebDefenseKit({ powBits: 10, originSecret: '', requireOriginSecret: false, enforceEncrypted: true })
  const qsSessions = new Map()
  qsApp.use(qsKit.originGuard)
  qsApp.use(express.json({ verify: (req, _, buf) => { req.rawBody = buf.toString('utf8') } }))
  qsApp.post('/api/auth/handshake', qsKit.handshakeHandler)
  qsApp.post('/api/auth/login', qsKit.withHandshakeEnvelope((req, res) => {
    const sid = crypto.randomUUID(), sec = crypto.randomBytes(32).toString('base64url')
    qsSessions.set(sid, sec)
    res.sendEnvelope({ accessToken: sid, sessionId: sid, signingSecret: sec, expiresIn: 600 })
  }))
  qsApp.post(
    '/api/demo/search',
    (req, _, next) => { req.auth = { sid: (req.get('authorization') || '').replace('Bearer ', '') }; next() },
    ...qsKit.protectBusinessRoute({ resolveSecret: req => qsSessions.get(req.auth.sid) }),
    (req, res) => res.sendEnvelope({ q: req.query.tag, v: req.plainBody.v })
  )
  const qsSrv = qsApp.listen(0, '127.0.0.1')
  await new Promise(r => qsSrv.once('listening', r))
  const qsClient = createSecureApiClient({ baseUrl: `http://127.0.0.1:${qsSrv.address().port}` })
  const qsOut = await qsClient.postEncrypted('/api/demo/search?tag=alpha&page=2#frag', { v: 42 }, { credentials: { t: '1' } })
  qsSrv.close()
  check('前后端带 Query 参数与 Fragment 的统一规范签名与 AAD 解密一致通过', qsOut.q === 'alpha' && qsOut.v === 42)
} finally {
  srv.close()
  store.close()
  fs.rmSync(tmpDir, { recursive: true, force: true })
}
