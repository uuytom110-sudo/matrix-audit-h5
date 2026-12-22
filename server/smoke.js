import crypto from 'node:crypto'
import jwt from 'jsonwebtoken'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

// 使用隔离的临时 SQLite 数据库与审计文件，全面验证防抓包加密、源站防绕过、密钥隔离、CSRF/XSS 防护与限流风控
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
process.env.RATE_QUERY_PER_ROUTE = '6'
process.env.RATE_QUERY_PER_ACCT = '6'
process.env.RATE_QUERY_PER_IP = '50'
process.env.RATE_LOGIN_PER_IP = '40'

const { createStore } = await import('./store.js')
const { createApp } = await import('./app.js')
const { makePayloadCrypto } = await import('./payloadCrypto.js')

const store = createStore(dbPath)
const cryptoHelper = makePayloadCrypto({ store })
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

// 模拟前端 WebCrypto / ECDH P-256 握手与 AES-256-GCM 双向加密通信
async function performClientHandshake(ip = '203.0.113.10') {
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
  return { hid: res.hid, hsKey }
}

async function encryptedAuthPost(urlPath, payload, hs, ip = '203.0.113.10') {
  const aadBase = `POST\n${urlPath}\n${hs.hid}`
  const sealed = cryptoHelper.encryptJson(hs.hsKey, payload, `REQ\n${aadBase}`)
  const [st, rawBody, headers] = await reqJson('POST', urlPath, sealed, {
    ...edgeHeaders(ip),
    'X-Envelope-Id': hs.hid
  })
  if (st !== 200) return [st, rawBody, headers]
  // 验证线上抓包看到的确实是密文信封 { v: 1, iv, e } 而非明文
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
    // 篡改密文最后 2 个字符，测试 AES-GCM 认证标签防篡改（重算合法 HMAC 以专门测 GCM 校验）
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
  // 1. 源站直连防绕过校验 + /api/health 容器健康检查豁免
  const directHealth = await fetch(base + '/api/health')
  check('容器内部无密文头访问 /api/health 正常放行', directHealth.status === 200)

  const directBypass = await fetch(base + '/api/admin/cards')
  const directBypassBody = await directBypass.json()
  check('绕过边缘 Worker 直连源站被拦截 (403 ORIGIN_FORBIDDEN)', directBypass.status === 403 && directBypassBody.error === 'ORIGIN_FORBIDDEN')

  // 2. 安全响应头校验 (CSP / HSTS / Permissions-Policy / COOP / X-Frame-Options)
  const adminPageRes = await fetch(base + '/admin', { headers: edgeHeaders() })
  const adminCsp = adminPageRes.headers.get('content-security-policy') || ''
  const adminHtml = await adminPageRes.text()
  check(
    '/admin 启用动态 Nonce CSP 且无 innerHTML 注入点',
    adminPageRes.status === 200 && adminCsp.includes("'nonce-") && !adminHtml.includes('__CSP_NONCE__') && !adminHtml.includes('innerHTML')
  )

  // 3. 后台鉴权、CSRF 拦截、密钥隔离与登出服务端即时吊销
  const [noCsrfStatus, noCsrfBody] = await reqJson('POST', '/api/admin/login', { password: process.env.ADMIN_PASSWORD })
  check('后台写接口缺少 X-Admin-Action 头被 CSRF 拦截 (403)', noCsrfStatus === 403 && noCsrfBody.error === 'CSRF_BLOCKED')

  const [crossOriginStatus, crossOriginBody] = await reqJson(
    'POST',
    '/api/admin/login',
    { password: process.env.ADMIN_PASSWORD },
    { 'X-Admin-Action': '1', Origin: 'https://evil-attacker.example', 'Sec-Fetch-Site': 'cross-site' }
  )
  check('后台写接口跨站请求被 CSRF 拦截 (403)', crossOriginStatus === 403 && crossOriginBody.error === 'CSRF_BLOCKED')

  // 模拟 Cloudflare Worker (app.xierimei.club) -> SnapDeploy Ingress 改写 X-Forwarded-Host 后的真实浏览器同源登录
  const [adminLoginStatus, adminLoginBody, adminHeaders] = await reqJson(
    'POST',
    '/api/admin/login',
    { password: process.env.ADMIN_PASSWORD },
    {
      'X-Admin-Action': '1',
      Origin: 'https://app.xierimei.club',
      'X-Forwarded-Host': 'matrix-audit-h-5693d.containers.snapdeploy.app',
      'Sec-Fetch-Site': 'same-origin'
    }
  )
  const setCookie = adminHeaders.get('set-cookie') || ''
  const adminCookie = setCookie.split(';')[0]
  check(
    '后台登录成功并下发 HttpOnly + SameSite=Strict Cookie',
    adminLoginStatus === 200 && setCookie.includes('HttpOnly') && setCookie.includes('SameSite=Strict')
  )

  // 尝试用普通用户 SIGN_SECRET 伪造 admin JWT，验证密钥加密学隔离
  const forgedAdminJwt = jwt.sign({ role: 'admin', jti: crypto.randomUUID() }, process.env.SIGN_SECRET, { algorithm: 'HS256' })
  const [forgedStatus] = await reqJson('GET', '/api/admin/cards', undefined, { Authorization: `Bearer ${forgedAdminJwt}` })
  check('用户密钥无法伪造管理员令牌 (密钥隔离生效)', forgedStatus === 401)

  // 4. 批量生成卡密
  const adminAuthHeaders = { Cookie: adminCookie, 'X-Admin-Action': '1' }
  const [genStatus, genBody] = await reqJson(
    'POST',
    '/api/admin/cards/generate',
    { count: 2, maxUses: 2, days: 30, prefix: 'SEC' },
    adminAuthHeaders
  )
  const card1 = genBody.items?.[0]
  const card2 = genBody.items?.[1]
  check('后台批量生成卡密写入 card_keys', genStatus === 201 && genBody.count === 2, card1?.code)

  // 5. 防抓包校验：明文 JSON 登录请求直接被拒绝
  const [plainLoginSt, plainLoginBody] = await reqJson('POST', '/api/auth/login', { authCode: card1.code })
  check('明文抓包/脚本直调登录被拒绝 (ENCRYPTION_REQUIRED)', plainLoginSt === 400 && plainLoginBody.error === 'ENCRYPTION_REQUIRED')

  // 6. ECDH P-256 握手 + AES-256-GCM 双向密文登录与密文签名查询
  const hs = await performClientHandshake()
  const [encLoginSt, s1, , loginWireEncrypted] = await encryptedAuthPost('/api/auth/login', { authCode: card1.code }, hs)
  check(
    'ECDH 握手 + 密文登录成功（抓包层仅见密文，无明文 signingSecret）',
    encLoginSt === 200 && loginWireEncrypted && Boolean(s1.accessToken && s1.signingSecret && s1.sessionId)
  )

  // 明文直调查询接口被拒绝
  const plainBody = JSON.stringify({ platform: 'wechat', account: 'wx_test_808' })
  const plainTs = String(Date.now())
  const plainNonce = crypto.randomUUID()
  const plainSig = signPayload(s1.signingSecret, 'POST', '/api/query/submit', plainBody, plainTs, plainNonce)
  const [plainQuerySt, plainQueryRes] = await reqJson('POST', '/api/query/submit', { platform: 'wechat', account: 'wx_test_808' }, {
    Authorization: `Bearer ${s1.accessToken}`,
    'X-Timestamp': plainTs,
    'X-Nonce': plainNonce,
    'X-Signature': plainSig
  })
  check('明文请求体查询被拒绝 (ENCRYPTION_REQUIRED)', plainQuerySt === 400 && plainQueryRes.error === 'ENCRYPTION_REQUIRED')

  const [q1St, q1Body, queryWireEncrypted] = await encryptedSignedQuery(s1, 'wechat', 'wx_test_808', { nonce: 'enc-n1' })
  const after1 = store.db.findCardKey(card1.code)
  const validRecords = Array.isArray(q1Body.records) &&
    q1Body.records.length >= 0 &&
    q1Body.records.length <= 10 &&
    q1Body.records.every(r => Boolean(r.time && r.status && /\*{8,}/.test(r.reporter) && r.type && r.reason && r.recordNo?.startsWith('WXJC-')))
  check(
    '密文签名查询成功（抓包层响应全密文，解密后含 0–10 条强遮挡随机结构化记录）',
    q1St === 200 && queryWireEncrypted && validRecords && q1Body.remainingUses === 1,
    `count=${q1Body.records?.length}`
  )
  check('核销后次数事务原子扣减', after1.used_count === 1 && after1.status === 'ACTIVE', `used=${after1.used_count}/${after1.max_uses}`)

  // 额外抽样验证五大平台模拟引擎（含 QQ）：条数在 0–10 随机抖动且举报人 ID 随机高遮挡
  const { generateReportRecords } = await import('./mockEngine.js')
  const sampleCounts = new Set()
  const sampleReporters = new Set()
  let allMasked = true
  for (let i = 0; i < 50; i++) {
    const plat = ['wechat', 'qq', 'douyin', 'kuaishou', 'xiaohongshu'][i % 5]
    const recs = generateReportRecords(plat, plat === 'qq' ? '384920156' : 'sample_user_01')
    sampleCounts.add(recs.length)
    if (recs.length < 0 || recs.length > 10) allMasked = false
    for (const r of recs) {
      sampleReporters.add(r.reporter)
      if (!/\*{8,10}/.test(r.reporter)) allMasked = false
      if (plat === 'qq' && !r.recordNo?.startsWith('QQJC-')) allMasked = false
    }
  }
  check(
    '五大平台数据引擎(含QQ) 0–10 随机抖动且举报人 ID 强遮挡不重复',
    allMasked && sampleCounts.size >= 4 && sampleReporters.size >= 25,
    `counts=[${[...sampleCounts].sort((a, b) => a - b).join(',')}] uniqueReporters=${sampleReporters.size}`
  )

  // 7. 密文篡改、错误签名、过期时间戳、重放拦截与 QQ 格式校验
  const [badQqSt, badQqBody] = await encryptedSignedQuery(s1, 'qq', '012345')
  check('QQ号以 0 开头非法格式拦截 (BAD_ACCOUNT)', badQqSt === 400 && badQqBody.error === 'BAD_ACCOUNT')

  const [tamperSt, tamperBody] = await encryptedSignedQuery(s1, 'wechat', 'wx_test_808', { tamperCipher: true })
  check('抓包篡改密文字节被 AES-GCM 认证标签拦截 (BAD_ENCRYPTED_PAYLOAD)', tamperSt === 400 && tamperBody.error === 'BAD_ENCRYPTED_PAYLOAD')

  const [badSigSt, badSigBody] = await encryptedSignedQuery(s1, 'wechat', 'wx_test_808', { badSig: true })
  check('错误 HMAC 签名拦截 (BAD_SIGNATURE)', badSigSt === 401 && badSigBody.error === 'BAD_SIGNATURE')

  const [staleSt, staleBody] = await encryptedSignedQuery(s1, 'wechat', 'wx_test_808', { ts: String(Date.now() - 120000) })
  check('过期时间戳拦截 (STALE_REQUEST)', staleSt === 401 && staleBody.error === 'STALE_REQUEST')

  const [replaySt, replayBody] = await encryptedSignedQuery(s1, 'wechat', 'wx_test_808', { nonce: 'enc-n1' })
  check('重放密文数据包拦截 (REPLAYED_REQUEST)', replaySt === 401 && replayBody.error === 'REPLAYED_REQUEST')

  // 8. QQ 正常密文查询触发次数耗尽与刷新令牌复用家族吊销
  const [q2St, q2Body] = await encryptedSignedQuery(s1, 'qq', '384920156')
  const [q3St, q3Body] = await encryptedSignedQuery(s1, 'wechat', 'wx_test_808')
  check('QQ 密文查询成功且次数用尽自动转 EXHAUSTED', q2St === 200 && q2Body.remainingUses === 0 && q3St === 403 && q3Body.error === 'TOKEN_EXHAUSTED')

  const [r1St, r1] = await encryptedAuthPost('/api/auth/refresh', { refreshToken: s1.refreshToken }, hs)
  const [r2St] = await encryptedAuthPost('/api/auth/refresh', { refreshToken: s1.refreshToken }, hs)
  const [r3St] = await encryptedAuthPost('/api/auth/refresh', { refreshToken: r1.refreshToken }, hs)
  check('密文 Refresh 轮换正常且复用触发整条家族吊销', r1St === 200 && r2St === 401 && r3St === 401)

  // 9. 限流触发与伪造 X-Forwarded-For 绕过失败验证
  const [highCard] = store.db.createCardKeys({ count: 1, maxUses: 20, days: 7, prefix: 'LIM' })
  const [, limSess] = await encryptedAuthPost('/api/auth/login', { authCode: highCard.code }, hs, '198.51.100.77')
  let hitRateLimit = false
  for (let i = 0; i < 7; i++) {
    const [st, body] = await encryptedSignedQuery(limSess, 'kuaishou', 'ks_demo_001', { ip: '198.51.100.77' })
    if (st === 429 && body.error === 'RATE_LIMITED') {
      hitRateLimit = true
      break
    }
  }
  check('查询接口限流触发 (429 RATE_LIMITED)', hitRateLimit)

  // 10. 连续探测已耗尽卡密同样触发 IP 退避锁定（防卡密状态枚举）
  const probeIp = '198.51.100.88'
  for (let i = 0; i < 5; i++) {
    await encryptedAuthPost('/api/auth/login', { authCode: card1.code }, hs, probeIp)
  }
  const [probeLockSt, probeLockBody] = await encryptedAuthPost('/api/auth/login', { authCode: card2.code }, hs, probeIp)
  check('连续探测已用尽卡密同样触发 IP 锁定 (防枚举)', probeLockSt === 429 && probeLockBody.error === 'RATE_LIMITED')

  // 11. 后台登出后原 Token 服务端立即失效（防止泄露 Cookie/Token 继续使用）
  const savedAdminToken = adminLoginBody.token
  await reqJson('POST', '/api/admin/logout', {}, adminAuthHeaders)
  const [afterLogoutSt] = await reqJson('GET', '/api/admin/cards', undefined, { Authorization: `Bearer ${savedAdminToken}` })
  check('后台登出后原 JWT 服务端即时吊销失效 (401)', afterLogoutSt === 401)
} finally {
  srv.close()
  store.close()
  fs.rmSync(tmpDir, { recursive: true, force: true })
}
