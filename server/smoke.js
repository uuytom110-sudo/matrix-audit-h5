import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

// 使用隔离的临时 SQLite 数据库与审计文件，保证冒烟测试幂等可重复执行
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'card-smoke-'))
const dbPath = path.join(tmpDir, 'smoke.db')
process.env.DB_PATH = dbPath
process.env.AUDIT_FILE = path.join(tmpDir, 'audit.log')
process.env.NODE_ENV = 'test'
process.env.SEED_DEMO_TOKEN = 'false'
process.env.SIGN_SECRET = 'smoke-test-signing-secret-0123456789'
process.env.ADMIN_PASSWORD = 'SmokeAdminPass!2026'
process.env.RATE_QUERY_PER_ROUTE = '5'
process.env.RATE_QUERY_PER_ACCT = '5'
process.env.RATE_QUERY_PER_IP = '50'
process.env.RATE_LOGIN_PER_IP = '40'

const { createStore } = await import('./store.js')
const { createApp } = await import('./app.js')

const store = createStore(dbPath)
const app = createApp({ store, adminPassword: process.env.ADMIN_PASSWORD })
const srv = app.listen(0, '127.0.0.1')
await new Promise(resolve => srv.once('listening', resolve))
const base = `http://127.0.0.1:${srv.address().port}`

const reqJson = async (method, urlPath, obj, headers = {}) => {
  const opts = { method, headers: { 'Content-Type': 'application/json', ...headers } }
  if (obj !== undefined) opts.body = JSON.stringify(obj)
  const r = await fetch(base + urlPath, opts)
  return [r.status, await r.json().catch(() => ({})), r.headers]
}

const signPayload = (secret, method, urlPath, body, ts, nonce) =>
  crypto.createHmac('sha256', secret).update([method, urlPath, body, ts, nonce].join('\n')).digest('hex')

const signedQuery = (sess, platform, account, { nonce = crypto.randomUUID(), ts = String(Date.now()), badSig = false } = {}) => {
  const urlPath = '/api/query/submit'
  const bodyObj = { platform, account }
  const body = JSON.stringify(bodyObj)
  const sig = badSig ? '0'.repeat(64) : signPayload(sess.signingSecret, 'POST', urlPath, body, ts, nonce)
  return reqJson('POST', urlPath, bodyObj, {
    Authorization: `Bearer ${sess.accessToken}`,
    'X-Timestamp': ts,
    'X-Nonce': nonce,
    'X-Signature': sig
  })
}

const check = (name, ok, detail = '') => {
  console.log(ok ? 'PASS' : 'FAIL', name, detail ? `(${detail})` : '')
  if (!ok) process.exitCode = 1
}

try {
  // 1. 后台接口鉴权校验（未登录拦截 + 错密码拦截 + 正确密码登录获取 HttpOnly Cookie & Token）
  const [unauthStatus] = await reqJson('GET', '/api/admin/cards')
  check('未鉴权访问后台卡密列表被拒 (401)', unauthStatus === 401)

  const [badAdminStatus] = await reqJson('POST', '/api/admin/login', { password: 'wrong-password' })
  check('错误后台密码被拒 (401)', badAdminStatus === 401)

  const [adminLoginStatus, adminLoginBody, adminHeaders] = await reqJson('POST', '/api/admin/login', {
    password: process.env.ADMIN_PASSWORD
  })
  const setCookie = adminHeaders.get('set-cookie') || ''
  const adminCookie = setCookie.split(';')[0]
  check(
    '后台登录成功并下发 HttpOnly Cookie 与 Token',
    adminLoginStatus === 200 && Boolean(adminLoginBody.token) && setCookie.includes('HttpOnly')
  )

  // 2. 通过后台接口批量生成卡密（使用 Cookie 鉴权）
  const [genStatus, genBody] = await reqJson(
    'POST',
    '/api/admin/cards/generate',
    { count: 2, maxUses: 2, days: 30, prefix: 'SMK' },
    { Cookie: adminCookie }
  )
  const card1 = genBody.items?.[0]
  const card2 = genBody.items?.[1]
  check('后台一键批量生成卡密写入 card_keys', genStatus === 201 && genBody.count === 2 && Boolean(card1?.code), card1?.code)

  // 3. 登录并执行签名查询 + 校验返回结构化字段 + 原子次数扣减
  const [loginStatus, s1] = await reqJson('POST', '/api/auth/login', { authCode: card1.code })
  check('使用卡密换取签名会话成功', loginStatus === 200 && Boolean(s1.accessToken && s1.signingSecret))

  const [q1Status, q1Body] = await signedQuery(s1, 'wechat', 'wx_test_808', { nonce: 'smoke-n1' })
  const firstRec = q1Body.records?.[0]
  const cardAfter1 = store.db.findCardKey(card1.code)
  check(
    '正常签名查询返回 5 条完整结构化记录',
    q1Status === 200 &&
      q1Body.records?.length === 5 &&
      Boolean(firstRec?.time && firstRec?.status && firstRec?.reporter?.includes('**********') && firstRec?.recordNo?.startsWith('WXJC-'))
  )
  check(
    '核销后次数事务原子扣减',
    cardAfter1.used_count === 1 && cardAfter1.status === 'ACTIVE' && q1Body.remainingUses === 1,
    `used=${cardAfter1.used_count}/${cardAfter1.max_uses}`
  )

  // 4. 错误签名 / 过期时间戳 / 重复 Nonce 防重放拦截
  const [badSigStatus, badSigBody] = await signedQuery(s1, 'wechat', 'wx_test_808', { badSig: true })
  check('错误签名拦截 (BAD_SIGNATURE)', badSigStatus === 401 && badSigBody.error === 'BAD_SIGNATURE')

  const staleTs = String(Date.now() - 120 * 1000)
  const [staleStatus, staleBody] = await signedQuery(s1, 'wechat', 'wx_test_808', { ts: staleTs })
  check('过期时间戳拦截 (STALE_REQUEST)', staleStatus === 401 && staleBody.error === 'STALE_REQUEST')

  const [replayStatus, replayBody] = await signedQuery(s1, 'wechat', 'wx_test_808', { nonce: 'smoke-n1' })
  check('重放请求拦截 (REPLAYED_REQUEST)', replayStatus === 401 && replayBody.error === 'REPLAYED_REQUEST')

  // 5. 第二次查询耗尽次数 -> EXHAUSTED，第三次被拒
  const [q2Status, q2Body] = await signedQuery(s1, 'douyin', 'dy_demo_391')
  const cardAfter2 = store.db.findCardKey(card1.code)
  check(
    '第二次查询后自动标记 EXHAUSTED (且抖音词库生效)',
    q2Status === 200 &&
      q2Body.remainingUses === 0 &&
      cardAfter2.status === 'EXHAUSTED' &&
      q2Body.records?.[0]?.recordNo?.startsWith('DYJC-')
  )

  const [q3Status, q3Body] = await signedQuery(s1, 'wechat', 'wx_test_808')
  check('次数耗尽后查询被拒 (TOKEN_EXHAUSTED)', q3Status === 403 && q3Body.error === 'TOKEN_EXHAUSTED')

  // 6. 后台禁用/启用/删除卡密验证（使用 Bearer Token 鉴权）
  const authHeader = { Authorization: `Bearer ${adminLoginBody.token}` }
  const [disStatus, disBody] = await reqJson('PATCH', `/api/admin/cards/${card2.id}`, { status: 'DISABLED' }, authHeader)
  const [disLoginStatus, disLoginBody] = await reqJson('POST', '/api/auth/login', { authCode: card2.code })
  check(
    '后台禁用卡密后禁止登录 (TOKEN_DISABLED)',
    disStatus === 200 && disBody.item?.status === 'DISABLED' && disLoginStatus === 403 && disLoginBody.error === 'TOKEN_DISABLED'
  )

  const [enStatus, enBody] = await reqJson('PATCH', `/api/admin/cards/${card2.id}`, { status: 'ACTIVE' }, authHeader)
  check('后台重新启用卡密成功', enStatus === 200 && enBody.item?.status === 'ACTIVE')

  const [listStatus, listBody] = await reqJson('GET', '/api/admin/cards', undefined, authHeader)
  check('后台列表返回卡密与统计数据', listStatus === 200 && listBody.items?.length >= 2 && listBody.stats?.total >= 2)

  const [delStatus] = await reqJson('DELETE', `/api/admin/cards/${card2.id}`, undefined, authHeader)
  check('后台删除单条卡密成功', delStatus === 200 && !store.db.findCardKey(card2.code))

  // 7. 限流触发验证（新生成一个高次数卡密连续查 6 次触发 429 RATE_LIMITED）
  const [highCard] = store.db.createCardKeys({ count: 1, maxUses: 20, days: 7, prefix: 'LIM' })
  const [, limSess] = await reqJson('POST', '/api/auth/login', { authCode: highCard.code })
  let hitRateLimit = false
  for (let i = 0; i < 6; i++) {
    const [st, body] = await signedQuery(limSess, 'kuaishou', 'ks_demo_001')
    if (st === 429 && body.error === 'RATE_LIMITED') {
      hitRateLimit = true
      break
    }
  }
  check('查询接口限流触发 (429 RATE_LIMITED)', hitRateLimit)

  // 8. Refresh token 复用检测 -> 整条会话家族吊销
  const [r1Status, r1] = await reqJson('POST', '/api/auth/refresh', { refreshToken: limSess.refreshToken })
  const [r2Status] = await reqJson('POST', '/api/auth/refresh', { refreshToken: limSess.refreshToken })
  const [r3Status] = await reqJson('POST', '/api/auth/refresh', { refreshToken: r1.refreshToken })
  check('刷新令牌复用被拒且家族吊销', r1Status === 200 && r2Status === 401 && r3Status === 401)

  // 9. /admin 页面与前端静态路由隔离验证
  const adminHtmlRes = await fetch(base + '/admin')
  const adminHtmlText = await adminHtmlRes.text()
  check('/admin 返回独立后台管理页面', adminHtmlRes.status === 200 && adminHtmlText.includes('卡密管理后台'))

  // 10. 连续 5 次错误卡密触发登录 IP 锁定
  for (let i = 0; i < 5; i++) await reqJson('POST', '/api/auth/login', { authCode: 'invalid-card' })
  const [lockStatus, lockBody] = await reqJson('POST', '/api/auth/login', { authCode: highCard.code })
  check('连续错码触发 IP 退避锁定 (429)', lockStatus === 429 && lockBody.error === 'RATE_LIMITED')
} finally {
  srv.close()
  store.close()
  fs.rmSync(tmpDir, { recursive: true, force: true })
}
