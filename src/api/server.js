// 业务通信层轻量适配器（直接复用 defense-template 单源加密传输核心，零重复密码学样板代码）
import { QueryError } from './errors.js'
import '../utils/antiDebug.js'
import { createSecureApiClient } from '../../defense-template/client/secureClient.js'

const client = createSecureApiClient()

const messages = {
  CRYPTO_UNAVAILABLE: '当前环境不支持安全加密通道，请使用 HTTPS 访问',
  INVALID_CREDENTIALS: '卡密无效或不存在，请核对后重试',
  TOKEN_EXHAUSTED: '该卡密可用次数已用尽，请更换新卡密',
  TOKEN_DISABLED: '该卡密已被禁用，请联系管理员处理',
  TOKEN_EXPIRED: '该卡密已过期，请更换有效卡密',
  RATE_LIMITED: '请求过于频繁，请稍后再试',
  HANDSHAKE_FLOOD: '安全连接排队繁忙，请稍后再试',
  BOT_DETECTED: '当前环境存在自动化异常特征，已被安全策略拦截',
  CSRF_BLOCKED: '跨站安全校验未通过，请刷新页面重试',
  RISK_BLOCKED: '当前请求触发风控拦截，请稍后再试',
  ORIGIN_FORBIDDEN: '访问来源受限，请通过官方域名访问',
  ENCRYPTION_REQUIRED: '安全加密通道未就绪，请刷新页面重试',
  HANDSHAKE_EXPIRED: '安全通道已过期，正在重新建立连接',
  POW_INVALID: '安全算力校验未通过，请刷新页面重试',
  BAD_ENCRYPTED_PAYLOAD: '加密数据包校验失败，请刷新页面重试',
  BAD_HANDSHAKE: '安全密钥协商失败，请使用现代 HTTPS 浏览器访问',
  MISSING_SIGNATURE: '请求签名缺失，请刷新页面后重试',
  STALE_REQUEST: '请求时间戳已过期，请校准设备时间后重试',
  BAD_SIGNATURE: '请求签名校验失败，请刷新页面后重试',
  REPLAYED_REQUEST: '检测到重复请求，请勿重复提交',
  NO_SESSION: '会话已失效，正在重新校验',
  SESSION_EXPIRED: '登录状态已失效，正在重新校验',
  BAD_ACCOUNT: '账号格式不正确，请检查后重试',
  AUDIT_FAILED: '审计记录写入异常，请稍后重试',
  NOT_FOUND: '接口不存在'
}

export async function serverRequest({ platform, authCode, account }, signal) {
  try {
    return await client.postEncrypted(
      '/api/query/submit',
      { platform, account },
      { signal, credentials: { authCode }, credentialKey: authCode }
    )
  } catch (e) {
    if (e instanceof QueryError) throw e
    const code = e?.code || 'SERVER'
    let msg = messages[code] || '服务异常，请稍后重试'
    if ((code === 'RATE_LIMITED' || code === 'HANDSHAKE_FLOOD') && e?.retryAfter) {
      msg = `请求过于频繁，请 ${e.retryAfter} 秒后再试`
    }
    throw new QueryError(code, msg)
  }
}
