import { QueryError } from './errors'
import { demoRecords } from './records'

export function mockRequest({ platform, authCode, account }, signal) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => {
      if (authCode !== 'DEMO-2026') return reject(new QueryError('AUTH', '卡密无效或已过期，请核对后重试'))
      resolve({ taskId: 'DEMO-' + Date.now(), platform, account, records: demoRecords(platform, account) })
    }, account.includes('timeout') ? 60000 : 900)
    signal.addEventListener('abort', () => { clearTimeout(t); reject(new QueryError('ABORT', '已取消')) })
  })
}
