// 生产构建默认且仅包含后端加密接口（零本地 Mock 词库打包，彻底杜绝反编译前端 JS 看到任何模拟词库）
// 仅在本地 `npm run dev` 开发预览时动态加载 ./mock.js
import { QueryError } from './errors.js'
import { serverRequest } from './server.js'

export { QueryError }

async function dispatchRequest(params, signal) {
  if (import.meta.env.DEV && import.meta.env.VITE_API_MODE !== 'server') {
    const { mockRequest } = await import('./mock.js')
    return mockRequest(params, signal)
  }
  return serverRequest(params, signal)
}

export async function submitQuery(params, { signal } = {}) {
  const ctrl = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => { timedOut = true; ctrl.abort() }, 8000)
  const cancel = () => ctrl.abort()
  signal?.addEventListener('abort', cancel)
  try {
    return await dispatchRequest(params, ctrl.signal)
  } catch (e) {
    if (timedOut) throw new QueryError('TIMEOUT', '请求超时,请检查网络后重试')
    throw e instanceof QueryError ? e : new QueryError('NETWORK', '网络异常,请稍后重试')
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', cancel)
  }
}
