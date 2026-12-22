// 开发模式默认浏览器 Mock；`npm run dev:full` 或生产构建 `npm run build` 走后端服务
// 可通过环境变量 VITE_API_MODE=mock 或 VITE_API_MODE=server 显式覆盖
import { QueryError } from './errors'
import { mockRequest } from './mock'
import { serverRequest } from './server'

export { QueryError }

const apiMode = import.meta.env.VITE_API_MODE
const useMock = apiMode === 'mock' || (import.meta.env.MODE === 'development' && apiMode !== 'server')
const request = useMock ? mockRequest : serverRequest

export async function submitQuery(params, { signal } = {}) {
  const ctrl = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => { timedOut = true; ctrl.abort() }, 8000)
  const cancel = () => ctrl.abort()
  signal?.addEventListener('abort', cancel)
  try { return await request(params, ctrl.signal) }
  catch (e) {
    if (timedOut) throw new QueryError('TIMEOUT', '请求超时,请检查网络后重试')
    throw e instanceof QueryError ? e : new QueryError('NETWORK', '网络异常,请稍后重试')
  }
  finally { clearTimeout(timer); signal?.removeEventListener('abort', cancel) }
}
