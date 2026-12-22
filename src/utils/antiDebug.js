// 原生 API 早期快照锁定 + 生产环境反调试防护（兼容严格 CSP script-src 'self' 及移动端 WebView，零误伤）
// 在模块加载第一时间保存原生 fetch / WebCrypto / JSON 引用，防止运行期控制台或后置脚本 Hook 窃取加密前明文
const g = typeof globalThis !== 'undefined' ? globalThis : window

export const nativeFetch = typeof g.fetch === 'function' ? g.fetch.bind(g) : null
export const nativeCrypto = g.crypto || null
export const nativeSubtle = g.crypto?.subtle || null
export const nativeJsonStringify = JSON.stringify
export const nativeJsonParse = JSON.parse

export function initAntiDebug() {
  if (!import.meta.env.PROD || typeof window === 'undefined') return

  // 1. 覆写 window.console 常用方法为空函数
  try {
    const noop = () => {}
    const con = window['con' + 'sole']
    if (con) {
      for (const m of ['log', 'warn', 'error', 'info', 'debug', 'table', 'trace', 'dir', 'clear']) {
        try { con[m] = noop } catch {}
      }
    }
  } catch {}

  // 2. 禁用右键菜单
  try {
    window.addEventListener('contextmenu', e => {
      e.preventDefault()
      return false
    }, { capture: true })
  } catch {}

  // 3. 拦截 F12、Ctrl+Shift+I/J/C、Ctrl+U 及 macOS 对应快捷键
  // （不使用 Function('debugger')，避免触发严格 CSP script-src 'self' 的 EvalError 导致页面白屏）
  try {
    window.addEventListener('keydown', e => {
      const key = (e.key || '').toUpperCase()
      const mod = e.ctrlKey || e.metaKey
      const blocked =
        key === 'F12' ||
        e.keyCode === 123 ||
        (mod && e.shiftKey && (key === 'I' || key === 'J' || key === 'C')) ||
        (mod && e.altKey && (key === 'I' || key === 'J' || key === 'C')) ||
        (mod && key === 'U')
      if (blocked) {
        e.preventDefault()
        e.stopPropagation()
        return false
      }
    }, { capture: true })
  } catch {}
}
