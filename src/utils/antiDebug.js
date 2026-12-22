// 原生 API 早期快照锁定 + 生产环境反调试/反 Hook 防护
// 在模块加载第一时间保存原生 fetch / WebCrypto / JSON 引用，防止运行期控制台或注入脚本 Hook 窃取加密前明文
const g = typeof globalThis !== 'undefined' ? globalThis : window

export const nativeFetch = typeof g.fetch === 'function' ? g.fetch.bind(g) : null
export const nativeCrypto = g.crypto || null
export const nativeSubtle = g.crypto?.subtle || null
export const nativeJsonStringify = JSON.stringify
export const nativeJsonParse = JSON.parse
const fnToString = Function.prototype.toString

function isNativeFn(fn) {
  if (typeof fn !== 'function') return true
  try {
    return fnToString.call(fn).includes('[native code]')
  } catch {
    return false
  }
}

export function isRuntimeHooked() {
  if (typeof window === 'undefined') return false
  try {
    if (!isNativeFn(window.fetch) || !isNativeFn(window.XMLHttpRequest?.prototype?.open)) return true
    if (window.crypto?.subtle) {
      if (!isNativeFn(window.crypto.subtle.encrypt) || !isNativeFn(window.crypto.subtle.decrypt) || !isNativeFn(window.crypto.subtle.sign)) {
        return true
      }
    }
    if (!isNativeFn(JSON.stringify) || !isNativeFn(JSON.parse)) return true
  } catch {
    return true
  }
  return false
}

export function initAntiDebug() {
  if (!import.meta.env.PROD || typeof window === 'undefined') return

  let triggered = false

  function destroyPage() {
    if (triggered) return
    triggered = true
    try {
      if (document.documentElement) {
        document.documentElement.innerHTML = ''
      }
    } catch {}
    try {
      window.location.replace('about:blank')
    } catch {
      window.location.href = 'about:blank'
    }
  }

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

  // 2. 禁用右键菜单与拖拽查看源码
  window.addEventListener('contextmenu', e => {
    e.preventDefault()
    return false
  }, { capture: true })

  // 3. 拦截 F12、Ctrl+Shift+I/J/C、Ctrl+U 及 macOS 对应快捷键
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

  // 4. 检测原生网络/加密 API 被恶意 Hook + debugger 断点暂停耗时检测
  // （已移除低阈值 outerWidth - innerWidth 窗口差检测，避免误伤开启侧边栏的正常桌面浏览器用户）
  const dbgFn = Function('deb' + 'ugger')

  function detectTamperOrDebugger() {
    if (triggered) return
    if (isRuntimeHooked()) {
      return destroyPage()
    }
    const t0 = performance.now()
    try {
      dbgFn()
    } catch {}
    if (performance.now() - t0 > 150) {
      destroyPage()
    }
  }

  const timer = window.setInterval(detectTamperOrDebugger, 1500)
  window.addEventListener('beforeunload', () => window.clearInterval(timer))
}
