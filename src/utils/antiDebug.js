// 生产环境运行时反调试防护（仅在 import.meta.env.PROD 下执行）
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

  // 1. 覆写 window.console 常用方法为空函数（避免被 esbuild drop console 误删）
  try {
    const noop = () => {}
    const con = window['con' + 'sole']
    if (con) {
      for (const m of ['log', 'warn', 'error', 'info', 'debug', 'table', 'trace', 'dir', 'clear']) {
        try {
          con[m] = noop
        } catch {}
      }
    }
  } catch {}

  // 2. 禁用右键菜单
  window.addEventListener('contextmenu', e => {
    e.preventDefault()
    return false
  }, { capture: true })

  // 3. 拦截 F12、Ctrl+Shift+I、Ctrl+Shift+J、Ctrl+U 及 macOS 对应快捷键
  window.addEventListener('keydown', e => {
    const key = (e.key || '').toUpperCase()
    const mod = e.ctrlKey || e.metaKey
    const blocked =
      key === 'F12' ||
      e.keyCode === 123 ||
      (mod && e.shiftKey && (key === 'I' || key === 'J')) ||
      (mod && e.altKey && (key === 'I' || key === 'J')) ||
      (mod && key === 'U')
    if (blocked) {
      e.preventDefault()
      e.stopPropagation()
      return false
    }
  }, { capture: true })

  // 4. 结合窗口尺寸差与 debugger 耗时检测开发者工具
  const isTouchDevice = 'ontouchstart' in window || navigator.maxTouchPoints > 0
  const dbgFn = Function('deb' + 'ugger')

  function detectDevTools() {
    if (triggered) return

    // 桌面端窗口外框与视口差值检测
    if (!isTouchDevice && window.outerWidth && window.innerWidth) {
      const widthDelta = window.outerWidth - window.innerWidth
      const heightDelta = window.outerHeight - window.innerHeight
      if (widthDelta > 160 || heightDelta > 160) {
        return destroyPage()
      }
    }

    // performance.now() 检测 debugger 暂停耗时
    const t0 = performance.now()
    try {
      dbgFn()
    } catch {}
    const elapsed = performance.now() - t0
    if (elapsed > 120) {
      destroyPage()
    }
  }

  const timer = window.setInterval(detectDevTools, 1200)
  window.addEventListener('resize', detectDevTools)
  window.addEventListener('beforeunload', () => window.clearInterval(timer))
}
