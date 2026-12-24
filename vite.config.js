import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import JavaScriptObfuscator from 'javascript-obfuscator'

// 聚合级安全块混淆插件：将全部加密通信、反调试快照与鉴权逻辑合并为单一安全 Chunk 后统一执行 1 次高强度 RC4 + 对象键加密混淆。
// 相比按单文件逐个注入 6 份重复 RC4 解密器（膨胀 ~60KB），体积直降 50%+ 且跨文件符号与自定义请求头名（如 X-Envelope-Id / X-PoW-Nonce）彻底隐匿！
function securityChunkObfuscator() {
  return {
    name: 'security-chunk-obfuscator',
    apply: 'build',
    renderChunk(code, chunk) {
      if (chunk.name !== 'sec') return null
      const res = JavaScriptObfuscator.obfuscate(code, {
        compact: true,
        controlFlowFlattening: true,
        controlFlowFlatteningThreshold: 0.35,
        deadCodeInjection: false,
        debugProtection: false,
        identifierNamesGenerator: 'hexadecimal',
        numbersToExpressions: false,
        renameGlobals: false,
        rotateStringArray: true,
        selfDefending: false,
        shuffleStringArray: true,
        simplify: true,
        splitStrings: true,
        splitStringsChunkLength: 8,
        stringArray: true,
        stringArrayCallsTransform: true,
        stringArrayCallsTransformThreshold: 0.75,
        stringArrayEncoding: ['rc4'],
        stringArrayWrappersCount: 1,
        stringArrayWrappersChainedCalls: true,
        stringArrayWrappersType: 'function',
        stringArrayThreshold: 0.9,
        transformObjectKeys: true,
        unicodeEscapeSequence: false
      })
      return { code: res.getObfuscatedCode(), map: null }
    }
  }
}

export default defineConfig(({ mode }) => {
  const isProd = mode === 'production'

  const plugins = [vue()]
  if (isProd) {
    plugins.push(securityChunkObfuscator())
  }

  return {
    plugins,
    esbuild: isProd ? { drop: ['console', 'debugger'], legalComments: 'none' } : {},
    build: {
      sourcemap: isProd ? false : true,
      target: 'es2020',
      rollupOptions: isProd
        ? {
            output: {
              manualChunks(id) {
                if (
                  /\/src\/api\/.*\.js$/.test(id) ||
                  /\/src\/utils\/antiDebug\.js$/.test(id) ||
                  /\/defense-template\/client\/.*\.js$/.test(id)
                ) {
                  return 'sec'
                }
              }
            }
          }
        : undefined
    },
    server: {
      allowedHosts: ['.trycloudflare.com'],
      proxy: {
        '/api': 'http://127.0.0.1:8787',
        '/admin': 'http://127.0.0.1:8787'
      }
    }
  }
})
