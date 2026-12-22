import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import obfuscatorPlugin from 'vite-plugin-javascript-obfuscator'

export default defineConfig(({ mode }) => {
  const isProd = mode === 'production'

  const plugins = [vue()]
  if (isProd) {
    plugins.push(
      obfuscatorPlugin({
        include: ['src/**/*.js', 'src/**/*.ts', 'src/**/*.vue'],
        exclude: [/node_modules/],
        apply: 'build',
        options: {
          compact: true,
          controlFlowFlattening: true,
          controlFlowFlatteningThreshold: 0.35,
          deadCodeInjection: false,
          debugProtection: false,
          identifierNamesGenerator: 'hexadecimal',
          renameGlobals: false,
          rotateStringArray: true,
          selfDefending: false,
          stringArray: true,
          stringArrayEncoding: ['base64'],
          stringArrayThreshold: 0.75,
          unicodeEscapeSequence: false
        }
      })
    )
  }

  return {
    plugins,
    esbuild: isProd ? { drop: ['console', 'debugger'] } : {},
    build: {
      sourcemap: isProd ? false : true,
      target: 'es2020'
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
