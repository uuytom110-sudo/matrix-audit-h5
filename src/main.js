import { initAntiDebug } from './utils/antiDebug.js'
import { createApp } from 'vue'
import App from './App.vue'
import './style.css'

createApp(App).mount('#app')

if (import.meta.env.PROD) {
  try {
    initAntiDebug()
  } catch {}
}
