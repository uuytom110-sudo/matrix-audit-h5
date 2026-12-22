import { initAntiDebug } from './utils/antiDebug'
import { createApp } from 'vue'
import App from './App.vue'
import './style.css'

if (import.meta.env.PROD) {
  initAntiDebug()
}

createApp(App).mount('#app')
