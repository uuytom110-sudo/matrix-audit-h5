<script setup>
import { ref, computed, watchEffect, onBeforeUnmount } from 'vue'
import { platforms } from './platforms'
import { submitQuery } from './api/query'
import PlatformNav from './components/PlatformNav.vue'
import QueryForm from './components/QueryForm.vue'
import LoadingModal from './components/LoadingModal.vue'
import ResultModal from './components/ResultModal.vue'

const key = ref('wechat')
const platform = computed(() => platforms.find(p => p.key === key.value))
watchEffect(() => {
  const s = document.documentElement.style
  s.setProperty('--brand-rgb', platform.value.brand)
  s.setProperty('--accent-rgb', platform.value.accent)
  document.title = platform.value.title
})

const phase = ref('idle'), step = ref(0), error = ref(''), records = ref([]), lastAccount = ref('')
let timer, ctrl, data
const stop = () => clearInterval(timer)
function close() { stop(); ctrl?.abort(); ctrl = null; phase.value = 'idle' }
function finish() {
  if (step.value < 9 || !data) return
  stop(); records.value = data.records || []; phase.value = 'result'
}
async function start(form) {
  close()
  const current = ctrl = new AbortController()
  data = null; step.value = 0; error.value = ''; lastAccount.value = form.account; phase.value = 'loading'
  timer = setInterval(() => { if (step.value < 9) step.value++; finish() }, 450)
  try {
    const res = await submitQuery({ platform: key.value, ...form }, { signal: current.signal })
    if (current !== ctrl) return
    data = res; finish()
  } catch (e) {
    if (current !== ctrl) return
    stop(); error.value = e.message
  }
}
onBeforeUnmount(close)
</script>
<template>
  <main class="mx-auto relative max-w-[430px] min-h-[100dvh] flex flex-col bg-[#F6F7F9] sm:border-x sm:border-slate-900/[.06]">
    <div class="glow" aria-hidden="true" />
    <PlatformNav v-model="key" />
    <QueryForm :platform="platform" :busy="phase === 'loading' && !error" @submit="start" />
  </main>
  <Teleport to="body">
    <Transition name="pop">
      <LoadingModal v-if="phase === 'loading'" :step="step" :error="error" @close="close" />
    </Transition>
    <Transition name="pop">
      <ResultModal v-if="phase === 'result'" :platform="platform" :account="lastAccount" :records="records" @close="close" />
    </Transition>
  </Teleport>
</template>
