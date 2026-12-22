<script setup>
import { ref, computed, watch, nextTick, onMounted, onBeforeUnmount } from 'vue'
const props = defineProps({ platform: Object, account: String, records: Array })
defineEmits(['close'])
const list = ref([])
const total = props.records.length
const done = computed(() => list.value.length === total)
const status = computed(() => done.value ? '查询完成' : list.value.length ? `查询中 ${list.value.length}/${total}` : '准备查询')
const fields = [
  ['被举报账号', 'account'],
  ['举报人', 'reporter'],
  ['举报类型', 'type'],
  ['举报原因', 'reason'],
  ['监控节点', 'node'],
  ['来源通道', 'channel'],
  ['记录编号', 'recordNo']
]
const label = ref(), width = ref('auto')
const fit = () => nextTick(() => {
  if (label.value) width.value = label.value.offsetWidth + 20 + 'px'
})
watch(status, fit)
onMounted(fit)
let timer
onMounted(() => {
  if (!total) return
  timer = setInterval(() => {
    list.value.unshift(props.records[list.value.length])
    if (done.value) clearInterval(timer)
  }, 1500)
})
onBeforeUnmount(() => clearInterval(timer))

function tagClass(s) {
  if (s === '记录匹配成功') return 'bg-emerald-50 text-emerald-700 border-emerald-200/70'
  if (s === '历史记录已同步') return 'bg-sky-50 text-sky-700 border-sky-200/70'
  return 'bg-amber-50 text-amber-700 border-amber-200/70'
}
</script>
<template>
  <div class="mask" role="dialog" aria-modal="true">
    <div class="sheet h-[92vh] flex flex-col overflow-hidden !bg-[#F6F7F9]">
      <header class="bg-white p-5 pb-4 border-b border-slate-900/[.06]">
        <div class="flex items-start justify-between gap-2">
          <div>
            <h2 class="text-2xl font-bold tracking-tight">有谁举报了我</h2>
            <p class="num mt-0.5 text-xs text-[#64748B]">当前查询账号: {{ account }}</p>
          </div>
          <button aria-label="关闭" class="press w-8 h-8 text-xl text-[#94A3B8]" @click="$emit('close')">×</button>
        </div>
        <div class="mt-3 flex items-center justify-between gap-2 text-xs text-[#475569]">
          <span class="truncate font-medium text-emerald-700">{{ platform.name }}账号查询成功: {{ account }}</span>
          <span class="h-6 shrink-0 overflow-hidden rounded-full flex justify-center items-center transition-all duration-500 ease-[cubic-bezier(.16,1,.3,1)]"
            :class="done ? 'bg-emerald-50 text-emerald-700' : list.length ? 'bg-brand/10 text-brand' : 'bg-slate-100'" :style="{ width }">
            <span ref="label" class="num whitespace-nowrap" aria-live="polite">
              <template v-if="!done && list.length">查询中 <Transition name="rise" mode="out-in"><b :key="list.length" class="inline-block">{{ list.length }}</b></Transition>/{{ total }}</template>
              <template v-else>{{ status }}</template>
            </span>
          </span>
        </div>
      </header>
      <div class="flex-1 min-h-0 overflow-y-auto p-3">
        <div v-if="!total" class="py-14 text-center">
          <p class="font-medium">暂未匹配到举报记录</p>
          <p class="mt-1 text-sm text-[#94A3B8]">请核对账号，或切换平台后重新查询</p>
        </div>
        <template v-else>
          <div v-if="!done" class="card p-4 mb-3 animate-pulse space-y-3" aria-hidden="true">
            <div class="h-3 w-1/2 rounded bg-gray-100" /><div class="h-3 rounded bg-gray-100" /><div class="h-3 w-3/4 rounded bg-gray-100" />
          </div>
          <TransitionGroup name="list" tag="ul" class="space-y-3">
            <li v-for="r in list" :key="r.id" class="card relative overflow-hidden">
              <i class="absolute left-0 inset-y-4 w-[2.5px] rounded-r-full bg-accent" />
              <div class="flex justify-between items-center gap-2 px-5 pt-4 pb-3 border-b border-slate-900/[.05]">
                <time class="num text-xs font-medium text-[#475569]">{{ r.time }}</time>
                <span class="px-2.5 py-0.5 rounded-full text-[11px] font-medium border" :class="tagClass(r.status)">{{ r.status }}</span>
              </div>
              <dl class="px-5 py-2 text-[13px] divide-y divide-slate-900/[.05]">
                <div v-for="[fieldLabel, k] in fields" :key="k" class="flex justify-between gap-4 py-2">
                  <dt class="shrink-0 text-[#94A3B8]">{{ fieldLabel }}</dt>
                  <dd class="num text-right break-all text-[#0F172A]">{{ r[k] }}</dd>
                </div>
              </dl>
            </li>
          </TransitionGroup>
        </template>
      </div>
      <footer class="bg-white p-3"><button class="press w-full h-11 rounded-xl bg-brand text-white text-sm font-medium" @click="$emit('close')">{{ done || !total ? '完成' : '停止并关闭' }}</button></footer>
    </div>
  </div>
</template>
