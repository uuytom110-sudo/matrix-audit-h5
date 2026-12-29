<script setup>
import { ref, computed, watch, nextTick, onMounted, onBeforeUnmount } from 'vue'
import AuditReportSheet from './AuditReportSheet.vue'

const props = defineProps({ platform: Object, account: String, records: Array })
defineEmits(['close'])
const list = ref([])
const showReport = ref(false)
const total = computed(() => props.records?.length || 0)
const done = computed(() => list.value.length === total.value)
const status = computed(() => done.value ? '查询完成' : list.value.length ? `查询中 ${list.value.length}/${total.value}` : '准备查询')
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
  if (!total.value) return
  const intervalMs = total.value >= 8 ? 750 : total.value >= 5 ? 1050 : 1300
  timer = setInterval(() => {
    const nextIdx = total.value - 1 - list.value.length
    if (nextIdx >= 0) list.value.unshift(props.records[nextIdx])
    if (done.value) clearInterval(timer)
  }, intervalMs)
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
            <p class="num mt-0.5 text-xs text-[#64748B]">当前查询账号: {{ account }}<span v-if="done"> · 共 {{ total }} 条记录</span></p>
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
        <div v-if="!total" class="card my-6 px-6 py-12 text-center">
          <div class="mx-auto mb-3 w-12 h-12 rounded-2xl bg-emerald-50 text-emerald-600 flex items-center justify-center text-xl font-bold">✓</div>
          <p class="font-semibold text-[#0F172A]">近期未检测到有效举报记录</p>
          <p class="mt-1.5 text-xs text-[#64748B] leading-relaxed">该账号在当前监控周期内状态平稳，暂未匹配到关联投诉工单</p>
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
      <footer class="bg-white p-3 flex gap-2.5">
        <button
          v-if="done || !total"
          type="button"
          class="press flex-1 h-11 rounded-xl border border-slate-300 bg-white text-slate-900 text-sm font-semibold"
          @click="showReport = true"
        >
          生成核查报告单
        </button>
        <button
          type="button"
          class="press h-11 rounded-xl bg-brand text-white text-sm font-medium"
          :class="done || !total ? 'flex-1' : 'w-full'"
          @click="$emit('close')"
        >
          {{ done || !total ? '完成' : '停止并关闭' }}
        </button>
      </footer>
    </div>

    <AuditReportSheet
      v-if="showReport"
      :platform="platform"
      :account="account"
      :records="records"
      @close="showReport = false"
    />
  </div>
</template>
