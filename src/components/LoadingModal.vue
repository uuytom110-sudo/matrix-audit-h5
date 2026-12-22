<script setup>
defineProps({ step: Number, error: String })
defineEmits(['close'])
const steps = [
  '1. 正在验证卡密',
  '2. 校验账号格式',
  '3. 连接监控中心',
  '4. 检索账号档案',
  '5. 同步历史举报',
  '6. 校验来源通道',
  '7. 匹配记录编号',
  '8. 整理脱敏数据',
  '9. 返回查询结果'
]
</script>
<template>
  <div class="mask" role="dialog" aria-modal="true">
    <div class="sheet overflow-y-auto p-6">
      <p class="text-sm text-[#475569]">{{ error ? '查询未完成' : '正在查询' }}</p>
      <p class="num mt-1 text-[56px] leading-none font-semibold tracking-tight">{{ Math.round(step / 9 * 100) }}<span class="text-xl text-[#94A3B8]">%</span></p>
      <div class="mt-4 h-1.5 rounded-full bg-slate-100 overflow-hidden">
        <div class="sheen h-full rounded-full bg-brand transition-all duration-500 ease-[cubic-bezier(.16,1,.3,1)]" :style="{ width: step / 9 * 100 + '%' }" />
      </div>
      <p v-if="error" role="alert" class="my-6 text-sm text-[#4B5563]">{{ error }}</p>
      <ol v-else class="mt-5 text-sm">
        <li v-for="(s, i) in steps" :key="s" class="relative flex items-center gap-3 h-8 transition-colors duration-500"
          :class="i < step ? 'text-[#0F172A]' : i === step ? 'font-semibold text-[#0F172A]' : 'text-[#94A3B8]'">
          <span class="relative w-5 h-5 rounded-full flex items-center justify-center text-[11px] num" :class="[i < step && 'bg-brand text-white', i === step && 'halo']">
            <svg v-if="i < step" class="w-3 h-3" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path class="check" d="M2 6.5l2.5 2.5L10 3.5" /></svg>
            <span v-else-if="i === step" class="spin !w-5 !h-5 text-brand" />
            <template v-else>{{ i + 1 }}</template>
          </span>
          {{ s }}
          <i v-if="i < 8" class="absolute left-[9.5px] top-[26px] w-px h-3 transition-colors duration-500" :class="i < step ? 'bg-brand' : 'bg-slate-200'" />
        </li>
      </ol>
      <button class="press mt-4 w-full h-11 rounded-xl bg-slate-100 text-sm" @click="$emit('close')">{{ error ? '返回修改' : '取消查询' }}</button>
    </div>
  </div>
</template>
