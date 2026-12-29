<script setup>
import { rules, checkAccount } from '../rules'
import { reactive, ref, computed, watch } from 'vue'
const props = defineProps({ platform: Object, busy: Boolean })
const emit = defineEmits(['submit'])
const form = reactive({ authCode: '', account: '' })
const tip = reactive({ text: '', field: '' })
const show = ref(false), codeInput = ref(), accountInput = ref()
watch(() => form.authCode + '|' + form.account, () => { tip.text = ''; tip.field = '' })
const rule = computed(() => rules[props.platform.key])
const live = computed(() => checkAccount(props.platform.key, form.account))
function clear() { form.account = ''; accountInput.value.focus() }
watch(() => props.platform.key, () => { form.account = ''; tip.text = '' })
function submit() {
  const authCode = form.authCode.trim()
  let account = form.account.trim()
  const invalid = checkAccount(props.platform.key, account, true)
  tip.text = !authCode ? '请输入卡密' : invalid
  tip.field = !authCode ? 'code' : invalid ? 'account' : ''
  if (rule.value.lower) account = account.toLowerCase()
  if (!tip.field) return emit('submit', { authCode, account })
  ;(tip.field === 'code' ? codeInput : accountInput).value.focus()
}
</script>
<template>
  <section class="relative flex-1 flex flex-col px-5">
    <Transition name="rise" mode="out-in">
      <header :key="platform.key" class="pt-14 pb-10">
        <h1 class="text-[40px] leading-[1.15] font-bold tracking-tight">{{ platform.title }}</h1>
        <p class="mt-3 text-[15px] text-[#475569]">{{ platform.subtitle }}</p>
      </header>
    </Transition>
    <form class="flex-1 flex flex-col" novalidate @submit.prevent="submit" @keydown.enter.prevent="submit">
      <div class="card rounded-3xl p-4 space-y-4">
        <div>
          <label for="code" class="block mb-2 pl-1 text-[13px] text-[#475569]">卡密</label>
          <div class="box" :class="tip.field === 'code' && 'bad'">
            <input id="code" ref="codeInput" v-model="form.authCode" :type="show ? 'text' : 'password'" class="num" placeholder="请输入查询卡密" autocomplete="off" autocapitalize="off" spellcheck="false" enterkeyhint="next" @keydown.enter.stop.prevent="accountInput.focus()" />
            <button type="button" class="mini press" :aria-pressed="show" @click="show = !show">{{ show ? '隐藏' : '显示' }}</button>
          </div>
        </div>
        <div>
          <label for="account" class="block mb-2 pl-1 text-[13px] text-[#475569]">{{ platform.accountLabel }}</label>
          <div class="box" :class="(tip.field === 'account' || live) && 'bad'">
            <input id="account" ref="accountInput" v-model="form.account" class="num" :placeholder="platform.hint" :inputmode="platform.key === 'qq' ? 'numeric' : 'text'" autocomplete="off" autocapitalize="off" spellcheck="false" enterkeyhint="search" />
            <button v-show="form.account" type="button" class="mini press" aria-label="清除账号" @click="clear">✕</button>
          </div>
          <p class="mt-2 px-1 flex justify-between gap-3 text-xs" :class="live ? 'text-red-600' : 'text-[#475569]'" aria-live="polite">
            <span>{{ live || rule.text }}</span><span class="num shrink-0">{{ form.account.trim().length }}/{{ rule.max }}</span>
          </p>
        </div>
      </div>
      <p v-if="tip.text && !live" role="alert" class="mt-3 px-4 text-xs text-red-600">{{ tip.text }}</p>
      <div class="mt-auto pt-8">
        <button type="button" :disabled="busy" class="press w-full h-14 rounded-2xl bg-brand text-white font-semibold disabled:opacity-60" @click="submit">
          <Transition name="rise" mode="out-in">
            <span :key="String(busy)" class="flex items-center justify-center gap-2"><span v-if="busy" class="spin" />{{ busy ? '请等待完成' : '开始查询' }}</span>
          </Transition>
        </button>
      </div>
    </form>
    <footer class="pt-4 text-center text-[11px] text-[#94A3B8]" style="padding-bottom:calc(env(safe-area-inset-bottom) + 16px)">© 2026 账号状态监控查询服务 · 结果仅供参考，请以平台官方通知为准</footer>
  </section>
</template>
