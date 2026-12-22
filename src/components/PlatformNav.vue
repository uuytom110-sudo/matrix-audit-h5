<script setup>
import { ref, watch, onMounted, onBeforeUnmount, nextTick } from 'vue'
import { platforms } from '../platforms'
const props = defineProps({ modelValue: String })
defineEmits(['update:modelValue'])
const track = ref(), pill = ref({ width: '0px' })
function measure() {
  const el = track.value?.querySelector('[aria-pressed="true"]')
  if (el) pill.value = { width: el.offsetWidth + 'px', transform: `translateX(${el.offsetLeft}px)` }
}
let observer
watch(() => props.modelValue, () => nextTick(measure))
onMounted(() => { observer = new ResizeObserver(measure); observer.observe(track.value) })
onBeforeUnmount(() => observer.disconnect())
</script>
<template>
  <nav class="sticky top-0 z-10 px-3.5 pb-2 backdrop-blur-xl bg-[#F6F7F9]/60" style="padding-top:calc(env(safe-area-inset-top) + 10px)">
    <div ref="track" class="relative flex p-1 rounded-2xl bg-white/40 border border-white/70 shadow-sm">
      <span class="absolute left-0 inset-y-1 rounded-xl transition-all duration-500 ease-[cubic-bezier(.16,1,.3,1)]" :style="pill">
        <span :key="modelValue" class="lens" />
        <i class="absolute bottom-[3px] left-1/2 -ml-2 w-4 h-0.5 rounded-full bg-brand transition-colors duration-500" />
      </span>
      <button v-for="p in platforms" :key="p.key" type="button" :aria-pressed="p.key === modelValue"
        class="press relative flex-1 min-w-0 h-10 px-1 flex items-center justify-center gap-1 whitespace-nowrap text-[12.5px] sm:text-[13px]"
        :class="p.key === modelValue ? 'font-semibold' : 'text-[#475569]'" @click="$emit('update:modelValue', p.key)">
        <svg class="w-3.5 h-3.5 sm:w-4 sm:h-4 shrink-0 transition-colors duration-500" :class="p.key === modelValue && 'text-brand'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><path :d="p.icon" /></svg>{{ p.name }}
      </button>
    </div>
  </nav>
</template>
