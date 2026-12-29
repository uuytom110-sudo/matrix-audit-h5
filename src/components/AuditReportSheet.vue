<script setup>
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { buildAuditReportModel, exportPaperElementAsHtml } from '../utils/reportHelper.js'
import { generatePdfAndImageBundle } from '../utils/pdfRenderer.js'

const props = defineProps({
  platform: Object,
  account: String,
  records: Array
})
defineEmits(['close'])

const paperEl = ref(null)
const exported = ref(null)
const busy = ref(false)
const shareSupported = ref(false)

const doc = computed(() =>
  buildAuditReportModel({
    platform: props.platform,
    account: props.account,
    records: props.records || []
  })
)

const metaItems = computed(() => {
  const d = doc.value
  return [
    ['所属平台', d.full, false],
    [d.accountLabel, d.account, true],
    ['风险综合评估', d.riskText, false, d.riskDot],
    ['核查回溯周期', d.periodText, true],
    ['报告签发时间', d.issuedAt, true],
    ['命中关联工单', d.countText, true]
  ]
})

function cleanupExport() {
  if (exported.value?.pdfUrl) URL.revokeObjectURL(exported.value.pdfUrl)
  exported.value = null
}

function handleExportPdf() {
  busy.value = true
  setTimeout(() => {
    try {
      cleanupExport()
      const bundle = generatePdfAndImageBundle(doc.value)
      exported.value = bundle
      try {
        const f = new File([bundle.pdfBlob], bundle.pdfFileName, { type: 'application/pdf' })
        shareSupported.value = Boolean(navigator.canShare && navigator.canShare({ files: [f] }))
      } catch {
        shareSupported.value = false
      }
    } finally {
      busy.value = false
    }
  }, 20)
}

async function handleSystemSharePdf() {
  if (!exported.value) return
  try {
    const f = new File([exported.value.pdfBlob], exported.value.pdfFileName, { type: 'application/pdf' })
    await navigator.share({ title: exported.value.pdfFileName, files: [f] })
  } catch {}
}

function handleDownloadHtml() {
  exportPaperElementAsHtml(paperEl.value, doc.value)
}

onMounted(() => {
  document.body.classList.add('report-open')
})
onBeforeUnmount(() => {
  cleanupExport()
  document.body.classList.remove('report-open')
})
</script>

<template>
  <div class="report-overlay fixed inset-0 z-[70] bg-slate-900/60 backdrop-blur-sm flex flex-col">
    <!-- 顶部操作栏 -->
    <header class="report-toolbar shrink-0 bg-white border-b border-slate-200 px-3 py-2.5 flex items-center justify-between gap-2">
      <button type="button" class="press px-2.5 py-1.5 rounded-lg text-xs font-semibold text-slate-700 bg-slate-100" @click="$emit('close')">
        ← 返回
      </button>
      <div class="flex items-center gap-1.5">
        <button type="button" class="press px-2.5 py-1.5 rounded-lg text-xs font-semibold border border-slate-300 text-slate-800 bg-white" @click="handleDownloadHtml">
          下载网页版
        </button>
        <button
          type="button"
          :disabled="busy"
          class="press px-3 py-1.5 rounded-lg text-xs font-semibold text-white bg-slate-900 disabled:opacity-60"
          @click="handleExportPdf"
        >
          {{ busy ? '正在生成...' : '导出 PDF / 长图' }}
        </button>
      </div>
    </header>

    <!-- 导出结果抽屉（兼容微信/手机浏览器/受限沙盒长按存图与系统文件分享） -->
    <div v-if="exported" class="fixed inset-0 z-[80] bg-slate-950/75 flex items-center justify-center p-3">
      <div class="w-full max-w-[430px] max-h-[90vh] bg-white rounded-2xl shadow-2xl flex flex-col overflow-hidden">
        <div class="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
          <div>
            <div class="text-sm font-bold text-slate-900">已生成正式 PDF 与高清长图</div>
            <div class="text-[11px] text-slate-500">若浏览器拦截自动下载，可点下方按钮或长按图片保存</div>
          </div>
          <button type="button" class="w-7 h-7 rounded-full bg-slate-100 text-slate-600 font-bold" @click="cleanupExport">×</button>
        </div>
        <div class="p-3 bg-slate-50 border-b border-slate-200 flex flex-wrap gap-2">
          <a
            :href="exported.pdfUrl"
            :download="exported.pdfFileName"
            class="flex-1 text-center py-2 px-3 rounded-xl bg-slate-900 text-white text-xs font-semibold no-underline"
          >
            下载 PDF 文件
          </a>
          <button
            v-if="shareSupported"
            type="button"
            class="flex-1 py-2 px-3 rounded-xl bg-emerald-600 text-white text-xs font-semibold"
            @click="handleSystemSharePdf"
          >
            发送/存到手机文件 (PDF)
          </button>
          <a
            :href="exported.pngUrl"
            :download="exported.pngFileName"
            class="flex-1 text-center py-2 px-3 rounded-xl border border-slate-300 bg-white text-slate-800 text-xs font-semibold no-underline"
          >
            下载高清长图
          </a>
        </div>
        <div class="flex-1 min-h-0 overflow-y-auto p-3 bg-slate-200/70 text-center">
          <p class="text-[11px] text-slate-600 mb-2 font-medium">手机端可直接长按下方报告单图片保存到相册：</p>
          <img :src="exported.pngUrl" alt="核查报告单高清长图" class="w-full h-auto rounded shadow-md border border-slate-300 bg-white" />
        </div>
      </div>
    </div>

    <!-- 可滚动/可长截图的正式核查档案纸 -->
    <div class="report-scroll flex-1 min-h-0 overflow-y-auto px-2.5 py-4 sm:py-6">
      <article ref="paperEl" class="report-paper relative mx-auto max-w-[440px] sm:max-w-[760px] bg-[#FCFCFA] border border-slate-300 shadow-2xl overflow-hidden text-[#0F172A]">
        <div
          class="pointer-events-none absolute inset-0 z-[1]"
          :style="{ backgroundImage: doc.watermarkUri, backgroundRepeat: 'repeat', backgroundSize: '250px 175px' }"
          aria-hidden="true"
        />

        <div class="relative z-[2] p-4 sm:p-8">
          <div class="flex flex-wrap items-center justify-between gap-1.5 text-[11px] text-slate-500 num pb-2.5">
            <div class="flex items-center gap-1.5">
              <span class="px-1.5 py-0.5 border border-slate-900 text-slate-900 text-[10px] font-bold tracking-wider">内部受控 · L2</span>
              <span>{{ doc.center }}</span>
            </div>
            <div class="num text-[11px] text-slate-600">
              档案号：<strong class="text-slate-950">{{ doc.serialNo }}</strong>
            </div>
          </div>

          <div class="border-t-2 border-slate-900 pt-[2px]">
            <div class="border-t border-slate-800/60" />
          </div>

          <header class="text-center py-4 sm:py-5">
            <div class="inline-flex items-center gap-1.5 text-[11px] font-bold tracking-widest" :style="{ color: doc.color }">
              <span class="w-2 h-2 rounded-full inline-block" :style="{ backgroundColor: doc.color }" />
              <span>{{ doc.en }}</span>
            </div>
            <h1 class="mt-1 text-[19px] sm:text-[23px] font-extrabold tracking-tight text-slate-950">
              账号安全投诉与风控记录核查报告单
            </h1>
            <p class="mt-1 text-[11px] text-slate-500">
              依据节点实时日志与客户端投诉回溯通道交叉核验生成（脱敏归档版）
            </p>
          </header>

          <section class="mb-4 sm:mb-5">
            <div class="flex items-center justify-between mb-2">
              <h2 class="text-xs font-extrabold text-slate-900 flex items-center gap-1.5">
                <span class="w-1 h-3.5 bg-slate-900 inline-block" />
                一、核查对象与任务概况
              </h2>
              <span class="text-[11px] text-slate-500 num">UTC+08:00</span>
            </div>
            <div class="border border-slate-300 bg-white text-xs grid grid-cols-2 sm:grid-cols-3">
              <div
                v-for="([lbl, val, isMono, col], mIdx) in metaItems"
                :key="lbl"
                class="p-2.5 border-b border-r border-slate-200"
                :class="mIdx % 3 === 2 ? 'col-span-2 sm:col-span-1' : ''"
              >
                <div class="text-[10.5px] text-slate-500">{{ lbl }}</div>
                <div
                  class="mt-0.5 font-semibold break-all flex items-center gap-1.5"
                  :class="isMono ? 'num text-slate-950' : 'text-slate-900'"
                  :style="col ? { color: col } : undefined"
                >
                  <span v-if="col" class="w-2 h-2 rounded-full shrink-0" :style="{ backgroundColor: col }" />
                  <span>{{ val }}</span>
                </div>
              </div>
            </div>
          </section>

          <section class="mb-4 sm:mb-5">
            <h2 class="text-xs font-extrabold text-slate-900 flex items-center gap-1.5 mb-2">
              <span class="w-1 h-3.5 bg-slate-900 inline-block" />
              二、风控巡检结论摘要
            </h2>
            <div class="border border-slate-300 bg-slate-50 px-3 py-2.5 text-xs leading-relaxed text-slate-700">
              {{ doc.summary }}
            </div>
          </section>

          <section class="mb-5">
            <div class="flex items-center justify-between mb-2">
              <h2 class="text-xs font-extrabold text-slate-900 flex items-center gap-1.5">
                <span class="w-1 h-3.5 bg-slate-900 inline-block" />
                三、关联投诉与风控工单明细
              </h2>
              <span class="text-[11px] text-slate-500">按时间倒序</span>
            </div>

            <div v-if="!doc.count" class="border border-emerald-200 bg-emerald-50/70 px-4 py-6 text-center text-xs text-emerald-800">
              <div class="font-bold">✓ 当前核查周期内未命中任何有效投诉或违规关联工单</div>
              <div class="mt-1 text-[11px] text-emerald-700/85">各边缘巡检节点回传状态一致，账号合规信誉指标正常。</div>
            </div>

            <div v-else class="space-y-2.5">
              <div v-for="(r, idx) in doc.records" :key="r.id || r.recordNo" class="border border-slate-300 bg-white">
                <div class="flex flex-wrap items-center justify-between gap-1.5 px-3 py-2 bg-slate-100 border-b border-slate-200 text-[11px]">
                  <div class="flex items-center gap-1.5 num">
                    <span class="px-1.5 py-0.5 text-[10px] font-bold text-white rounded-sm" :style="{ backgroundColor: doc.color }">
                      #{{ String(idx + 1).padStart(2, '0') }}
                    </span>
                    <strong class="text-slate-900">{{ r.recordNo }}</strong>
                  </div>
                  <div class="flex items-center gap-1.5 num">
                    <span class="text-slate-600">{{ r.time }}</span>
                    <span class="px-1.5 py-0.5 border border-emerald-300 bg-emerald-50 text-emerald-800 text-[10px] font-semibold rounded-sm">
                      {{ r.status }}
                    </span>
                  </div>
                </div>

                <div class="grid grid-cols-2 sm:grid-cols-4 border-b border-slate-200 text-[11.5px]">
                  <div
                    v-for="[sl, sv, sm] in [['投诉发起方 (脱敏)', r.reporter, true], ['投诉工单类型', r.type, false], ['采集监控节点', r.node, false], ['上报来源通道', r.channel, false]]"
                    :key="sl"
                    class="p-2 border-r border-b sm:border-b-0 border-slate-200"
                  >
                    <div class="text-[10.5px] text-slate-500">{{ sl }}</div>
                    <div class="mt-0.5 font-semibold text-slate-900 break-all" :class="sm ? 'num' : ''">{{ sv }}</div>
                  </div>
                </div>

                <div class="px-3 py-2 text-xs leading-relaxed bg-stone-50/70 text-slate-800">
                  <strong class="text-slate-600">违规判定：</strong>{{ r.reason }}<strong class="text-slate-600">【条款】</strong>{{ r.rule }}<strong class="text-slate-600">【处置】</strong>{{ r.action }}
                </div>
              </div>
            </div>
          </section>

          <footer class="pt-3.5 border-t border-slate-300 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
            <div class="space-y-1.5 text-[11px] text-slate-500 leading-relaxed flex-1 min-w-0">
              <div class="bg-slate-100 border border-slate-200 px-2.5 py-1.5 num text-[10.5px] text-slate-700 break-all">
                SHA-256 校验摘要：{{ doc.digestHex }}
              </div>
              <p>1. 隐私合规声明：依据个人信息与数据安全保护规范，发起投诉方账号标识均已执行不可逆高强度掩码脱敏处理（8–10 位星号遮挡）。</p>
              <p>2. 档案效力说明：本核查单由授权监控节点只读快照自动签发，仅供账号持有人开展合规自查与异常行为复盘，涂改流水号后摘要即刻失效。</p>
            </div>

            <div class="shrink-0 self-end sm:self-center">
              <svg width="118" height="118" viewBox="0 0 140 140" class="select-none" style="transform: rotate(-8deg);" aria-label="电子核验专用章">
                <defs>
                  <path id="sealTopArc" d="M 21,70 A 49,49 0 1,1 119,70" />
                  <path id="sealBotArc" d="M 116,74 A 46,46 0 0,1 24,74" />
                </defs>
                <circle cx="70" cy="70" r="64" fill="none" stroke="#b91c1c" stroke-width="3.2" stroke-opacity="0.82" />
                <circle cx="70" cy="70" r="59" fill="none" stroke="#b91c1c" stroke-width="1" stroke-opacity="0.72" />
                <text fill="#b91c1c" fill-opacity="0.86" font-size="11.5" font-weight="700" letter-spacing="1.5">
                  <textPath href="#sealTopArc" startOffset="50%" text-anchor="middle">{{ doc.seal }}</textPath>
                </text>
                <polygon points="70,46 74.5,56.5 86,57.5 77,65 79.8,76 70,70 60.2,76 63,65 54,57.5 65.5,56.5" fill="#b91c1c" fill-opacity="0.82" />
                <rect x="30" y="81" width="80" height="16" rx="2" fill="none" stroke="#b91c1c" stroke-width="1.2" stroke-opacity="0.8" />
                <text x="70" y="92.5" text-anchor="middle" fill="#b91c1c" fill-opacity="0.88" font-size="10.5" font-weight="700" letter-spacing="1">
                  数据核验专用章
                </text>
                <text x="70" y="109" text-anchor="middle" fill="#b91c1c" fill-opacity="0.8" font-size="9.5" font-family="monospace" font-weight="600">
                  {{ doc.sealDate }}
                </text>
                <text fill="#b91c1c" fill-opacity="0.75" font-size="8.5" font-family="monospace" letter-spacing="1">
                  <textPath href="#sealBotArc" startOffset="50%" text-anchor="middle">VERIFIED ARCHIVE</textPath>
                </text>
              </svg>
            </div>
          </footer>
        </div>
      </article>
    </div>
  </div>
</template>
