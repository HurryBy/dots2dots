<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { appendTraffic, formatRate, safeRate, trafficScale, type TrafficSample } from '../traffic'
const props = defineProps<{ upload: number; download: number; connected: boolean; uptime: number }>()
const samples = ref<TrafficSample[]>(appendTraffic([], Date.now(), 0, 0))
const hovered = ref<number | null>(null)
let receivedAt = 0
let timer: ReturnType<typeof setInterval> | undefined
watch(() => [props.upload, props.download, props.uptime, props.connected], () => { receivedAt = Date.now() }, { immediate: true })
function sample() {
  const fresh = props.connected && Date.now() - receivedAt < 2500
  samples.value = appendTraffic(samples.value, Date.now(), fresh ? props.upload : 0, fresh ? props.download : 0)
}
onMounted(() => { sample(); timer = setInterval(sample, 1000) })
onUnmounted(() => { if (timer) clearInterval(timer) })
watch(() => props.connected, () => sample())
const ceiling = computed(() => trafficScale(samples.value))
const latest = computed(() => samples.value[samples.value.length - 1]!)
const inspected = computed(() => samples.value[hovered.value ?? samples.value.length - 1] ?? latest.value)
const x = (index: number) => 12 + index * 576 / 59
const y = (value: number) => 146 - safeRate(value) / ceiling.value * 122
function line(kind: 'upload' | 'download') { return samples.value.map((point, index) => `${index ? 'L' : 'M'}${x(index).toFixed(1)},${y(point[kind]).toFixed(1)}`).join(' ') }
const uploadLine = computed(() => line('upload'))
const downloadLine = computed(() => line('download'))
function inspect(event: PointerEvent) {
  const bounds = (event.currentTarget as SVGElement).getBoundingClientRect()
  const position = ((event.clientX - bounds.left) / bounds.width * 600 - 12) / 576
  hovered.value = Math.max(0, Math.min(59, Math.round(position * 59)))
}
</script>
<template>
  <section class="traffic-chart" aria-label="实时上传与下载流量">
    <div class="traffic-chart-heading"><div><h3>实时流量</h3><p>最近 60 秒 · 每秒更新</p></div><div class="traffic-legend"><span class="traffic-upload"><i></i>上传 <strong>{{ formatRate(latest.upload) }}</strong></span><span class="traffic-download"><i></i>下载 <strong>{{ formatRate(latest.download) }}</strong></span></div></div>
    <div class="traffic-plot"><span class="traffic-scale">{{ formatRate(ceiling) }}</span>
      <svg viewBox="0 0 600 166" preserveAspectRatio="none" role="img" :aria-label="`最近60秒流量曲线，上传${formatRate(latest.upload)}，下载${formatRate(latest.download)}`" @pointermove="inspect" @pointerleave="hovered = null" @pointerdown="inspect">
        <g class="traffic-grid"><path v-for="height in [24, 65, 105, 146]" :key="height" :d="`M12 ${height} H588`"/><path v-for="left in [12, 156, 300, 444, 588]" :key="left" :d="`M${left} 24 V146`"/></g>
        <path :d="`${downloadLine} L588,146 L12,146 Z`" class="traffic-download-area"/><path :d="`${uploadLine} L588,146 L12,146 Z`" class="traffic-upload-area"/>
        <path :d="downloadLine" class="traffic-download-line" vector-effect="non-scaling-stroke"/><path :d="uploadLine" class="traffic-upload-line" vector-effect="non-scaling-stroke"/>
        <g v-if="hovered !== null"><path :d="`M${x(hovered)} 24 V146`" class="traffic-crosshair"/><circle :cx="x(hovered)" :cy="y(inspected.upload)" r="3" fill="#386df0"/><circle :cx="x(hovered)" :cy="y(inspected.download)" r="3" fill="#13897b"/></g>
      </svg><span v-if="!connected && hovered === null" class="traffic-offline">未连接 · 等待流量</span>
    </div>
    <div class="traffic-chart-axis"><span>60 秒前</span><span v-if="hovered !== null" class="traffic-inspection">上传 {{ formatRate(inspected.upload) }} · 下载 {{ formatRate(inspected.download) }}</span><span v-else>30 秒前</span><span>现在</span></div>
  </section>
</template>
<style scoped>
.traffic-chart{margin:0 24px 22px;padding:20px 0 0;border-top:1px solid #edf0f5}.traffic-chart-heading{display:flex;align-items:center;justify-content:space-between;gap:16px}.traffic-chart h3{font-size:12px;font-weight:600;color:#52617a}.traffic-chart p{font-size:10px;color:#97a3b6;margin-top:5px}.traffic-legend{display:flex;gap:16px;font-size:10px}.traffic-legend span{display:flex;align-items:center;gap:5px;color:#8290a6}.traffic-legend i{height:2px;width:12px;background:#386df0;display:inline-block}.traffic-download i{background:#13897b}.traffic-legend strong{font:11px 'Cascadia Code',Consolas,monospace;color:#52617a;min-width:63px}.traffic-plot{position:relative;margin-top:12px;height:152px}.traffic-plot svg{width:100%;height:100%;display:block;touch-action:pan-y}.traffic-scale{position:absolute;left:0;top:0;font:9px Consolas,monospace;color:#96a4b7;pointer-events:none}.traffic-grid path{stroke:#e8edf5;stroke-width:1;stroke-dasharray:3 5;fill:none;vector-effect:non-scaling-stroke}.traffic-upload-area{fill:#386df0;opacity:.06}.traffic-download-area{fill:#13897b;opacity:.08}.traffic-upload-line{fill:none;stroke:#386df0;stroke-width:1.8;stroke-linejoin:round}.traffic-download-line{fill:none;stroke:#13897b;stroke-width:1.8;stroke-linejoin:round;stroke-dasharray:5 2}.traffic-crosshair{stroke:#a8b5c8;stroke-width:1;stroke-dasharray:3 3;vector-effect:non-scaling-stroke}.traffic-chart-axis{display:flex;justify-content:space-between;color:#a0aabd;font-size:9px}.traffic-inspection{font-family:Consolas,'Microsoft YaHei',monospace;color:#687d9b}.traffic-offline{position:absolute;inset:48px 0 auto;text-align:center;font-size:11px;color:#a6b1c2;pointer-events:none}@media(max-width:950px){.traffic-chart-heading{align-items:flex-start;flex-direction:column;gap:12px}.traffic-legend{width:100%;justify-content:space-between}.traffic-chart{margin:0 18px 18px}.traffic-plot{height:135px}}@media(max-width:700px){.traffic-chart{margin:0 20px 20px}.traffic-chart-heading{flex-direction:row;flex-wrap:wrap}.traffic-legend{width:auto;flex-wrap:wrap;gap:10px}.traffic-inspection{font-size:8px}.traffic-plot{height:145px}}
</style>
