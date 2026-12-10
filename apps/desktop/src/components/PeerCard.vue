<script setup lang="ts">
import { computed, ref } from 'vue'
import { formatRtt, formatSpeedBps, transportMeta, type PeerNode } from '../types'
import Icon from './Icon.vue'

const props = defineProps<{
  peer: PeerNode
  turbo?: boolean
  isMobile?: boolean
  layout?: 'grid' | 'list'
  index: number
}>()

const copied = ref(false)
const expanded = ref(false)

const meta = computed(() => transportMeta[props.peer.transport])

const showNegotiationStage = computed(() => {
  if (props.peer.isSelf) return false
  const isDirect =
    props.peer.transport === 'udp' ||
    props.peer.transport === 'quic' ||
    props.peer.transport === 'tcp'
  return Boolean(props.peer.negotiationLabel && (props.peer.negotiating || !isDirect))
})

const signalLevel = computed(() => {
  if (props.peer.isSelf) return 4
  if (props.peer.transport === 'negotiating') return 1
  const rtt = props.peer.rttMs ?? 999
  if (rtt < 20) return 4
  if (rtt < 40) return 3
  if (rtt < 70) return 2
  return 1
})

async function copyIp(e: MouseEvent) {
  e.stopPropagation()
  try {
    await navigator.clipboard?.writeText(props.peer.ip)
  } catch {
    // ignore clipboard fallback in preview
  }
  copied.value = true
  window.setTimeout(() => {
    copied.value = false
  }, 1200)
}
</script>

<template>
  <article
    class="peer-box"
    :class="[
      `tone-${meta.tone}`,
      {
        'is-self': props.peer.isSelf,
        'is-turbo': props.turbo,
        'is-mobile': props.isMobile,
        'is-list': props.layout === 'list',
        'is-expanded': expanded,
      },
    ]"
    :style="{ '--stagger': `${props.index * 45}ms` }"
    @click="expanded = !expanded"
  >
    <!-- LIST LAYOUT -->
    <template v-if="props.layout === 'list'">
      <div class="list-row">
        <div class="list-left">
          <div class="avatar list-avatar" :class="{ 'avatar-self': props.peer.isSelf }">
            <Icon :name="props.peer.platform" :size="16" />
            <span class="live-dot" :class="{ negotiating: props.peer.transport === 'negotiating' }"></span>
          </div>

          <div class="list-identity">
            <div class="name-line">
              <span class="peer-name">{{ props.peer.name }}</span>
              <span v-if="props.peer.isOwner" class="mini-tag owner">房主</span>
              <span v-if="props.peer.isSelf" class="mini-tag self">本机</span>
              <span v-else-if="props.peer.exitNode" class="mini-tag exit">出口</span>
            </div>
            <div v-if="showNegotiationStage" class="list-stage-hint">
              <span class="stage-dot"></span>
              <span>{{ props.peer.negotiationLabel }}</span>
            </div>
            <button v-if="props.isMobile" type="button" class="ip-chip" @click="copyIp">
              <code>{{ props.peer.ip }}</code>
              <Icon :name="copied ? 'check' : 'copy'" :size="11" class="copy-ico" :class="{ ok: copied }" />
            </button>
          </div>
        </div>

        <div class="list-right">
          <button v-if="!props.isMobile" type="button" class="ip-chip list-ip" @click="copyIp">
            <code>{{ props.peer.ip }}</code>
            <Icon :name="copied ? 'check' : 'copy'" :size="11" class="copy-ico" :class="{ ok: copied }" />
          </button>

          <div class="route-pill" :class="`tone-${meta.tone}`">
            <span v-if="props.peer.transport === 'negotiating'" class="probe-spin"></span>
            <span v-else class="route-dot"></span>
            <span>{{ props.isMobile ? meta.short : meta.label }}</span>
          </div>

          <div v-if="!props.isMobile" class="list-rates">
            <span class="rate-item"><Icon name="arrowUp" :size="11" class="up" /><code>{{ formatSpeedBps(props.peer.txBps) }}</code></span>
            <span class="rate-item"><Icon name="arrowDown" :size="11" class="down" /><code>{{ formatSpeedBps(props.peer.rxBps) }}</code></span>
          </div>

          <div class="list-rtt">
            <div v-if="!props.isMobile" class="signal-bars compact" :class="`lvl-${signalLevel}`" aria-hidden="true">
              <span v-for="bar in 4" :key="bar" :class="{ lit: bar <= signalLevel }"></span>
            </div>
            <span class="list-rtt-num">{{ formatRtt(props.peer.rttMs) }}</span>
            <span class="rtt-unit">ms</span>
          </div>
        </div>
      </div>

      <Transition name="extra">
        <div v-if="expanded" class="box-extra list-extra">
          <code>{{ props.peer.ipv6 || props.peer.ip }}</code>
          <span>{{ props.peer.connectionDetail ? `${props.peer.connectionDetail} · ` : '' }}±{{ (props.peer.jitterMs ?? 0).toFixed(1) }}ms · v{{ props.peer.version }}</span>
        </div>
      </Transition>
    </template>

    <!-- CARD (GRID) LAYOUT -->
    <template v-else>
      <!-- Top row: avatar + name + transport pill -->
      <div class="box-head">
        <div class="avatar" :class="{ 'avatar-self': props.peer.isSelf }">
          <Icon :name="props.peer.platform" :size="props.isMobile ? 16 : 18" />
          <span class="live-dot" :class="{ negotiating: props.peer.transport === 'negotiating' }"></span>
        </div>

        <div class="identity">
          <div class="name-line">
            <span class="peer-name">{{ props.peer.name }}</span>
            <span v-if="props.peer.isOwner" class="mini-tag owner">房主</span>
            <span v-if="props.peer.isSelf" class="mini-tag self">本机</span>
            <span v-else-if="props.peer.exitNode" class="mini-tag exit">出口</span>
          </div>

          <button type="button" class="ip-chip" @click="copyIp">
            <code>{{ props.peer.ip }}</code>
            <Icon :name="copied ? 'check' : 'copy'" :size="11" class="copy-ico" :class="{ ok: copied }" />
          </button>
        </div>

        <div class="route-pill" :class="`tone-${meta.tone}`">
          <span v-if="props.peer.transport === 'negotiating'" class="probe-spin"></span>
          <span v-else class="route-dot"></span>
          <span>{{ props.isMobile ? meta.short : meta.label }}</span>
        </div>
      </div>

      <!-- Center: Latency + Signal bars -->
      <div class="box-metric">
        <div class="rtt-block">
          <span class="rtt-num">{{ formatRtt(props.peer.rttMs) }}</span>
          <span class="rtt-unit">ms</span>
        </div>

        <div class="signal-bars" :class="`lvl-${signalLevel}`" aria-hidden="true">
          <span v-for="bar in 4" :key="bar" :class="{ lit: bar <= signalLevel }"></span>
        </div>
      </div>

      <!-- Negotiation stage bar when punching / negotiating -->
      <div v-if="showNegotiationStage" class="stage-banner">
        <div class="stage-row">
          <span class="stage-dot"></span>
          <span class="stage-text">{{ props.peer.negotiationLabel }}</span>
          <span v-if="props.peer.negotiationProgress && props.peer.negotiationProgress < 100" class="stage-pct">
            {{ props.peer.negotiationProgress }}%
          </span>
        </div>
        <div v-if="props.peer.negotiationProgress && props.peer.negotiationProgress < 100" class="stage-track">
          <div class="stage-fill" :style="{ width: `${props.peer.negotiationProgress}%` }"></div>
        </div>
      </div>

      <!-- Bottom: Throughput & jitter -->
      <div class="box-foot">
        <span class="rate-item">
          <Icon name="arrowUp" :size="11" class="up" />
          <code>{{ formatSpeedBps(props.peer.txBps) }}</code>
        </span>
        <span class="rate-item">
          <Icon name="arrowDown" :size="11" class="down" />
          <code>{{ formatSpeedBps(props.peer.rxBps) }}</code>
        </span>
        <span v-if="!props.isMobile" class="jitter-chip">
          <code>±{{ (props.peer.jitterMs ?? 0).toFixed(1) }}ms</code>
        </span>
      </div>

      <!-- Subtle expandable drawer for IPv6, detail & version -->
      <Transition name="extra">
        <div v-if="expanded" class="box-extra">
          <div class="extra-main">
            <code>{{ props.peer.ipv6 || props.peer.ip }}</code>
            <span>v{{ props.peer.version }}</span>
          </div>
          <div v-if="props.peer.connectionDetail" class="extra-detail">
            {{ props.peer.connectionDetail }}
          </div>
        </div>
      </Transition>
    </template>
  </article>
</template>

<style scoped>
.peer-box {
  position: relative;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 14px;
  padding: 16px 17px 14px;
  border-radius: 10px;
  background: #ffffff;
  border: 1px solid var(--border-subtle);
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
  cursor: pointer;
  user-select: none;
  animation: cardCascade 0.56s var(--ease-spring) var(--stagger) both;
  transition:
    transform 0.3s var(--ease-spring),
    box-shadow 0.3s var(--ease-silky),
    border-color 0.25s ease;
}

.peer-box.is-mobile {
  padding: 13px 14px 12px;
  border-radius: 10px;
  gap: 11px;
}

.peer-box:hover {
  transform: translateY(-3px);
  border-color: var(--border-strong);
  box-shadow: 0 12px 26px -14px rgba(15, 23, 42, 0.14);
}

.peer-box.is-self {
  background: #fbfcff;
  border-color: var(--brand-border);
}

.peer-box.is-turbo {
  border-color: rgba(56, 109, 240, 0.34);
  box-shadow: 0 8px 22px -12px rgba(56, 109, 240, 0.22);
}

.peer-box.is-list {
  padding: 11px 15px;
  border-radius: 8px;
  gap: 0;
}

.peer-box.is-list:hover {
  transform: translateY(-1px);
}

.peer-box.is-list.is-mobile {
  padding: 10px 12px;
  border-radius: 8px;
}

.list-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  min-width: 0;
}

.list-left {
  display: flex;
  align-items: center;
  gap: 11px;
  min-width: 0;
  flex: 1;
}

.list-avatar {
  width: 30px;
  height: 30px;
  border-radius: 6px;
}

.list-identity {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.list-right {
  display: flex;
  align-items: center;
  gap: 16px;
  flex-shrink: 0;
}

.is-mobile .list-right {
  gap: 10px;
}

.list-ip {
  min-width: 108px;
  justify-content: flex-end;
  color: var(--ink-secondary);
  font-size: 12px;
}

.list-rates {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 156px;
  justify-content: flex-end;
  font-size: 11px;
  color: var(--ink-secondary);
}

.list-rtt {
  display: flex;
  align-items: baseline;
  justify-content: flex-end;
  gap: 4px;
  min-width: 78px;
}

.is-mobile .list-rtt {
  min-width: 50px;
}

.list-rtt-num {
  font-family: var(--font-mono);
  font-size: 16px;
  font-weight: 700;
  color: var(--ink-primary);
  margin-left: 4px;
}

.signal-bars.compact {
  height: 14px;
  gap: 2.5px;
  align-self: center;
}

.signal-bars.compact span {
  width: 3px;
}

.signal-bars.compact span:nth-child(1) { height: 4px; }
.signal-bars.compact span:nth-child(2) { height: 7px; }
.signal-bars.compact span:nth-child(3) { height: 10px; }
.signal-bars.compact span:nth-child(4) { height: 14px; }

.list-extra {
  margin-top: 10px;
}

.box-head {
  position: relative;
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.avatar {
  position: relative;
  width: 34px;
  height: 34px;
  border-radius: 7px;
  display: grid;
  place-items: center;
  background: var(--bg-subtle);
  color: var(--ink-secondary);
  flex-shrink: 0;
}

.avatar.avatar-self {
  background: var(--brand);
  color: #ffffff;
}

.is-mobile .avatar {
  width: 30px;
  height: 30px;
  border-radius: 6px;
}

.live-dot {
  position: absolute;
  right: -2px;
  bottom: -2px;
  width: 10px;
  height: 10px;
  border-radius: 50%;
  background: #10b981;
  border: 2px solid #ffffff;
}

.live-dot.negotiating {
  background: #386df0;
  animation: pulseDot 1.4s ease-in-out infinite;
}

.identity {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.name-line {
  display: flex;
  align-items: center;
  gap: 5px;
  min-width: 0;
}

.peer-name {
  font-size: 13.5px;
  font-weight: 660;
  color: var(--ink-primary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.is-mobile .peer-name {
  font-size: 12.5px;
}

.mini-tag {
  font-size: 9.5px;
  font-weight: 650;
  padding: 1.5px 5px;
  border-radius: 4px;
  flex-shrink: 0;
}

.mini-tag.owner {
  background: rgba(245, 158, 11, 0.16);
  color: #b45309;
}

.mini-tag.self {
  background: rgba(56, 109, 240, 0.12);
  color: var(--brand);
}

.mini-tag.exit {
  background: rgba(13, 148, 136, 0.12);
  color: var(--tone-direct);
}

.ip-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  width: fit-content;
  padding: 1px 0;
  color: var(--ink-muted);
  font-size: 11px;
  transition: color 0.2s ease;
}

.ip-chip:hover {
  color: var(--brand);
}

.copy-ico {
  opacity: 0.55;
  transition: opacity 0.2s ease, color 0.2s ease;
}

.ip-chip:hover .copy-ico,
.copy-ico.ok {
  opacity: 1;
  color: var(--tone-direct);
}

.route-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 23px;
  padding: 0 7px;
  border-radius: 5px;
  font-size: 10.5px;
  font-weight: 620;
  flex-shrink: 0;
}

.route-pill.tone-direct {
  background: var(--tone-direct-bg);
  color: var(--tone-direct);
}

.route-pill.tone-relay {
  background: var(--tone-relay-bg);
  color: var(--tone-relay);
}

.route-pill.tone-probe {
  background: var(--tone-probe-bg);
  color: var(--tone-probe);
}

.route-dot {
  width: 5.5px;
  height: 5.5px;
  border-radius: 50%;
  background: currentColor;
}

.probe-spin {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  border: 1.6px solid rgba(56, 109, 240, 0.28);
  border-top-color: var(--brand);
  animation: spin 0.8s linear infinite;
}

.box-metric {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  min-height: 28px;
  padding: 2px 0;
}

.rtt-block {
  display: flex;
  align-items: baseline;
  gap: 4px;
}

.rtt-num {
  font-family: var(--font-mono);
  font-size: 28px;
  font-weight: 700;
  line-height: 1;
  letter-spacing: -0.04em;
  color: var(--ink-primary);
}

.is-mobile .rtt-num {
  font-size: 22px;
}

.rtt-unit {
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 600;
  color: var(--ink-muted);
}

.signal-bars {
  display: flex;
  align-items: flex-end;
  gap: 3px;
  height: 20px;
}

.signal-bars span {
  width: 4px;
  border-radius: 99px;
  background: rgba(138, 153, 181, 0.24);
  transition: background 0.3s ease, height 0.3s ease;
}

.signal-bars span:nth-child(1) { height: 6px; }
.signal-bars span:nth-child(2) { height: 10px; }
.signal-bars span:nth-child(3) { height: 15px; }
.signal-bars span:nth-child(4) { height: 20px; }

.signal-bars.lvl-4 span.lit,
.signal-bars.lvl-3 span.lit {
  background: var(--brand);
}

.signal-bars.lvl-2 span.lit {
  background: #d97706;
}

.signal-bars.lvl-1 span.lit {
  background: #94a3b8;
}

.box-foot {
  display: flex;
  align-items: center;
  gap: 10px;
  padding-top: 10px;
  border-top: 1px solid rgba(56, 109, 240, 0.08);
  font-size: 11px;
  color: var(--ink-secondary);
}

.is-mobile .box-foot {
  gap: 8px;
  padding-top: 8px;
  font-size: 10px;
}

.rate-item {
  display: inline-flex;
  align-items: center;
  gap: 3px;
}

.rate-item .up {
  color: #386df0;
}

.rate-item .down {
  color: #0d9488;
}

.jitter-chip {
  margin-left: auto;
  color: var(--ink-muted);
  font-size: 10.5px;
}

.box-extra {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding-top: 8px;
  border-top: 1px dashed rgba(56, 109, 240, 0.14);
  font-size: 10.5px;
  color: var(--ink-muted);
}

.extra-main {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.extra-detail {
  color: var(--ink-secondary);
  line-height: 1.4;
}

.stage-banner {
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding: 6px 9px;
  border-radius: 7px;
  background: var(--tone-probe-bg);
  border: 1px solid rgba(56, 109, 240, 0.14);
}

.stage-row {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  font-weight: 600;
  color: var(--brand);
  min-width: 0;
}

.stage-text {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  flex: 1;
}

.stage-pct {
  font-family: var(--font-mono);
  font-size: 10px;
  opacity: 0.8;
  flex-shrink: 0;
}

.stage-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--brand);
  flex-shrink: 0;
  animation: pulseDot 1.3s ease-in-out infinite;
}

.stage-track {
  height: 3px;
  border-radius: 99px;
  background: rgba(56, 109, 240, 0.16);
  overflow: hidden;
}

.stage-fill {
  height: 100%;
  border-radius: 99px;
  background: var(--brand);
  transition: width 0.35s var(--ease-silky);
}

.list-stage-hint {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 10.5px;
  font-weight: 600;
  color: var(--brand);
}

.extra-enter-active,
.extra-leave-active {
  transition: opacity 0.22s ease, transform 0.24s var(--ease-silky);
}

.extra-enter-from,
.extra-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}

@keyframes cardCascade {
  from {
    opacity: 0;
    transform: translateY(24px) scale(0.94);
  }
  to {
    opacity: 1;
    transform: translateY(0) scale(1);
  }
}

@keyframes spin {
  to {
    transform: rotate(360deg);
  }
}

@keyframes pulseDot {
  50% {
    opacity: 0.35;
    transform: scale(0.85);
  }
}
</style>
