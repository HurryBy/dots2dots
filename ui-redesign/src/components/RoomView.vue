<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { createInitialPeers, formatSpeed, type PeerNode } from '../data/mock'
import BrandLogo from './BrandLogo.vue'
import Icon from './Icon.vue'
import PeerCard from './PeerCard.vue'

const props = defineProps<{
  roomName: string
  nodeName: string
  platform: 'windows' | 'android'
  isMobile?: boolean
}>()

const emit = defineEmits<{
  leave: []
  openSettings: []
}>()

const turbo = ref(false)
const layout = ref<'grid' | 'list'>('grid')
const peers = ref<PeerNode[]>(createInitialPeers(props.nodeName, props.platform))

watch(
  () => [props.nodeName, props.platform] as const,
  ([name, plat]) => {
    const self = peers.value.find((p) => p.isSelf)
    if (self) {
      self.name = name || (plat === 'android' ? 'Pixel 9 Pro' : 'Kira-Workstation')
      self.platform = plat
    }
  }
)

watch(turbo, (enabled) => {
  peers.value.forEach((p) => {
    if (p.isSelf) return
    if (enabled) {
      if (p.rttMs !== null) p.rttMs = Math.max(4.2, +(p.rttMs * 0.76).toFixed(1))
      if (p.transport === 'negotiating') p.transport = 'quic'
      p.txKbps = Math.round(p.txKbps * 1.35)
      p.rxKbps = Math.round(p.rxKbps * 1.35)
    } else {
      if (p.rttMs !== null) p.rttMs = +(p.rttMs * 1.28).toFixed(1)
      p.txKbps = Math.max(120, Math.round(p.txKbps * 0.74))
      p.rxKbps = Math.max(120, Math.round(p.rxKbps * 0.74))
    }
  })
})

const totalTx = computed(() => peers.value.reduce((s, p) => s + p.txKbps, 0))
const totalRx = computed(() => peers.value.reduce((s, p) => s + p.rxKbps, 0))

let timer: number | undefined
onMounted(() => {
  timer = window.setInterval(() => {
    peers.value.forEach((p) => {
      if (p.isSelf) {
        p.rttMs = +(0.1 + Math.random() * 0.3).toFixed(1)
        p.jitterMs = +(0.1).toFixed(1)
      } else if (p.rttMs !== null) {
        const delta = (Math.random() - 0.5) * (turbo.value ? 1.4 : 2.6)
        p.rttMs = Math.max(3.8, +(p.rttMs + delta).toFixed(1))
        p.jitterMs = Math.max(0.3, +((p.jitterMs ?? 1.5) + (Math.random() - 0.5) * 0.5).toFixed(1))
      }
      p.txKbps = Math.max(60, Math.round(p.txKbps * (0.92 + Math.random() * 0.16)))
      p.rxKbps = Math.max(60, Math.round(p.rxKbps * (0.92 + Math.random() * 0.16)))
    })
  }, 1600)
})

onUnmounted(() => {
  window.clearInterval(timer)
})
</script>

<template>
  <div class="room-view" :class="{ 'is-mobile': props.isMobile, 'is-turbo': turbo }">
    <!-- Header: compact logo top-left + room name to its right -->
    <header class="room-header">
      <div class="room-brand">
        <BrandLogo :size="props.isMobile ? 30 : 34" :turbo="turbo" />
        <div class="room-title-wrap">
          <h1 class="room-name">{{ props.roomName }}</h1>
          <span class="room-count">
            <span class="count-dot"></span>
            {{ peers.length }}
          </span>
        </div>
      </div>

      <div class="room-header-right">
        <div class="view-toggle" role="group" aria-label="视图切换">
          <button
            type="button"
            class="view-btn"
            :class="{ active: layout === 'grid' }"
            aria-label="卡片视图"
            @click="layout = 'grid'"
          >
            <Icon name="grid" :size="15" />
          </button>
          <span class="view-sep"></span>
          <button
            type="button"
            class="view-btn"
            :class="{ active: layout === 'list' }"
            aria-label="列表视图"
            @click="layout = 'list'"
          >
            <Icon name="list" :size="15" />
          </button>
        </div>

        <div v-if="!props.isMobile" class="traffic-pill">
          <span><Icon name="arrowUp" :size="12" class="up" />{{ formatSpeed(totalTx) }}</span>
          <i class="sep"></i>
          <span><Icon name="arrowDown" :size="12" class="down" />{{ formatSpeed(totalRx) }}</span>
        </div>

        <button class="icon-btn" aria-label="设置" @click="emit('openSettings')">
          <Icon name="settings" :size="17" />
        </button>
      </div>
    </header>

    <!-- Center: User Boxes Grid / List -->
    <main class="peer-stage">
      <div class="peer-grid" :class="{ 'is-list': layout === 'list' }">
        <PeerCard
          v-for="(peer, idx) in peers"
          :key="`${layout}-${peer.id}`"
          :peer="peer"
          :turbo="turbo"
          :layout="layout"
          :is-mobile="props.isMobile"
          :index="idx"
        />
      </div>
    </main>

    <!-- Bottom-right floating action dock: Turbo Mode + Leave Room -->
    <div class="floating-dock">
      <button
        type="button"
        class="dock-btn turbo-btn"
        :class="{ active: turbo }"
        @click="turbo = !turbo"
      >
        <span class="turbo-ring"></span>
        <Icon name="bolt" :size="17" class="bolt-ico" />
        <span>强力模式</span>
      </button>

      <button
        type="button"
        class="dock-btn leave-btn"
        @click="emit('leave')"
      >
        <Icon name="logout" :size="16" />
        <span>退出房间</span>
      </button>
    </div>
  </div>
</template>

<style scoped>
.room-view {
  position: relative;
  width: 100%;
  height: 100%;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.room-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 18px 26px 14px;
  flex-shrink: 0;
  animation: headerSlide 0.55s var(--ease-silky) both;
}

.is-mobile .room-header {
  padding: 12px 16px 10px;
}

.room-brand {
  display: flex;
  align-items: center;
  gap: 11px;
  min-width: 0;
}

.room-title-wrap {
  display: flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}

.room-name {
  margin: 0;
  font-size: 18px;
  font-weight: 720;
  letter-spacing: -0.02em;
  color: var(--ink-primary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.is-mobile .room-name {
  font-size: 16px;
}

.room-count {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 7px;
  border-radius: 5px;
  background: rgba(56, 109, 240, 0.1);
  color: var(--brand);
  font-family: var(--font-mono);
  font-size: 11.5px;
  font-weight: 650;
  flex-shrink: 0;
}

.is-turbo .room-count {
  background: var(--brand);
  color: #ffffff;
}

.count-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #10b981;
  box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.2);
}

.room-header-right {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-shrink: 0;
}

.view-toggle {
  display: inline-flex;
  align-items: center;
  height: 34px;
  border-radius: 7px;
  background: #ffffff;
  border: 1px solid #cbd5e1;
  overflow: hidden;
}

.view-btn {
  width: 34px;
  height: 100%;
  display: grid;
  place-items: center;
  color: var(--ink-muted);
  transition: background 0.18s ease, color 0.18s ease;
}

.view-btn:hover {
  color: var(--ink-primary);
  background: #f8fafc;
}

.view-btn.active {
  background: var(--brand-soft);
  color: var(--brand);
}

.view-sep {
  width: 1px;
  height: 18px;
  background: var(--border-subtle);
}

.traffic-pill {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  height: 34px;
  padding: 0 11px;
  border-radius: 7px;
  background: #ffffff;
  border: 1px solid var(--border-subtle);
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--ink-secondary);
}

.traffic-pill > span {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.traffic-pill .up {
  color: var(--brand);
}

.traffic-pill .down {
  color: var(--tone-direct);
}

.traffic-pill .sep {
  width: 1px;
  height: 12px;
  background: rgba(56, 109, 240, 0.16);
}

.icon-btn {
  width: 34px;
  height: 34px;
  border-radius: 7px;
  display: grid;
  place-items: center;
  background: #ffffff;
  border: 1px solid var(--border-subtle);
  color: var(--ink-secondary);
  transition: all 0.22s var(--ease-silky);
}

.icon-btn:hover {
  background: #ffffff;
  color: var(--brand);
  border-color: var(--border-strong);
  transform: translateY(-1px);
}

.peer-stage {
  flex: 1;
  overflow-y: auto;
  padding: 8px 26px 96px;
}

.is-mobile .peer-stage {
  padding: 6px 16px 90px;
}

.peer-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 16px;
  align-content: start;
}

.peer-grid.is-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.is-mobile .peer-grid {
  grid-template-columns: 1fr;
  gap: 11px;
}

.is-mobile .peer-grid.is-list {
  gap: 7px;
}

@media (max-width: 960px) {
  .room-view:not(.is-mobile) .peer-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

/* Bottom-right Floating Action Dock */
.floating-dock {
  position: absolute;
  right: 24px;
  bottom: 22px;
  z-index: 20;
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 5px;
  border-radius: 10px;
  background: rgba(255, 255, 255, 0.96);
  border: 1px solid var(--border-subtle);
  box-shadow:
    0 2px 6px rgba(15, 23, 42, 0.05),
    0 12px 28px -12px rgba(15, 23, 42, 0.14);
  animation: dockFloatIn 0.6s var(--ease-spring) 0.14s both;
}

.is-mobile .floating-dock {
  right: 14px;
  bottom: 16px;
  gap: 6px;
  padding: 5px;
  border-radius: 10px;
}

.dock-btn {
  position: relative;
  overflow: hidden;
  height: 38px;
  padding: 0 14px;
  border-radius: 7px;
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: 13px;
  font-weight: 620;
  transition: all 0.26s var(--ease-spring);
}

.is-mobile .dock-btn {
  height: 36px;
  padding: 0 12px;
  font-size: 12.5px;
  border-radius: 7px;
}

.turbo-btn {
  background: var(--brand-soft);
  color: var(--brand);
}

.turbo-btn:hover {
  background: #e2ebff;
  transform: translateY(-1px);
}

.turbo-btn.active {
  background: var(--brand);
  color: #ffffff;
  box-shadow: 0 8px 18px -6px rgba(56, 109, 240, 0.52);
}

.turbo-ring {
  position: absolute;
  inset: 0;
  border-radius: inherit;
  background: linear-gradient(120deg, transparent 20%, rgba(255, 255, 255, 0.35) 50%, transparent 80%);
  transform: translateX(-120%);
  pointer-events: none;
}

.turbo-btn.active .turbo-ring {
  animation: turboSweep 2.4s var(--ease-silky) infinite;
}

.turbo-btn.active .bolt-ico {
  animation: boltPop 0.45s var(--ease-snap);
}

.leave-btn {
  background: rgba(225, 29, 72, 0.08);
  color: var(--tone-danger);
}

.leave-btn:hover {
  background: var(--tone-danger);
  color: #ffffff;
  transform: translateY(-1px);
  box-shadow: 0 10px 22px -6px rgba(225, 29, 72, 0.48);
}

.dock-btn:active {
  transform: scale(0.95);
}

@keyframes headerSlide {
  from {
    opacity: 0;
    transform: translateY(-14px);
  }
  to {
    opacity: 1;
    transform: translateY(0);
  }
}

@keyframes dockFloatIn {
  from {
    opacity: 0;
    transform: translateY(24px) scale(0.92);
  }
  to {
    opacity: 1;
    transform: translateY(0) scale(1);
  }
}

@keyframes turboSweep {
  0% {
    transform: translateX(-120%);
  }
  55%, 100% {
    transform: translateX(130%);
  }
}

@keyframes boltPop {
  0% {
    transform: scale(0.7) rotate(-18deg);
  }
  60% {
    transform: scale(1.22) rotate(6deg);
  }
  100% {
    transform: scale(1) rotate(0deg);
  }
}
</style>
