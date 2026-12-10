<script setup lang="ts">
import { computed, ref } from 'vue'
import { defaultSettings, type NetworkSettings } from '../data/mock'
import IntroSplash from './IntroSplash.vue'
import LobbyView from './LobbyView.vue'
import RoomView from './RoomView.vue'
import SettingsMenu from './SettingsMenu.vue'

const props = defineProps<{
  platform: 'windows' | 'android'
  splashKey: number
}>()

const isMobile = computed(() => props.platform === 'android')

const showSplash = ref(true)
const view = ref<'lobby' | 'room'>('lobby')
const transitionName = ref<'portal-in' | 'portal-out'>('portal-in')
const portalWaveActive = ref(false)

const settingsOpen = ref(false)
const settings = ref<NetworkSettings>(defaultSettings())
const currentRoom = ref('Aurora-LAN')

const relayHost = computed(() => {
  const raw = settings.value.relayPrimary.trim()
  if (!raw) return '未配置中继'
  try {
    return new URL(raw).host
  } catch {
    return raw.replace(/^wss?:\/\//, '')
  }
})

function triggerWave() {
  portalWaveActive.value = false
  window.requestAnimationFrame(() => {
    portalWaveActive.value = true
    window.setTimeout(() => {
      portalWaveActive.value = false
    }, 760)
  })
}

function handleEnterRoom(payload: { mode: 'join' | 'create'; roomName: string; password: string }) {
  currentRoom.value = payload.roomName
  transitionName.value = 'portal-in'
  triggerWave()
  view.value = 'room'
}

function handleLeaveRoom() {
  transitionName.value = 'portal-out'
  triggerWave()
  view.value = 'lobby'
}

function replayIntro() {
  showSplash.value = true
}

defineExpose({ replayIntro })
</script>

<template>
  <div
    class="app-canvas"
    :class="{
      'is-mobile': isMobile,
      'in-room': view === 'room',
    }"
  >
    <!-- Clean architectural subtle top wash -->
    <div class="ambient-bg" aria-hidden="true">
      <div class="top-wash"></div>
    </div>

    <!-- Silky portal light-wave sweep during room transitions -->
    <div class="portal-wave" :class="{ active: portalWaveActive }" aria-hidden="true"></div>

    <!-- Overlapping silky scene transitions -->
    <div class="scene-stack">
      <Transition :name="transitionName">
        <LobbyView
          v-if="view === 'lobby'"
          key="lobby"
          class="scene-layer"
          :is-mobile="isMobile"
          :relay-host="relayHost"
          @enter-room="handleEnterRoom"
          @open-settings="settingsOpen = true"
        />
        <RoomView
          v-else
          key="room"
          class="scene-layer"
          :room-name="currentRoom"
          :node-name="settings.nodeName"
          :platform="props.platform"
          :is-mobile="isMobile"
          @leave="handleLeaveRoom"
          @open-settings="settingsOpen = true"
        />
      </Transition>
    </div>

    <!-- Secondary Settings Menu -->
    <SettingsMenu
      v-model="settings"
      :open="settingsOpen"
      :is-mobile="isMobile"
      @close="settingsOpen = false"
    />

    <!-- Cool Opening Intro Splash -->
    <IntroSplash
      v-if="showSplash"
      :key="props.splashKey"
      :compact="isMobile"
      @done="showSplash = false"
    />
  </div>
</template>

<style scoped>
.app-canvas {
  position: relative;
  width: 100%;
  height: 100%;
  overflow: hidden;
  background: var(--bg-canvas);
  color: var(--ink-primary);
}

.ambient-bg {
  position: absolute;
  inset: 0;
  overflow: hidden;
  pointer-events: none;
}

.top-wash {
  position: absolute;
  inset: 0;
  background: linear-gradient(180deg, rgba(56, 109, 240, 0.055) 0%, rgba(56, 109, 240, 0) 38%);
  transition: opacity 0.6s ease;
}

.in-room .top-wash {
  opacity: 0.72;
}

/* Crisp monochromatic transition wave */
.portal-wave {
  position: absolute;
  inset: -20%;
  z-index: 30;
  pointer-events: none;
  opacity: 0;
  background: radial-gradient(
    ellipse 58% 30% at 50% 50%,
    rgba(56, 109, 240, 0.14) 0%,
    rgba(56, 109, 240, 0.04) 55%,
    transparent 100%
  );
  transform: translateY(65%) scale(0.85);
}

.portal-wave.active {
  animation: waveGlide 0.72s var(--ease-silky) forwards;
}

@keyframes waveGlide {
  0% {
    opacity: 0;
    transform: translateY(62%) scale(0.85);
  }
  35% {
    opacity: 1;
  }
  100% {
    opacity: 0;
    transform: translateY(-62%) scale(1.18);
  }
}

.scene-stack {
  position: relative;
  width: 100%;
  height: 100%;
}

.scene-layer {
  position: absolute;
  inset: 0;
  will-change: transform, opacity, filter;
}

/* Silky forward transition: Lobby -> Room ("滑到奶奶家") */
.portal-in-enter-active {
  transition:
    transform 0.68s cubic-bezier(0.16, 1, 0.3, 1),
    opacity 0.52s cubic-bezier(0.22, 1, 0.36, 1),
    filter 0.56s cubic-bezier(0.22, 1, 0.36, 1);
}

.portal-in-leave-active {
  transition:
    transform 0.58s cubic-bezier(0.22, 1, 0.36, 1),
    opacity 0.44s cubic-bezier(0.22, 1, 0.36, 1),
    filter 0.48s cubic-bezier(0.22, 1, 0.36, 1);
}

.portal-in-enter-from {
  opacity: 0;
  transform: translateY(52px) scale(0.955);
  filter: blur(8px);
}

.portal-in-leave-to {
  opacity: 0;
  transform: translateY(-44px) scale(0.935);
  filter: blur(10px);
}

/* Silky reverse transition: Room -> Lobby */
.portal-out-enter-active {
  transition:
    transform 0.64s cubic-bezier(0.16, 1, 0.3, 1),
    opacity 0.48s cubic-bezier(0.22, 1, 0.36, 1),
    filter 0.52s cubic-bezier(0.22, 1, 0.36, 1);
}

.portal-out-leave-active {
  transition:
    transform 0.52s cubic-bezier(0.22, 1, 0.36, 1),
    opacity 0.4s cubic-bezier(0.22, 1, 0.36, 1),
    filter 0.44s cubic-bezier(0.22, 1, 0.36, 1);
}

.portal-out-enter-from {
  opacity: 0;
  transform: translateY(-42px) scale(0.955);
  filter: blur(8px);
}

.portal-out-leave-to {
  opacity: 0;
  transform: translateY(46px) scale(0.94);
  filter: blur(9px);
}
</style>
