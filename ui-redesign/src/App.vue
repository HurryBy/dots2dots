<script setup lang="ts">
import { ref } from 'vue'
import AppCanvas from './components/AppCanvas.vue'
import Icon from './components/Icon.vue'

const activePlatform = ref<'windows' | 'android'>('windows')
const splashKey = ref(0)
const canvasRef = ref<InstanceType<typeof AppCanvas> | null>(null)

function switchPlatform(next: 'windows' | 'android') {
  if (activePlatform.value === next) return
  activePlatform.value = next
}

function replayIntro() {
  splashKey.value += 1
  canvasRef.value?.replayIntro()
}
</script>

<template>
  <div class="showcase-shell">
    <!-- Compact floating platform switcher bar -->
    <nav class="switcher-bar" aria-label="平台切换">
      <div class="platform-pills">
        <div class="pill-thumb" :class="{ 'is-android': activePlatform === 'android' }"></div>
        <button
          type="button"
          class="pill-btn"
          :class="{ active: activePlatform === 'windows' }"
          @click="switchPlatform('windows')"
        >
          <Icon name="windows" :size="15" />
          <span>Windows</span>
        </button>
        <button
          type="button"
          class="pill-btn"
          :class="{ active: activePlatform === 'android' }"
          @click="switchPlatform('android')"
        >
          <Icon name="android" :size="15" />
          <span>Android</span>
        </button>
      </div>

      <button type="button" class="replay-btn" @click="replayIntro">
        <Icon name="replay" :size="14" />
        <span>重播动画</span>
      </button>
    </nav>

    <!-- Morphing Device Frame -->
    <div class="device-stage">
      <div class="device-frame" :class="`frame-${activePlatform}`">
        <!-- Windows 11 Frameless Titlebar -->
        <div v-if="activePlatform === 'windows'" class="win-titlebar">
          <div class="win-drag-label">dots2dots</div>
          <div class="win-controls" aria-hidden="true">
            <span class="win-btn win-min"><i></i></span>
            <span class="win-btn win-max"><i></i></span>
            <span class="win-btn win-close"><i></i></span>
          </div>
        </div>

        <!-- Android Status Bar + Punch-hole Camera -->
        <div v-else class="android-statusbar" aria-hidden="true">
          <span class="status-time">15:48</span>
          <span class="camera-punch"></span>
          <div class="status-icons">
            <span class="sig-bars"><i></i><i></i><i></i><i></i></span>
            <span class="battery"><i></i></span>
          </div>
        </div>

        <!-- Actual Redesigned App UI -->
        <div class="device-screen">
          <AppCanvas ref="canvasRef" :platform="activePlatform" :splash-key="splashKey" />
        </div>

        <!-- Android Bottom Navigation Gesture Bar -->
        <div v-if="activePlatform === 'android'" class="android-gesture" aria-hidden="true">
          <span></span>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.showcase-shell {
  position: relative;
  min-height: 100vh;
  width: 100%;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 18px;
  padding: 20px 24px 28px;
  overflow: hidden;
  background: #141821;
}

/* Top Switcher */
.switcher-bar {
  position: relative;
  z-index: 10;
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 4px;
  border-radius: 9px;
  background: #1d2330;
  border: 1px solid rgba(255, 255, 255, 0.08);
}

.platform-pills {
  position: relative;
  display: grid;
  grid-template-columns: 1fr 1fr;
  width: 220px;
}

.pill-thumb {
  position: absolute;
  inset: 0;
  width: 50%;
  border-radius: 6px;
  background: var(--brand);
  transition: transform 0.38s var(--ease-spring);
}

.pill-thumb.is-android {
  transform: translateX(100%);
}

.pill-btn {
  position: relative;
  z-index: 1;
  height: 36px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  font-size: 13px;
  font-weight: 600;
  color: rgba(255, 255, 255, 0.64);
  transition: color 0.25s ease;
}

.pill-btn.active {
  color: #ffffff;
}

.replay-btn {
  height: 36px;
  padding: 0 13px;
  border-radius: 6px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12.5px;
  font-weight: 550;
  color: rgba(255, 255, 255, 0.78);
  background: rgba(255, 255, 255, 0.06);
  transition: all 0.22s ease;
}

.replay-btn:hover {
  background: rgba(255, 255, 255, 0.14);
  color: #ffffff;
}

/* Device Stage */
.device-stage {
  position: relative;
  z-index: 5;
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
}

.device-frame {
  display: flex;
  flex-direction: column;
  overflow: hidden;
  transition:
    width 0.62s var(--ease-spring),
    height 0.62s var(--ease-spring),
    border-radius 0.55s var(--ease-silky),
    box-shadow 0.55s ease;
}

.frame-windows {
  width: min(1060px, calc(100vw - 48px));
  height: min(670px, calc(100vh - 116px));
  min-height: 540px;
  border-radius: 11px;
  background: #eff4fc;
  border: 1px solid rgba(255, 255, 255, 0.22);
  box-shadow:
    0 34px 90px -20px rgba(0, 0, 0, 0.62),
    0 0 0 1px rgba(56, 109, 240, 0.16);
}

.frame-android {
  width: 386px;
  height: min(792px, calc(100vh - 108px));
  min-height: 620px;
  border-radius: 44px;
  background: #eff4fc;
  border: 9px solid #151c2e;
  box-shadow:
    0 36px 90px -18px rgba(0, 0, 0, 0.72),
    0 0 0 1.5px rgba(255, 255, 255, 0.16),
    inset 0 0 0 1px rgba(255, 255, 255, 0.08);
}

/* Windows Titlebar */
.win-titlebar {
  height: 34px;
  padding: 0 8px 0 14px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  background: rgba(244, 248, 255, 0.92);
  border-bottom: 1px solid rgba(56, 109, 240, 0.08);
  flex-shrink: 0;
  user-select: none;
}

.win-drag-label {
  font-size: 11.5px;
  font-weight: 600;
  letter-spacing: 0.01em;
  color: var(--ink-muted);
}

.win-controls {
  display: flex;
  align-items: center;
  gap: 2px;
}

.win-btn {
  width: 34px;
  height: 26px;
  border-radius: 6px;
  display: grid;
  place-items: center;
  transition: background 0.15s ease;
}

.win-btn:hover {
  background: rgba(16, 27, 51, 0.07);
}

.win-close:hover {
  background: #e11d48;
}

.win-min i {
  width: 10px;
  height: 1.4px;
  background: var(--ink-secondary);
}

.win-max i {
  width: 9px;
  height: 9px;
  border: 1.4px solid var(--ink-secondary);
  border-radius: 1.5px;
}

.win-close i {
  position: relative;
  width: 10px;
  height: 10px;
}

.win-close i::before,
.win-close i::after {
  content: '';
  position: absolute;
  top: 4.5px;
  left: 0;
  width: 10px;
  height: 1.4px;
  background: var(--ink-secondary);
}

.win-close i::before {
  transform: rotate(45deg);
}

.win-close i::after {
  transform: rotate(-45deg);
}

.win-close:hover i::before,
.win-close:hover i::after {
  background: #ffffff;
}

/* Android Status Bar */
.android-statusbar {
  position: relative;
  height: 36px;
  padding: 0 22px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  background: #f1f6ff;
  flex-shrink: 0;
  user-select: none;
}

.status-time {
  font-size: 12px;
  font-weight: 650;
  color: var(--ink-primary);
}

.camera-punch {
  position: absolute;
  left: 50%;
  top: 50%;
  transform: translate(-50%, -50%);
  width: 14px;
  height: 14px;
  border-radius: 50%;
  background: #0f172a;
  box-shadow: inset 0 0 0 2px rgba(255, 255, 255, 0.08);
}

.status-icons {
  display: flex;
  align-items: center;
  gap: 7px;
}

.sig-bars {
  display: inline-flex;
  align-items: flex-end;
  gap: 1.8px;
  height: 10px;
}

.sig-bars i {
  width: 2.4px;
  border-radius: 1px;
  background: var(--ink-primary);
}

.sig-bars i:nth-child(1) { height: 4px; }
.sig-bars i:nth-child(2) { height: 6px; }
.sig-bars i:nth-child(3) { height: 8px; }
.sig-bars i:nth-child(4) { height: 10px; }

.battery {
  width: 19px;
  height: 10px;
  border: 1.4px solid var(--ink-primary);
  border-radius: 3px;
  padding: 1.5px;
  display: flex;
}

.battery i {
  width: 78%;
  height: 100%;
  border-radius: 1px;
  background: var(--ink-primary);
}

.device-screen {
  position: relative;
  flex: 1;
  min-height: 0;
  overflow: hidden;
}

.android-gesture {
  height: 20px;
  display: grid;
  place-items: center;
  background: #eef4fe;
  flex-shrink: 0;
}

.android-gesture span {
  width: 112px;
  height: 4px;
  border-radius: 999px;
  background: rgba(16, 27, 51, 0.24);
}
</style>
