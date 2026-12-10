<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'

const props = defineProps<{
  compact?: boolean
}>()

const emit = defineEmits<{
  done: []
}>()

const exiting = ref(false)
let exitTimer: number | undefined
let doneTimer: number | undefined

function finish() {
  if (exiting.value) return
  exiting.value = true
  window.clearTimeout(exitTimer)
  window.clearTimeout(doneTimer)
  doneTimer = window.setTimeout(() => {
    emit('done')
  }, 520)
}

onMounted(() => {
  exitTimer = window.setTimeout(() => {
    finish()
  }, 1950)
})

onUnmounted(() => {
  window.clearTimeout(exitTimer)
  window.clearTimeout(doneTimer)
})
</script>

<template>
  <div
    class="intro-splash"
    :class="{ 'is-exiting': exiting, 'is-compact': props.compact }"
    @click="finish"
  >
    <div class="splash-radial"></div>
    <div class="grid-veil"></div>

    <div class="intro-stage">
      <div class="emblem-wrap">
        <span class="pulse-ring ring-1"></span>
        <span class="pulse-ring ring-2"></span>

        <svg class="emblem-svg" viewBox="0 0 512 512" fill="none" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <linearGradient id="intro-sq" x1="256" y1="0" x2="256" y2="512" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stop-color="#4A7DF7" />
              <stop offset="100%" stop-color="#3062E6" />
            </linearGradient>
            <linearGradient id="intro-sheen" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stop-color="#ffffff" stop-opacity="0" />
              <stop offset="48%" stop-color="#ffffff" stop-opacity="0.45" />
              <stop offset="100%" stop-color="#ffffff" stop-opacity="0" />
            </linearGradient>
            <filter id="dot-glow" x="-40%" y="-40%" width="180%" height="180%">
              <feGaussianBlur stdDeviation="12" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
            <clipPath id="sq-clip">
              <rect width="512" height="512" rx="132" />
            </clipPath>
          </defs>

          <!-- Rounded logo backdrop blooms in -->
          <rect class="logo-card" width="512" height="512" rx="132" fill="url(#intro-sq)" />

          <!-- Diagonal sheen sweep -->
          <g clip-path="url(#sq-clip)">
            <rect class="logo-sheen" x="-520" y="-80" width="260" height="700" transform="rotate(22)" fill="url(#intro-sheen)" />
          </g>

          <!-- Dual curved paths -->
          <path
            id="intro-path-top"
            class="logo-path path-top"
            d="M156 340V242a90 90 0 0 1 90-90h110"
            stroke="#FFFFFF"
            stroke-width="28"
            stroke-linecap="round"
            opacity="0.82"
          />
          <path
            id="intro-path-bottom"
            class="logo-path path-bottom"
            d="M356 152v98a90 90 0 0 1-90 90H156"
            stroke="#FFFFFF"
            stroke-width="28"
            stroke-linecap="round"
            opacity="0.58"
          />

          <!-- Racing light packets -->
          <circle r="14" fill="#FFFFFF" filter="url(#dot-glow)" class="packet">
            <animateMotion dur="0.9s" begin="0.48s" repeatCount="2" fill="freeze">
              <mpath href="#intro-path-top" />
            </animateMotion>
          </circle>
          <circle r="12" fill="#DCE7FF" filter="url(#dot-glow)" class="packet">
            <animateMotion dur="0.9s" begin="0.56s" repeatCount="2" fill="freeze">
              <mpath href="#intro-path-bottom" />
            </animateMotion>
          </circle>

          <!-- Two signature nodes -->
          <circle class="logo-dot dot-1" cx="156" cy="340" r="48" fill="#FFFFFF" filter="url(#dot-glow)" />
          <circle class="logo-dot dot-2" cx="356" cy="152" r="48" fill="#FFFFFF" filter="url(#dot-glow)" />
        </svg>
      </div>

      <div class="wordmark">
        <span>dots</span><span class="wordmark-accent">2</span><span>dots</span>
      </div>
    </div>
  </div>
</template>

<style scoped>
.intro-splash {
  position: absolute;
  inset: 0;
  z-index: 60;
  display: grid;
  place-items: center;
  overflow: hidden;
  background: #0d1321;
  cursor: pointer;
  transition: opacity 0.52s var(--ease-silky), transform 0.52s var(--ease-silky), filter 0.52s var(--ease-silky);
}

.intro-splash.is-exiting {
  opacity: 0;
  transform: scale(1.04);
  filter: blur(8px);
  pointer-events: none;
}

.splash-radial {
  position: absolute;
  width: 520px;
  height: 520px;
  border-radius: 50%;
  background: radial-gradient(circle, rgba(56, 109, 240, 0.24) 0%, transparent 68%);
  top: 50%;
  left: 50%;
  transform: translate(-50%, -50%);
  opacity: 0;
  animation: auroraBloom 1.2s var(--ease-silky) forwards;
}

.grid-veil {
  position: absolute;
  inset: 0;
  background-image:
    radial-gradient(rgba(255, 255, 255, 0.08) 1px, transparent 1px);
  background-size: 28px 28px;
  mask-image: radial-gradient(circle at 50% 50%, black 18%, transparent 72%);
  opacity: 0.55;
}

.intro-stage {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 24px;
}

.emblem-wrap {
  position: relative;
  width: 112px;
  height: 112px;
  display: grid;
  place-items: center;
}

.is-compact .emblem-wrap {
  width: 96px;
  height: 96px;
}

.pulse-ring {
  position: absolute;
  inset: -14px;
  border-radius: 36px;
  border: 1.5px solid rgba(114, 159, 255, 0.55);
  opacity: 0;
  animation: ringWave 1.35s var(--ease-silky) 0.55s forwards;
}

.ring-2 {
  inset: -26px;
  border-radius: 44px;
  border-color: rgba(56, 109, 240, 0.28);
  animation-delay: 0.72s;
}

.emblem-svg {
  width: 100%;
  height: 100%;
  overflow: visible;
  filter: drop-shadow(0 18px 36px rgba(56, 109, 240, 0.36));
}

.logo-card {
  transform-origin: center;
  opacity: 0;
  transform: scale(0.74);
  animation: cardBloom 0.65s var(--ease-spring) 0.62s forwards;
}

.logo-sheen {
  animation: sheenSweep 0.9s var(--ease-silky) 0.92s forwards;
}

.logo-path {
  stroke-dasharray: 420;
  stroke-dashoffset: 420;
  animation: drawCurve 0.72s var(--ease-silky) 0.34s forwards;
}

.path-bottom {
  animation-delay: 0.44s;
}

.packet {
  opacity: 0;
  animation: packetFade 1.2s ease 0.46s forwards;
}

.logo-dot {
  transform-box: fill-box;
  transform-origin: center;
  opacity: 0;
  transform: scale(0.2);
  animation: dotPop 0.55s var(--ease-snap) 0.12s forwards;
}

.dot-2 {
  animation-delay: 0.24s;
}

.wordmark {
  font-size: 32px;
  font-weight: 700;
  letter-spacing: 0.22em;
  color: #ffffff;
  opacity: 0;
  transform: translateY(16px);
  animation: wordReveal 0.72s var(--ease-silky) 0.88s forwards;
}

.is-compact .wordmark {
  font-size: 27px;
}

.wordmark-accent {
  color: #5b8cff;
}

@keyframes auroraBloom {
  0% {
    opacity: 0;
    scale: 0.65;
  }
  100% {
    opacity: 1;
    scale: 1;
  }
}

@keyframes dotPop {
  0% {
    opacity: 0;
    transform: scale(0.15);
  }
  100% {
    opacity: 1;
    transform: scale(1);
  }
}

@keyframes drawCurve {
  to {
    stroke-dashoffset: 0;
  }
}

@keyframes cardBloom {
  0% {
    opacity: 0;
    transform: scale(0.76);
  }
  100% {
    opacity: 1;
    transform: scale(1);
  }
}

@keyframes sheenSweep {
  from {
    transform: translateX(0) rotate(22deg);
  }
  to {
    transform: translateX(1180px) rotate(22deg);
  }
}

@keyframes packetFade {
  0% {
    opacity: 0;
  }
  15% {
    opacity: 1;
  }
  85% {
    opacity: 1;
  }
  100% {
    opacity: 0;
  }
}

@keyframes ringWave {
  0% {
    opacity: 0.75;
    transform: scale(0.84);
  }
  100% {
    opacity: 0;
    transform: scale(1.42);
  }
}

@keyframes wordReveal {
  0% {
    opacity: 0;
    transform: translateY(16px);
    letter-spacing: 0.22em;
  }
  100% {
    opacity: 1;
    transform: translateY(0);
    letter-spacing: -0.02em;
  }
}
</style>
