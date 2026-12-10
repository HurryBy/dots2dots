<script setup lang="ts">
withDefaults(
  defineProps<{
    size?: number
    glow?: boolean
    turbo?: boolean
  }>(),
  {
    size: 44,
    glow: false,
    turbo: false,
  }
)
</script>

<template>
  <div
    class="brand-logo"
    :class="{ 'is-glow': glow, 'is-turbo': turbo }"
    :style="{ width: `${size}px`, height: `${size}px` }"
  >
    <svg viewBox="0 0 512 512" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <linearGradient :id="`d2d-bg-${size}`" x1="256" y1="0" x2="256" y2="512" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stop-color="#4A7DF7" />
          <stop offset="100%" stop-color="#3263E5" />
        </linearGradient>
      </defs>
      <rect width="512" height="512" rx="128" :fill="`url(#d2d-bg-${size})`" />
      <path
        d="M156 340V242a90 90 0 0 1 90-90h110M156 340h110a90 90 0 0 0 90-90v-98"
        stroke="#FFFFFF"
        stroke-width="26"
        stroke-linecap="round"
        opacity="0.7"
      />
      <circle cx="156" cy="340" r="48" fill="#FFFFFF" />
      <circle cx="356" cy="152" r="48" fill="#FFFFFF" />
    </svg>
  </div>
</template>

<style scoped>
.brand-logo {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  border-radius: 25%;
  transition: transform 0.45s var(--ease-silky), box-shadow 0.35s ease;
}

.brand-logo svg {
  width: 100%;
  height: 100%;
  display: block;
}

.brand-logo.is-glow {
  box-shadow: 0 10px 24px -8px rgba(56, 109, 240, 0.38);
}

.brand-logo.is-turbo {
  box-shadow: 0 0 0 3px rgba(56, 109, 240, 0.22);
}
</style>
