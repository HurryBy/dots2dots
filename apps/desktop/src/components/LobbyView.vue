<script setup lang="ts">
import { ref, watch } from 'vue'
import BrandLogo from './BrandLogo.vue'
import Icon from './Icon.vue'

const props = defineProps<{
  isMobile?: boolean
  relayHost: string
  initialRoom?: string
  recentRooms?: string[]
  errorMessage?: string
  submitting?: boolean
}>()

const emit = defineEmits<{
  enterRoom: [payload: { mode: 'join' | 'create'; roomName: string; password: string }]
  openSettings: []
}>()

const mode = ref<'join' | 'create'>('join')
const roomName = ref(props.initialRoom || '')
const password = ref('')
const showPassword = ref(false)

watch(
  () => props.initialRoom,
  (val) => {
    if (val && !roomName.value) roomName.value = val
  }
)

function submit() {
  if (props.submitting) return
  emit('enterRoom', {
    mode: mode.value,
    roomName: roomName.value.trim(),
    password: password.value,
  })
}

function quickEnter(name: string) {
  roomName.value = name
  mode.value = 'join'
  if (password.value.length >= 8) {
    submit()
  }
}
</script>

<template>
  <div class="lobby" :class="{ 'is-mobile': props.isMobile }">
    <!-- Top bar: subtle relay pill + settings trigger -->
    <header class="lobby-top">
      <button class="relay-chip" @click="emit('openSettings')">
        <span class="relay-dot"></span>
        <span class="relay-host">{{ props.relayHost }}</span>
      </button>

      <button class="settings-btn" aria-label="设置" @click="emit('openSettings')">
        <Icon name="settings" :size="18" />
        <span v-if="!props.isMobile">设置</span>
      </button>
    </header>

    <!-- Main centered hero + action card -->
    <main class="lobby-center">
      <div class="hero-brand">
        <BrandLogo :size="props.isMobile ? 60 : 68" glow />
        <div class="hero-wordmark">dots<span>2</span>dots</div>
      </div>

      <section class="action-card">
        <!-- Clean underline hairline tabs -->
        <div class="mode-switch" role="tablist">
          <button
            type="button"
            role="tab"
            class="mode-tab"
            :class="{ active: mode === 'join' }"
            @click="mode = 'join'"
          >
            加入房间
          </button>
          <button
            type="button"
            role="tab"
            class="mode-tab"
            :class="{ active: mode === 'create' }"
            @click="mode = 'create'"
          >
            创建房间
          </button>
          <span class="mode-inkbar" :class="{ 'is-create': mode === 'create' }"></span>
        </div>

        <form class="room-form" @submit.prevent="submit">
          <div class="field-group">
            <label class="field-label">房间名</label>
            <div class="input-shell">
              <Icon name="room" :size="17" class="input-icon" />
              <input
                v-model="roomName"
                type="text"
                :placeholder="mode === 'create' ? '命名新房间' : '输入房间名'"
                autocomplete="off"
              />
            </div>
          </div>

          <div class="field-group">
            <label class="field-label">密码</label>
            <div class="input-shell">
              <Icon name="lock" :size="17" class="input-icon" />
              <input
                v-model="password"
                :type="showPassword ? 'text' : 'password'"
                :placeholder="mode === 'create' ? '设置房间密码' : '输入房间密码'"
                autocomplete="off"
              />
              <button
                type="button"
                class="eye-btn"
                :aria-label="showPassword ? '隐藏密码' : '显示密码'"
                @click="showPassword = !showPassword"
              >
                <Icon :name="showPassword ? 'eyeOff' : 'eye'" :size="16" />
              </button>
            </div>
          </div>

          <p v-if="props.errorMessage" class="form-error">{{ props.errorMessage }}</p>

          <button
            type="submit"
            class="primary-cta"
            :disabled="props.submitting"
            :class="{ 'is-create': mode === 'create', 'is-launching': props.submitting }"
          >
            <span class="cta-sheen"></span>
            <Icon :name="mode === 'create' ? 'plus' : 'enter'" :size="18" />
            <span>{{ props.submitting ? '连接中…' : mode === 'create' ? '创建房间' : '进入房间' }}</span>
          </button>
        </form>
      </section>

      <!-- Minimal recent room pills -->
      <div v-if="props.recentRooms && props.recentRooms.length" class="quick-row">
        <button
          v-for="name in props.recentRooms"
          :key="name"
          type="button"
          class="quick-pill"
          @click="quickEnter(name)"
        >
          <span class="quick-dot"></span>
          <span>{{ name }}</span>
        </button>
      </div>
    </main>
  </div>
</template>

<style scoped>
.form-error {
  margin: 0;
  padding: 8px 11px;
  border-radius: 7px;
  background: var(--tone-danger-bg);
  color: var(--tone-danger);
  font-size: 12.5px;
  font-weight: 500;
  line-height: 1.4;
}

.lobby {
  position: relative;
  width: 100%;
  height: 100%;
  display: flex;
  flex-direction: column;
  padding: 20px 28px 28px;
  overflow-y: auto;
}

.lobby.is-mobile {
  padding: 8px 16px 20px;
}

.lobby-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-shrink: 0;
}

.relay-chip {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  height: 34px;
  padding: 0 11px;
  border-radius: 7px;
  background: #ffffff;
  border: 1px solid var(--border-subtle);
  color: var(--ink-secondary);
  font-size: 12px;
  font-family: var(--font-mono);
  transition: transform 0.22s var(--ease-silky), border-color 0.22s ease;
}

.relay-chip:hover {
  background: rgba(255, 255, 255, 0.94);
  border-color: var(--border-strong);
  transform: translateY(-1px);
}

.relay-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #10b981;
  box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.18);
}

.relay-host {
  max-width: 185px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.settings-btn {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 36px;
  padding: 0 13px;
  border-radius: 8px;
  background: #ffffff;
  border: 1px solid var(--border-subtle);
  color: var(--ink-primary);
  font-size: 13px;
  font-weight: 550;
  transition: all 0.22s var(--ease-silky);
}

.is-mobile .settings-btn {
  width: 36px;
  padding: 0;
  justify-content: center;
  border-radius: 8px;
}

.settings-btn:hover {
  background: #ffffff;
  border-color: var(--border-strong);
  color: var(--brand);
  transform: translateY(-1px);
  box-shadow: 0 8px 20px rgba(56, 109, 240, 0.14);
}

.settings-btn:active {
  transform: scale(0.95);
}

.lobby-center {
  flex: 1;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 24px;
  padding: 12px 0;
}

.is-mobile .lobby-center {
  justify-content: flex-start;
  padding-top: 20px;
  gap: 18px;
}

.hero-brand {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 13px;
  animation: fadeSlideUp 0.65s var(--ease-silky) both;
}

.hero-wordmark {
  font-size: 28px;
  font-weight: 750;
  letter-spacing: -0.03em;
  color: var(--ink-primary);
}

.is-mobile .hero-wordmark {
  font-size: 24px;
}

.hero-wordmark span {
  color: var(--brand);
}

.action-card {
  width: 100%;
  max-width: 392px;
  padding: 22px;
  border-radius: 12px;
  background: #ffffff;
  border: 1px solid var(--border-subtle);
  box-shadow:
    0 1px 2px rgba(15, 23, 42, 0.04),
    0 12px 28px -14px rgba(15, 23, 42, 0.09);
  animation: fadeSlideUp 0.65s var(--ease-silky) 0.05s both;
}

.is-mobile .action-card {
  padding: 18px;
  border-radius: 12px;
}

.mode-switch {
  position: relative;
  display: grid;
  grid-template-columns: 1fr 1fr;
  border-bottom: 1px solid var(--border-subtle);
  margin-bottom: 20px;
}

.mode-tab {
  position: relative;
  height: 40px;
  font-size: 14px;
  font-weight: 620;
  color: var(--ink-muted);
  transition: color 0.22s ease;
}

.mode-tab:hover {
  color: var(--ink-secondary);
}

.mode-tab.active {
  color: var(--brand);
}

.mode-inkbar {
  position: absolute;
  left: 0;
  bottom: -1px;
  width: 50%;
  height: 2.5px;
  border-radius: 2px 2px 0 0;
  background: var(--brand);
  transition: transform 0.36s var(--ease-spring);
}

.mode-inkbar.is-create {
  transform: translateX(100%);
}

.room-form {
  display: flex;
  flex-direction: column;
  gap: 15px;
}

.field-group {
  display: flex;
  flex-direction: column;
  gap: 7px;
}

.field-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--ink-secondary);
  padding-left: 4px;
}

.input-shell {
  display: flex;
  align-items: center;
  gap: 10px;
  height: 44px;
  padding: 0 12px;
  border-radius: 8px;
  background: #ffffff;
  border: 1px solid #cbd5e1;
  transition: border-color 0.2s ease, box-shadow 0.2s ease;
}

.input-shell:hover {
  border-color: #94a3b8;
}

.input-shell:focus-within {
  border-color: var(--brand);
  box-shadow: 0 0 0 3px rgba(56, 109, 240, 0.12);
}

.input-icon {
  color: var(--ink-muted);
  transition: color 0.25s ease;
}

.input-shell:focus-within .input-icon {
  color: var(--brand);
}

.input-shell input {
  flex: 1;
  min-width: 0;
  border: none;
  background: transparent;
  font-size: 14px;
  font-weight: 500;
  color: var(--ink-primary);
}

.input-shell input::placeholder {
  color: #a6b3ca;
  font-weight: 400;
}

.eye-btn {
  display: grid;
  place-items: center;
  width: 28px;
  height: 28px;
  border-radius: 8px;
  color: var(--ink-muted);
  transition: color 0.2s ease, background 0.2s ease;
}

.eye-btn:hover {
  color: var(--brand);
  background: rgba(56, 109, 240, 0.08);
}

.primary-cta {
  position: relative;
  overflow: hidden;
  margin-top: 6px;
  height: 44px;
  border-radius: 8px;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  font-size: 14px;
  font-weight: 600;
  color: #ffffff;
  background: var(--grad-brand);
  box-shadow: 0 6px 16px -6px rgba(56, 109, 240, 0.45);
  transition: transform 0.24s var(--ease-spring), box-shadow 0.24s ease, background 0.2s ease;
}

.primary-cta.is-create {
  background: #0f172a;
  box-shadow: 0 6px 16px -6px rgba(15, 23, 42, 0.38);
}

.primary-cta:hover {
  transform: translateY(-1px);
  box-shadow: 0 10px 22px -6px rgba(56, 109, 240, 0.52);
}

.primary-cta.is-create:hover {
  background: #1e293b;
  box-shadow: 0 10px 22px -6px rgba(15, 23, 42, 0.44);
}

.primary-cta:active,
.primary-cta.is-launching {
  transform: scale(0.97);
}

.cta-sheen {
  position: absolute;
  inset: 0;
  background: linear-gradient(110deg, transparent 25%, rgba(255, 255, 255, 0.28) 50%, transparent 75%);
  transform: translateX(-120%);
  transition: transform 0.7s var(--ease-silky);
}

.primary-cta:hover .cta-sheen,
.primary-cta.is-launching .cta-sheen {
  transform: translateX(120%);
}

.quick-row {
  display: flex;
  align-items: center;
  justify-content: center;
  flex-wrap: wrap;
  gap: 8px;
  animation: fadeSlideUp 0.78s var(--ease-silky) 0.14s both;
}

.quick-pill {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 30px;
  padding: 0 11px;
  border-radius: 6px;
  background: #ffffff;
  border: 1px solid var(--border-subtle);
  color: var(--ink-secondary);
  font-size: 12px;
  font-weight: 550;
  transition: all 0.22s var(--ease-silky);
}

.quick-pill:hover {
  color: var(--brand);
  border-color: var(--brand-border);
  transform: translateY(-1px);
}

.quick-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--brand);
}

@keyframes fadeSlideUp {
  from {
    opacity: 0;
    transform: translateY(18px) scale(0.98);
  }
  to {
    opacity: 1;
    transform: translateY(0) scale(1);
  }
}
</style>
