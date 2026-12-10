<script setup lang="ts">
import { reactive, ref, watch } from 'vue'
import type { NetworkSettings } from '../types'
import Icon from './Icon.vue'

const props = defineProps<{
  open: boolean
  isMobile?: boolean
  modelValue: NetworkSettings
  natLabel?: string
  natDetail?: string
  clientVersion?: string
  relayVersion?: string
  canExportDebug?: boolean
  exporting?: boolean
  exportMessage?: string
  validationError?: string
}>()

const emit = defineEmits<{
  close: []
  'update:modelValue': [value: NetworkSettings]
  exportDebug: []
}>()

const activeTab = ref<'relay' | 'ip'>('relay')
const draft = reactive<NetworkSettings>({ ...props.modelValue })

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      Object.assign(draft, { ...props.modelValue })
    }
  }
)

function save() {
  emit('update:modelValue', { ...draft })
}
</script>

<template>
  <Transition :name="props.isMobile ? 'sheet' : 'drawer'">
    <div v-if="props.open" class="settings-backdrop" @click.self="emit('close')">
      <aside class="settings-panel" :class="{ 'is-mobile': props.isMobile }">
        <div v-if="props.isMobile" class="sheet-handle"></div>

        <header class="panel-head">
          <div class="panel-title">
            <span class="title-badge">
              <Icon name="settings" :size="16" />
            </span>
            <h2>设置</h2>
          </div>
          <button class="close-btn" aria-label="关闭" @click="emit('close')">
            <Icon name="close" :size="17" />
          </button>
        </header>

        <!-- Secondary menu underline tabs: Relay & Personal IP -->
        <div class="menu-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            class="menu-tab"
            :class="{ active: activeTab === 'relay' }"
            @click="activeTab = 'relay'"
          >
            <Icon name="server" :size="15" />
            <span>中继服务器</span>
          </button>
          <button
            type="button"
            role="tab"
            class="menu-tab"
            :class="{ active: activeTab === 'ip' }"
            @click="activeTab = 'ip'"
          >
            <Icon name="ip" :size="15" />
            <span>个人 IP</span>
          </button>
          <span class="tab-inkbar" :class="{ 'is-ip': activeTab === 'ip' }"></span>
        </div>

        <div class="panel-body">
          <Transition name="tab-fade" mode="out-in">
            <div v-if="activeTab === 'relay'" key="relay" class="form-stack">
              <div class="field">
                <label>主中继地址</label>
                <input v-model="draft.relayPrimary" type="text" placeholder="wss://relay.example.com:443" />
              </div>

              <div class="field">
                <label>备用中继</label>
                <input v-model="draft.relayBackup" type="text" placeholder="wss://backup.example.com:443" />
              </div>

              <div class="divider"></div>

              <div class="field">
                <label>设备名称</label>
                <input v-model="draft.nodeName" type="text" placeholder="My-Device" />
              </div>

              <div class="divider"></div>

              <div class="diag-card">
                <div class="diag-row">
                  <span class="diag-label">本机 NAT</span>
                  <span class="diag-val">{{ props.natLabel || '检测中…' }}</span>
                </div>
                <p v-if="props.natDetail" class="diag-sub">{{ props.natDetail }}</p>
                <div class="diag-row">
                  <span class="diag-label">版本</span>
                  <span class="diag-val mono">v{{ props.clientVersion || '0.2.5' }}{{ props.relayVersion ? ` · 中继 ${props.relayVersion}` : '' }}</span>
                </div>
                <button
                  v-if="props.canExportDebug"
                  type="button"
                  class="export-btn"
                  :disabled="props.exporting"
                  @click="emit('exportDebug')"
                >
                  <span>{{ props.exporting ? '正在导出日志…' : '导出调试日志' }}</span>
                </button>
                <p v-if="props.exportMessage" class="diag-sub">{{ props.exportMessage }}</p>
              </div>
            </div>

            <div v-else key="ip" class="form-stack">
              <div class="field">
                <label>分配模式</label>
                <div class="radio-grid">
                  <button
                    type="button"
                    class="radio-card"
                    :class="{ active: draft.ipMode === 'dhcp' }"
                    @click="draft.ipMode = 'dhcp'"
                  >
                    <span class="radio-dot"></span>
                    <span>DHCP 自动</span>
                  </button>
                  <button
                    type="button"
                    class="radio-card"
                    :class="{ active: draft.ipMode === 'static' }"
                    @click="draft.ipMode = 'static'"
                  >
                    <span class="radio-dot"></span>
                    <span>静态 IP</span>
                  </button>
                </div>
              </div>

              <Transition name="expand">
                <div v-if="draft.ipMode === 'static'" class="field">
                  <label>个人 IPv4</label>
                  <input v-model="draft.staticIp" type="text" placeholder="10.77.0.18" class="mono" />
                </div>
              </Transition>

              <div class="field">
                <label>虚拟网段</label>
                <input v-model="draft.cidr" type="text" placeholder="10.77.0.0/24" class="mono" />
              </div>

              <div class="toggle-row" @click="draft.enableIpv6 = !draft.enableIpv6">
                <span>IPv6 双栈</span>
                <button
                  type="button"
                  role="switch"
                  :aria-checked="draft.enableIpv6"
                  class="switch-track"
                  :class="{ on: draft.enableIpv6 }"
                >
                  <span class="switch-knob"></span>
                </button>
              </div>

              <div v-if="!props.isMobile" class="field">
                <label>虚拟网卡</label>
                <div class="radio-grid">
                  <button
                    type="button"
                    class="radio-card"
                    :class="{ active: draft.devMode === 'tun' }"
                    @click="draft.devMode = 'tun'"
                  >
                    <span class="radio-dot"></span>
                    <span>TUN 三层</span>
                  </button>
                  <button
                    type="button"
                    class="radio-card"
                    :class="{ active: draft.devMode === 'tap' }"
                    @click="draft.devMode = 'tap'"
                  >
                    <span class="radio-dot"></span>
                    <span>TAP 二层</span>
                  </button>
                </div>
              </div>
            </div>
          </Transition>
        </div>

        <footer class="panel-foot">
          <p v-if="props.validationError" class="settings-err">{{ props.validationError }}</p>
          <button type="button" class="save-btn" @click="save">
            <Icon name="check" :size="16" />
            <span>应用</span>
          </button>
        </footer>
      </aside>
    </div>
  </Transition>
</template>

<style scoped>
.diag-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border-radius: 9px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-subtle);
}

.diag-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
}

.diag-label {
  color: var(--ink-muted);
}

.diag-val {
  color: var(--ink-primary);
  font-weight: 600;
}

.diag-val.mono {
  font-family: var(--font-mono);
  font-size: 11.5px;
}

.diag-sub {
  margin: 0;
  font-size: 11.5px;
  color: var(--ink-secondary);
  line-height: 1.45;
  word-break: break-all;
}

.export-btn {
  margin-top: 2px;
  height: 34px;
  border-radius: 7px;
  background: #ffffff;
  border: 1px solid var(--border-strong);
  color: var(--brand);
  font-size: 12.5px;
  font-weight: 600;
  transition: all 0.2s ease;
}

.export-btn:hover:not(:disabled) {
  background: var(--brand-soft);
  border-color: var(--brand);
}

.export-btn:disabled {
  opacity: 0.6;
  cursor: default;
}

.settings-err {
  margin: 0 0 8px;
  font-size: 12px;
  color: var(--tone-danger);
}

.settings-backdrop {
  position: absolute;
  inset: 0;
  z-index: 40;
  display: flex;
  justify-content: flex-end;
  background: rgba(12, 22, 46, 0.24);
  backdrop-filter: blur(6px);
}

.settings-panel {
  width: 344px;
  max-width: 90%;
  height: 100%;
  display: flex;
  flex-direction: column;
  padding: 20px;
  background: rgba(255, 255, 255, 0.94);
  backdrop-filter: blur(28px);
  border-left: 1px solid rgba(255, 255, 255, 0.9);
  box-shadow: -20px 0 50px rgba(16, 27, 51, 0.14);
}

.settings-panel.is-mobile {
  width: 100%;
  max-width: 100%;
  height: auto;
  max-height: 82%;
  margin-top: auto;
  border-left: none;
  border-top: 1px solid var(--border-subtle);
  border-radius: 16px 16px 0 0;
  padding: 10px 18px 22px;
  box-shadow: 0 -14px 38px rgba(15, 23, 42, 0.16);
}

.sheet-handle {
  width: 38px;
  height: 4px;
  border-radius: 999px;
  background: rgba(138, 153, 181, 0.38);
  margin: 0 auto 12px;
}

.panel-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}

.panel-title {
  display: flex;
  align-items: center;
  gap: 10px;
}

.title-badge {
  width: 30px;
  height: 30px;
  border-radius: 7px;
  background: rgba(56, 109, 240, 0.1);
  color: var(--brand);
  display: grid;
  place-items: center;
}

.panel-title h2 {
  margin: 0;
  font-size: 16px;
  font-weight: 680;
}

.close-btn {
  width: 30px;
  height: 30px;
  border-radius: 7px;
  display: grid;
  place-items: center;
  color: var(--ink-muted);
  transition: all 0.2s ease;
}

.close-btn:hover {
  background: rgba(56, 109, 240, 0.08);
  color: var(--ink-primary);
}

.menu-tabs {
  position: relative;
  display: grid;
  grid-template-columns: 1fr 1fr;
  border-bottom: 1px solid var(--border-subtle);
  margin-bottom: 20px;
}

.menu-tab {
  position: relative;
  height: 40px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  font-size: 13.5px;
  font-weight: 600;
  color: var(--ink-muted);
  transition: color 0.22s ease;
}

.menu-tab:hover {
  color: var(--ink-secondary);
}

.menu-tab.active {
  color: var(--brand);
}

.tab-inkbar {
  position: absolute;
  left: 0;
  bottom: -1px;
  width: 50%;
  height: 2.5px;
  border-radius: 2px 2px 0 0;
  background: var(--brand);
  transition: transform 0.34s var(--ease-spring);
}

.tab-inkbar.is-ip {
  transform: translateX(100%);
}

.panel-body {
  flex: 1;
  overflow-y: auto;
  padding: 2px 1px;
}

.form-stack {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.field label {
  font-size: 12px;
  font-weight: 600;
  color: var(--ink-secondary);
  padding-left: 2px;
}

.field input {
  height: 40px;
  padding: 0 12px;
  border-radius: 7px;
  border: 1px solid #cbd5e1;
  background: #ffffff;
  font-size: 13px;
  color: var(--ink-primary);
  transition: border-color 0.2s ease, box-shadow 0.2s ease;
}

.field input:hover {
  border-color: #94a3b8;
}

.field input.mono {
  font-family: var(--font-mono);
}

.field input:focus {
  border-color: var(--brand);
  box-shadow: 0 0 0 3px rgba(56, 109, 240, 0.12);
}

.divider {
  height: 1px;
  background: var(--border-subtle);
  margin: 4px 0;
}

.radio-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
}

.radio-card {
  height: 40px;
  padding: 0 12px;
  border-radius: 7px;
  display: inline-flex;
  align-items: center;
  gap: 9px;
  background: #ffffff;
  border: 1px solid #cbd5e1;
  font-size: 13px;
  font-weight: 560;
  color: var(--ink-secondary);
  transition: border-color 0.2s ease, background 0.2s ease, color 0.2s ease, box-shadow 0.2s ease;
}

.radio-card:hover {
  border-color: #94a3b8;
  color: var(--ink-primary);
}

.radio-card.active {
  background: #f5f8ff;
  border-color: var(--brand);
  box-shadow: inset 0 0 0 0.5px var(--brand);
  color: var(--ink-primary);
  font-weight: 620;
}

.radio-dot {
  width: 15px;
  height: 15px;
  border-radius: 50%;
  border: 1.5px solid #94a3b8;
  background: #ffffff;
  flex-shrink: 0;
  position: relative;
  transition: border-color 0.2s ease, background 0.2s ease;
}

.radio-card.active .radio-dot {
  border-color: var(--brand);
  background: var(--brand);
}

.radio-card.active .radio-dot::after {
  content: '';
  position: absolute;
  inset: 3px;
  border-radius: 50%;
  background: #ffffff;
}

.toggle-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 10px 12px;
  border-radius: 7px;
  background: #ffffff;
  border: 1px solid #cbd5e1;
  font-size: 13px;
  font-weight: 600;
  color: var(--ink-primary);
  cursor: pointer;
  transition: border-color 0.2s ease;
}

.toggle-row:hover {
  border-color: #94a3b8;
}

.switch-track {
  width: 42px;
  height: 24px;
  padding: 3px;
  border-radius: 999px;
  background: #cbd5e1;
  display: flex;
  align-items: center;
  transition: background 0.25s ease;
}

.switch-track.on {
  background: var(--brand);
}

.switch-knob {
  width: 18px;
  height: 18px;
  border-radius: 50%;
  background: #ffffff;
  box-shadow: 0 2px 5px rgba(15, 23, 42, 0.2);
  transition: transform 0.28s var(--ease-spring);
}

.switch-track.on .switch-knob {
  transform: translateX(18px);
}

.panel-foot {
  padding-top: 16px;
}

.save-btn {
  width: 100%;
  height: 42px;
  border-radius: 8px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  background: var(--brand);
  color: #ffffff;
  font-size: 14px;
  font-weight: 600;
  box-shadow: 0 6px 16px -6px rgba(56, 109, 240, 0.44);
  transition: transform 0.22s var(--ease-spring), background 0.2s ease;
}

.save-btn:hover {
  background: var(--brand-hover);
  transform: translateY(-1px);
}

.save-btn:active {
  transform: scale(0.98);
}

/* Transitions */
.drawer-enter-active,
.drawer-leave-active {
  transition: opacity 0.34s var(--ease-silky);
}
.drawer-enter-active .settings-panel,
.drawer-leave-active .settings-panel {
  transition: transform 0.42s var(--ease-spring);
}
.drawer-enter-from,
.drawer-leave-to {
  opacity: 0;
}
.drawer-enter-from .settings-panel,
.drawer-leave-to .settings-panel {
  transform: translateX(100%);
}

.sheet-enter-active,
.sheet-leave-active {
  transition: opacity 0.32s var(--ease-silky);
}
.sheet-enter-active .settings-panel,
.sheet-leave-active .settings-panel {
  transition: transform 0.44s var(--ease-spring);
}
.sheet-enter-from,
.sheet-leave-to {
  opacity: 0;
}
.sheet-enter-from .settings-panel,
.sheet-leave-to .settings-panel {
  transform: translateY(100%);
}

.tab-fade-enter-active,
.tab-fade-leave-active {
  transition: opacity 0.18s ease, transform 0.22s var(--ease-silky);
}
.tab-fade-enter-from {
  opacity: 0;
  transform: translateY(6px);
}
.tab-fade-leave-to {
  opacity: 0;
  transform: translateY(-6px);
}

.expand-enter-active,
.expand-leave-active {
  transition: opacity 0.22s ease, transform 0.22s var(--ease-silky);
}
.expand-enter-from,
.expand-leave-to {
  opacity: 0;
  transform: translateY(-6px);
}
</style>
