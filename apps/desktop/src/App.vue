<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import * as bridge from './bridge'
import IntroSplash from './components/IntroSplash.vue'
import LobbyView from './components/LobbyView.vue'
import RoomView from './components/RoomView.vue'
import SettingsMenu from './components/SettingsMenu.vue'
import {
  defaultIp,
  initialSnapshot,
  normalizePlatform,
  type ConnectConfig,
  type DevicePlatform,
  type NatReport,
  type NetworkSettings,
  type PeerNode,
  type Snapshot,
  type TransportType,
} from './types'
import { validateConnection, validateIp } from './validation'

const detectedPlatform: DevicePlatform = /Android/i.test(navigator.userAgent)
  ? 'android'
  : /Mac/i.test(navigator.userAgent)
    ? 'macos'
    : /Linux/i.test(navigator.userAgent)
      ? 'linux'
      : 'windows'

const windowWidth = ref(window.innerWidth)
const isMobile = computed(() => detectedPlatform === 'android' || windowWidth.value < 680)
const onResize = () => {
  windowWidth.value = window.innerWidth
}

const DEFAULT_RELAY = 'ws://117.72.222.251:6969/connect'

const savedRaw = (() => {
  try {
    return JSON.parse(localStorage.getItem('d2d-settings') ?? '{}')
  } catch {
    return {}
  }
})()

const recentRooms = ref<string[]>(
  (() => {
    try {
      const parsed = JSON.parse(localStorage.getItem('d2d-recent-rooms') ?? '[]')
      return Array.isArray(parsed) ? parsed.filter((x) => typeof x === 'string').slice(0, 4) : []
    } catch {
      return []
    }
  })()
)

const settings = ref<NetworkSettings>({
  nodeName: typeof savedRaw.node_name === 'string' ? savedRaw.node_name : '',
  relayPrimary:
    typeof savedRaw.relay === 'string' && savedRaw.relay.trim()
      ? savedRaw.relay.trim()
      : DEFAULT_RELAY,
  relayBackup:
    Array.isArray(savedRaw.relays) && typeof savedRaw.relays[0] === 'string'
      ? savedRaw.relays[0]
      : '',
  ipMode: savedRaw.ip?.mode === 'static' ? 'static' : 'dhcp',
  staticIp: typeof savedRaw.ip?.address === 'string' ? savedRaw.ip.address : '10.77.0.18',
  cidr: typeof savedRaw.ip?.cidr === 'string' && savedRaw.ip.cidr ? savedRaw.ip.cidr : '10.77.0.0/24',
  enableIpv6: savedRaw.ip?.enable_ipv6 !== false,
  devMode: detectedPlatform === 'android' ? 'tun' : savedRaw.dev_mode === 'tap' ? 'tap' : 'tun',
})

const showSplash = ref(true)
const view = ref<'lobby' | 'room'>('lobby')
const transitionName = ref<'portal-in' | 'portal-out'>('portal-in')
const portalWaveActive = ref(false)
const settingsOpen = ref(false)
const settingsError = ref('')

const snapshot = ref<Snapshot>(initialSnapshot())
const appVersion = ref('0.3.0')
const natReport = ref<NatReport | null>(null)
const natDetecting = ref(true)
const error = ref('')
const submitting = ref(false)
const vpnPreparing = ref(false)
const exporting = ref(false)
const exportMessage = ref('')
const currentRoom = ref(typeof savedRaw.network === 'string' ? savedRaw.network : '')
const lastConnectConfig = ref<ConnectConfig | null>(null)
const turboLocal = ref(false)

const isOnline = computed(() => snapshot.value.state === 'online')
const isActive = computed(() => !['disconnected', 'rejected'].includes(snapshot.value.state))

const relayHost = computed(() => {
  const raw = (snapshot.value.active_relay || settings.value.relayPrimary).trim()
  if (!raw) return '未配置中继'
  try {
    return new URL(raw.includes('://') ? raw : `ws://${raw}`).host
  } catch {
    return raw.replace(/^wss?:\/\//, '')
  }
})

const natLabel = computed(() =>
  isOnline.value && snapshot.value.nat_label
    ? snapshot.value.nat_label
    : natDetecting.value
      ? '正在自动检测…'
      : natReport.value?.label || '未知 / 未取得观测'
)

const natDetail = computed(() =>
  isOnline.value && snapshot.value.nat_detail
    ? snapshot.value.nat_detail
    : natReport.value?.detail || ''
)

const visibleError = computed(
  () =>
    error.value ||
    (['error', 'rejected'].includes(snapshot.value.state) ? snapshot.value.message : '')
)

const turboActive = computed(() => snapshot.value.turbo_mode ?? turboLocal.value)
const isRoomOwner = computed(() => {
  const s = snapshot.value
  if (typeof s.is_room_owner === 'boolean' && s.room_owner) {
    return s.is_room_owner
  }
  if (s.room_owner && s.node_id) {
    return s.room_owner === s.node_id
  }
  return false
})

function mapTransport(t: string | null, negotiating?: boolean, connected?: boolean): TransportType {
  if (!connected) return 'negotiating'
  if (t === 'udp') return 'udp'
  if (t === 'quic') return 'quic'
  if (t === 'tcp') return 'tcp'
  if (t === 'peer_relay') return 'peer_relay'
  if (t === 'relay_udp') return 'relay_udp'
  if (t === 'relay_quic') return 'relay_quic'
  if (t === 'relay_tcp') return 'relay_tcp'
  return negotiating ? 'negotiating' : 'relay_tcp'
}

const roomPeers = computed<PeerNode[]>(() => {
  const s = snapshot.value
  const ownerId = s.room_owner || (s.is_room_owner ? s.node_id : null)
  const selfIsOwner = Boolean(s.is_room_owner || (ownerId && s.node_id && ownerId === s.node_id))
  const selfCard: PeerNode = {
    id: s.node_id || 'self',
    name: settings.value.nodeName || '我的设备',
    isSelf: true,
    isOwner: selfIsOwner,
    platform: detectedPlatform,
    ip: s.local_ip || (settings.value.ipMode === 'static' ? settings.value.staticIp : '分配中…'),
    ipv6: s.local_ipv6 || '',
    transport: isOnline.value ? 'udp' : 'negotiating',
    rttMs: isOnline.value ? 0.1 : null,
    jitterMs: 0.0,
    lossPct: 0,
    txBps: s.tx_bps || 0,
    rxBps: s.rx_bps || 0,
    version: s.client_version || appVersion.value,
    online: isOnline.value,
  }

  const remoteCards: PeerNode[] = (s.peers || []).map((p) => {
    const isDirect = p.transport === 'udp' || p.transport === 'quic' || p.transport === 'tcp'
    const isNeg = p.negotiating ?? (!p.connected || (!isDirect && !p.discovery_complete))
    return {
      id: p.id,
      name: p.name || p.id.slice(0, 8),
      isOwner: Boolean(p.is_owner || (ownerId && ownerId === p.id)),
      platform: normalizePlatform(p.platform || p.device_type),
      ip: p.ip || '--',
      ipv6: p.ipv6 || '',
      transport: mapTransport(p.transport, isNeg, p.connected),
      rttMs: p.rtt_ms,
      jitterMs: p.jitter_ms,
      lossPct: p.loss_pct ?? 0,
      txBps: p.tx_bps ?? 0,
      rxBps: p.rx_bps ?? 0,
      version: p.version || s.client_version || appVersion.value,
      exitNode: Boolean(p.exit_node),
      online: p.connected,
      negotiating: isNeg,
      negotiationLabel: p.negotiation_label || '',
      negotiationProgress: p.negotiation_progress ?? 0,
      connectionDetail: p.connection_detail || p.negotiation_label,
    }
  })

  // Owner always comes first; then self (if not owner); then remaining peers.
  return [selfCard, ...remoteCards].sort((a, b) => {
    if (a.isOwner !== b.isOwner) return a.isOwner ? -1 : 1
    if (a.isSelf !== b.isSelf) return a.isSelf ? -1 : 1
    return a.ip.localeCompare(b.ip)
  })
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

function buildConnectConfig(
  roomName: string,
  password: string,
  roomAction: 'auto' | 'create' | 'join' = 'auto'
): ConnectConfig {
  const ip = defaultIp()
  ip.mode = settings.value.ipMode
  ip.cidr = settings.value.cidr.trim() || '10.77.0.0/24'
  ip.address = ip.mode === 'static' ? settings.value.staticIp.trim() || null : null
  ip.enable_ipv6 = settings.value.enableIpv6
  const relays = settings.value.relayBackup.trim()
    ? settings.value.relayBackup
        .split(/[,，\n]+/)
        .map((s) => s.trim())
        .filter(Boolean)
    : []
  return {
    relay: settings.value.relayPrimary.trim(),
    relays,
    network: roomName.trim(),
    password,
    node_name: settings.value.nodeName.trim() || '我的设备',
    room_action: roomAction,
    ip,
    dev_mode: detectedPlatform === 'android' ? 'tun' : settings.value.devMode,
    bridge_interface: null,
    advertise_exit_node: false,
    exit_node: null,
  }
}

function persistSettings(roomName?: string) {
  localStorage.setItem(
    'd2d-settings',
    JSON.stringify({
      relay: settings.value.relayPrimary.split('#')[0],
      relays: settings.value.relayBackup ? [settings.value.relayBackup.split('#')[0]] : [],
      network: roomName ?? currentRoom.value,
      node_name: settings.value.nodeName,
      ip: {
        ...defaultIp(),
        mode: settings.value.ipMode,
        cidr: settings.value.cidr,
        address: settings.value.ipMode === 'static' ? settings.value.staticIp : null,
        enable_ipv6: settings.value.enableIpv6,
      },
      dev_mode: settings.value.devMode,
    })
  )
  if (roomName && roomName.trim()) {
    const next = [roomName.trim(), ...recentRooms.value.filter((r) => r !== roomName.trim())].slice(
      0,
      4
    )
    recentRooms.value = next
    localStorage.setItem('d2d-recent-rooms', JSON.stringify(next))
  }
}

function handleSaveSettings(next: NetworkSettings) {
  const ip = defaultIp()
  ip.mode = next.ipMode
  ip.cidr = next.cidr.trim()
  ip.address = ip.mode === 'static' ? next.staticIp.trim() || null : null
  ip.enable_ipv6 = next.enableIpv6
  const ipErr = validateIp(ip)
  if (ipErr) {
    settingsError.value = ipErr
    return
  }
  if (!next.relayPrimary.trim()) {
    settingsError.value = '请填写主中继地址'
    return
  }
  settingsError.value = ''
  settings.value = { ...next }
  persistSettings()
  settingsOpen.value = false
}

async function handleEnterRoom(payload: {
  mode: 'join' | 'create'
  roomName: string
  password: string
}) {
  if (submitting.value) return
  error.value = ''
  const cfg = buildConnectConfig(payload.roomName, payload.password, payload.mode)
  const invalid = validateConnection(cfg)
  if (invalid) {
    error.value = invalid
    return
  }
  submitting.value = true
  try {
    if (snapshot.value.state === 'rejected' || snapshot.value.state === 'error') {
      await bridge.disconnect()
    }
    currentRoom.value = cfg.network
    lastConnectConfig.value = cfg
    await bridge.connect(cfg)
    // Stay in lobby while connecting; receiveStatus transitions to 'room' once admitted.
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
    submitting.value = false
  }
}

async function handleLeaveRoom() {
  try {
    await bridge.disconnect()
  } catch {
    // ignore
  }
  turboLocal.value = false
  snapshot.value = initialSnapshot()
  transitionName.value = 'portal-out'
  triggerWave()
  view.value = 'lobby'
}

async function handleToggleTurbo() {
  if (!isRoomOwner.value) return
  const next = !turboActive.value
  turboLocal.value = next
  try {
    await bridge.setTurboMode(next)
  } catch (e) {
    turboLocal.value = !next
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function handleExportDebug() {
  if (exporting.value) return
  exporting.value = true
  exportMessage.value = ''
  try {
    const path = await bridge.exportDebug()
    exportMessage.value =
      detectedPlatform === 'android' ? '日志已生成，请选择保存或分享' : `已保存: ${path}`
  } catch (e) {
    exportMessage.value = e instanceof Error ? e.message : String(e)
  } finally {
    exporting.value = false
  }
}

async function receiveStatus(value: Snapshot) {
  snapshot.value = value
  if (typeof value.turbo_mode === 'boolean') {
    turboLocal.value = value.turbo_mode
  }
  if (value.state === 'online') {
    submitting.value = false
    if (view.value !== 'room') {
      persistSettings(value.network || currentRoom.value)
      transitionName.value = 'portal-in'
      triggerWave()
      view.value = 'room'
    }
  } else if (
    value.state === 'vpn_permission_required' &&
    value.local_ip &&
    !vpnPreparing.value &&
    lastConnectConfig.value
  ) {
    vpnPreparing.value = true
    try {
      const rejoinCfg: ConnectConfig = { ...lastConnectConfig.value, room_action: 'auto' }
      lastConnectConfig.value = rejoinCfg
      await bridge.prepareVpn(value.local_ip, value.local_ipv6, rejoinCfg)
    } catch (e) {
      error.value = String(e)
      submitting.value = false
      await bridge.disconnect()
      view.value = 'lobby'
    } finally {
      vpnPreparing.value = false
    }
  } else if (value.state === 'rejected') {
    submitting.value = false
    error.value = value.message || '连接被拒绝'
    if (view.value === 'room') {
      view.value = 'lobby'
    }
  } else if (value.state === 'error' && view.value === 'lobby') {
    submitting.value = false
    error.value = value.message || '连接失败'
  } else if (value.state === 'disconnected') {
    submitting.value = false
  }
}

let unlisten = () => {}

onMounted(async () => {
  window.addEventListener('resize', onResize)
  unlisten = await bridge.onStatus(receiveStatus)
  const initial = await bridge.snapshot()
  await receiveStatus(initial)
  if (initial.state !== 'disconnected' && initial.state !== 'rejected' && initial.network) {
    currentRoom.value = initial.network
    view.value = 'room'
  }
  void bridge
    .version()
    .then((v) => {
      appVersion.value = v
    })
    .catch(() => {})
  if (!settings.value.nodeName) {
    void bridge
      .defaultNodeName()
      .then((n) => {
        if (!settings.value.nodeName) settings.value.nodeName = n || '我的设备'
      })
      .catch(() => {
        if (!settings.value.nodeName) settings.value.nodeName = '我的设备'
      })
  }
  void bridge
    .detectNat()
    .then((r) => {
      natReport.value = r
    })
    .finally(() => {
      natDetecting.value = false
    })
    .catch(() => {})
})

onUnmounted(() => {
  window.removeEventListener('resize', onResize)
  unlisten()
})
</script>

<template>
  <div
    class="app-canvas"
    :class="{
      'is-mobile': isMobile,
      'in-room': view === 'room',
    }"
  >
    <div class="ambient-bg" aria-hidden="true">
      <div class="top-wash"></div>
    </div>

    <div class="portal-wave" :class="{ active: portalWaveActive }" aria-hidden="true"></div>

    <div class="scene-stack">
      <Transition :name="transitionName">
        <LobbyView
          v-if="view === 'lobby'"
          key="lobby"
          class="scene-layer"
          :is-mobile="isMobile"
          :relay-host="relayHost"
          :initial-room="currentRoom"
          :recent-rooms="recentRooms"
          :error-message="visibleError"
          :submitting="submitting"
          @enter-room="handleEnterRoom"
          @open-settings="settingsOpen = true"
        />
        <RoomView
          v-else
          key="room"
          class="scene-layer"
          :room-name="currentRoom || snapshot.network || 'Dots2Dots'"
          :peers="roomPeers"
          :turbo="turboActive"
          :is-owner="isRoomOwner"
          :total-tx-bps="snapshot.tx_bps"
          :total-rx-bps="snapshot.rx_bps"
          :connection-state="snapshot.state"
          :status-message="snapshot.message"
          :is-mobile="isMobile"
          @leave="handleLeaveRoom"
          @open-settings="settingsOpen = true"
          @toggle-turbo="handleToggleTurbo"
        />
      </Transition>
    </div>

    <SettingsMenu
      :model-value="settings"
      :open="settingsOpen"
      :is-mobile="isMobile"
      :nat-label="natLabel"
      :nat-detail="natDetail"
      :client-version="snapshot.client_version || appVersion"
      :relay-version="snapshot.relay_version"
      :can-export-debug="isActive || snapshot.state === 'error' || snapshot.state === 'rejected'"
      :exporting="exporting"
      :export-message="exportMessage"
      :validation-error="settingsError"
      @update:model-value="handleSaveSettings"
      @close="settingsOpen = false; settingsError = ''"
      @export-debug="handleExportDebug"
    />

    <IntroSplash v-if="showSplash" :compact="isMobile" @done="showSplash = false" />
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
  padding-top: env(safe-area-inset-top, 0px);
  padding-bottom: env(safe-area-inset-bottom, 0px);
  padding-left: env(safe-area-inset-left, 0px);
  padding-right: env(safe-area-inset-right, 0px);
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
