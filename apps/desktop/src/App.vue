<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { Connection, Lock, Monitor, CopyDocument, ArrowRight, Setting, Refresh, CircleCheck, ArrowUp, ArrowDown, InfoFilled, Link, Cellphone } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import * as bridge from './bridge'
import { defaultIp, initialSnapshot, type ConnectConfig, type Snapshot, type NatReport, type Peer } from './types'
import { validateConnection, validateIp } from './validation'
import TrafficChart from './components/TrafficChart.vue'

const platform = /Android/i.test(navigator.userAgent) ? 'Android' : /Win/i.test(navigator.userAgent) ? 'Windows' : /Mac/i.test(navigator.userAgent) ? 'macOS' : 'Linux'
const saved = (() => { try { return JSON.parse(localStorage.getItem('d2d-settings') ?? '{}') } catch { return {} } })()
const config = reactive<ConnectConfig>({
  relay: typeof saved.relay === 'string' ? saved.relay : '',
  relays: Array.isArray(saved.relays) ? saved.relays : [],
  network: typeof saved.network === 'string' ? saved.network : '',
  password: '',
  node_name: typeof saved.node_name === 'string' && saved.node_name.trim() ? saved.node_name : '',
  ip: { ...defaultIp(), ...(saved.ip ?? {}) },
  dev_mode: platform === 'Android' ? 'tun' : (saved.dev_mode === 'tap' ? 'tap' : 'tun'),
  bridge_interface: typeof saved.bridge_interface === 'string' ? saved.bridge_interface : null,
  advertise_exit_node: Boolean(saved.advertise_exit_node),
  exit_node: typeof saved.exit_node === 'string' ? saved.exit_node : '',
})
const relayInput = ref([config.relay, ...(config.relays ?? [])].filter(Boolean).join(', '))
const natReport = ref<NatReport | null>(null), natDetecting = ref(true), nameEdited = ref(false)
const natLabel = computed(() => online.value && state.value.nat_label ? state.value.nat_label : natDetecting.value ? '正在自动检测…' : natReport.value?.label || '未知 / 未取得观测')
const natDetail = computed(() => online.value && state.value.nat_detail ? state.value.nat_detail : natReport.value?.detail || '读取公网 UDP 映射和过滤特征，无需配置。')
const state = ref<Snapshot>(initialSnapshot()), error = ref(''), submitting = ref(false), ipOpen = ref(false), expanded = ref<string | null>(null)
const ipDraft = reactive(defaultIp()), dnsDraft = ref(''), ipError = ref(''), vpnPreparing = ref(false)
const devModeDraft = ref<'tun' | 'tap'>('tun'), bridgeDraft = ref(''), advertiseExitDraft = ref(false), exitModeDraft = ref<'none' | 'auto' | 'custom'>('none'), exitTargetDraft = ref('')
const appVersion = ref('0.2.0')
const clientVersionDisplay = computed(() => state.value.client_version || appVersion.value)
const relayVersionDisplay = computed(() => state.value.relay_version || '')
const relayHostDisplay = computed(() => {
  const raw = state.value.active_relay || config.relay
  if (!raw) return '未连接中继'
  try {
    const u = new URL(raw.includes('://') ? raw : `wss://${raw}`)
    return u.host
  } catch {
    return raw.split('#')[0]
  }
})
const online = computed(() => state.value.state === 'online')
const active = computed(() => !['disconnected', 'rejected'].includes(state.value.state))
const waiting = computed(() => ['connecting', 'reconnecting', 'vpn_permission_required'].includes(state.value.state))
const statusText = computed(() => online.value ? '已连接' : ['error', 'rejected'].includes(state.value.state) ? '连接异常' : waiting.value ? '连接中' : '未连接')
const visibleError = computed(() => error.value || (['error', 'rejected'].includes(state.value.state) ? state.value.message : ''))
const healthyPeers = computed(() => state.value.peers.filter(p => p.connected).length)
const uptime = computed(() => { const s = state.value.uptime_seconds; return s < 60 ? `${s} 秒` : s < 3600 ? `${Math.floor(s / 60)} 分钟` : `${Math.floor(s / 3600)} 小时 ${Math.floor(s % 3600 / 60)} 分钟` })
const modeLabel = computed(() => {
  const ipPart = config.ip.mode === 'dhcp' ? '自动分配 · DHCP' : '静态地址'
  const devPart = (online.value ? state.value.dev_mode : config.dev_mode) === 'tap' ? 'TAP 二层' : 'TUN 三层'
  return `${devPart} · ${ipPart}`
})
const labels: Record<string, string> = { udp: 'UDP 直连', quic: 'QUIC 直连', tcp: 'TCP 直连', peer_relay: 'P2P 跳板', relay_udp: 'UDP 中继', relay_quic: 'QUIC 中继', relay_tcp: 'TCP 中继' }
const platformNames: Record<string, string> = { windows: 'Windows', linux: 'Linux', macos: 'macOS', android: 'Android', ios: 'iOS' }
const formatPlatform = (p?: string) => (p ? (platformNames[p.toLowerCase()] || p) : '')
const isDirectTransport = (t: string | null) => t === 'udp' || t === 'quic' || t === 'tcp'
const isNegotiating = (peer: Peer) => peer.negotiating ?? (!peer.connected || (!isDirectTransport(peer.transport) && !peer.discovery_complete))
const isSustainedProbe = (peer: Peer) => peer.negotiation_stage === 'sustained_probe' || (!isNegotiating(peer) && peer.connected && !isDirectTransport(peer.transport) && Boolean(peer.discovery_complete))
const connectedPaths = (peer: Peer) => peer.paths.filter(p => p.active || p.healthy)
const rtt = (n: number | null) => n === null ? '—' : n < 1 ? `${n.toFixed(2)}` : n.toFixed(1)
const rate = (n: number) => n < 1024 ? `${Math.round(n)} B/s` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB/s` : `${(n / 1024 / 1024).toFixed(1)} MB/s`
const volume = (n: number) => n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`
let unlisten = () => {}
async function receiveStatus(value: Snapshot) {
  state.value = value
  if (value.state === 'vpn_permission_required' && value.local_ip && !vpnPreparing.value) {
    vpnPreparing.value = true
    try { await bridge.prepareVpn(value.local_ip, value.local_ipv6, config) } catch (e) { error.value = String(e); await bridge.disconnect() } finally { vpnPreparing.value = false }
  }
}
onMounted(async () => { unlisten = await bridge.onStatus(receiveStatus); await receiveStatus(await bridge.snapshot()) })
onMounted(() => { void bridge.version().then(value => { appVersion.value = value }).catch(() => {}) })
onMounted(() => {
  if (!config.node_name) void bridge.defaultNodeName().then(name => { if (!nameEdited.value) config.node_name = name || '我的设备' }).catch(() => { if (!nameEdited.value) config.node_name = '我的设备' })
  void bridge.detectNat().then(value => { natReport.value = value }).finally(() => { natDetecting.value = false }).catch(() => {})
})
onUnmounted(() => unlisten())
function syncRelayFields() {
  const parts = relayInput.value.split(/[,，\n]+/).map(s => s.trim()).filter(Boolean)
  config.relay = parts[0] ?? ''
  config.relays = parts.slice(1)
}
function remember() {
  syncRelayFields()
  localStorage.setItem('d2d-settings', JSON.stringify({
    relay: config.relay.split('#')[0],
    relays: (config.relays ?? []).map(r => r.split('#')[0]),
    network: config.network,
    node_name: config.node_name,
    ip: config.ip,
    dev_mode: config.dev_mode,
    bridge_interface: config.bridge_interface,
    advertise_exit_node: config.advertise_exit_node,
    exit_node: config.exit_node,
  }))
}
async function toggleConnection() {
  if (submitting.value) return
  error.value = ''; submitting.value = true
  try {
    if (active.value) { await bridge.disconnect(); state.value = initialSnapshot() }
    else {
      if (state.value.state === 'rejected') await bridge.disconnect()
      syncRelayFields()
      const invalid = validateConnection(config)
      if (invalid) { error.value = invalid; return }
      config.network = config.network.trim()
      config.node_name = config.node_name.trim()
      remember()
      await bridge.connect(JSON.parse(JSON.stringify(config)))
    }
  } catch (e) { error.value = e instanceof Error ? e.message : String(e) } finally { submitting.value = false }
}
function openIp() {
  Object.assign(ipDraft, structuredClone({ ...defaultIp(), ...config.ip, dns: [...config.ip.dns] }))
  dnsDraft.value = ipDraft.dns.join(', ')
  devModeDraft.value = platform === 'Android' ? 'tun' : (config.dev_mode === 'tap' ? 'tap' : 'tun')
  bridgeDraft.value = config.bridge_interface ?? ''
  advertiseExitDraft.value = Boolean(config.advertise_exit_node)
  const ex = (config.exit_node ?? '').trim()
  if (!ex || ex === 'none') { exitModeDraft.value = 'none'; exitTargetDraft.value = '' }
  else if (ex.toLowerCase() === 'auto') { exitModeDraft.value = 'auto'; exitTargetDraft.value = '' }
  else { exitModeDraft.value = 'custom'; exitTargetDraft.value = ex }
  ipError.value = ''
  ipOpen.value = true
}
function saveIp() {
  ipDraft.address = ipDraft.address?.trim() || null
  ipDraft.pool_start = ipDraft.pool_start?.trim() || null
  ipDraft.pool_end = ipDraft.pool_end?.trim() || null
  ipDraft.ipv6_cidr = ipDraft.ipv6_cidr?.trim() || null
  ipDraft.dns = dnsDraft.value.split(/[,，\s]+/).filter(Boolean)
  ipDraft.cidr = ipDraft.cidr.trim()
  if (exitModeDraft.value === 'custom' && !exitTargetDraft.value.trim()) {
    ipError.value = '请填写出口节点的名称、虚拟 IP 或节点 ID'
    return
  }
  if (bridgeDraft.value.trim() && !/^[a-zA-Z0-9._-]{1,32}$/.test(bridgeDraft.value.trim())) {
    ipError.value = '宿主机网桥接口名称不合法'
    return
  }
  ipError.value = validateIp(ipDraft) ?? ''
  if (ipError.value) return
  config.ip = structuredClone({ ...ipDraft, dns: [...ipDraft.dns] })
  config.dev_mode = platform === 'Android' ? 'tun' : devModeDraft.value
  config.bridge_interface = config.dev_mode === 'tap' ? (bridgeDraft.value.trim() || null) : null
  config.advertise_exit_node = advertiseExitDraft.value
  config.exit_node = exitModeDraft.value === 'none' ? null : exitModeDraft.value === 'auto' ? 'auto' : exitTargetDraft.value.trim()
  remember()
  ipOpen.value = false
}
const exporting = ref(false), exportPath = ref('')
async function exportLogs() {
  exporting.value = true
  try { exportPath.value = await bridge.exportDebug(); ElMessage.success(platform === 'Android' ? '日志已生成，请选择保存或分享' : '日志已保存到下载目录') }
  catch (e) { ElMessage.error(String(e)) } finally { exporting.value = false }
}
async function copyIp(ip: string) { try { await navigator.clipboard.writeText(ip); ElMessage.success(`已复制 ${ip}`) } catch { ElMessage.info('请选中地址后复制') } }
</script>

<template>
  <div class="app-shell">
    <header class="app-header">
      <a class="brand" href="#" aria-label="Dots2Dots 首页" @click.prevent>
        <svg viewBox="0 0 42 42" class="brand-mark" aria-hidden="true"><rect width="42" height="42" rx="13" fill="#386DF0"/><path d="M13 27V20a7 7 0 0 1 7-7h9M13 27h9a7 7 0 0 0 7-7v-7" stroke="white" stroke-width="2.2" fill="none" opacity=".65"/><circle cx="13" cy="27" r="4" fill="white"/><circle cx="29" cy="13" r="4" fill="white"/></svg>
        <span>dots<span class="brand-two">2</span>dots<small>点点相连</small></span>
      </a>
      <div class="header-right"><span class="platform-tag"><el-icon><Cellphone v-if="platform === 'Android'"/><Monitor v-else/></el-icon>{{ platform }}</span><span class="version">客户端 v{{ clientVersionDisplay }}</span></div>
    </header>

    <main>
      <div class="page-intro"><div><p class="eyebrow">你的设备，同一个网络</p><h1>连接，从这里开始。</h1></div><div class="global-state" :class="{ online, pending: waiting, failed: state.state === 'error' }"><span class="status-dot"></span>{{ statusText }}</div></div>
      <div class="workspace-grid">
        <aside class="connection-column">
          <section class="panel connection-panel" aria-labelledby="connection-title">
            <div class="panel-heading"><div class="heading-icon"><el-icon><Connection/></el-icon></div><div><h2 id="connection-title">加入虚拟网络</h2><p>相同的网络名与密码，即可相互连接</p></div></div>
            <el-form label-position="top" :disabled="active || submitting" @submit.prevent>
              <el-form-item label="我的显示名称"><el-input v-model="config.node_name" placeholder="自动获取主机标识，可自行修改" maxlength="48" autocomplete="off" aria-label="我的显示名称" @input="nameEdited = true; remember()" /></el-form-item>
              <el-form-item label="中继服务器 / 集群地址"><el-input v-model="relayInput" placeholder="ws://IP:端口 或多个集群地址用逗号分隔" autocomplete="url" spellcheck="false" :prefix-icon="Link" aria-label="中继服务器地址" clearable @change="remember" /></el-form-item>
              <div class="field-hint">支持填写单个或多个集群中继（逗号分隔），自动测速优选与故障容灾。</div>
              <div class="field-divider"></div>
              <el-form-item label="虚拟网络名"><el-input v-model="config.network" placeholder="给你的网络起个名字" maxlength="128" autocomplete="off" aria-label="虚拟网络名" /></el-form-item>
              <el-form-item label="网络密码"><el-input v-model="config.password" type="password" show-password placeholder="至少 8 个字符" autocomplete="current-password" :prefix-icon="Lock" aria-label="网络密码" @keyup.enter="toggleConnection" /></el-form-item>
            </el-form>
            <el-alert v-if="visibleError" :title="visibleError" type="error" :closable="false" show-icon class="connection-error" />
            <el-button class="connect-button" :class="{ disconnect: active }" :type="active ? 'default' : 'primary'" :loading="submitting" @click="toggleConnection"><el-icon v-if="!submitting"><Connection v-if="!active"/><Link v-else/></el-icon><span>{{ active ? (waiting ? '取消连接' : '断开网络') : '连接网络' }}</span><el-icon v-if="!active && !submitting" class="button-arrow"><ArrowRight/></el-icon></el-button>
            <div class="privacy-note"><el-icon><Lock/></el-icon><span>端到端加密 · 密码仅留在本机内存</span></div>
          </section>

          <section class="panel ip-panel" aria-labelledby="ip-title">
            <div class="ip-panel-title"><h2 id="ip-title">本机网络与高级配置</h2><el-button text :disabled="active" :icon="Setting" @click="openIp">配置</el-button></div>
            <div class="ip-value-row"><span class="mini-dot" :class="{ lit: online }"></span><code>{{ state.local_ip || (config.ip.mode === 'static' ? config.ip.address : '等待自动分配') }}</code><button v-if="state.local_ip" class="icon-button" aria-label="复制本机 IPv4" @click="copyIp(state.local_ip)"><el-icon><CopyDocument/></el-icon></button></div>
            <div v-if="state.local_ipv6 || config.ip.enable_ipv6 !== false" class="ipv6-row"><code>{{ state.local_ipv6 || 'IPv6 双栈 ULA 自动派生' }}</code><button v-if="state.local_ipv6" class="icon-button" aria-label="复制本机 IPv6" @click="copyIp(state.local_ipv6)"><el-icon><CopyDocument/></el-icon></button></div>
            <div class="ip-caption"><span>{{ modeLabel }}</span><code>{{ config.ip.cidr }}</code></div>
            <div v-if="config.advertise_exit_node || (config.exit_node && config.exit_node !== 'none')" class="feature-tags">
              <span v-if="config.advertise_exit_node" class="feature-chip">共享互联网出口</span>
              <span v-if="config.exit_node && config.exit_node !== 'none'" class="feature-chip">{{ state.active_exit_node ? `当前出口: ${state.active_exit_node}` : `出口策略: ${config.exit_node === 'auto' ? '自动优选' : config.exit_node}` }}</span>
            </div>
          </section>
          <section class="panel nat-panel" aria-label="本机 NAT 网络类型"><div class="nat-heading"><h2>NAT 网络类型</h2><span>自动检测 · 只读</span></div><strong>{{ natLabel }}</strong><p>{{ natDetail }}</p></section>
          <p class="automatic-note"><el-icon><Refresh/></el-icon><span>双方确认同一主线路；直连就绪或选定单路中继后，不再额外保活多余的 TCP/UDP 备用中继。</span></p>
        </aside>

        <section class="panel network-panel" aria-labelledby="nodes-title">
          <div class="network-heading">
            <div>
              <h2 id="nodes-title">网络内的设备 <span class="node-count">{{ state.peers.length + (online ? 1 : 0) }}</span></h2>
              <p>{{ online ? config.network : '设备上线后，会在这里相遇' }}</p>
            </div>
            <div class="relay-meta-bar">
              <span class="ver-pill relay-ver" :class="{ active: online }">中继 {{ relayHostDisplay }} <b>{{ relayVersionDisplay ? `v${relayVersionDisplay}` : (online ? '版本未知' : '待连接') }}</b></span>
              <span v-if="(state.relays?.length ?? 0) > 1" class="ver-pill cluster-pill">集群 {{ state.relays?.length }} 节点</span>
              <el-tooltip content="双方共同确认唯一主线路；不重复保活多余备用中继" placement="left"><el-icon class="info-icon"><InfoFilled/></el-icon></el-tooltip>
            </div>
          </div>
          <div class="local-node" :class="{ 'node-online': online }">
            <div class="device-avatar"><el-icon><Cellphone v-if="platform === 'Android'"/><Monitor v-else/></el-icon><span v-if="online" class="avatar-dot"></span></div>
            <div class="node-identity">
              <div class="node-name">
                <span>{{ config.node_name || '我的设备' }}</span>
                <span class="self-tag">本机</span>
                <span class="ver-badge">v{{ clientVersionDisplay }}</span>
                <span v-if="(online ? state.dev_mode : config.dev_mode) === 'tap'" class="mode-badge">TAP 二层</span>
                <span v-if="online ? state.advertise_exit_node : config.advertise_exit_node" class="mode-badge exit-badge">互联网出口</span>
              </div>
              <code>{{ state.local_ip || '尚未分配 IP' }}<template v-if="state.local_ipv6"> · {{ state.local_ipv6 }}</template></code>
            </div>
            <span class="local-status">{{ online ? '已加入' : waiting ? '正在连接…' : '等待连接' }}</span>
          </div>

          <div v-if="state.peers.length" class="peer-list">
            <div class="list-columns"><span>在线节点 / 客户端版本</span><span>线路 / 延迟</span></div>
            <article v-for="peer in state.peers" :key="peer.id" class="peer-item" :class="{ 'is-expanded': expanded === peer.id }">
              <div class="peer-main">
                <span class="branch-dot" :class="{ connected: peer.connected }"></span>
                <div class="peer-device" :title="formatPlatform(peer.platform) || '未知平台'"><el-icon><Cellphone v-if="peer.device_type === 'phone'"/><Monitor v-else/></el-icon></div>
                <div class="node-identity">
                  <div class="node-name-row">
                    <span class="node-name-text">{{ peer.name }}</span>
                    <span class="ver-badge">{{ peer.version ? `v${peer.version}` : '旧版客户端' }}</span>
                    <span v-if="peer.platform" class="self-tag">{{ formatPlatform(peer.platform) }}</span>
                    <span v-if="peer.tap_mode" class="mode-badge">TAP</span>
                    <span v-if="peer.using_as_exit" class="mode-badge exit-active-badge">当前出口</span>
                    <span v-else-if="peer.exit_node" class="mode-badge exit-badge">出口节点</span>
                    <span v-if="isNegotiating(peer)" class="negotiation-badge active-stage"><span class="negotiation-spinner" aria-hidden="true"></span><span>正在协商</span></span>
                    <span v-else-if="isSustainedProbe(peer)" class="negotiation-badge sustained-stage" :title="peer.connection_detail"><span class="sustained-dot" aria-hidden="true"></span><span>{{ peer.negotiation_label || '持续探测 · 大概率无法直连' }}</span></span>
                  </div>
                  <div class="peer-ip">
                    <code>{{ peer.ip }}</code>
                    <button class="icon-button" :aria-label="`复制 ${peer.ip}`" @click="copyIp(peer.ip)"><el-icon><CopyDocument/></el-icon></button>
                    <template v-if="peer.ipv6">
                      <code class="peer-ipv6">{{ peer.ipv6 }}</code>
                      <button class="icon-button" :aria-label="`复制 ${peer.ipv6}`" @click="copyIp(peer.ipv6)"><el-icon><CopyDocument/></el-icon></button>
                    </template>
                  </div>
                  <p v-if="!isNegotiating(peer) && isSustainedProbe(peer)" class="sustained-hint">已完成打洞尝试，当前由{{ peer.transport === 'peer_relay' ? ' P2P 跳板' : '中继' }}稳定通信，后台继续低频探测</p>
                </div>
                <button class="path-button" :aria-expanded="expanded === peer.id" @click="expanded = expanded === peer.id ? null : peer.id">
                  <span class="route-label" :class="{ relayed: peer.transport?.startsWith('relay') || peer.transport === 'peer_relay' }">{{ peer.connected ? (labels[peer.transport || ''] || '已连接') : '正在连接' }}</span>
                  <span class="latency"><b>{{ rtt(peer.rtt_ms) }}</b><small v-if="peer.rtt_ms !== null">ms</small><el-icon><ArrowRight/></el-icon></span>
                </button>
              </div>
              <div v-if="expanded === peer.id" class="path-details">
                <div class="details-caption">已连通线路<span>客户端 {{ peer.version ? `v${peer.version}` : '未知' }} · {{ isDirectTransport(peer.transport) ? '已直连锁定' : isSustainedProbe(peer) ? '持续低频探测中' : '正在协商' }}</span></div>
                <p v-if="!isNegotiating(peer) && peer.connection_detail" class="connection-detail">{{ peer.connection_detail }}</p>
                <template v-if="connectedPaths(peer).length"><div v-for="path in connectedPaths(peer)" :key="path.transport + path.endpoint + (path.local_port || 0) + (path.connection_id || 0)" class="path-row"><span>{{ labels[path.transport] || path.transport }} <span v-if="path.active" class="chosen-label">当前使用</span><span v-else class="standby-label">直连备用</span></span><span>{{ path.rtt_ms !== null ? `${rtt(path.rtt_ms)} ms` : '已连通' }}</span></div></template>
                <div v-else class="path-empty">正在建立加密连接…</div>
                <div class="peer-totals">已发送 {{ volume(peer.tx_bytes) }} <span>已接收 {{ volume(peer.rx_bytes) }}</span><span v-if="peer.mac">虚拟 MAC {{ peer.mac }}</span></div>
              </div>
            </article>
          </div>
          <div v-else class="empty-network"><svg viewBox="0 0 280 130" class="empty-diagram" aria-hidden="true"><path d="M70 65h140" stroke="#D4DEEE" stroke-width="2" stroke-dasharray="5 6"/><path d="M140 65V28M140 65v38" stroke="#DFE6F0" stroke-width="2"/><circle cx="70" cy="65" r="24" fill="#EBF0FA"/><circle cx="70" cy="65" r="8" fill="#A6BAE5"/><circle cx="210" cy="65" r="24" fill="#F0F3F8" stroke="#E0E7F1"/><circle cx="210" cy="65" r="7" fill="#CDD8E9"/><circle cx="140" cy="28" r="6" fill="#E0E7F1"/><circle cx="140" cy="103" r="6" fill="#E0E7F1"/></svg><h3>{{ online ? '等待另一台设备加入' : '让距离，变成同一个局域网' }}</h3><p>{{ online ? '在其他设备填写相同的中继地址、网络名和密码。' : '连接网络后，查看节点 IP、各端版本号和当前线路。' }}</p><span v-if="waiting" class="waiting-hint"><el-icon class="spin"><Refresh/></el-icon>{{ state.message }}</span></div>

          <p v-if="online && state.public_udp_candidates === 0 && state.uptime_seconds >= 6" class="discovery-diagnostic">{{ state.discovery_diagnostic }}</p>
          <div class="debug-panel"><div><b>网络调试</b><p>导出本机与对端完整打洞协商记录（NAT 画像、网关映射、穿洞阶段与选路详情），不包含密码、密钥或应用载荷。</p></div><el-button :loading="exporting" :disabled="!bridge.nativeAvailable || state.state === 'disconnected'" @click="exportLogs">导出网络日志</el-button><code v-if="exportPath">{{ exportPath }}</code></div>
          <TrafficChart :upload="state.tx_bps" :download="state.rx_bps" :connected="online" :uptime="state.uptime_seconds" />
          <div class="network-footer"><div class="footer-status"><el-icon><CircleCheck v-if="online"/><Lock v-else/></el-icon><span>{{ online ? `${healthyPeers} 个节点可达 · 中继 v${relayVersionDisplay || '—'}` : '连接建立后启用加密通道' }}</span></div><div class="traffic"><span><el-icon><ArrowUp/></el-icon>{{ rate(state.tx_bps) }}</span><span><el-icon><ArrowDown/></el-icon>{{ rate(state.rx_bps) }}</span></div></div>
        </section>
      </div>
      <footer class="app-footer"><span><span class="footer-led" :class="{ lit: online }"></span>{{ online ? `已连接 ${uptime}` : '随时连接你的设备' }}</span><span v-if="online">客户端 v{{ clientVersionDisplay }} <i>·</i> 中继 v{{ relayVersionDisplay || '—' }} <i>·</i> {{ state.direct_peers }} 直连 / {{ state.relay_peers }} 中继 <i>·</i> MTU {{ state.mtu }}</span><span v-else>D2D/1 v{{ clientVersionDisplay }} <i>·</i> 私有加密网络</span></footer>
      <div v-if="!bridge.nativeAvailable" class="preview-note"><el-icon><InfoFilled/></el-icon>浏览器界面预览 · 建立网络请运行桌面或 Android 应用</div>
    </main>

    <el-dialog v-model="ipOpen" title="本机网络与高级功能配置" width="560px" class="ip-dialog" :close-on-click-modal="false" align-center>
      <p class="dialog-intro">配置 IPv4 / IPv6 双栈地址、TUN/TAP 二层桥接及互联网出口路由。更改后在下次连接时生效。</p>
      <el-form label-position="top" @submit.prevent="saveIp">
        <div class="pool-grid">
          <el-form-item label="地址分配方式"><el-radio-group v-model="ipDraft.mode"><el-radio-button value="dhcp">自动 DHCP</el-radio-button><el-radio-button value="static">静态 IP</el-radio-button></el-radio-group></el-form-item>
          <el-form-item label="虚拟网卡模式">
            <el-radio-group v-model="devModeDraft" :disabled="platform === 'Android'">
              <el-radio-button value="tun">TUN 三层</el-radio-button>
              <el-radio-button value="tap">TAP 二层桥接</el-radio-button>
            </el-radio-group>
          </el-form-item>
        </div>
        <p v-if="platform === 'Android'" class="dns-hint">Android VpnService 使用 TUN 三层接口，系统内置代理 ARP/NDP 可与桌面端 TAP 二层节点无缝互通。</p>
        <el-form-item v-if="devModeDraft === 'tap' && platform === 'Linux'" label="挂载宿主机网桥接口（可选，Linux）"><el-input v-model="bridgeDraft" placeholder="例如 br0（留空则仅创建独立 TAP 网卡）" /></el-form-item>
        <el-form-item label="IPv4 虚拟网段 / 前缀"><el-input v-model="ipDraft.cidr" placeholder="10.77.0.0/24" aria-label="虚拟网段" /></el-form-item>
        <el-form-item v-if="ipDraft.mode === 'static'" label="本机静态 IPv4"><el-input v-model="ipDraft.address" placeholder="10.77.0.42" aria-label="本机静态 IP" /></el-form-item>
        <div class="pool-grid"><el-form-item label="DHCP 起始地址"><el-input v-model="ipDraft.pool_start" placeholder="自动（网络地址 + 2）" /></el-form-item><el-form-item label="DHCP 结束地址"><el-input v-model="ipDraft.pool_end" placeholder="自动（广播地址 − 1）" /></el-form-item></div>
        <div class="pool-grid">
          <el-form-item label="IPv6 双栈覆盖地址"><el-switch v-model="ipDraft.enable_ipv6" active-text="启用 ULA /64 双栈" /></el-form-item>
          <el-form-item v-if="ipDraft.enable_ipv6" label="自定义 IPv6 /64 网段（可选）"><el-input v-model="ipDraft.ipv6_cidr" placeholder="留空按网络 ID 自动派生 fd00::/64" /></el-form-item>
        </div>
        <div class="field-divider"></div>
        <div class="pool-grid">
          <el-form-item label="作为互联网出口"><el-switch v-model="advertiseExitDraft" active-text="允许组网设备经本机访问公网" /></el-form-item>
          <el-form-item label="使用互联网出口">
            <el-radio-group v-model="exitModeDraft">
              <el-radio-button value="none">关闭</el-radio-button>
              <el-radio-button value="auto">自动优选</el-radio-button>
              <el-radio-button value="custom">指定节点</el-radio-button>
            </el-radio-group>
          </el-form-item>
        </div>
        <el-form-item v-if="exitModeDraft === 'custom'" label="指定出口节点（名称 / 虚拟 IP / 节点 ID）"><el-input v-model="exitTargetDraft" placeholder="例如 office-gateway 或 10.77.0.2" /></el-form-item>
        <el-form-item label="DHCP 租期（秒）"><el-input-number v-model="ipDraft.lease_seconds" :min="60" :max="604800" :step="60" controls-position="right" /><span class="lease-hint">{{ (ipDraft.lease_seconds / 3600).toFixed(1) }} 小时</span></el-form-item>
        <el-form-item label="DNS 服务器（可选）"><el-input v-model="dnsDraft" placeholder="多个 IPv4 地址用逗号分隔" /></el-form-item>
        <p class="dns-hint">未启用互联网出口时只接管虚拟网段；启用互联网出口后，公网流量将加密经出口节点转发。</p>
        <el-alert v-if="ipError" :title="ipError" type="error" show-icon :closable="false" />
      </el-form>
      <template #footer><el-button @click="ipOpen = false">取消</el-button><el-button type="primary" @click="saveIp">保存配置</el-button></template>
    </el-dialog>
  </div>
</template>
