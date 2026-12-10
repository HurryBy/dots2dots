export type DevicePlatform = 'windows' | 'android' | 'macos' | 'linux'
export type TransportType =
  | 'udp'
  | 'quic'
  | 'tcp'
  | 'peer_relay'
  | 'relay_udp'
  | 'relay_quic'
  | 'relay_tcp'
  | 'negotiating'

export interface IpConfig {
  mode: 'dhcp' | 'static'
  cidr: string
  address: string | null
  pool_start: string | null
  pool_end: string | null
  lease_seconds: number
  dns: string[]
  enable_ipv6?: boolean
  ipv6_cidr?: string | null
  ipv6_address?: string | null
}
export interface ConnectConfig {
  relay: string
  relays?: string[]
  network: string
  password: string
  node_name: string
  room_action?: 'auto' | 'create' | 'join'
  ip: IpConfig
  dev_mode?: 'tun' | 'tap'
  bridge_interface?: string | null
  advertise_exit_node?: boolean
  exit_node?: string | null
}
export interface NatReport {
  kind: string
  label: string
  detail: string
  mapping: string
  filtering: string
  samples: number
}
export interface PathStatus {
  transport: string
  endpoint: string
  local_port?: number
  connection_id?: number
  rtt_ms: number | null
  loss_pct: number
  active: boolean
  healthy: boolean
}
export interface RelayStatus {
  url: string
  version: string
  rtt_ms: number | null
  active: boolean
  healthy: boolean
}
export interface Peer {
  id: string
  name: string
  device_type?: string
  platform?: string
  version?: string
  ip: string
  ipv6?: string | null
  mac?: string | null
  tap_mode?: boolean
  exit_node?: boolean
  using_as_exit?: boolean
  connected: boolean
  transport: string | null
  endpoint: string | null
  rtt_ms: number | null
  jitter_ms: number | null
  loss_pct: number | null
  tx_bytes: number
  rx_bytes: number
  tx_bps?: number
  rx_bps?: number
  paths: PathStatus[]
  discovery_complete?: boolean
  connection_detail?: string
  discovery_probes_sent?: number
  keepalives_sent?: number
  selection_revision?: number
  primary_changes?: number
  negotiating?: boolean
  negotiation_stage?: string
  negotiation_label?: string
  negotiation_progress?: number
  is_owner?: boolean
}
export interface Snapshot {
  state: string
  message: string
  node_id: string
  client_version?: string
  relay_version?: string
  active_relay?: string
  relays?: RelayStatus[]
  local_ip: string | null
  local_ipv6?: string | null
  local_mac?: string | null
  dev_mode?: string
  advertise_exit_node?: boolean
  active_exit_node?: string | null
  interface_name: string | null
  network: string
  peers: Peer[]
  tx_bytes: number
  rx_bytes: number
  tx_bps: number
  rx_bps: number
  uptime_seconds: number
  reconnects: number
  mtu: number
  encrypted: boolean
  tun_active: boolean
  direct_peers: number
  relay_peers: number
  dropped_packets: number
  key_rotations?: number
  nat: string
  lease_expires_at: number | null
  discovery_diagnostic?: string
  public_udp_candidates?: number
  nat_label?: string
  nat_detail?: string
  nat_filtering?: string
  turbo_mode?: boolean
  room_owner?: string | null
  is_room_owner?: boolean
}

export interface PeerNode {
  id: string
  name: string
  isSelf?: boolean
  isOwner?: boolean
  platform: DevicePlatform
  ip: string
  ipv6: string
  transport: TransportType
  rttMs: number | null
  jitterMs: number | null
  lossPct: number
  txBps: number
  rxBps: number
  version: string
  exitNode?: boolean
  online: boolean
  negotiating?: boolean
  negotiationLabel?: string
  negotiationProgress?: number
  connectionDetail?: string
}

export interface NetworkSettings {
  nodeName: string
  relayPrimary: string
  relayBackup: string
  ipMode: 'dhcp' | 'static'
  staticIp: string
  cidr: string
  enableIpv6: boolean
  devMode: 'tun' | 'tap'
}

export const transportMeta: Record<
  TransportType,
  { label: string; short: string; tone: 'direct' | 'relay' | 'probe' }
> = {
  udp: { label: 'UDP 直连', short: 'UDP', tone: 'direct' },
  quic: { label: 'QUIC 直连', short: 'QUIC', tone: 'direct' },
  tcp: { label: 'TCP 直连', short: 'TCP', tone: 'direct' },
  peer_relay: { label: 'P2P 跳板', short: '跳板', tone: 'relay' },
  relay_udp: { label: 'UDP 中继', short: '中继', tone: 'relay' },
  relay_quic: { label: 'QUIC 中继', short: '中继', tone: 'relay' },
  relay_tcp: { label: 'TCP 中继', short: '中继', tone: 'relay' },
  negotiating: { label: '直连协商', short: '协商', tone: 'probe' },
}

export function formatSpeedBps(bps: number): string {
  if (bps >= 1024 * 1024) return `${(bps / 1024 / 1024).toFixed(1)} MB/s`
  if (bps >= 1024) return `${(bps / 1024).toFixed(1)} KB/s`
  return `${Math.round(bps)} B/s`
}

export function formatRtt(rtt: number | null): string {
  if (rtt === null) return '--'
  if (rtt < 1) return rtt.toFixed(1)
  return rtt < 10 ? rtt.toFixed(1) : Math.round(rtt).toString()
}

export function normalizePlatform(raw?: string): DevicePlatform {
  const s = (raw || '').toLowerCase()
  if (s.includes('android')) return 'android'
  if (s.includes('mac') || s.includes('darwin') || s.includes('ios')) return 'macos'
  if (s.includes('linux')) return 'linux'
  return 'windows'
}

export const defaultIp = (): IpConfig => ({
  mode: 'dhcp',
  cidr: '10.77.0.0/24',
  address: null,
  pool_start: null,
  pool_end: null,
  lease_seconds: 3600,
  dns: [],
  enable_ipv6: true,
  ipv6_cidr: null,
  ipv6_address: null,
})

export const initialSnapshot = (): Snapshot => ({
  state: 'disconnected',
  message: '尚未连接网络',
  node_id: '',
  client_version: '0.3.0',
  relay_version: '',
  active_relay: '',
  relays: [],
  local_ip: null,
  local_ipv6: null,
  local_mac: null,
  dev_mode: 'tun',
  advertise_exit_node: false,
  active_exit_node: null,
  interface_name: null,
  network: '',
  peers: [],
  tx_bytes: 0,
  rx_bytes: 0,
  tx_bps: 0,
  rx_bps: 0,
  uptime_seconds: 0,
  reconnects: 0,
  mtu: 1280,
  encrypted: false,
  tun_active: false,
  direct_peers: 0,
  relay_peers: 0,
  dropped_packets: 0,
  nat: 'unknown',
  lease_expires_at: null,
  turbo_mode: false,
  room_owner: null,
  is_room_owner: false,
})
