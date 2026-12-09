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
  ip: IpConfig
  dev_mode?: 'tun' | 'tap'
  bridge_interface?: string | null
  advertise_exit_node?: boolean
  exit_node?: string | null
}
export interface NatReport { kind: string; label: string; detail: string; mapping: string; filtering: string; samples: number }
export interface PathStatus { transport: string; endpoint: string; local_port?: number; connection_id?: number; rtt_ms: number | null; loss_pct: number; active: boolean; healthy: boolean }
export interface RelayStatus { url: string; version: string; rtt_ms: number | null; active: boolean; healthy: boolean }
export interface Peer {
  id: string; name: string; device_type?: string; platform?: string; version?: string
  ip: string; ipv6?: string | null; mac?: string | null; tap_mode?: boolean; exit_node?: boolean; using_as_exit?: boolean
  connected: boolean
  transport: string | null; endpoint: string | null; rtt_ms: number | null; jitter_ms: number | null; loss_pct: number | null
  tx_bytes: number; rx_bytes: number; paths: PathStatus[]; discovery_complete?: boolean; connection_detail?: string
  discovery_probes_sent?: number; keepalives_sent?: number; selection_revision?: number; primary_changes?: number
  negotiating?: boolean; negotiation_stage?: string; negotiation_label?: string; negotiation_progress?: number
}
export interface Snapshot {
  state: string; message: string; node_id: string
  client_version?: string; relay_version?: string; active_relay?: string; relays?: RelayStatus[]
  local_ip: string | null; local_ipv6?: string | null; local_mac?: string | null; dev_mode?: string
  advertise_exit_node?: boolean; active_exit_node?: string | null
  interface_name: string | null
  network: string; peers: Peer[]; tx_bytes: number; rx_bytes: number; tx_bps: number; rx_bps: number
  uptime_seconds: number; reconnects: number; mtu: number; encrypted: boolean; tun_active: boolean
  direct_peers: number; relay_peers: number; dropped_packets: number; key_rotations?: number; nat: string; lease_expires_at: number | null
  discovery_diagnostic?: string; public_udp_candidates?: number
  nat_label?: string; nat_detail?: string; nat_filtering?: string
}
export const defaultIp = (): IpConfig => ({
  mode: 'dhcp', cidr: '10.77.0.0/24', address: null, pool_start: null, pool_end: null, lease_seconds: 3600, dns: [],
  enable_ipv6: true, ipv6_cidr: null, ipv6_address: null,
})
export const initialSnapshot = (): Snapshot => ({
  state: 'disconnected', message: '尚未连接网络', node_id: '', client_version: '0.2.0', relay_version: '', active_relay: '', relays: [],
  local_ip: null, local_ipv6: null, local_mac: null, dev_mode: 'tun', advertise_exit_node: false, active_exit_node: null,
  interface_name: null, network: '', peers: [], tx_bytes: 0, rx_bytes: 0, tx_bps: 0, rx_bps: 0,
  uptime_seconds: 0, reconnects: 0, mtu: 1280, encrypted: false, tun_active: false, direct_peers: 0, relay_peers: 0, dropped_packets: 0, nat: 'unknown', lease_expires_at: null,
})
