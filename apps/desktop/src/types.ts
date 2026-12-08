export interface IpConfig { mode: 'dhcp' | 'static'; cidr: string; address: string | null; pool_start: string | null; pool_end: string | null; lease_seconds: number; dns: string[] }
export interface ConnectConfig { relay: string; network: string; password: string; node_name: string; ip: IpConfig }
export interface NatReport { kind: string; label: string; detail: string; mapping: string; filtering: string; samples: number }
export interface PathStatus { transport: string; endpoint: string; local_port?: number; connection_id?: number; rtt_ms: number | null; loss_pct: number; active: boolean; healthy: boolean }
export interface Peer {
  id: string; name: string; device_type?: string; platform?: string; ip: string; connected: boolean
  transport: string | null; endpoint: string | null; rtt_ms: number | null; jitter_ms: number | null; loss_pct: number | null
  tx_bytes: number; rx_bytes: number; paths: PathStatus[]; discovery_complete?: boolean; connection_detail?: string
  discovery_probes_sent?: number; keepalives_sent?: number; selection_revision?: number; primary_changes?: number
  negotiating?: boolean; negotiation_stage?: string; negotiation_label?: string; negotiation_progress?: number
}
export interface Snapshot {
  state: string; message: string; node_id: string; local_ip: string | null; interface_name: string | null
  network: string; peers: Peer[]; tx_bytes: number; rx_bytes: number; tx_bps: number; rx_bps: number
  uptime_seconds: number; reconnects: number; mtu: number; encrypted: boolean; tun_active: boolean
  direct_peers: number; relay_peers: number; dropped_packets: number; key_rotations?: number; nat: string; lease_expires_at: number | null
  discovery_diagnostic?: string; public_udp_candidates?: number
  nat_label?: string; nat_detail?: string; nat_filtering?: string
}
export const defaultIp = (): IpConfig => ({ mode: 'dhcp', cidr: '10.77.0.0/24', address: null, pool_start: null, pool_end: null, lease_seconds: 3600, dns: [] })
export const initialSnapshot = (): Snapshot => ({ state: 'disconnected', message: '尚未连接网络', node_id: '', local_ip: null, interface_name: null, network: '', peers: [], tx_bytes: 0, rx_bytes: 0, tx_bps: 0, rx_bps: 0, uptime_seconds: 0, reconnects: 0, mtu: 1280, encrypted: false, tun_active: false, direct_peers: 0, relay_peers: 0, dropped_packets: 0, nat: 'unknown', lease_expires_at: null })
