export type DevicePlatform = 'windows' | 'android' | 'macos' | 'linux'
export type TransportType = 'udp' | 'quic' | 'peer_relay' | 'relay_udp' | 'negotiating'

export interface PeerNode {
  id: string
  name: string
  isSelf?: boolean
  platform: DevicePlatform
  ip: string
  ipv6: string
  transport: TransportType
  rttMs: number | null
  jitterMs: number | null
  lossPct: number
  txKbps: number
  rxKbps: number
  version: string
  exitNode?: boolean
  online: boolean
  avatarHue: string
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

export const defaultSettings = (): NetworkSettings => ({
  nodeName: 'Kira-Workstation',
  relayPrimary: 'wss://relay-hk.dots2dots.net:443',
  relayBackup: 'wss://relay-jp.dots2dots.net:443',
  ipMode: 'dhcp',
  staticIp: '10.77.0.18',
  cidr: '10.77.0.0/24',
  enableIpv6: true,
  devMode: 'tun',
})

export const transportMeta: Record<
  TransportType,
  { label: string; short: string; tone: 'direct' | 'relay' | 'probe' }
> = {
  udp: { label: 'UDP 直连', short: 'UDP', tone: 'direct' },
  quic: { label: 'QUIC 直连', short: 'QUIC', tone: 'direct' },
  peer_relay: { label: 'P2P 跳板', short: '跳板', tone: 'relay' },
  relay_udp: { label: 'UDP 中继', short: '中继', tone: 'relay' },
  negotiating: { label: '直连协商', short: '协商', tone: 'probe' },
}

export const platformLabel: Record<DevicePlatform, string> = {
  windows: 'Windows',
  android: 'Android',
  macos: 'macOS',
  linux: 'Linux',
}

export function createInitialPeers(selfName: string, selfPlatform: 'windows' | 'android'): PeerNode[] {
  return [
    {
      id: 'self',
      name: selfName || (selfPlatform === 'android' ? 'Pixel 9 Pro' : 'Kira-Workstation'),
      isSelf: true,
      platform: selfPlatform,
      ip: '10.77.0.12',
      ipv6: 'fd77::c',
      transport: 'udp',
      rttMs: 0.2,
      jitterMs: 0.1,
      lossPct: 0,
      txKbps: 1840,
      rxKbps: 6420,
      version: '0.3.0',
      online: true,
      avatarHue: '#386DF0',
    },
    {
      id: 'peer-1',
      name: 'Studio-RTX4090',
      platform: 'windows',
      ip: '10.77.0.21',
      ipv6: 'fd77::15',
      transport: 'udp',
      rttMs: 11.4,
      jitterMs: 1.2,
      lossPct: 0,
      txKbps: 4120,
      rxKbps: 1280,
      version: '0.3.0',
      exitNode: true,
      online: true,
      avatarHue: '#EEF2F8',
    },
    {
      id: 'peer-2',
      name: 'Lin 的 MacBook',
      platform: 'macos',
      ip: '10.77.0.34',
      ipv6: 'fd77::22',
      transport: 'quic',
      rttMs: 18.7,
      jitterMs: 2.1,
      lossPct: 0,
      txKbps: 860,
      rxKbps: 2150,
      version: '0.3.0',
      online: true,
      avatarHue: '#EEF2F8',
    },
    {
      id: 'peer-3',
      name: 'Galaxy S25 Ultra',
      platform: 'android',
      ip: '10.77.0.45',
      ipv6: 'fd77::2d',
      transport: 'udp',
      rttMs: 26.3,
      jitterMs: 3.4,
      lossPct: 0.1,
      txKbps: 420,
      rxKbps: 910,
      version: '0.3.0',
      online: true,
      avatarHue: '#EEF2F8',
    },
    {
      id: 'peer-4',
      name: 'Home-NAS',
      platform: 'linux',
      ip: '10.77.0.5',
      ipv6: 'fd77::5',
      transport: 'peer_relay',
      rttMs: 34.8,
      jitterMs: 4.0,
      lossPct: 0,
      txKbps: 9200,
      rxKbps: 310,
      version: '0.3.0',
      online: true,
      avatarHue: '#EEF2F8',
    },
    {
      id: 'peer-5',
      name: 'SteamDeck-OLED',
      platform: 'linux',
      ip: '10.77.0.67',
      ipv6: 'fd77::43',
      transport: 'negotiating',
      rttMs: 49.2,
      jitterMs: 6.5,
      lossPct: 0.4,
      txKbps: 140,
      rxKbps: 195,
      version: '0.2.9',
      online: true,
      avatarHue: '#EEF2F8',
    },
  ]
}

export function formatSpeed(kbps: number): string {
  if (kbps >= 1024) return `${(kbps / 1024).toFixed(1)} MB/s`
  return `${Math.round(kbps)} KB/s`
}

export function formatRtt(rtt: number | null): string {
  if (rtt === null) return '--'
  if (rtt < 1) return rtt.toFixed(1)
  return rtt < 10 ? rtt.toFixed(1) : Math.round(rtt).toString()
}
