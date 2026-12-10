import { invoke, isTauri } from '@tauri-apps/api/core'
import { getVersion } from '@tauri-apps/api/app'
import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import type { ConnectConfig, Snapshot, NatReport } from './types'
import { initialSnapshot } from './types'

export const nativeAvailable = isTauri()
export async function version(): Promise<string> {
  return nativeAvailable ? getVersion() : '0.2.5'
}
export async function defaultNodeName(): Promise<string> {
  return nativeAvailable ? invoke('default_node_name') : '我的设备'
}
export async function detectNat(): Promise<NatReport> {
  return nativeAvailable
    ? invoke('detect_nat')
    : {
        kind: 'unknown',
        label: '应用内自动检测',
        detail: '浏览器预览无法检测本机 UDP NAT。',
        mapping: 'unknown',
        filtering: 'unknown',
        samples: 0,
      }
}
export async function connect(config: ConnectConfig) {
  if (!nativeAvailable) {
    throw new Error('请在 Dots2Dots 应用中连接网络。此页面是界面预览，无法创建系统虚拟网卡。')
  }
  await invoke('connect_network', { config })
}
export async function disconnect() {
  if (nativeAvailable) await invoke('disconnect_network')
}
export async function setTurboMode(enabled: boolean): Promise<void> {
  if (nativeAvailable) await invoke('set_turbo_mode', { enabled })
}
export async function snapshot(): Promise<Snapshot> {
  return nativeAvailable ? invoke('get_status') : initialSnapshot()
}
export async function onStatus(callback: (s: Snapshot) => void): Promise<UnlistenFn> {
  if (!nativeAvailable) return () => {}
  return listen<Snapshot>('network-status', (event) => callback(event.payload))
}
export async function prepareVpn(
  ip: string,
  ipv6: string | null | undefined,
  config: ConnectConfig
) {
  const useExit = Boolean(
    config.exit_node && config.exit_node.trim() && config.exit_node !== 'none'
  )
  await invoke('prepare_vpn', {
    address: ip,
    ip: config.ip,
    ipv6: ipv6 ?? null,
    useExitNode: useExit,
  })
}

export async function exportDebug(): Promise<string> {
  return invoke('export_debug')
}
