import type { ConnectConfig, IpConfig } from './types'
const bytes = (s: string) => new TextEncoder().encode(s).length
export function ipv4(s: string): number | null {
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) return null
  const octets = s.split('.').map(Number)
  if (octets.some(v => v > 255)) return null
  return (((octets[0] * 256 + octets[1]) * 256 + octets[2]) * 256 + octets[3]) >>> 0
}
function checkRelayUrl(raw: string): boolean {
  try {
    const u = new URL(raw.includes('://') ? raw : `wss://${raw}`)
    return ['ws:', 'wss:', 'http:', 'https:'].includes(u.protocol) && !u.username && !u.password && Boolean(u.hostname)
  } catch {
    return false
  }
}
export function validateIp(c: IpConfig): string | null {
  const [address, mask, extra] = c.cidr.split('/'), prefix = Number(mask), network = ipv4(address)
  if (extra !== undefined || network === null || !mask || !Number.isInteger(prefix) || prefix < 16 || prefix > 29) return '请填写 /16 到 /29 的 IPv4 网段，例如 10.77.0.0/24'
  const size = 2 ** (32 - prefix), end = network + size - 1
  if (network % size !== 0) return 'CIDR 请填写网络地址，例如 10.77.0.0/24'
  if (!((network >>> 24) === 10 || (network >>> 20) === 0xac1 || (network >>> 16) === 0xc0a8)) return '请使用 10、172.16–31 或 192.168 开头的私有网段'
  const usable = (s: string) => { const n = ipv4(s); return n !== null && n > network && n < end }
  if (c.mode === 'static' && (!c.address || !usable(c.address))) return '静态 IP 必须位于所填网段内，且不能是网络地址或广播地址'
  if ((c.pool_start && !usable(c.pool_start)) || (c.pool_end && !usable(c.pool_end))) return 'DHCP 地址池必须位于所填网段内'
  if ((c.pool_start ? ipv4(c.pool_start)! : network + 2) > (c.pool_end ? ipv4(c.pool_end)! : end - 1)) return 'DHCP 起始地址不能大于结束地址'
  if (!Number.isInteger(c.lease_seconds) || c.lease_seconds < 60 || c.lease_seconds > 604800) return '租期应为 60 到 604800 秒'
  if (c.dns.length > 3 || c.dns.some(v => { const n = ipv4(v); return n === null || n === 0 || n === 0xffffffff || n >>> 28 === 14 })) return '最多填写 3 个有效 DNS 地址'
  if (c.ipv6_cidr && c.ipv6_cidr.trim()) {
    const v6 = c.ipv6_cidr.trim()
    if (!/^f[cd][0-9a-fA-F:]{1,36}\/64$/.test(v6)) return 'IPv6 覆盖网段请填写 ULA /64 前缀，例如 fd77:d2d0::/64（留空则自动派生）'
  }
  return null
}
export function validateConnection(c: ConnectConfig): string | null {
  if (!c.node_name.trim() || bytes(c.node_name.trim()) > 96 || /[\u0000-\u001f\u007f]/.test(c.node_name)) return '请填写显示名称（最多 96 字节，不含控制字符）'
  const relayParts = c.relay.split(/[,，\n]+/).map(s => s.trim()).filter(Boolean)
  if (!relayParts.length) return '请填写中继服务器地址'
  const allRelays = [...relayParts, ...(c.relays ?? []).map(s => s.trim()).filter(Boolean)]
  if (allRelays.length > 16) return '最多配置 16 个集群中继节点'
  if (allRelays.some(r => !checkRelayUrl(r))) return '中继服务器地址格式不正确（应使用 ws:// 或 wss://）'
  if (!c.network.trim() || bytes(c.network.trim()) > 128) return '请填写虚拟网络名（最多 128 字节）'
  if ([...c.password].length < 8 || bytes(c.password) > 256) return '网络密码至少 8 个字符，最多 256 字节'
  if (c.bridge_interface && !/^[a-zA-Z0-9._-]{1,32}$/.test(c.bridge_interface.trim())) return '宿主机网桥接口名称不合法'
  return validateIp(c.ip)
}
