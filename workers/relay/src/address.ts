export interface IpConfig {
  mode: 'dhcp' | 'static'; cidr: string; address: string | null
  pool_start: string | null; pool_end: string | null; lease_seconds: number; dns: string[]
}
export interface Lease { node: string; address: string; expires_at: number; is_static: boolean }
export interface Stored { policy?: IpConfig; leases: Record<string, Lease> }
export function ipNumber(value: string): number {
  if (typeof value !== 'string' || !/^(\d{1,3}\.){3}\d{1,3}$/.test(value)) throw new Error('无效的 IPv4 地址')
  const parts = value.split('.').map(Number)
  if (parts.some(n => n > 255)) throw new Error('无效的 IPv4 地址')
  return (((parts[0] * 256 + parts[1]) * 256 + parts[2]) * 256 + parts[3]) >>> 0
}
export function ipString(n: number): string { return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.') }
export function policy(config: IpConfig) {
  if (!config || !['dhcp', 'static'].includes(config.mode)) throw new Error('无效的 IP 模式')
  const [address, prefixText, extra] = (config.cidr ?? '').split('/')
  const prefix = Number(prefixText); const network = ipNumber(address)
  if (extra !== undefined || !Number.isInteger(prefix) || prefix < 16 || prefix > 29) throw new Error('网段前缀须为 /16 到 /29')
  const size = 2 ** (32 - prefix)
  if (network % size !== 0) throw new Error('CIDR 必须填写网络地址')
  const privateIp = (network >>> 24) === 10 || (network >>> 20) === 0xac1 || (network >>> 16) === 0xc0a8
  if (!privateIp) throw new Error('虚拟网段必须使用 RFC1918 私有地址')
  const broadcast = network + size - 1
  const start = config.pool_start ? ipNumber(config.pool_start) : network + 2
  const end = config.pool_end ? ipNumber(config.pool_end) : broadcast - 1
  if (start <= network || end >= broadcast || start > end) throw new Error('无效的 DHCP 地址池')
  if (!Number.isInteger(config.lease_seconds) || config.lease_seconds < 60 || config.lease_seconds > 604800) throw new Error('租期须为 60–604800 秒')
  if (!Array.isArray(config.dns) || config.dns.length > 3) throw new Error('最多填写 3 个 DNS 地址')
  for (const dns of config.dns) { const n = ipNumber(dns); if (n === 0 || n === 0xffffffff || n >>> 28 === 14) throw new Error('无效的 DNS 地址') }
  if (config.mode === 'static') { const n = ipNumber(config.address ?? ''); if (n <= network || n >= broadcast) throw new Error('静态地址不在可用网段内') }
  return { network, broadcast, prefix, start, end, signature: JSON.stringify([config.cidr, start, end, config.lease_seconds, config.dns]) }
}
export function allocate(state: Stored, node: string, config: IpConfig, now: number): Lease {
  const p = policy(config)
  for (const [id, lease] of Object.entries(state.leases)) if (lease.expires_at <= now) delete state.leases[id]
  if (!state.leases[node] && Object.keys(state.leases).length >= 512) throw new Error('租约缓存已满；请等待离线租约过期')
  if (state.policy && policy(state.policy).signature !== p.signature) throw new Error('网络地址策略不同；请使用相同网段、地址池、租期及 DNS')
  const old = state.leases[node]
  if (old && ((config.mode === 'dhcp' && !old.is_static) || (config.mode === 'static' && old.address === config.address))) {
    old.expires_at = now + config.lease_seconds; old.is_static = config.mode === 'static'; return old
  }
  const used = new Set(Object.values(state.leases).filter(l => l.node !== node).map(l => l.address))
  let address = config.address
  if (config.mode === 'static') { if (!address || used.has(address)) throw new Error('静态 IP 已被其他节点占用') }
  else {
    const span = p.end - p.start + 1, offset = Number.parseInt(node.slice(0, 8), 16) % span
    address = null
    for (let i = 0; i < span; i++) { const candidate = ipString(p.start + (offset + i) % span); if (!used.has(candidate)) { address = candidate; break } }
    if (!address) throw new Error('DHCP 地址池已满')
  }
  state.policy ??= config
  return state.leases[node] = { node, address: address!, expires_at: now + config.lease_seconds, is_static: config.mode === 'static' }
}
