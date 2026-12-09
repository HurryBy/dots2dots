import { describe, it, expect } from 'vitest'
import { validateConnection, validateIp } from './validation'
import { defaultIp } from './types'
describe('network form validation', () => {
  it('checks CIDR and broadcast/static conflicts', () => {
    expect(validateIp(defaultIp())).toBeNull()
    expect(validateIp({ ...defaultIp(), cidr: '10.77.0.1/24' })).not.toBeNull()
    expect(validateIp({ ...defaultIp(), mode: 'static', address: '10.77.0.255' })).not.toBeNull()
    expect(validateIp({ ...defaultIp(), mode: 'static', address: '10.77.0.42' })).toBeNull()
  })
  it('rejects malformed relay schemes and short passwords', () => {
    const config = { relay: 'wss://relay.example.com', network: 'private', password: 'eightchars', node_name: '我的电脑', ip: defaultIp() }
    expect(validateConnection(config)).toBeNull()
    expect(validateConnection({ ...config, relay: 'ws://117.72.222.251:6969' })).toBeNull()
    expect(validateConnection({ ...config, relay: '117.72.222.251:6969' })).toBeNull()
    expect(validateConnection({ ...config, password: 'short' })).not.toBeNull()
    expect(validateConnection({ ...config, relay: 'javascript:alert(1)' })).not.toBeNull()
    expect(validateConnection({ ...config, node_name: ' ' })).not.toBeNull()
    expect(validateConnection({ ...config, node_name: '名'.repeat(33) })).not.toBeNull()
  })
  it('rejects wrong order in a custom DHCP pool', () => {
    expect(validateIp({ ...defaultIp(), pool_start: '10.77.0.80', pool_end: '10.77.0.20' })).not.toBeNull()
  })
  it('validates multi-relay cluster URLs and ULA IPv6 /64 prefix', () => {
    const config = {
      relay: 'ws://117.72.222.251:6969, wss://backup-relay.example.com',
      relays: ['wss://relay-eu.example.com'],
      network: 'private',
      password: 'eightchars',
      node_name: '我的电脑',
      ip: { ...defaultIp(), enable_ipv6: true, ipv6_cidr: 'fd77:d2d0::/64' },
    }
    expect(validateConnection(config)).toBeNull()
    expect(validateIp({ ...defaultIp(), ipv6_cidr: '2001:db8::/48' })).not.toBeNull()
  })
})
