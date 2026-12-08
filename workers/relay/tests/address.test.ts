import { describe, it, expect } from 'vitest'
import { allocate, policy, type IpConfig, type Stored } from '../src/address'
const config: IpConfig = { mode: 'dhcp', cidr: '10.77.0.0/24', address: null, pool_start: null, pool_end: null, lease_seconds: 3600, dns: [] }
describe('lease authority matches Rust semantics', () => {
  it('allocates unique stable leases and respects static reservations', () => {
    const state: Stored = { leases: {} }
    const fixed = allocate(state, '01'.repeat(16), { ...config, mode: 'static', address: '10.77.0.42' }, 100)
    expect(() => allocate(state, '02'.repeat(16), { ...config, mode: 'static', address: fixed.address }, 100)).toThrow()
    for (let i = 2; i < 120; i++) allocate(state, i.toString(16).padStart(2, '0').repeat(16), config, 100)
    expect(new Set(Object.values(state.leases).map(l => l.address)).size).toBe(119)
    const before = state.leases['07'.repeat(16)].address
    expect(allocate(state, '07'.repeat(16), config, 200).address).toBe(before)
  })
  it('rejects public subnets and invalid static addresses', () => {
    expect(() => policy({ ...config, cidr: '8.8.8.0/24' })).toThrow()
    expect(() => policy({ ...config, cidr: '10.77.0.1/24' })).toThrow()
    expect(() => policy({ ...config, mode: 'static', address: '10.77.0.255' })).toThrow()
  })
  it('keeps incompatible clients out of an existing network', () => {
    const state: Stored = { leases: {} }; allocate(state, '01'.repeat(16), config, 1)
    expect(() => allocate(state, '02'.repeat(16), { ...config, cidr: '10.88.0.0/24' }, 2)).toThrow()
  })
  it('expires leases and reports exhaustion', () => {
    const state: Stored = { leases: {} }, tiny = { ...config, pool_start: '10.77.0.2', pool_end: '10.77.0.2' }
    allocate(state, '01'.repeat(16), tiny, 0)
    expect(() => allocate(state, '02'.repeat(16), tiny, 1)).toThrow()
    expect(allocate(state, '02'.repeat(16), tiny, 3601).address).toBe('10.77.0.2')
  })
})
