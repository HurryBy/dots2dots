import { describe, expect, it } from 'vitest'
import { authorize, credentialDigest } from '../src/room-auth'
import { sanitize, page } from '../src/debug'
describe('named rooms and diagnostics', () => {
  it('rejects the wrong password and locks only the device after three attempts', async () => {
    const good = await credentialDigest('correct'), bad = await credentialDigest('wrong')
    let state = authorize(undefined, 'owner', good).state
    for (let i = 0; i < 3; i++) { const result = authorize(state, 'bad', bad); state = result.state; expect(result.error).toContain('密码错误') }
    expect(authorize(state, 'bad', good).error).toContain('已锁定')
    expect(authorize(state, 'owner', good).error).toBeUndefined()
    expect(authorize(state, 'other', good).error).toBeUndefined()
    expect(JSON.stringify(state)).not.toContain('correct')
  })
  it('strips credentials recursively and bounds export pages', () => {
    expect(sanitize({ password: 'bad', node: 'a', detail: { token: 'bad', public_key: 'bad', endpoint: '1.2.3.4:9' } })).toEqual({ node: 'a', detail: { endpoint: '1.2.3.4:9' } })
    const records = Array.from({ length: 100 }, (_, i) => ({ id: i + 1, server_ms: 1, node: 'a', kind: 'test', detail: 'x'.repeat(1000) }))
    const result = page(records)
    expect(result.events.length).toBeLessThan(100)
    expect(result.next).toBe(result.events[result.events.length - 1]?.id)
  })
})
