import { describe, expect, it, vi } from 'vitest'
import { issueAdmission, verifyAdmission } from '../src/admission'
import worker from '../src/index'

const scope = { network: 'a1'.repeat(32), node: 'b2'.repeat(16), client: '192.0.2.5', host: 'relay.test' }
const secret = 'server-only-signing-secret'
function request(token?: string) {
  const headers = new Headers({ Upgrade: 'websocket', 'CF-Connecting-IP': scope.client, 'X-D2D-Admitted-Node': 'forged' })
  if (token) headers.set('Authorization', `Bearer ${token}`)
  return new Request(`https://${scope.host}/connect?network=${scope.network}&node=${scope.node}`, { headers })
}
function fixture(allowed = true) {
  const room = vi.fn(async (_r: Request) => new Response(null, { status: 204 }))
  const env = { NETWORKS: { idFromName: vi.fn((s: string) => s), get: vi.fn(() => ({ fetch: room })) } as unknown as Cloudflare.Env['NETWORKS'],
    AUTO_ADMISSION: 'true', RELAY_TOKEN: secret, ADMISSION_LIMIT: { limit: vi.fn(async () => ({ success: allowed })) } }
  return { env, room }
}
describe('automatic public-address admission', () => {
  it('issues no long-lived secret and creates no room before ticket verification', async () => {
    const f = fixture()
    const first = await worker.fetch(request(), f.env)
    expect(first.status).toBe(401)
    const ticket = first.headers.get('X-D2D-Admission')!
    expect(ticket).toMatch(/^v1\./)
    expect(ticket).not.toContain(secret)
    expect(first.headers.get('Cache-Control')).toBe('no-store')
    expect(f.room).not.toHaveBeenCalled()
    expect((await worker.fetch(request(ticket), f.env)).status).toBe(204)
    expect(f.room.mock.calls[0]![0].headers.get('X-D2D-Admitted-Node')).toBe(scope.node)
  })
  it('binds tickets to host, room, identity and connecting IP; rejects expiry and tampering', async () => {
    const ticket = await issueAdmission(secret, scope, 1800000000)
    expect(await verifyAdmission(secret, ticket, scope, 1800000010)).toBe(true)
    expect(await verifyAdmission(secret, ticket, scope, 1800000120)).toBe(false)
    for (const field of ['network', 'node', 'client', 'host'] as const) {
      expect(await verifyAdmission(secret, ticket, { ...scope, [field]: 'other' }, 1800000010)).toBe(false)
    }
    expect(await verifyAdmission('wrong-secret', ticket, scope, 1800000010)).toBe(false)
    expect(await verifyAdmission(secret, ticket.slice(0,-1)+(ticket.endsWith('0')?'1':'0'), scope, 1800000010)).toBe(false)
  })
  it('rate limits automatic admission before creating a Durable Object', async () => {
    const f = fixture(false)
    expect((await worker.fetch(request(), f.env)).status).toBe(429)
    expect(f.room).not.toHaveBeenCalled()
  })
  it('rejects forged tickets and removes untrusted admission headers from legacy requests', async () => {
    const f = fixture()
    expect((await worker.fetch(request('v1.forged'), f.env)).status).toBe(401)
    expect(f.room).not.toHaveBeenCalled()
    expect((await worker.fetch(request(secret), f.env)).status).toBe(204)
    expect(f.room.mock.calls[0]![0].headers.has('X-D2D-Admitted-Node')).toBe(false)
  })
})
