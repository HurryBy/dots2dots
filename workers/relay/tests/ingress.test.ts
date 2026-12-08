import { describe, expect, it, vi } from 'vitest'
import worker from '../src/index'

const network = 'a1'.repeat(32)
function fixture(token: string | undefined = 'local-test-token') {
  const roomFetch = vi.fn(async (_request: Request) => new Response(null, { status: 204 }))
  const idFromName = vi.fn((name: string) => name)
  const get = vi.fn(() => ({ fetch: roomFetch }))
  const env = { NETWORKS: { idFromName, get } as unknown as Cloudflare.Env['NETWORKS'], RELAY_TOKEN: token }
  return { env, idFromName, get, roomFetch }
}
function request(token?: string, id = network) {
  const headers = new Headers({ Upgrade: 'websocket', 'X-D2D-Network': 'forged-room' })
  if (token) headers.set('Authorization', `Bearer ${token}`)
  return new Request(`https://relay.test/connect?network=${id}`, { headers })
}

describe('Worker ingress authorization precedes Durable Object creation', () => {
  it('rejects missing or incorrect relay credentials without allocating a room', async () => {
    const f = fixture()
    expect((await worker.fetch(request(), f.env)).status).toBe(401)
    expect((await worker.fetch(request('wrong-token'), f.env)).status).toBe(401)
    expect(f.idFromName).not.toHaveBeenCalled()
    expect(f.get).not.toHaveBeenCalled()
  })
  it('rejects invalid network identifiers even for an authorized client', async () => {
    const f = fixture()
    expect((await worker.fetch(request('local-test-token', 'arbitrary-name'), f.env)).status).toBe(400)
    expect(f.idFromName).not.toHaveBeenCalled()
  })
  it('derives the room from the validated identifier and overwrites forged routing headers', async () => {
    const f = fixture()
    expect((await worker.fetch(request('local-test-token'), f.env)).status).toBe(204)
    expect(f.idFromName).toHaveBeenCalledWith(network)
    const forwarded = f.roomFetch.mock.calls[0]?.[0] as Request | undefined
    expect(forwarded?.headers.get('X-D2D-Network')).toBe(network)
  })
  it('returns a health response without creating network state', async () => {
    const f = fixture()
    const response = await worker.fetch(new Request('https://relay.test/health'), f.env)
    expect(response.status).toBe(200)
    expect(await response.json()).toMatchObject({ protocol: 1, transport: 'wss' })
    expect(f.get).not.toHaveBeenCalled()
  })
  it('returns caller IP from /whoami without touching Durable Objects', async () => {
    const f = fixture()
    const response = await worker.fetch(
      new Request('https://relay.test/whoami', { headers: { 'CF-Connecting-IP': '198.51.100.42' } }),
      f.env,
    )
    expect(response.status).toBe(200)
    expect(await response.json()).toEqual({ ip: '198.51.100.42' })
    expect(f.get).not.toHaveBeenCalled()
  })
})
