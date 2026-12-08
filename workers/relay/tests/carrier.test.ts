import { describe, it, expect, vi } from 'vitest'
import { decodeCarrier, encodeCarrier } from '../src/carrier'
import { NetworkRoom } from '../src/index'

function packet(counter: number) {
  const bytes = new Uint8Array(85)
  bytes.set([45, 50, 68, 1, 3])
  bytes.fill(1, 5, 21)
  bytes.fill(2, 21, 37)
  bytes[52] = counter
  bytes.fill(7, 53)
  return bytes
}
function buffer(bytes: Uint8Array): ArrayBuffer { return bytes.slice().buffer }
describe('bounded carrier framing matches the Rust endpoint', () => {
  it('preserves a single legacy D2D frame without a new prefix', () => {
    const data = packet(1)
    expect(encodeCarrier([data])).toEqual(data)
    expect(decodeCarrier(buffer(data))).toEqual([data])
  })
  it('preserves the order and bytes of 32 independently authenticated frames', () => {
    const frames = Array.from({ length: 32 }, (_, i) => packet(i))
    const encoded = encodeCarrier(frames)
    expect([...encoded.slice(0, 6)]).toEqual([45, 50, 66, 1, 0, 85])
    expect(decodeCarrier(buffer(encoded))).toEqual(frames)
  })
  it('rejects truncation, nesting and empty batches', () => {
    const encoded = encodeCarrier([packet(1), packet(2)])
    expect(() => decodeCarrier(buffer(encoded.slice(0, -1)))).toThrow()
    expect(() => decodeCarrier(buffer(new Uint8Array([45, 50, 66, 1])))).toThrow()
    expect(() => encodeCarrier([encoded])).toThrow()
  })
  it('rejects count overflow, oversized frames and invalid frame types', () => {
    expect(() => encodeCarrier(Array.from({ length: 33 }, () => packet(1)))).toThrow()
    expect(() => decodeCarrier(new ArrayBuffer(70000))).toThrow()
    const invalid = packet(1); invalid[4] = 255
    expect(() => encodeCarrier([invalid])).toThrow()
  })
  it('forwards no binary data when a later frame in a batch forges its source', async () => {
    function socket(id: string) {
      let attachment = {
        network: 'a1'.repeat(32), joined: true, node: id,
        lastSeen: Math.floor(Date.now() / 1000), tokens: 4194304,
        updated: Date.now(), controls: 20, controlUpdated: Date.now(),
      }
      return {
        readyState: 1, send: vi.fn(), close: vi.fn(),
        deserializeAttachment: () => ({ ...attachment }),
        serializeAttachment: (next: typeof attachment) => { attachment = next },
      }
    }
    const source = socket('01'.repeat(16)), destination = socket('02'.repeat(16))
    const context = {
      getWebSockets: () => [source, destination],
      blockConcurrencyWhile: async (callback: () => Promise<void>) => { await callback() },
      storage: { get: async () => undefined },
    } as unknown as DurableObjectState
    const room = new NetworkRoom(context, { NETWORKS: {} as Cloudflare.Env['NETWORKS'] })
    const forged = packet(2); forged[5] = 9
    await room.webSocketMessage(source as unknown as WebSocket, buffer(encodeCarrier([packet(1), forged])))
    expect(source.close).toHaveBeenCalledWith(1008, 'Spoofed source')
    expect(destination.send.mock.calls.filter(([value]) => typeof value !== 'string')).toHaveLength(0)
  })
})
