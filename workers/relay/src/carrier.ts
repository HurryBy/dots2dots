/** WebSocket carrier only. Individual D2D frames remain separately authenticated. */
export const MAX_FRAME = 2048
export const MAX_PACKETS = 32
export const MAX_CARRIER = 4 + MAX_PACKETS * (2 + MAX_FRAME)
const magic = [45, 50, 66, 1]

function validateFrame(bytes: Uint8Array) {
  if (bytes.length < 53 || bytes.length > MAX_FRAME || bytes[0] !== 45 || bytes[1] !== 50 || bytes[2] !== 68 || bytes[3] !== 1 || bytes[4] < 1 || bytes[4] > 3) {
    throw new Error('Invalid D2D frame')
  }
}

export function decodeCarrier(message: ArrayBuffer): Uint8Array[] {
  const bytes = new Uint8Array(message)
  if (bytes.length > MAX_CARRIER) throw new Error('Carrier too large')
  if (!magic.every((value, index) => bytes[index] === value)) {
    validateFrame(bytes)
    return [bytes]
  }
  const packets: Uint8Array[] = []
  let cursor = 4
  while (cursor < bytes.length) {
    if (packets.length >= MAX_PACKETS || cursor + 2 > bytes.length) throw new Error('Invalid carrier length or count')
    const length = bytes[cursor] * 256 + bytes[cursor + 1]
    cursor += 2
    if (length < 53 || length > MAX_FRAME || length > bytes.length - cursor) throw new Error('Truncated carrier frame')
    const frame = bytes.subarray(cursor, cursor + length)
    validateFrame(frame)
    packets.push(frame)
    cursor += length
  }
  if (!packets.length) throw new Error('Empty carrier')
  return packets
}

export function encodeCarrier(packets: Uint8Array[]): Uint8Array {
  if (!packets.length || packets.length > MAX_PACKETS) throw new Error('Invalid carrier packet count')
  for (const frame of packets) validateFrame(frame)
  if (packets.length === 1) return packets[0]
  const result = new Uint8Array(4 + packets.reduce((sum, frame) => sum + frame.length + 2, 0))
  result.set(magic)
  let cursor = 4
  for (const frame of packets) {
    result[cursor++] = frame.length >> 8
    result[cursor++] = frame.length & 255
    result.set(frame, cursor)
    cursor += frame.length
  }
  return result
}
