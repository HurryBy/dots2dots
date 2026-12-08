export interface DebugRecord { id: number; server_ms: number; node: string; kind: string; detail: unknown }
const prohibited = /password|credential|token|secret|private.?key|public_key|proof|ciphertext|payload/i
export function sanitize(value: unknown, depth = 0): unknown {
  if (depth > 7) return '[depth limited]'
  if (typeof value === 'string') return value.slice(0, 1024)
  if (value === null || typeof value === 'boolean' || typeof value === 'number') return value
  if (Array.isArray(value)) return value.slice(0, 128).map(v => sanitize(v, depth + 1))
  if (typeof value === 'object') return Object.fromEntries(Object.entries(value).slice(0, 64).filter(([key]) => !prohibited.test(key)).map(([key, v]) => [key, sanitize(v, depth + 1)]))
  return null
}
export function page(records: DebugRecord[]): { events: DebugRecord[]; next: number | null } {
  const events: DebugRecord[] = []; let bytes = 0
  for (const record of records) {
    const size = new TextEncoder().encode(JSON.stringify(record)).length
    if (bytes + size > 48000 || events.length >= 100) return { events, next: events[events.length - 1]?.id ?? null }
    bytes += size; events.push(record)
  }
  return { events, next: records.length >= 100 ? events[events.length - 1]?.id ?? null : null }
}
