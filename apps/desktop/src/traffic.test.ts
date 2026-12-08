import { describe, expect, it } from 'vitest'
import { appendTraffic, trafficScale } from './traffic'
describe('real traffic history', () => {
  it('bounds history and inserts zeroes for missing seconds instead of inventing traffic', () => {
    const initial = appendTraffic([], 100000, 1024, 2048)
    expect(initial).toHaveLength(60)
    const next = appendTraffic(initial, 103000, 4096, 8192)
    expect(next).toHaveLength(60)
    expect(next.slice(-3)).toEqual([{ second: 101, upload: 0, download: 0 }, { second: 102, upload: 0, download: 0 }, { second: 103, upload: 4096, download: 8192 }])
    expect(appendTraffic(next, 300000, 0, 0).every(p => p.upload === 0 && p.download === 0)).toBe(true)
  })
  it('updates a second once and never produces an invalid chart scale', () => {
    const a = appendTraffic([], 100000, Number.NaN, -1)
    const b = appendTraffic(a, 100500, 0, Number.POSITIVE_INFINITY)
    expect(b).toHaveLength(60)
    expect(b[b.length - 1]).toEqual({ second: 100, upload: 0, download: 0 })
    expect(trafficScale(b)).toBe(1024)
  })
})
