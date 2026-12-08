export interface TrafficSample { second: number; upload: number; download: number }
export const TRAFFIC_SECONDS = 60
export const safeRate = (value: number) => Number.isFinite(value) && value > 0 ? value : 0
export function appendTraffic(previous: TrafficSample[], now: number, upload: number, download: number): TrafficSample[] {
  const second = Math.floor(now / 1000)
  const samples = previous.filter(p => p.second > second - TRAFFIC_SECONDS && p.second < second)
  const last = samples[samples.length - 1]?.second ?? second - TRAFFIC_SECONDS
  for (let s = Math.max(last + 1, second - TRAFFIC_SECONDS + 1); s < second; s++) samples.push({ second: s, upload: 0, download: 0 })
  samples.push({ second, upload: safeRate(upload), download: safeRate(download) })
  return samples.slice(-TRAFFIC_SECONDS)
}
export function formatRate(bytes: number): string {
  const value = safeRate(bytes)
  return value < 1024 ? `${Math.round(value)} B/s` : value < 1024 * 1024 ? `${(value / 1024).toFixed(1)} KB/s` : `${(value / 1024 / 1024).toFixed(1)} MB/s`
}
export function trafficScale(samples: TrafficSample[]): number {
  const peak = Math.max(1024, ...samples.flatMap(p => [safeRate(p.upload), safeRate(p.download)]))
  return 2 ** Math.ceil(Math.log2(peak))
}
