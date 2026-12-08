export interface AuthState { verifier: string; failures: Record<string, number> }
export async function credentialDigest(credential: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(credential)))
  return [...bytes].map(v => v.toString(16).padStart(2, '0')).join('')
}
export function authorize(state: AuthState | undefined, node: string, digest: string): { state: AuthState; error?: string } {
  const next = state ?? { verifier: digest, failures: {} }
  const count = next.failures[node] ?? 0
  if (count >= 3) return { state: next, error: '密码错误已达3次，此设备已锁定，拒绝加入该网络' }
  let different = 0
  for (let i = 0; i < 64; i++) different |= next.verifier.charCodeAt(i) ^ digest.charCodeAt(i)
  if (different) {
    if (Object.keys(next.failures).length >= 4096 && !count) return { state: next, error: '密码尝试记录已满，暂时拒绝加入' }
    next.failures[node] = count + 1
    return { state: next, error: count + 1 >= 3 ? '密码错误已达3次，此设备已锁定，拒绝加入该网络' : `密码错误（已失败${count + 1}次，3次后锁定此设备）` }
  }
  delete next.failures[node]
  return { state: next }
}
