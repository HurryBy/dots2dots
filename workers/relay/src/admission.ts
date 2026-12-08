const encoder = new TextEncoder()
const hex = (value: ArrayBuffer) => [...new Uint8Array(value)].map(b => b.toString(16).padStart(2, '0')).join('')
export interface AdmissionScope { network: string; node: string; client: string; host: string }
function payload(scope: AdmissionScope, expiry: number, nonce: string) {
  return encoder.encode(JSON.stringify(['D2D/1 admission', scope.host, scope.network, scope.node, scope.client, expiry, nonce]))
}
async function key(secret: string) {
  return crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'])
}
export async function issueAdmission(secret: string, scope: AdmissionScope, now = Math.floor(Date.now() / 1000)): Promise<string> {
  const expiry = now + 120
  const nonce = hex(crypto.getRandomValues(new Uint8Array(16)).buffer)
  const signature = await crypto.subtle.sign('HMAC', await key(secret), payload(scope, expiry, nonce))
  return `v1.${expiry}.${nonce}.${hex(signature)}`
}
export async function verifyAdmission(secret: string, token: string, scope: AdmissionScope, now = Math.floor(Date.now() / 1000)): Promise<boolean> {
  const match = /^v1\.(\d{10})\.([a-f0-9]{32})\.([a-f0-9]{64})$/.exec(token)
  if (!match) return false
  const expiry = Number(match[1])
  if (expiry <= now || expiry > now + 120) return false
  const tag = Uint8Array.from(match[3]!.match(/../g)!, value => parseInt(value, 16))
  return crypto.subtle.verify('HMAC', await key(secret), tag, payload(scope, expiry, match[2]!))
}
