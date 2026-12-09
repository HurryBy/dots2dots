import { allocate, type IpConfig, type Stored } from './address'
import { decodeCarrier, encodeCarrier } from './carrier'
import { issueAdmission, verifyAdmission } from './admission'
import { authorize, credentialDigest, type AuthState } from './room-auth'
import { sanitize, page, type DebugRecord } from './debug'

type RelayEnv = Pick<Cloudflare.Env, 'NETWORKS'> & {
  MAX_PEERS?: string; BYTES_PER_SECOND?: string; RELAY_TOKEN?: string; AUTO_ADMISSION?: string; CLUSTER_RELAYS?: string
  ADMISSION_LIMIT?: Cloudflare.Env['ADMISSION_LIMIT']
}
interface Advert {
  id: string; public_key: string; name: string; device_type: string; platform: string; version?: string
  ip: string; ipv6?: string; mac?: string; tap_mode?: boolean; exit_node?: boolean
  revision: number; udp: string[]; tcp: string[]; quic: string[]; quic_fingerprint: string; direct_peers?: string[]; proof: string
}
interface Attachment {
  network: string; joined: boolean; node?: string; publicKey?: string; address?: string; advert?: Advert
  lastSeen: number; tokens: number; updated: number; controls: number; controlUpdated: number
  admittedNode?: string
  sourceIp?: string
  exportUpper?: number
}
const encoder = new TextEncoder()
const hex = (data: Uint8Array) => [...data].map(b => b.toString(16).padStart(2, '0')).join('')
const seconds = () => Math.floor(Date.now() / 1000)
function base64(data: Uint8Array): string { return btoa(String.fromCharCode(...data)) }
async function sameSecret(expected: string, actual: string): Promise<boolean> {
  const hashes = await Promise.all([expected, actual].map(s => crypto.subtle.digest('SHA-256', encoder.encode(s))))
  const a = new Uint8Array(hashes[0]), b = new Uint8Array(hashes[1]); let diff = 0
  for (let i = 0; i < 32; i++) diff |= a[i] ^ b[i]
  return diff === 0
}
export default {
  async fetch(request: Request, env: RelayEnv): Promise<Response> {
    const url = new URL(request.url)
    if (url.pathname === '/health' || url.pathname === '/') return Response.json({ service: 'Dots2Dots Workers relay', version: '0.2.0', protocol: 1, auth_version: 2, debug_export: true, transport: 'wss', direct_udp: 'client-to-client' })
    if (url.pathname === '/whoami') {
      const ip = request.headers.get('CF-Connecting-IP') ?? 'local'
      return Response.json({ ip }, { headers: { 'Cache-Control': 'no-store' } })
    }
    if (url.pathname !== '/connect') return new Response('Not found', { status: 404 })
    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') return new Response('WebSocket required', { status: 426 })
    const network = url.searchParams.get('network') ?? ''
    const bearer = (request.headers.get('Authorization') ?? '').replace(/^Bearer /, '')
    const legacy = env.RELAY_TOKEN ? await sameSecret(env.RELAY_TOKEN, bearer) : true
    let admittedNode: string | undefined
    if (!legacy && env.AUTO_ADMISSION === 'true' && env.RELAY_TOKEN) {
      const node = url.searchParams.get('node') ?? ''
      if (!/^[a-f0-9]{64}$/.test(network) || !/^[a-f0-9]{32}$/.test(node)) return new Response('Invalid admission scope', { status: 400 })
      // Cloudflare overwrites this address at ingress. The token never grants
      // access to another client's address, node identity or network room.
      const client = request.headers.get('CF-Connecting-IP') ?? 'local'
      if (env.ADMISSION_LIMIT && !(await env.ADMISSION_LIMIT.limit({ key: client })).success) {
        return new Response('Too many connection attempts', { status: 429, headers: { 'Retry-After': '60' } })
      }
      const scope = { network, node, client, host: url.host }
      if (!bearer) {
        const ticket = await issueAdmission(env.RELAY_TOKEN, scope)
        return new Response('Automatic client admission required', { status: 401, headers: { 'X-D2D-Admission': ticket, 'Cache-Control': 'no-store' } })
      }
      if (!await verifyAdmission(env.RELAY_TOKEN, bearer, scope)) return new Response('Invalid or expired admission', { status: 401 })
      admittedNode = node
    } else if (!legacy) return new Response('Unauthorized', { status: 401 })
    if (!/^[a-f0-9]{64}$/.test(network)) return new Response('Invalid network', { status: 400 })
    const headers = new Headers(request.headers); headers.set('X-D2D-Network', network)
    headers.delete('X-D2D-Admitted-Node')
    headers.set('X-D2D-Source-IP', request.headers.get('CF-Connecting-IP') ?? 'local')
    if (admittedNode) headers.set('X-D2D-Admitted-Node', admittedNode)
    return env.NETWORKS.get(env.NETWORKS.idFromName(network)).fetch(new Request(request, { headers }))
  },
} satisfies ExportedHandler<RelayEnv>

/** One actor owns each network's lease table and live socket roster. */
export class NetworkRoom {
  private state: Stored = { leases: {} }
  private debugSequence = 0
  constructor(private readonly ctx: DurableObjectState, private readonly env: RelayEnv) {
    ctx.blockConcurrencyWhile(async () => { this.state = await ctx.storage.get<Stored>('network') ?? { leases: {} }; this.debugSequence = await ctx.storage.get<number>('debug-sequence') ?? 0 })
  }
  private get limit(): number { return Math.min(128, Math.max(2, Number(this.env.MAX_PEERS ?? 128))) }
  private get bandwidth(): number { return Math.max(65536, Number(this.env.BYTES_PER_SECOND ?? 4194304)) }
  async fetch(request: Request): Promise<Response> {
    if (this.ctx.getWebSockets().length >= this.limit + 16) return new Response('Network connection limit', { status: 429 })
    const [client, server] = Object.values(new WebSocketPair())
    this.ctx.acceptWebSocket(server)
    server.serializeAttachment({ network: request.headers.get('X-D2D-Network') ?? '', admittedNode: request.headers.get('X-D2D-Admitted-Node') ?? undefined, sourceIp: request.headers.get('X-D2D-Source-IP') ?? 'unknown', joined: false, lastSeen: seconds(), tokens: this.bandwidth, updated: Date.now(), controls: 60, controlUpdated: Date.now() } satisfies Attachment)
    await this.ctx.storage.setAlarm(Date.now() + 15000)
    return new Response(null, { status: 101, webSocket: client })
  }
  private active(): [WebSocket, Attachment][] {
    return this.ctx.getWebSockets().map(ws => [ws, ws.deserializeAttachment()] as [WebSocket, Attachment]).filter(([ws, a]) => ws.readyState === 1 && a?.joined)
  }
  private send(ws: WebSocket, message: unknown) { ws.send(JSON.stringify(message)) }
  private async record(node: string, kind: string, detail: unknown) {
    const id = ++this.debugSequence
    const event: DebugRecord = { id, server_ms: Date.now(), node, kind, detail: sanitize(detail) }
    await this.ctx.storage.put({ [`debug:${String(id).padStart(12, '0')}`]: event })
    await this.ctx.storage.transaction(async tx => { const current = await tx.get<number>('debug-sequence') ?? 0; if (id > current) await tx.put('debug-sequence', id) })
  }
  private async recordBatch(node: string, events: unknown[]) {
    const values: Record<string, DebugRecord | number> = {}
    for (const detail of events) {
      const id = ++this.debugSequence
      values[`debug:${String(id).padStart(12, '0')}`] = { id, server_ms: Date.now(), node, kind: 'client', detail: sanitize(detail) }
    }
    const lastSequence = this.debugSequence
    await this.ctx.storage.put(values)
    await this.ctx.storage.transaction(async tx => { const current = await tx.get<number>('debug-sequence') ?? 0; if (lastSequence > current) await tx.put('debug-sequence', lastSequence) })
    const first = Math.max(1, this.debugSequence - events.length - 8192)
    const last = this.debugSequence - 8192
    if (last >= first) await this.ctx.storage.delete(Array.from({ length: last - first + 1 }, (_, i) => `debug:${String(first + i).padStart(12, '0')}`))
  }
  private broadcast() {
    const active = this.active(), peers = active.flatMap(([, a]) => a.advert ? [a.advert] : [])
    const data = JSON.stringify({ type: 'peers', peers })
    for (const [ws] of active) { try { ws.send(data) } catch { ws.close(1011, 'Send failed') } }
  }
  private consume(a: Attachment, amount: number, controls = false) {
    const now = Date.now(), rate = controls ? 60 : this.bandwidth
    if (controls) { a.controls = Math.min(rate, a.controls + (now - a.controlUpdated) / 1000 * rate); a.controlUpdated = now; if (a.controls < amount) throw new Error('控制消息过于频繁'); a.controls -= amount }
    else { a.tokens = Math.min(rate, a.tokens + (now - a.updated) / 1000 * rate); a.updated = now; if (a.tokens < amount) throw new Error('中继带宽配额已达上限'); a.tokens -= amount }
  }
  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const a = ws.deserializeAttachment() as Attachment
    try {
      if (!a) throw new Error('Missing connection state')
      if (typeof message !== 'string') {
        if (!a.joined) throw new Error('Network handshake required')
        const packets = decodeCarrier(message)
        // Validate every source before forwarding anything from this carrier.
        for (const frame of packets) {
          if (hex(frame.subarray(5, 21)) !== a.node) throw new Error('Spoofed source')
          if (hex(frame.subarray(21, 37)) === a.node) throw new Error('Loopback relay denied')
        }
        this.consume(a, message.byteLength)
        const targets = new Map(this.active().map(([socket, other]) => [other.node, socket]))
        const outgoing = new Map<WebSocket, Uint8Array[]>()
        for (const frame of packets) {
          const target = targets.get(hex(frame.subarray(21, 37)))
          if (target) {
            const frames = outgoing.get(target) ?? []
            frames.push(frame)
            outgoing.set(target, frames)
          }
        }
        for (const [target, frames] of outgoing) target.send(encodeCarrier(frames))
        ws.serializeAttachment(a)
        return
      }
      if (encoder.encode(message).length > 16384) throw new Error('Control message too large')
      this.consume(a, 1, true)
      const control = JSON.parse(message)
      if (!a.joined) {
        if (control.type !== 'hello' || control.version !== 1 || control.network_id !== a.network) throw new Error('Invalid hello')
        if (typeof control.node_id !== 'string' || !/^[a-f0-9]{32}$/.test(control.node_id)) throw new Error('Invalid node ID')
        if (typeof control.name !== 'string' || encoder.encode(control.name).length > 96 || !control.name) throw new Error('Invalid node name')
        if (a.admittedNode) {
          if (control.node_id !== a.admittedNode) throw new Error('Admission identity mismatch')
        } else if (this.env.RELAY_TOKEN && !await sameSecret(this.env.RELAY_TOKEN, String(control.relay_token ?? ''))) throw new Error('中继访问令牌错误')
        if (typeof control.public_key !== 'string' || control.public_key.length > 64) throw new Error('Invalid public key')
        const publicKey = Uint8Array.from(atob(control.public_key), c => c.charCodeAt(0))
        if (publicKey.length !== 32 || hex(new Uint8Array(await crypto.subtle.digest('SHA-256', publicKey)).slice(0, 16)) !== control.node_id) throw new Error('Invalid node identity')
        if (control.auth_version !== 2 || typeof control.credential !== 'string' || !/^[a-f0-9]{64}$/.test(control.credential)) throw new Error('需升级客户端以使用网络密码校验')
        const digest = await credentialDigest(control.credential)
        const authError = await this.ctx.storage.transaction(async tx => {
          const result = authorize(await tx.get<AuthState>('auth-v2'), control.node_id, digest)
          await tx.put('auth-v2', result.state)
          return result.error
        })
        if (authError) { await this.record(control.node_id, 'auth_rejected', { message: authError, source_ip: a.sourceIp }); throw new Error(authError) }
        if (control.client_version !== undefined && (typeof control.client_version !== 'string' || control.client_version.length > 32)) throw new Error('Invalid client version')
        const online = this.active()
        if (online.length >= this.limit) throw new Error('网络节点已达上限')
        if (online.some(([, other]) => other.node === control.node_id)) throw new Error('此设备身份已在线')
        const lease = allocate(this.state, control.node_id, control.ip as IpConfig, seconds())
        a.joined = true; a.node = control.node_id; a.publicKey = control.public_key; a.address = lease.address; a.lastSeen = seconds()
        ws.serializeAttachment(a)
        await this.ctx.storage.put('network', this.state)
        await this.record(control.node_id, 'relay_join', { name: control.name, client_version: control.client_version ?? '', address: lease.address, source_ip: a.sourceIp })
        const observedAddr = a.sourceIp && a.sourceIp !== 'local' && a.sourceIp !== 'unknown' ? a.sourceIp : undefined
        const clusterRelays = (this.env.CLUSTER_RELAYS ?? '').split(',').map(s => s.trim()).filter(Boolean)
        this.send(ws, { type: 'welcome', lease, peers: online.flatMap(([, other]) => other.advert ? [other.advert] : []), udp_port: null, quic_port: null, quic_fingerprint: null, session_token: base64(crypto.getRandomValues(new Uint8Array(32))), relay_version: '0.2.0', ...(clusterRelays.length ? { cluster_relays: clusterRelays } : {}), ...(observedAddr ? { observed_addr: observedAddr } : {}) })
        return
      }
      a.lastSeen = seconds()
      if (control.type === 'heartbeat') {
        const lease = this.state.leases[a.node!]
        if (!lease || !this.state.policy) throw new Error('Address lease missing')
        lease.expires_at = seconds() + this.state.policy.lease_seconds
        const observedAddr = a.sourceIp && a.sourceIp !== 'local' && a.sourceIp !== 'unknown' ? a.sourceIp : undefined
        this.send(ws, { type: 'heartbeat_ack', expires_at: lease.expires_at, ...(observedAddr ? { observed_addr: observedAddr } : {}) })
      } else if (control.type === 'advertise') {
        const peer: Advert = control.peer
        if (!peer || peer.id !== a.node || peer.public_key !== a.publicKey || peer.ip !== a.address) throw new Error('Advertisement mismatch')
        if (typeof peer.name !== 'string' || encoder.encode(peer.name).length > 96 || !Number.isSafeInteger(peer.revision) || peer.revision < 0) throw new Error('Invalid advertisement')
        if (!['phone', 'computer'].includes(peer.device_type) || typeof peer.platform !== 'string' || peer.platform.length > 24) throw new Error('Invalid device type')
        if (peer.version !== undefined && (typeof peer.version !== 'string' || peer.version.length > 32)) throw new Error('Invalid peer version')
        if (peer.ipv6 !== undefined && (typeof peer.ipv6 !== 'string' || peer.ipv6.length > 64)) throw new Error('Invalid IPv6 address')
        if (peer.mac !== undefined && (typeof peer.mac !== 'string' || !/^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/.test(peer.mac))) throw new Error('Invalid MAC address')
        if (peer.tap_mode !== undefined && typeof peer.tap_mode !== 'boolean') throw new Error('Invalid tap_mode')
        if (peer.exit_node !== undefined && typeof peer.exit_node !== 'boolean') throw new Error('Invalid exit_node')
        if (![peer.udp, peer.tcp, peer.quic].every(list => Array.isArray(list) && list.length <= 24 && list.every(v => typeof v === 'string' && v.length <= 64))) throw new Error('Invalid candidates')
        if (peer.direct_peers !== undefined && (!Array.isArray(peer.direct_peers) || peer.direct_peers.length > 128 || !peer.direct_peers.every(v => typeof v === 'string' && /^[a-f0-9]{32}$/.test(v)))) throw new Error('Invalid direct peers')
        if (typeof peer.proof !== 'string' || peer.proof.length > 64 || !/^[a-f0-9]{64}$/.test(peer.quic_fingerprint)) throw new Error('Invalid authentication fields')
        if (!a.advert || peer.revision > a.advert.revision) a.advert = peer
        ws.serializeAttachment(a); this.broadcast()
        await this.record(a.node!, 'advertise', peer)
      } else if (control.type === 'debug_upload') {
        if (!Array.isArray(control.events) || control.events.length > 48) throw new Error('Invalid debug batch')
        for (const event of control.events) {
          if (!event || typeof event.kind !== 'string' || event.kind.length > 64 || !Number.isSafeInteger(event.seq)) throw new Error('Invalid debug event')
        }
        await this.recordBatch(a.node!, control.events)
      } else if (control.type === 'debug_collect') {
        for (const [socket] of this.active()) this.send(socket, { type: 'debug_collect' })
      } else if (control.type === 'debug_export') {
        if (!Number.isSafeInteger(control.cursor) || control.cursor < 0) throw new Error('Invalid debug cursor')
        if (control.cursor === 0) a.exportUpper = this.debugSequence
        const records = await this.ctx.storage.list<DebugRecord>({ prefix: 'debug:', startAfter: `debug:${String(control.cursor).padStart(12, '0')}`, limit: 100 })
        const result = page([...records.values()].filter(e => e.id <= (a.exportUpper ?? this.debugSequence)))
        if ((result.events[result.events.length - 1]?.id ?? a.exportUpper) === a.exportUpper) result.next = null
        this.send(ws, { type: 'debug_page', request: control.request, ...result })
      } else throw new Error('Unexpected message')
      ws.serializeAttachment(a)
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Protocol error'
      try { this.send(ws, { type: 'error', message }); ws.close(1008, message.slice(0, 80)) } catch { /* already closed */ }
      if (a) { a.joined = false; ws.serializeAttachment(a) }
      this.broadcast()
    }
  }
  async webSocketClose(ws: WebSocket): Promise<void> {
    const a = ws.deserializeAttachment() as Attachment | null
    if (a) { a.joined = false; ws.serializeAttachment(a) }
    if (a?.node) await this.record(a.node, 'relay_leave', {})
    this.broadcast()
  }
  async webSocketError(ws: WebSocket): Promise<void> { try { ws.close(1011, 'Connection failed') } catch { /* closed */ } await this.webSocketClose(ws) }
  async alarm(): Promise<void> {
    const now = seconds()
    for (const ws of this.ctx.getWebSockets()) {
      const a = ws.deserializeAttachment() as Attachment
      if (!a || now - a.lastSeen > (a.joined ? 45 : 5)) { if (a) { a.joined = false; ws.serializeAttachment(a) } try { ws.close(1001, 'Heartbeat timeout') } catch { /* closed */ } }
    }
    for (const [id, lease] of Object.entries(this.state.leases)) if (lease.expires_at <= now) delete this.state.leases[id]
    await this.ctx.storage.put('network', this.state)
    const old = await this.ctx.storage.list<DebugRecord>({ prefix: 'debug:', limit: 1000 })
    const expired = [...old.entries()].filter(([, e]) => e.id <= this.debugSequence - 8192 || e.server_ms < Date.now() - 3600000).map(([key]) => key)
    if (expired.length) await this.ctx.storage.delete(expired)
    this.broadcast()
    if (this.ctx.getWebSockets().length > 0 || Object.keys(this.state.leases).length > 0 || old.size > 0) await this.ctx.storage.setAlarm(Date.now() + 15000)
  }
}
