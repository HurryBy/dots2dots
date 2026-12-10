//! Rendezvous, bounded leases, multi-relay cluster federation, and opaque E2E packet forwarding.
use crate::transport::{canonical, make_quic_endpoint};
use anyhow::{Context, Result, bail, ensure};
use axum::serve::ListenerExt;
use axum::{
    Json, Router,
    extract::{
        ConnectInfo, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    response::IntoResponse,
    routing::get,
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use d2d_protocol::{
    MAX_FRAME, MAX_PEERS, QUEUE_DEPTH, VERSION,
    address::LeasePool,
    carrier,
    config::{NodeConfig, RoomAction},
    control::{Control, PeerAdvert},
    crypto::{self, relay_unwrap, relay_wrap},
    frame::{Header, NodeId},
    replay::ReplayWindow,
};
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{Semaphore, mpsc},
};
use tokio_tungstenite::{connect_async, tungstenite};
use tokio_util::sync::CancellationToken;

pub fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone)]
pub struct RelayConfig {
    pub listen: SocketAddr,
    pub udp_listen: SocketAddr,
    pub quic_listen: SocketAddr,
    pub access_token: Option<String>,
    pub max_connections: usize,
    pub bytes_per_second: u64,
    pub relay_id: String,
    pub public_url: Option<String>,
    pub cluster_peers: Vec<String>,
    pub cluster_secret: Option<String>,
}
impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:29800".parse().unwrap(),
            udp_listen: "0.0.0.0:29801".parse().unwrap(),
            quic_listen: "0.0.0.0:29802".parse().unwrap(),
            access_token: None,
            max_connections: 512,
            bytes_per_second: 64 * 1024 * 1024,
            relay_id: String::new(),
            public_url: None,
            cluster_peers: vec![],
            cluster_secret: None,
        }
    }
}
pub struct RelayHandle {
    pub http: SocketAddr,
    pub udp: SocketAddr,
    pub quic: SocketAddr,
    pub relay_id: String,
    cancel: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
}
impl RelayHandle {
    pub async fn stop(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}
impl Drop for RelayHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct Quota {
    available: f64,
    last: Instant,
    rate: f64,
}
impl Quota {
    fn new(rate: u64) -> Self {
        Self {
            available: rate as f64,
            last: Instant::now(),
            rate: rate as f64,
        }
    }
    fn consume(&mut self, size: usize) -> bool {
        let now = Instant::now();
        self.available =
            (self.available + (now - self.last).as_secs_f64() * self.rate).min(self.rate);
        self.last = now;
        if self.available < size as f64 {
            false
        } else {
            self.available -= size as f64;
            true
        }
    }
}
struct Client {
    network: String,
    credential: String,
    public_key: String,
    address: Ipv4Addr,
    expires_at: u64,
    tx: mpsc::Sender<Message>,
    token: [u8; 32],
    generation: u64,
    last_seen: Instant,
    advert: Option<PeerAdvert>,
    udp: Option<SocketAddr>,
    quic: Option<quinn::Connection>,
    udp_rx: ReplayWindow,
    udp_tx: u64,
    bytes: Quota,
    controls: Quota,
    cancel: CancellationToken,
}

#[derive(Clone)]
struct RemoteClient {
    origin_relay: String,
    network: String,
    expires_at: u64,
    advert: Option<PeerAdvert>,
}

struct ClusterLink {
    generation: u64,
    public_url: Option<String>,
    tx: mpsc::Sender<ClusterOut>,
}

#[derive(Clone)]
enum ClusterOut {
    Text(String),
    Binary(Bytes),
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClusterMsg {
    Auth {
        relay_id: String,
        public_url: Option<String>,
        timestamp: u64,
        mac: String,
    },
    Sync {
        peers: Vec<ClusterPeerRecord>,
    },
    PeerUpsert {
        record: ClusterPeerRecord,
    },
    PeerLeave {
        origin_relay: String,
        network_id: String,
        node_id: NodeId,
    },
}

#[derive(Clone, Serialize, Deserialize)]
struct ClusterPeerRecord {
    origin_relay: String,
    network_id: String,
    credential: String,
    node_id: NodeId,
    address: Ipv4Addr,
    expires_at: u64,
    advert: Option<PeerAdvert>,
}

#[derive(Default)]
struct Room {
    leases: LeasePool,
    clients: HashSet<NodeId>,
    last_used: u64,
    auth: crate::room_auth::RoomAuth,
    debug: crate::diagnostics::RoomLog,
    owner: Option<NodeId>,
    turbo_mode: bool,
}
#[derive(Default)]
struct Registry {
    clients: HashMap<NodeId, Client>,
    remote_clients: HashMap<NodeId, RemoteClient>,
    cluster_links: HashMap<String, ClusterLink>,
    rooms: HashMap<String, Room>,
}
struct RelayState {
    relay_id: String,
    registry: Mutex<Registry>,
    udp: Arc<UdpSocket>,
    quic: quinn::Endpoint,
    fingerprint: String,
    config: RelayConfig,
    slots: Arc<Semaphore>,
    started: Instant,
    cancel: CancellationToken,
}
impl RelayState {
    #[inline]
    fn relay_clock_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
}
type Shared = Arc<RelayState>;

fn cluster_auth_mac(secret: &str, relay_id: &str, public_url: Option<&str>, ts: u64) -> [u8; 32] {
    let msg = format!(
        "D2D-CLUSTER-V1:{relay_id}:{ts}:{}",
        public_url.unwrap_or("")
    );
    crypto::mac(secret.as_bytes(), msg.as_bytes())
}

fn make_cluster_auth(s: &RelayState) -> Result<String> {
    let secret = s
        .config
        .cluster_secret
        .as_deref()
        .filter(|k| !k.is_empty())
        .context("cluster not enabled")?;
    let ts = unix_seconds();
    let mac = B64.encode(cluster_auth_mac(
        secret,
        &s.relay_id,
        s.config.public_url.as_deref(),
        ts,
    ));
    Ok(serde_json::to_string(&ClusterMsg::Auth {
        relay_id: s.relay_id.clone(),
        public_url: s.config.public_url.clone(),
        timestamp: ts,
        mac,
    })?)
}

fn verify_cluster_auth(s: &RelayState, msg: ClusterMsg) -> Result<(String, Option<String>)> {
    let secret = s
        .config
        .cluster_secret
        .as_deref()
        .filter(|k| !k.is_empty())
        .context("cluster disabled")?;
    let ClusterMsg::Auth {
        relay_id,
        public_url,
        timestamp,
        mac,
    } = msg
    else {
        bail!("expected cluster auth");
    };
    ensure!(
        !relay_id.is_empty() && relay_id.len() <= 64 && relay_id != s.relay_id,
        "invalid or self cluster relay_id"
    );
    let now = unix_seconds();
    ensure!(now.abs_diff(timestamp) <= 300, "cluster clock skew too large");
    let expected_msg = format!(
        "D2D-CLUSTER-V1:{relay_id}:{timestamp}:{}",
        public_url.as_deref().unwrap_or("")
    );
    crypto::verify_mac(secret.as_bytes(), expected_msg.as_bytes(), &B64.decode(mac)?)?;
    let normalized_public = match public_url {
        Some(u) if !u.trim().is_empty() => Some(NodeConfig::normalize_relay_str(&u)?.to_string()),
        _ => None,
    };
    Ok((relay_id, normalized_public))
}

fn normalize_cluster_peer_url(raw: &str) -> Result<String> {
    let mut url = NodeConfig::normalize_relay_str(raw)?;
    url.set_path("/cluster");
    Ok(url.to_string())
}

pub async fn spawn_relay(mut config: RelayConfig) -> Result<RelayHandle> {
    ensure!(
        config.max_connections > 0 && config.max_connections <= 16384,
        "invalid connection limit"
    );
    ensure!(config.bytes_per_second >= 1024, "bandwidth limit too small");
    if !config.cluster_peers.is_empty() {
        ensure!(
            config
                .cluster_secret
                .as_deref()
                .is_some_and(|s| s.len() >= 8),
            "启用多中继集群 (--peers) 时必须配置至少 8 字符的 --cluster-secret"
        );
    }
    if let Some(pub_url) = &config.public_url {
        if !pub_url.trim().is_empty() {
            config.public_url = Some(NodeConfig::normalize_relay_str(pub_url)?.to_string());
        } else {
            config.public_url = None;
        }
    }
    let relay_id = if config.relay_id.trim().is_empty() {
        let mut b = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut b);
        hex::encode(b)
    } else {
        config.relay_id.trim().to_string()
    };
    config.relay_id = relay_id.clone();

    let listener = TcpListener::bind(config.listen)
        .await
        .context("无法监听中继 TCP 端口")?;
    let http = listener.local_addr()?;
    let udp = Arc::new(
        UdpSocket::bind(config.udp_listen)
            .await
            .context("无法监听中继 UDP 端口")?,
    );
    let udp_addr = udp.local_addr()?;
    let (quic, fingerprint) = make_quic_endpoint(Some(config.quic_listen))?;
    let quic_addr = quic.local_addr()?;
    let cancel = CancellationToken::new();
    let peer_urls: Vec<String> = config
        .cluster_peers
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|s| normalize_cluster_peer_url(s))
        .collect::<Result<Vec<_>>>()?;

    let state = Arc::new(RelayState {
        relay_id: relay_id.clone(),
        registry: Mutex::default(),
        udp,
        quic,
        fingerprint,
        slots: Arc::new(Semaphore::new(config.max_connections)),
        config,
        started: Instant::now(),
        cancel: cancel.clone(),
    });
    let router = Router::new()
        .route("/health", get(health))
        .route("/", get(health))
        .route("/whoami", get(whoami))
        .route("/connect", get(upgrade))
        .route("/cluster", get(upgrade_cluster))
        .with_state(state.clone());
    let task = tokio::spawn(async move {
        let udp_task = tokio::spawn(udp_loop(state.clone()));
        let quic_task = tokio::spawn(quic_loop(state.clone()));
        let cleanup_task = tokio::spawn(cleanup_loop(state.clone()));
        let mut cluster_tasks = Vec::new();
        for peer_url in peer_urls {
            let st = state.clone();
            cluster_tasks.push(tokio::spawn(async move {
                cluster_dial_loop(st, peer_url).await;
            }));
        }
        let listener = listener.tap_io(|stream| {
            let _ = stream.set_nodelay(true);
            let socket = socket2::SockRef::from(&*stream);
            let _ = socket.set_send_buffer_size(2 * 1024 * 1024);
        });
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(state.cancel.clone().cancelled_owned())
        .await;
        state.cancel.cancel();
        state.quic.close(0u32.into(), b"relay shutdown");
        for t in cluster_tasks {
            let _ = t.await;
        }
        let _ = tokio::join!(udp_task, quic_task, cleanup_task);
    });
    Ok(RelayHandle {
        http,
        udp: udp_addr,
        quic: quic_addr,
        relay_id,
        cancel,
        task: Some(task),
    })
}
#[derive(Serialize)]
struct Health {
    service: &'static str,
    version: &'static str,
    protocol: u8,
    relay_id: String,
    clients: usize,
    cluster_peers: usize,
    uptime_seconds: u64,
}
async fn health(State(s): State<Shared>) -> Json<Health> {
    let (clients, cluster_peers) = {
        let reg = s.registry.lock().unwrap();
        (reg.clients.len(), reg.cluster_links.len())
    };
    Json(Health {
        service: "Dots2Dots relay",
        version: env!("CARGO_PKG_VERSION"),
        protocol: VERSION,
        relay_id: s.relay_id.clone(),
        clients,
        cluster_peers,
        uptime_seconds: s.started.elapsed().as_secs(),
    })
}
#[derive(Serialize)]
struct Whoami {
    ip: String,
    endpoint: String,
}
async fn whoami(ConnectInfo(remote): ConnectInfo<SocketAddr>) -> Json<Whoami> {
    let remote = canonical(remote);
    Json(Whoami {
        ip: remote.ip().to_string(),
        endpoint: remote.to_string(),
    })
}
async fn upgrade(
    State(s): State<Shared>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    let remote = canonical(remote);
    ws.max_message_size(carrier::MAX_BYTES)
        .max_frame_size(carrier::MAX_BYTES)
        .on_upgrade(move |socket| serve_socket(s, socket, remote))
}
async fn upgrade_cluster(
    State(s): State<Shared>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    ws.max_message_size(carrier::MAX_BYTES)
        .max_frame_size(carrier::MAX_BYTES)
        .on_upgrade(move |socket| serve_inbound_cluster(s, socket))
}
fn json(control: &Control) -> Message {
    Message::Text(
        serde_json::to_string(control)
            .expect("serializable control")
            .into(),
    )
}
fn batch_ws_messages(messages: Vec<Message>) -> Result<Vec<Message>> {
    let mut output = Vec::new();
    let mut packets = Vec::<Bytes>::new();
    let emit = |packets: &mut Vec<Bytes>, output: &mut Vec<Message>| -> Result<()> {
        if packets.len() == 1 {
            output.push(Message::Binary(packets.pop().unwrap()));
        } else if !packets.is_empty() {
            output.push(Message::Binary(carrier::encode(packets)?.into()));
            packets.clear();
        }
        Ok(())
    };
    for message in messages {
        match message {
            Message::Binary(packet) => packets.push(packet),
            control => {
                emit(&mut packets, &mut output)?;
                output.push(control);
            }
        }
    }
    emit(&mut packets, &mut output)?;
    Ok(output)
}

fn peers(reg: &Registry, network: &str) -> Vec<PeerAdvert> {
    let mut map = HashMap::<NodeId, PeerAdvert>::new();
    for rc in reg.remote_clients.values() {
        if rc.network == network {
            if let Some(adv) = &rc.advert {
                map.insert(adv.id, adv.clone());
            }
        }
    }
    if let Some(room) = reg.rooms.get(network) {
        for id in &room.clients {
            if let Some(adv) = reg.clients.get(id).and_then(|c| c.advert.clone()) {
                map.insert(adv.id, adv);
            }
        }
    }
    map.into_values().collect()
}

fn cluster_public_urls(reg: &Registry, config: &RelayConfig) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(own) = &config.public_url {
        out.push(own.clone());
    }
    for link in reg.cluster_links.values() {
        if let Some(u) = &link.public_url {
            if !out.contains(u) {
                out.push(u.clone());
            }
        }
    }
    out
}

fn broadcast_peers(reg: &Registry, network: &str) {
    let (room_owner, room_turbo_mode) = reg
        .rooms
        .get(network)
        .map(|r| (r.owner, r.turbo_mode))
        .unwrap_or((None, false));
    let msg = json(&Control::Peers {
        peers: peers(reg, network),
        room_owner,
        room_turbo_mode,
    });
    if let Some(room) = reg.rooms.get(network) {
        for id in &room.clients {
            if let Some(c) = reg.clients.get(id) {
                let _ = c.tx.try_send(msg.clone());
            }
        }
    }
}

fn gossip_cluster(reg: &Registry, msg: &ClusterMsg) {
    if reg.cluster_links.is_empty() {
        return;
    }
    if let Ok(text) = serde_json::to_string(msg) {
        for link in reg.cluster_links.values() {
            let _ = link.tx.try_send(ClusterOut::Text(text.clone()));
        }
    }
}

fn local_snapshot_records(reg: &Registry, origin_relay: &str) -> Vec<ClusterPeerRecord> {
    reg.clients
        .iter()
        .map(|(id, c)| ClusterPeerRecord {
            origin_relay: origin_relay.to_string(),
            network_id: c.network.clone(),
            credential: c.credential.clone(),
            node_id: *id,
            address: c.address,
            expires_at: c.expires_at,
            advert: c.advert.clone(),
        })
        .collect()
}

fn apply_cluster_upsert(reg: &mut Registry, rec: ClusterPeerRecord) {
    if reg.clients.contains_key(&rec.node_id) {
        return;
    }
    let room = reg.rooms.entry(rec.network_id.clone()).or_default();
    if rec.credential.len() == 64 {
        let _ = room.auth.join(&rec.node_id.to_string(), &rec.credential);
    }
    room.leases
        .reserve_remote(rec.node_id, rec.address, rec.expires_at);
    room.last_used = unix_seconds();
    let network = rec.network_id.clone();
    reg.remote_clients.insert(
        rec.node_id,
        RemoteClient {
            origin_relay: rec.origin_relay,
            network: rec.network_id,
            expires_at: rec.expires_at,
            advert: rec.advert,
        },
    );
    broadcast_peers(reg, &network);
}

fn handle_cluster_text(s: &Shared, peer_relay: &str, text: &str) -> Result<()> {
    ensure!(text.len() <= 262_144, "cluster control frame too large");
    let msg: ClusterMsg = serde_json::from_str(text)?;
    let mut reg = s.registry.lock().unwrap();
    match msg {
        ClusterMsg::Sync { peers: records } => {
            for mut rec in records.into_iter().take(MAX_PEERS * 16) {
                rec.origin_relay = peer_relay.to_string();
                apply_cluster_upsert(&mut reg, rec);
            }
        }
        ClusterMsg::PeerUpsert { mut record } => {
            record.origin_relay = peer_relay.to_string();
            apply_cluster_upsert(&mut reg, record);
        }
        ClusterMsg::PeerLeave {
            network_id,
            node_id,
            ..
        } => {
            if reg
                .remote_clients
                .get(&node_id)
                .is_some_and(|rc| rc.origin_relay == peer_relay)
            {
                reg.remote_clients.remove(&node_id);
                broadcast_peers(&reg, &network_id);
            }
        }
        ClusterMsg::Auth { .. } => {}
    }
    Ok(())
}

async fn deliver_from_cluster(s: &Shared, raw: Bytes) -> Result<()> {
    ensure!(!raw.is_empty(), "empty cluster binary frame");
    let (kind_tag, bytes) = if raw.len() > d2d_protocol::frame::HEADER_LEN
        && raw[0] <= 2
        && raw[1..5] == d2d_protocol::frame::MAGIC
    {
        (raw[0], raw.slice(1..))
    } else {
        (0u8, raw)
    };
    let h = Header::parse(&bytes)?;
    let delivery = {
        let mut reg = s.registry.lock().unwrap();
        let src_net = reg
            .remote_clients
            .get(&h.source)
            .map(|rc| rc.network.clone())
            .or_else(|| reg.clients.get(&h.source).map(|c| c.network.clone()))
            .context("unknown cluster packet source")?;
        let destination = reg
            .clients
            .get_mut(&h.destination)
            .context("cluster destination not on this relay")?;
        ensure!(
            destination.network == src_net,
            "cross-network cluster routing denied"
        );
        match kind_tag {
            1 if destination.udp.is_some() => {
                let out = relay_wrap(
                    crypto::RELAY_DATA,
                    h.destination,
                    destination.udp_tx,
                    &destination.token,
                    &bytes,
                );
                destination.udp_tx += 1;
                Delivery::Udp(destination.udp.unwrap(), out)
            }
            2 if destination.quic.is_some() => {
                Delivery::Quic(destination.quic.clone().unwrap(), bytes)
            }
            _ => Delivery::Tcp(destination.tx.clone(), bytes),
        }
    };
    execute_delivery(s, delivery).await
}

fn register_cluster_link(
    s: &Shared,
    peer_relay: &str,
    public_url: Option<String>,
    is_outbound: bool,
    tx: mpsc::Sender<ClusterOut>,
) -> Option<u64> {
    let mut reg = s.registry.lock().unwrap();
    if reg.cluster_links.contains_key(peer_relay) {
        // Deterministic tie-breaker when two relays dial each other simultaneously.
        let keep_new = (is_outbound && s.relay_id < peer_relay.to_string())
            || (!is_outbound && peer_relay < s.relay_id.as_str());
        if !keep_new {
            return None;
        }
    }
    let generation: u64 = rand::random();
    let sync = ClusterMsg::Sync {
        peers: local_snapshot_records(&reg, &s.relay_id),
    };
    if let Ok(sync_json) = serde_json::to_string(&sync) {
        let _ = tx.try_send(ClusterOut::Text(sync_json));
    }
    reg.cluster_links.insert(
        peer_relay.to_string(),
        ClusterLink {
            generation,
            public_url,
            tx,
        },
    );
    Some(generation)
}

fn unregister_cluster_link(s: &Shared, peer_relay: &str, generation: u64) {
    let mut reg = s.registry.lock().unwrap();
    if reg
        .cluster_links
        .get(peer_relay)
        .is_some_and(|l| l.generation == generation)
    {
        reg.cluster_links.remove(peer_relay);
        let mut affected = HashSet::new();
        reg.remote_clients.retain(|_, rc| {
            if rc.origin_relay == peer_relay {
                affected.insert(rc.network.clone());
                false
            } else {
                true
            }
        });
        for net in affected {
            broadcast_peers(&reg, &net);
        }
    }
}

async fn serve_inbound_cluster(s: Shared, mut socket: WebSocket) {
    let Ok(my_auth) = make_cluster_auth(&s) else {
        return;
    };
    let incoming = tokio::time::timeout(Duration::from_secs(5), socket.recv()).await;
    let Some(Ok(Message::Text(text))) = incoming.ok().flatten() else {
        return;
    };
    let Ok(msg) = serde_json::from_str::<ClusterMsg>(&text) else {
        return;
    };
    let Ok((peer_relay, public_url)) = verify_cluster_auth(&s, msg) else {
        return;
    };
    if socket.send(Message::Text(my_auth.into())).await.is_err() {
        return;
    }
    let (tx, mut rx) = mpsc::channel::<ClusterOut>(QUEUE_DEPTH * 2);
    let Some(generation) = register_cluster_link(&s, &peer_relay, public_url, false, tx) else {
        return;
    };
    let (mut write, mut read) = socket.split();
    loop {
        tokio::select! {
            _ = s.cancel.cancelled() => break,
            out = rx.recv() => {
                let Some(out) = out else { break; };
                let msg = match out {
                    ClusterOut::Text(t) => Message::Text(t.into()),
                    ClusterOut::Binary(b) => Message::Binary(b),
                };
                if write.send(msg).await.is_err() { break; }
            }
            inc = read.next() => match inc {
                Some(Ok(Message::Text(t))) => {
                    if handle_cluster_text(&s, &peer_relay, &t).is_err() { break; }
                }
                Some(Ok(Message::Binary(b))) => {
                    let _ = deliver_from_cluster(&s, b).await;
                }
                Some(Ok(Message::Ping(p))) => {
                    if write.send(Message::Pong(p)).await.is_err() { break; }
                }
                Some(Ok(Message::Pong(_))) => {}
                _ => break,
            }
        }
    }
    unregister_cluster_link(&s, &peer_relay, generation);
}

async fn cluster_dial_loop(s: Shared, peer_url: String) {
    let mut backoff = Duration::from_millis(500);
    while !s.cancel.is_cancelled() {
        if let Ok(my_auth) = make_cluster_auth(&s) {
            if let Ok(Ok((mut ws, _))) =
                tokio::time::timeout(Duration::from_secs(5), connect_async(&peer_url)).await
            {
                if ws
                    .send(tungstenite::Message::Text(my_auth.into()))
                    .await
                    .is_ok()
                {
                    if let Ok(Some(Ok(tungstenite::Message::Text(reply)))) =
                        tokio::time::timeout(Duration::from_secs(5), ws.next()).await
                    {
                        if let Ok(auth_msg) = serde_json::from_str::<ClusterMsg>(&reply) {
                            if let Ok((peer_relay, public_url)) = verify_cluster_auth(&s, auth_msg)
                            {
                                let (tx, mut rx) = mpsc::channel::<ClusterOut>(QUEUE_DEPTH * 2);
                                if let Some(generation) =
                                    register_cluster_link(&s, &peer_relay, public_url, true, tx)
                                {
                                    backoff = Duration::from_millis(500);
                                    let (mut write, mut read) = ws.split();
                                    let mut ka = tokio::time::interval(Duration::from_secs(15));
                                    loop {
                                        tokio::select! {
                                            _ = s.cancel.cancelled() => break,
                                            _ = ka.tick() => {
                                                if write.send(tungstenite::Message::Ping(Bytes::new())).await.is_err() {
                                                    break;
                                                }
                                            }
                                            out = rx.recv() => {
                                                let Some(out) = out else { break; };
                                                let msg = match out {
                                                    ClusterOut::Text(t) => tungstenite::Message::Text(t.into()),
                                                    ClusterOut::Binary(b) => tungstenite::Message::Binary(b),
                                                };
                                                if write.send(msg).await.is_err() { break; }
                                            }
                                            inc = read.next() => match inc {
                                                Some(Ok(tungstenite::Message::Text(t))) => {
                                                    if handle_cluster_text(&s, &peer_relay, &t).is_err() { break; }
                                                }
                                                Some(Ok(tungstenite::Message::Binary(b))) => {
                                                    let _ = deliver_from_cluster(&s, b).await;
                                                }
                                                Some(Ok(tungstenite::Message::Ping(p))) => {
                                                    if write.send(tungstenite::Message::Pong(p)).await.is_err() { break; }
                                                }
                                                Some(Ok(tungstenite::Message::Pong(_))) => {}
                                                _ => break,
                                            }
                                        }
                                    }
                                    unregister_cluster_link(&s, &peer_relay, generation);
                                }
                            }
                        }
                    }
                }
            }
        }
        tokio::select! {
            _ = s.cancel.cancelled() => break,
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(Duration::from_secs(10));
    }
}

fn register(
    s: &Shared,
    hello: Control,
    remote: SocketAddr,
    tx: mpsc::Sender<Message>,
    cancel: CancellationToken,
) -> Result<(NodeId, u64, Control)> {
    let Control::Hello {
        version,
        client_version,
        network_id,
        node_id,
        public_key,
        name,
        auth_version,
        credential,
        ip,
        relay_token,
        room_action,
    } = hello
    else {
        bail!("first message must be hello");
    };
    ensure!(version == VERSION, "协议版本不兼容");
    ensure!(client_version.len() <= 32, "invalid client version");
    ensure!(
        auth_version == 2 && credential.len() == 64 && hex::decode(&credential).is_ok(),
        "需升级客户端以使用网络密码校验"
    );
    ensure!(
        network_id.len() == 64 && hex::decode(&network_id).is_ok(),
        "invalid network ID"
    );
    let pubkey = B64.decode(&public_key)?;
    ensure!(
        pubkey.len() == 32 && NodeId::from_public_key(&pubkey) == node_id,
        "invalid node identity"
    );
    ensure!(!name.is_empty() && name.len() <= 96, "invalid node name");
    if let Some(expected) = &s.config.access_token {
        // Constant-time comparison through HMAC verification, including different lengths.
        let supplied = relay_token.context("中继需要访问令牌（填写在地址 # 后）")?;
        crypto::verify_mac(
            expected.as_bytes(),
            b"D2D relay access",
            &crypto::mac(supplied.as_bytes(), b"D2D relay access"),
        )
        .context("中继访问令牌错误")?;
    }
    let mut reg = s.registry.lock().unwrap();
    ensure!(
        reg.clients.len() < s.config.max_connections,
        "中继已达连接上限"
    );
    ensure!(
        !reg.clients.contains_key(&node_id),
        "此设备身份已在线；请先关闭旧连接"
    );
    // If migrating from another cluster relay, drop stale remote record locally.
    reg.remote_clients.remove(&node_id);
    let has_remote_peers = reg
        .remote_clients
        .values()
        .any(|r| r.network == network_id);
    let room_active = reg
        .rooms
        .get(&network_id)
        .is_some_and(|r| !r.clients.is_empty())
        || has_remote_peers;
    match room_action {
        RoomAction::Create => {
            ensure!(!room_active, "房间已存在，请直接加入或更换房间名");
        }
        RoomAction::Join => {
            ensure!(room_active, "房间不存在，请检查房间名或先创建房间");
        }
        RoomAction::Auto => {}
    }
    ensure!(
        reg.rooms.contains_key(&network_id) || reg.rooms.len() < 1024,
        "中继网络数量已达上限"
    );
    let room = reg.rooms.entry(network_id.clone()).or_default();
    if room.clients.is_empty() && !has_remote_peers {
        room.owner = None;
        room.turbo_mode = false;
        room.auth = crate::room_auth::RoomAuth::default();
    }
    room.auth.join(&node_id.to_string(), &credential)?;
    room.debug.record(
        &node_id.to_string(),
        "relay_join",
        serde_json::json!({
            "name": name,
            "client_version": client_version,
            "source_addr": remote.to_string(),
            "room_action": room_action
        }),
    );
    ensure!(room.clients.len() < MAX_PEERS, "网络节点已达上限");
    let lease = room.leases.allocate(node_id, &ip, unix_seconds())?;
    room.clients.insert(node_id);
    if room.owner.is_none() || room.owner.is_some_and(|o| !room.clients.contains(&o)) {
        room.owner = Some(node_id);
    }
    let room_owner = room.owner;
    let room_turbo_mode = room.turbo_mode;
    room.last_used = unix_seconds();
    let mut token = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut token);
    let generation = rand::random();
    reg.clients.insert(
        node_id,
        Client {
            network: network_id.clone(),
            credential: credential.clone(),
            public_key,
            address: lease.address,
            expires_at: lease.expires_at,
            tx,
            token,
            generation,
            last_seen: Instant::now(),
            advert: None,
            udp: None,
            quic: None,
            udp_rx: ReplayWindow::default(),
            udp_tx: 0,
            bytes: Quota::new(s.config.bytes_per_second),
            controls: Quota::new(120),
            cancel,
        },
    );
    gossip_cluster(
        &reg,
        &ClusterMsg::PeerUpsert {
            record: ClusterPeerRecord {
                origin_relay: s.relay_id.clone(),
                network_id: network_id.clone(),
                credential,
                node_id,
                address: lease.address,
                expires_at: lease.expires_at,
                advert: None,
            },
        },
    );
    let welcome = Control::Welcome {
        lease,
        peers: peers(&reg, &network_id),
        udp_port: Some(s.udp.local_addr()?.port()),
        quic_port: Some(s.quic.local_addr()?.port()),
        quic_fingerprint: Some(s.fingerprint.clone()),
        session_token: B64.encode(token),
        observed_addr: Some(remote.to_string()),
        relay_version: env!("CARGO_PKG_VERSION").into(),
        cluster_relays: cluster_public_urls(&reg, &s.config),
        room_owner,
        room_turbo_mode,
    };
    Ok((node_id, generation, welcome))
}
fn unregister(s: &Shared, id: NodeId, generation: u64) {
    let mut reg = s.registry.lock().unwrap();
    if reg
        .clients
        .get(&id)
        .is_some_and(|c| c.generation == generation)
    {
        let c = reg.clients.remove(&id).unwrap();
        c.cancel.cancel();
        if let Some(q) = c.quic {
            q.close(0u32.into(), b"peer offline");
        }
        if let Some(room) = reg.rooms.get_mut(&c.network) {
            room.debug
                .record(&id.to_string(), "relay_leave", serde_json::json!({}));
            room.clients.remove(&id);
            if room.owner == Some(id) {
                room.owner = room.clients.iter().copied().min();
            }
            if room.clients.is_empty() {
                room.owner = None;
                room.turbo_mode = false;
                room.auth = crate::room_auth::RoomAuth::default();
            }
            room.last_used = unix_seconds();
        }
        gossip_cluster(
            &reg,
            &ClusterMsg::PeerLeave {
                origin_relay: s.relay_id.clone(),
                network_id: c.network.clone(),
                node_id: id,
            },
        );
        broadcast_peers(&reg, &c.network);
    }
}
async fn serve_socket(s: Shared, mut socket: WebSocket, remote: SocketAddr) {
    let Ok(_slot) = s.slots.clone().try_acquire_owned() else {
        let _ = socket
            .send(json(&Control::Error {
                message: "中继连接已满".into(),
            }))
            .await;
        return;
    };
    let hello = tokio::time::timeout(Duration::from_secs(5), socket.recv()).await;
    let hello = match hello {
        Ok(Some(Ok(Message::Text(t)))) if t.len() <= 16384 => serde_json::from_str::<Control>(&t),
        _ => return,
    };
    let Ok(hello) = hello else {
        return;
    };
    let cancel = s.cancel.child_token();
    let (tx, mut rx) = mpsc::channel(QUEUE_DEPTH);
    let registered = register(&s, hello, remote, tx, cancel.clone());
    let (id, generation, welcome) = match registered {
        Ok(v) => v,
        Err(e) => {
            let _ = socket
                .send(json(&Control::Error {
                    message: e.to_string(),
                }))
                .await;
            return;
        }
    };
    if socket.send(json(&welcome)).await.is_err() {
        unregister(&s, id, generation);
        return;
    }
    let (mut write, mut read) = socket.split();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            outgoing = rx.recv() => {
                let Some(outgoing) = outgoing else { break; };
                let batch=async{
                    tokio::task::yield_now().await;
                    let mut ready=vec![outgoing];
                    for _ in 1..carrier::MAX_PACKETS { let Ok(next)=rx.try_recv()else{break;};ready.push(next); }
                    for message in batch_ws_messages(ready)? { write.feed(message).await?; }
                    write.flush().await?;
                    Ok::<_,anyhow::Error>(())
                };
                if !matches!(tokio::time::timeout(Duration::from_secs(3),batch).await,Ok(Ok(()))) { break; }
            },
            incoming = read.next() => match incoming {
                Some(Ok(Message::Binary(bytes))) => {
                    if let Ok(packets)=carrier::decode(&bytes) {
                        for range in packets { let _ = forward(&s,id,bytes.slice(range),ForwardKind::Tcp).await; }
                    }
                },
                Some(Ok(Message::Text(text))) if text.len() <= 16384 => {
                    match serde_json::from_str::<Control>(&text).map_err(anyhow::Error::from).and_then(|c| handle_control(&s,id,remote,c)) {
                        Ok(()) => {}, Err(e) => { let _ = write.send(json(&Control::Error { message: e.to_string() })).await; break; }
                    }
                },
                Some(Ok(Message::Ping(p))) => { if write.send(Message::Pong(p)).await.is_err() { break; } },
                Some(Ok(Message::Pong(_))) => {},
                _ => break,
            }
        }
    }
    unregister(&s, id, generation);
}
fn handle_control(s: &Shared, id: NodeId, remote: SocketAddr, control: Control) -> Result<()> {
    let relay_rx_ms = s.relay_clock_ms();
    let mut reg = s.registry.lock().unwrap();
    let client = reg.clients.get_mut(&id).context("session expired")?;
    ensure!(client.controls.consume(1), "控制消息过于频繁");
    client.last_seen = Instant::now();
    if let Control::TimeSyncPing { seq, client_tx_ms } = control {
        let tx = client.tx.clone();
        drop(reg);
        let relay_tx_ms = s.relay_clock_ms();
        let _ = tx.try_send(json(&Control::TimeSyncPong {
            seq,
            client_tx_ms,
            relay_rx_ms,
            relay_tx_ms,
            observed_ttl: 0,
        }));
        return Ok(());
    }
    let network = client.network.clone();
    let credential = client.credential.clone();
    let address = client.address;
    let expires_at = client.expires_at;
    match control {
        Control::Advertise { peer } => {
            ensure!(
                peer.id == id && peer.public_key == client.public_key && peer.ip == client.address,
                "advertisement does not match allocated identity"
            );
            ensure!(
                peer.udp.len() <= 24
                    && peer.tcp.len() <= 24
                    && peer.quic.len() <= 24
                    && peer.direct_peers.len() <= MAX_PEERS
                    && peer.name.len() <= 96
                    && peer.version.len() <= 32
                    && peer.proof.len() <= 64
                    && peer.quic_fingerprint.len() == 64,
                "invalid advertisement"
            );
            if client
                .advert
                .as_ref()
                .is_some_and(|a| a.revision >= peer.revision)
            {
                return Ok(());
            }
            let advert_val = serde_json::to_value(&peer)?;
            client.advert = Some(peer.clone());
            if let Some(room) = reg.rooms.get_mut(&network) {
                room.debug.record(&id.to_string(), "advertise", advert_val);
            }
            gossip_cluster(
                &reg,
                &ClusterMsg::PeerUpsert {
                    record: ClusterPeerRecord {
                        origin_relay: s.relay_id.clone(),
                        network_id: network.clone(),
                        credential,
                        node_id: id,
                        address,
                        expires_at,
                        advert: Some(peer),
                    },
                },
            );
            broadcast_peers(&reg, &network);
        }
        Control::Heartbeat => {
            let tx = client.tx.clone();
            let current_adv = client.advert.clone();
            let new_exp = {
                let room = reg.rooms.get_mut(&network).context("missing network")?;
                room.leases.renew(id, unix_seconds());
                room.last_used = unix_seconds();
                room.leases.leases[&id].expires_at
            };
            if let Some(c) = reg.clients.get_mut(&id) {
                c.expires_at = new_exp;
            }
            let _ = tx.try_send(json(&Control::HeartbeatAck {
                expires_at: new_exp,
                observed_addr: Some(remote.to_string()),
            }));
            gossip_cluster(
                &reg,
                &ClusterMsg::PeerUpsert {
                    record: ClusterPeerRecord {
                        origin_relay: s.relay_id.clone(),
                        network_id: network,
                        credential,
                        node_id: id,
                        address,
                        expires_at: new_exp,
                        advert: current_adv,
                    },
                },
            );
        }
        Control::SetRoomTurbo { enabled } => {
            let room = reg.rooms.get_mut(&network).context("missing room")?;
            ensure!(room.owner == Some(id), "只有房主可以开关强力模式");
            room.turbo_mode = enabled;
            room.debug.record(
                &id.to_string(),
                "room_turbo_mode",
                serde_json::json!({ "enabled": enabled }),
            );
            broadcast_peers(&reg, &network);
        }
        Control::DebugUpload { events } => {
            ensure!(events.len() <= 48, "too many diagnostic events");
            let room = reg.rooms.get_mut(&network).context("missing room")?;
            for event in events {
                ensure!(
                    event.kind.len() <= 64 && serde_json::to_vec(&event)?.len() <= 12000,
                    "diagnostic too large"
                );
                room.debug
                    .record(&id.to_string(), "client", serde_json::to_value(event)?);
            }
        }
        Control::DebugCollect => {
            if let Some(room) = reg.rooms.get(&network) {
                for node in &room.clients {
                    if let Some(c) = reg.clients.get(node) {
                        let _ = c.tx.try_send(json(&Control::DebugCollect));
                    }
                }
            }
        }
        Control::DebugExport { request, cursor } => {
            let tx = client.tx.clone();
            let room = reg.rooms.get(&network).context("missing room")?;
            let (events, next) = room.debug.page(cursor);
            let _ = tx.try_send(json(&Control::DebugPage {
                request,
                events,
                next,
            }));
        }
        _ => bail!("unexpected client control message"),
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ForwardKind {
    Tcp,
    Udp,
    Quic,
}
enum Delivery {
    Tcp(mpsc::Sender<Message>, Bytes),
    Udp(SocketAddr, Vec<u8>),
    Quic(quinn::Connection, Bytes),
    Cluster(mpsc::Sender<ClusterOut>, Bytes),
}
fn prepare_delivery(s: &Shared, from: NodeId, bytes: Bytes, kind: ForwardKind) -> Result<Delivery> {
    let h = Header::parse(&bytes)?;
    ensure!(
        h.source == from && h.source != h.destination,
        "spoofed relay source"
    );
    let mut reg = s.registry.lock().unwrap();
    let source = reg.clients.get_mut(&from).context("unknown relay source")?;
    ensure!(
        source.bytes.consume(bytes.len()),
        "relay bandwidth quota exceeded"
    );
    let network = source.network.clone();
    if let Some(destination) = reg.clients.get_mut(&h.destination) {
        ensure!(
            destination.network == network,
            "cross-network routing denied"
        );
        return match kind {
            ForwardKind::Udp if destination.udp.is_some() => {
                let out = relay_wrap(
                    crypto::RELAY_DATA,
                    h.destination,
                    destination.udp_tx,
                    &destination.token,
                    &bytes,
                );
                destination.udp_tx += 1;
                Ok(Delivery::Udp(destination.udp.unwrap(), out))
            }
            ForwardKind::Quic if destination.quic.is_some() => {
                Ok(Delivery::Quic(destination.quic.clone().unwrap(), bytes))
            }
            _ => Ok(Delivery::Tcp(destination.tx.clone(), bytes)),
        };
    }
    if let Some(remote) = reg.remote_clients.get(&h.destination) {
        ensure!(
            remote.network == network,
            "cross-network cluster routing denied"
        );
        if let Some(link) = reg.cluster_links.get(&remote.origin_relay) {
            let kind_tag: u8 = match kind {
                ForwardKind::Tcp => 0,
                ForwardKind::Udp => 1,
                ForwardKind::Quic => 2,
            };
            let mut tagged = Vec::with_capacity(bytes.len() + 1);
            tagged.push(kind_tag);
            tagged.extend_from_slice(&bytes);
            return Ok(Delivery::Cluster(link.tx.clone(), Bytes::from(tagged)));
        }
    }
    bail!("destination offline")
}
async fn execute_delivery(s: &Shared, delivery: Delivery) -> Result<()> {
    match delivery {
        Delivery::Tcp(tx, b) => {
            tx.try_send(Message::Binary(b))
                .map_err(|_| anyhow::anyhow!("relay queue full"))?;
        }
        Delivery::Udp(addr, b) => {
            s.udp.send_to(&b, addr).await?;
        }
        Delivery::Quic(c, b) => {
            tokio::time::timeout(Duration::from_millis(250), c.send_datagram_wait(b))
                .await
                .context("QUIC relay queue timed out")??;
        }
        Delivery::Cluster(tx, b) => {
            tx.try_send(ClusterOut::Binary(b))
                .map_err(|_| anyhow::anyhow!("cluster queue full"))?;
        }
    }
    Ok(())
}
async fn forward(s: &Shared, from: NodeId, bytes: Bytes, kind: ForwardKind) -> Result<()> {
    let delivery = prepare_delivery(s, from, bytes, kind)?;
    execute_delivery(s, delivery).await
}
async fn udp_loop(s: Shared) {
    let mut buf = [0u8; MAX_FRAME + 129];
    let mut stun_quota = Quota::new(64 * 1024);
    loop {
        tokio::select! {
            _ = s.cancel.cancelled() => break,
            received = s.udp.recv_from(&mut buf) => {
                let Ok((n,address)) = received else { continue; };
                if n == d2d_protocol::timesync::PING_WIRE_LEN {
                    if let Ok(ping) = d2d_protocol::timesync::TimeSyncPing::decode_udp(&buf[..n]) {
                        let rx_ms = s.relay_clock_ms();
                        let pong = d2d_protocol::timesync::TimeSyncPong {
                            seq: ping.seq,
                            client_tx_ms: ping.client_tx_ms,
                            relay_rx_ms: rx_ms,
                            relay_tx_ms: s.relay_clock_ms(),
                            observed_ttl: 0,
                        }
                        .encode_udp();
                        if stun_quota.consume(pong.len()) {
                            let _ = s.udp.send_to(&pong, address).await;
                        }
                        continue;
                    }
                }
                if (20..=64).contains(&n) {
                    if let Some(txid) = d2d_protocol::stun::parse_binding_request(&buf[..n]) {
                        let resp = d2d_protocol::stun::binding_response(&txid, canonical(address));
                        if stun_quota.consume(resp.len()) {
                            let _ = s.udp.send_to(&resp, address).await;
                        }
                        continue;
                    }
                }
                if n < 61 || n > MAX_FRAME+128 || buf[..4] != crypto::RELAY_MAGIC { continue; }
                let id = NodeId(buf[5..21].try_into().unwrap());
                let result = (|| -> Result<(u8,Vec<u8>)> {
                    let mut reg = s.registry.lock().unwrap(); let c = reg.clients.get_mut(&id).context("unknown UDP peer")?;
                    let (kind,_,seq,payload) = relay_unwrap(&buf[..n],&c.token)?;
                    ensure!(c.udp_rx.accepts(seq), "replayed relay packet"); c.udp_rx.commit(seq);
                    match kind {
                        crypto::RELAY_REGISTER => {
                            ensure!(payload.len() >= 64 && c.controls.consume(1), "invalid/rate-limited registration");
                            c.udp = Some(address);
                            let packet = relay_wrap(crypto::RELAY_OBSERVED,id,c.udp_tx,&c.token,canonical(address).to_string().as_bytes()); c.udp_tx += 1;
                            Ok((kind,packet))
                        },
                        crypto::RELAY_DATA => { ensure!(c.udp == Some(address), "register this endpoint first"); Ok((kind,payload.to_vec())) },
                        _ => bail!("unknown relay UDP type"),
                    }
                })();
                match result {
                    Ok((crypto::RELAY_REGISTER,reply)) => { let _ = s.udp.send_to(&reply,address).await; },
                    Ok((crypto::RELAY_DATA,payload)) => { let _ = forward(&s,id,payload.into(),ForwardKind::Udp).await; },
                    _ => {},
                }
            }
        }
    }
}
async fn quic_loop(s: Shared) {
    let slots = Arc::new(Semaphore::new(s.config.max_connections));
    loop {
        tokio::select! {
            _ = s.cancel.cancelled() => break,
            incoming = s.quic.accept() => {
                let Some(incoming) = incoming else { break; }; let Ok(slot) = slots.clone().try_acquire_owned() else { incoming.refuse(); continue; };
                let state = s.clone(); tokio::spawn(async move { let _slot = slot; let _ = serve_quic(state,incoming).await; });
            }
        }
    }
}
async fn serve_quic(s: Shared, incoming: quinn::Incoming) -> Result<()> {
    let connection = tokio::time::timeout(Duration::from_secs(5), incoming).await??;
    let (mut write, mut read) =
        tokio::time::timeout(Duration::from_secs(5), connection.accept_bi()).await??;
    let auth = tokio::time::timeout(Duration::from_secs(5), read.read_to_end(48)).await??;
    ensure!(auth.len() == 48, "invalid QUIC auth");
    let id = NodeId(auth[..16].try_into()?);
    let (cancel, generation) = {
        let mut reg = s.registry.lock().unwrap();
        let c = reg.clients.get_mut(&id).context("unknown QUIC peer")?;
        crypto::verify_mac(
            &c.token,
            b"QUIC connection",
            &crypto::mac(&auth[16..], b"QUIC connection"),
        )?;
        if let Some(old) = c.quic.replace(connection.clone()) {
            old.close(0u32.into(), b"replaced");
        }
        let _ = c.tx.try_send(json(&Control::QuicObserved {
            address: canonical(connection.remote_address()),
        }));
        (c.cancel.clone(), c.generation)
    };
    write.write_all(b"OK").await?;
    write.finish()?;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            packet = connection.read_datagram() => { let Ok(packet) = packet else { break; }; let _ = forward(&s,id,packet,ForwardKind::Quic).await; }
        }
    }
    let mut reg = s.registry.lock().unwrap();
    if let Some(c) = reg
        .clients
        .get_mut(&id)
        .filter(|c| c.generation == generation)
    {
        if c.quic
            .as_ref()
            .is_some_and(|q| q.stable_id() == connection.stable_id())
        {
            c.quic = None;
        }
    }
    connection.close(0u32.into(), b"session closed");
    Ok(())
}
async fn cleanup_loop(s: Shared) {
    let mut interval = tokio::time::interval(Duration::from_secs(10));
    loop {
        tokio::select! {
            _ = s.cancel.cancelled() => break,
            _ = interval.tick() => {
                let stale: Vec<_> = { let reg = s.registry.lock().unwrap(); reg.clients.iter().filter(|(_,c)| c.last_seen.elapsed() > Duration::from_secs(45)).map(|(id,c)| (*id,c.generation)).collect() };
                for (id,generation) in stale { unregister(&s,id,generation); }
                let mut reg = s.registry.lock().unwrap(); let now = unix_seconds();
                reg.remote_clients.retain(|_, rc| rc.expires_at > now);
                for room in reg.rooms.values_mut(){room.leases.leases.retain(|_,l|l.expires_at>now);}
            }
        }
    }
    let reg = s.registry.lock().unwrap();
    for c in reg.clients.values() {
        c.cancel.cancel();
    }
}
