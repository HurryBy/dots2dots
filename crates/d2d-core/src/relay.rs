//! Rendezvous, bounded leases and opaque E2E packet forwarding.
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
    control::{Control, PeerAdvert},
    crypto::{self, relay_unwrap, relay_wrap},
    frame::{Header, NodeId},
    replay::ReplayWindow,
};
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{Semaphore, mpsc},
};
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
        }
    }
}
pub struct RelayHandle {
    pub http: SocketAddr,
    pub udp: SocketAddr,
    pub quic: SocketAddr,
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
    public_key: String,
    address: std::net::Ipv4Addr,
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
#[derive(Default)]
struct Room {
    leases: LeasePool,
    clients: HashSet<NodeId>,
    last_used: u64,
    auth: crate::room_auth::RoomAuth,
    debug: crate::diagnostics::RoomLog,
}
#[derive(Default)]
struct Registry {
    clients: HashMap<NodeId, Client>,
    rooms: HashMap<String, Room>,
}
struct RelayState {
    registry: Mutex<Registry>,
    udp: Arc<UdpSocket>,
    quic: quinn::Endpoint,
    fingerprint: String,
    config: RelayConfig,
    slots: Arc<Semaphore>,
    started: Instant,
    cancel: CancellationToken,
}
type Shared = Arc<RelayState>;

pub async fn spawn_relay(config: RelayConfig) -> Result<RelayHandle> {
    ensure!(
        config.max_connections > 0 && config.max_connections <= 16384,
        "invalid connection limit"
    );
    ensure!(config.bytes_per_second >= 1024, "bandwidth limit too small");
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
    let state = Arc::new(RelayState {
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
        .with_state(state.clone());
    let task = tokio::spawn(async move {
        let udp_task = tokio::spawn(udp_loop(state.clone()));
        let quic_task = tokio::spawn(quic_loop(state.clone()));
        let cleanup_task = tokio::spawn(cleanup_loop(state.clone()));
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
        let _ = tokio::join!(udp_task, quic_task, cleanup_task);
    });
    Ok(RelayHandle {
        http,
        udp: udp_addr,
        quic: quic_addr,
        cancel,
        task: Some(task),
    })
}
#[derive(Serialize)]
struct Health {
    service: &'static str,
    protocol: u8,
    clients: usize,
    uptime_seconds: u64,
}
async fn health(State(s): State<Shared>) -> Json<Health> {
    Json(Health {
        service: "Dots2Dots relay",
        protocol: VERSION,
        clients: s.registry.lock().unwrap().clients.len(),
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
    reg.rooms
        .get(network)
        .into_iter()
        .flat_map(|r| r.clients.iter())
        .filter_map(|id| reg.clients.get(id).and_then(|c| c.advert.clone()))
        .collect()
}
fn broadcast_peers(reg: &Registry, network: &str) {
    let msg = json(&Control::Peers {
        peers: peers(reg, network),
    });
    if let Some(room) = reg.rooms.get(network) {
        for id in &room.clients {
            if let Some(c) = reg.clients.get(id) {
                let _ = c.tx.try_send(msg.clone());
            }
        }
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
        network_id,
        node_id,
        public_key,
        name,
        auth_version,
        credential,
        ip,
        relay_token,
    } = hello
    else {
        bail!("first message must be hello");
    };
    ensure!(version == VERSION, "协议版本不兼容");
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
    ensure!(
        reg.rooms.contains_key(&network_id) || reg.rooms.len() < 1024,
        "中继网络数量已达上限"
    );
    let room = reg.rooms.entry(network_id.clone()).or_default();
    room.auth.join(&node_id.to_string(), &credential)?;
    room.debug.record(
        &node_id.to_string(),
        "relay_join",
        serde_json::json!({"name":name,"source_addr":remote.to_string()}),
    );
    ensure!(room.clients.len() < MAX_PEERS, "网络节点已达上限");
    let lease = room.leases.allocate(node_id, &ip, unix_seconds())?;
    room.clients.insert(node_id);
    room.last_used = unix_seconds();
    let mut token = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut token);
    let generation = rand::random();
    reg.clients.insert(
        node_id,
        Client {
            network: network_id.clone(),
            public_key,
            address: lease.address,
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
            controls: Quota::new(60),
            cancel,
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
            room.last_used = unix_seconds();
        }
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
    let mut reg = s.registry.lock().unwrap();
    let client = reg.clients.get_mut(&id).context("session expired")?;
    ensure!(client.controls.consume(1), "控制消息过于频繁");
    client.last_seen = Instant::now();
    let network = client.network.clone();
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
            client.advert = Some(peer);
            if let Some(room) = reg.rooms.get_mut(&network) {
                room.debug.record(&id.to_string(), "advertise", advert_val);
            }
            broadcast_peers(&reg, &network);
        }
        Control::Heartbeat => {
            let tx = client.tx.clone();
            let room = reg.rooms.get_mut(&network).context("missing network")?;
            room.leases.renew(id, unix_seconds());
            room.last_used = unix_seconds();
            let _ = tx.try_send(json(&Control::HeartbeatAck {
                expires_at: room.leases.leases[&id].expires_at,
                observed_addr: Some(remote.to_string()),
            }));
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
    let destination = reg
        .clients
        .get_mut(&h.destination)
        .context("destination offline")?;
    ensure!(
        destination.network == network,
        "cross-network routing denied"
    );
    match kind {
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
    }
}
async fn forward(s: &Shared, from: NodeId, bytes: Bytes, kind: ForwardKind) -> Result<()> {
    match prepare_delivery(s, from, bytes, kind)? {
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
    }
    Ok(())
}
async fn udp_loop(s: Shared) {
    let mut buf = [0u8; MAX_FRAME + 129];
    let mut stun_quota = Quota::new(64 * 1024);
    loop {
        tokio::select! {
            _ = s.cancel.cancelled() => break,
            received = s.udp.recv_from(&mut buf) => {
                let Ok((n,address)) = received else { continue; };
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
                for room in reg.rooms.values_mut(){room.leases.leases.retain(|_,l|l.expires_at>now);}
            }
        }
    }
    let reg = s.registry.lock().unwrap();
    for c in reg.clients.values() {
        c.cancel.cancel();
    }
}
