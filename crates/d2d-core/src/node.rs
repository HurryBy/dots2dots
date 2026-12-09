//! Single-owner session state, bounded queues and make-before-break path switching.
use crate::{
    device, diagnostics, discovery, exit_nat, nat, net_env, port_mapping, punch,
    relay::unix_seconds,
    selection, tcp_punch,
    transport::{self, NetworkEvent, Route},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use d2d_protocol::{
    Ipv6Net, MAX_PEERS, MAX_REASSEMBLED, QUEUE_DEPTH, Url, VERSION, carrier,
    config::{NodeConfig, TunnelMode},
    control::{Control, NodeSnapshot, PathSnapshot, PeerAdvert, PeerSnapshot, RelayStatusSnapshot},
    crypto::{self, Identity, NetworkKey, PendingHandshake, Session},
    frame::{self, Header, IpPacketInfo, NodeId},
    path::{PathKey, PathKind, Scheduler},
    replay::ReplayWindow,
    stun,
};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc, oneshot, watch},
};
use tokio_tungstenite::{
    MaybeTlsStream, connect_async_with_config,
    tungstenite::{Message, client::IntoClientRequest, protocol::WebSocketConfig},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

const FRAGMENT: u8 = 5;
const DISCOVERY_SYNC: u8 = 6;
const PUNCH_PLAN: u8 = 7;
const NAT_PROFILE_MSG: u8 = 9;
const TCP_PUNCH_SYNC: u8 = 10;
const PEER_WITNESS: u8 = 11;
const PEER_FORWARD: u8 = 12;
#[cfg(test)]
static START_DELAYS: std::sync::OnceLock<Mutex<HashMap<String, Duration>>> =
    std::sync::OnceLock::new();
#[cfg(test)]
pub(crate) fn delay_start_for_test(name: &str, delay: Duration) {
    START_DELAYS
        .get_or_init(Default::default)
        .lock()
        .unwrap()
        .insert(name.into(), delay);
}

struct PunchState {
    generation: u64,
    sockets: Vec<Arc<tokio::net::UdpSocket>>,
    candidates: Vec<SocketAddr>,
    sniper_endpoint: Option<SocketAddr>,
    role: punch::PunchRole,
    permits: Vec<tokio::sync::OwnedSemaphorePermit>,
    cancel: CancellationToken,
    announced: bool,
    attempts: usize,
    birthday_expanded: bool,
    feistel_cursor: u32,
    feistel_seed: u32,
}
impl Drop for PunchState {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
#[derive(Debug)]
struct LocalCongestion;
impl std::fmt::Display for LocalCongestion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("本地发送队列拥塞")
    }
}
impl std::error::Error for LocalCongestion {}
pub struct AppPacket {
    pub source: NodeId,
    pub payload: Vec<u8>,
}
enum Command {
    Send {
        peer: NodeId,
        payload: Vec<u8>,
        answer: oneshot::Sender<Result<()>>,
    },
    IpPacket {
        packet: Vec<u8>,
        answer: oneshot::Sender<Result<()>>,
    },
    EthernetFrame {
        frame: Vec<u8>,
        answer: oneshot::Sender<Result<()>>,
    },
    ForcePath(Option<String>, oneshot::Sender<()>),
    AndroidFd(i32),
    ExportDebug {
        answer: oneshot::Sender<Result<serde_json::Value>>,
    },
    #[cfg(test)]
    BlockDirect(bool),
    #[cfg(test)]
    BlockPeerDirect(NodeId, bool),
    #[cfg(test)]
    CandidateForTest(SocketAddr),
    #[cfg(test)]
    UdpAddressForTest(oneshot::Sender<SocketAddr>),
    #[cfg(test)]
    BlockKind(PathKind, bool),
    #[cfg(test)]
    CandidatesChanged(oneshot::Sender<()>),
    #[cfg(test)]
    PunchFixture {
        gateway: Arc<crate::nat_fixture::Gateway>,
        start: bool,
        answer: oneshot::Sender<()>,
    },
    #[cfg(test)]
    TcpShiftFixture {
        answer: oneshot::Sender<(u16, SocketAddr, i16)>,
    },
}
pub struct NodeHandle {
    pub status: watch::Receiver<NodeSnapshot>,
    commands: mpsc::Sender<Command>,
    pub inbox: Arc<tokio::sync::Mutex<mpsc::Receiver<AppPacket>>>,
    cancel: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
    log: diagnostics::Shared,
}
impl NodeHandle {
    pub async fn export_debug(&self) -> serde_json::Value {
        let (answer, receive) = oneshot::channel();
        let room = if self
            .commands
            .send(Command::ExportDebug { answer })
            .await
            .is_ok()
        {
            match tokio::time::timeout(Duration::from_secs(90), receive).await {
                Ok(Ok(Ok(value))) => value,
                _ => {
                    serde_json::json!({"available":false,"reason":"中继日志暂不可用，已保留本机记录"})
                }
            }
        } else {
            serde_json::json!({"available":false,"reason":"连接未运行"})
        };
        let mut room_val = room;
        let negotiation_summary = room_val
            .as_object_mut()
            .and_then(|m| m.remove("local_negotiation_summary"))
            .unwrap_or(serde_json::Value::Null);
        serde_json::json!({"schema":2,"version":env!("CARGO_PKG_VERSION"),"exported_ms":unix_seconds()*1000,"scope":"Connection and bilateral P2P negotiation metadata; no passwords, tokens, keys or application payloads","negotiation_summary":negotiation_summary,"local":self.log.lock().unwrap().export(),"room":room_val,"snapshot":self.status.borrow().clone()})
    }
    #[cfg(test)]
    pub(crate) async fn block_kind_for_test(&self, kind: PathKind, blocked: bool) {
        self.commands
            .send(Command::BlockKind(kind, blocked))
            .await
            .unwrap();
    }
    #[cfg(test)]
    pub(crate) async fn candidates_changed_for_test(&self) {
        let (answer, done) = oneshot::channel();
        self.commands
            .send(Command::CandidatesChanged(answer))
            .await
            .unwrap();
        done.await.unwrap();
    }
    #[cfg(test)]
    pub(crate) async fn punch_fixture(
        &self,
        gateway: Arc<crate::nat_fixture::Gateway>,
        start: bool,
    ) {
        let (answer, done) = oneshot::channel();
        self.commands
            .send(Command::PunchFixture {
                gateway,
                start,
                answer,
            })
            .await
            .unwrap();
        done.await.unwrap();
    }
    #[cfg(test)]
    pub(crate) async fn udp_address_for_test(&self) -> SocketAddr {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::UdpAddressForTest(tx))
            .await
            .unwrap();
        rx.await.unwrap()
    }
    #[cfg(test)]
    pub(crate) async fn tcp_shift_fixture_for_test(&self) -> (u16, SocketAddr, i16) {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::TcpShiftFixture { answer: tx })
            .await
            .unwrap();
        rx.await.unwrap()
    }
    #[cfg(test)]
    pub(crate) async fn candidate_for_test(&self, endpoint: SocketAddr) -> Result<()> {
        self.commands
            .send(Command::CandidateForTest(endpoint))
            .await?;
        Ok(())
    }
    #[cfg(test)]
    pub(crate) async fn block_direct_for_test(&self, blocked: bool) -> Result<()> {
        self.commands.send(Command::BlockDirect(blocked)).await?;
        Ok(())
    }
    #[cfg(test)]
    pub(crate) async fn block_peer_direct_for_test(&self, peer: NodeId, blocked: bool) -> Result<()> {
        self.commands
            .send(Command::BlockPeerDirect(peer, blocked))
            .await?;
        Ok(())
    }
    /// In-memory TUN ingress used by repeatable protocol benchmarks.
    pub async fn send_ipv4(&self, packet: Vec<u8>) -> Result<()> {
        frame::inspect_ipv4(&packet)?;
        let (answer, receive) = oneshot::channel();
        self.commands
            .send(Command::IpPacket { packet, answer })
            .await
            .context("node stopped")?;
        receive.await.context("node stopped")?
    }
    /// In-memory dual-stack (IPv4/IPv6) TUN ingress.
    pub async fn send_ip(&self, packet: Vec<u8>) -> Result<()> {
        frame::inspect_ip(&packet)?;
        let (answer, receive) = oneshot::channel();
        self.commands
            .send(Command::IpPacket { packet, answer })
            .await
            .context("node stopped")?;
        receive.await.context("node stopped")?
    }
    /// In-memory Layer-2 TAP Ethernet II frame ingress.
    pub async fn send_ethernet(&self, frame_bytes: Vec<u8>) -> Result<()> {
        frame::inspect_ethernet(&frame_bytes)?;
        let (answer, receive) = oneshot::channel();
        self.commands
            .send(Command::EthernetFrame {
                frame: frame_bytes,
                answer,
            })
            .await
            .context("node stopped")?;
        receive.await.context("node stopped")?
    }
    pub async fn send_application(&self, peer: NodeId, payload: Vec<u8>) -> Result<()> {
        ensure!(
            payload.len() <= 1280,
            "application diagnostic payload exceeds 1280 bytes"
        );
        let (answer, receive) = oneshot::channel();
        self.commands
            .send(Command::Send {
                peer,
                payload,
                answer,
            })
            .await
            .context("node stopped")?;
        receive.await.context("node stopped")?
    }
    pub async fn force_path_for_test(&self, path: Option<String>) -> Result<()> {
        let (answer, done) = oneshot::channel();
        self.commands.send(Command::ForcePath(path, answer)).await?;
        done.await?;
        Ok(())
    }
    pub async fn supply_android_fd(&self, fd: i32) -> Result<()> {
        self.commands.send(Command::AndroidFd(fd)).await?;
        Ok(())
    }
    pub fn cancel(&self) {
        self.cancel.cancel();
    }
    pub async fn stop(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
    pub async fn wait_online(&mut self, timeout: Duration) -> Result<NodeSnapshot> {
        tokio::time::timeout(timeout, async {
            loop {
                let snapshot = self.status.borrow().clone();
                if snapshot.state == "online" {
                    return Ok(snapshot);
                }
                if snapshot.state == "error" {
                    bail!("{}", snapshot.message);
                }
                self.status.changed().await?;
            }
        })
        .await
        .context("等待网络连接超时")?
    }
}
impl Drop for NodeHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
pub fn start_node(mut config: NodeConfig) -> Result<NodeHandle> {
    config.validate()?;
    let initial = NodeSnapshot {
        state: "connecting".into(),
        message: "正在建立加密网络…".into(),
        client_version: env!("CARGO_PKG_VERSION").into(),
        dev_mode: if config.dev_mode == TunnelMode::Tap && !cfg!(target_os = "android") {
            "tap".into()
        } else {
            "tun".into()
        },
        advertise_exit_node: config.advertise_exit_node,
        network: config.network.trim().to_owned(),
        ..Default::default()
    };
    let (status_tx, status) = watch::channel(initial);
    let (commands, mut command_rx) = mpsc::channel(QUEUE_DEPTH);
    let (app_tx, app_rx) = mpsc::channel(4096);
    let cancel = CancellationToken::new();
    let log: diagnostics::Shared = Default::default();
    let task_log = log.clone();
    let run_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        let network = config.network.trim().to_owned();
        let password = std::mem::take(&mut config.password);
        let key = tokio::task::spawn_blocking(move || {
            let result = NetworkKey::derive(&network, &password);
            let mut password = password;
            password.zeroize();
            result
        })
        .await;
        let key = match key {
            Ok(Ok(k)) => k,
            other => {
                status_tx.send_modify(|s| {
                    s.state = "error".into();
                    s.message = format!(
                        "密钥初始化失败：{}",
                        match other {
                            Ok(Err(e)) => e.to_string(),
                            Err(e) => e.to_string(),
                            _ => unreachable!(),
                        }
                    );
                });
                return;
            }
        };
        let identity = match &config.identity_path {
            Some(p) => Identity::load_or_create(Path::new(p)),
            None => Ok(Identity::generate()),
        };
        let identity = match identity {
            Ok(i) => i,
            Err(e) => {
                status_tx.send_modify(|s| {
                    s.state = "error".into();
                    s.message = e.to_string();
                });
                return;
            }
        };
        status_tx.send_modify(|s| {
            s.node_id = identity.id.to_string();
            s.local_mac = Some(frame::format_mac(identity.id.virtual_mac()));
        });
        let mut attempts = 0u32;
        let mut learned_relays: Vec<Url> = Vec::new();
        task_log.lock().unwrap().record("client_start",serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"platform":std::env::consts::OS,"node":identity.id.to_string(),"name":config.node_name}));
        loop {
            if run_cancel.is_cancelled() {
                break;
            }
            #[cfg(target_os = "android")]
            {
                config.android_tun_fd = None;
            }
            status_tx.send_modify(|s| {
                s.state = if attempts == 0 {
                    "connecting"
                } else {
                    "reconnecting"
                }
                .into();
                s.reconnects = attempts;
                s.message = "正在连接中继并协商网络地址…".into();
                s.peers.clear();
                s.tun_active = false;
                s.encrypted = false;
            });
            let started = Instant::now();
            let result = run_session(
                &mut config,
                &mut learned_relays,
                &identity,
                &key,
                &status_tx,
                &mut command_rx,
                &app_tx,
                run_cancel.clone(),
                task_log.clone(),
            )
            .await;
            if run_cancel.is_cancelled() {
                break;
            }
            let message = result
                .err()
                .map(|e| format!("{e:#}"))
                .unwrap_or_else(|| "中继连接已关闭".into());
            task_log.lock().unwrap().record(
                "connection_error",
                serde_json::json!({"message":message,"attempt":attempts}),
            );
            if message.contains("密码错误")
                || message.contains("已锁定")
                || message.contains("需升级客户端")
            {
                status_tx.send_modify(|s| {
                    s.state = "rejected".into();
                    s.message = message.clone();
                    s.tun_active = false;
                    s.encrypted = false;
                });
                return;
            }
            tracing::warn!(error=%message,"node reconnecting");
            status_tx.send_modify(|s| {
                s.state = "error".into();
                s.message = format!("{message}；将自动重试");
                s.tun_active = false;
                s.encrypted = false;
                for p in &mut s.peers {
                    p.connected = false;
                }
            });
            attempts = if started.elapsed() > Duration::from_secs(60) {
                1
            } else {
                attempts.saturating_add(1)
            };
            let delay = Duration::from_millis(
                (500u64.saturating_mul(1u64 << attempts.min(5))).min(15000)
                    + (rand::random::<u16>() as u64 % 300),
            );
            tokio::select! { _ = run_cancel.cancelled() => break, _ = tokio::time::sleep(delay) => {} }
        }
        status_tx.send_modify(|s| {
            s.state = "disconnected".into();
            s.message = "已断开网络".into();
            s.peers.clear();
            s.local_ip = None;
            s.local_ipv6 = None;
            s.active_exit_node = None;
            s.interface_name = None;
            s.tun_active = false;
            s.encrypted = false;
            s.tx_bps = 0.0;
            s.rx_bps = 0.0;
            s.direct_peers = 0;
            s.relay_peers = 0;
        });
    });
    Ok(NodeHandle {
        status,
        commands,
        inbox: Arc::new(tokio::sync::Mutex::new(app_rx)),
        cancel,
        task: Some(task),
        log,
    })
}

struct Pending {
    state: PendingHandshake,
    packet: Vec<u8>,
    sent: Instant,
    created: Instant,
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
struct Peer {
    advert: PeerAdvert,
    public: [u8; 32],
    session: Option<Session>,
    next_session: Option<Session>,
    previous: Option<(Session, Instant)>,
    pending: Option<Pending>,
    cached_reply: Option<(u64, Vec<u8>)>,
    seen_handshakes: VecDeque<u64>,
    routes: HashMap<PathKey, Route>,
    scheduler: Scheduler,
    mtu_caps: HashMap<PathKey, usize>,
    key_rotations: u64,
    discovered: Instant,
    discovery_until: Instant,
    round_signal_pending: bool,
    last_keepalive: Instant,
    last_sync: Instant,
    dial_cursor: usize,
    probe_cursor: usize,
    predicted: Vec<SocketAddr>,
    prediction_sent: HashMap<SocketAddr, u8>,
    discovery_probes_sent: u64,
    discovery_probes_timeout: u64,
    discovery_probes_ok: u64,
    dial_fail_logged: u32,
    keepalives_sent: u64,
    punch: Option<PunchState>,
    remote_plan: Option<punch::Plan>,
    remote_profile: Option<d2d_protocol::control::NatProfile>,
    profile_sent_rev: u64,
    last_profile_sent: Instant,
    last_plan_rx: Instant,
    last_tcp_punch: Instant,
    tcp_punch_round: u64,
    tcp_punch_rx_round: u64,
    dead_tcp_targets: HashMap<SocketAddr, (u8, Instant)>,
    witness_sent: HashSet<SocketAddr>,
    forward_tokens: f64,
    forward_updated: Instant,
    last_bg_refresh: Instant,
    last_dial: Instant,
    last_handshake: Instant,
    agreement: selection::Agreement,
    discovery_done: bool,
    tx_bytes: u64,
    rx_bytes: u64,
}
impl Peer {
    /// The currently usable data path may be the relay while nomination is still
    /// pending. Reporting it must not pin it or change the discovery agreement.
    fn data_route(&self, now: u64, forced: Option<&str>, relay_available: bool) -> Option<Route> {
        if self.session.as_ref().is_none_or(Session::expired) {
            return None;
        }
        if let Some(route) = self
            .scheduler
            .choose_cached(now, forced)
            .and_then(|key| self.routes.get(&key))
            .filter(|route| route.alive() && (!matches!(route, Route::RelayTcp) || relay_available))
        {
            return Some(route.clone());
        }
        (forced.is_none() && relay_available).then_some(Route::RelayTcp)
    }
    fn restart_discovery(&mut self) {
        // Keep successful sockets and the agreed primary across candidate/STUN
        // updates. Destroying them here made the joining order affect punching.
        self.discovery_done = false;
        self.discovered = Instant::now();
        self.discovery_until = Instant::now() + Duration::from_secs(discovery::DISCOVERY_SECONDS);
        self.round_signal_pending = true;
        self.predicted =
            discovery::profiled_candidates(&self.advert.udp, self.remote_profile.as_ref());
        self.prediction_sent.clear();
        self.probe_cursor = 0;
        self.dial_cursor = 0;
        self.last_dial = Instant::now().checked_sub(Duration::from_secs(10)).unwrap();
    }
    fn needs_direct_upgrade(&self, forced: Option<&str>) -> bool {
        let allows_direct = forced.is_none_or(|f| matches!(f, "udp" | "tcp" | "quic"));
        allows_direct && !self.agreement.has_direct_primary()
    }
    fn remember_route(&mut self, route: Route) {
        let key = route.key();
        if self.routes.contains_key(&key) {
            if !matches!(route, Route::Udp(_)) {
                self.routes.insert(key, route);
            }
            return;
        }
        if self.routes.len() >= 112 {
            let evict = self
                .routes
                .keys()
                .filter(|k| {
                    !k.kind.is_relay()
                        && self.scheduler.selected.as_ref() != Some(*k)
                        && self
                            .scheduler
                            .metrics
                            .get(*k)
                            .is_none_or(|m| m.samples == 0)
                })
                .min_by_key(|k| {
                    self.scheduler
                        .metrics
                        .get(*k)
                        .map(|m| m.last_ok)
                        .unwrap_or(0)
                })
                .cloned();
            if let Some(k) = evict {
                self.routes.remove(&k);
                self.scheduler.metrics.remove(&k);
                self.mtu_caps.remove(&k);
            } else {
                return;
            }
        }
        self.routes.insert(key, route);
    }
    fn install_session(&mut self, session: Session) {
        let first = self.session.is_none();
        if first {
            self.agreement = selection::Agreement::new(session.id);
        }
        if let Some(old) = self.session.replace(session) {
            self.key_rotations += 1;
            self.previous = Some((old, Instant::now()));
        }
        self.pending = None;
        if first {
            self.restart_discovery();
        }
    }
    fn peer_mac(&self) -> [u8; 6] {
        self.advert
            .mac
            .as_deref()
            .and_then(|s| frame::parse_mac(s).ok())
            .unwrap_or_else(|| self.advert.id.virtual_mac())
    }
}
struct FragmentSet {
    total: usize,
    count: u8,
    parts: Vec<Option<Vec<u8>>>,
    created: Instant,
}
struct Engine<'a> {
    identity: &'a Identity,
    key: &'a NetworkKey,
    config: &'a mut NodeConfig,
    status: &'a watch::Sender<NodeSnapshot>,
    commands: &'a mut mpsc::Receiver<Command>,
    app_tx: &'a mpsc::Sender<AppPacket>,
    udp: Arc<crate::shared_udp::SharedUdp>,
    quic: quinn::Endpoint,
    ws: mpsc::Sender<Message>,
    events: mpsc::Receiver<NetworkEvent>,
    event_tx: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
    tun: Option<device::DeviceHandle>,
    advert: PeerAdvert,
    peers: HashMap<NodeId, Peer>,
    relay_udp: Option<SocketAddr>,
    relay_quic: Option<quinn::Connection>,
    token: Vec<u8>,
    relay_seq: u64,
    relay_replay: ReplayWindow,
    probes: HashMap<(NodeId, u64), (PathKey, Instant, bool)>,
    fragments: HashMap<(NodeId, u64, u64), FragmentSet>,
    started: Instant,
    tick: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    dropped: u64,
    last_rates: (Instant, u64, u64),
    lease_expires: u64,
    last_control: Instant,
    stun_pending: Arc<Mutex<HashMap<[u8; 12], SocketAddr>>>,
    observed: HashMap<String, SocketAddr>,
    dial_slots: Arc<Semaphore>,
    last_stun: Instant,
    local_addresses: Vec<IpAddr>,
    local_env: net_env::LocalNetEnv,
    secondary_udp: Vec<Arc<tokio::net::UdpSocket>>,
    tcp_port_local: u16,
    relay_http_whoami: Option<(SocketAddr, String)>,
    relay_observed_ip: Option<IpAddr>,
    local_profile: d2d_protocol::control::NatProfile,
    profile_revision: u64,
    nat_report: nat::NatReport,
    punch_slots: Arc<Semaphore>,
    relay_version: String,
    active_relay_url: String,
    relay_statuses: Vec<RelayStatusSnapshot>,
    ipv6_net: Option<Ipv6Net>,
    local_mac: [u8; 6],
    mac_table: HashMap<[u8; 6], (NodeId, Instant)>,
    exit_nat: Option<Arc<exit_nat::ExitNat>>,
    exit_rx: mpsc::Receiver<(NodeId, Vec<u8>)>,
    last_relay_register: Option<Instant>,
    log: diagnostics::Shared,
    uploaded_seq: u64,
    export_pending: Option<(
        u64,
        Vec<serde_json::Value>,
        oneshot::Sender<Result<serde_json::Value>>,
    )>,
    export_after: Option<(Instant, oneshot::Sender<Result<serde_json::Value>>)>,
    export_next: Option<(u64, u64)>,
    #[cfg(test)]
    block_direct: bool,
    #[cfg(test)]
    candidate_override: bool,
    #[cfg(test)]
    nat_fixture: Option<Arc<crate::nat_fixture::Gateway>>,
    #[cfg(test)]
    blocked_kinds: HashSet<PathKind>,
    #[cfg(test)]
    blocked_direct_peers: HashSet<NodeId>,
}

async fn probe_relay_candidates(
    urls: &[Url],
    cancel: &CancellationToken,
) -> Vec<(Url, Option<f64>)> {
    if urls.len() <= 1 {
        return urls.iter().cloned().map(|u| (u, None)).collect();
    }
    let mut set = tokio::task::JoinSet::new();
    for (idx, u) in urls.iter().cloned().enumerate() {
        let c = cancel.clone();
        set.spawn(async move {
            let host = u.host_str().unwrap_or_default().to_owned();
            let port = u.port_or_known_default().unwrap_or(443);
            let t0 = Instant::now();
            let probe = async {
                let mut addrs = tokio::net::lookup_host((host.as_str(), port)).await?;
                let first = addrs.next().context("no addr")?;
                let stream = TcpStream::connect(first).await?;
                drop(stream);
                Ok::<f64, anyhow::Error>(t0.elapsed().as_secs_f64() * 1000.0)
            };
            let rtt = tokio::select! {
                _ = c.cancelled() => None,
                res = tokio::time::timeout(Duration::from_millis(2500), probe) => res.ok().and_then(Result::ok),
            };
            (idx, u, rtt)
        });
    }
    let mut results = Vec::with_capacity(urls.len());
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            results.push(item);
        }
    }
    results.sort_by(|a, b| match (a.2, b.2) {
        (Some(ra), Some(rb)) => ra.total_cmp(&rb).then(a.0.cmp(&b.0)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.0.cmp(&b.0),
    });
    results.into_iter().map(|(_, u, rtt)| (u, rtt)).collect()
}

async fn run_session(
    config: &mut NodeConfig,
    learned_relays: &mut Vec<Url>,
    identity: &Identity,
    key: &NetworkKey,
    status: &watch::Sender<NodeSnapshot>,
    commands: &mut mpsc::Receiver<Command>,
    app_tx: &mpsc::Sender<AppPacket>,
    outer_cancel: CancellationToken,
    log: diagnostics::Shared,
) -> Result<()> {
    let cancel = outer_cancel.child_token();
    let _guard = cancel.clone().drop_guard();
    let mut candidate_urls = config.relay_urls()?;
    for extra in learned_relays.iter() {
        if !candidate_urls.contains(extra) && candidate_urls.len() < 16 {
            candidate_urls.push(extra.clone());
        }
    }
    let probed = probe_relay_candidates(&candidate_urls, &cancel).await;
    if cancel.is_cancelled() {
        return Ok(());
    }
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(2 * 1024 * 1024))
        .max_frame_size(Some(2 * 1024 * 1024));
    let mut last_conn_err: Option<anyhow::Error> = None;
    let mut connected_bundle = None;
    for (raw_url, probed_rtt) in &probed {
        let mut url = raw_url.clone();
        let mut relay_token = url.fragment().map(str::to_owned);
        url.set_fragment(None);
        let display_url = url.to_string();
        let query = url
            .query_pairs()
            .filter(|(k, _)| k != "network" && k != "node")
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect::<Vec<_>>();
        url.set_query(None);
        url.query_pairs_mut()
            .extend_pairs(query)
            .append_pair("network", &key.id)
            .append_pair("node", &identity.id.to_string());
        let Some(host) = url.host_str().map(str::to_owned) else {
            continue;
        };
        let port = url.port_or_known_default().unwrap_or(443);
        let addresses = match tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        {
            Ok(Ok(iter)) => iter.collect::<Vec<_>>(),
            Ok(Err(e)) => {
                last_conn_err = Some(e.into());
                continue;
            }
            Err(_) => {
                last_conn_err = Some(anyhow::anyhow!("中继域名解析超时"));
                continue;
            }
        };
        if addresses.is_empty() {
            last_conn_err = Some(anyhow::anyhow!("中继域名没有可用地址"));
            continue;
        }
        let may_negotiate = relay_token.is_none()
            && (url.scheme() == "wss"
                || url.host_str().is_some_and(|h| {
                    h == "localhost" || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
                }));
        let mut attempted_admission = false;
        let attempt_ws = loop {
            let mut request = url.as_str().into_client_request()?;
            if let Some(token) = &relay_token {
                request
                    .headers_mut()
                    .insert("Authorization", format!("Bearer {token}").parse()?);
            }
            let connect = connect_async_with_config(request, Some(ws_config), true);
            let result = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                result = tokio::time::timeout(Duration::from_secs(10), connect) => result,
            };
            let result = match result {
                Ok(r) => r,
                Err(_) => break Err(anyhow::anyhow!("中继连接超时")),
            };
            match result {
                Ok((socket, _)) => break Ok((socket, relay_token)),
                Err(tokio_tungstenite::tungstenite::Error::Http(response))
                    if may_negotiate && !attempted_admission && response.status().as_u16() == 401 =>
                {
                    let Some(ticket) = response
                        .headers()
                        .get("X-D2D-Admission")
                        .and_then(|value| value.to_str().ok())
                        .filter(|value| {
                            value.len() <= 256
                                && value.starts_with("v1.")
                                && value
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'.')
                        })
                    else {
                        break Err(anyhow::anyhow!("中继未开放自动准入，请联系服务器管理员"));
                    };
                    relay_token = Some(ticket.to_owned());
                    attempted_admission = true;
                }
                Err(tokio_tungstenite::tungstenite::Error::Http(response))
                    if response.status().as_u16() == 429 =>
                {
                    break Err(anyhow::anyhow!("连接请求过于频繁，请稍后重试"));
                }
                Err(error) => break Err(error.into()),
            }
        };
        match attempt_ws {
            Ok((socket, tok)) => {
                connected_bundle =
                    Some((socket, tok, url, display_url, host, port, addresses, *probed_rtt));
                break;
            }
            Err(e) => {
                last_conn_err = Some(e);
            }
        }
    }
    let Some((mut ws, relay_token, url, active_relay_url, host, port, addresses, active_rtt)) =
        connected_bundle
    else {
        return Err(last_conn_err.unwrap_or_else(|| anyhow::anyhow!("无法连接任何可用中继")));
    };
    let connected_ip = match ws.get_ref() {
        MaybeTlsStream::Plain(s) => Some(s.peer_addr()?.ip()),
        MaybeTlsStream::Rustls(s) => Some(s.get_ref().0.peer_addr()?.ip()),
        _ => None,
    };
    let hello = Control::Hello {
        version: VERSION,
        client_version: env!("CARGO_PKG_VERSION").into(),
        network_id: key.id.clone(),
        node_id: identity.id,
        public_key: B64.encode(identity.public),
        name: config.node_name.clone(),
        auth_version: 2,
        credential: key.room_credential(),
        ip: config.ip.clone(),
        relay_token,
    };
    ws.send(Message::Text(serde_json::to_string(&hello)?.into()))
        .await?;
    let welcome = tokio::time::timeout(Duration::from_secs(8), ws.next())
        .await?
        .context("中继关闭连接")??;
    let welcome: Control = serde_json::from_str(welcome.to_text()?)?;
    let (
        lease,
        initial_peers,
        udp_port,
        quic_port,
        quic_fingerprint,
        token,
        welcome_observed,
        welcome_relay_version,
        welcome_cluster_relays,
    ) = match welcome {
        Control::Welcome {
            lease,
            peers,
            udp_port,
            quic_port,
            quic_fingerprint,
            session_token,
            observed_addr,
            relay_version,
            cluster_relays,
        } => (
            lease,
            peers,
            udp_port,
            quic_port,
            quic_fingerprint,
            B64.decode(session_token)?,
            observed_addr,
            relay_version,
            cluster_relays,
        ),
        Control::Error { message } => bail!("{message}"),
        _ => bail!("中继返回了无效的欢迎消息"),
    };
    for cr in &welcome_cluster_relays {
        if let Ok(parsed) = NodeConfig::normalize_relay_str(cr) {
            if !learned_relays.contains(&parsed) && learned_relays.len() < 16 {
                learned_relays.push(parsed.clone());
            }
            if !candidate_urls.contains(&parsed) && candidate_urls.len() < 16 {
                candidate_urls.push(parsed);
            }
        }
    }
    let effective_relay_version = if welcome_relay_version.is_empty() {
        "0.1.x".to_string()
    } else {
        welcome_relay_version
    };
    let mut relay_statuses: Vec<RelayStatusSnapshot> = probed
        .iter()
        .map(|(u, rtt)| {
            let mut clean = u.clone();
            clean.set_fragment(None);
            let u_str = clean.to_string();
            let is_active = u_str == active_relay_url;
            RelayStatusSnapshot {
                url: u_str,
                version: if is_active {
                    effective_relay_version.clone()
                } else {
                    String::new()
                },
                rtt_ms: if is_active { active_rtt.or(*rtt) } else { *rtt },
                active: is_active,
                healthy: is_active || rtt.is_some(),
            }
        })
        .collect();
    for cr_url in &candidate_urls {
        let mut clean = cr_url.clone();
        clean.set_fragment(None);
        let u_str = clean.to_string();
        if !relay_statuses.iter().any(|r| r.url == u_str) {
            relay_statuses.push(RelayStatusSnapshot {
                url: u_str,
                version: String::new(),
                rtt_ms: None,
                active: false,
                healthy: true,
            });
        }
    }
    ensure!(
        token.len() == 32
            && lease.node == identity.id
            && config.ip.cidr.contains(&lease.address)
            && lease.address != config.ip.cidr.network()
            && lease.address != config.ip.cidr.broadcast(),
        "中继返回了无效的地址租约"
    );
    if config.ip.mode == d2d_protocol::config::IpMode::Static {
        ensure!(
            config.ip.address == Some(lease.address),
            "中继返回的地址不符合静态配置"
        );
    }
    let (event_tx, events) = mpsc::channel(QUEUE_DEPTH * 4);
    let (ws_tx, mut ws_rx) = mpsc::channel::<Message>(QUEUE_DEPTH);
    let (mut write, mut read) = ws.split();
    let write_cancel = cancel.clone();
    let write_events = event_tx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! { _=write_cancel.cancelled()=>break, packet=ws_rx.recv()=>{
                let Some(packet)=packet else {break;};
                let batch=async{
                    // Let already-runnable producers complete this scheduling
                    // turn. No timer or wait for another packet is introduced.
                    tokio::task::yield_now().await;
                    let mut ready=vec![packet];
                    for _ in 1..carrier::MAX_PACKETS { let Ok(next)=ws_rx.try_recv()else{break;};ready.push(next); }
                    for message in batch_ws_messages(ready)? { write.feed(message).await?; }
                    write.flush().await?;
                    Ok::<_,anyhow::Error>(())
                };
                if !matches!(tokio::time::timeout(Duration::from_secs(4),batch).await,Ok(Ok(()))) { let _=write_events.send(NetworkEvent::ControlClosed("中继发送失败".into())).await; break; }
            } }
        }
        let _ = write.close().await;
    });
    let read_cancel = cancel.clone();
    let read_events = event_tx.clone();
    let read_ws = ws_tx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _=read_cancel.cancelled()=>break,
                message=read.next()=>match message {
                    Some(Ok(Message::Text(text))) => { if let Ok(c)=serde_json::from_str::<Control>(&text) { if read_events.send(NetworkEvent::Control(c)).await.is_err() { break; } } },
                    Some(Ok(Message::Binary(bytes))) => {
                        if let Ok(packets)=carrier::decode(&bytes) {
                            for range in packets { let _=read_events.try_send(NetworkEvent::Packet {bytes:bytes.slice(range),route:Route::RelayTcp}); }
                        }
                    },
                    Some(Ok(Message::Ping(p)))=>{ let _=read_ws.try_send(Message::Pong(p)); },
                    Some(Ok(Message::Pong(_)))=>{},
                    _=>{ let _=read_events.send(NetworkEvent::ControlClosed("中继连接已关闭".into())).await; break; }
                }
            }
        }
    });
    let stun_pending = Arc::new(Mutex::new(HashMap::new()));
    let udp = crate::shared_udp::SharedUdp::new(
        transport::dual_stack_socket()?,
        event_tx.clone(),
        stun_pending.clone(),
    )?;
    let udp_port_local = udp.local_addr()?.port();
    let (quic, fingerprint) = transport::make_shared_quic_endpoint(udp.clone())?;
    let quic_port_local = quic.local_addr()?.port();
    let tcp = bind_tcp()?;
    let tcp_port_local = tcp.local_addr()?.port();
    spawn_acceptors(tcp, quic.clone(), event_tx.clone(), cancel.clone());
    let local_env = net_env::discover_local_endpoints(
        config.ip.cidr,
        config.allow_loopback_candidates,
    );
    let local = local_env.local_ips.clone();
    let mut secondary_udp = Vec::new();
    for &sec_ip in local_env.physical_v4.iter().skip(1).take(2) {
        if let Ok(sock) = net_env::bind_udp_v4_on(Some(sec_ip)) {
            let sock = Arc::new(sock);
            punch::read(sock.clone(), event_tx.clone(), cancel.clone());
            secondary_udp.push(sock);
        }
    }
    let ipv6_net = config.ip.effective_ipv6_net(&key.id);
    let local_ipv6 = config.ip.overlay_ipv6_for(&key.id, lease.address);
    let local_mac = identity.id.virtual_mac();
    let is_tap_advert = config.dev_mode == TunnelMode::Tap && !cfg!(target_os = "android");
    let mut advert = PeerAdvert {
        id: identity.id,
        public_key: B64.encode(identity.public),
        name: config.node_name.clone(),
        device_type: if cfg!(any(target_os = "android", target_os = "ios")) {
            "phone"
        } else {
            "computer"
        }
        .into(),
        platform: std::env::consts::OS.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        ip: lease.address,
        ipv6: local_ipv6,
        mac: Some(frame::format_mac(local_mac)),
        tap_mode: is_tap_advert,
        exit_node: config.advertise_exit_node,
        revision: unix_seconds() * 1000,
        udp: local
            .iter()
            .map(|ip| SocketAddr::new(*ip, udp_port_local))
            .collect(),
        tcp: local
            .iter()
            .map(|ip| SocketAddr::new(*ip, tcp_port_local))
            .collect(),
        quic: local
            .iter()
            .map(|ip| SocketAddr::new(*ip, quic_port_local))
            .collect(),
        quic_fingerprint: fingerprint,
        direct_peers: Vec::new(),
        proof: String::new(),
    };
    let relay_ip = connected_ip.unwrap_or_else(|| {
        addresses
            .iter()
            .find(|a| a.is_ipv4())
            .unwrap_or(&addresses[0])
            .ip()
    });
    if let (Some(port), Some(pin)) = (quic_port, quic_fingerprint) {
        let endpoint = quic.clone();
        let token = token.clone();
        let events = event_tx.clone();
        let node = identity.id;
        let quic_cancel = cancel.clone();
        tokio::spawn(async move {
            let task = async {
                let conn =
                    transport::connect_quic(&endpoint, SocketAddr::new(relay_ip, port), &pin)
                        .await?;
                let (mut write, mut read) = conn.open_bi().await?;
                let mut auth = node.0.to_vec();
                auth.extend_from_slice(&token);
                write.write_all(&auth).await?;
                write.finish()?;
                let ok =
                    tokio::time::timeout(Duration::from_secs(4), read.read_to_end(2)).await??;
                ensure!(ok == b"OK", "relay QUIC rejected");
                events
                    .send(NetworkEvent::RelayQuicReady(conn.clone()))
                    .await?;
                transport::spawn_quic_reader(conn, true, events.clone(), quic_cancel.clone());
                Ok::<_, anyhow::Error>(())
            };
            tokio::select! { _=quic_cancel.cancelled()=>{}, _=task=>{} }
        });
    }
    #[cfg(target_os = "android")]
    if !config.no_tun && config.android_tun_fd.is_none() {
        status.send_modify(|s| {
            s.state = "vpn_permission_required".into();
            s.local_ip = Some(lease.address.to_string());
            s.local_ipv6 = local_ipv6.map(|ip| ip.to_string());
            s.relay_version = effective_relay_version.clone();
            s.active_relay = active_relay_url.clone();
            s.relays = relay_statuses.clone();
            s.message = "请允许系统创建 VPN 连接".into();
        });
        let mut heartbeat = tokio::time::interval(Duration::from_secs(10));
        let deadline = tokio::time::sleep(Duration::from_secs(120));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _=cancel.cancelled()=>return Ok(()),
                command=commands.recv()=>match command {Some(Command::AndroidFd(fd))=>{config.android_tun_fd=Some(fd);break;},Some(Command::Send{answer,..})=>{let _=answer.send(Err(anyhow::anyhow!("VPN 尚未就绪")));},_=>{}},
                _=&mut deadline=>bail!("VPN 系统授权超时"),
                _=heartbeat.tick()=>{let _=ws_tx.try_send(Message::Text(serde_json::to_string(&Control::Heartbeat)?.into()));},
            }
        }
    }
    let ipv6_dev_cfg = local_ipv6.zip(ipv6_net.map(|n| n.prefix_len()));
    let tun = if config.no_tun {
        None
    } else {
        Some(
            device::open(
                config,
                lease.address,
                ipv6_dev_cfg,
                local_mac,
                event_tx.clone(),
                cancel.clone(),
            )
            .await?,
        )
    };
    #[cfg(test)]
    {
        let delay = START_DELAYS
            .get_or_init(Default::default)
            .lock()
            .unwrap()
            .remove(&config.node_name);
        if let Some(delay) = delay {
            let deadline = tokio::time::sleep(delay);
            tokio::pin!(deadline);
            let mut beat = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {_=cancel.cancelled()=>return Ok(()),_=&mut deadline=>break,_=beat.tick()=>{let _=ws_tx.send(Message::Text(serde_json::to_string(&Control::Heartbeat)?.into())).await;}}
            }
        }
    }
    // Announce only after VPN/TUN readiness. Otherwise an existing peer spends
    // its finite punch window while Android is still showing the VPN dialog.
    advert.sign(key)?;
    ws_tx
        .send(Message::Text(
            serde_json::to_string(&Control::Advertise {
                peer: advert.clone(),
            })?
            .into(),
        ))
        .await?;
    status.send_modify(|s| {
        s.state = "online".into();
        s.client_version = env!("CARGO_PKG_VERSION").into();
        s.relay_version = effective_relay_version.clone();
        s.active_relay = active_relay_url.clone();
        s.relays = relay_statuses.clone();
        s.local_ip = Some(lease.address.to_string());
        s.local_ipv6 = local_ipv6.map(|ip| ip.to_string());
        s.local_mac = Some(frame::format_mac(local_mac));
        s.dev_mode = if tun.as_ref().is_some_and(|d| d.is_tap) || (tun.is_none() && is_tap_advert) {
            "tap".into()
        } else {
            "tun".into()
        };
        s.advertise_exit_node = config.advertise_exit_node;
        s.tun_active = tun.is_some();
        s.interface_name = tun.as_ref().map(|d| d.name.clone());
        s.encrypted = true;
        s.message = if config.no_tun {
            "诊断模式：未创建虚拟网卡"
        } else {
            "已加入网络，正在发现节点"
        }
        .into();
    });
    let relay_http_whoami = (url.scheme() == "ws").then(|| {
        (
            SocketAddr::new(relay_ip, port),
            format!("{host}:{port}"),
        )
    });
    let relay_observed_ip = welcome_observed.as_deref().and_then(parse_observed_ip);
    let mut local_profile = d2d_protocol::control::NatProfile {
        lan_subnets: local_env.lan_subnets.clone(),
        local_udp_port: udp_port_local,
        local_tcp_port: tcp_port_local,
        ..Default::default()
    };
    if let Some(ip) = relay_observed_ip {
        local_profile.blades.push(ip);
    }
    if !config.allow_loopback_candidates {
        port_mapping::spawn_port_mapper(
            local_env.physical_v4.clone(),
            local_env.gateways.clone(),
            udp_port_local,
            tcp_port_local,
            event_tx.clone(),
            cancel.clone(),
        );
    }
    let (exit_tx, exit_rx) = mpsc::channel(QUEUE_DEPTH);
    let exit_nat_instance = config.advertise_exit_node.then(|| {
        exit_nat::ExitNat::new(
            exit_tx,
            config.allow_loopback_candidates,
            cancel.clone(),
        )
    });
    let mut engine = Engine {
        identity,
        key,
        config,
        status,
        commands,
        app_tx,
        udp,
        quic,
        ws: ws_tx,
        events,
        event_tx,
        cancel: cancel.clone(),
        tun,
        advert,
        peers: HashMap::new(),
        relay_udp: udp_port.map(|port| SocketAddr::new(relay_ip, port)),
        relay_quic: None,
        token,
        relay_seq: 0,
        relay_replay: ReplayWindow::default(),
        probes: HashMap::new(),
        fragments: HashMap::new(),
        started: Instant::now(),
        tick: 0,
        tx_bytes: 0,
        rx_bytes: 0,
        dropped: 0,
        last_rates: (Instant::now(), 0, 0),
        lease_expires: lease.expires_at,
        last_control: Instant::now(),
        stun_pending,
        observed: HashMap::new(),
        dial_slots: Arc::new(Semaphore::new(24)),
        last_stun: Instant::now().checked_sub(Duration::from_secs(60)).unwrap(),
        local_addresses: local,
        local_env,
        secondary_udp,
        tcp_port_local,
        relay_http_whoami,
        relay_observed_ip,
        local_profile,
        profile_revision: 1,
        nat_report: nat::NatReport::default(),
        punch_slots: Arc::new(Semaphore::new(punch::SOCKETS_TOTAL)),
        relay_version: effective_relay_version,
        active_relay_url,
        relay_statuses,
        ipv6_net,
        local_mac,
        mac_table: HashMap::new(),
        exit_nat: exit_nat_instance,
        exit_rx,
        last_relay_register: None,
        log,
        uploaded_seq: 0,
        export_pending: None,
        export_after: None,
        export_next: None,
        #[cfg(test)]
        block_direct: false,
        #[cfg(test)]
        candidate_override: false,
        #[cfg(test)]
        nat_fixture: None,
        #[cfg(test)]
        blocked_kinds: HashSet::new(),
        #[cfg(test)]
        blocked_direct_peers: HashSet::new(),
    };
    engine.trace(
        "net_env_discovered",
        serde_json::json!({
            "local_ips": engine.local_env.local_ips,
            "physical_v4": engine.local_env.physical_v4,
            "gateways": engine.local_env.gateways,
            "lan_subnets": engine.local_env.lan_subnets,
            "has_global_ipv6": engine.local_env.local_ips.iter().any(|ip| ip.is_ipv6() && discovery::public_ip(*ip)),
            "relay_observed_ip": engine.relay_observed_ip,
            "relay_udp": engine.relay_udp,
            "udp_port_local": udp_port_local,
            "tcp_port_local": engine.tcp_port_local,
        }),
    );
    engine.update_peers(initial_peers)?;
    let result = engine.run().await;
    engine.quic.close(0u32.into(), b"node session ended");
    cancel.cancel();
    result
}

fn parse_observed_ip(raw: &str) -> Option<IpAddr> {
    raw.parse::<SocketAddr>()
        .map(|sa| transport::canonical(sa).ip())
        .or_else(|_| raw.parse::<IpAddr>())
        .ok()
        .filter(|ip| discovery::public_ip(*ip) && !net_env::is_fake_ip(*ip))
}

fn bind_tcp() -> Result<TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .and_then(|s| {
        s.set_reuse_address(true)?;
        #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
        {
            let _ = s.set_reuse_port(true);
        }
        s.set_only_v6(false)?;
        s.bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())?;
        Ok(s)
    })
    .or_else(|_| {
        let s = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        s.set_reuse_address(true)?;
        #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
        {
            let _ = s.set_reuse_port(true);
        }
        s.bind(&"0.0.0.0:0".parse::<SocketAddr>().unwrap().into())?;
        Ok::<_, std::io::Error>(s)
    })?;
    socket.set_nonblocking(true)?;
    socket.listen(128)?;
    Ok(TcpListener::from_std(socket.into())?)
}
fn local_ips(config: &NodeConfig) -> Vec<IpAddr> {
    net_env::discover_local_endpoints(config.ip.cidr, config.allow_loopback_candidates).local_ips
}
fn spawn_acceptors(
    tcp: TcpListener,
    quic: quinn::Endpoint,
    events: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
) {
    let tcp_events = events.clone();
    let tcp_cancel = cancel.clone();
    tokio::spawn(async move {
        let slots = Arc::new(Semaphore::new(64));
        let mut admitted = 0u32;
        let mut reset = Instant::now();
        loop {
            tokio::select! {_=tcp_cancel.cancelled()=>break,incoming=tcp.accept()=>{
                let Ok((stream,_))=incoming else {continue;};if reset.elapsed()>Duration::from_secs(10) {admitted=0;reset=Instant::now();}if admitted>=32 {continue;}admitted+=1;
                if let Ok(slot)=slots.clone().try_acquire_owned(){let _=transport::spawn_tcp_guarded(stream,tcp_events.clone(),tcp_cancel.clone(),Some(slot));}
            }}
        }
    });
    tokio::spawn(async move {
        let slots = Arc::new(Semaphore::new(32));
        loop {
            tokio::select! {_=cancel.cancelled()=>break,incoming=quic.accept()=>{
                let Some(incoming)=incoming else {break;};let Ok(slot)=slots.clone().try_acquire_owned() else {incoming.refuse();continue;};let events=events.clone();let cancel=cancel.clone();
                tokio::spawn(async move {let connection=tokio::time::timeout(Duration::from_secs(4),incoming).await;if let Ok(Ok(c))=connection {transport::spawn_quic_reader_guarded(c,false,events,cancel,Some(slot));}});
            }}
        }
    });
}

impl Engine<'_> {
    fn trace(&self, kind: &str, detail: serde_json::Value) {
        self.log.lock().unwrap().record(kind, detail);
    }
    fn upload_debug(&mut self) -> Result<()> {
        self.upload_debug_burst(1)
    }
    fn upload_debug_burst(&mut self, max_batches: usize) -> Result<()> {
        for _ in 0..max_batches {
            let events = self.log.lock().unwrap().batch(self.uploaded_seq);
            let Some(last) = events.last() else {
                break;
            };
            let seq = last.seq;
            self.control(Control::DebugUpload { events })?;
            self.uploaded_seq = seq;
        }
        Ok(())
    }
    fn build_negotiation_summary(&self) -> serde_json::Value {
        let now = self.now_ms();
        let relay_ok = self.relay_available();
        let peers_summary: Vec<serde_json::Value> = self
            .peers
            .values()
            .map(|p| {
                let chosen = p
                    .data_route(now, self.config.transport.as_deref(), relay_ok)
                    .map(|r| r.key());
                let healthy_routes: Vec<serde_json::Value> = p
                    .scheduler
                    .metrics
                    .iter()
                    .filter(|(k, m)| {
                        m.healthy(now)
                            || (k.kind == PathKind::RelayTcp && chosen.as_ref() == Some(*k))
                    })
                    .map(|(k, m)| {
                        serde_json::json!({
                            "transport": k.kind.as_str(),
                            "endpoint": k.endpoint,
                            "local_port": k.local_port,
                            "rtt_ms": (m.samples > 0).then_some(m.srtt),
                            "samples": m.samples,
                            "active": chosen.as_ref() == Some(k),
                        })
                    })
                    .collect();
                serde_json::json!({
                    "peer_id": p.advert.id.to_string(),
                    "peer_name": p.advert.name,
                    "peer_ip": p.advert.ip.to_string(),
                    "platform": p.advert.platform,
                    "device_type": p.advert.device_type,
                    "session_ready": p.session.is_some(),
                    "agreement_ready": p.agreement.ready,
                    "active_revision": p.agreement.active_revision,
                    "failed_revision": p.agreement.failed_revision,
                    "primary_changes": p.agreement.primary_changes,
                    "active_transport": chosen.as_ref().map(|k| k.kind.as_str()),
                    "active_endpoint": chosen.as_ref().map(|k| k.endpoint.clone()),
                    "discovery_done": p.discovery_done,
                    "probes_sent": p.discovery_probes_sent,
                    "probes_timeout": p.discovery_probes_timeout,
                    "probes_ok": p.discovery_probes_ok,
                    "tcp_punch_rounds": p.tcp_punch_round,
                    "suppressed_tcp_proxies": p.dead_tcp_targets.iter()
                        .filter(|(_, (strikes, until))| *strikes >= 2 && *until > Instant::now())
                        .map(|(addr, _)| addr.to_string())
                        .collect::<Vec<_>>(),
                    "witness_observed_by_us": p.witness_sent,
                    "remote_advert": {
                        "udp": p.advert.udp,
                        "tcp": p.advert.tcp,
                        "quic": p.advert.quic,
                        "direct_peers": p.advert.direct_peers,
                    },
                    "remote_nat_profile": p.remote_profile,
                    "remote_sniper_endpoint": p.remote_plan.as_ref().and_then(|pl| pl.sniper_endpoint),
                    "remote_punch_plan_count": p.remote_plan.as_ref().map(|pl| pl.candidates.len()).unwrap_or(0),
                    "remote_punch_plan_sample": p.remote_plan.as_ref().map(|pl| pl.candidates.iter().take(12).copied().collect::<Vec<_>>()),
                    "local_punch": p.punch.as_ref().map(|st| serde_json::json!({
                        "generation": st.generation.to_string(),
                        "role": st.role,
                        "sniper_endpoint": st.sniper_endpoint,
                        "sockets": st.sockets.len(),
                        "candidates_count": st.candidates.len(),
                        "candidates_sample": st.candidates.iter().take(12).copied().collect::<Vec<_>>(),
                        "attempts": st.attempts,
                        "birthday_expanded": st.birthday_expanded,
                        "feistel_cursor": st.feistel_cursor,
                    })),
                    "healthy_routes": healthy_routes,
                })
            })
            .collect();
        serde_json::json!({
            "node_id": self.identity.id.to_string(),
            "node_name": self.config.node_name,
            "platform": std::env::consts::OS,
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_ms": now,
            "net_env": {
                "local_ips": self.local_env.local_ips,
                "physical_v4": self.local_env.physical_v4,
                "gateways": self.local_env.gateways,
                "lan_subnets": self.local_env.lan_subnets,
                "relay_observed_ip": self.relay_observed_ip,
                "relay_udp": self.relay_udp,
                "tcp_port_local": self.tcp_port_local,
            },
            "nat_report": {
                "kind": self.nat_report.kind,
                "label": self.nat_report.label,
                "mapping": self.nat_report.mapping,
                "filtering": self.nat_report.filtering,
                "samples": self.nat_report.samples,
            },
            "local_nat_profile": self.local_profile,
            "stun_observations": self.observed,
            "local_advert": {
                "udp": self.advert.udp,
                "tcp": self.advert.tcp,
                "quic": self.advert.quic,
                "direct_peers": self.advert.direct_peers,
            },
            "peers": peers_summary,
        })
    }
    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
    fn control(&self, c: Control) -> Result<()> {
        self.ws
            .try_send(Message::Text(serde_json::to_string(&c)?.into()))
            .map_err(|_| anyhow::anyhow!("中继控制队列已满"))
    }
    async fn run(&mut self) -> Result<()> {
        let mut timer = tokio::time::interval(Duration::from_millis(200));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _=self.cancel.cancelled()=>return Ok(()),
                Some((peer_id, pkt))=self.exit_rx.recv()=>{
                    let mut data = Vec::with_capacity(pkt.len() + 1);
                    data.push(frame::IP_PACKET);
                    data.extend_from_slice(&pkt);
                    let _ = self.send_payload(peer_id, &data, None).await;
                    for _ in 1..16 {
                        let Ok((peer_id, pkt)) = self.exit_rx.try_recv() else { break; };
                        let mut data = Vec::with_capacity(pkt.len() + 1);
                        data.push(frame::IP_PACKET);
                        data.extend_from_slice(&pkt);
                        let _ = self.send_payload(peer_id, &data, None).await;
                    }
                },
                command=self.commands.recv()=>{
                    let Some(command)=command else {return Ok(());};
                    self.handle_command(command).await;
                    for _ in 1..16 {let Ok(command)=self.commands.try_recv() else {break;};self.handle_command(command).await;}
                },
                event=self.events.recv()=>{
                    let Some(event)=event else {bail!("网络任务结束");};
                    self.handle_event(event).await?;
                    for _ in 1..16 {let Ok(event)=self.events.try_recv() else {break;};self.handle_event(event).await?;}
                },
                _=timer.tick()=>{self.on_tick().await?;},
            }
        }
    }
    async fn handle_command(&mut self, command: Command) {
        match command {
            Command::ExportDebug { answer } => {
                if self.export_after.is_some() || self.export_pending.is_some() {
                    let _ = answer.send(Err(anyhow::anyhow!("正在导出日志")));
                    return;
                }
                self.snapshot();
                self.trace("peer_negotiation_summary", self.build_negotiation_summary());
                let _ = self.upload_debug_burst(8);
                let _ = self.control(Control::DebugCollect);
                self.export_after = Some((Instant::now() + Duration::from_millis(2200), answer));
            }
            Command::Send {
                peer,
                payload,
                answer,
            } => {
                let mut data = Vec::with_capacity(payload.len() + 1);
                data.push(frame::APP_DATA);
                data.extend_from_slice(&payload);
                let result = self.send_payload(peer, &data, None).await;
                let _ = answer.send(result);
            }
            Command::IpPacket { packet, answer } => {
                let result = self.outgoing_ip(&packet).await;
                let _ = answer.send(result);
            }
            Command::EthernetFrame { frame, answer } => {
                let result = self.outgoing_ethernet(&frame).await;
                let _ = answer.send(result);
            }
            Command::ForcePath(path, answer) => {
                self.config.transport = path;
                self.last_relay_register = None;
                for peer in self.peers.values_mut() {
                    peer.scheduler.selected = None;
                    peer.scheduler.locked = false;
                    peer.agreement.failed();
                    peer.restart_discovery();
                }
                self.snapshot();
                let _ = answer.send(());
            }
            #[cfg(test)]
            Command::BlockDirect(blocked) => {
                self.block_direct = blocked;
                for peer in self.peers.values_mut() {
                    if blocked {
                        for (k, m) in &mut peer.scheduler.metrics {
                            if !k.kind.is_relay() {
                                m.failures = 3;
                            }
                        }
                    }
                }
            }
            #[cfg(test)]
            Command::BlockPeerDirect(peer_id, blocked) => {
                if blocked {
                    self.blocked_direct_peers.insert(peer_id);
                    if let Some(p) = self.peers.get_mut(&peer_id) {
                        for (k, m) in &mut p.scheduler.metrics {
                            if k.kind.is_direct() {
                                m.failures = 3;
                            }
                        }
                    }
                } else {
                    self.blocked_direct_peers.remove(&peer_id);
                }
            }
            #[cfg(test)]
            Command::BlockKind(kind, blocked) => {
                if blocked {
                    self.blocked_kinds.insert(kind);
                } else {
                    self.blocked_kinds.remove(&kind);
                }
                for peer in self.peers.values_mut() {
                    if blocked {
                        for (k, m) in &mut peer.scheduler.metrics {
                            if k.kind == kind {
                                m.failures = 3;
                            }
                        }
                    }
                }
            }
            #[cfg(test)]
            Command::CandidatesChanged(answer) => {
                self.advert.tcp.push("127.0.0.1:9".parse().unwrap());
                let _ = self.publish();
                let _ = answer.send(());
            }
            #[cfg(test)]
            Command::CandidateForTest(endpoint) => {
                self.candidate_override = true;
                self.advert.udp = vec![endpoint];
                self.advert.quic.clear();
                self.advert.tcp.clear();
                let _ = self.publish();
                for peer in self.peers.values_mut() {
                    peer.routes.retain(|k, _| k.kind.is_relay());
                    peer.scheduler.metrics.clear();
                    peer.scheduler.selected = None;
                    peer.scheduler.locked = false;
                    peer.agreement.failed();
                    peer.restart_discovery();
                }
            }
            #[cfg(test)]
            Command::UdpAddressForTest(tx) => {
                let _ = tx.send(SocketAddr::new(
                    std::net::Ipv4Addr::LOCALHOST.into(),
                    self.udp.local_addr().unwrap().port(),
                ));
            }
            #[cfg(test)]
            Command::PunchFixture {
                gateway,
                start,
                answer,
            } => {
                self.nat_fixture = Some(gateway.clone());
                let mut added_blade = false;
                for &blade in gateway.blade_ips() {
                    let placeholder = SocketAddr::new(IpAddr::V4(blade), 19001);
                    if !self.advert.udp.iter().any(|a| a.ip() == placeholder.ip()) {
                        self.advert.udp.push(placeholder);
                        added_blade = true;
                    }
                }
                if added_blade {
                    let _ = self.publish();
                }
                let id = *self.peers.keys().next().unwrap();
                let peer = self.peers.get_mut(&id).unwrap();
                peer.routes.retain(|k, _| k.kind.is_relay());
                peer.scheduler.metrics.clear();
                peer.scheduler.selected = None;
                peer.scheduler.locked = false;
                peer.agreement.failed();
                if start {
                    let cancel = self.cancel.child_token();
                    let mut sockets = Vec::new();
                    let mut candidates = Vec::new();
                    let sock_count = if gateway.is_legacy_sequential() || gateway.is_pba() {
                        4
                    } else if gateway.is_cone() {
                        8
                    } else {
                        punch::SYMMETRIC_TARGET_SOCKETS
                    };
                    let observe_count = sock_count.min(16);
                    for i in 0..sock_count {
                        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                        let sock2: socket2::Socket = s.into();
                        net_env::disable_windows_udp_connreset(&sock2);
                        sock2.set_nonblocking(true).unwrap();
                        let socket = Arc::new(tokio::net::UdpSocket::from_std(sock2.into()).unwrap());
                        if i < observe_count {
                            candidates.push(
                                gateway.observe(socket.clone(), self.event_tx.clone()).await,
                            );
                        }
                        sockets.push(socket);
                    }
                    if gateway.is_pba() {
                        let ports: Vec<u16> = candidates.iter().map(SocketAddr::port).collect();
                        let alloc = nat::analyze_port_allocation(&ports, 100);
                        self.local_profile.mapping = "address_dependent".into();
                        self.local_profile.port_mode = alloc.port_mode;
                        self.local_profile.pba_blocks = alloc.pba_blocks;
                        self.local_profile.pba_tips = alloc.pba_tips;
                        self.local_profile.blades = gateway
                            .blade_ips()
                            .iter()
                            .copied()
                            .map(IpAddr::V4)
                            .collect();
                        self.profile_revision += 1;
                    }
                    let sniper_endpoint = gateway.is_cone().then(|| candidates[0]);
                    peer.discovery_until = Instant::now() + Duration::from_secs(36);
                    peer.scheduler.rediscover();
                    peer.round_signal_pending = false;
                    peer.punch = Some(PunchState {
                        generation: rand::random(),
                        sockets,
                        candidates,
                        sniper_endpoint,
                        role: if gateway.is_legacy_sequential() || gateway.is_pba() {
                            punch::PunchRole::DualSymmetric
                        } else {
                            punch::PunchRole::Standard
                        },
                        permits: Vec::new(),
                        cancel,
                        announced: false,
                        attempts: 0,
                        birthday_expanded: gateway.is_legacy_sequential() || gateway.is_pba(),
                        feistel_cursor: 0,
                        feistel_seed: rand::random(),
                    });
                }
                let _ = answer.send(());
            }
            #[cfg(test)]
            Command::TcpShiftFixture { answer } => {
                // Pick an unbound base port offset by ±2..6 from `self.tcp_port_local` so
                // direct `Advert.tcp` dials fail with ConnectionRefused, requiring
                // `NAT_PROFILE_MSG` + `TCP_PUNCH_SYNC` stride expansion to hit `tcp_port_local`!
                let real_port = self.tcp_port_local;
                let mut shifted =
                    SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), real_port);
                let mut step = 2i16;
                for delta in [2i16, 4, 6, -2, -4, -6] {
                    let cand_p = i32::from(real_port) - i32::from(delta);
                    if (1024..=65535).contains(&cand_p) {
                        if let Ok(probe_bind) =
                            std::net::TcpListener::bind(("127.0.0.1", cand_p as u16))
                        {
                            drop(probe_bind);
                            shifted = SocketAddr::new(
                                std::net::Ipv4Addr::LOCALHOST.into(),
                                cand_p as u16,
                            );
                            step = delta;
                            break;
                        }
                    }
                }
                self.candidate_override = true;
                self.advert.udp.clear();
                self.advert.quic.clear();
                self.advert.tcp = vec![shifted];
                self.local_profile.tcp_public = vec![shifted];
                self.local_profile.tcp_mapping = "sequential".into();
                self.local_profile.tcp_step = step;
                self.profile_revision += 1;
                let _ = self.publish();
                for peer in self.peers.values_mut() {
                    peer.routes.retain(|k, _| k.kind.is_relay());
                    peer.scheduler.metrics.clear();
                    peer.scheduler.selected = None;
                    peer.scheduler.locked = false;
                    peer.agreement.failed();
                    peer.last_profile_sent = Instant::now() - Duration::from_secs(10);
                    peer.last_tcp_punch = Instant::now() - Duration::from_secs(20);
                    peer.restart_discovery();
                }
                self.snapshot();
                let _ = answer.send((real_port, shifted, step));
            }
            Command::AndroidFd(fd) => {
                self.config.android_tun_fd = Some(fd);
            }
        }
    }
    async fn handle_event(&mut self, event: NetworkEvent) -> Result<()> {
        match event {
            NetworkEvent::Control(c) => {
                self.last_control = Instant::now();
                self.handle_control(c)?;
            }
            NetworkEvent::ControlClosed(error) | NetworkEvent::TunClosed(error) => bail!("{error}"),
            NetworkEvent::Packet { bytes, route } => {
                if let Err(error) = self.receive_packet(bytes, route).await {
                    self.dropped += 1;
                    tracing::trace!(%error,"dropped unauthenticated/unusable packet");
                }
            }
            NetworkEvent::RouteReady { peer, route } => {
                self.trace("route_ready",serde_json::json!({"peer":peer.to_string(),"transport":route.key().kind.as_str(),"endpoint":route.key().endpoint}));
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.remember_route(route);
                }
            }
            NetworkEvent::RelayQuicReady(c) => {
                self.relay_quic = Some(c.clone());
                for p in self.peers.values_mut() {
                    let r = Route::RelayQuic(c.clone());
                    p.routes.insert(r.key(), r);
                }
            }
            NetworkEvent::Stun { server, endpoint } => {
                self.trace(
                    "stun_mapping",
                    serde_json::json!({"server":server.to_string(),"mapping":endpoint.to_string()}),
                );
                self.observed.insert(server.to_string(), endpoint);
                if self.observed.len() > 16 {
                    self.observed.clear();
                    self.observed.insert("latest".into(), endpoint);
                }
                self.add_udp_candidate(endpoint)?;
            }
            NetworkEvent::NatReport(report) => {
                self.trace(
                    "nat_report_ready",
                    serde_json::json!({
                        "kind": report.kind,
                        "label": report.label,
                        "mapping": report.mapping,
                        "filtering": report.filtering,
                        "samples": report.samples,
                        "profile": report.profile,
                    }),
                );
                self.local_profile.mapping = report.profile.mapping.clone();
                self.local_profile.filtering = report.profile.filtering.clone();
                self.local_profile.port_mode = report.profile.port_mode.clone();
                self.local_profile.step = report.profile.step;
                self.local_profile.drift_per_sec = report.profile.drift_per_sec;
                self.local_profile.pba_blocks = report.profile.pba_blocks.clone();
                self.local_profile.pba_tips = report.profile.pba_tips.clone();
                self.local_profile.seq_queues = report.profile.seq_queues.clone();
                if !report.profile.split_eim_ports.is_empty() {
                    self.local_profile.split_eim_ports = report.profile.split_eim_ports.clone();
                }
                for ip in &report.profile.blades {
                    if !self.local_profile.blades.contains(ip)
                        && self.local_profile.blades.len() < 8
                    {
                        self.local_profile.blades.push(*ip);
                    }
                }
                self.local_profile.latest_ports = report.profile.latest_ports.clone();
                self.profile_revision += 1;
                self.nat_report = report;
            }
            NetworkEvent::Diagnostic { kind, detail } => self.trace(&kind, detail),
            NetworkEvent::PunchReady {
                peer,
                generation,
                sockets,
                candidates,
                mut sniper_endpoint,
                permits,
            } => {
                if sniper_endpoint.is_none()
                    && punch::is_cone_mapping(&self.local_profile.mapping)
                    && !candidates.is_empty()
                {
                    sniper_endpoint = candidates.first().copied();
                }
                self.trace("punch_ready", serde_json::json!({"peer":peer.to_string(),"generation":generation.to_string(),"sockets":sockets.len(),"sniper_endpoint":sniper_endpoint,"candidates":candidates}));
                // Ensure every STUN-discovered CGNAT blade IP is also in our signed PeerAdvert
                // so remote Plan::valid accepts multi-blade candidate lists cleanly.
                let mut new_blades = Vec::new();
                for &ep in &candidates {
                    if discovery::public_ip(ep.ip())
                        && !self.advert.udp.iter().any(|a| a.ip() == ep.ip())
                        && !new_blades.iter().any(|a: &SocketAddr| a.ip() == ep.ip())
                    {
                        new_blades.push(ep);
                    }
                    if discovery::public_ip(ep.ip())
                        && !self.local_profile.blades.contains(&ep.ip())
                        && self.local_profile.blades.len() < 8
                    {
                        self.local_profile.blades.push(ep.ip());
                        self.profile_revision += 1;
                    }
                }
                for blade_ep in new_blades {
                    let _ = self.add_udp_candidate(blade_ep);
                }
                if let Some(p) = self.peers.get_mut(&peer) {
                    if let Some(state) = p.punch.as_mut().filter(|s| s.generation == generation) {
                        for socket in &sockets {
                            punch::read(
                                socket.clone(),
                                self.event_tx.clone(),
                                state.cancel.clone(),
                            );
                        }
                        state.sockets = sockets;
                        state.candidates = candidates;
                        state.sniper_endpoint = sniper_endpoint;
                        state.permits = permits;
                    }
                }
            }
            NetworkEvent::TcpStun { endpoint } => {
                self.trace(
                    "tcp_stun_mapping",
                    serde_json::json!({"mapping": endpoint.to_string()}),
                );
                if self.local_profile.tcp_public.contains(&endpoint) {
                    if self.local_profile.tcp_mapping != "endpoint_independent" {
                        self.local_profile.tcp_mapping = "endpoint_independent".into();
                        self.local_profile.tcp_step = 0;
                        self.profile_revision += 1;
                    }
                } else if self.local_profile.tcp_public.len() < 8 {
                    if let Some(&prev) = self
                        .local_profile
                        .tcp_public
                        .last()
                        .filter(|p| p.ip() == endpoint.ip())
                    {
                        let delta = i32::from(endpoint.port()) - i32::from(prev.port());
                        if delta == 0 {
                            self.local_profile.tcp_mapping = "endpoint_independent".into();
                        } else if delta.abs() <= 128 {
                            self.local_profile.tcp_mapping = "sequential".into();
                            self.local_profile.tcp_step = delta as i16;
                        } else {
                            self.local_profile.tcp_mapping = "destination_dependent".into();
                        }
                    }
                    self.local_profile.tcp_public.push(endpoint);
                    let v4_ports: Vec<u16> = self
                        .local_profile
                        .tcp_public
                        .iter()
                        .filter(|a| a.is_ipv4())
                        .map(|a| a.port())
                        .collect();
                    if v4_ports.len() >= 3 {
                        let alloc = nat::analyze_port_allocation(&v4_ports, 300);
                        if alloc.step != 0 {
                            self.local_profile.tcp_step = alloc.step;
                            self.local_profile.tcp_mapping = "sequential".into();
                        } else if !alloc.pba_blocks.is_empty() {
                            self.local_profile.tcp_mapping = "pba".into();
                        }
                        self.local_profile.tcp_drift_per_sec = alloc.drift_per_sec;
                        self.local_profile.tcp_pba_blocks = alloc.pba_blocks;
                    }
                    self.profile_revision += 1;
                }
                self.add_tcp_candidate(endpoint)?;
            }
            NetworkEvent::PortMapped {
                udp,
                tcp,
                wan_ip,
                double_nat,
                backend,
            } => {
                self.trace(
                    "port_mapped",
                    serde_json::json!({
                        "backend": backend,
                        "wan_ip": wan_ip.map(|ip| ip.to_string()),
                        "udp": udp.map(|a| a.to_string()),
                        "tcp": tcp.map(|a| a.to_string()),
                        "double_nat": double_nat,
                    }),
                );
                self.local_profile.double_nat = double_nat;
                self.local_profile.nat_hops = if double_nat { 2 } else { 1 };
                if !double_nat {
                    if let Some(u) = udp.filter(|a| discovery::public_ip(a.ip())) {
                        self.local_profile.upnp_udp = Some(u);
                        self.add_udp_candidate(u)?;
                    }
                    if let Some(t) = tcp.filter(|a| discovery::public_ip(a.ip())) {
                        self.local_profile.upnp_tcp = Some(t);
                        self.add_tcp_candidate(t)?;
                    }
                } else {
                    let usable_inner = |a: &SocketAddr| {
                        !a.ip().is_unspecified()
                            && !a.ip().is_loopback()
                            && !a.ip().is_multicast()
                            && !net_env::is_fake_ip(a.ip())
                            && a.port() >= 1024
                    };
                    if let Some(u) = udp.filter(usable_inner) {
                        self.local_profile.cgn_upnp_udp = Some(u);
                    }
                    if let Some(t) = tcp.filter(usable_inner) {
                        self.local_profile.cgn_upnp_tcp = Some(t);
                    }
                }
                self.profile_revision += 1;
            }
            NetworkEvent::TunPacket(packet) => {
                let is_tap = self.tun.as_ref().is_some_and(|t| t.is_tap);
                let res = if is_tap {
                    self.outgoing_ethernet(&packet).await
                } else {
                    self.outgoing_ip(&packet).await
                };
                if res.is_err() {
                    self.dropped += 1;
                }
            }
        }
        Ok(())
    }
    fn handle_control(&mut self, c: Control) -> Result<()> {
        match c {
            Control::DebugCollect => {
                self.snapshot();
                self.trace("peer_negotiation_summary", self.build_negotiation_summary());
                self.upload_debug_burst(8)
            }
            Control::DebugPage {
                request,
                events,
                next,
            } => {
                if let Some((expected, mut collected, answer)) = self.export_pending.take() {
                    if request != expected {
                        self.export_pending = Some((expected, collected, answer));
                        return Ok(());
                    }
                    collected.extend(events);
                    if let Some(cursor) = next.filter(|_| collected.len() < 8192) {
                        self.export_pending = Some((expected, collected, answer));
                        self.export_next = Some((request, cursor));
                    } else {
                        let summary = self.build_negotiation_summary();
                        let _ = answer.send(Ok(
                            serde_json::json!({"available":true,"events":collected,"limit":8192,"local_negotiation_summary":summary}),
                        ));
                    }
                }
                Ok(())
            }
            Control::Peers { peers } => self.update_peers(peers),
            Control::HeartbeatAck {
                expires_at,
                observed_addr,
            } => {
                self.lease_expires = expires_at;
                if let Some(ip) = observed_addr.as_deref().and_then(parse_observed_ip) {
                    self.relay_observed_ip = Some(ip);
                    if !self.local_profile.blades.contains(&ip)
                        && self.local_profile.blades.len() < 8
                    {
                        self.local_profile.blades.push(ip);
                        self.profile_revision += 1;
                    }
                }
                let now = self.now_ms();
                for p in self.peers.values_mut() {
                    let keep_relay_tcp = !p.agreement.has_direct_primary()
                        && p.scheduler
                            .selected
                            .as_ref()
                            .is_none_or(|k| k.kind == PathKind::RelayTcp);
                    if keep_relay_tcp {
                        if let Some(m) = p
                            .scheduler
                            .metrics
                            .get_mut(&PathKey::new(PathKind::RelayTcp, "relay"))
                        {
                            m.confirm(now);
                        }
                    }
                }
                Ok(())
            }
            Control::QuicObserved { address } => {
                if !self.advert.quic.contains(&address) && self.advert.quic.len() < 24 {
                    self.advert.quic.push(address);
                    self.publish()?;
                }
                Ok(())
            }
            Control::Error { message } => bail!("中继拒绝请求：{message}"),
            _ => Ok(()),
        }
    }
    fn publish(&mut self) -> Result<()> {
        self.advert.revision += 1;
        self.advert.sign(self.key)?;
        self.control(Control::Advertise {
            peer: self.advert.clone(),
        })
    }
    fn add_udp_candidate(&mut self, address: SocketAddr) -> Result<()> {
        #[cfg(test)]
        if self.candidate_override {
            return Ok(());
        }
        if address.port() == 0 {
            return Ok(());
        }
        if !self.advert.udp.contains(&address) {
            if self.advert.udp.len() >= 24 {
                self.advert.udp.remove(8.min(self.advert.udp.len() - 1));
            }
            self.advert.udp.push(address);
            if !self.advert.quic.contains(&address) {
                if self.advert.quic.len() >= 24 {
                    self.advert.quic.remove(8.min(self.advert.quic.len() - 1));
                }
                self.advert.quic.push(address);
            }
            self.publish()?;
        }
        Ok(())
    }
    fn add_tcp_candidate(&mut self, address: SocketAddr) -> Result<()> {
        #[cfg(test)]
        if self.candidate_override {
            return Ok(());
        }
        if address.port() == 0 {
            return Ok(());
        }
        if !self.advert.tcp.contains(&address) {
            if self.advert.tcp.len() >= 24 {
                self.advert.tcp.remove(8.min(self.advert.tcp.len() - 1));
            }
            self.advert.tcp.push(address);
            self.publish()?;
        }
        Ok(())
    }
    fn direct_route_for(&self, id: NodeId) -> Option<Route> {
        let now = self.now_ms();
        let p = self.peers.get(&id)?;
        p.session.as_ref().filter(|s| !s.expired())?;
        if let Some(sel) = p
            .scheduler
            .selected
            .as_ref()
            .filter(|k| k.kind.is_direct())
            .filter(|k| p.scheduler.metrics.get(*k).is_some_and(|m| m.healthy(now)))
            .and_then(|k| p.routes.get(k))
            .filter(|r| r.alive())
        {
            return Some(sel.clone());
        }
        p.scheduler
            .metrics
            .iter()
            .filter(|(k, m)| k.kind.is_direct() && m.healthy(now))
            .filter_map(|(k, m)| p.routes.get(k).filter(|r| r.alive()).map(|r| (m.score(k.kind), r)))
            .min_by(|(sa, _), (sb, _)| sa.total_cmp(sb))
            .map(|(_, r)| r.clone())
    }
    fn trim_punch_sockets_after_direct(p: &mut Peer) {
        let selected_port = p
            .scheduler
            .selected
            .as_ref()
            .map(|k| k.local_port)
            .unwrap_or(0);
        if selected_port == 0 {
            if p.discovery_done && !p.routes.keys().any(|k| k.local_port != 0) {
                p.punch = None;
            } else if let Some(state) = &mut p.punch {
                if state.sockets.len() > punch::SOCKETS_PER_PEER {
                    state.sockets.truncate(punch::SOCKETS_PER_PEER);
                    state.permits.truncate(punch::SOCKETS_PER_PEER);
                }
            }
            return;
        }
        if let Some(state) = &mut p.punch {
            let mut keep_sockets = Vec::new();
            for sock in &state.sockets {
                if sock.local_addr().map(|a| a.port()).unwrap_or(0) == selected_port {
                    keep_sockets.push(sock.clone());
                }
            }
            if !keep_sockets.is_empty() {
                let keep_len = keep_sockets.len();
                state.sockets = keep_sockets;
                state.permits.truncate(keep_len);
            }
        }
    }
    fn update_peers(&mut self, adverts: Vec<PeerAdvert>) -> Result<()> {
        self.trace("peer_roster",serde_json::json!({"peers":adverts.iter().map(|p|serde_json::json!({"id":p.id.to_string(),"name":p.name,"ip":p.ip.to_string(),"platform":p.platform,"device_type":p.device_type,"revision":p.revision,"udp":p.udp,"tcp":p.tcp,"quic":p.quic})).collect::<Vec<_>>()}));
        ensure!(adverts.len() <= MAX_PEERS, "中继节点列表超限");
        let mut seen = HashSet::new();
        let mut addresses = HashSet::new();
        addresses.insert(self.advert.ip);
        for advert in adverts {
            if advert.id == self.identity.id {
                continue;
            }
            if advert.verify(self.key).is_err() || !self.config.ip.cidr.contains(&advert.ip) {
                self.dropped += 1;
                continue;
            }
            ensure!(
                addresses.insert(advert.ip),
                "检测到重复虚拟 IP；请检查中继地址分配"
            );
            seen.insert(advert.id);
            if let Some(peer) = self.peers.get_mut(&advert.id) {
                if advert.revision > peer.advert.revision {
                    ensure!(advert.ip == peer.advert.ip, "在线节点 IP 意外变更");
                    let changed = peer.advert.udp != advert.udp
                        || peer.advert.quic != advert.quic
                        || peer.advert.tcp != advert.tcp;
                    peer.advert = advert;
                    if changed {
                        peer.predicted = discovery::profiled_candidates(
                            &peer.advert.udp,
                            peer.remote_profile.as_ref(),
                        );
                        #[cfg(test)]
                        if self.candidate_override {
                            peer.routes.retain(|key, _| key.kind.is_relay());
                            peer.scheduler.metrics.clear();
                            peer.scheduler.selected = None;
                            peer.scheduler.locked = false;
                            peer.agreement.failed();
                        }
                        if peer.session.is_some() {
                            peer.restart_discovery();
                        }
                    }
                }
                continue;
            }
            let public = advert.public_bytes()?;
            let mut routes = HashMap::new();
            let r = Route::RelayTcp;
            routes.insert(r.key(), r);
            if self.relay_udp.is_some() {
                let r = Route::RelayUdp;
                routes.insert(r.key(), r);
            }
            if let Some(c) = &self.relay_quic {
                let r = Route::RelayQuic(c.clone());
                routes.insert(r.key(), r);
            }
            let before = Instant::now()
                .checked_sub(Duration::from_secs(60))
                .unwrap_or_else(Instant::now);
            self.peers.insert(
                advert.id,
                Peer {
                    advert,
                    public,
                    session: None,
                    next_session: None,
                    previous: None,
                    pending: None,
                    cached_reply: None,
                    seen_handshakes: VecDeque::new(),
                    routes,
                    scheduler: Scheduler::default(),
                    mtu_caps: HashMap::new(),
                    key_rotations: 0,
                    discovered: Instant::now(),
                    discovery_until: Instant::now()
                        + Duration::from_secs(discovery::DISCOVERY_SECONDS),
                    round_signal_pending: true,
                    last_keepalive: before,
                    last_sync: before,
                    dial_cursor: 0,
                    probe_cursor: 0,
                    predicted: Vec::new(),
                    prediction_sent: HashMap::new(),
                    discovery_probes_sent: 0,
                    discovery_probes_timeout: 0,
                    discovery_probes_ok: 0,
                    dial_fail_logged: 0,
                    keepalives_sent: 0,
                    punch: None,
                    remote_plan: None,
                    remote_profile: None,
                    profile_sent_rev: 0,
                    last_profile_sent: before,
                    last_plan_rx: before,
                    last_tcp_punch: before,
                    tcp_punch_round: 0,
                    tcp_punch_rx_round: 0,
                    dead_tcp_targets: HashMap::new(),
                    witness_sent: HashSet::new(),
                    forward_tokens: 32.0 * 1024.0 * 1024.0,
                    forward_updated: Instant::now(),
                    last_bg_refresh: Instant::now(),
                    last_dial: before,
                    last_handshake: before,
                    agreement: selection::Agreement::default(),
                    discovery_done: false,
                    tx_bytes: 0,
                    rx_bytes: 0,
                },
            );
        }
        if let Some(nat) = &self.exit_nat {
            for id in self.peers.keys() {
                if !seen.contains(id) {
                    nat.remove_peer(*id);
                }
            }
        }
        self.peers.retain(|id, _| seen.contains(id));
        self.probes.retain(|(id, _), _| seen.contains(id));
        self.mac_table.retain(|_, (id, _)| seen.contains(id));
        Ok(())
    }
    async fn transmit(&mut self, route: &Route, packet: Vec<u8>) -> Result<()> {
        #[cfg(test)]
        ensure!(
            !self.block_direct || route.key().kind.is_relay(),
            "injected direct-link outage"
        );
        #[cfg(test)]
        if route.key().kind.is_direct() && !self.blocked_direct_peers.is_empty() {
            if let Ok(h) = Header::parse(&packet) {
                ensure!(
                    !self.blocked_direct_peers.contains(&h.destination),
                    "injected peer-specific direct outage"
                );
            }
        }
        #[cfg(test)]
        ensure!(
            !self.blocked_kinds.contains(&route.key().kind),
            "injected transport outage"
        );
        #[cfg(test)]
        if let Some(gateway) = &self.nat_fixture {
            if let Route::PunchedUdp { socket, address } = route {
                gateway
                    .send(socket.clone(), *address, &packet, self.event_tx.clone())
                    .await?;
                return Ok(());
            }
            if matches!(route, Route::Udp(_)) {
                return Ok(());
            }
        }
        match route {
            Route::Udp(a) => {
                self.udp
                    .send_to(&packet, transport::socket_addr_for(&self.udp, *a))
                    .await?;
            }
            Route::PunchedUdp { socket, address } => {
                socket.send_to(&packet, *address).await?;
            }
            Route::Quic(c) | Route::RelayQuic(c) => {
                tokio::time::timeout(
                    Duration::from_millis(250),
                    c.send_datagram_wait(packet.into()),
                )
                .await
                .context("QUIC congestion queue timed out")??;
            }
            Route::Tcp { sender, .. } => {
                // Bounded backpressure lets the separate socket writer drain a
                // burst. Queue pressure is not evidence that a path is dead.
                tokio::time::timeout(Duration::from_millis(20), sender.send(packet.into()))
                    .await
                    .map_err(|_| LocalCongestion)?
                    .context("TCP 发送任务已结束")?;
            }
            Route::PeerRelay(via) => {
                let via = *via;
                let direct_hop = self
                    .direct_route_for(via)
                    .context("peer relay hop has no healthy direct link")?;
                let hop_peer = self.peers.get_mut(&via).context("peer relay hop offline")?;
                let hop_session = hop_peer
                    .session
                    .as_mut()
                    .context("peer relay hop session pending")?;
                let mut wrapped = Vec::with_capacity(packet.len() + 1);
                wrapped.push(PEER_FORWARD);
                wrapped.extend_from_slice(&packet);
                ensure!(
                    wrapped.len() <= d2d_protocol::MAX_FRAME - 64,
                    "peer relay frame too large"
                );
                let outer = hop_session.encrypt(&wrapped)?;
                Box::pin(self.transmit(&direct_hop, outer)).await?;
            }
            Route::RelayTcp => {
                self.ws
                    .try_send(Message::Binary(packet.into()))
                    .map_err(|error| match error {
                        mpsc::error::TrySendError::Full(_) => anyhow::Error::new(LocalCongestion),
                        mpsc::error::TrySendError::Closed(_) => {
                            anyhow::anyhow!("中继发送任务已结束")
                        }
                    })?;
            }
            Route::RelayUdp => {
                let address = self.relay_udp.context("UDP relay unavailable")?;
                let bytes = crypto::relay_wrap(
                    crypto::RELAY_DATA,
                    self.identity.id,
                    self.relay_seq,
                    &self.token,
                    &packet,
                );
                self.relay_seq += 1;
                self.udp
                    .send_to(&bytes, transport::socket_addr_for(&self.udp, address))
                    .await?;
            }
        }
        Ok(())
    }
    fn relay_available(&self) -> bool {
        !self.ws.is_closed() && self.last_control.elapsed() <= Duration::from_secs(35)
    }
    fn choose_route(&self, id: NodeId) -> Result<Route> {
        let peer = self.peers.get(&id).context("peer not found")?;
        peer.data_route(self.now_ms(), self.config.transport.as_deref(), self.relay_available())
            .context("peer encrypted session or requested path is not ready")
    }
    async fn send_payload(
        &mut self,
        id: NodeId,
        payload: &[u8],
        explicit: Option<Route>,
    ) -> Result<()> {
        let route = if let Some(route) = explicit {
            route
        } else {
            self.choose_route(id)?
        };
        let key = route.key();
        for attempt in 0..5 {
            let mut ceiling = route.max_payload();
            if matches!(&route, Route::PeerRelay(_)) {
                // Keep outer PeerRelay frames comfortably below QUIC/IPv6 MTU so
                // inner fragmentation handles 1280-byte IP packets over any hop type.
                ceiling = ceiling.min(960);
            }
            if matches!(&route,Route::Udp(a)if a.is_ipv6()) {
                ceiling = ceiling.min(1160);
            }
            if matches!(route, Route::RelayUdp) && self.relay_udp.is_some_and(|a| a.is_ipv6()) {
                ceiling = ceiling.min(1100);
            }
            let peer = self.peers.get_mut(&id).context("unknown peer")?;
            let max = peer
                .mtu_caps
                .get(&key)
                .copied()
                .unwrap_or(ceiling)
                .min(ceiling);
            ensure!(max > 64, "path MTU too small");
            let session = peer.session.as_mut().context("peer handshake pending")?;
            let mut packets: [Option<Vec<u8>>; 8] = std::array::from_fn(|_| None);
            if payload.len() <= max {
                packets[0] = Some(session.encrypt(payload)?);
            } else {
                ensure!(payload.len() <= MAX_REASSEMBLED, "fragmented packet too large");
                let chunk = max - 13;
                let count = payload.len().div_ceil(chunk);
                ensure!(count <= 8, "too many fragments");
                let message = session.next_counter();
                for (index, part) in payload.chunks(chunk).enumerate() {
                    let mut fragment = vec![FRAGMENT];
                    fragment.extend_from_slice(&message.to_be_bytes());
                    fragment.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                    fragment.push(index as u8);
                    fragment.push(count as u8);
                    fragment.extend_from_slice(part);
                    packets[index] = Some(session.encrypt(&fragment)?);
                }
            }
            let mut retry = false;
            for packet in packets.into_iter().flatten() {
                if let Err(error) = self.transmit(&route, packet).await {
                    let mtu_error = error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| matches!(e.raw_os_error(), Some(90 | 10040 | 40)))
                        || error
                            .downcast_ref::<quinn::SendDatagramError>()
                            .is_some_and(|e| matches!(e, quinn::SendDatagramError::TooLarge));
                    if mtu_error && attempt < 4 {
                        if let Some(smaller) =
                            [1100, 900, 600, 400].into_iter().find(|limit| *limit < max)
                        {
                            self.peers
                                .get_mut(&id)
                                .unwrap()
                                .mtu_caps
                                .insert(key.clone(), smaller);
                            retry = true;
                            break;
                        }
                    }
                    if error.downcast_ref::<LocalCongestion>().is_none() {
                        let mut suppress_proxy_trace = None;
                        if let Some(p) = self.peers.get_mut(&id) {
                            let unverified_tcp = key.kind == PathKind::Tcp
                                && p.scheduler
                                    .metrics
                                    .get(&key)
                                    .is_none_or(|m| m.samples == 0);
                            if unverified_tcp {
                                p.routes.remove(&key);
                                p.scheduler.metrics.remove(&key);
                                if let Ok(addr) = key.endpoint.parse::<SocketAddr>() {
                                    let entry = p
                                        .dead_tcp_targets
                                        .entry(addr)
                                        .or_insert((0, Instant::now()));
                                    entry.0 = entry.0.saturating_add(1);
                                    if entry.0 >= 2 {
                                        entry.1 = Instant::now() + Duration::from_secs(120);
                                        if entry.0 == 2 {
                                            suppress_proxy_trace = Some(addr);
                                        }
                                    }
                                }
                            } else {
                                p.scheduler
                                    .metrics
                                    .entry(key.clone())
                                    .or_default()
                                    .failure();
                            }
                        }
                        if let Some(addr) = suppress_proxy_trace {
                            self.trace(
                                "tcp_transparent_proxy_suppressed",
                                serde_json::json!({
                                    "peer": id.to_string(),
                                    "endpoint": addr.to_string(),
                                    "backoff_secs": 120,
                                }),
                            );
                        } else {
                            self.trace("send_error",serde_json::json!({"peer":id.to_string(),"transport":key.kind.as_str(),"endpoint":key.endpoint,"error":error.to_string()}));
                        }
                    }
                    return Err(error);
                }
            }
            if !retry {
                break;
            }
        }
        if payload.first().is_some_and(|k| {
            matches!(
                *k,
                frame::IP_PACKET | frame::ETHERNET_FRAME | frame::APP_DATA
            )
        }) {
            self.tx_bytes += (payload.len() - 1) as u64;
            if let Some(p) = self.peers.get_mut(&id) {
                p.tx_bytes += (payload.len() - 1) as u64;
            }
        }
        Ok(())
    }
    async fn receive_packet(&mut self, mut bytes: Bytes, mut route: Route) -> Result<()> {
        if bytes.len() >= 4 && bytes[..4] == crypto::RELAY_MAGIC {
            let (kind, id, seq, payload) = crypto::relay_unwrap(&bytes, &self.token)?;
            ensure!(
                id == self.identity.id && self.relay_replay.accepts(seq),
                "invalid relay response/replay"
            );
            self.relay_replay.commit(seq);
            if kind == crypto::RELAY_OBSERVED {
                let observed: SocketAddr = std::str::from_utf8(payload)?.parse()?;
                self.observed.insert("native-relay".into(), observed);
                return self.add_udp_candidate(observed);
            }
            ensure!(kind == crypto::RELAY_DATA, "unknown relay packet");
            bytes = Bytes::copy_from_slice(payload);
            route = Route::RelayUdp;
        }
        let h = Header::parse(&bytes)?;
        #[cfg(test)]
        ensure!(
            !self.block_direct || route.key().kind.is_relay(),
            "injected incoming direct-link loss"
        );
        #[cfg(test)]
        ensure!(
            !self.blocked_kinds.contains(&route.key().kind),
            "injected incoming transport outage"
        );
        #[cfg(test)]
        ensure!(
            !self.blocked_direct_peers.contains(&h.source) || !route.key().kind.is_direct(),
            "injected incoming peer-specific direct outage"
        );
        ensure!(h.destination == self.identity.id, "wrong destination");
        let peer = self.peers.get_mut(&h.source).context("unknown peer")?;
        match h.kind {
            frame::HANDSHAKE_INIT => {
                ensure!(
                    h.source < self.identity.id,
                    "only canonical initiator may open a session"
                );
                if let Some((id, reply)) = &peer.cached_reply {
                    if *id == h.session {
                        let reply = reply.clone();
                        return self.transmit(&route, reply).await;
                    }
                }
                ensure!(
                    !peer.seen_handshakes.contains(&h.session),
                    "old handshake replay"
                );
                ensure!(
                    peer.last_handshake.elapsed() > Duration::from_millis(500),
                    "handshake rate limited"
                );
                let (session, reply) =
                    crypto::respond(self.identity, &peer.public, self.key, &bytes)?;
                peer.last_handshake = Instant::now();
                peer.seen_handshakes.push_back(h.session);
                if peer.seen_handshakes.len() > 64 {
                    peer.seen_handshakes.pop_front();
                }
                peer.cached_reply = Some((h.session, reply.clone()));
                let rekey = peer.session.is_some();
                if rekey {
                    peer.next_session = Some(session);
                } else {
                    peer.install_session(session);
                }
                self.trace("handshake_established", serde_json::json!({"peer":h.source.to_string(),"session":h.session.to_string(),"role":"responder","rekey":rekey,"transport":route.key().kind.as_str()}));
                self.transmit(&route, reply).await?;
            }
            frame::HANDSHAKE_REPLY => {
                let pending = peer.pending.take().context("no pending handshake")?;
                let session = pending.state.finish(&bytes)?;
                let rekey = peer.session.is_some();
                peer.install_session(session);
                self.trace("handshake_established", serde_json::json!({"peer":h.source.to_string(),"session":h.session.to_string(),"role":"initiator","rekey":rekey,"transport":route.key().kind.as_str()}));
            }
            frame::TRANSPORT => {
                let promote = peer
                    .next_session
                    .as_ref()
                    .is_some_and(|s| s.id == h.session);
                let session = if peer.session.as_ref().is_some_and(|s| s.id == h.session) {
                    peer.session.as_mut()
                } else if promote {
                    peer.next_session.as_mut()
                } else {
                    peer.previous
                        .as_mut()
                        .filter(|(_, since)| since.elapsed() < Duration::from_secs(30))
                        .map(|(s, _)| s)
                }
                .context("unknown key epoch")?;
                let mut payload = session.decrypt(&bytes)?;
                // Authenticated new-epoch traffic is the responder's key confirmation.
                if promote {
                    let confirmed = peer.next_session.take().unwrap();
                    peer.install_session(confirmed);
                }
                // Authenticated packets may update the observed endpoint (NAT rebinding).
                peer.remember_route(route.clone());
                let witness_target = match &route {
                    Route::Udp(addr) | Route::PunchedUdp { address: addr, .. }
                        if discovery::public_ip(addr.ip())
                            && peer.witness_sent.len() < 8
                            && peer.witness_sent.insert(*addr) =>
                    {
                        Some(*addr)
                    }
                    _ => None,
                };
                if peer.scheduler.selected.as_ref() == Some(&route.key())
                    && payload.first() == Some(&frame::IP_PACKET)
                {
                    if let Some(metric) = peer.scheduler.metrics.get_mut(&route.key()) {
                        metric.confirm(self.started.elapsed().as_millis() as u64);
                    }
                }
                if let Some(observed_ep) = witness_target {
                    let mut w = vec![PEER_WITNESS];
                    w.extend_from_slice(observed_ep.to_string().as_bytes());
                    let _ = self.send_payload(h.source, &w, Some(Route::RelayTcp)).await;
                }
                if payload.first() == Some(&FRAGMENT) {
                    let Some(complete) = self.reassemble(h.source, h.session, &payload)? else {
                        return Ok(());
                    };
                    payload = complete;
                }
                ensure!(!payload.is_empty(), "empty transport payload");
                match payload[0] {
                    selection::MESSAGE => {
                        ensure!(payload.len() <= 256, "oversized path agreement");
                        let message = serde_json::from_slice(&payload[1..])?;
                        self.selection_message(h.source, message, route).await?;
                    }
                    frame::PING => {
                        ensure!(payload.len() == 9, "invalid ping");
                        payload[0] = frame::PONG;
                        let reply_route = route.clone();
                        self.send_payload(h.source, &payload, Some(reply_route)).await?;
                        // Bidirectional instant confirmation: if a direct pinhole just opened
                        // and we do not yet have an RTT sample on it, fire a reverse PING
                        // immediately on the same socket/route so BOTH peers confirm in 1 RTT.
                        let key = route.key();
                        let needs_reverse_ping = key.kind.is_direct()
                            && self.peers.get(&h.source).is_some_and(|p| {
                                !p.agreement.has_direct_primary()
                                    && p.scheduler
                                        .metrics
                                        .get(&key)
                                        .is_none_or(|m| m.samples == 0)
                            })
                            && !self
                                .probes
                                .iter()
                                .any(|((pid, _), (k, _, _))| *pid == h.source && *k == key);
                        if needs_reverse_ping {
                            let rev_nonce = rand::random::<u64>();
                            let mut rev_ping = vec![frame::PING];
                            rev_ping.extend_from_slice(&rev_nonce.to_be_bytes());
                            if self.send_payload(h.source, &rev_ping, Some(route)).await.is_ok() {
                                self.probes
                                    .insert((h.source, rev_nonce), (key, Instant::now(), false));
                                if let Some(p) = self.peers.get_mut(&h.source) {
                                    p.discovery_probes_sent += 1;
                                }
                            }
                        }
                    }
                    frame::PONG => {
                        ensure!(payload.len() == 9, "invalid pong");
                        let nonce = u64::from_be_bytes(payload[1..9].try_into()?);
                        if let Some((path, sent, keepalive)) =
                            self.probes.remove(&(h.source, nonce))
                        {
                            let now = self.now_ms();
                            if !keepalive {
                                self.trace("probe_reply",serde_json::json!({"peer":h.source.to_string(),"transport":route.key().kind.as_str(),"sent_endpoint":path.endpoint,"actual_endpoint":route.key().endpoint,"rtt_ms":sent.elapsed().as_secs_f64()*1000.0}));
                            }
                            let actual = route.key();
                            // Allow authenticated PONGs across multi-blade CGNAT egress IPs
                            // and NAT-translated UDP ports while preventing cross-transport confusion.
                            let compatible_udp =
                                path.kind == PathKind::Udp && actual.kind == PathKind::Udp;
                            ensure!(
                                actual == path || compatible_udp,
                                "probe reply arrived on a different path"
                            );
                            if let Some(p) = self.peers.get_mut(&h.source) {
                                if !keepalive {
                                    p.discovery_probes_ok += 1;
                                }
                                let is_standby_server_relay = p.scheduler.selected.is_some()
                                    && actual.kind.is_relay()
                                    && actual.kind != PathKind::PeerRelay
                                    && p.scheduler.selected.as_ref() != Some(&actual);
                                if !is_standby_server_relay {
                                    let freeze_rtt = keepalive || p.agreement.has_direct_primary();
                                    let metric = p.scheduler.metrics.entry(actual).or_default();
                                    if freeze_rtt {
                                        metric.confirm(now);
                                    } else {
                                        metric.success(sent.elapsed().as_secs_f64() * 1000.0, now);
                                    }
                                }
                            }
                        }
                    }
                    DISCOVERY_SYNC => {
                        ensure!(payload.len() == 9, "invalid discovery synchronization");
                        let p = self.peers.get_mut(&h.source).unwrap();
                        if p.last_sync.elapsed()
                            >= Duration::from_secs(discovery::DISCOVERY_SECONDS)
                        {
                            p.last_sync = Instant::now();
                            if !p.scheduler.locked {
                                p.restart_discovery();
                            }
                            p.round_signal_pending = false;
                        }
                    }
                    PUNCH_PLAN => {
                        ensure!(payload.len() <= 1600, "oversized punch plan");
                        let plan: punch::Plan = serde_json::from_slice(&payload[1..])?;
                        let p = &self.peers[&h.source];
                        let mut allowed_udp = p.advert.udp.clone();
                        if let Some(prof) = &p.remote_profile {
                            for &ip in &prof.blades {
                                if p.advert.udp.iter().any(|a| a.ip() == ip) {
                                    allowed_udp.push(SocketAddr::new(ip, 40000));
                                }
                            }
                        }
                        let valid =
                            plan.valid(&allowed_udp, self.config.allow_loopback_candidates);
                        let accepts_plan = p.needs_direct_upgrade(self.config.transport.as_deref())
                            && (p.remote_plan.is_none()
                                || (p.remote_plan.as_ref().is_some_and(|old| old.generation != plan.generation)
                                    && p.last_plan_rx.elapsed() >= Duration::from_secs(4)));
                        self.trace("punch_plan_received", serde_json::json!({"peer":h.source.to_string(),"generation":plan.generation.to_string(),"candidates":plan.candidates,"valid":valid,"accepted":accepts_plan}));
                        ensure!(valid, "unadvertised punch target");
                        let p = self.peers.get_mut(&h.source).unwrap();
                        if accepts_plan {
                            p.last_plan_rx = Instant::now();
                            p.remote_plan = Some(plan);
                        }
                    }
                    NAT_PROFILE_MSG => {
                        ensure!(payload.len() <= 1600, "oversized nat profile");
                        let mut prof: d2d_protocol::control::NatProfile =
                            serde_json::from_slice(&payload[1..])?;
                        let allow_lo = self.config.allow_loopback_candidates;
                        {
                            let p_ref = &self.peers[&h.source];
                            let valid_adv_ep = |ep: &SocketAddr| {
                                ep.port() >= 1024
                                    && (discovery::public_ip(ep.ip())
                                        || (allow_lo && ep.ip().is_loopback()))
                                    && p_ref
                                        .advert
                                        .udp
                                        .iter()
                                        .chain(&p_ref.advert.tcp)
                                        .any(|a| a.ip() == ep.ip())
                            };
                            prof.upnp_udp = prof.upnp_udp.filter(valid_adv_ep);
                            prof.upnp_tcp = prof.upnp_tcp.filter(valid_adv_ep);
                        }
                        let mut my_wan_ips = self.local_profile.blades.clone();
                        if let Some(obs_ip) = self.relay_observed_ip {
                            if !my_wan_ips.contains(&obs_ip) {
                                my_wan_ips.push(obs_ip);
                            }
                        }
                        for a in &self.advert.udp {
                            if discovery::public_ip(a.ip()) && !my_wan_ips.contains(&a.ip()) {
                                my_wan_ips.push(a.ip());
                            }
                        }
                        let peer_adv_ips: Vec<IpAddr> = self.peers[&h.source]
                            .advert
                            .udp
                            .iter()
                            .map(|a| a.ip())
                            .filter(|ip| discovery::public_ip(*ip))
                            .collect();
                        let same_wan = prof
                            .blades
                            .iter()
                            .chain(&peer_adv_ips)
                            .any(|ip| my_wan_ips.contains(ip));
                        self.trace(
                            "nat_profile_rx",
                            serde_json::json!({
                                "peer": h.source.to_string(),
                                "same_wan": same_wan,
                                "profile": prof,
                            }),
                        );
                        let allows_udp = self
                            .config
                            .transport
                            .as_deref()
                            .is_none_or(|t| t == "udp");
                        let allows_tcp = self
                            .config
                            .transport
                            .as_deref()
                            .is_none_or(|t| t == "tcp");
                        let allow_lo = self.config.allow_loopback_candidates;
                        let p = self.peers.get_mut(&h.source).unwrap();
                        p.predicted = discovery::profiled_candidates(&p.advert.udp, Some(&prof));
                        let mut cgn_tcp_dials: Vec<SocketAddr> = Vec::new();
                        if same_wan {
                            // Hairpin-NAT & Shared ISP CGNAT (`100.64.0.0/10`) bypass:
                            // register private/CGNAT UDP routes + one-sided/two-sided inner-router
                            // UPnP/PCP mappings (`cgn_upnp_udp` / `cgn_upnp_tcp`) + private TCP dials!
                            if allows_udp {
                                let lan_eps: Vec<SocketAddr> = p
                                    .advert
                                    .udp
                                    .iter()
                                    .copied()
                                    .filter(|ep| !discovery::public_ip(ep.ip()))
                                    .collect();
                                for lan_ep in lan_eps {
                                    p.remember_route(Route::Udp(lan_ep));
                                }
                                if let Some(cgn_udp) = prof.cgn_upnp_udp.filter(|ep| {
                                    ep.port() >= 1024
                                        && !ep.ip().is_unspecified()
                                        && !ep.ip().is_multicast()
                                        && (!ep.ip().is_loopback() || allow_lo)
                                        && !net_env::is_fake_ip(ep.ip())
                                }) {
                                    p.remember_route(Route::Udp(cgn_udp));
                                }
                            }
                            if allows_tcp {
                                if let Some(cgn_tcp) = prof.cgn_upnp_tcp.filter(|ep| {
                                    ep.port() >= 1024
                                        && !ep.ip().is_unspecified()
                                        && !ep.ip().is_multicast()
                                        && (!ep.ip().is_loopback() || allow_lo)
                                        && !net_env::is_fake_ip(ep.ip())
                                }) {
                                    cgn_tcp_dials.push(cgn_tcp);
                                }
                                for &lan_tcp in p
                                    .advert
                                    .tcp
                                    .iter()
                                    .filter(|ep| !discovery::public_ip(ep.ip()))
                                    .take(2)
                                {
                                    if !cgn_tcp_dials.contains(&lan_tcp) {
                                        cgn_tcp_dials.push(lan_tcp);
                                    }
                                }
                            }
                        }
                        p.remote_profile = Some(prof);
                        for target_tcp in cgn_tcp_dials {
                            let peer_id = h.source;
                            let events = self.event_tx.clone();
                            let cancel = self.cancel.clone();
                            tokio::spawn(async move {
                                if let Ok(Ok(stream)) = tokio::time::timeout(
                                    Duration::from_millis(1200),
                                    tokio::net::TcpStream::connect(target_tcp),
                                )
                                .await
                                {
                                    if let Ok(route) =
                                        transport::spawn_tcp(stream, events.clone(), cancel)
                                    {
                                        let _ = events
                                            .send(NetworkEvent::RouteReady {
                                                peer: peer_id,
                                                route,
                                            })
                                            .await;
                                    }
                                }
                            });
                        }
                    }
                    TCP_PUNCH_SYNC => {
                        ensure!(payload.len() <= 1024, "oversized tcp punch sync");
                        let sync: tcp_punch::TcpPunchSync = serde_json::from_slice(&payload[1..])?;
                        let allows_tcp = self
                            .config
                            .transport
                            .as_deref()
                            .is_none_or(|t| t == "tcp");
                        let p = self.peers.get_mut(&h.source).unwrap();
                        let is_reply_to_our_sync = self.identity.id < h.source
                            && sync.round == p.tcp_punch_round
                            && p.tcp_punch_rx_round != sync.round;
                        if allows_tcp
                            && !p.agreement.has_direct_primary()
                            && (is_reply_to_our_sync
                                || p.last_tcp_punch.elapsed() >= Duration::from_secs(6))
                        {
                            p.last_tcp_punch = Instant::now();
                            p.tcp_punch_rx_round = sync.round;
                            self.trace(
                                "tcp_punch_sync_rx",
                                serde_json::json!({
                                    "peer": h.source.to_string(),
                                    "round": sync.round,
                                    "stable_endpoint": sync.stable_endpoint,
                                    "role_hint": sync.role_hint,
                                    "candidates": sync.candidates,
                                }),
                            );
                            let allow_lo = self.config.allow_loopback_candidates;
                            let p = self.peers.get_mut(&h.source).unwrap();
                            let mut allowed_peer_ips: Vec<IpAddr> = p
                                .advert
                                .tcp
                                .iter()
                                .chain(&p.advert.udp)
                                .map(|b| b.ip())
                                .collect();
                            if let Some(rp) = &p.remote_profile {
                                for &bip in &rp.blades {
                                    if p.advert.udp.iter().chain(&p.advert.tcp).any(|b| b.ip() == bip)
                                        && !allowed_peer_ips.contains(&bip)
                                    {
                                        allowed_peer_ips.push(bip);
                                    }
                                }
                            }
                            let is_valid_peer_ep = |a: &SocketAddr| {
                                a.port() >= 1024
                                    && (discovery::public_ip(a.ip())
                                        || (allow_lo && a.ip().is_loopback()))
                                    && allowed_peer_ips.contains(&a.ip())
                            };
                            let mut valid_tcp: Vec<SocketAddr> = sync
                                .candidates
                                .into_iter()
                                .filter(is_valid_peer_ep)
                                .take(12)
                                .collect();
                            if valid_tcp.is_empty() {
                                valid_tcp = p
                                    .advert
                                    .tcp
                                    .iter()
                                    .copied()
                                    .filter(is_valid_peer_ep)
                                    .take(6)
                                    .collect();
                            }
                            let peer_stable = sync
                                .stable_endpoint
                                .filter(is_valid_peer_ep)
                                .or_else(|| {
                                    p.remote_profile
                                        .as_ref()
                                        .and_then(|rp| rp.upnp_tcp)
                                        .filter(is_valid_peer_ep)
                                })
                                .or_else(|| {
                                    p.remote_profile
                                        .as_ref()
                                        .filter(|rp| rp.tcp_mapping == "endpoint_independent")
                                        .and_then(|_| valid_tcp.first().copied())
                                });
                            let is_initiator = self.identity.id < h.source;
                            let targets = tcp_punch::expand_tcp_targets_with_profile(
                                &valid_tcp,
                                p.remote_profile.as_ref(),
                                is_initiator,
                                36,
                            );
                            let local_v4 = self.local_env.physical_v4.first().copied();
                            let local_v6 = self.local_env.local_ips.iter().find_map(|ip| match ip {
                                IpAddr::V6(v6) => Some(*v6),
                                _ => None,
                            });
                            let reply_candidates = if !self.local_profile.tcp_public.is_empty() {
                                self.local_profile.tcp_public.clone()
                            } else {
                                self.advert
                                    .tcp
                                    .iter()
                                    .copied()
                                    .filter(|a| {
                                        discovery::public_ip(a.ip())
                                            || (allow_lo && a.ip().is_loopback())
                                    })
                                    .collect()
                            };
                            let my_stable = self.local_profile.upnp_tcp.or_else(|| {
                                (self.local_profile.tcp_mapping == "endpoint_independent")
                                    .then(|| reply_candidates.first().copied())
                                    .flatten()
                            });
                            let role = if my_stable.is_some() && peer_stable.is_none() {
                                tcp_punch::TcpPunchRole::ConeOpener
                            } else if my_stable.is_none() && peer_stable.is_some() {
                                tcp_punch::TcpPunchRole::SymmetricDialer
                            } else {
                                tcp_punch::TcpPunchRole::Simultaneous
                            };
                            if self.identity.id > h.source {
                                let reply_sync = tcp_punch::TcpPunchSync {
                                    round: sync.round,
                                    candidates: reply_candidates,
                                    stable_endpoint: my_stable,
                                    role_hint: role,
                                };
                                let mut msg = vec![TCP_PUNCH_SYNC];
                                msg.extend_from_slice(&serde_json::to_vec(&reply_sync)?);
                                let _ = self
                                    .send_payload(h.source, &msg, Some(Route::RelayTcp))
                                    .await;
                            }
                            if !targets.is_empty() || peer_stable.is_some() {
                                tcp_punch::spawn_tcp_punch(
                                    tcp_punch::TcpPunchParams {
                                        peer: h.source,
                                        local_v4,
                                        local_v6,
                                        tcp_port: self.tcp_port_local,
                                        role,
                                        peer_stable,
                                        targets,
                                        initial_delay: Duration::from_millis(if is_initiator {
                                            10
                                        } else {
                                            30
                                        }),
                                        use_low_ttl: !self.config.allow_loopback_candidates,
                                        double_nat: self.local_profile.double_nat,
                                    },
                                    self.event_tx.clone(),
                                    self.cancel.clone(),
                                );
                            }
                        }
                    }
                    PEER_WITNESS => {
                        ensure!(payload.len() <= 96, "oversized peer witness");
                        if let Ok(text) = std::str::from_utf8(&payload[1..]) {
                            if let Ok(ep) = text.parse::<SocketAddr>() {
                                let ep = transport::canonical(ep);
                                if discovery::public_ip(ep.ip()) && !net_env::is_fake_ip(ep.ip()) {
                                    self.trace(
                                        "peer_witness_rx",
                                        serde_json::json!({
                                            "from_peer": h.source.to_string(),
                                            "observed_my_endpoint": ep.to_string(),
                                        }),
                                    );
                                    self.observed.insert(format!("peer-{}", h.source), ep);
                                    // Avoid polluting our persistent node-wide PeerAdvert with
                                    // ephemeral PunchedUdp ports when our main Cone port on that
                                    // WAN IP is already advertised.
                                    let already_cone_on_ip =
                                        punch::is_cone_mapping(&self.local_profile.mapping)
                                            && self
                                                .advert
                                                .udp
                                                .iter()
                                                .any(|a| a.ip() == ep.ip());
                                    if !already_cone_on_ip {
                                        let _ = self.add_udp_candidate(ep);
                                    }
                                }
                            }
                        }
                    }
                    PEER_FORWARD => {
                        ensure!(payload.len() > frame::HEADER_LEN + 1, "short peer forward");
                        let inner = &payload[1..];
                        let inner_h = Header::parse(inner)?;
                        if inner_h.destination == self.identity.id {
                            ensure!(
                                inner_h.source != self.identity.id && inner_h.source != h.source,
                                "invalid peer relay inner source"
                            );
                            let inner_bytes = Bytes::copy_from_slice(inner);
                            return Box::pin(
                                self.receive_packet(inner_bytes, Route::PeerRelay(h.source)),
                            )
                            .await;
                        }
                        ensure!(
                            route.key().kind.is_direct(),
                            "peer relay ingress must be direct"
                        );
                        ensure!(
                            inner_h.source == h.source && inner_h.destination != h.source,
                            "spoofed peer relay source"
                        );
                        let dst = inner_h.destination;
                        let Some(direct_out) = self.direct_route_for(dst) else {
                            return Ok(());
                        };
                        {
                            let src_peer =
                                self.peers.get_mut(&h.source).context("unknown forwarder")?;
                            let now_inst = Instant::now();
                            let rate = 32.0 * 1024.0 * 1024.0;
                            src_peer.forward_tokens = (src_peer.forward_tokens
                                + (now_inst - src_peer.forward_updated).as_secs_f64() * rate)
                                .min(rate);
                            src_peer.forward_updated = now_inst;
                            ensure!(
                                src_peer.forward_tokens >= inner.len() as f64,
                                "peer forward quota"
                            );
                            src_peer.forward_tokens -= inner.len() as f64;
                        }
                        let dst_peer =
                            self.peers.get_mut(&dst).context("forward target offline")?;
                        let dst_session = dst_peer
                            .session
                            .as_mut()
                            .context("forward target session pending")?;
                        let outer = dst_session.encrypt(&payload)?;
                        self.transmit(&direct_out, outer).await?;
                    }
                    frame::IP_PACKET => {
                        let info = frame::inspect_ip(&payload[1..])?;
                        let peer_ip4 = self.peers[&h.source].advert.ip;
                        let peer_ip6 = self.peers[&h.source].advert.ipv6;
                        let is_selected_exit = self.selected_exit_peer() == Some(h.source);
                        match info {
                            IpPacketInfo::V4 { src, dst } => {
                                let dst_is_local = dst == self.advert.ip
                                    || dst.is_multicast()
                                    || dst == self.config.ip.cidr.broadcast()
                                    || dst.is_broadcast();
                                if src == peer_ip4 && dst_is_local {
                                    payload.remove(0);
                                    let length = payload.len();
                                    self.deliver_local_l3(h.source, 0x0800, payload)?;
                                    self.account_received(h.source, length);
                                } else if src == peer_ip4
                                    && !self.config.ip.cidr.contains(&dst)
                                    && self.exit_nat.is_some()
                                {
                                    let length = payload.len() - 1;
                                    let nat = self.exit_nat.as_ref().unwrap().clone();
                                    nat.handle_packet(h.source, &payload[1..]).await?;
                                    self.account_received(h.source, length);
                                } else if is_selected_exit
                                    && dst == self.advert.ip
                                    && !self.config.ip.cidr.contains(&src)
                                {
                                    payload.remove(0);
                                    let length = payload.len();
                                    self.deliver_local_l3(h.source, 0x0800, payload)?;
                                    self.account_received(h.source, length);
                                } else {
                                    bail!("unauthorized or misrouted IPv4 overlay packet");
                                }
                            }
                            IpPacketInfo::V6 { src, dst } => {
                                let my_v6 = self.advert.ipv6;
                                let dst_is_local =
                                    my_v6.is_some_and(|ip| dst == ip) || dst.is_multicast();
                                let dst_in_overlay = self
                                    .ipv6_net
                                    .is_some_and(|n| n.contains(&dst))
                                    || dst.is_multicast();
                                if peer_ip6.is_some_and(|ip| src == ip) && dst_is_local {
                                    payload.remove(0);
                                    let length = payload.len();
                                    self.deliver_local_l3(h.source, 0x86dd, payload)?;
                                    self.account_received(h.source, length);
                                } else if peer_ip6.is_some_and(|ip| src == ip)
                                    && !dst_in_overlay
                                    && self.exit_nat.is_some()
                                {
                                    let length = payload.len() - 1;
                                    let nat = self.exit_nat.as_ref().unwrap().clone();
                                    nat.handle_packet(h.source, &payload[1..]).await?;
                                    self.account_received(h.source, length);
                                } else if is_selected_exit
                                    && my_v6.is_some_and(|ip| dst == ip)
                                    && !self.ipv6_net.is_some_and(|n| n.contains(&src))
                                {
                                    payload.remove(0);
                                    let length = payload.len();
                                    self.deliver_local_l3(h.source, 0x86dd, payload)?;
                                    self.account_received(h.source, length);
                                } else {
                                    bail!("unauthorized or misrouted IPv6 overlay packet");
                                }
                            }
                        }
                    }
                    frame::ETHERNET_FRAME => {
                        let (_dst_mac, src_mac, ethertype, l3) =
                            frame::inspect_ethernet(&payload[1..])?;
                        if self.mac_table.len() >= 1024 && !self.mac_table.contains_key(&src_mac) {
                            if let Some(oldest) = self
                                .mac_table
                                .iter()
                                .min_by_key(|(_, (_, t))| *t)
                                .map(|(k, _)| *k)
                            {
                                self.mac_table.remove(&oldest);
                            }
                        }
                        self.mac_table.insert(src_mac, (h.source, Instant::now()));
                        let is_local_tap = self.tun.as_ref().is_some_and(|t| t.is_tap)
                            || (self.tun.is_none() && self.config.dev_mode == TunnelMode::Tap);
                        if is_local_tap {
                            if src_mac != self.local_mac {
                                payload.remove(0);
                                let length = payload.len();
                                self.deliver_raw_tap_frame(h.source, payload)?;
                                self.account_received(h.source, length);
                            }
                        } else if ethertype == 0x0800 || ethertype == 0x86dd {
                            let inner = l3.to_vec();
                            let info = frame::inspect_ip(&inner)?;
                            let peer_ip4 = self.peers[&h.source].advert.ip;
                            let peer_ip6 = self.peers[&h.source].advert.ipv6;
                            match info {
                                IpPacketInfo::V4 { src, dst } => {
                                    ensure!(src == peer_ip4, "TAP-to-TUN IPv4 source spoofing");
                                    ensure!(
                                        dst == self.advert.ip
                                            || dst.is_multicast()
                                            || dst == self.config.ip.cidr.broadcast()
                                            || dst.is_broadcast(),
                                        "wrong IPv4 destination"
                                    );
                                }
                                IpPacketInfo::V6 { src, dst } => {
                                    ensure!(
                                        peer_ip6.is_some_and(|ip| src == ip),
                                        "TAP-to-TUN IPv6 source spoofing"
                                    );
                                    ensure!(
                                        self.advert.ipv6.is_some_and(|ip| dst == ip)
                                            || dst.is_multicast(),
                                        "wrong IPv6 destination"
                                    );
                                }
                            }
                            let length = inner.len();
                            self.deliver_local_l3(h.source, ethertype, inner)?;
                            self.account_received(h.source, length);
                        }
                    }
                    frame::APP_DATA => {
                        self.app_tx
                            .try_send(AppPacket {
                                source: h.source,
                                payload: payload[1..].to_vec(),
                            })
                            .map_err(|_| anyhow::anyhow!("application queue full"))?;
                        self.account_received(h.source, payload.len() - 1);
                    }
                    _ => bail!("unknown encrypted payload type"),
                }
            }
            _ => bail!("unknown frame type"),
        }
        Ok(())
    }
    fn deliver_raw_tap_frame(&self, source: NodeId, frame: Vec<u8>) -> Result<()> {
        if let Some(tun) = &self.tun {
            tun.writer
                .try_send(frame)
                .map_err(|_| anyhow::anyhow!("TAP receive queue full"))
        } else {
            self.app_tx
                .try_send(AppPacket {
                    source,
                    payload: frame,
                })
                .map_err(|_| anyhow::anyhow!("in-memory TAP queue full"))
        }
    }
    fn deliver_local_l3(&self, source: NodeId, ethertype: u16, packet: Vec<u8>) -> Result<()> {
        let is_local_tap = self.tun.as_ref().is_some_and(|t| t.is_tap)
            || (self.tun.is_none() && self.config.dev_mode == TunnelMode::Tap);
        let out = if is_local_tap {
            let src_mac = self
                .peers
                .get(&source)
                .map(Peer::peer_mac)
                .unwrap_or_else(|| source.virtual_mac());
            let mut eth = Vec::with_capacity(14 + packet.len());
            eth.extend_from_slice(&self.local_mac);
            eth.extend_from_slice(&src_mac);
            eth.extend_from_slice(&ethertype.to_be_bytes());
            eth.extend_from_slice(&packet);
            eth
        } else {
            packet
        };
        if let Some(tun) = &self.tun {
            tun.writer
                .try_send(out)
                .map_err(|_| anyhow::anyhow!("TUN/TAP receive queue full"))
        } else {
            self.app_tx
                .try_send(AppPacket {
                    source,
                    payload: out,
                })
                .map_err(|_| anyhow::anyhow!("in-memory TUN/TAP queue full"))
        }
    }
    fn account_received(&mut self, id: NodeId, bytes: usize) {
        self.rx_bytes += bytes as u64;
        if let Some(p) = self.peers.get_mut(&id) {
            p.rx_bytes += bytes as u64;
        }
    }
    fn reassemble(
        &mut self,
        peer: NodeId,
        session: u64,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        ensure!(payload.len() > 13, "short fragment");
        let message = u64::from_be_bytes(payload[1..9].try_into()?);
        let total = u16::from_be_bytes(payload[9..11].try_into()?) as usize;
        let index = payload[11] as usize;
        let count = payload[12];
        ensure!(
            total <= MAX_REASSEMBLED && total > 0 && (2..=8).contains(&count) && index < count as usize,
            "invalid fragment geometry"
        );
        let key = (peer, session, message);
        if !self.fragments.contains_key(&key) && self.fragments.len() >= 256 {
            if let Some(oldest) = self
                .fragments
                .iter()
                .min_by_key(|(_, v)| v.created)
                .map(|(k, _)| *k)
            {
                self.fragments.remove(&oldest);
                self.dropped += 1;
            }
        }
        let entry = self.fragments.entry(key).or_insert_with(|| FragmentSet {
            total,
            count,
            parts: vec![None; count as usize],
            created: Instant::now(),
        });
        ensure!(
            entry.total == total && entry.count == count && entry.parts[index].is_none(),
            "inconsistent fragment"
        );
        entry.parts[index] = Some(payload[13..].to_vec());
        ensure!(
            entry.parts.iter().flatten().map(Vec::len).sum::<usize>() <= total,
            "fragment overflow"
        );
        if entry.parts.iter().all(Option::is_some) {
            let entry = self.fragments.remove(&key).unwrap();
            let data = entry
                .parts
                .into_iter()
                .flatten()
                .flatten()
                .collect::<Vec<_>>();
            ensure!(
                data.len() == total && data[0] != FRAGMENT,
                "invalid assembled packet"
            );
            Ok(Some(data))
        } else {
            Ok(None)
        }
    }
    fn selected_exit_peer(&self) -> Option<NodeId> {
        let target = self
            .config
            .exit_node
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        if target.eq_ignore_ascii_case("none") || target.eq_ignore_ascii_case("off") {
            return None;
        }
        let now = self.now_ms();
        let relay_ok = self.relay_available();
        if target.eq_ignore_ascii_case("auto") {
            return self
                .peers
                .iter()
                .filter(|(_, p)| {
                    p.advert.exit_node && p.session.as_ref().is_some_and(|s| !s.expired())
                })
                .min_by(|(id_a, pa), (id_b, pb)| {
                    let rtt_a = pa
                        .data_route(now, self.config.transport.as_deref(), relay_ok)
                        .and_then(|r| pa.scheduler.metrics.get(&r.key()))
                        .filter(|m| m.samples > 0)
                        .map(|m| m.srtt)
                        .unwrap_or(5000.0);
                    let rtt_b = pb
                        .data_route(now, self.config.transport.as_deref(), relay_ok)
                        .and_then(|r| pb.scheduler.metrics.get(&r.key()))
                        .filter(|m| m.samples > 0)
                        .map(|m| m.srtt)
                        .unwrap_or(5000.0);
                    rtt_a.total_cmp(&rtt_b).then_with(|| id_a.cmp(id_b))
                })
                .map(|(id, _)| *id);
        }
        self.peers
            .iter()
            .find(|(id, p)| {
                p.advert.exit_node
                    && p.session.as_ref().is_some_and(|s| !s.expired())
                    && (id.to_string().eq_ignore_ascii_case(target)
                        || p.advert.name.eq_ignore_ascii_case(target)
                        || p.advert.ip.to_string() == target
                        || p.advert
                            .ipv6
                            .is_some_and(|v6| v6.to_string().eq_ignore_ascii_case(target)))
            })
            .map(|(id, _)| *id)
    }
    async fn outgoing_ip(&mut self, packet: &[u8]) -> Result<()> {
        let info = frame::inspect_ip(packet)?;
        let mut payload = Vec::with_capacity(packet.len() + 1);
        payload.push(frame::IP_PACKET);
        payload.extend_from_slice(packet);
        match info {
            IpPacketInfo::V4 { src, dst } => {
                ensure!(
                    src == self.advert.ip,
                    "source IP does not match local lease"
                );
                let broadcast = dst.is_multicast()
                    || dst.is_broadcast()
                    || dst == self.config.ip.cidr.broadcast();
                if !broadcast {
                    if self.config.ip.cidr.contains(&dst) {
                        let id = self
                            .peers
                            .iter()
                            .find(|(_, p)| p.session.is_some() && p.advert.ip == dst)
                            .map(|(id, _)| *id)
                            .context("overlay destination unavailable")?;
                        return self.send_payload(id, &payload, None).await;
                    }
                    let exit_id = self
                        .selected_exit_peer()
                        .context("external destination requires an active exit node")?;
                    return self.send_payload(exit_id, &payload, None).await;
                }
                let peers: Vec<_> = self
                    .peers
                    .iter()
                    .filter(|(_, p)| p.session.is_some())
                    .map(|(id, _)| *id)
                    .collect();
                ensure!(!peers.is_empty(), "overlay destination unavailable");
                for id in peers {
                    self.send_payload(id, &payload, None).await?;
                }
                Ok(())
            }
            IpPacketInfo::V6 { src, dst } => {
                if src.is_unspecified() || (src.segments()[0] & 0xffc0) == 0xfe80 {
                    return Ok(());
                }
                let my_v6 = self.advert.ipv6.context("local IPv6 overlay disabled")?;
                ensure!(
                    src == my_v6,
                    "source IPv6 does not match local overlay address"
                );
                if dst.is_multicast() {
                    let peers: Vec<_> = self
                        .peers
                        .iter()
                        .filter(|(_, p)| p.session.is_some() && p.advert.ipv6.is_some())
                        .map(|(id, _)| *id)
                        .collect();
                    for id in peers {
                        let _ = self.send_payload(id, &payload, None).await;
                    }
                    return Ok(());
                }
                if self.ipv6_net.is_some_and(|n| n.contains(&dst)) {
                    let id = self
                        .peers
                        .iter()
                        .find(|(_, p)| p.session.is_some() && p.advert.ipv6 == Some(dst))
                        .map(|(id, _)| *id)
                        .context("IPv6 overlay destination unavailable")?;
                    return self.send_payload(id, &payload, None).await;
                }
                let exit_id = self
                    .selected_exit_peer()
                    .context("external IPv6 destination requires an active exit node")?;
                self.send_payload(exit_id, &payload, None).await
            }
        }
    }
    async fn outgoing_ethernet(&mut self, eth: &[u8]) -> Result<()> {
        let (dst_mac, src_mac, ethertype, l3) = frame::inspect_ethernet(eth)?;
        // Proxy ARP for L3 TUN peers so TAP <-> TUN (e.g. Android) works seamlessly.
        if ethertype == 0x0806
            && l3.len() >= 28
            && l3[0..6] == [0x00, 0x01, 0x08, 0x00, 6, 4]
            && l3[6..8] == [0x00, 0x01]
        {
            let tpa = std::net::Ipv4Addr::new(l3[24], l3[25], l3[26], l3[27]);
            if let Some((peer_id, target_mac)) = self
                .peers
                .iter()
                .find(|(_, p)| p.session.is_some() && !p.advert.tap_mode && p.advert.ip == tpa)
                .map(|(id, p)| (*id, p.peer_mac()))
            {
                let mut reply = Vec::with_capacity(42);
                reply.extend_from_slice(&l3[8..14]);
                reply.extend_from_slice(&target_mac);
                reply.extend_from_slice(&0x0806u16.to_be_bytes());
                reply.extend_from_slice(&[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02]);
                reply.extend_from_slice(&target_mac);
                reply.extend_from_slice(&tpa.octets());
                reply.extend_from_slice(&l3[8..18]);
                self.deliver_raw_tap_frame(peer_id, reply)?;
                return Ok(());
            }
        }
        // Proxy ICMPv6 Neighbor Solicitation (type 135 -> 136) for L3 TUN peers.
        if ethertype == 0x86dd
            && l3.len() >= 64
            && (l3[0] >> 4) == 6
            && l3[6] == 58
            && l3[40] == 135
            && l3[41] == 0
        {
            let req_src = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&l3[8..24]).unwrap());
            let target_v6 = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&l3[48..64]).unwrap());
            if let Some((peer_id, target_mac)) = self
                .peers
                .iter()
                .find(|(_, p)| {
                    p.session.is_some()
                        && !p.advert.tap_mode
                        && p.advert.ipv6 == Some(target_v6)
                })
                .map(|(id, p)| (*id, p.peer_mac()))
            {
                let (dst_v6, flags) = if req_src.is_unspecified() {
                    (std::net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), 0x20u8)
                } else {
                    (req_src, 0x60u8)
                };
                let mut icmp = vec![136u8, 0, 0, 0, flags, 0, 0, 0];
                icmp.extend_from_slice(&target_v6.octets());
                icmp.extend_from_slice(&[2, 1]);
                icmp.extend_from_slice(&target_mac);
                let mut sum = 0u32;
                for chunk in target_v6
                    .octets()
                    .chunks_exact(2)
                    .chain(dst_v6.octets().chunks_exact(2))
                {
                    sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
                }
                sum += 32u32 + 58u32;
                for chunk in icmp.chunks_exact(2) {
                    sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
                }
                while (sum >> 16) != 0 {
                    sum = (sum & 0xffff) + (sum >> 16);
                }
                let csum = !(sum as u16);
                icmp[2..4].copy_from_slice(&csum.to_be_bytes());
                let mut reply = Vec::with_capacity(86);
                reply.extend_from_slice(&src_mac);
                reply.extend_from_slice(&target_mac);
                reply.extend_from_slice(&0x86ddu16.to_be_bytes());
                reply.extend_from_slice(&[0x60, 0, 0, 0]);
                reply.extend_from_slice(&32u16.to_be_bytes());
                reply.extend_from_slice(&[58, 255]);
                reply.extend_from_slice(&target_v6.octets());
                reply.extend_from_slice(&dst_v6.octets());
                reply.extend_from_slice(&icmp);
                self.deliver_raw_tap_frame(peer_id, reply)?;
                return Ok(());
            }
        }
        let is_group_mac = (dst_mac[0] & 0x01) != 0;
        if !is_group_mac {
            let target_peer = self
                .mac_table
                .get(&dst_mac)
                .map(|(id, _)| *id)
                .filter(|id| self.peers.get(id).is_some_and(|p| p.session.is_some()))
                .or_else(|| {
                    self.peers
                        .iter()
                        .find(|(_, p)| p.session.is_some() && p.peer_mac() == dst_mac)
                        .map(|(id, _)| *id)
                });
            if let Some(peer_id) = target_peer {
                let peer_is_tap = self.peers[&peer_id].advert.tap_mode;
                let external_via_exit = (ethertype == 0x0800 || ethertype == 0x86dd)
                    && self.selected_exit_peer() == Some(peer_id)
                    && match frame::inspect_ip(l3) {
                        Ok(IpPacketInfo::V4 { dst, .. }) => !self.config.ip.cidr.contains(&dst),
                        Ok(IpPacketInfo::V6 { dst, .. }) => {
                            !self.ipv6_net.is_some_and(|n| n.contains(&dst)) && !dst.is_multicast()
                        }
                        Err(_) => false,
                    };
                if peer_is_tap && !external_via_exit {
                    let mut payload = Vec::with_capacity(eth.len() + 1);
                    payload.push(frame::ETHERNET_FRAME);
                    payload.extend_from_slice(eth);
                    return self.send_payload(peer_id, &payload, None).await;
                } else if ethertype == 0x0800 || ethertype == 0x86dd {
                    let mut payload = Vec::with_capacity(l3.len() + 1);
                    payload.push(frame::IP_PACKET);
                    payload.extend_from_slice(l3);
                    return self.send_payload(peer_id, &payload, None).await;
                }
                bail!("unsupported L2 frame for L3-only peer");
            }
        }
        // Broadcast / multicast / unknown unicast: flood to TAP peers, and deliver L3 multicast/broadcast to TUN peers.
        let tap_peers: Vec<NodeId> = self
            .peers
            .iter()
            .filter(|(_, p)| p.session.is_some() && p.advert.tap_mode)
            .map(|(id, _)| *id)
            .collect();
        let mut sent_any = false;
        if !tap_peers.is_empty() {
            let mut eth_payload = Vec::with_capacity(eth.len() + 1);
            eth_payload.push(frame::ETHERNET_FRAME);
            eth_payload.extend_from_slice(eth);
            for id in tap_peers {
                if self.send_payload(id, &eth_payload, None).await.is_ok() {
                    sent_any = true;
                }
            }
        }
        if is_group_mac && (ethertype == 0x0800 || ethertype == 0x86dd) && frame::inspect_ip(l3).is_ok() {
            let tun_peers: Vec<NodeId> = self
                .peers
                .iter()
                .filter(|(_, p)| p.session.is_some() && !p.advert.tap_mode)
                .map(|(id, _)| *id)
                .collect();
            if !tun_peers.is_empty() {
                let mut l3_payload = Vec::with_capacity(l3.len() + 1);
                l3_payload.push(frame::IP_PACKET);
                l3_payload.extend_from_slice(l3);
                for id in tun_peers {
                    if self.send_payload(id, &l3_payload, None).await.is_ok() {
                        sent_any = true;
                    }
                }
            }
        }
        ensure!(sent_any, "no eligible L2/L3 overlay peers available");
        Ok(())
    }
    fn primary_healthy(&self, id: NodeId) -> bool {
        let p = &self.peers[&id];
        p.scheduler
            .choose_cached(self.now_ms(), self.config.transport.as_deref())
            .and_then(|k| p.routes.get(&k))
            .is_some_and(Route::alive)
    }
    fn invalidate_primary(&mut self, id: NodeId) {
        let p = &self.peers[&id];
        self.trace("primary_failed", serde_json::json!({"peer":id.to_string(),"active_revision":p.agreement.active_revision,"proposal_revision":p.agreement.proposal.as_ref().map(|s|s.revision),"proposal_age_ms":p.agreement.proposal.as_ref().map(|s|s.created.elapsed().as_millis() as u64)}));
        let p = self.peers.get_mut(&id).unwrap();
        if let Some(key) = p
            .scheduler
            .selected
            .take()
            .or_else(|| p.agreement.proposal.as_ref().map(|s| s.path.clone()))
        {
            if let Some(m) = p.scheduler.metrics.get_mut(&key) {
                m.failures = 3;
            }
        }
        p.scheduler.locked = false;
        p.agreement.failed();
        if p.discovery_done {
            p.restart_discovery();
        }
        self.last_relay_register = None;
    }
    async fn selection_message(
        &mut self,
        id: NodeId,
        message: selection::Message,
        route: Route,
    ) -> Result<()> {
        use selection::Message as M;
        let mut diagnostic = serde_json::to_value(&message)?;
        // Workers JSON numbers cannot preserve arbitrary u64 identifiers.
        // Keep the wire message unchanged; stringify only the exported ID.
        diagnostic["scope"] = message.scope().to_string().into();
        self.trace("selection_rx",serde_json::json!({"peer":id.to_string(),"transport":route.key().kind.as_str(),"endpoint":route.key().endpoint,"message":diagnostic}));
        let now = self.now_ms();
        let p = self.peers.get_mut(&id).context("unknown selection peer")?;
        ensure!(
            message.scope() == p.agreement.scope && p.agreement.scope != 0,
            "stale selection scope"
        );
        let mut reply = None;
        let mut refresh_mapping = false;
        match message {
            M::Ready { scope } => {
                if !p.agreement.ready {
                    p.agreement.ready = true;
                    if !p.scheduler.locked {
                        p.restart_discovery();
                    }
                    p.round_signal_pending = false;
                    refresh_mapping = true;
                    // Both clocks start only when the other engine is ready.
                    reply = Some((M::Ready { scope }, Route::RelayTcp));
                }
            }
            M::Select {
                scope,
                revision,
                kind,
            } => {
                ensure!(id < self.identity.id, "only elected peer may nominate");
                ensure!(
                    revision > p.agreement.failed_revision
                        && revision >= p.agreement.active_revision,
                    "stale nomination"
                );
                ensure!(
                    p.agreement.active_revision == 0
                        || revision == p.agreement.active_revision
                        || p.agreement.can_accept_upgrade(Instant::now(), kind),
                    "live primary cannot be replaced"
                );
                ensure!(
                    route.key().kind == kind && route.alive(),
                    "nomination did not arrive on the proposed route"
                );
                ensure!(
                    self.config
                        .transport
                        .as_deref()
                        .is_none_or(|f| f == kind.as_str()),
                    "forced path mismatch"
                );
                if p.agreement.active_revision == revision {
                    ensure!(
                        p.scheduler.selected.as_ref() == Some(&route.key()),
                        "same revision changed its route"
                    );
                }
                if let Some(existing) = p
                    .agreement
                    .proposal
                    .as_ref()
                    .filter(|s| s.revision == revision)
                {
                    ensure!(
                        existing.path == route.key(),
                        "nomination revision reused for another route"
                    );
                }
                if p.agreement
                    .proposal
                    .as_ref()
                    .is_some_and(|s| s.revision > revision)
                {
                    return Ok(());
                }
                let path = route.key();
                p.scheduler
                    .metrics
                    .entry(path.clone())
                    .or_default()
                    .confirm(now);
                p.agreement.proposal = Some(selection::Proposal {
                    revision,
                    path,
                    accepted: true,
                    created: Instant::now(),
                    sent: None,
                });
                reply = Some((M::Accept { scope, revision }, route));
            }
            M::Accept { scope, revision } => {
                ensure!(self.identity.id < id, "unexpected selection accept");
                let proposal = p
                    .agreement
                    .proposal
                    .as_mut()
                    .context("no nomination pending")?;
                ensure!(
                    revision == proposal.revision && route.key() == proposal.path,
                    "nomination accept path mismatch"
                );
                proposal.accepted = true;
                proposal.sent = Some(Instant::now());
                p.scheduler
                    .metrics
                    .entry(proposal.path.clone())
                    .or_default()
                    .confirm(now);
                reply = Some((M::Commit { scope, revision }, Route::RelayTcp));
            }
            M::Commit { scope, revision } => {
                ensure!(
                    id < self.identity.id && revision > p.agreement.failed_revision,
                    "stale/invalid commit"
                );
                if p.agreement.active_revision != revision {
                    let proposal = p
                        .agreement
                        .proposal
                        .as_ref()
                        .context("commit without nomination")?;
                    ensure!(proposal.revision == revision, "commit revision mismatch");
                    let path = proposal.path.clone();
                    ensure!(
                        p.agreement.active_revision == 0
                            || p.agreement.can_accept_upgrade(Instant::now(), path.kind),
                        "cannot replace live primary"
                    );
                    ensure!(
                        p.routes.get(&path).is_some_and(Route::alive),
                        "proposed route closed"
                    );
                    let kind = path.kind;
                    p.scheduler.pin(path, now);
                    p.scheduler.metrics.retain(|k, _| {
                        k.kind.is_direct()
                            || k.kind == PathKind::PeerRelay
                            || p.scheduler.selected.as_ref() == Some(k)
                    });
                    p.agreement.commit_with_kind(revision, Some(kind));
                    if kind.is_direct() {
                        p.discovery_done = true;
                        Self::trim_punch_sockets_after_direct(p);
                    }
                }
                reply = Some((M::Committed { scope, revision }, Route::RelayTcp));
            }
            M::Committed { revision, .. } => {
                ensure!(
                    self.identity.id < id && revision > p.agreement.failed_revision,
                    "invalid commit acknowledgement"
                );
                if p.agreement.active_revision != revision {
                    let proposal = p
                        .agreement
                        .proposal
                        .as_ref()
                        .context("no selection commit pending")?;
                    ensure!(
                        proposal.accepted && proposal.revision == revision,
                        "commit ack mismatch"
                    );
                    let path = proposal.path.clone();
                    let kind = path.kind;
                    p.scheduler.pin(path, now);
                    p.scheduler.metrics.retain(|k, _| {
                        k.kind.is_direct()
                            || k.kind == PathKind::PeerRelay
                            || p.scheduler.selected.as_ref() == Some(k)
                    });
                    p.agreement.commit_with_kind(revision, Some(kind));
                    if kind.is_direct() {
                        p.discovery_done = true;
                        Self::trim_punch_sockets_after_direct(p);
                    }
                }
            }
            M::Failed { scope, revision } => {
                ensure!(
                    revision > 0
                        && revision
                            <= p.agreement
                                .next_revision
                                .max(p.agreement.active_revision)
                                .max(
                                    p.agreement
                                        .proposal
                                        .as_ref()
                                        .map(|s| s.revision)
                                        .unwrap_or(0)
                                ),
                    "invalid failure revision"
                );
                if revision == p.agreement.active_revision
                    || p.agreement
                        .proposal
                        .as_ref()
                        .is_some_and(|s| s.revision == revision)
                {
                    self.invalidate_primary(id);
                    let p = self.peers.get_mut(&id).unwrap();
                    p.agreement.failed_revision = p.agreement.failed_revision.max(revision);
                    reply = Some((M::Failed { scope, revision }, Route::RelayTcp));
                }
            }
        }
        if let Some(sel) = self.peers.get(&id).and_then(|p| p.scheduler.selected.clone()) {
            self.probes.retain(|(pid, _), (pk, _, keepalive)| {
                *pid != id
                    || *keepalive
                    || pk.kind.is_direct()
                    || pk.kind == PathKind::PeerRelay
                    || *pk == sel
            });
        }
        if let Some((message, route)) = reply {
            let mut tx_diag = serde_json::to_value(&message)?;
            tx_diag["scope"] = message.scope().to_string().into();
            self.trace("selection_tx", serde_json::json!({"peer":id.to_string(),"transport":route.key().kind.as_str(),"message":tx_diag}));
            self.send_payload(id, &message.encode()?, Some(route))
                .await?;
        }
        if refresh_mapping {
            self.launch_stun();
        }
        Ok(())
    }
    async fn selection_tick(&mut self, id: NodeId) -> Result<()> {
        use selection::Message as M;
        let now = self.now_ms();
        if self.peers[&id].agreement.active_revision != 0 && !self.primary_healthy(id) {
            self.invalidate_primary(id);
        }
        if self.peers[&id].agreement.active_revision == 0
            && self.peers[&id]
                .agreement
                .proposal
                .as_ref()
                .is_some_and(|s| s.created.elapsed() > Duration::from_secs(6))
        {
            self.invalidate_primary(id);
        }
        let p = self.peers.get_mut(&id).unwrap();
        let scope = p.agreement.scope;
        if !p.agreement.ready {
            if p.agreement
                .ready_sent
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
            {
                p.agreement.ready_sent = Some(Instant::now());
                self.send_payload(id, &M::Ready { scope }.encode()?, Some(Route::RelayTcp))
                    .await?;
            }
            return Ok(());
        }
        if p.agreement.has_direct_primary() {
            return Ok(());
        }
        if p.agreement.active_revision == 0
            && p.agreement.failed_revision > 0
            && p.agreement
                .failure_sent
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
        {
            let revision = p.agreement.failed_revision;
            p.agreement.failure_sent = Some(Instant::now());
            self.send_payload(
                id,
                &M::Failed { scope, revision }.encode()?,
                Some(Route::RelayTcp),
            )
            .await?;
        }
        if self.identity.id > id {
            return Ok(());
        }
        let p = self.peers.get_mut(&id).unwrap();
        if p.agreement
            .proposal
            .as_ref()
            .is_some_and(|s| !s.accepted && s.created.elapsed() > Duration::from_secs(3))
        {
            let failed = p.agreement.proposal.take().unwrap();
            p.scheduler.metrics.entry(failed.path).or_default().failures = 3;
        }
        if p.agreement.proposal.is_none() {
            let best = p
                .scheduler
                .metrics
                .iter()
                .filter(|(k, m)| {
                    m.healthy(now)
                        && self
                            .config
                            .transport
                            .as_deref()
                            .is_none_or(|f| f == k.kind.as_str())
                        && p.routes.get(*k).is_some_and(Route::alive)
                })
                .min_by(|(ka, a), (kb, b)| {
                    selection::route_tier(kb.kind)
                        .cmp(&selection::route_tier(ka.kind))
                        .then(a.score(ka.kind).total_cmp(&b.score(kb.kind)))
                })
                .map(|(k, _)| k.clone());
            // Give all ordinary candidates a short initial opportunity. Relay is
            // committed only after the finite discovery window has completed;
            // once on Relay/PeerRelay, higher-tier direct routes may upgrade cleanly
            // after the anti-flap hold window with a fresh post-commit probe.
            if let Some(path) = best {
                let can_select = if p.agreement.active_revision == 0 {
                    p.agreement.failed_revision > 0
                        || self.config.transport.is_some()
                        || p.discovery_done
                        || (path.kind.is_direct()
                            && p.discovered.elapsed() >= Duration::from_secs(3))
                        || (path.kind == PathKind::PeerRelay
                            && p.discovered.elapsed() >= Duration::from_secs(8))
                } else {
                    let committed_ms = p
                        .agreement
                        .committed_at
                        .map(|t| now.saturating_sub(t.elapsed().as_millis() as u64))
                        .unwrap_or(0);
                    let fresh_probe = p
                        .scheduler
                        .metrics
                        .get(&path)
                        .is_some_and(|m| m.samples > 0 && m.last_ok > committed_ms);
                    fresh_probe && p.agreement.can_nominate_upgrade(Instant::now(), path.kind)
                };
                if can_select {
                    p.agreement.next_revision += 1;
                    p.agreement.proposal = Some(selection::Proposal {
                        revision: p.agreement.next_revision,
                        path,
                        accepted: false,
                        created: Instant::now(),
                        sent: None,
                    });
                }
            }
        }
        let p = self.peers.get_mut(&id).unwrap();
        let outgoing = if let Some(s) = p.agreement.proposal.as_mut().filter(|s| {
            s.sent
                .is_none_or(|t| t.elapsed() >= Duration::from_millis(500))
        }) {
            s.sent = Some(Instant::now());
            if s.accepted {
                Some((
                    M::Commit {
                        scope,
                        revision: s.revision,
                    },
                    Route::RelayTcp,
                ))
            } else {
                p.routes.get(&s.path).cloned().map(|route| {
                    (
                        M::Select {
                            scope,
                            revision: s.revision,
                            kind: s.path.kind,
                        },
                        route,
                    )
                })
            }
        } else {
            None
        };
        if let Some((message, route)) = outgoing {
            let mut tx_diag = serde_json::to_value(&message)?;
            tx_diag["scope"] = message.scope().to_string().into();
            self.trace("selection_tx", serde_json::json!({"peer":id.to_string(),"transport":route.key().kind.as_str(),"message":tx_diag}));
            let _ = self.send_payload(id, &message.encode()?, Some(route)).await;
        }
        Ok(())
    }
    async fn on_tick(&mut self) -> Result<()> {
        self.tick += 1;
        if self
            .export_pending
            .as_ref()
            .is_some_and(|(_, _, answer)| answer.is_closed())
        {
            self.export_pending = None;
            self.export_next = None;
        }
        if self.last_control.elapsed() > Duration::from_secs(35) {
            bail!("中继心跳超时");
        }
        if self.tick % 125 == 1 {
            self.control(Control::Heartbeat)?;
        }
        let needs_relay_udp = self.config.transport.as_deref() == Some("relay_udp")
            || self.peers.values().any(|p| {
                (!p.discovery_done && p.scheduler.selected.is_none())
                    || p.scheduler
                        .selected
                        .as_ref()
                        .is_some_and(|k| k.kind == PathKind::RelayUdp)
            });
        if let Some(address) = self.relay_udp {
            let due = self.tick == 1
                || (needs_relay_udp
                    && self
                        .last_relay_register
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(10)));
            if due {
                self.last_relay_register = Some(Instant::now());
                let packet = crypto::relay_wrap(
                    crypto::RELAY_REGISTER,
                    self.identity.id,
                    self.relay_seq,
                    &self.token,
                    &[0u8; 64],
                );
                self.relay_seq += 1;
                let _ = self
                    .udp
                    .send_to(&packet, transport::socket_addr_for(&self.udp, address))
                    .await;
            }
        }
        if self.tick % 50 == 0 {
            if let Some(nat) = &self.exit_nat {
                nat.cleanup_idle();
            }
            self.mac_table
                .retain(|_, (_, t)| t.elapsed() < Duration::from_secs(300));
        }
        if self.tick % 5 == 0 {
            let _ = self.upload_debug();
        }
        if let Some((request, cursor)) = self.export_next.take() {
            self.control(Control::DebugExport { request, cursor })?;
        }
        if self
            .export_after
            .as_ref()
            .is_some_and(|(time, _)| Instant::now() >= *time)
        {
            let (_, answer) = self.export_after.take().unwrap();
            let request = rand::random::<u32>() as u64;
            let _ = self.upload_debug();
            self.export_pending = Some((request, Vec::new(), answer));
            self.control(Control::DebugExport { request, cursor: 0 })?;
        }
        // Discover mappings once per session/changed network. Idle clients do
        // not keep rescoring every alternate transport in the background.
        if self.tick == 1 {
            self.launch_stun();
            self.launch_nat_detection();
            self.launch_tcp_stun();
        }
        if self.tick % 10 == 0 {
            self.refresh_peer_relays()?;
        }
        if self.tick % 25 == 0 {
            let mut current = local_ips(self.config);
            current.sort();
            let mut previous = self.local_addresses.clone();
            previous.sort();
            if current != previous {
                self.local_addresses = current.clone();
                let udp_port = self.udp.local_addr()?.port();
                let tcp_port = self.advert.tcp.first().map(|a| a.port()).unwrap_or(0);
                self.advert.udp = current
                    .iter()
                    .map(|ip| SocketAddr::new(*ip, udp_port))
                    .collect();
                self.advert.quic = self.advert.udp.clone();
                self.advert.tcp = current
                    .iter()
                    .filter(|_| tcp_port > 0)
                    .map(|ip| SocketAddr::new(*ip, tcp_port))
                    .collect();
                self.observed.clear();
                self.publish()?;
                for peer in self.peers.values_mut() {
                    peer.restart_discovery();
                }
                self.launch_stun();
                self.launch_nat_detection();
            }
        }
        self.fragments
            .retain(|_, f| f.created.elapsed() < Duration::from_secs(2));
        let mut lost = Vec::new();
        self.probes.retain(|(id, _), (path, sent, keepalive)| {
            if sent.elapsed() > Duration::from_secs(if *keepalive { 3 } else { 2 }) {
                lost.push((*id, path.clone()));
                false
            } else {
                true
            }
        });
        for (id, path) in lost {
            let record_failure = self.peers.get(&id).is_some_and(|p| {
                let standby_server_relay = p.scheduler.selected.is_some()
                    && path.kind.is_relay()
                    && path.kind != PathKind::PeerRelay
                    && p.scheduler.selected.as_ref() != Some(&path);
                !standby_server_relay
                    && (p.routes.contains_key(&path) || p.scheduler.metrics.contains_key(&path))
            });
            if record_failure {
                let should_trace = self
                    .peers
                    .get(&id)
                    .is_some_and(|p| p.discovery_probes_timeout < 12);
                if should_trace {
                    self.trace("probe_timeout",serde_json::json!({"peer":id.to_string(),"transport":path.kind.as_str(),"endpoint":path.endpoint,"local_port":path.local_port}));
                }
                if let Some(p) = self.peers.get_mut(&id) {
                    p.discovery_probes_timeout += 1;
                    p.scheduler.metrics.entry(path).or_default().failure();
                }
            }
        }
        let has_global_v6 = self
            .local_env
            .local_ips
            .iter()
            .any(|ip| ip.is_ipv6() && discovery::public_ip(*ip));
        let mut proxy_traces: Vec<(NodeId, SocketAddr)> = Vec::new();
        for (&pid, peer) in &mut self.peers {
            let mut dead_unverified_tcp = Vec::new();
            for (key, route) in &peer.routes {
                if !route.alive() {
                    let unverified_tcp = key.kind == PathKind::Tcp
                        && peer
                            .scheduler
                            .metrics
                            .get(key)
                            .is_none_or(|m| m.samples == 0);
                    if unverified_tcp {
                        dead_unverified_tcp.push(key.clone());
                    } else if let Some(m) = peer.scheduler.metrics.get_mut(key) {
                        m.failures = 3;
                    }
                }
            }
            for key in dead_unverified_tcp {
                peer.routes.remove(&key);
                peer.scheduler.metrics.remove(&key);
                if let Ok(addr) = key.endpoint.parse::<SocketAddr>() {
                    let entry = peer
                        .dead_tcp_targets
                        .entry(addr)
                        .or_insert((0, Instant::now()));
                    entry.0 = entry.0.saturating_add(1);
                    if entry.0 >= 2 {
                        entry.1 = Instant::now() + Duration::from_secs(120);
                        if entry.0 == 2 {
                            proxy_traces.push((pid, addr));
                        }
                    }
                }
            }
            peer.dead_tcp_targets
                .retain(|_, (_, until)| *until > Instant::now() || until.elapsed() < Duration::from_secs(30));
        }
        for (pid, addr) in proxy_traces {
            self.trace(
                "tcp_transparent_proxy_suppressed",
                serde_json::json!({
                    "peer": pid.to_string(),
                    "endpoint": addr.to_string(),
                    "backoff_secs": 120,
                }),
            );
        }
        let mut ids: Vec<_> = self.peers.keys().copied().collect();
        ids.sort();
        if !ids.is_empty() {
            let offset = self.tick as usize % ids.len();
            ids.rotate_left(offset);
        }
        let fair_share = (64 / self.peers.len().max(1)).clamp(1, 12);
        let mut probe_budget = 256usize;
        let mut punch_budget = 256usize;
        for id in ids {
            let peer = self.peers.get_mut(&id).unwrap();
            if peer
                .previous
                .as_ref()
                .is_some_and(|(_, t)| t.elapsed() > Duration::from_secs(30))
            {
                peer.previous = None;
            }
            if self.identity.id < id {
                let needs = peer.session.as_ref().is_none_or(Session::needs_rekey);
                if peer
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.created.elapsed() > Duration::from_secs(8))
                {
                    peer.pending = None;
                }
                if needs
                    && peer.pending.is_none()
                    && peer.last_handshake.elapsed() > Duration::from_secs(2)
                {
                    let (state, packet) =
                        PendingHandshake::initiate(self.identity, &peer.public, self.key)?;
                    peer.last_handshake = Instant::now();
                    peer.pending = Some(Pending {
                        state,
                        packet,
                        sent: Instant::now()
                            .checked_sub(Duration::from_secs(10))
                            .unwrap_or_else(Instant::now),
                        created: Instant::now(),
                    });
                }
                if let Some(p) = &mut peer.pending {
                    if p.sent.elapsed() > Duration::from_millis(700) {
                        p.sent = Instant::now();
                        let packet = p.packet.clone();
                        self.transmit(&Route::RelayTcp, packet).await?;
                    }
                }
            }
            let now = self.now_ms();
            let peer = self.peers.get_mut(&id).unwrap();
            if peer.session.is_none() {
                continue;
            }
            self.selection_tick(id).await?;
            let peer = self.peers.get_mut(&id).unwrap();
            if !peer.agreement.ready {
                continue;
            }
            let discovering = !peer.discovery_done && Instant::now() < peer.discovery_until;
            if !discovering && !peer.discovery_done {
                peer.discovery_done = true;
                let detail = serde_json::json!({"peer":id.to_string(),"probes_sent":peer.discovery_probes_sent,"array_attempts":peer.punch.as_ref().map(|p|p.attempts).unwrap_or(0),"array_sockets":peer.punch.as_ref().map(|p|p.sockets.len()).unwrap_or(0),"remote_plan_received":peer.remote_plan.is_some()});
                self.log.lock().unwrap().record("discovery_complete", detail);
                self.probes
                    .retain(|(source, _), (_, _, keepalive)| *source != id || *keepalive);
                peer.scheduler
                    .metrics
                    .retain(|key, _| peer.routes.contains_key(key));
                if peer.agreement.has_direct_primary()
                    && !peer.routes.keys().any(|key| key.local_port != 0)
                {
                    peer.punch = None;
                }
            }
            // Exchange NAT behavioral profiles over the E2E Noise channel.
            if peer.profile_sent_rev != self.profile_revision
                && peer.last_profile_sent.elapsed() >= Duration::from_secs(4)
            {
                peer.profile_sent_rev = self.profile_revision;
                peer.last_profile_sent = Instant::now();
                self.trace(
                    "nat_profile_tx",
                    serde_json::json!({
                        "peer": id.to_string(),
                        "revision": self.profile_revision,
                        "profile": self.local_profile,
                    }),
                );
                let mut msg = vec![NAT_PROFILE_MSG];
                msg.extend_from_slice(&serde_json::to_vec(&self.local_profile)?);
                let _ = self.send_payload(id, &msg, Some(Route::RelayTcp)).await;
            }
            let peer = self.peers.get_mut(&id).unwrap();
            // Keep alive direct/P2P paths and ONLY the actively selected relay path
            // (never simultaneously keep alive standby TCP/UDP/QUIC relays).
            if peer.last_keepalive.elapsed() >= Duration::from_secs(discovery::KEEPALIVE_SECONDS) {
                peer.last_keepalive = Instant::now();
                let selected_key = peer.scheduler.selected.clone();
                let routes: Vec<_> = peer
                    .routes
                    .iter()
                    .filter(|(k, r)| {
                        let eligible_kind = k.kind.is_direct()
                            || k.kind == PathKind::PeerRelay
                            || (k.kind != PathKind::RelayTcp && selected_key.as_ref() == Some(*k));
                        eligible_kind
                            && r.alive()
                            && peer
                                .scheduler
                                .metrics
                                .get(*k)
                                .is_some_and(|m| m.healthy(now))
                    })
                    .map(|(_, r)| r.clone())
                    .collect();
                for route in routes {
                    let path = route.key();
                    if self
                        .probes
                        .iter()
                        .any(|((p, _), (k, _, _))| *p == id && *k == path)
                    {
                        continue;
                    }
                    let nonce = rand::random::<u64>();
                    let mut payload = vec![frame::PING];
                    payload.extend_from_slice(&nonce.to_be_bytes());
                    if self.send_payload(id, &payload, Some(route)).await.is_ok() {
                        self.probes
                            .insert((id, nonce), (path, Instant::now(), true));
                        self.peers.get_mut(&id).unwrap().keepalives_sent += 1;
                    }
                }
            }
            let peer = self.peers.get_mut(&id).unwrap();
            let bg_escalating = !discovering
                && peer.needs_direct_upgrade(self.config.transport.as_deref());
            if !discovering && !bg_escalating {
                continue;
            }
            // Escalate when ordinary discovery has not yet established a healthy 1-hop direct path.
            let has_direct = peer
                .scheduler
                .metrics
                .iter()
                .any(|(k, m)| k.kind.is_direct() && m.healthy(now));
            if bg_escalating && peer.last_bg_refresh.elapsed() >= Duration::from_secs(20) {
                peer.last_bg_refresh = Instant::now();
                if !has_direct {
                    self.launch_stun();
                    self.launch_tcp_stun();
                }
            }
            if !has_direct
                && self.peers[&id].discovered.elapsed() > Duration::from_secs(3)
                && !self
                    .advert
                    .udp
                    .iter()
                    .any(|a| a.is_ipv4() && discovery::public_ip(a.ip()))
            {
                if let Some(obs_ip) = self
                    .relay_observed_ip
                    .filter(|ip| ip.is_ipv4() && discovery::public_ip(*ip))
                {
                    let seed_port = self.local_profile.local_udp_port.max(1024);
                    let _ = self.add_udp_candidate(SocketAddr::new(obs_ip, seed_port));
                }
            }
            let mut fallback_ips: Vec<IpAddr> = Vec::new();
            if let Some(obs_ip) = self
                .relay_observed_ip
                .filter(|ip| ip.is_ipv4() && discovery::public_ip(*ip))
            {
                fallback_ips.push(obs_ip);
            }
            for &bip in &self.local_profile.blades {
                if bip.is_ipv4() && discovery::public_ip(bip) && !fallback_ips.contains(&bip) {
                    fallback_ips.push(bip);
                }
            }
            for a in &self.advert.udp {
                if a.is_ipv4() && discovery::public_ip(a.ip()) && !fallback_ips.contains(&a.ip()) {
                    fallback_ips.push(a.ip());
                }
            }
            let known_cone = punch::is_cone_mapping(&self.local_profile.mapping);
            let relay_stun_fallback = self
                .relay_udp
                .filter(|u| u.is_ipv4() && discovery::public_ip(u.ip()));
            let peer = self.peers.get_mut(&id).unwrap();
            if peer.punch.is_none()
                && !has_direct
                && peer.discovered.elapsed() > Duration::from_secs(3)
                && peer
                    .advert
                    .udp
                    .iter()
                    .any(|a| a.is_ipv4() && discovery::public_ip(a.ip()))
                && self.config.transport.as_deref().is_none_or(|p| p == "udp")
            {
                let mut servers: Vec<SocketAddr> = self
                    .observed
                    .keys()
                    .filter_map(|s| s.parse().ok())
                    .filter(|a: &SocketAddr| a.is_ipv4())
                    .collect();
                servers.sort();
                servers.truncate(2);
                if servers.len() < 2 {
                    if let Some(ru) = relay_stun_fallback {
                        if !servers.contains(&ru) {
                            servers.push(ru);
                        }
                    }
                }
                if !servers.is_empty() || !fallback_ips.is_empty() {
                    let generation = rand::random();
                    self.log.lock().unwrap().record("punch_started", serde_json::json!({"peer":id.to_string(),"generation":format!("{generation}"),"servers":servers,"fallback_ips":fallback_ips}));
                    let cancel = self.cancel.child_token();
                    punch::start(
                        id,
                        generation,
                        servers,
                        fallback_ips,
                        known_cone,
                        self.local_env.physical_v4.first().copied(),
                        self.event_tx.clone(),
                        self.punch_slots.clone(),
                        cancel.clone(),
                    );
                    peer.punch = Some(PunchState {
                        generation,
                        sockets: Vec::new(),
                        candidates: Vec::new(),
                        sniper_endpoint: None,
                        role: punch::PunchRole::Standard,
                        permits: Vec::new(),
                        cancel,
                        announced: false,
                        attempts: 0,
                        birthday_expanded: false,
                        feistel_cursor: 0,
                        feistel_seed: rand::random(),
                    });
                    if !peer.discovery_done {
                        peer.discovery_until = Instant::now() + Duration::from_secs(36);
                    }
                }
            }
            // Initiate coordinated public TCP traversal (ConeOpener/SymmetricDialer/Simultaneous) when UDP has not yet converged.
            let peer = self.peers.get_mut(&id).unwrap();
            let peer_has_public_tcp = peer.advert.tcp.iter().any(|a| discovery::public_ip(a.ip()))
                || peer
                    .remote_profile
                    .as_ref()
                    .is_some_and(|rp| rp.upnp_tcp.is_some() || !rp.tcp_public.is_empty());
            if self.identity.id < id
                && !has_direct
                && peer.discovered.elapsed() >= Duration::from_secs(5)
                && peer.last_tcp_punch.elapsed() >= Duration::from_secs(14)
                && self.config.transport.as_deref().is_none_or(|t| t == "tcp")
                && (peer_has_public_tcp || !self.local_profile.tcp_public.is_empty())
            {
                peer.last_tcp_punch = Instant::now();
                peer.tcp_punch_round += 1;
                let my_tcp = if !self.local_profile.tcp_public.is_empty() {
                    self.local_profile.tcp_public.clone()
                } else {
                    self.advert
                        .tcp
                        .iter()
                        .copied()
                        .filter(|a| discovery::public_ip(a.ip()))
                        .collect()
                };
                if !my_tcp.is_empty() || peer_has_public_tcp {
                    let my_stable = self.local_profile.upnp_tcp.or_else(|| {
                        (self.local_profile.tcp_mapping == "endpoint_independent")
                            .then(|| my_tcp.first().copied())
                            .flatten()
                    });
                    let round = peer.tcp_punch_round;
                    self.trace(
                        "tcp_punch_sync_tx",
                        serde_json::json!({
                            "peer": id.to_string(),
                            "round": round,
                            "stable_endpoint": my_stable,
                            "candidates": my_tcp,
                        }),
                    );
                    let sync = tcp_punch::TcpPunchSync {
                        round,
                        candidates: my_tcp,
                        stable_endpoint: my_stable,
                        role_hint: if my_stable.is_some() {
                            tcp_punch::TcpPunchRole::ConeOpener
                        } else {
                            tcp_punch::TcpPunchRole::Simultaneous
                        },
                    };
                    let mut msg = vec![TCP_PUNCH_SYNC];
                    msg.extend_from_slice(&serde_json::to_vec(&sync)?);
                    let _ = self.send_payload(id, &msg, Some(Route::RelayTcp)).await;
                }
            }
            let peer = self.peers.get_mut(&id).unwrap();
            if peer.round_signal_pending {
                peer.round_signal_pending = false;
                let mut sync = vec![DISCOVERY_SYNC];
                sync.extend_from_slice(&rand::random::<u64>().to_be_bytes());
                let _ = self.send_payload(id, &sync, Some(Route::RelayTcp)).await;
                self.launch_stun();
            }
            let peer = self.peers.get_mut(&id).unwrap();
            let plan = peer
                .punch
                .as_mut()
                .filter(|s| !s.announced && !s.candidates.is_empty())
                .map(|s| {
                    s.announced = true;
                    punch::Plan {
                        generation: s.generation,
                        candidates: s.candidates.clone(),
                        sniper_endpoint: s.sniper_endpoint,
                    }
                });
            if let Some(plan) = plan {
                let mut payload = vec![PUNCH_PLAN];
                payload.extend_from_slice(&serde_json::to_vec(&plan)?);
                let result = self.send_payload(id, &payload, Some(Route::RelayTcp)).await;
                self.trace("punch_plan_sent", serde_json::json!({"peer":id.to_string(),"generation":plan.generation.to_string(),"candidate_count":plan.candidates.len(),"sniper_endpoint":plan.sniper_endpoint,"sent":result.is_ok(),"error":result.err().map(|e|e.to_string())}));
            }
            self.punch_tick(id, &mut punch_budget).await;
            let peer = self.peers.get_mut(&id).unwrap();
            if peer.last_dial.elapsed() > Duration::from_secs(1) {
                peer.last_dial = Instant::now();
                let advert = peer.advert.clone();
                let cursor = peer.dial_cursor;
                peer.dial_cursor += 2;
                let log_fail = peer.dial_fail_logged < 8;
                if log_fail {
                    peer.dial_fail_logged += 1;
                }
                self.dial_peer(advert, cursor, log_fail);
            }
            let peer = self.peers.get_mut(&id).unwrap();
            for address in peer.advert.udp.clone() {
                if !has_global_v6 && address.is_ipv6() && discovery::public_ip(address.ip()) {
                    continue;
                }
                peer.remember_route(Route::Udp(address));
            }
            for address in peer.predicted.clone() {
                if !has_global_v6 && address.is_ipv6() && discovery::public_ip(address.ip()) {
                    continue;
                }
                peer.remember_route(Route::Udp(address));
            }
            let mut routes = peer
                .routes
                .values()
                .filter(|r| r.alive())
                .cloned()
                .collect::<Vec<_>>();
            routes.sort_by_key(|r| {
                let k = r.key();
                (
                    if k.kind.is_relay() {
                        2
                    } else if k
                        .endpoint
                        .parse::<SocketAddr>()
                        .is_ok_and(|a| discovery::public_ip(a.ip()))
                    {
                        0
                    } else {
                        1
                    },
                    k,
                )
            });
            routes.retain(|r| {
                self.config
                    .transport
                    .as_ref()
                    .is_none_or(|forced| r.key().kind.as_str() == forced)
            });
            routes.retain(|route| match route {
                Route::Udp(address) if peer.predicted.contains(address) => {
                    peer.prediction_sent.get(address).copied().unwrap_or(0) < 2
                        || peer
                            .scheduler
                            .metrics
                            .get(&route.key())
                            .is_some_and(|m| m.samples > 0)
                }
                _ => true,
            });
            if bg_escalating || peer.scheduler.selected.is_some() {
                let sel = peer.scheduler.selected.clone();
                routes.retain(|r| {
                    let k = r.key();
                    k.kind.is_direct()
                        || k.kind == PathKind::PeerRelay
                        || (!bg_escalating && sel.as_ref() == Some(&k))
                });
            }
            let max_routes = if bg_escalating { 4 } else { fair_share };
            if !routes.is_empty() {
                let offset = peer.probe_cursor % routes.len();
                routes.rotate_left(offset);
                peer.probe_cursor += max_routes;
            }
            let chosen = peer.scheduler.selected.clone();
            let selected_route = chosen
                .as_ref()
                .and_then(|key| peer.routes.get(key))
                .cloned();
            routes.retain(|r| Some(r.key()) != chosen);
            routes.truncate(max_routes);
            if !bg_escalating {
                if let Some(route) = selected_route {
                    routes.insert(0, route);
                }
            }
            {
                for route in routes {
                    if probe_budget == 0 {
                        break;
                    }
                    if self
                        .probes
                        .iter()
                        .any(|((peer, _), (path, _, _))| *peer == id && *path == route.key())
                    {
                        continue;
                    }
                    probe_budget -= 1;
                    let nonce = rand::random::<u64>();
                    let mut ping = vec![frame::PING];
                    ping.extend_from_slice(&nonce.to_be_bytes());
                    let path = route.key();
                    if let Route::Udp(address) = &route {
                        let peer = self.peers.get_mut(&id).unwrap();
                        if peer.predicted.contains(address) {
                            *peer.prediction_sent.entry(*address).or_default() += 1;
                        }
                    }
                    if self.send_payload(id, &ping, Some(route)).await.is_ok() {
                        let should_trace = self
                            .peers
                            .get(&id)
                            .is_some_and(|p| p.discovery_probes_sent < 12);
                        if should_trace {
                            self.trace("probe_sent",serde_json::json!({"peer":id.to_string(),"transport":path.kind.as_str(),"endpoint":path.endpoint,"local_port":path.local_port}));
                        }
                        self.probes
                            .insert((id, nonce), (path, Instant::now(), false));
                        self.peers.get_mut(&id).unwrap().discovery_probes_sent += 1;
                    }
                }
            }
        }
        if self.tick % 5 == 0 {
            self.snapshot();
        }
        Ok(())
    }
    fn dial_peer(&self, advert: PeerAdvert, cursor: usize, log_failures: bool) {
        let has_global_v6 = self
            .local_env
            .local_ips
            .iter()
            .any(|ip| ip.is_ipv6() && discovery::public_ip(*ip));
        let mut quic: Vec<SocketAddr> = discovery::ordered_candidates(&advert.quic)
            .into_iter()
            .filter(|a| has_global_v6 || !a.is_ipv6() || !discovery::public_ip(a.ip()))
            .collect();
        if !quic.is_empty() {
            let offset = cursor % quic.len();
            quic.rotate_left(offset);
        }
        for address in quic.iter().take(2) {
            let key = PathKey::new(PathKind::Quic, address);
            if self.peers[&advert.id].routes.iter().any(|(k, r)| {
                k.kind == key.kind
                    && k.endpoint == key.endpoint
                    && matches!(r,Route::Quic(c)if c.close_reason().is_none())
            }) {
                continue;
            }
            let Ok(slot) = self.dial_slots.clone().try_acquire_owned() else {
                break;
            };
            let address = *address;
            let endpoint = self.quic.clone();
            let fingerprint = advert.quic_fingerprint.clone();
            let events = self.event_tx.clone();
            let cancel = self.cancel.clone();
            let peer = advert.id;
            tokio::spawn(async move {
                let _slot = slot;
                tokio::select! {_=cancel.cancelled()=>{},result=transport::connect_quic(&endpoint,address,&fingerprint)=>match result {Ok(connection)=>{let route=Route::Quic(connection.clone());let _=events.send(NetworkEvent::RouteReady{peer,route}).await;transport::spawn_quic_reader(connection,false,events,cancel.clone());},Err(error)=>if log_failures {let _=events.send(NetworkEvent::Diagnostic{kind:"quic_dial_failed".into(),detail:serde_json::json!({"peer":peer.to_string(),"endpoint":address.to_string(),"error":error.to_string()})}).await;}}}
            });
        }
        let now_inst = Instant::now();
        let peer_ref = &self.peers[&advert.id];
        let mut tcp: Vec<SocketAddr> = discovery::ordered_candidates(&advert.tcp)
            .into_iter()
            .filter(|a| has_global_v6 || !a.is_ipv6() || !discovery::public_ip(a.ip()))
            .filter(|a| {
                peer_ref
                    .dead_tcp_targets
                    .get(a)
                    .is_none_or(|(strikes, until)| *strikes < 2 || *until <= now_inst)
            })
            .collect();
        if !tcp.is_empty() {
            let offset = cursor % tcp.len();
            tcp.rotate_left(offset);
        }
        for address in tcp.iter().take(2) {
            let key = PathKey::new(PathKind::Tcp, address);
            if self.peers[&advert.id].routes.iter().any(|(k, r)| {
                k.kind == key.kind
                    && k.endpoint == key.endpoint
                    && matches!(r,Route::Tcp{sender,..}if !sender.is_closed())
            }) {
                continue;
            }
            let Ok(slot) = self.dial_slots.clone().try_acquire_owned() else {
                break;
            };
            let address = *address;
            let events = self.event_tx.clone();
            let cancel = self.cancel.clone();
            let peer = advert.id;
            tokio::spawn(async move {
                let _slot = slot;
                tokio::select! {_=cancel.cancelled()=>{},result=tokio::time::timeout(Duration::from_secs(3),TcpStream::connect(address))=>match result {Ok(Ok(stream))=>{if let Ok(route)=transport::spawn_tcp(stream,events.clone(),cancel.clone()){let _=events.send(NetworkEvent::RouteReady{peer,route}).await;}},other=>if log_failures {let _=events.send(NetworkEvent::Diagnostic{kind:"tcp_dial_failed".into(),detail:serde_json::json!({"peer":peer.to_string(),"endpoint":address.to_string(),"error":format!("{other:?}")})}).await;}}}
            });
        }
    }
    fn refresh_peer_relays(&mut self) -> Result<()> {
        let mut my_direct: Vec<NodeId> = self
            .peers
            .keys()
            .copied()
            .filter(|id| self.direct_route_for(*id).is_some())
            .collect();
        my_direct.sort();
        let allow_publish = {
            #[cfg(test)]
            {
                !self.candidate_override
            }
            #[cfg(not(test))]
            {
                true
            }
        };
        if allow_publish && my_direct != self.advert.direct_peers {
            self.advert.direct_peers = my_direct.clone();
            self.local_profile.direct_neighbors = my_direct.clone();
            let _ = self.publish();
        }
        let hubs: Vec<(NodeId, Vec<NodeId>)> = self
            .peers
            .iter()
            .filter(|(id, _)| my_direct.contains(id))
            .map(|(id, p)| (*id, p.advert.direct_peers.clone()))
            .collect();
        let valid_pairs: HashSet<(NodeId, NodeId)> = hubs
            .iter()
            .flat_map(|(via, list)| list.iter().map(move |dst| (*dst, *via)))
            .collect();
        for (via, neighbors) in hubs {
            for dst in neighbors {
                if dst != self.identity.id && dst != via {
                    if let Some(target_peer) = self.peers.get_mut(&dst) {
                        target_peer.remember_route(Route::PeerRelay(via));
                    }
                }
            }
        }
        let peer_ids: Vec<NodeId> = self.peers.keys().copied().collect();
        for pid in peer_ids {
            if let Some(p) = self.peers.get_mut(&pid) {
                let stale: Vec<PathKey> = p
                    .routes
                    .iter()
                    .filter_map(|(k, r)| match r {
                        Route::PeerRelay(via) if !valid_pairs.contains(&(pid, *via)) => {
                            Some(k.clone())
                        }
                        _ => None,
                    })
                    .collect();
                for k in stale {
                    if let Some(m) = p.scheduler.metrics.get_mut(&k) {
                        m.failures = 3;
                    }
                    if p.scheduler.selected.as_ref() != Some(&k) {
                        p.routes.remove(&k);
                    }
                }
            }
        }
        Ok(())
    }
    fn launch_tcp_stun(&self) {
        #[cfg(test)]
        if self.config.allow_loopback_candidates {
            return;
        }
        let local_v4 = self.local_env.physical_v4.first().copied();
        let local_v6 = self.local_env.local_ips.iter().find_map(|ip| match ip {
            IpAddr::V6(v6) => Some(*v6),
            _ => None,
        });
        tcp_punch::spawn_tcp_stun(
            local_v4,
            local_v6,
            self.tcp_port_local,
            self.relay_http_whoami.clone(),
            self.event_tx.clone(),
            self.cancel.clone(),
        );
    }
    fn launch_stun(&mut self) {
        if self.last_stun.elapsed() < Duration::from_secs(8) {
            return;
        }
        self.last_stun = Instant::now();
        self.stun_pending.lock().unwrap().clear();
        let physical_v4 = self.local_env.physical_v4.first().copied();
        let secondary = self.secondary_udp.clone();
        for hostname in discovery::STUN_SERVERS {
            let udp = self.udp.clone();
            let pending = self.stun_pending.clone();
            let cancel = self.cancel.clone();
            let events = self.event_tx.clone();
            let secondary = secondary.clone();
            tokio::spawn(async move {
                let task = async {
                    let addresses = net_env::resolve_clean(hostname, physical_v4).await;
                    if !addresses.is_empty() {
                        let mut resolved = Vec::new();
                        for address in addresses {
                            if !discovery::public_ip(address.ip()) {
                                continue;
                            }
                            if resolved
                                .iter()
                                .any(|a: &SocketAddr| a.is_ipv4() == address.is_ipv4())
                            {
                                continue;
                            }
                            resolved.push(address);
                        }
                        let _=events.send(NetworkEvent::Diagnostic{kind:"stun_targets".into(),detail:serde_json::json!({"hostname":hostname,"addresses":resolved})}).await;
                        for address in resolved {
                            if address.is_ipv4() {
                                for sec_sock in &secondary {
                                    if let Some((ep, _)) =
                                        nat::binding(sec_sock, address, address, None).await
                                    {
                                        let _ = events
                                            .send(NetworkEvent::Stun {
                                                server: address,
                                                endpoint: ep,
                                            })
                                            .await;
                                    }
                                }
                            }
                            let (id, request) = stun::binding_request();
                            pending.lock().unwrap().insert(id, address);
                            // Retry the SAME transaction on the SAME punch socket.
                            // Responses can be lost without changing the NAT type.
                            for delay in [250, 500, 1000, 1500] {
                                if pending.lock().unwrap().get(&id) != Some(&address) {
                                    break;
                                }
                                let _ = udp
                                    .send_to(&request, transport::socket_addr_for(&udp, address))
                                    .await;
                                tokio::time::sleep(Duration::from_millis(delay)).await;
                            }
                            let unanswered = pending.lock().unwrap().remove(&id).is_some();
                            if unanswered {
                                let _ = events
                                    .send(NetworkEvent::Diagnostic {
                                        kind: "stun_timeout".into(),
                                        detail: serde_json::json!({"server":address.to_string()}),
                                    })
                                    .await;
                            }
                        }
                    } else {
                        let _ = events
                            .send(NetworkEvent::Diagnostic {
                                kind: "stun_dns_failed".into(),
                                detail: serde_json::json!({"hostname":hostname}),
                            })
                            .await;
                    }
                };
                tokio::select! {_=cancel.cancelled()=>{},_=task=>{}}
            });
        }
        if let Some(relay_srv) = self
            .relay_udp
            .filter(|a| a.is_ipv4() && discovery::public_ip(a.ip()))
        {
            let udp = self.udp.clone();
            let pending = self.stun_pending.clone();
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                let task = async {
                    let (id, request) = stun::binding_request();
                    pending.lock().unwrap().insert(id, relay_srv);
                    for delay in [250, 500, 1000] {
                        if pending.lock().unwrap().get(&id) != Some(&relay_srv) {
                            break;
                        }
                        let _ = udp
                            .send_to(&request, transport::socket_addr_for(&udp, relay_srv))
                            .await;
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    let _ = pending.lock().unwrap().remove(&id);
                };
                tokio::select! {_=cancel.cancelled()=>{},_=task=>{}}
            });
        }
    }
    fn launch_nat_detection(&self) {
        let events = self.event_tx.clone();
        let cancel = self.cancel.clone();
        let physical_v4 = self.local_env.physical_v4.first().copied();
        tokio::spawn(async move {
            tokio::select! { _=cancel.cancelled()=>{}, report=nat::detect_with_physical(physical_v4)=>{let _=events.send(NetworkEvent::NatReport(report)).await;} }
        });
    }
    async fn punch_tick(&mut self, id: NodeId, global_budget: &mut usize) {
        let now = self.now_ms();
        let legacy_fixture = {
            #[cfg(test)]
            {
                self.nat_fixture
                    .as_ref()
                    .is_some_and(|g| g.is_legacy_sequential())
            }
            #[cfg(not(test))]
            {
                false
            }
        };
        let test_fixture_any = {
            #[cfg(test)]
            {
                self.nat_fixture.is_some()
            }
            #[cfg(not(test))]
            {
                false
            }
        };
        let discovering = !self.peers[&id].discovery_done
            && Instant::now() < self.peers[&id].discovery_until;
        let local_adm = punch::is_single_port_per_host_mapping(&self.local_profile.mapping)
            && !punch::is_cone_mapping(&self.local_profile.mapping);
        let local_double_nat = self.local_profile.double_nat;
        let p = self.peers.get_mut(&id).unwrap();
        if p.scheduler
            .metrics
            .iter()
            .any(|(k, m)| k.kind.is_direct() && m.healthy(now))
        {
            return;
        }
        let Some(remote) = p.remote_plan.clone() else {
            return;
        };
        let peer_sniper = remote.sniper_endpoint;
        let mut targets =
            punch::targets_with_profile(&remote.candidates, p.remote_profile.as_ref(), 384);
        if let Some(sniper_ep) = peer_sniper {
            if let Some(pos) = targets.iter().position(|&a| a == sniper_ep) {
                targets.swap(0, pos);
            } else {
                targets.insert(0, sniper_ep);
            }
        }
        let peer_public_ips: Vec<IpAddr> = {
            let mut ips = Vec::new();
            for a in remote.candidates.iter().chain(&p.advert.udp) {
                let ok_ip = a.is_ipv4()
                    && (discovery::public_ip(a.ip())
                        || (self.config.allow_loopback_candidates && a.ip().is_loopback())
                        || test_fixture_any);
                if ok_ip && !ips.contains(&a.ip()) {
                    ips.push(a.ip());
                }
            }
            ips
        };
        let Some(state) = &mut p.punch else {
            return;
        };
        if state.sockets.is_empty() || targets.is_empty() {
            return;
        }
        let my_sniper = state.sniper_endpoint;
        let asymmetric_pair = !legacy_fixture && (my_sniper.is_some() != peer_sniper.is_some());
        let stage1_3_limit = if asymmetric_pair {
            // Fast ~1s PBA/stride check before engaging Asymmetric Cone-Sniper / Symmetric-Target!
            256usize.min(targets.len().max(64))
        } else {
            (targets.len() * state.sockets.len().min(16)).clamp(256, 2048)
        };

        let mut initial_target_warmup = false;
        if state.attempts >= stage1_3_limit
            && !legacy_fixture
            && !state.birthday_expanded
            && !peer_public_ips.is_empty()
        {
            state.birthday_expanded = true;
            if my_sniper.is_some() && peer_sniper.is_none() {
                state.role = punch::PunchRole::ConeSniper;
                self.log.lock().unwrap().record(
                    "punch_asymmetric_sniper",
                    serde_json::json!({
                        "peer": id.to_string(),
                        "sniper_endpoint": my_sniper,
                        "peer_public_ips": peer_public_ips,
                        "pps_target": punch::SNIPER_PROBES_PER_TICK * 5,
                    }),
                );
            } else if my_sniper.is_none() && peer_sniper.is_some() {
                state.role = punch::PunchRole::SymmetricTarget;
                initial_target_warmup = true;
                if !test_fixture_any {
                    let (more_socks, more_permits) = punch::expand_birthday_sockets(
                        state.sockets.len(),
                        punch::SYMMETRIC_TARGET_SOCKETS,
                        self.local_env.physical_v4.first().copied(),
                        &self.punch_slots,
                        &self.event_tx,
                        &state.cancel,
                    );
                    state.sockets.extend(more_socks);
                    state.permits.extend(more_permits);
                }
                let total_socks = state.sockets.len();
                self.log.lock().unwrap().record(
                    "punch_asymmetric_target",
                    serde_json::json!({
                        "peer": id.to_string(),
                        "sockets": total_socks,
                        "target_sniper_endpoint": peer_sniper,
                    }),
                );
            } else {
                state.role = punch::PunchRole::DualSymmetric;
                if !test_fixture_any {
                    let (more_socks, more_permits) = punch::expand_birthday_sockets(
                        state.sockets.len(),
                        punch::BIRTHDAY_SOCKETS_PER_PEER,
                        self.local_env.physical_v4.first().copied(),
                        &self.punch_slots,
                        &self.event_tx,
                        &state.cancel,
                    );
                    state.sockets.extend(more_socks);
                    state.permits.extend(more_permits);
                }
                let total_socks = state.sockets.len();
                self.log.lock().unwrap().record(
                    "punch_birthday_expanded",
                    serde_json::json!({
                        "peer": id.to_string(),
                        "sockets": total_socks,
                        "stage1_3_limit": stage1_3_limit,
                        "peer_public_ips": peer_public_ips,
                    }),
                );
            }
        }

        // `(route, low_ttl, stun_wrap, skip_dup_check)`
        let mut planned_probes: Vec<(Route, bool, bool, bool)> = Vec::new();
        if initial_target_warmup {
            // Immediately open ALL 256 CGNAT pinholes toward `peer_sniper` in one initial wave
            // (~18 KB total) so ConeSniper's very first sweep sees all 256 open pinholes!
            let target_ep = peer_sniper.unwrap_or(targets[0]);
            for sock in &state.sockets {
                planned_probes.push((
                    Route::PunchedUdp {
                        socket: sock.clone(),
                        address: target_ep,
                    },
                    false,
                    false,
                    true,
                ));
            }
            state.attempts = state.attempts.saturating_add(state.sockets.len());
            *global_budget = global_budget.saturating_sub(punch::SYMMETRIC_TARGET_PROBES_PER_TICK);
        } else {
            let desired_per_tick = match state.role {
                punch::PunchRole::ConeSniper => {
                    if discovering {
                        punch::SNIPER_PROBES_PER_TICK
                    } else {
                        punch::SNIPER_BG_PROBES_PER_TICK
                    }
                }
                punch::PunchRole::SymmetricTarget => punch::SYMMETRIC_TARGET_PROBES_PER_TICK,
                punch::PunchRole::DualSymmetric if discovering => punch::DUAL_SYM_PROBES_PER_TICK,
                _ => punch::PROBES_PER_TICK,
            };
            let count = desired_per_tick.min(*global_budget);
            for _ in 0..count {
                if legacy_fixture && state.attempts >= 4096 {
                    break;
                }
                let index = state.attempts;
                if index < stage1_3_limit || peer_public_ips.is_empty() || legacy_fixture {
                    // If we already know our fixed Cone Sniper socket (`sockets[0]`), concentrate
                    // Stage 1-3 probes onto `sockets[0]` when facing a non-Cone peer so any early
                    // hit matches the advertised `sniper_endpoint`.
                    let socket_index = if asymmetric_pair && my_sniper.is_some() {
                        0
                    } else {
                        index % state.sockets.len()
                    };
                    let target_index = if asymmetric_pair && my_sniper.is_some() {
                        index % targets.len()
                    } else {
                        (index / state.sockets.len() + socket_index * 3) % targets.len()
                    };
                    let addr = targets[target_index];
                    let low_ttl = !test_fixture_any
                        && index < state.sockets.len()
                        && discovery::public_ip(addr.ip());
                    let stun_wrap = !test_fixture_any && index >= 128 && index % 4 == 3;
                    planned_probes.push((
                        Route::PunchedUdp {
                            socket: state.sockets[socket_index].clone(),
                            address: addr,
                        },
                        low_ttl,
                        stun_wrap,
                        false,
                    ));
                } else {
                    match state.role {
                        punch::PunchRole::ConeSniper => {
                            // Concentrate 100% of probes on `sockets[0]` (`sniper_endpoint`) and sweep
                            // 100% of all 64,512 ports across EVERY CGNAT blade IP without skipping!
                            let cursor = state.feistel_cursor;
                            let ip_count = peer_public_ips.len();
                            let ip = peer_public_ips[(cursor as usize) % ip_count];
                            let port_step = cursor / (ip_count as u32);
                            let port = punch::feistel_port(port_step, state.feistel_seed);
                            let stun_wrap = !test_fixture_any && port_step % 8 == 7;
                            state.feistel_cursor = state.feistel_cursor.wrapping_add(1);
                            let full_cycle = punch::EPHEMERAL_COUNT.saturating_mul(ip_count as u32);
                            if state.feistel_cursor >= full_cycle {
                                state.feistel_cursor = 0;
                                state.feistel_seed = state.feistel_seed.wrapping_add(0x9E37_79B9);
                            }
                            planned_probes.push((
                                Route::PunchedUdp {
                                    socket: state.sockets[0].clone(),
                                    address: SocketAddr::new(ip, port),
                                },
                                false,
                                stun_wrap,
                                true,
                            ));
                        }
                        punch::PunchRole::SymmetricTarget => {
                            // Pin ALL 256 local sockets exclusively to the Cone peer's fixed `sniper_endpoint`,
                            // holding 256 live CGNAT pinholes wide open for the Cone Sniper to hit!
                            let target_ep = peer_sniper.unwrap_or(targets[0]);
                            let cursor = state.feistel_cursor as usize;
                            let sock = state.sockets[cursor % state.sockets.len()].clone();
                            let stun_wrap =
                                !test_fixture_any && (cursor / state.sockets.len()) % 4 == 3;
                            state.feistel_cursor = state.feistel_cursor.wrapping_add(1);
                            planned_probes.push((
                                Route::PunchedUdp {
                                    socket: sock,
                                    address: target_ep,
                                },
                                false,
                                stun_wrap,
                                true,
                            ));
                        }
                        _ => {
                            // Stage 4 Dual-Symmetric: 192 sockets x per-blade 64,512-port Feistel bijection.
                            // When local NAT is ADM (`address_dependent`), `sockets[0]` reuses ONE single
                            // external port per destination IP, so keeping `sockets[0]` on even steps turns
                            // predictable/windowed ADM into a 1D sniper while odd steps retain full 192-socket birthday!
                            let cursor = state.feistel_cursor;
                            let ip_count = peer_public_ips.len();
                            let ip = peer_public_ips[(cursor as usize) % ip_count];
                            let port_step = cursor / (ip_count as u32);
                            let port = punch::feistel_port(port_step, state.feistel_seed);
                            let sock_idx = if local_adm && cursor % 2 == 0 {
                                0
                            } else {
                                (cursor as usize) % state.sockets.len()
                            };
                            let sock = state.sockets[sock_idx].clone();
                            let stun_wrap = !test_fixture_any && cursor % 4 == 3;
                            state.feistel_cursor = state.feistel_cursor.wrapping_add(1);
                            let full_cycle = punch::EPHEMERAL_COUNT.saturating_mul(ip_count as u32);
                            if state.feistel_cursor >= full_cycle {
                                state.feistel_cursor = 0;
                                state.feistel_seed = state.feistel_seed.wrapping_add(0x9E37_79B9);
                            }
                            planned_probes.push((
                                Route::PunchedUdp {
                                    socket: sock,
                                    address: SocketAddr::new(ip, port),
                                },
                                false,
                                stun_wrap,
                                true,
                            ));
                        }
                    }
                }
                state.attempts = state.attempts.saturating_add(1);
                *global_budget -= 1;
            }
        }

        for (route, low_ttl, stun_wrap, skip_dup_check) in planned_probes {
            let path = route.key();
            if !skip_dup_check
                && self
                    .probes
                    .iter()
                    .any(|((peer, _), (k, _, _))| *peer == id && *k == path)
            {
                continue;
            }
            let nonce = rand::random::<u64>();
            let mut data = vec![frame::PING];
            data.extend_from_slice(&nonce.to_be_bytes());
            if !test_fixture_any
                && (low_ttl || stun_wrap)
                && let Route::PunchedUdp { socket, address } = &route
            {
                let maybe_encrypted = self
                    .peers
                    .get_mut(&id)
                    .and_then(|p| p.session.as_mut())
                    .and_then(|s| s.encrypt(&data).ok());
                if let Some(encrypted) = maybe_encrypted {
                    if low_ttl {
                        let hop_ttl = if local_double_nat { 4 } else { 3 };
                        let _ =
                            net_env::send_udp_with_ttl(socket, &encrypted, *address, hop_ttl).await;
                    }
                    let wire = if stun_wrap {
                        stun::wrap_indication(&encrypted)
                    } else {
                        encrypted
                    };
                    if socket.send_to(&wire, *address).await.is_ok() {
                        self.probes
                            .insert((id, nonce), (path, Instant::now(), false));
                        self.peers.get_mut(&id).unwrap().discovery_probes_sent += 1;
                    }
                }
                continue;
            }
            if self.send_payload(id, &data, Some(route)).await.is_ok() {
                self.probes
                    .insert((id, nonce), (path, Instant::now(), false));
                self.peers.get_mut(&id).unwrap().discovery_probes_sent += 1;
            }
        }
    }
    fn snapshot(&mut self) {
        let now = self.now_ms();
        let relay_available = self.relay_available();
        let selected_exit = self.selected_exit_peer();
        let mut peers = Vec::new();
        let mut direct = 0;
        let mut relayed = 0;
        for (&pid, p) in &mut self.peers {
            let chosen = p.data_route(now, self.config.transport.as_deref(), relay_available)
                .map(|route| route.key());
            let metrics = chosen.as_ref().and_then(|k| p.scheduler.metrics.get(k));
            let connected = chosen.is_some();
            if connected {
                if chosen.as_ref().unwrap().kind.is_relay() {
                    relayed += 1;
                } else {
                    direct += 1;
                }
            }
            let mut raw_paths: Vec<_> = p
                .scheduler
                .metrics
                .iter()
                .filter_map(|(k, m)| {
                    let active = chosen.as_ref() == Some(k);
                    let standby_server_relay = chosen.is_some()
                        && !active
                        && k.kind.is_relay()
                        && k.kind != PathKind::PeerRelay;
                    if standby_server_relay {
                        return None;
                    }
                    let healthy = m.healthy(now) || (k.kind == PathKind::RelayTcp && active);
                    if !active && !healthy {
                        return None;
                    }
                    Some(PathSnapshot {
                        transport: k.kind.as_str().into(),
                        endpoint: k.endpoint.clone(),
                        local_port: k.local_port,
                        connection_id: k.connection_id,
                        rtt_ms: (m.samples > 0).then_some(m.srtt),
                        loss_pct: m.loss * 100.0,
                        active,
                        healthy,
                    })
                })
                .collect();
            if let Some(key) = chosen.as_ref().filter(|key| !p.scheduler.metrics.contains_key(*key)) {
                raw_paths.push(PathSnapshot {
                    transport: key.kind.as_str().into(), endpoint: key.endpoint.clone(),
                    local_port: key.local_port, connection_id: key.connection_id,
                    rtt_ms: None, loss_pct: 0.0, active: true, healthy: true,
                });
            }
            raw_paths.sort_by(|a, b| {
                b.active.cmp(&a.active).then_with(|| {
                    a.rtt_ms
                        .unwrap_or(9999.0)
                        .total_cmp(&b.rtt_ms.unwrap_or(9999.0))
                })
            });
            let mut seen_transports = HashSet::new();
            let mut paths = Vec::new();
            for item in raw_paths {
                if item.active || seen_transports.insert(item.transport.clone()) {
                    seen_transports.insert(item.transport.clone());
                    paths.push(item);
                }
            }
            let is_direct_chosen = chosen.as_ref().is_some_and(|k| k.kind.is_direct());
            let has_healthy_direct = p
                .scheduler
                .metrics
                .iter()
                .any(|(k, m)| k.kind.is_direct() && m.healthy(now));
            let (negotiating, negotiation_stage, negotiation_label, negotiation_progress, connection_detail) =
                if !connected {
                    (
                        true,
                        "handshake".to_string(),
                        "正在协商".to_string(),
                        18u8,
                        "正在建立端到端加密会话…".to_string(),
                    )
                } else if is_direct_chosen && p.agreement.active_revision > 0 {
                    (
                        false,
                        "direct".to_string(),
                        String::new(),
                        100u8,
                        "已建立点对点加密直连".to_string(),
                    )
                } else if is_direct_chosen || has_healthy_direct {
                    (
                        true,
                        "confirming".to_string(),
                        "正在协商".to_string(),
                        92u8,
                        "直连已打通，正在与对端确认主线路…".to_string(),
                    )
                } else if !p.discovery_done {
                    if let Some(st) = p.punch.as_ref().filter(|s| s.birthday_expanded) {
                        match st.role {
                            punch::PunchRole::ConeSniper => (
                                true,
                                "cone_sniper".to_string(),
                                "正在协商".to_string(),
                                85u8,
                                "中继已保障通信，正在以固定端口高频扫描对端多刀片 CGNAT…".to_string(),
                            ),
                            punch::PunchRole::SymmetricTarget => (
                                true,
                                "symmetric_target".to_string(),
                                "正在协商".to_string(),
                                85u8,
                                "中继已保障通信，已展开 256 路端口阵列锁定对端锥形端口…".to_string(),
                            ),
                            _ => (
                                true,
                                "birthday_array".to_string(),
                                "正在协商".to_string(),
                                82u8,
                                "中继已保障通信，正在执行双端多套接字阵列全端口穿洞…".to_string(),
                            ),
                        }
                    } else if p.punch.is_some() || p.tcp_punch_round > 0 {
                        (
                            true,
                            "deep_punch".to_string(),
                            "正在协商".to_string(),
                            58u8,
                            "中继已保障通信，正在执行多端口预测打洞与 TCP 同步穿洞…".to_string(),
                        )
                    } else {
                        (
                            true,
                            "probing".to_string(),
                            "正在协商".to_string(),
                            34u8,
                            "中继已保障通信，正在探测 IPv6、网关自动映射与常规直连…".to_string(),
                        )
                    }
                } else {
                    (
                        false,
                        "sustained_probe".to_string(),
                        "持续探测 · 大概率无法直连".to_string(),
                        100u8,
                        if chosen.as_ref().is_some_and(|k| k.kind == PathKind::PeerRelay) {
                            "已完成全阶段打洞尝试，受网络环境限制大概率无法一跳直连；当前稳定使用 P2P 加密跳板，后台继续低频探测".to_string()
                        } else {
                            "已完成全阶段打洞尝试，受严格 NAT 或运营商策略限制大概率无法直连；当前由中继稳定承载，后台继续低频探测".to_string()
                        },
                    )
                };
            peers.push(PeerSnapshot {
                id: p.advert.id.to_string(),
                name: p.advert.name.clone(),
                device_type: p.advert.device_type.clone(),
                platform: p.advert.platform.clone(),
                version: p.advert.version.clone(),
                ip: p.advert.ip.to_string(),
                ipv6: p.advert.ipv6.map(|v| v.to_string()),
                mac: p.advert.mac.clone(),
                tap_mode: p.advert.tap_mode,
                exit_node: p.advert.exit_node,
                using_as_exit: selected_exit == Some(pid),
                connected,
                transport: chosen.as_ref().map(|k| k.kind.as_str().into()),
                endpoint: chosen.as_ref().map(|k| k.endpoint.clone()),
                rtt_ms: metrics.filter(|m| m.samples > 0).map(|m| m.srtt),
                jitter_ms: metrics.map(|m| m.jitter),
                loss_pct: metrics.map(|m| m.loss * 100.0),
                tx_bytes: p.tx_bytes,
                rx_bytes: p.rx_bytes,
                paths,
                discovery_complete: p.discovery_done,
                selection_revision: p.agreement.active_revision,
                primary_changes: p.agreement.primary_changes,
                discovery_probes_sent: p.discovery_probes_sent,
                keepalives_sent: p.keepalives_sent,
                connection_detail,
                negotiating,
                negotiation_stage,
                negotiation_label,
                negotiation_progress,
            });
        }
        peers.sort_by(|a, b| a.ip.cmp(&b.ip));
        let elapsed = self.last_rates.0.elapsed().as_secs_f64().max(0.001);
        let tx_rate = (self.tx_bytes - self.last_rates.1) as f64 / elapsed;
        let rx_rate = (self.rx_bytes - self.last_rates.2) as f64 / elapsed;
        self.last_rates = (Instant::now(), self.tx_bytes, self.rx_bytes);
        let samples: Vec<_> = self
            .observed
            .iter()
            .filter_map(|(s, a)| s.parse().ok().map(|s| (s, *a)))
            .collect();
        let observed_nat = nat::from_observations(
            &samples,
            self.udp.local_addr().map(|a| a.port()).unwrap_or(0),
        );
        let nat = if observed_nat.kind == "symmetric" || self.nat_report.kind == "unknown" {
            observed_nat
        } else {
            self.nat_report.clone()
        };
        let active_exit_str = selected_exit.and_then(|eid| {
            self.peers
                .get(&eid)
                .map(|p| format!("{} ({})", p.advert.name, p.advert.ip))
        });
        let relay_ver = self.relay_version.clone();
        let active_rel = self.active_relay_url.clone();
        let rel_list = self.relay_statuses.clone();
        let adv_exit = self.config.advertise_exit_node;
        self.status.send_modify(|s| {
            s.client_version = env!("CARGO_PKG_VERSION").into();
            s.relay_version = relay_ver;
            s.active_relay = active_rel;
            s.relays = rel_list;
            s.advertise_exit_node = adv_exit;
            s.active_exit_node = active_exit_str;
            s.peers = peers;
            s.tx_bytes = self.tx_bytes;
            s.rx_bytes = self.rx_bytes;
            s.tx_bps = tx_rate;
            s.rx_bps = rx_rate;
            s.uptime_seconds = self.started.elapsed().as_secs();
            s.direct_peers = direct;
            s.relay_peers = relayed;
            s.dropped_packets = self.dropped;
            s.key_rotations = self.peers.values().map(|p| p.key_rotations).sum();
            s.nat = nat.kind.clone();
            s.nat_label = nat.label.clone();
            s.nat_detail = nat.detail.clone();
            s.nat_filtering = nat.filtering.clone();
            s.public_udp_candidates = self.advert.udp.iter().filter(|a|discovery::public_ip(a.ip())).count();
            s.discovery_diagnostic = if s.public_udp_candidates==0 && self.started.elapsed()>=Duration::from_secs(6) {
                "未取得公网 UDP 映射：请检查网络是否允许 UDP、代理/TUN 的 UDP 转发及 STUN 可达性；当前仍可使用中继".into()
            } else if s.public_udp_candidates==0 {
                "正在发现公网 UDP 映射".into()
            } else { format!("已发现 {} 个公网 UDP 候选；连接初期选路，稳定后停止多线路测速",s.public_udp_candidates) };
            s.lease_expires_at = Some(self.lease_expires);
            if s.tun_active {
                s.message = if s.peers.is_empty() {
                    "已加入网络，等待其他设备"
                } else {
                    "线路已自动选择"
                }
                .into();
            }
        });
        if self.tick % 25 == 0 {
            let mut snapshot = self.status.borrow().clone();
            snapshot.network.clear();
            for peer in &mut snapshot.peers {
                peer.paths.retain(|p| p.healthy || p.active);
                peer.paths.truncate(12);
            }
            self.trace(
                "snapshot",
                serde_json::to_value(snapshot).unwrap_or_default(),
            );
        }
    }
}
