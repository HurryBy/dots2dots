//! Single-owner session state, bounded queues and make-before-break path switching.
mod easy_sequence;
mod rendezvous;
use crate::{
    clock_sync, device, diagnostics, discovery, exit_nat, nat, net_env, port_mapping, punch,
    punch_engine, punch_renewal,
    relay::unix_seconds,
    selection,
    shared_udp::InterfaceUdp,
    tcp_punch,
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
    punch_v2::{PUNCH_V2_CONTROL_TAG, PUNCH_V2_PROBE_TAG, PunchProbeV2, PunchV2Msg},
    replay::ReplayWindow,
    stun,
};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr},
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
const PUNCH_SYNC: u8 = 13;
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

#[derive(Clone, Copy)]
struct MainUdpMapping {
    primary: SocketAddr,
    alternate: Option<SocketAddr>,
    corroborated: bool,
}

struct RenewalSocket {
    socket: Arc<tokio::net::UdpSocket>,
    mapped: SocketAddr,
    round: u32,
    _reader: punch::SocketReader,
}

struct Renewal {
    round: u32,
    next_at: Instant,
    pending: Option<punch_renewal::Measurement>,
    sockets: Vec<RenewalSocket>,
    post_source: Option<Ipv4Addr>,
    post_servers: Vec<SocketAddr>,
    warmup_pending: bool,
    next_probe: Instant,
    cursor: usize,
}

impl Default for Renewal {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            round: 0,
            next_at: now + punch_renewal::retry_delay(0),
            pending: None,
            sockets: Vec::new(),
            post_source: None,
            post_servers: Vec::new(),
            warmup_pending: false,
            next_probe: now,
            cursor: 0,
        }
    }
}

struct PunchState {
    sequence: easy_sequence::State,
    pair: rendezvous::State,
    bound_candidates: Vec<(SocketAddr, SocketAddr)>,
    renewal: Renewal,
    generation: u64,
    sockets: Vec<Arc<tokio::net::UdpSocket>>,
    candidates: Vec<SocketAddr>,
    sniper_endpoint: Option<SocketAddr>,
    alternate_sniper_endpoint: Option<SocketAddr>,
    stun_verified: bool,
    use_main_udp_sniper: bool,
    post_candidates: Vec<SocketAddr>,
    priority_targets: Vec<SocketAddr>,
    probed_priority: HashSet<SocketAddr>,
    priority_cursor: usize,
    sniper_probes_sent: usize,
    post_warmup_sampled: bool,
    post_warmup_received: bool,
    next_resize: Instant,
    post_expansion_sampled: bool,
    pending_extra_target_from: Option<usize>,
    role: punch::PunchRole,
    readers: Vec<punch::SocketReader>,
    cancel: CancellationToken,
    announced: bool,
    plan_resend_at: Option<Instant>,
    attempts: usize,
    birthday_expanded: bool,
    feistel_cursor: u32,
    feistel_seed: u32,
    fire_at: Option<Instant>,
    stage1_synced: bool,
    target_ready_rx: bool,
    early_ready: Option<punch::SyncMessage>,
    target_wait_until: Option<Instant>,
    pending_target_warmup: bool,
    stage4_synced: bool,
}
impl PunchState {
    fn select_cone_socket(&mut self, main: Option<MainUdpMapping>, preferred_wan: Option<IpAddr>) {
        if !self.use_main_udp_sniper {
            let observed_aux = self.candidates.first().copied().filter(|_| self.stun_verified);
            self.sniper_endpoint = self.sniper_endpoint.or(observed_aux)
                .filter(|ep| preferred_wan.is_none_or(|wan| ep.ip() == wan));
        }
        if let Some(main) = main.filter(|m| {
            m.corroborated || self.sniper_endpoint.is_none() || self.use_main_udp_sniper
        }) {
            self.use_main_udp_sniper = true;
            self.sniper_endpoint = Some(main.primary);
            self.alternate_sniper_endpoint = main.alternate;
            for ep in main.alternate.into_iter().chain([main.primary]) {
                self.candidates.retain(|&c| c != ep);
                self.candidates.insert(0, ep);
            }
            self.candidates.truncate(48);
        }
    }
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
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConeFixture {
    AuxiliaryTimeout,
    ObservedAuxiliary,
    AlternateWanOnly,
    RetainedListenerOnly,
    AdditionalObserver(SocketAddr),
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
    SetTurboMode(bool),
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
    SecondaryOnlyForTest(SocketAddr, Ipv4Addr, oneshot::Sender<SocketAddr>),
    #[cfg(test)]
    ChangeGatewayForTest(oneshot::Sender<()>),
    #[cfg(test)]
    BlockKind(PathKind, bool),
    #[cfg(test)]
    CandidatesChanged(oneshot::Sender<()>),
    #[cfg(test)]
    PunchFixture {
        gateway: Arc<crate::nat_fixture::Gateway>,
        start: bool,
        suppress_initial_sniper: bool,
        answer: oneshot::Sender<()>,
    },
    #[cfg(test)]
    SimulateLateNatMapping {
        mapping: String,
        answer: oneshot::Sender<()>,
    },
    #[cfg(test)]
    SimulateTcpStunSequence {
        endpoints: Vec<SocketAddr>,
        answer: oneshot::Sender<String>,
    },
    #[cfg(test)]
    TcpShiftFixture {
        answer: oneshot::Sender<(u16, SocketAddr, i16)>,
    },
    #[cfg(test)]
    SimulateConePunch {
        fake_lan_port: u16,
        fixture: ConeFixture,
        answer: oneshot::Sender<(Option<SocketAddr>, bool, Vec<SocketAddr>, Vec<SocketAddr>)>,
    },
    #[cfg(test)]
    SimulatePostWarmup {
        candidates: Vec<SocketAddr>,
        answer: oneshot::Sender<()>,
    },
    #[cfg(test)]
    EarlyLegacyReady(oneshot::Sender<bool>),
    #[cfg(test)]
    SequenceNetwork(Arc<easy_sequence::tests::Gateway>, oneshot::Sender<()>),
}
pub struct NodeHandle {
    pub status: watch::Receiver<NodeSnapshot>,
    commands: mpsc::Sender<Command>,
    pub inbox: Arc<tokio::sync::Mutex<mpsc::Receiver<AppPacket>>>,
    cancel: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
    pub(crate) log: diagnostics::Shared,
}
impl NodeHandle {
    pub async fn set_turbo_mode(&self, enabled: bool) {
        let _ = self.commands.send(Command::SetTurboMode(enabled)).await;
    }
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
        self.punch_fixture_opts(gateway, start, false).await;
    }
    #[cfg(test)]
    pub(crate) async fn punch_fixture_opts(
        &self,
        gateway: Arc<crate::nat_fixture::Gateway>,
        start: bool,
        suppress_initial_sniper: bool,
    ) {
        let (answer, done) = oneshot::channel();
        self.commands
            .send(Command::PunchFixture {
                gateway,
                start,
                suppress_initial_sniper,
                answer,
            })
            .await
            .unwrap();
        done.await.unwrap();
    }
    #[cfg(test)]
    pub(crate) async fn simulate_late_nat_mapping_for_test(&self, mapping: &str) {
        let (answer, done) = oneshot::channel();
        self.commands
            .send(Command::SimulateLateNatMapping {
                mapping: mapping.to_owned(),
                answer,
            })
            .await
            .unwrap();
        done.await.unwrap();
    }
    #[cfg(test)]
    pub(crate) async fn simulate_tcp_stun_sequence_for_test(
        &self,
        endpoints: Vec<SocketAddr>,
    ) -> String {
        let (answer, done) = oneshot::channel();
        self.commands
            .send(Command::SimulateTcpStunSequence { endpoints, answer })
            .await
            .unwrap();
        done.await.unwrap()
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
    pub(crate) async fn secondary_only_for_test(&self, server: SocketAddr, ip: Ipv4Addr) -> SocketAddr {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::SecondaryOnlyForTest(server, ip, tx))
            .await
            .unwrap();
        rx.await.unwrap()
    }
    #[cfg(test)]
    pub(crate) async fn change_gateway_for_test(&self) {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::ChangeGatewayForTest(tx))
            .await
            .unwrap();
        rx.await.unwrap();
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
    pub(crate) async fn simulate_cone_punch_for_test(
        &self,
        fake_lan_port: u16,
        fixture: ConeFixture,
    ) -> (Option<SocketAddr>, bool, Vec<SocketAddr>, Vec<SocketAddr>) {
        let (answer, rx) = oneshot::channel();
        self.commands
            .send(Command::SimulateConePunch {
                fake_lan_port,
                fixture,
                answer,
            })
            .await
            .unwrap();
        rx.await.unwrap()
    }
    #[cfg(test)]
    pub(crate) async fn send_early_legacy_ready_for_test(&self) -> bool {
        let (answer, rx) = oneshot::channel();
        self.commands
            .send(Command::EarlyLegacyReady(answer))
            .await
            .unwrap();
        rx.await.unwrap()
    }
    #[cfg(test)]
    pub(crate) async fn simulate_post_warmup_for_test(&self, candidates: Vec<SocketAddr>) {
        let (answer, rx) = oneshot::channel();
        self.commands
            .send(Command::SimulatePostWarmup { candidates, answer })
            .await
            .unwrap();
        rx.await.unwrap();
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
                || message.contains("房间不存在")
                || message.contains("房间已存在")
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
    interface_probe_cursor: usize,
    predicted: Vec<SocketAddr>,
    prediction_sent: HashMap<SocketAddr, u8>,
    discovery_probes_sent: u64,
    discovery_probes_timeout: u64,
    discovery_probes_ok: u64,
    dial_fail_logged: u32,
    keepalives_sent: u64,
    punch: Option<PunchState>,
    next_punch_attempt: Instant,
    remote_plan: Option<punch::Plan>,
    remote_profile: Option<d2d_protocol::control::NatProfile>,
    profile_sent_rev: u64,
    last_profile_sent: Instant,
    last_plan_rx: Instant,
    last_tcp_punch: Instant,
    tcp_punch_round: u64,
    tcp_punch_rx_round: u64,
    held_tcp: tcp_punch::held::HeldConnects,
    dead_tcp_targets: HashMap<SocketAddr, (u8, Instant)>,
    direct_established: CancellationToken,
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
    last_rates: (Instant, u64, u64),
    v2_reliable: punch_engine::ReliablePunchQueue,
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
        if !self.agreement.has_direct_primary() && self.direct_established.is_cancelled() {
            self.direct_established = CancellationToken::new();
        }
    }
    fn needs_direct_upgrade(&self, forced: Option<&str>) -> bool {
        let allows_direct = forced.is_none_or(|f| matches!(f, "udp" | "tcp" | "quic"));
        allows_direct && !self.agreement.has_direct_primary()
    }
    /// Estimates one-way relay latency (in ms) from measured relay SRTT so bilateral
    /// UDP/TCP hole-punching countdowns align in real wall-clock time without relying
    /// on system NTP clocks (which often drift by >1s across mobile & desktop devices).
    fn relay_one_way_ms(
        &self,
        relay_statuses: &[RelayStatusSnapshot],
        allow_loopback: bool,
    ) -> u64 {
        for kind in [PathKind::RelayTcp, PathKind::RelayUdp, PathKind::RelayQuic] {
            if let Some(srtt) = self
                .scheduler
                .metrics
                .iter()
                .find(|(k, m)| k.kind == kind && m.samples > 0 && m.srtt.is_finite())
                .map(|(_, m)| m.srtt)
            {
                return ((srtt * 0.5).round() as u64).clamp(1, 300);
            }
        }
        if let Some(rtt) = relay_statuses
            .iter()
            .find(|r| r.active)
            .and_then(|r| r.rtt_ms)
            .filter(|v| v.is_finite())
        {
            return ((rtt * 0.5).round() as u64).clamp(1, 300);
        }
        if allow_loopback { 2 } else { 35 }
    }
    fn active_suppressed_tcp(&self) -> HashSet<SocketAddr> {
        let now = Instant::now();
        self.dead_tcp_targets
            .iter()
            .filter_map(|(&addr, &(strikes, until))| (strikes >= 2 && until > now).then_some(addr))
            .collect()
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
            self.held_tcp.cancel_pending();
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
    direct_udp_datagrams: u64,
    direct_udp_processing_errors: u64,
    last_rates: (Instant, u64, u64),
    lease_expires: u64,
    last_control: Instant,
    stun_pending: Arc<Mutex<HashMap<[u8; 12], SocketAddr>>>,
    observed: HashMap<String, SocketAddr>,
    observer_order: VecDeque<String>,
    dial_slots: Arc<Semaphore>,
    last_stun: Instant,
    network_changed_at: Instant,
    tcp_observations: tcp_punch::TcpObservations,
    local_addresses: Vec<IpAddr>,
    local_env: net_env::LocalNetEnv,
    secondary_udp: Vec<Arc<InterfaceUdp>>,
    main_bind_v4: Option<Ipv4Addr>,
    main_bind_if_v4: Option<u32>,
    main_pins: Vec<socket2::Socket>,
    network_cancel: CancellationToken,
    mapper_cancel: CancellationToken,
    mapper_task: Option<tokio::task::JoinHandle<()>>,
    mapper_network: (Option<Ipv4Addr>, Vec<Ipv4Addr>),
    tcp_port_local: u16,
    relay_http_whoami: Option<(SocketAddr, String)>,
    relay_observed_ip: Option<IpAddr>,
    local_profile: d2d_protocol::control::NatProfile,
    profile_revision: u64,
    nat_report: nat::NatReport,
    punch_slots: Arc<Semaphore>,
    held_tcp_slots: Arc<Semaphore>,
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
    relay_clock: Arc<clock_sync::RelayClock>,
    conntrack_guard: punch_engine::ConntrackGuard,
    blade_affinity: punch_engine::BladeAffinityCache,
    turbo_mode: bool,
    room_owner: Option<NodeId>,
    timesync_burst_left: u8,
    last_timesync: Instant,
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
    block_main_udp: bool,
    #[cfg(test)]
    candidate_override: bool,
    #[cfg(test)]
    nat_fixture: Option<Arc<crate::nat_fixture::Gateway>>,
    #[cfg(test)]
    sequence_network: Option<Arc<easy_sequence::tests::Gateway>>,
    #[cfg(test)]
    blocked_kinds: HashSet<PathKind>,
    #[cfg(test)]
    blocked_direct_peers: HashSet<NodeId>,
}

async fn resolve_relay_addrs(
    host: &str,
    port: u16,
    physical_v4: Option<Ipv4Addr>,
) -> Result<Vec<SocketAddr>> {
    let mut out = Vec::new();
    if let Ok(iter) = tokio::net::lookup_host((host, port)).await {
        for addr in iter {
            if !net_env::is_fake_ip(addr.ip()) && !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    if out.is_empty() {
        for addr in net_env::resolve_clean(&format!("{host}:{port}"), physical_v4).await {
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    Ok(out)
}

async fn connect_ws_direct(
    url: &Url,
    relay_token: Option<&str>,
    addresses: &[SocketAddr],
    physical_v4: Option<Ipv4Addr>,
    primary_if_v4: Option<u32>,
    ws_config: WebSocketConfig,
) -> std::result::Result<
    (
        tokio_tungstenite::WebSocketStream<MaybeTlsStream<TcpStream>>,
        tokio_tungstenite::tungstenite::handshake::client::Response,
    ),
    tokio_tungstenite::tungstenite::Error,
> {
    let build_req = || -> std::result::Result<_, tokio_tungstenite::tungstenite::Error> {
        let mut req = url.as_str().into_client_request()?;
        if let Some(token) = relay_token {
            if let Ok(val) = format!("Bearer {token}").parse() {
                req.headers_mut().insert("Authorization", val);
            }
        }
        Ok(req)
    };
    let use_direct_nic = (physical_v4.is_some() || primary_if_v4.is_some())
        && addresses.iter().any(|a| a.is_ipv4() && !a.ip().is_loopback());
    if use_direct_nic {
        for &addr in addresses
            .iter()
            .filter(|a| a.is_ipv4() && !a.ip().is_loopback())
            .take(2)
        {
            if let Ok(Ok(tcp_stream)) = tokio::time::timeout(
                Duration::from_secs(4),
                net_env::connect_tcp_direct(addr, physical_v4, primary_if_v4),
            )
            .await
            {
                let req = build_req()?;
                return tokio_tungstenite::client_async_tls_with_config(
                    req,
                    tcp_stream,
                    Some(ws_config),
                    None,
                )
                .await;
            }
        }
    }
    let req = build_req()?;
    connect_async_with_config(req, Some(ws_config), true).await
}

async fn probe_relay_candidates(
    urls: &[Url],
    physical_v4: Option<Ipv4Addr>,
    primary_if_v4: Option<u32>,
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
                let addrs = resolve_relay_addrs(&host, port, physical_v4).await?;
                let first = *addrs.first().context("no addr")?;
                let stream = net_env::connect_tcp_direct(first, physical_v4, primary_if_v4).await?;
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
    let local_env = net_env::discover_local_endpoints(
        config.ip.cidr,
        config.allow_loopback_candidates,
    );
    let session_egress_v4 = (!config.allow_loopback_candidates)
        .then(|| local_env.physical_v4.first().copied())
        .flatten();
    let session_egress_if_v4 = local_env.primary_if_v4;
    let mut candidate_urls = config.relay_urls()?;
    for extra in learned_relays.iter() {
        if !candidate_urls.contains(extra) && candidate_urls.len() < 16 {
            candidate_urls.push(extra.clone());
        }
    }
    let probed = probe_relay_candidates(
        &candidate_urls,
        session_egress_v4,
        session_egress_if_v4,
        &cancel,
    )
    .await;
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
            resolve_relay_addrs(&host, port, session_egress_v4),
        )
        .await
        {
            Ok(Ok(list)) => list,
            Ok(Err(e)) => {
                last_conn_err = Some(e);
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
            let connect = connect_ws_direct(
                &url,
                relay_token.as_deref(),
                &addresses,
                session_egress_v4,
                session_egress_if_v4,
                ws_config,
            );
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
        room_action: config.room_action,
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
        welcome_room_owner,
        welcome_room_turbo,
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
            room_owner,
            room_turbo_mode,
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
            room_owner,
            room_turbo_mode,
        ),
        Control::Error { message } => bail!("{message}"),
        _ => bail!("中继返回了无效的欢迎消息"),
    };
    // Once admitted into the room, subsequent automatic reconnects should rejoin seamlessly.
    config.room_action = d2d_protocol::config::RoomAction::Auto;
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
    let relay_is_loopback = connected_ip.is_some_and(|ip| ip.is_loopback())
        || addresses.iter().all(|a| a.ip().is_loopback());
    let main_udp_v4 = (!relay_is_loopback).then_some(session_egress_v4).flatten();
    let main_udp_if = (!relay_is_loopback).then_some(session_egress_if_v4).flatten();
    let stun_pending = Arc::new(Mutex::new(HashMap::new()));
    let raw_udp = transport::dual_stack_socket_on(main_udp_v4, main_udp_if)?;
    let mut main_pins = Vec::new();
    let track_pins = !relay_is_loopback && !config.allow_loopback_candidates;
    if track_pins {
        main_pins.extend(socket2::SockRef::from(&raw_udp).try_clone().ok());
    }
    let udp = crate::shared_udp::SharedUdp::new(raw_udp, event_tx.clone(), stun_pending.clone())?;
    let udp_port_local = udp.local_addr()?.port();
    let (quic, fingerprint) = transport::make_shared_quic_endpoint(udp.clone())?;
    let quic_port_local = quic.local_addr()?.port();
    let tcp = bind_tcp_on(main_udp_v4, main_udp_if)?;
    if track_pins {
        main_pins.extend(socket2::SockRef::from(&tcp).try_clone().ok());
    }
    let tcp_port_local = tcp.local_addr()?.port();
    spawn_acceptors(tcp, quic.clone(), event_tx.clone(), cancel.clone());
    let local = local_env.local_ips.clone();
    let mut secondary_udp = Vec::new();
    if !config.allow_loopback_candidates {
        refresh_interface_sockets(
            &mut secondary_udp,
            &local_env.physical_v4,
            main_udp_v4,
            &event_tx,
            &cancel,
        );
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
    for interface in &secondary_udp {
        if advert.udp.len() < d2d_protocol::MAX_CANDIDATES && !advert.udp.contains(&interface.local)
        {
            advert.udp.push(interface.local);
        }
    }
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
        s.room_owner = welcome_room_owner.map(|id| id.to_string());
        s.is_room_owner = welcome_room_owner == Some(identity.id);
        s.turbo_mode = welcome_room_turbo;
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
    let mapper_cancel = cancel.child_token();
    let mut mapper_gateways = local_env.gateways.clone();
    mapper_gateways.sort_unstable();
    let mapper_network = (local_env.physical_v4.first().copied(), mapper_gateways);
    let mapper_task = (!config.allow_loopback_candidates).then(|| {
        port_mapping::spawn_port_mapper(
            local_env.physical_v4.clone(),
            local_env.gateways.clone(),
            udp_port_local,
            tcp_port_local,
            event_tx.clone(),
            mapper_cancel.clone(),
            None,
        )
    });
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
        direct_udp_datagrams: 0,
        direct_udp_processing_errors: 0,
        last_rates: (Instant::now(), 0, 0),
        lease_expires: lease.expires_at,
        last_control: Instant::now(),
        stun_pending,
        observed: HashMap::new(),
        observer_order: VecDeque::new(),
        dial_slots: Arc::new(Semaphore::new(24)),
        last_stun: Instant::now().checked_sub(Duration::from_secs(60)).unwrap(),
        network_changed_at: Instant::now(),
        tcp_observations: Default::default(),
        local_addresses: local,
        local_env,
        secondary_udp,
        main_bind_v4: main_udp_v4,
        main_bind_if_v4: main_udp_if,
        main_pins,
        network_cancel: cancel.child_token(),
        mapper_cancel,
        mapper_task,
        mapper_network,
        tcp_port_local,
        relay_http_whoami,
        relay_observed_ip,
        local_profile,
        profile_revision: 1,
        nat_report: nat::NatReport::default(),
        punch_slots: Arc::new(Semaphore::new(punch::SOCKETS_TOTAL)),
        held_tcp_slots: Arc::new(Semaphore::new(tcp_punch::held::GLOBAL_LIMIT)),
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
        relay_clock: Arc::new(clock_sync::RelayClock::new()),
        conntrack_guard: punch_engine::ConntrackGuard::new(),
        blade_affinity: punch_engine::BladeAffinityCache::default(),
        turbo_mode: welcome_room_turbo,
        room_owner: welcome_room_owner,
        timesync_burst_left: 5,
        last_timesync: Instant::now()
            .checked_sub(Duration::from_secs(30))
            .unwrap_or_else(Instant::now),
        uploaded_seq: 0,
        export_pending: None,
        export_after: None,
        export_next: None,
        #[cfg(test)]
        block_direct: false,
        #[cfg(test)]
        block_main_udp: false,
        #[cfg(test)]
        candidate_override: false,
        #[cfg(test)]
        nat_fixture: None,
        #[cfg(test)]
        sequence_network: None,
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
            "primary_if_v4": engine.local_env.primary_if_v4,
            "primary_if_name": engine.local_env.primary_if_name,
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

fn refresh_interface_sockets(
    sockets: &mut Vec<Arc<InterfaceUdp>>,
    physical: &[Ipv4Addr],
    main: Option<Ipv4Addr>,
    events: &mpsc::Sender<NetworkEvent>,
    cancel: &CancellationToken,
) {
    sockets.retain(|interface| {
        let present = physical
            .iter()
            .any(|ip| IpAddr::V4(*ip) == interface.local.ip());
        if !present {
            interface.retire();
        }
        present
    });
    for &ip in physical.iter().filter(|ip| Some(**ip) != main) {
        if sockets.len() >= 2 {
            break;
        }
        if sockets
            .iter()
            .any(|interface| interface.local.ip() == IpAddr::V4(ip))
        {
            continue;
        }
        if let Ok(socket) = net_env::bind_udp_v4_on(Some(ip))
            && socket
                .local_addr()
                .is_ok_and(|local| local.ip() == IpAddr::V4(ip))
            && let Ok(interface) = InterfaceUdp::new(socket, events.clone(), cancel)
        {
            sockets.push(interface);
        }
    }
}

fn parse_observed_ip(raw: &str) -> Option<IpAddr> {
    raw.parse::<SocketAddr>()
        .map(|sa| transport::canonical(sa).ip())
        .or_else(|_| raw.parse::<IpAddr>())
        .ok()
        .filter(|ip| discovery::public_ip(*ip) && !net_env::is_fake_ip(*ip))
}

fn bind_tcp_on(
    physical_v4: Option<Ipv4Addr>,
    physical_if_v4: Option<u32>,
) -> Result<TcpListener> {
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
    if physical_v4.is_some() || physical_if_v4.is_some() {
        net_env::bind_socket_to_physical_v4(&socket, physical_v4, physical_if_v4);
    }
    socket.set_nonblocking(true)?;
    socket.listen(128)?;
    Ok(TcpListener::from_std(socket.into())?)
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
    fn egress_v4(&self) -> Option<Ipv4Addr> {
        (!self.config.allow_loopback_candidates)
            .then(|| self.local_env.physical_v4.first().copied())
            .flatten()
    }
    fn egress_v4_for(&self, target: SocketAddr) -> (Option<Ipv4Addr>, Option<u32>) {
        if self.config.allow_loopback_candidates || target.ip().is_loopback() || target.is_ipv6() {
            return (None, None);
        }
        if let IpAddr::V4(dst_v4) = target.ip() {
            if !discovery::public_ip(IpAddr::V4(dst_v4)) {
                for &net in &self.local_env.lan_subnets {
                    if net.contains(&dst_v4) {
                        if let Some(&matching_v4) = self
                            .local_env
                            .physical_v4
                            .iter()
                            .find(|&&v4| net.contains(&v4))
                        {
                            let if_idx = if Some(matching_v4) == self.local_env.physical_v4.first().copied() {
                                self.local_env.primary_if_v4
                            } else {
                                None
                            };
                            return (Some(matching_v4), if_idx);
                        }
                    }
                }
            }
        }
        (self.egress_v4(), self.local_env.primary_if_v4)
    }
    fn preferred_wan_ip(&self) -> Option<IpAddr> {
        self.relay_observed_ip
            .filter(|ip| ip.is_ipv4() && discovery::public_ip(*ip))
    }
    /// Infers our 1:1 port-preserved public IPv4 TCP endpoint `<preferred_wan>:<tcp_port_local>`
    /// when external TCP STUN / `/whoami` is temporarily blocked or delayed, ONLY after `>= 2`
    /// distinct UDP STUN servers have empirically verified 1:1 port preservation on our primary WAN
    /// (`mapped.ip() == wan_ip && mapped.port() == local_udp_port`).
    fn inferred_port_preserved_tcp(&self, allow_lo: bool) -> Option<SocketAddr> {
        if self.tcp_port_local < punch::EPHEMERAL_BASE || self.local_profile.local_udp_port == 0 {
            return None;
        }
        let pairs = self.observed_server_pairs(allow_lo);
        if pairs.len() < 2 {
            return None;
        }
        let wan_ip = self
            .preferred_wan_ip()
            .or_else(|| self.main_udp_cone_mapping().map(|m| m.primary.ip()))?;
        let preserved = pairs
            .iter()
            .filter(|(_, mapped)| {
                mapped.ip() == wan_ip && mapped.port() == self.local_profile.local_udp_port
            })
            .count();
        if preserved >= 2 && preserved * 3 >= pairs.len() * 2 {
            Some(SocketAddr::new(wan_ip, self.tcp_port_local))
        } else {
            None
        }
    }
    /// Builds the candidates, mapping hint and verified listener for `TcpPunchSync`, preferring our primary
    /// commercial `preferred_wan_ip()` on Dual-WAN routers and falling back to verified 1:1
    /// port-preserved WAN inference when external TCP STUN `:3478` is filtered.
    fn effective_local_tcp_candidates(
        &self,
        allow_lo: bool,
    ) -> (Vec<SocketAddr>, Option<SocketAddr>, Option<SocketAddr>) {
        let pref_wan = self.preferred_wan_ip();
        let advertised_listener = |ep: &SocketAddr| {
            ep.port() >= punch::EPHEMERAL_BASE && self.advert.tcp.contains(ep)
                && (discovery::public_ip(ep.ip()) || (allow_lo && ep.ip().is_loopback()))
        };
        let corroborated = self.tcp_observations.confirmed_endpoint(pref_wan);
        let reverse_listener = self.local_profile.upnp_tcp.filter(advertised_listener)
            .or_else(|| corroborated.filter(advertised_listener));
        let mut cands: Vec<SocketAddr> = if !self.local_profile.tcp_public.is_empty() {
            self.local_profile.tcp_public.clone()
        } else {
            self.advert
                .tcp
                .iter()
                .copied()
                .filter(|a| {
                    discovery::public_ip(a.ip()) || (allow_lo && a.ip().is_loopback())
                })
                .collect()
        };
        if cands.is_empty() && reverse_listener.is_none() {
            if let Some(inferred) = self.inferred_port_preserved_tcp(allow_lo) {
                return (vec![inferred], self.local_profile.upnp_tcp.or(Some(inferred)), None);
            }
        }
        if matches!(self.local_profile.tcp_mapping.as_str(), "destination_dependent" | "sequential" | "pba") {
            self.tcp_observations.order_candidates(&mut cands, pref_wan);
        } else {
            cands.sort_by_key(|a| (Some(a.ip()) != pref_wan, !a.is_ipv4()));
        }
        let stable = self.local_profile.upnp_tcp.or_else(|| {
            if self.local_profile.tcp_mapping == "endpoint_independent"
                && let Some(measured) = corroborated
            {
                return Some(measured);
            }
            let tcp_eim = self.local_profile.tcp_mapping == "endpoint_independent"
                || (self.local_profile.tcp_mapping.is_empty()
                    && (punch::is_cone_mapping(&self.local_profile.mapping)
                        || self.observed_cone_mapping())
                    && cands.iter().any(|a| {
                        a.is_ipv4()
                            && a.port() == self.tcp_port_local
                            && pref_wan.is_none_or(|w| a.ip() == w)
                    }));
            tcp_eim
                .then(|| {
                    cands
                        .iter()
                        .copied()
                        .find(|a| a.is_ipv4() && pref_wan.is_none_or(|w| a.ip() == w))
                        .or_else(|| cands.iter().copied().find(SocketAddr::is_ipv4))
                })
                .flatten()
        });
        if let Some(listener) = reverse_listener {
            cands.retain(|ep| *ep != listener);
            cands.insert(0, listener);
        }
        cands.truncate(12);
        (cands, stable, reverse_listener)
    }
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
                    "remote_punch_round": p.remote_plan.as_ref().and_then(|plan| plan.renewal_round),
                    "remote_sniper_endpoint": p.remote_plan.as_ref().and_then(|pl| pl.sniper_endpoint),
                    "remote_alternate_sniper_endpoint": p.remote_plan.as_ref().and_then(|pl| pl.alternate_sniper_endpoint),
                    "remote_punch_plan_count": p.remote_plan.as_ref().map(|pl| pl.candidates.len()).unwrap_or(0),
                    "remote_punch_plan_sample": p.remote_plan.as_ref().map(|pl| pl.candidates.iter().take(12).copied().collect::<Vec<_>>()),
                    "local_punch": p.punch.as_ref().map(|st| serde_json::json!({
                        "generation": st.generation.to_string(),
                        "role": st.role,
                        "renewal_round": st.renewal.round,
                        "renewal_sockets": st.renewal.sockets.iter().filter(|s| s.round == st.renewal.round).count(),
                        "sniper_endpoint": st.sniper_endpoint,
                        "alternate_sniper_endpoint": st.alternate_sniper_endpoint,
                        "use_main_udp_sniper": st.use_main_udp_sniper,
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
                "primary_if_v4": self.local_env.primary_if_v4,
                "primary_if_name": self.local_env.primary_if_name,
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
            "main_udp_io": self.udp.io_counters(),
            "direct_udp_datagrams_received": self.direct_udp_datagrams,
            "direct_udp_processing_errors": self.direct_udp_processing_errors,
            "interface_stun_observations": self.secondary_udp.iter().map(|i| serde_json::json!({"local":i.local,"mappings":i.mappings()})).collect::<Vec<_>>(),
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
                    peer.held_tcp.cancel_pending();
                    peer.scheduler.selected = None;
                    peer.scheduler.locked = false;
                    peer.agreement.failed();
                    peer.restart_discovery();
                }
                self.snapshot();
                let _ = answer.send(());
            }
            Command::SetTurboMode(enabled) => {
                if self.room_owner.is_some() && self.room_owner != Some(self.identity.id) {
                    self.trace(
                        "turbo_mode_denied",
                        serde_json::json!({"enabled": enabled, "reason": "not_room_owner"}),
                    );
                } else {
                    let _ = self.control(Control::SetRoomTurbo { enabled });
                    self.turbo_mode = enabled;
                    if enabled {
                        let now = Instant::now();
                        for peer in self.peers.values_mut() {
                            if !peer.agreement.has_direct_primary() {
                                peer.next_punch_attempt = now;
                                if let Some(state) = &mut peer.punch {
                                    state.renewal.next_at = now;
                                }
                            }
                        }
                    }
                    self.trace("turbo_mode", serde_json::json!({"enabled": enabled}));
                    self.snapshot();
                }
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
            Command::SecondaryOnlyForTest(server, ip, tx) => {
                self.block_main_udp = true;
                let socket = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
                let interface =
                    InterfaceUdp::new(socket, self.event_tx.clone(), &self.cancel).unwrap();
                let local = interface.local;
                self.secondary_udp.push(interface.clone());
                interface.probe(server);
                let _ = tx.send(local);
            }
            #[cfg(test)]
            Command::ChangeGatewayForTest(tx) => {
                let mut next = self.local_env.clone();
                next.gateways.push(Ipv4Addr::new(192, 0, 2, 1));
                self.refresh_network(next).unwrap();
                let _ = tx.send(());
            }
            #[cfg(test)]
            Command::PunchFixture {
                gateway,
                start,
                suppress_initial_sniper,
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
                    if suppress_initial_sniper {
                        self.local_profile.mapping.clear();
                        self.observed.clear();
                    }
                    let cancel = self.cancel.child_token();
                    let mut sockets = Vec::new();
                    let mut candidates = Vec::new();
                    let sock_count = if gateway.is_four_blade_spillover()
                        || gateway.is_legacy_sequential()
                        || gateway.is_pba()
                    {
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
                    let sniper_endpoint =
                        (gateway.is_cone() && !suppress_initial_sniper).then(|| candidates[0]);
                    peer.discovery_done = false;
                    peer.discovery_until = Instant::now() + Duration::from_secs(36);
                    peer.scheduler.rediscover();
                    peer.round_signal_pending = false;
                    peer.punch = Some(PunchState {
                        sequence: Default::default(),
                        pair: Default::default(),
                        bound_candidates: sockets.iter().zip(&candidates).map(|(s, ep)| (s.local_addr().unwrap(), *ep)).collect(),
                        renewal: Renewal::default(),
                        generation: rand::random(),
                        sockets,
                        candidates,
                        sniper_endpoint,
                        alternate_sniper_endpoint: None,
                        stun_verified: true,
                        use_main_udp_sniper: false,
                        post_candidates: Vec::new(),
                        priority_targets: Vec::new(),
                        probed_priority: HashSet::new(),
                        priority_cursor: 0,
                        sniper_probes_sent: 0,
                        post_warmup_sampled: false,
                        post_warmup_received: false,
                        next_resize: Instant::now() + Duration::from_secs(2),
                        post_expansion_sampled: false,
                        pending_extra_target_from: None,
                        role: if gateway.is_legacy_sequential() || gateway.is_pba() {
                            punch::PunchRole::DualSymmetric
                        } else {
                            punch::PunchRole::Standard
                        },
                        readers: Vec::new(),
                        cancel,
                        announced: false,
                        plan_resend_at: None,
                        attempts: 0,
                        birthday_expanded: gateway.is_legacy_sequential() || gateway.is_pba(),
                        feistel_cursor: 0,
                        feistel_seed: rand::random(),
                        fire_at: None,
                        stage1_synced: false,
                        target_ready_rx: false,
                        early_ready: None,
                        target_wait_until: None,
                        pending_target_warmup: false,
                        stage4_synced: false,
                    });
                }
                let _ = answer.send(());
            }
            #[cfg(test)]
            Command::SimulateLateNatMapping { mapping, answer } => {
                let mut report = nat::NatReport::default();
                report.mapping = mapping.clone();
                report.profile.mapping = mapping;
                let _ = self
                    .handle_event(NetworkEvent::NatReport {
                        report,
                        network: self.network_cancel.clone(),
                    })
                    .await;
                let _ = answer.send(());
            }
            #[cfg(test)]
            Command::SimulateTcpStunSequence { endpoints, answer } => {
                self.tcp_observations = Default::default();
                self.local_profile.tcp_public.clear();
                self.local_profile.tcp_mapping.clear();
                self.local_profile.tcp_step = 0;
                for (index, mapped) in endpoints.into_iter().enumerate() {
                    let sample = tcp_punch::TcpStunSample {
                        binding_observer: true,
                        local: SocketAddr::from(([127, 0, 0, 1], self.tcp_port_local)),
                        server: SocketAddr::from(([192, 0, 2, index as u8 + 1], 3478)),
                        mapped,
                        at: Instant::now(),
                    };
                    let _ = self
                        .handle_event(NetworkEvent::TcpStun {
                            sample,
                            network: self.network_cancel.clone(),
                        })
                        .await;
                }
                let _ = answer.send(self.local_profile.tcp_mapping.clone());
            }
            #[cfg(test)]
            Command::SimulateConePunch {
                fake_lan_port,
                fixture,
                answer,
            } => {
                // First verify `select_punch_stun_servers` against BOTH the exact campus multi-WAN
                // Cone observation set AND China Unicom's 4-blade CGNAT observation set!
                let saved_relay_udp = self.relay_udp;
                let saved_relay_obs = self.relay_observed_ip;
                self.relay_udp = Some("117.72.222.251:6969".parse().unwrap());
                self.relay_observed_ip = Some("218.75.230.190".parse().unwrap());
                self.observed.clear();
                self.observed.insert(
                    "46.225.95.169:3478".into(),
                    "218.75.230.190:60551".parse().unwrap(),
                );
                self.observed.insert(
                    "52.26.251.34:3478".into(),
                    "218.75.230.190:60551".parse().unwrap(),
                );
                self.observed.insert(
                    "162.159.207.0:3478".into(),
                    "202.197.226.187:60542".parse().unwrap(),
                );
                self.observed.insert(
                    "175.6.157.107:3478".into(),
                    "218.75.230.190:60551".parse().unwrap(),
                );
                self.observed.insert(
                    "117.72.222.251:6969".into(),
                    "218.75.230.190:60551".parse().unwrap(),
                );
                let cone_servers = self.select_punch_stun_servers(true);

                // Also verify the exact `Dots2Dots-debug-1796823811.json` state where only
                // `"native-relay"` (`218.75.230.190`) and CERNET Cloudflare (`202.197.226.187`)
                // were observed: must NEVER include CERNET `162.159.207.0:3478`!
                self.observed.clear();
                self.observed.insert(
                    "native-relay".into(),
                    "218.75.230.190:49406".parse().unwrap(),
                );
                self.observed.insert(
                    "162.159.207.0:3478".into(),
                    "202.197.226.187:55799".parse().unwrap(),
                );
                let sparse_cone_servers = self.select_punch_stun_servers(true);
                assert_eq!(
                    sparse_cone_servers,
                    vec!["117.72.222.251:6969".parse::<SocketAddr>().unwrap()],
                    "sparse Dual-WAN Cone selector must map native-relay and reject CERNET outlier"
                );

                self.relay_observed_ip = Some("116.162.236.93".parse().unwrap());
                self.observed.clear();
                self.observed.insert(
                    "117.72.222.251:6969".into(),
                    "116.162.236.93:51210".parse().unwrap(),
                );
                self.observed.insert(
                    "46.225.95.169:3478".into(),
                    "116.162.236.29:56501".parse().unwrap(),
                );
                self.observed.insert(
                    "175.6.157.107:3478".into(),
                    "116.162.236.157:40371".parse().unwrap(),
                );
                self.observed.insert(
                    "162.159.207.0:3478".into(),
                    "116.162.236.221:33412".parse().unwrap(),
                );
                let sym_servers = self.select_punch_stun_servers(false);
                self.relay_udp = saved_relay_udp;
                self.relay_observed_ip = saved_relay_obs;

                // Only the main mapping is reachable from this peer. The auxiliary port may
                // have timed out or been observed successfully on the path to a STUN server.
                let real_udp_ep = SocketAddr::new(
                    std::net::Ipv4Addr::LOCALHOST.into(),
                    self.udp.local_addr().unwrap().port(),
                );
                self.observed.clear();
                self.observed
                    .insert("117.72.222.251:6969".into(), real_udp_ep);
                self.observed
                    .insert("175.6.157.107:3478".into(), real_udp_ep);
                if let ConeFixture::AdditionalObserver(observer) = fixture {
                    self.record_udp_observation(observer.to_string(), real_udp_ep);
                }
                if fixture == ConeFixture::AlternateWanOnly {
                    // Observers mostly see one WAN. Only the second mapping accepts
                    // traffic on the route between these two nodes.
                    let primary = SocketAddr::from(([127, 0, 0, 8], fake_lan_port));
                    for i in 1..=6 {
                        self.observed.insert(format!("192.0.2.{i}:3478"), primary);
                    }
                    self.advert.udp.push(primary);
                    self.publish().unwrap();
                }
                self.local_profile.mapping = "quasi_cone".into();
                let id = *self.peers.keys().next().unwrap();
                let generation: u64 = rand::random();
                let cancel = self.cancel.child_token();
                {
                    let peer = self.peers.get_mut(&id).unwrap();
                    peer.routes.retain(|k, _| k.kind.is_relay());
                    peer.scheduler.metrics.clear();
                    peer.scheduler.selected = None;
                    peer.scheduler.locked = false;
                    peer.agreement.failed();
                    peer.discovery_done = false;
                    peer.discovery_until = Instant::now() + Duration::from_secs(36);
                    peer.scheduler.rediscover();
                    peer.round_signal_pending = false;
                    peer.punch = Some(PunchState {
                        sequence: Default::default(),
                        pair: Default::default(),
                        bound_candidates: Vec::new(),
                        renewal: Renewal::default(),
                        generation,
                        sockets: Vec::new(),
                        candidates: Vec::new(),
                        sniper_endpoint: None,
                        alternate_sniper_endpoint: None,
                        stun_verified: false,
                        use_main_udp_sniper: false,
                        post_candidates: Vec::new(),
                        priority_targets: Vec::new(),
                        probed_priority: HashSet::new(),
                        priority_cursor: 0,
                        sniper_probes_sent: 0,
                        post_warmup_sampled: false,
                        post_warmup_received: false,
                        next_resize: Instant::now() + Duration::from_secs(2),
                        post_expansion_sampled: false,
                        pending_extra_target_from: None,
                        role: punch::PunchRole::Standard,
                        readers: Vec::new(),
                        cancel,
                        announced: false,
                        plan_resend_at: None,
                        attempts: 0,
                        birthday_expanded: false,
                        feistel_cursor: 0,
                        feistel_seed: rand::random(),
                        fire_at: None,
                        stage1_synced: false,
                        target_ready_rx: false,
                        early_ready: None,
                        target_wait_until: None,
                        pending_target_warmup: false,
                        stage4_synced: false,
                    });
                }
                let count = if matches!(fixture, ConeFixture::ObservedAuxiliary | ConeFixture::AlternateWanOnly) {
                    punch::SOCKETS_PER_PEER
                } else { 1 };
                let mut sockets = Vec::with_capacity(count);
                let mut candidates = Vec::with_capacity(count);
                let mut bound_candidates = Vec::new();
                let mut next_fake = fake_lan_port;
                for _ in 0..count {
                    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    let local = socket.local_addr().unwrap();
                    let mapped = if fixture == ConeFixture::RetainedListenerOnly {
                        self.block_main_udp = true;
                        local
                    } else {
                        if next_fake == real_udp_ep.port() { next_fake = next_fake.wrapping_add(1).max(1024); }
                        let ep = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), next_fake);
                        next_fake = next_fake.wrapping_add(1).max(1024);
                        ep
                    };
                    sockets.push(socket);
                    candidates.push(mapped);
                    if fixture != ConeFixture::AuxiliaryTimeout { bound_candidates.push((local, mapped)); }
                }
                let measured = fixture != ConeFixture::AuxiliaryTimeout;
                let sniper_endpoint = measured.then(|| candidates[0]);
                let _ = self
                    .handle_event(NetworkEvent::PunchReady {
                        peer: id,
                        generation,
                        bound_candidates,
                        sockets,
                        candidates,
                        sniper_endpoint,
                        stun_verified: measured,
                        permits: Vec::new(),
                    })
                    .await;
                let (sniper_ep, use_main) = self
                    .peers
                    .get(&id)
                    .and_then(|p| p.punch.as_ref())
                    .map(|s| (s.sniper_endpoint, s.use_main_udp_sniper))
                    .unwrap_or((None, false));
                let _ = answer.send((sniper_ep, use_main, cone_servers, sym_servers));
            }
            #[cfg(test)]
            Command::SequenceNetwork(gateway, ack) => {
                self.local_profile.mapping = "address_port_dependent".into();
                self.local_profile.port_mode = "sequential".into();
                self.local_profile.step = gateway.step;
                self.local_profile.blades = vec![gateway.address.ip()];
                self.profile_revision += 1;
                for &observer in &gateway.observers {
                    self.record_udp_observation(observer.to_string(), gateway.address);
                }
                self.sequence_network = Some(gateway);
                let _ = ack.send(());
            }
            #[cfg(test)]
            Command::EarlyLegacyReady(answer) => {
                let peer = self
                    .peers
                    .values()
                    .find_map(|p| Some((p.advert.id, p.remote_plan.as_ref()?.generation)));
                let mut sent = false;
                if let Some((id, generation)) = peer {
                    let mut wire = vec![PUNCH_SYNC];
                    wire.extend(
                        serde_json::to_vec(&punch::SyncMessage {
                            generation,
                            sender_generation: None,
                            action: punch::SyncAction::TargetReady,
                            fire_after_ms: 15,
                            post_candidates: vec![],
                        })
                        .unwrap(),
                    );
                    sent = self
                        .send_payload(id, &wire, Some(Route::RelayTcp))
                        .await
                        .is_ok();
                }
                let _ = answer.send(sent);
            }
            #[cfg(test)]
            Command::SimulatePostWarmup { candidates, answer } => {
                let id = *self.peers.keys().next().unwrap();
                let maybe_gen = self
                    .peers
                    .get(&id)
                    .and_then(|p| p.punch.as_ref())
                    .map(|s| s.generation);
                if let Some(generation) = maybe_gen {
                    let _ = self
                        .handle_event(NetworkEvent::PunchPostWarmup {
                            peer: id,
                            generation,
                            candidates,
                        })
                        .await;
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
    async fn route_ready(&mut self, peer: NodeId, route: Route) {
        self.trace("route_ready",serde_json::json!({"peer":peer.to_string(),"transport":route.key().kind.as_str(),"endpoint":route.key().endpoint}));
        let immediate_probe = if let Some(p) = self.peers.get_mut(&peer) {
            let key = route.key();
            p.remember_route(route.clone());
            matches!(route, Route::Tcp { .. })
                && p.session.is_some()
                && p.needs_direct_upgrade(self.config.transport.as_deref())
                && !self
                    .probes
                    .iter()
                    .any(|((pid, _), (k, _, _))| *pid == peer && *k == key)
        } else {
            false
        };
        if immediate_probe {
            let nonce = rand::random::<u64>();
            let ping = frame::Probe::Ping(nonce).encode();
            let path = route.key();
            if self.send_payload(peer, &ping, Some(route)).await.is_ok() {
                self.probes.insert((peer, nonce), (path, Instant::now(), false));
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.discovery_probes_sent += 1;
                }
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
                // Count D2D frames from both direct UDP readers before parsing. Relay
                // envelopes and STUN traffic have separate magic and counters.
                let direct_peer = match &route {
                    Route::Udp(addr) | Route::UdpFrom { address: addr, .. } | Route::PunchedUdp { address: addr, .. }
                        if bytes.starts_with(&frame::MAGIC) => Some(*addr),
                    _ => None,
                };
                if direct_peer.is_some() { self.direct_udp_datagrams += 1; }
                if let Err(error) = self.receive_packet(bytes, route).await {
                    self.dropped += 1;
                    if let Some(addr) = direct_peer {
                        self.direct_udp_processing_errors += 1;
                        if self.direct_udp_processing_errors.is_power_of_two() {
                            let reason = error.to_string();
                            let category = match reason.as_str() {
                                "invalid D2D frame" | "unknown frame kind" | "wrong destination" | "unknown peer"
                                | "unknown key epoch" | "wrong session context" | "replayed packet"
                                | "session expired" | "decrypt error" => reason.as_str(),
                                _ => "other processing error",
                            };
                            self.trace("direct_udp_processing_error", serde_json::json!({
                                "total":self.direct_udp_processing_errors,"endpoint":addr,"reason":category,
                            }));
                        }
                    }
                    tracing::trace!(%error,"dropped unauthenticated/unusable packet");
                }
            }
            NetworkEvent::RouteReady { peer, route } => self.route_ready(peer, route).await,
            NetworkEvent::HeldTcpFinished { peer, target, ticket, result } => {
                let Some(p) = self.peers.get_mut(&peer) else { return Ok(()) };
                let Some(attempt) = p.held_tcp.finish(target, ticket) else { return Ok(()) };
                let authorized = p.agreement.scope == attempt.scope && p.advert.tcp.contains(&target)
                    && !p.agreement.has_direct_primary() && self.config.transport.as_deref().is_none_or(|t| t == "tcp")
                    && p.session.as_ref().is_some_and(|s| !s.expired());
                let mut detail = attempt.detail(peer, "finished");
                let route = if authorized {
                    result.and_then(|stream| {
                        let local = transport::canonical(stream.local_addr()?);
                        if local.port() != attempt.bound.port() || (!attempt.bound.ip().is_unspecified() && local.ip() != attempt.bound.ip())
                            || transport::canonical(stream.peer_addr()?) != target {
                            return Err(std::io::Error::other("held TCP socket tuple changed"));
                        }
                        transport::spawn_tcp(stream, self.event_tx.clone(), self.cancel.clone())
                            .map_err(std::io::Error::other)
                    })
                } else {
                    Err(std::io::Error::new(std::io::ErrorKind::Interrupted,"candidate withdrawn"))
                };
                match route {
                    Ok(route) => {
                        let connection = route.key().connection_id;
                        p.held_tcp.registered(connection, attempt);
                        detail["connection_id"] = connection.to_string().into();
                        detail["outcome"] = "stream_registered".into();
                        self.trace("tcp_held_connect",detail);
                        self.route_ready(peer, route).await;
                    }
                    Err(error) => {
                        detail["outcome"] = error.to_string().into();
                        self.trace("tcp_held_connect",detail);
                    }
                }
            }
            NetworkEvent::RelayQuicReady(c) => {
                self.relay_quic = Some(c.clone());
                for p in self.peers.values_mut() {
                    let r = Route::RelayQuic(c.clone());
                    p.routes.insert(r.key(), r);
                }
            }
            NetworkEvent::Stun {
                server,
                endpoint,
                received,
            } => {
                if received < self.network_changed_at {
                    return Ok(());
                }
                self.trace(
                    "stun_mapping",
                    serde_json::json!({"server":server.to_string(),"mapping":endpoint.to_string()}),
                );
                self.record_udp_observation(server.to_string(), endpoint);
                self.add_udp_candidate(endpoint)?;
                if self.local_profile.mapping.is_empty() && self.observed_cone_mapping() {
                    self.local_profile.mapping = "endpoint_independent_observed".into();
                    self.profile_revision += 1;
                }
                if punch::is_cone_mapping(&self.local_profile.mapping) {
                    self.upgrade_active_punches_to_cone_sniper();
                }
            }
            NetworkEvent::InterfaceStun {
                socket,
                server,
                endpoint,
            } => {
                if let Some(interface) = self
                    .secondary_udp
                    .iter()
                    .find(|i| Arc::ptr_eq(&i.socket, &socket))
                {
                    interface.note_mapping(server, endpoint);
                    self.trace(
                        "interface_stun_mapping",
                        serde_json::json!({
                            "local": interface.local, "server": server, "mapping": endpoint,
                        }),
                    );
                    if (discovery::public_ip(endpoint.ip())
                        || (self.config.allow_loopback_candidates && endpoint.ip().is_loopback()))
                        && endpoint.port() > 0
                        && self.advert.udp.len() < d2d_protocol::MAX_CANDIDATES
                        && !self.advert.udp.contains(&endpoint)
                    {
                        self.advert.udp.push(endpoint);
                        self.publish()?;
                    }
                }
            }
            NetworkEvent::NatReport { report, network } => {
                if network.is_cancelled() {
                    return Ok(());
                }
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
                if !report.profile.mapping.is_empty() || self.local_profile.mapping.is_empty() {
                    self.local_profile.mapping = report.profile.mapping.clone();
                }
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
                if punch::is_cone_mapping(&self.local_profile.mapping) {
                    self.upgrade_active_punches_to_cone_sniper();
                }
            }
            NetworkEvent::Diagnostic { kind, detail } => self.trace(&kind, detail),
            NetworkEvent::PunchMeasured { request, sockets } => self.finish_punch_measurement(request, sockets)?,
            NetworkEvent::PunchReady {
                peer,
                generation,
                sockets,
                candidates,
                bound_candidates,
                sniper_endpoint,
                stun_verified,
                permits,
            } => {
                #[cfg(test)]
                let fixture_blocks_cone = self.nat_fixture.as_ref().is_some_and(|g| !g.is_cone());
                #[cfg(not(test))]
                let fixture_blocks_cone = false;
                let pref_wan = self.preferred_wan_ip();
                let known_cone = !fixture_blocks_cone && (punch::is_cone_mapping(&self.local_profile.mapping)
                    || self.observed_cone_mapping());
                let main = self.main_udp_cone_mapping();
                let Some(state) = self
                    .peers
                    .get_mut(&peer)
                    .and_then(|p| p.punch.as_mut())
                    .filter(|s| s.generation == generation)
                else {
                    return Ok(());
                };
                let mut permits = permits.into_iter();
                state.readers = sockets
                    .iter()
                    .map(|socket| {
                        punch::SocketReader::start(
                            socket.clone(),
                            self.event_tx.clone(),
                            &state.cancel,
                            permits.next(),
                        )
                    })
                    .collect();
                state.sockets = sockets;
                state.bound_candidates = bound_candidates;
                state.candidates = candidates;
                state.stun_verified = stun_verified;
                state.sniper_endpoint = sniper_endpoint.filter(|ep| pref_wan.is_none_or(|wan| ep.ip() == wan));
                if known_cone {
                    state.select_cone_socket(main, pref_wan);
                }
                if state.candidates.is_empty() && !state.use_main_udp_sniper {
                    let peer_state = self.peers.get_mut(&peer).unwrap();
                    peer_state.punch = None;
                    peer_state.next_punch_attempt = Instant::now() + Duration::from_secs(8);
                    self.trace(
                        "punch_retry_scheduled",
                        serde_json::json!({"peer":peer.to_string(),"delay_ms":8000}),
                    );
                    return Ok(());
                }
                let candidates = state.candidates.clone();
                let details = serde_json::json!({"peer":peer.to_string(),"generation":generation.to_string(),
                    "sockets":state.sockets.len(),"stun_verified":stun_verified,"use_main_udp_sniper":state.use_main_udp_sniper,
                    "sniper_endpoint":state.sniper_endpoint,"alternate_sniper_endpoint":state.alternate_sniper_endpoint,"candidates":candidates});
                self.trace("punch_ready", details);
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
                let mut immediate_target_fire = None;
                if let Some(p) = self.peers.get_mut(&peer) {
                    let has_peer_sniper = p
                        .remote_plan
                        .as_ref()
                        .and_then(|r| r.sniper_endpoint)
                        .is_some();
                    if let Some(state) = p.punch.as_mut().filter(|s| s.generation == generation) {
                        if has_peer_sniper && state.sniper_endpoint.is_none() && !state.sockets.is_empty()
                        {
                            state.pending_target_warmup = true;
                            let fire_at = Instant::now() + Duration::from_millis(2);
                            state.fire_at = Some(fire_at);
                            immediate_target_fire = Some((generation, fire_at));
                        }
                    }
                }
                if let Some((my_gen, fire_at)) = immediate_target_fire {
                    self.schedule_punch_fire(peer, my_gen, fire_at);
                }
            }
            NetworkEvent::PunchPostWarmup {
                peer,
                generation,
                candidates,
            } => {
                if !self
                    .peers
                    .get(&peer)
                    .and_then(|p| p.punch.as_ref())
                    .is_some_and(|s| s.generation == generation)
                {
                    return Ok(());
                }
                self.trace(
                    "punch_post_warmup",
                    serde_json::json!({
                        "peer": peer.to_string(),
                        "generation": generation.to_string(),
                        "candidates": candidates,
                    }),
                );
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
                let physical_v4 = self.egress_v4();
                let one_way_ms = self
                    .peers
                    .get(&peer)
                    .map(|p| {
                        p.relay_one_way_ms(
                            &self.relay_statuses,
                            self.config.allow_loopback_candidates,
                        )
                    })
                    .unwrap_or(35);
                let mut sync_to_send: Option<punch::SyncMessage> = None;
                let mut extra_fire: Option<(u64, Instant)> = None;
                if let Some(p) = self.peers.get_mut(&peer) {
                    if p.needs_direct_upgrade(self.config.transport.as_deref()) {
                        let rem_sync = p
                            .remote_plan
                            .as_ref()
                            .filter(|r| r.sync_v2)
                            .map(|r| r.generation);
                        if let Some(state) =
                            p.punch.as_mut().filter(|s| s.generation == generation)
                        {
                            state.post_warmup_received = true;
                            for &ep in &candidates {
                                if let Some(existing) = state
                                    .post_candidates
                                    .iter_mut()
                                    .find(|a| a.ip() == ep.ip() && (a.port() & !63) == (ep.port() & !63))
                                {
                                    if ep.port() > existing.port() {
                                        *existing = ep;
                                    }
                                } else if state.post_candidates.len() < 20 {
                                    state.post_candidates.push(ep);
                                }
                            }
                            // Now that `STUN_after` has bracketed the initial 48-socket PBA block,
                            // expand the remaining birthday sockets (`48..256`) for full random-CGNAT coverage.
                            if !test_fixture_any
                                && state.role == punch::PunchRole::SymmetricTarget
                                && state.sockets.len() < punch::SYMMETRIC_TARGET_SOCKETS
                            {
                                let prev_len = state.sockets.len();
                                let (more_socks, more_readers) = punch::expand_birthday_sockets(
                                    prev_len,
                                    punch::SYMMETRIC_TARGET_SOCKETS,
                                    physical_v4,
                                    &self.punch_slots,
                                    &self.event_tx,
                                    &state.cancel,
                                );
                                if !more_socks.is_empty() {
                                    state.sockets.extend(more_socks);
                                    state.readers.extend(more_readers);
                                    state.pending_extra_target_from = Some(prev_len);
                                    let fire_at = Instant::now() + Duration::from_millis(2);
                                    extra_fire = Some((generation, fire_at));
                                }
                            }
                            if let Some(rem_gen) = rem_sync {
                                if !state.post_candidates.is_empty() {
                                    sync_to_send = Some(punch::SyncMessage {
                                        sender_generation: None,
                                        generation: rem_gen,
                                        action: punch::SyncAction::TargetReady,
                                        fire_after_ms: 5,
                                        post_candidates: state.post_candidates.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
                if let Some(msg) = sync_to_send {
                    self.send_punch_sync(peer, &msg, one_way_ms).await;
                }
                if let Some((my_gen, fire_at)) = extra_fire {
                    self.schedule_punch_fire(peer, my_gen, fire_at);
                }
            }
            NetworkEvent::PairPulse { peer, local_generation, remote_generation, transaction, index } => {
                self.pulse_pair(peer, local_generation, remote_generation, transaction, index).await;
            }
            NetworkEvent::PunchFire { peer, generation } => {
                let matches_gen = self
                    .peers
                    .get(&peer)
                    .and_then(|p| p.punch.as_ref())
                    .is_some_and(|s| s.generation == generation);
                if matches_gen {
                    let mut sync_budget = 256usize;
                    self.punch_tick(peer, &mut sync_budget).await;
                }
            }
            NetworkEvent::TcpStun { sample, network } => {
                if network.is_cancelled()
                    || sample.local.port() != self.tcp_port_local
                    || sample.at < self.network_changed_at
                {
                    return Ok(());
                }
                self.trace("tcp_stun_mapping", serde_json::json!({
                    "local": sample.local, "server": sample.server, "mapping": sample.mapped,
                    "sample_ms": sample.at.saturating_duration_since(self.started).as_millis() as u64,
                }));
                let previous = self.local_profile.clone();
                self.tcp_observations
                    .record(sample, &mut self.local_profile);
                if previous != self.local_profile {
                    self.profile_revision += 1;
                }
                self.add_tcp_candidate(sample.mapped)?;
            }
            NetworkEvent::PortMapped {
                network,
                udp,
                tcp,
                wan_ip,
                double_nat,
                backend,
            } => {
                if network.is_cancelled() {
                    return Ok(());
                }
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
            Control::Peers {
                peers,
                room_owner,
                room_turbo_mode,
            } => {
                if room_owner.is_some() {
                    self.room_owner = room_owner;
                }
                if self.turbo_mode != room_turbo_mode {
                    self.turbo_mode = room_turbo_mode;
                    if room_turbo_mode {
                        let now = Instant::now();
                        for peer in self.peers.values_mut() {
                            if !peer.agreement.has_direct_primary() {
                                peer.next_punch_attempt = now;
                                if let Some(state) = &mut peer.punch {
                                    state.renewal.next_at = now;
                                }
                            }
                        }
                    }
                    self.trace(
                        "room_turbo_synced",
                        serde_json::json!({"enabled": room_turbo_mode}),
                    );
                }
                let res = self.update_peers(peers);
                self.snapshot();
                res
            }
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
            Control::TimeSyncPong {
                seq,
                client_tx_ms,
                relay_rx_ms,
                relay_tx_ms,
                observed_ttl,
            } => {
                let rx_ms = self.relay_clock.local_now_ms();
                let (rtt_ms, offset_ms, uncertainty_ms) = self.relay_clock.record_pong(
                    client_tx_ms,
                    relay_rx_ms,
                    relay_tx_ms,
                    rx_ms,
                    observed_ttl,
                );
                self.conntrack_guard.record_success();
                if seq <= 5 || seq % 10 == 0 {
                    self.trace(
                        "timesync_pong",
                        serde_json::json!({
                            "seq": seq,
                            "rtt_ms": rtt_ms,
                            "offset_ms": offset_ms,
                            "uncertainty_ms": uncertainty_ms,
                            "observed_ttl": observed_ttl
                        }),
                    );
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
        let mut changed = false;
        for candidates in [&mut self.advert.udp, &mut self.advert.quic] {
            if candidates.contains(&address) {
                continue;
            }
            if candidates.len() >= d2d_protocol::MAX_CANDIDATES {
                let duplicate = (4..candidates.len()).find(|&i| {
                    let ip = candidates[i].ip();
                    candidates.iter().filter(|a| a.ip() == ip).count() > 1
                });
                candidates.remove(duplicate.unwrap_or(8));
            }
            candidates.push(address);
            changed = true;
        }
        if changed {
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
        p.held_tcp.cancel_pending();
        let selected_port = p
            .scheduler
            .selected
            .as_ref()
            .map(|k| k.local_port)
            .unwrap_or(0);
        let mut keep: HashSet<_> = p
            .routes
            .keys()
            .filter(|k| k.local_port != 0)
            .map(|k| k.local_port)
            .collect();
        if selected_port == 0 && p.discovery_done && keep.is_empty() {
            p.punch = None;
            return;
        }
        let Some(state) = &mut p.punch else { return };
        if state.sniper_endpoint.is_some()
            && !state.use_main_udp_sniper
            && let Some(local) = state
                .sockets
                .first()
                .and_then(|sock| sock.local_addr().ok())
        {
            keep.insert(local.port());
        }
        if selected_port == 0 && !p.discovery_done {
            keep.extend(
                state
                    .sockets
                    .iter()
                    .take(punch::SOCKETS_PER_PEER)
                    .filter_map(|s| s.local_addr().ok().map(|a| a.port())),
            );
        }
        if selected_port != 0 {
            keep.insert(selected_port);
        }
        state
            .sockets
            .retain(|s| s.local_addr().is_ok_and(|a| keep.contains(&a.port())));
        state
            .readers
            .retain(|reader| reader.local.is_some_and(|ep| keep.contains(&ep.port())));
        state.renewal.sockets.retain(|entry| entry.socket.local_addr().is_ok_and(|a| keep.contains(&a.port())));
        state.sequence.release_unused(&keep);
        state.pair.release_unused(&keep);
        if state.sockets.is_empty() && !state.use_main_udp_sniper && state.renewal.sockets.is_empty() && state.sequence.held.is_none() {
            p.punch = None;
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
                    let mut old_ips: Vec<IpAddr> = peer
                        .advert
                        .udp
                        .iter()
                        .chain(&peer.advert.tcp)
                        .map(SocketAddr::ip)
                        .collect();
                    old_ips.sort();
                    old_ips.dedup();
                    let mut new_ips: Vec<IpAddr> = advert
                        .udp
                        .iter()
                        .chain(&advert.tcp)
                        .map(SocketAddr::ip)
                        .collect();
                    new_ips.sort();
                    new_ips.dedup();
                    let ip_set_changed = old_ips != new_ips;
                    peer.held_tcp.withdraw(&advert.tcp);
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
                        #[cfg(test)]
                        let force_restart = self.candidate_override;
                        #[cfg(not(test))]
                        let force_restart = false;
                        // Do not re-trigger aggressive discovery bursts every 20s when a Symmetric
                        // CGNAT peer merely appends another ephemeral port on the same blade IP set
                        // while hole-punching is already active (prevents campus conntrack saturation).
                        if peer.session.is_some()
                            && (force_restart
                                || ip_set_changed
                                || peer.punch.is_none()
                                || peer.agreement.has_direct_primary())
                        {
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
                    interface_probe_cursor: 0,
                    predicted: Vec::new(),
                    prediction_sent: HashMap::new(),
                    discovery_probes_sent: 0,
                    discovery_probes_timeout: 0,
                    discovery_probes_ok: 0,
                    dial_fail_logged: 0,
                    keepalives_sent: 0,
                    punch: None,
                    next_punch_attempt: before,
                    remote_plan: None,
                    remote_profile: None,
                    profile_sent_rev: 0,
                    last_profile_sent: before,
                    last_plan_rx: before,
                    last_tcp_punch: before,
                    tcp_punch_round: 0,
                    tcp_punch_rx_round: 0,
                    held_tcp: Default::default(),
                    dead_tcp_targets: HashMap::new(),
                    direct_established: CancellationToken::new(),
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
                    last_rates: (Instant::now(), 0, 0),
                    v2_reliable: punch_engine::ReliablePunchQueue::default(),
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
        if self.block_main_udp && route.main_udp().is_some()
        {
            return Ok(()); // Interface-only fixture drops packets on the main UDP path.
        }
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
        if let Some(gateway) = &self.sequence_network
            && let Route::PunchedUdp { socket, address } = route
        {
            gateway.send(socket.clone(), *address, &packet, self.event_tx.clone()).await?;
            return Ok(());
        }
        #[cfg(test)]
        if let Some(gateway) = &self.nat_fixture {
            if let Route::PunchedUdp { socket, address } = route {
                gateway
                    .send(socket.clone(), *address, &packet, self.event_tx.clone())
                    .await?;
                return Ok(());
            }
            if route.main_udp().is_some() {
                return Ok(());
            }
        }
        match route {
            Route::Udp(a) => {
                self.udp.send_to(&packet, *a).await?;
            }
            Route::UdpFrom { address, local_ip } => {
                self.udp.send_to_from(&packet, *address, Some(*local_ip)).await?;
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
            if route.main_udp().is_some_and(|(a, _)| a.is_ipv6()) {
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
                self.record_udp_observation("native-relay".into(), observed);
                return self.add_udp_candidate(observed);
            }
            ensure!(kind == crypto::RELAY_DATA, "unknown relay packet");
            bytes = Bytes::copy_from_slice(payload);
            route = Route::RelayUdp;
        }
        #[cfg(test)]
        ensure!(!self.block_main_udp || route.main_udp().is_none(), "injected main UDP outage");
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
                if route.key().kind.is_direct() {
                    if let Route::Tcp { address, connection_id, .. } = &route
                        && let Some(attempt) = peer.held_tcp.authenticated(*connection_id, *address) {
                        let mut detail = attempt.detail(h.source, "authenticated");
                        detail["connection_id"] = connection_id.to_string().into();
                        self.log.lock().unwrap().record("tcp_held_connect", detail);
                    }
                    peer.direct_established.cancel();
                }
                let witness_target = match &route {
                    Route::Udp(addr) | Route::UdpFrom { address: addr, .. } | Route::PunchedUdp { address: addr, .. }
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
                    let socket_port = match &route {
                        Route::Udp(_) | Route::UdpFrom { .. } => self.udp.local_addr()?.port(),
                        _ => route.key().local_port,
                    };
                    self.trace("direct_udp_received", serde_json::json!({"peer": h.source.to_string(),
                        "endpoint": observed_ep, "local_port": socket_port, "main_socket": route.main_udp().is_some(),
                        "local_ip": route.main_udp().and_then(|(_, ip)| ip)}));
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
                        let frame::Probe::Ping(nonce) = frame::Probe::decode(&payload)? else { unreachable!() };
                        let pong = frame::Probe::Pong(nonce).encode();
                        let reply_route = route.clone();
                        self.send_payload(h.source, &pong, Some(reply_route)).await?;
                        self.observe_pair_ping(h.source, nonce, &route).await;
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
                            let rev_ping = frame::Probe::Ping(rev_nonce).encode();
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
                        let frame::Probe::Pong(nonce) = frame::Probe::decode(&payload)? else { unreachable!() };
                        if let Some((path, sent, keepalive)) =
                            self.probes.remove(&(h.source, nonce))
                        {
                            let now = self.now_ms();
                            if !keepalive {
                                self.trace("probe_reply",serde_json::json!({"peer":h.source.to_string(),"transport":route.key().kind.as_str(),"sent_endpoint":path.endpoint,"actual_endpoint":route.key().endpoint,"rtt_ms":sent.elapsed().as_secs_f64()*1000.0}));
                            }
                            let actual = route.key();
                            ensure!(self.check_pair_pong(h.source, nonce, &path, &actual), "paired reply arrived on a different socket");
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
                        // Immediately accept a dynamic ConeSniper upgrade (`sniper_endpoint` becoming
                        // `Some(...)` after late `NatReport` / multi-STUN observation) without waiting
                        // for the 4-second anti-churn cooldown.
                        let is_sniper_upgrade = plan.sniper_endpoint.is_some()
                            && p.remote_plan.as_ref().is_some_and(|old| {
                                old.generation != plan.generation
                                    && (old.sniper_endpoint != plan.sniper_endpoint
                                        || old.alternate_sniper_endpoint != plan.alternate_sniper_endpoint)
                            });
                        let expected_response = p.punch.as_ref().is_some_and(|s| {
                            s.role == punch::PunchRole::ConeSniper
                                && s.renewal.round > 0
                                && plan.renewal_round == Some(s.renewal.round)
                                && plan.sniper_endpoint.is_none()
                        }) && p.remote_plan.as_ref().is_some_and(|old| {
                            old.generation != plan.generation
                                && old.renewal_round != plan.renewal_round
                        });
                        let renewing_target = plan.sniper_endpoint.is_some()
                            && plan.renewal_round.is_some_and(|round| round > 0)
                            && p.punch
                                .as_ref()
                                .is_some_and(|s| s.role == punch::PunchRole::SymmetricTarget);
                        let accepts_plan = p.needs_direct_upgrade(self.config.transport.as_deref())
                            && (p.remote_plan.is_none()
                                || p.remote_plan.as_ref().is_some_and(|old| old.paired_checks && old.easy_sequence.is_none()
                                    && plan.generation == old.generation.wrapping_add(1)
                                    && plan.easy_sequence.and_then(|proof| proof.next()).is_some_and(|(step,_)|
                                        p.remote_profile.as_ref().and_then(easy_sequence::reported_step) == Some(step)))
                                || is_sniper_upgrade
                                || expected_response
                                || (p
                                    .remote_plan
                                    .as_ref()
                                    .is_some_and(|old| old.generation != plan.generation)
                                    && p.last_plan_rx.elapsed() >= Duration::from_secs(4)));
                        self.trace("punch_plan_received", serde_json::json!({"peer":h.source.to_string(),"generation":plan.generation.to_string(),"renewal_round":plan.renewal_round,"sniper_endpoint":plan.sniper_endpoint,"alternate_sniper_endpoint":plan.alternate_sniper_endpoint,"sync_v2":plan.sync_v2,"sniper_upgrade":is_sniper_upgrade,"candidates":plan.candidates,"valid":valid,"accepted":valid && accepts_plan}));
                        ensure!(valid, "unadvertised punch target");
                        if accepts_plan {
                            let one_way_ms = self.peers[&h.source]
                                .relay_one_way_ms(&self.relay_statuses, self.config.allow_loopback_candidates);
                            let plan_sync_v2 = plan.sync_v2;
                            let plan_gen = plan.generation;
                            let has_peer_sniper = plan.sniper_endpoint.is_some();
                            let mut stage_start_tx: Option<(punch::SyncMessage, u64, Instant)> =
                                None;
                            let mut immediate_fire: Option<(u64, Instant)> = None;
                            {
                                let p = self.peers.get_mut(&h.source).unwrap();
                                p.last_plan_rx = Instant::now();
                                p.remote_plan = Some(plan);
                                if let Some(state) = &mut p.punch {
                                    if has_peer_sniper
                                        && state.sniper_endpoint.is_none()
                                        && !state.sockets.is_empty()
                                        && !renewing_target
                                        && (state.role != punch::PunchRole::SymmetricTarget || is_sniper_upgrade)
                                    {
                                        state.role = punch::PunchRole::SymmetricTarget;
                                        state.pending_target_warmup = true;
                                        if is_sniper_upgrade {
                                            state.post_candidates.clear();
                                            state.post_warmup_sampled = false;
                                            state.post_warmup_received = false;
                                            state.post_expansion_sampled = false;
                                            state.pending_extra_target_from = None;
                                        }
                                        state.feistel_cursor = 0;
                                        let fire_at = Instant::now() + Duration::from_millis(2);
                                        state.fire_at = Some(fire_at);
                                        immediate_fire = Some((state.generation, fire_at));
                                    } else if has_peer_sniper
                                        && state.sniper_endpoint.is_some()
                                        && (!state.sockets.is_empty() || state.use_main_udp_sniper)
                                    {
                                        // Both peers are Cone (one or both upgraded late): fire immediately
                                        // from `my_sniper` to `peer_sniper` for 1-RTT crossing.
                                        let fire_at = Instant::now() + Duration::from_millis(2);
                                        state.fire_at = Some(fire_at);
                                        immediate_fire = Some((state.generation, fire_at));
                                    } else if plan_sync_v2
                                        && !state.stage1_synced
                                        && state.attempts == 0
                                    {
                                        if self.identity.id > h.source && state.announced {
                                            state.stage1_synced = true;
                                            let margin_ms = 15u32;
                                            let fire_at = Instant::now()
                                                + Duration::from_millis(
                                                    one_way_ms + u64::from(margin_ms),
                                                );
                                            state.fire_at = Some(fire_at);
                                            stage_start_tx = Some((
                                                punch::SyncMessage {
                                                    sender_generation: None,
                                                    generation: plan_gen,
                                                    action: punch::SyncAction::StageStart,
                                                    fire_after_ms: margin_ms,
                                                    post_candidates: Vec::new(),
                                                },
                                                state.generation,
                                                fire_at,
                                            ));
                                        } else if self.identity.id < h.source {
                                            let hold_until = Instant::now()
                                                + Duration::from_millis(
                                                    (one_way_ms * 2 + 75).min(240),
                                                );
                                            state.fire_at = Some(hold_until);
                                            immediate_fire = Some((state.generation, hold_until));
                                        }
                                    }
                                }
                            }
                            if let Some((msg, my_gen, fire_at)) = stage_start_tx {
                                self.send_punch_sync(h.source, &msg, one_way_ms).await;
                                self.schedule_punch_fire(h.source, my_gen, fire_at);
                            } else if let Some((my_gen, fire_at)) = immediate_fire {
                                self.schedule_punch_fire(h.source, my_gen, fire_at);
                            }
                            let queued = self
                                .peers
                                .get_mut(&h.source)
                                .and_then(|p| p.punch.as_mut())
                                .and_then(|s| s.early_ready.take_if(|msg| {
                                    msg.sender_generation.is_none_or(|g| g == plan_gen)
                                }));
                            if let Some(msg) = queued {
                                self.receive_punch_sync(h.source, msg);
                            }
                        }
                    }
                    d2d_protocol::rendezvous::MESSAGE => {
                        ensure!(matches!(route, Route::RelayTcp), "invalid paired-check control route");
                        let check = d2d_protocol::rendezvous::Check::decode(&payload)?;
                        self.receive_pair_check(h.source, check).await;
                    }
                    PUNCH_SYNC => {
                        ensure!(payload.len() <= 2048, "oversized punch sync");
                        let sync_msg: punch::SyncMessage = serde_json::from_slice(&payload[1..])?;
                        self.receive_punch_sync(h.source, sync_msg);
                    }
                    PUNCH_V2_PROBE_TAG => {
                        let probe = PunchProbeV2::decode(&payload)?;
                        if let Some(addr) = route.remote_addr() {
                            if addr.is_ipv4() {
                                self.blade_affinity.record_hit(h.source, addr.ip());
                            }
                        }
                        if !probe.is_pong {
                            // EasyTier Observer reverse-reply: bounce Pong immediately back to the
                            // exact observed source SocketAddr so Asymmetric/CGNAT pinholes open.
                            let pong = PunchProbeV2 {
                                is_pong: true,
                                relay_ts_ms: (self.relay_clock.relay_now_ms() & 0xffff_ffff) as u32,
                                ..probe
                            }
                            .encode();
                            let _ = self.send_payload(h.source, &pong, Some(route.clone())).await;
                        }
                    }
                    PUNCH_V2_CONTROL_TAG => {
                        let msg = PunchV2Msg::decode(&payload)?;
                        match msg {
                            PunchV2Msg::ScheduleProposal {
                                session_id, seq, ..
                            } => {
                                let (_, unc, _) = self.relay_clock.stats();
                                let ack = PunchV2Msg::ScheduleAck {
                                    session_id,
                                    seq,
                                    accepted: true,
                                    local_clock_uncertainty_ms: unc,
                                };
                                if let Ok(wire) = ack.encode() {
                                    let _ = self.send_payload(h.source, &wire, Some(Route::RelayTcp)).await;
                                }
                            }
                            PunchV2Msg::ScheduleAck { seq, .. }
                            | PunchV2Msg::BracketAck { seq, .. } => {
                                if let Some(p) = self.peers.get_mut(&h.source) {
                                    p.v2_reliable.ack(seq);
                                }
                            }
                            PunchV2Msg::BracketReport {
                                session_id,
                                window_id,
                                seq,
                                pre_samples,
                                post_samples,
                                blades,
                                pba_blocks,
                                drift_per_sec,
                                ..
                            } => {
                                let ack = PunchV2Msg::BracketAck {
                                    session_id,
                                    window_id,
                                    seq,
                                };
                                if let Ok(wire) = ack.encode() {
                                    let _ = self.send_payload(h.source, &wire, Some(Route::RelayTcp)).await;
                                }
                                let preferred = self.blade_affinity.preferred_blade(&h.source);
                                if let Some(p) = self.peers.get_mut(&h.source) {
                                    let targets = punch_engine::build_bracket_targets(
                                        &pre_samples,
                                        &post_samples,
                                        &blades,
                                        &pba_blocks,
                                        drift_per_sec,
                                        1000,
                                        preferred,
                                        p.remote_profile.as_ref(),
                                        512,
                                    );
                                    if let Some(state) = &mut p.punch {
                                        for ep in post_samples {
                                            if !state.post_candidates.contains(&ep)
                                                && state.post_candidates.len() < 48
                                            {
                                                state.post_candidates.push(ep);
                                            }
                                        }
                                        for ep in targets {
                                            if !state.priority_targets.contains(&ep)
                                                && state.priority_targets.len() < 1024
                                            {
                                                state.priority_targets.push(ep);
                                            }
                                        }
                                        state.post_warmup_received = true;
                                    }
                                }
                            }
                            PunchV2Msg::Capability(_) | PunchV2Msg::Abort { .. } => {}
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
                            let (phys_v4, phys_if) = self.egress_v4_for(target_tcp);
                            tokio::spawn(async move {
                                if let Ok(Ok(stream)) = tokio::time::timeout(
                                    Duration::from_millis(1200),
                                    net_env::connect_tcp_direct(target_tcp, phys_v4, phys_if),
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
                        let received_at = Instant::now();
                        let sync: tcp_punch::TcpPunchSync = serde_json::from_slice(&payload[1..])?;
                        let allows_tcp = self
                            .config
                            .transport
                            .as_deref()
                            .is_none_or(|t| t == "tcp");
                        let p = self.peers.get_mut(&h.source).unwrap();
                        if sync.round == 0 || sync.scope.is_some_and(|scope| scope != p.agreement.scope) {
                            return Ok(());
                        }
                        let coordinator = self.identity.id < h.source;
                        let is_reply_to_our_sync = coordinator
                            && sync.round != 0
                            && sync.round == p.tcp_punch_round
                            && p.tcp_punch_rx_round != sync.round;
                        let new_request = !coordinator
                            && !sync.sync_ack
                            && sync.round != p.tcp_punch_rx_round
                            && (sync.scope.is_none() || sync.round > p.tcp_punch_rx_round)
                            && p.last_tcp_punch.elapsed() >= Duration::from_secs(6);
                        if allows_tcp
                            && !p.agreement.has_direct_primary()
                            && (is_reply_to_our_sync || new_request)
                        {
                            self.trace(
                                "tcp_punch_sync_rx",
                                serde_json::json!({
                                    "peer": h.source.to_string(),
                                    "round": sync.round,
                                    "stable_endpoint": sync.stable_endpoint,
                                    "reverse_listener": sync.reverse_listener,
                                    "role_hint": sync.role_hint,
                                    "fire_after_ms": sync.fire_after_ms,
                                    "sync_ack": sync.sync_ack,
                                    "candidates": sync.candidates,
                                }),
                            );
                            let allow_lo = self.config.allow_loopback_candidates;
                            let has_global_v6 = self
                                .local_env
                                .local_ips
                                .iter()
                                .any(|ip| ip.is_ipv6() && discovery::public_ip(*ip));
                            let one_way_ms = self.peers[&h.source]
                                .relay_one_way_ms(&self.relay_statuses, allow_lo);
                            let p = self.peers.get_mut(&h.source).unwrap();
                            let suppressed_targets = p.active_suppressed_tcp();
                            let direct_established = p.direct_established.clone();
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
                                    && (has_global_v6 || a.is_ipv4() || !discovery::public_ip(a.ip()))
                                    && (discovery::public_ip(a.ip())
                                        || (allow_lo && a.ip().is_loopback()))
                                    && allowed_peer_ips.contains(&a.ip())
                            };
                            let peer_reverse = sync.advertised_listener(
                                p.remote_profile.as_ref().and_then(|profile| profile.upnp_tcp),
                                &p.advert.tcp,
                                |ep| is_valid_peer_ep(ep) && !suppressed_targets.contains(ep),
                            );
                            let held_candidates = sync.held_endpoints(peer_reverse, p.remote_profile.as_ref(), &p.advert.tcp,
                                |ep| is_valid_peer_ep(ep) && !suppressed_targets.contains(ep));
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
                                .filter(|a| is_valid_peer_ep(a) && !suppressed_targets.contains(a))
                                .or_else(|| {
                                    p.remote_profile
                                        .as_ref()
                                        .and_then(|rp| rp.upnp_tcp)
                                        .filter(|a| {
                                            is_valid_peer_ep(a) && !suppressed_targets.contains(a)
                                        })
                                })
                                .or_else(|| {
                                    p.remote_profile
                                        .as_ref()
                                        .filter(|rp| rp.tcp_mapping == "endpoint_independent")
                                        .and_then(|_| {
                                            valid_tcp
                                                .iter()
                                                .copied()
                                                .find(|a| {
                                                    a.is_ipv4() && !suppressed_targets.contains(a)
                                                })
                                        })
                                });
                            let is_initiator = self.identity.id < h.source;
                            let mut targets = tcp_punch::expand_tcp_targets_filtered(
                                &valid_tcp,
                                p.remote_profile.as_ref(),
                                is_initiator,
                                36,
                                Some(&suppressed_targets),
                            );
                            if targets.is_empty() && !valid_tcp.is_empty() {
                                targets = tcp_punch::expand_tcp_targets_with_profile(
                                    &valid_tcp,
                                    p.remote_profile.as_ref(),
                                    is_initiator,
                                    36,
                                );
                            }
                            let local_v4 = self.egress_v4();
                            let local_v6 = self.local_env.local_ips.iter().find_map(|ip| match ip {
                                IpAddr::V6(v6) => Some(*v6),
                                _ => None,
                            });
                            let (reply_candidates, my_stable, my_listener) =
                                self.effective_local_tcp_candidates(allow_lo);
                            let role = if my_stable.is_some() && peer_stable.is_none() {
                                tcp_punch::TcpPunchRole::ConeOpener
                            } else if my_stable.is_none() && peer_stable.is_some() {
                                tcp_punch::TcpPunchRole::SymmetricDialer
                            } else {
                                tcp_punch::TcpPunchRole::Simultaneous
                            };
                            let use_low_ttl = !allow_lo;
                            let resp_fire_after_ms: u32 = if use_low_ttl { 45 } else { 15 };
                            let reference_at = if !is_initiator {
                                let reply_sync = tcp_punch::TcpPunchSync {
                                    round: sync.round,
                                    scope: sync.scope,
                                    candidates: reply_candidates,
                                    stable_endpoint: my_stable,
                                    reverse_listener: my_listener,
                                    role_hint: role,
                                    fire_after_ms: resp_fire_after_ms,
                                    sync_ack: true,
                                };
                                let mut msg = vec![TCP_PUNCH_SYNC];
                                msg.extend_from_slice(&serde_json::to_vec(&reply_sync)?);
                                let sent = self.send_payload(h.source, &msg, Some(Route::RelayTcp)).await.is_ok();
                                let queued_at = Instant::now();
                                self.trace(
                                    "tcp_punch_sync_tx",
                                    serde_json::json!({
                                        "peer": h.source.to_string(),
                                        "round": sync.round,
                                        "stable_endpoint": my_stable,
                                        "reverse_listener": my_listener,
                                        "sent": sent,
                                        "one_way_ms": one_way_ms,
                                        "fire_after_ms": resp_fire_after_ms,
                                        "sync_ack": true,
                                    }),
                                );
                                if !sent { return Ok(()); }
                                queued_at
                            } else { received_at };
                            let p = self.peers.get_mut(&h.source).unwrap();
                            p.last_tcp_punch = Instant::now();
                            p.tcp_punch_rx_round = sync.round;
                            let fire_delay = if !is_initiator {
                                Duration::from_millis(one_way_ms + u64::from(resp_fire_after_ms))
                            } else if sync.sync_ack || sync.fire_after_ms > 0 {
                                Duration::from_millis(u64::from(sync.fire_after_ms).clamp(5, 250))
                            } else {
                                Duration::from_millis(10)
                            };
                            let initial_delay = (reference_at + fire_delay).saturating_duration_since(Instant::now());
                            if !targets.is_empty() || peer_stable.is_some() || peer_reverse.is_some() {
                                if sync.scope.is_some() && !allow_lo && my_listener.is_none() {
                                    self.tcp_observations.refresh_before_next_round(
                                        SocketAddr::from((local_v4.unwrap_or(Ipv4Addr::UNSPECIFIED), self.tcp_port_local)),
                                        tokio::time::Instant::now() + Duration::from_secs(10),
                                        self.event_tx.clone(), self.network_cancel.clone(), direct_established.clone(),
                                    );
                                }
                                let mut params = tcp_punch::TcpPunchParams {
                                    round: sync.round,
                                    peer: h.source,
                                    local_v4,
                                    local_v6,
                                    tcp_port: self.tcp_port_local,
                                    role, peer_stable, reverse_listener: peer_reverse,
                                    targets, suppressed_targets, held: Default::default(),
                                    initial_delay, use_low_ttl, double_nat: self.local_profile.double_nat,
                                    observed_ttl: self.relay_clock.stats().2,
                                    turbo_mode: self.turbo_mode,
                                    direct_established,
                                };
                                if let Some(scope) = sync.scope.filter(|&scope| scope != 0 && p.agreement.ready) {
                                    params.held = p.held_tcp.reconcile(&params, scope, &held_candidates,
                                        &self.held_tcp_slots, &self.event_tx, &self.network_cancel);
                                }
                                tcp_punch::spawn_tcp_punch(params, self.event_tx.clone(), self.cancel.clone());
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
                                    self.record_udp_observation(format!("peer-{}", h.source), ep);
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
        let timesync_due = if self.timesync_burst_left > 0 {
            self.last_timesync.elapsed() >= Duration::from_millis(180)
        } else {
            self.last_timesync.elapsed() >= Duration::from_secs(15)
        };
        if timesync_due {
            self.last_timesync = Instant::now();
            if self.timesync_burst_left > 0 {
                self.timesync_burst_left -= 1;
            }
            let (seq, client_tx_ms) = self.relay_clock.next_ping();
            let _ = self.control(Control::TimeSyncPing { seq, client_tx_ms });
        }
        let now_retransmit = Instant::now();
        let mut retransmits: Vec<(NodeId, Vec<u8>)> = Vec::new();
        for (&pid, p) in &mut self.peers {
            for msg in p.v2_reliable.due_retransmits(now_retransmit) {
                if let Ok(wire) = msg.encode() {
                    retransmits.push((pid, wire));
                }
            }
        }
        for (pid, wire) in retransmits {
            let _ = self.send_payload(pid, &wire, Some(Route::RelayTcp)).await;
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
        } else if self.tick == 22
            && self.local_profile.tcp_public.is_empty()
            && !self.peers.is_empty()
        {
            self.launch_tcp_stun();
        }
        if self.tick % 10 == 0 {
            self.refresh_peer_relays()?;
        }
        if self.tick % 25 == 0 {
            let refreshed_env = net_env::discover_local_endpoints(
                self.config.ip.cidr,
                self.config.allow_loopback_candidates,
            );
            self.refresh_network(refreshed_env)?;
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
        let mut interface_budget = 4usize;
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
                    let payload = frame::Probe::Ping(nonce).encode();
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
                    // Avoid churning `Control::Advertise` every 20s on Symmetric CGNAT once
                    // dedicated hole-punching is already active (`observed` already populated).
                    if self.observed.is_empty()
                        || punch::is_cone_mapping(&self.local_profile.mapping)
                    {
                        self.launch_stun();
                    }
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
            let known_cone = punch::is_cone_mapping(&self.local_profile.mapping)
                || self.observed_cone_mapping();
            let selected_punch_servers = self.select_punch_stun_servers(known_cone);
            let preferred_wan = self.preferred_wan_ip();
            let egress_v4 = self.egress_v4();
            let peer = self.peers.get_mut(&id).unwrap();
            if peer.punch.is_none()
                && Instant::now() >= peer.next_punch_attempt
                && !has_direct
                && peer.discovered.elapsed() > Duration::from_secs(3)
                && peer
                    .advert
                    .udp
                    .iter()
                    .any(|a| a.is_ipv4() && discovery::public_ip(a.ip()))
                && self.config.transport.as_deref().is_none_or(|p| p == "udp")
            {
                let servers = selected_punch_servers;
                if !servers.is_empty() || !fallback_ips.is_empty() {
                    let generation = rand::random();
                    self.log.lock().unwrap().record("punch_started", serde_json::json!({"peer":id.to_string(),"generation":format!("{generation}"),"servers":servers,"fallback_ips":fallback_ips,"preferred_wan":preferred_wan}));
                    let cancel = self.cancel.child_token();
                    punch::start(
                        id,
                        generation,
                        servers,
                        fallback_ips,
                        preferred_wan,
                        known_cone,
                        egress_v4,
                        self.event_tx.clone(),
                        self.punch_slots.clone(),
                        cancel.clone(),
                    );
                    peer.punch = Some(PunchState {
                        sequence: Default::default(),
                        pair: Default::default(),
                        bound_candidates: Vec::new(),
                        renewal: Renewal::default(),
                        generation,
                        sockets: Vec::new(),
                        candidates: Vec::new(),
                        sniper_endpoint: None,
                        alternate_sniper_endpoint: None,
                        stun_verified: false,
                        use_main_udp_sniper: false,
                        post_candidates: Vec::new(),
                        priority_targets: Vec::new(),
                        probed_priority: HashSet::new(),
                        priority_cursor: 0,
                        sniper_probes_sent: 0,
                        post_warmup_sampled: false,
                        post_warmup_received: false,
                        next_resize: Instant::now() + Duration::from_secs(2),
                        post_expansion_sampled: false,
                        pending_extra_target_from: None,
                        role: punch::PunchRole::Standard,
                        readers: Vec::new(),
                        cancel,
                        announced: false,
                        plan_resend_at: None,
                        attempts: 0,
                        birthday_expanded: false,
                        feistel_cursor: 0,
                        feistel_seed: rand::random(),
                        fire_at: None,
                        stage1_synced: false,
                        target_ready_rx: false,
                        early_ready: None,
                        target_wait_until: None,
                        pending_target_warmup: false,
                        stage4_synced: false,
                    });
                    if !peer.discovery_done {
                        peer.discovery_until = Instant::now() + Duration::from_secs(36);
                    }
                }
            }
            // Initiate coordinated public TCP traversal (ConeOpener/SymmetricDialer/Simultaneous) when UDP has not yet converged.
            let (my_tcp_cands, my_tcp_stable, my_tcp_listener) = self.effective_local_tcp_candidates(false);
            let peer = self.peers.get_mut(&id).unwrap();
            let peer_has_public_tcp = peer.advert.tcp.iter().any(|a| discovery::public_ip(a.ip()))
                || peer
                    .remote_profile
                    .as_ref()
                    .is_some_and(|rp| rp.upnp_tcp.is_some() || !rp.tcp_public.is_empty());
            if self.identity.id < id
                && !has_direct
                && peer.discovered.elapsed() >= Duration::from_secs(5)
                && peer.last_tcp_punch.elapsed() >= tcp_punch::ROUND_INTERVAL
                && self.config.transport.as_deref().is_none_or(|t| t == "tcp")
                && (peer_has_public_tcp || !my_tcp_cands.is_empty())
            {
                peer.last_tcp_punch = Instant::now();
                peer.tcp_punch_round += 1;
                let my_tcp = my_tcp_cands;
                if !my_tcp.is_empty() || peer_has_public_tcp {
                    let my_stable = my_tcp_stable;
                    let round = peer.tcp_punch_round;
                    let scope = Some(peer.agreement.scope);
                    let sync = tcp_punch::TcpPunchSync {
                        round,
                        scope,
                        candidates: my_tcp,
                        stable_endpoint: my_stable,
                        reverse_listener: my_tcp_listener,
                        role_hint: if my_stable.is_some() {
                            tcp_punch::TcpPunchRole::ConeOpener
                        } else {
                            tcp_punch::TcpPunchRole::Simultaneous
                        },
                        fire_after_ms: 0,
                        sync_ack: false,
                    };
                    let mut msg = vec![TCP_PUNCH_SYNC];
                    msg.extend_from_slice(&serde_json::to_vec(&sync)?);
                    let sent = self.send_payload(id, &msg, Some(Route::RelayTcp)).await.is_ok();
                    self.trace(
                        "tcp_punch_sync_tx",
                        serde_json::json!({
                            "peer": id.to_string(),
                            "round": round,
                            "stable_endpoint": my_stable,
                            "reverse_listener": my_tcp_listener,
                            "sent": sent,
                            "sync_ack": false,
                            "candidates": sync.candidates,
                        }),
                    );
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
            self.maintain_punch_renewal(id);
            self.maintain_easy_sequence(id);
            let peer = self.peers.get_mut(&id).unwrap();
            let plan = peer
                .punch
                .as_ref()
                .filter(|s| {
                    !s.candidates.is_empty()
                        && (!s.announced
                            || (!has_direct
                                && peer.needs_direct_upgrade(self.config.transport.as_deref())
                                && s.plan_resend_at.is_some_and(|at| at <= Instant::now())))
                })
                .map(|s| {
                    (
                        s.announced,
                        punch::Plan {
                            generation: s.generation,
                            candidates: s.candidates.clone(),
                            sniper_endpoint: s.sniper_endpoint,
                            alternate_sniper_endpoint: s.alternate_sniper_endpoint,
                            sync_v2: true,
                            paired_checks: true,
                            easy_sequence: s.sequence.held.as_ref().map(|held| held.evidence),
                            renewal_round: Some(s.renewal.round),
                            renewal_candidates: s
                                .renewal
                                .sockets
                                .iter()
                                .filter(|e| e.round == s.renewal.round)
                                .map(|e| e.mapped)
                                .collect(),
                        },
                    )
                });
            if let Some((retransmit, plan)) = plan {
                let mut payload = vec![PUNCH_PLAN];
                payload.extend_from_slice(&serde_json::to_vec(&plan)?);
                let result = self.send_payload(id, &payload, Some(Route::RelayTcp)).await;
                let sent = result.is_ok();
                self.trace("punch_plan_sent", serde_json::json!({"peer":id.to_string(),"generation":plan.generation.to_string(),"renewal_round":plan.renewal_round,"retransmit":retransmit,"candidate_count":plan.candidates.len(),"sniper_endpoint":plan.sniper_endpoint,"alternate_sniper_endpoint":plan.alternate_sniper_endpoint,"sync_v2":plan.sync_v2,"sent":sent,"error":result.err().map(|e|e.to_string())}));
                if !sent {
                    continue;
                }
                if let Some(state) = self.peers.get_mut(&id).and_then(|p| p.punch.as_mut()) {
                    state.announced = true;
                    if !retransmit && state.renewal.round == 0 {
                        state.renewal.next_at = Instant::now() + punch_renewal::retry_delay(0);
                    }
                    // The signed roster can arrive after an encrypted plan using a new IP.
                    // Re-send the same generation until the peer acknowledges it in a sync.
                    state.plan_resend_at =
                        Some(Instant::now() + Duration::from_secs(if retransmit { 30 } else { 5 }));
                }
                // If Responder announces its plan after Initiator's plan already arrived, issue
                // `StageStart` right away so both peers launch Stage 1-3 in lockstep.
                let one_way_ms = self.peers[&id]
                    .relay_one_way_ms(&self.relay_statuses, self.config.allow_loopback_candidates);
                let mut stage_start_tx: Option<(punch::SyncMessage, u64, Instant)> = None;
                if !retransmit && self.identity.id > id {
                    let p = self.peers.get_mut(&id).unwrap();
                    if let Some(rem) = p.remote_plan.as_ref().filter(|r| r.sync_v2) {
                        let rem_gen = rem.generation;
                        if let Some(state) = p
                            .punch
                            .as_mut()
                            .filter(|s| !s.stage1_synced && s.attempts == 0)
                        {
                            state.stage1_synced = true;
                            let margin_ms = 15u32;
                            let fire_at = Instant::now()
                                + Duration::from_millis(one_way_ms + u64::from(margin_ms));
                            state.fire_at = Some(fire_at);
                            stage_start_tx = Some((
                                punch::SyncMessage {
                                    sender_generation: None,
                                    generation: rem_gen,
                                    action: punch::SyncAction::StageStart,
                                    fire_after_ms: margin_ms,
                                    post_candidates: Vec::new(),
                                },
                                state.generation,
                                fire_at,
                            ));
                        }
                    }
                }
                if let Some((msg, my_gen, fire_at)) = stage_start_tx {
                    self.send_punch_sync(id, &msg, one_way_ms).await;
                    self.schedule_punch_fire(id, my_gen, fire_at);
                }
            }
            self.punch_tick(id, &mut punch_budget).await;
            self.start_pair_check(id).await;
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
                Route::Udp(address) | Route::UdpFrom { address, .. } if peer.predicted.contains(address) => {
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
            let interface_route = if !has_direct
                && self.tick % 5 == 0
                && interface_budget > 0
                && !self.secondary_udp.is_empty()
                && self.config.transport.as_deref().is_none_or(|t| t == "udp")
            {
                let destinations: Vec<_> = peer
                    .advert
                    .udp
                    .iter()
                    .copied()
                    .filter(SocketAddr::is_ipv4)
                    .collect();
                if destinations.is_empty() {
                    None
                } else {
                    let cursor = peer.interface_probe_cursor;
                    peer.interface_probe_cursor = cursor.wrapping_add(1);
                    let interface = &self.secondary_udp[cursor % self.secondary_udp.len()];
                    let address =
                        destinations[cursor / self.secondary_udp.len() % destinations.len()];
                    Some(Route::PunchedUdp {
                        socket: interface.socket.clone(),
                        address,
                    })
                }
            } else {
                None
            };
            {
                for (route, extra) in routes
                    .into_iter()
                    .map(|r| (r, false))
                    .chain(interface_route.map(|r| (r, true)))
                {
                    if !extra && probe_budget == 0 {
                        continue;
                    }
                    if self
                        .probes
                        .iter()
                        .any(|((peer, _), (path, _, _))| *peer == id && *path == route.key())
                    {
                        continue;
                    }
                    if extra {
                        interface_budget -= 1
                    } else {
                        probe_budget -= 1
                    }
                    let nonce = rand::random::<u64>();
                    let ping = frame::Probe::Ping(nonce).encode();
                    let path = route.key();
                    if let Some((address, _)) = route.main_udp() {
                        let peer = self.peers.get_mut(&id).unwrap();
                        if peer.predicted.contains(&address) {
                            *peer.prediction_sent.entry(address).or_default() += 1;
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
        let mut quic = discovery::ordered_candidates(&advert.quic, has_global_v6);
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
        let mut tcp: Vec<SocketAddr> = discovery::ordered_candidates(&advert.tcp, has_global_v6)
            .into_iter()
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
            let (phys_v4, phys_if) = self.egress_v4_for(address);
            let events = self.event_tx.clone();
            let cancel = self.cancel.clone();
            let peer = advert.id;
            tokio::spawn(async move {
                let _slot = slot;
                tokio::select! {_=cancel.cancelled()=>{},result=tokio::time::timeout(Duration::from_secs(3),net_env::connect_tcp_direct(address,phys_v4,phys_if))=>match result {Ok(Ok(stream))=>{if let Ok(route)=transport::spawn_tcp(stream,events.clone(),cancel.clone()){let _=events.send(NetworkEvent::RouteReady{peer,route}).await;}},other=>if log_failures {let _=events.send(NetworkEvent::Diagnostic{kind:"tcp_dial_failed".into(),detail:serde_json::json!({"peer":peer.to_string(),"endpoint":address.to_string(),"error":format!("{other:?}")})}).await;}}}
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
    fn refresh_network(&mut self, fresh: net_env::LocalNetEnv) -> Result<()> {
        let same_members =
            |a: &[IpAddr], b: &[IpAddr]| a.len() == b.len() && a.iter().all(|ip| b.contains(ip));
        let next_v4 = fresh.physical_v4.first().copied();
        let default_changed = self.local_env.physical_v4.first().copied() != next_v4
            || self.local_env.primary_if_v4 != fresh.primary_if_v4;
        let gateways_changed = self.local_env.gateways.len() != fresh.gateways.len()
            || self
                .local_env
                .gateways
                .iter()
                .any(|gw| !fresh.gateways.contains(gw));
        let now = self.now_ms();
        let healthy_direct = |p: &Peer| {
            p.scheduler
                .metrics
                .iter()
                .any(|(k, m)| k.kind.is_direct() && m.healthy(now))
        };
        let old_is_live = self
            .main_bind_v4
            .is_some_and(|ip| fresh.physical_v4.contains(&ip))
            && (next_v4 != self.main_bind_v4 || self.main_bind_if_v4 == fresh.primary_if_v4)
            && self.peers.values().any(healthy_direct);
        let repin = !self.main_pins.is_empty()
            && next_v4.is_some()
            && (next_v4 != self.main_bind_v4 || self.main_bind_if_v4 != fresh.primary_if_v4)
            && !old_is_live;
        let mut gateways = fresh.gateways.clone();
        gateways.sort_unstable();
        let mapper_network = (next_v4, gateways);
        let keep_lease = old_is_live
            && [
                self.local_profile.upnp_udp,
                self.local_profile.upnp_tcp,
                self.local_profile.cgn_upnp_udp,
                self.local_profile.cgn_upnp_tcp,
            ]
            .iter()
            .any(Option::is_some);
        let restart_mapper = !self.config.allow_loopback_candidates
            && !keep_lease
            && self.mapper_network != mapper_network;
        if !repin
            && !restart_mapper
            && !default_changed
            && !gateways_changed
            && same_members(&self.local_addresses, &fresh.local_ips)
        {
            return Ok(());
        }
        if repin {
            for socket in &self.main_pins {
                net_env::bind_socket_to_physical_v4(socket, next_v4, fresh.primary_if_v4);
            }
            self.main_bind_v4 = next_v4;
            self.main_bind_if_v4 = fresh.primary_if_v4;
        }
        let upstream_changed = default_changed || gateways_changed || repin;
        let udp_port = self.udp.local_addr()?.port();
        let tcp_port = self.tcp_port_local;
        self.network_changed_at = Instant::now();
        self.network_cancel.cancel();
        self.network_cancel = self.cancel.child_token();
        let previous_local = std::mem::replace(&mut self.local_addresses, fresh.local_ips.clone());
        self.local_env = fresh;
        if !self.config.allow_loopback_candidates {
            refresh_interface_sockets(
                &mut self.secondary_udp,
                &self.local_env.physical_v4,
                self.main_bind_v4,
                &self.event_tx,
                &self.cancel,
            );
            if restart_mapper {
                self.mapper_network = mapper_network;
                self.mapper_cancel.cancel();
                self.mapper_cancel = self.cancel.child_token();
                self.mapper_task = Some(port_mapping::spawn_port_mapper(
                    self.local_env.physical_v4.clone(),
                    self.local_env.gateways.clone(),
                    udp_port,
                    tcp_port,
                    self.event_tx.clone(),
                    self.mapper_cancel.clone(),
                    self.mapper_task.take(),
                ));
            }
        }
        let local_udp: Vec<_> = self
            .local_addresses
            .iter()
            .map(|ip| SocketAddr::new(*ip, udp_port))
            .collect();
        let mut quic = local_udp.clone();
        let mut tcp: Vec<_> = self
            .local_addresses
            .iter()
            .map(|ip| SocketAddr::new(*ip, tcp_port))
            .collect();
        let extend = |list: &mut Vec<SocketAddr>, addr: SocketAddr| {
            if list.len() < d2d_protocol::MAX_CANDIDATES && !list.contains(&addr) {
                list.push(addr);
            }
        };
        if !upstream_changed || old_is_live {
            for &ep in
                self.advert.quic.iter().filter(|ep| {
                    discovery::public_ip(ep.ip()) && !previous_local.contains(&ep.ip())
                })
            {
                extend(&mut quic, ep);
            }
            for &ep in
                self.advert.tcp.iter().filter(|ep| {
                    discovery::public_ip(ep.ip()) && !previous_local.contains(&ep.ip())
                })
            {
                extend(&mut tcp, ep);
            }
        }
        let mut udp = local_udp;
        if !upstream_changed || old_is_live {
            for &ep in &self.advert.udp {
                if self.advert.quic.contains(&ep)
                    && discovery::public_ip(ep.ip())
                    && !previous_local.contains(&ep.ip())
                {
                    extend(&mut udp, ep);
                }
            }
        }
        for interface in &self.secondary_udp {
            extend(&mut udp, interface.local);
            for (_, ep) in interface.mappings() {
                if discovery::public_ip(ep.ip()) {
                    extend(&mut udp, ep);
                }
            }
        }
        self.advert.udp = udp;
        self.advert.quic = quic;
        self.advert.tcp = tcp;
        if upstream_changed && !old_is_live {
            self.observed.clear();
            self.observer_order.clear();
            self.relay_observed_ip = None;
            self.tcp_observations = Default::default();
            self.local_profile = d2d_protocol::control::NatProfile {
                local_udp_port: udp_port,
                local_tcp_port: tcp_port,
                ..Default::default()
            };
            self.nat_report = Default::default();
            self.last_relay_register = None;
        }
        self.local_profile.lan_subnets = self.local_env.lan_subnets.clone();
        self.profile_revision += 1;
        self.publish()?;
        for peer in self.peers.values_mut() {
            peer.held_tcp.cancel_pending();
            for route in peer.routes.values_mut() {
                if let Route::UdpFrom { address, local_ip } = route
                    && previous_local.contains(local_ip)
                    && !self.local_addresses.contains(local_ip)
                {
                    *route = Route::Udp(*address);
                }
            }
            if upstream_changed && !peer.agreement.has_direct_primary() && !healthy_direct(peer) {
                peer.punch = None;
                peer.dead_tcp_targets.clear();
                peer.witness_sent.clear();
            }
            peer.restart_discovery();
        }
        self.stun_pending.lock().unwrap().clear();
        self.last_stun = Instant::now().checked_sub(Duration::from_secs(8)).unwrap();
        self.launch_stun();
        self.launch_nat_detection();
        self.launch_tcp_stun();
        self.trace("network_changed", serde_json::json!({"primary":next_v4,"main_bind_v4":self.main_bind_v4,
            "gateways_changed":gateways_changed,"secondary_interfaces":self.secondary_udp.iter().map(|i| i.local).collect::<Vec<_>>() }));
        Ok(())
    }
    fn launch_tcp_stun(&self) {
        #[cfg(test)]
        if self.config.allow_loopback_candidates {
            return;
        }
        let local_v4 = self.egress_v4();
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
            self.network_cancel.clone(),
        );
    }
    fn launch_stun(&mut self) {
        if self.last_stun.elapsed() < Duration::from_secs(8) {
            return;
        }
        self.last_stun = Instant::now();
        self.stun_pending.lock().unwrap().clear();
        #[cfg(test)]
        let skip_external_stun = self.config.allow_loopback_candidates;
        #[cfg(not(test))]
        let skip_external_stun = false;
        let physical_v4 = self.egress_v4();
        let secondary = self.secondary_udp.clone();
        if !skip_external_stun {
            for hostname in discovery::STUN_SERVERS {
                let udp = self.udp.clone();
                let pending = self.stun_pending.clone();
                let cancel = self.network_cancel.clone();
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
                                    for interface in &secondary {
                                        interface.probe(address);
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
                                        .send_to(
                                            &request,
                                            transport::socket_addr_for(&udp, address),
                                        )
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
        }
        if let Some(relay_srv) = self
            .relay_udp
            .filter(|a| a.is_ipv4() && discovery::public_ip(a.ip()))
        {
            for interface in &self.secondary_udp {
                interface.probe(relay_srv);
            }
            let udp = self.udp.clone();
            let pending = self.stun_pending.clone();
            let cancel = self.network_cancel.clone();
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
        #[cfg(test)]
        if self.config.allow_loopback_candidates {
            return;
        }
        let events = self.event_tx.clone();
        let cancel = self.network_cancel.clone();
        let physical_v4 = self.egress_v4();
        tokio::spawn(async move {
            tokio::select! { _=cancel.cancelled()=>{}, report=nat::detect_with_physical(physical_v4)=>{let _=events.send(NetworkEvent::NatReport { report, network: cancel.clone() }).await;} }
        });
    }
    /// Collects `(server_addr, mapped_addr)` pairs from `self.observed`, mapping `"native-relay"`
    /// to `self.relay_udp` so our active UDP relay's observed endpoint participates in Dual-WAN
    /// majority voting and Cone verification even before external `:3478` STUN servers respond.
    fn observed_server_pairs(&self, allow_lo: bool) -> Vec<(SocketAddr, SocketAddr)> {
        let relay_srv = self.relay_udp.filter(|u| {
            u.is_ipv4() && (discovery::public_ip(u.ip()) || (allow_lo && u.ip().is_loopback()))
        });
        let mut by_srv: HashMap<IpAddr, (SocketAddr, SocketAddr)> = HashMap::new();
        for (key, &mapped) in &self.observed {
            let valid_mapped = mapped.is_ipv4()
                && (discovery::public_ip(mapped.ip()) || (allow_lo && mapped.ip().is_loopback()))
                && mapped.port() >= punch::EPHEMERAL_BASE;
            if !valid_mapped {
                continue;
            }
            if let Ok(srv) = key.parse::<SocketAddr>() {
                if srv.is_ipv4()
                    && (discovery::public_ip(srv.ip()) || (allow_lo && srv.ip().is_loopback()))
                {
                    by_srv.insert(srv.ip(), (srv, mapped));
                }
            } else if key == "native-relay" {
                if let Some(ru) = relay_srv {
                    by_srv.entry(ru.ip()).or_insert((ru, mapped));
                }
            }
        }
        by_srv.into_values().collect()
    }

    fn record_udp_observation(&mut self, observer: String, endpoint: SocketAddr) {
        self.observer_order.retain(|key| key != &observer);
        self.observer_order.push_back(observer.clone());
        self.observed.insert(observer, endpoint);
        if self.observer_order.len() > 32
            && let Some(oldest) = self.observer_order.pop_front()
        {
            self.observed.remove(&oldest);
        }
    }
    /// Empirically checks whether `>= 2` distinct public IPv4 STUN server IPs observed our
    /// main UDP socket at the exact same public `IP:Port` (`>= 66%` majority for multi-blade
    /// `quasi_cone` campus NATs), allowing ConeSniper activation even before `NatReport` finishes.
    fn observed_cone_mapping(&self) -> bool {
        let pairs = self.observed_server_pairs(false);
        if pairs.len() < 2 {
            return false;
        }
        let mut counts: HashMap<SocketAddr, usize> = HashMap::new();
        for (_, mapped) in &pairs {
            *counts.entry(*mapped).or_default() += 1;
        }
        let top = counts.values().copied().max().unwrap_or(0);
        top >= 2 && top * 3 >= pairs.len() * 2
    }
    /// Ranks STUN servers so our own 0%-loss relay (`relay_udp`) is always Tier 0 and domestic /
    /// low-latency APAC STUN servers are preferred ahead of high-loss overseas endpoints (`46.x`,
    /// `52.x`, `74.125.x`, `162.159.x`).
    fn stun_server_tier(srv: SocketAddr, relay_udp: Option<SocketAddr>) -> u8 {
        if Some(srv) == relay_udp {
            return 0;
        }
        let IpAddr::V4(v4) = srv.ip() else {
            return 3;
        };
        let o = v4.octets();
        let is_overseas_high_loss = matches!(
            o[0],
            34 | 35 | 46 | 52 | 54 | 64 | 108 | 142 | 162 | 172 | 173
        ) || (o[0] == 74 && o[1] == 125);
        if is_overseas_high_loss {
            return 3;
        }
        let is_domestic_fast = matches!(
            o[0],
            36 | 39 | 42 | 58..=61 | 101 | 106 | 111..=125 | 140 | 175 | 180 | 182 | 183 | 218 | 220..=223
        );
        if is_domestic_fast { 1 } else { 2 }
    }
    /// Returns `self.udp`'s empirically verified public IPv4 Endpoint-Independent Mapping (`IP:Port`)
    /// when `>= 2` distinct STUN servers (with `>= 66%` majority, preferring `relay_observed_ip`)
    /// observed the exact same public `IP:Port` on `self.udp`.
    fn main_udp_cone_mapping(&self) -> Option<MainUdpMapping> {
        let allow_lo = {
            #[cfg(test)]
            {
                self.config.allow_loopback_candidates
            }
            #[cfg(not(test))]
            {
                false
            }
        };
        let pairs = self.observed_server_pairs(allow_lo);
        if pairs.is_empty() {
            return None;
        }
        let pref_wan = self.preferred_wan_ip();
        let mut counts: HashMap<SocketAddr, usize> = HashMap::new();
        for &(_, mapped) in &pairs {
            *counts.entry(mapped).or_default() += 1;
        }
        let rank = |(ep, count): &(&SocketAddr, &usize)| (**count, Some(ep.ip()) == pref_wan, std::cmp::Reverse(**ep));
        let (&primary, &top) = counts.iter().max_by_key(rank)?;
        let total = pairs.len();
        let corroborated = top >= 2 && top * 3 >= total * 2;
        let single = total == 1 && punch::is_cone_mapping(&self.local_profile.mapping)
            && pref_wan.is_none_or(|wan| primary.ip() == wan);
        if !corroborated && !single {
            return None;
        }
        // A policy-routed second WAN may be the route to the peer. Only advertise its
        // exact measured mapping if all observers of that WAN agree on the port.
        let alternate = counts.iter().filter(|(ep, _)| ep.ip() != primary.ip()
            && !counts.keys().any(|other| other.ip() == ep.ip() && other != *ep))
            .max_by_key(rank).map(|(&ep, _)| ep);
        Some(MainUdpMapping { primary, alternate, corroborated })
    }
    /// Selects STUN servers for auxiliary socket hole-punching (`punch::start` & `sample_post_warmup_blades`):
    /// - Always puts `self.relay_udp` FIRST (our own active relay, lowest latency & ~0% drop).
    /// - For Cone / quasi-Cone NATs: picks `relay_udp` + 1 fast server sharing the commercial
    ///   `preferred_wan` / majority WAN IP (strictly rejecting known multi-WAN CERNET outliers so
    ///   `punch::start` resolves a clean domestic Tier-1 server instead of poisoning `sniper_endpoint`).
    /// - For Symmetric / Multi-Blade CGNATs: picks 1 best-tier server per distinct observed CGNAT
    ///   blade IP (`mapped.ip()`, up to 4 servers) so ALL 4 ECMP CGNAT blades are sampled!
    fn select_punch_stun_servers(&self, known_cone: bool) -> Vec<SocketAddr> {
        let relay_stun = self
            .relay_udp
            .filter(|u| u.is_ipv4() && discovery::public_ip(u.ip()));
        let mut pairs = self.observed_server_pairs(false);
        pairs.sort_by_key(|(srv, _)| (Self::stun_server_tier(*srv, relay_stun), *srv));

        let mut out: Vec<SocketAddr> = Vec::new();
        if known_cone {
            let mut ip_counts: HashMap<IpAddr, usize> = HashMap::new();
            for (_, mapped) in &pairs {
                *ip_counts.entry(mapped.ip()).or_default() += 1;
            }
            let pref_wan = self.preferred_wan_ip();
            if let Some(w) = pref_wan {
                ip_counts.entry(w).or_insert(1);
            }
            let majority_ip = ip_counts
                .into_iter()
                .max_by_key(|(ip, c)| (*c, Some(*ip) == pref_wan))
                .map(|(ip, _)| ip)
                .or(pref_wan);
            if let Some(ru) = relay_stun {
                out.push(ru);
            }
            for &(srv, mapped) in &pairs {
                if out.len() >= 2 {
                    break;
                }
                if majority_ip.is_none_or(|mip| mapped.ip() == mip)
                    && !out.iter().any(|s| s.ip() == srv.ip())
                {
                    out.push(srv);
                }
            }
        } else {
            let mut covered_blades: Vec<IpAddr> = Vec::new();
            if let Some(ru) = relay_stun {
                out.push(ru);
                if let Some((_, mapped)) = pairs.iter().find(|(s, _)| s.ip() == ru.ip()) {
                    covered_blades.push(mapped.ip());
                } else if let Some(obs_ip) = self
                    .relay_observed_ip
                    .filter(|ip| ip.is_ipv4() && discovery::public_ip(*ip))
                {
                    covered_blades.push(obs_ip);
                }
            }
            for &(srv, mapped) in &pairs {
                if out.len() >= 4 {
                    break;
                }
                if !covered_blades.contains(&mapped.ip())
                    && !out.iter().any(|s| s.ip() == srv.ip())
                {
                    covered_blades.push(mapped.ip());
                    out.push(srv);
                }
            }
            for &(srv, _) in &pairs {
                if out.len() >= 4 {
                    break;
                }
                if !out.iter().any(|s| s.ip() == srv.ip()) {
                    out.push(srv);
                }
            }
        }
        out
    }
    /// Dynamically upgrades any active `PunchState` that started before local Cone/quasi-Cone
    /// classification arrived, advertising `sniper_endpoint` in a bumped `PUNCH_PLAN` generation
    /// and switching out of `DualSymmetric` into `ConeSniper`.
    fn upgrade_active_punches_to_cone_sniper(&mut self) {
        #[cfg(test)]
        if self.nat_fixture.as_ref().is_some_and(|g| !g.is_cone()) {
            return;
        }
        if !punch::is_cone_mapping(&self.local_profile.mapping) {
            return;
        }
        let main = self.main_udp_cone_mapping();
        let pref_wan = self.preferred_wan_ip();
        let forced = self.config.transport.clone();
        let mut traces = Vec::new();
        let mut immediate_fires = Vec::new();
        for (&pid, peer) in &mut self.peers {
            if !peer.needs_direct_upgrade(forced.as_deref()) {
                continue;
            }
            let peer_sniper = peer.remote_plan.as_ref().and_then(|r| r.sniper_endpoint);
            if let Some(state) = &mut peer.punch {
                if !state.candidates.is_empty() {
                    let old = (state.sniper_endpoint, state.alternate_sniper_endpoint, state.use_main_udp_sniper);
                    state.select_cone_socket(main, pref_wan);
                    let Some(sniper) = state.sniper_endpoint else { continue };
                    if old == (Some(sniper), state.alternate_sniper_endpoint, state.use_main_udp_sniper) { continue }
                    state.probed_priority.clear();
                    state.priority_cursor = 0;
                    state.target_ready_rx = false;
                    state.generation = state.generation.wrapping_add(1);
                    state.announced = false;
                    if state.birthday_expanded
                        && peer_sniper.is_none()
                        && state.role != punch::PunchRole::ConeSniper
                    {
                        state.role = punch::PunchRole::ConeSniper;
                        state.feistel_cursor = 0;
                        state.priority_cursor = 0;
                        state.target_ready_rx = false;
                        state.target_wait_until = None;
                    } else if peer_sniper.is_some()
                        && (!state.sockets.is_empty() || state.use_main_udp_sniper)
                    {
                        let fire_at = Instant::now() + Duration::from_millis(2);
                        state.fire_at = Some(fire_at);
                        immediate_fires.push((pid, state.generation, fire_at));
                    }
                    traces.push((pid, state.generation, sniper, state.role));
                }
            }
        }
        for (pid, generation, fire_at) in immediate_fires {
            self.schedule_punch_fire(pid, generation, fire_at);
        }
        for (pid, generation, sniper, role) in traces {
            self.trace(
                "punch_sniper_upgraded",
                serde_json::json!({
                    "peer": pid.to_string(),
                    "generation": generation.to_string(),
                    "sniper_endpoint": sniper,
                    "role": role,
                    "local_mapping": self.local_profile.mapping,
                }),
            );
        }
    }
    fn can_renew_punch(&self, p: &Peer) -> bool {
        p.needs_direct_upgrade(self.config.transport.as_deref())
            && self.config.transport.as_deref().is_none_or(|t| t == "udp")
            && p.session.is_some()
            && p.agreement.ready
            && !p
                .scheduler
                .metrics
                .iter()
                .any(|(k, m)| k.kind.is_direct() && m.healthy(self.now_ms()))
    }

    fn maintain_punch_renewal(&mut self, id: NodeId) {
        use punch_renewal::Role;
        let p = &self.peers[&id];
        let (Some(state), Some(remote)) = (&p.punch, &p.remote_plan) else {
            return;
        };
        let Some(peer_round) = remote.renewal_round else {
            return;
        };
        if !remote.sync_v2
            || !state.announced
            || state.renewal.pending.is_some()
            || !self.can_renew_punch(p)
        {
            return;
        }
        let (role, round) = match (state.role, state.sniper_endpoint, remote.sniper_endpoint) {
            (punch::PunchRole::ConeSniper, Some(_), None)
                if Instant::now() >= state.renewal.next_at =>
            {
                let Some(round) = state.renewal.round.checked_add(1) else {
                    return;
                };
                (Role::Fixed, round)
            }
            (punch::PunchRole::SymmetricTarget, None, Some(_))
                if peer_round > state.renewal.round
                    && (state.renewal.round == 0 || Instant::now() >= state.renewal.next_at) =>
            {
                (Role::Target, peer_round)
            }
            _ => return,
        };
        let mut source = self.egress_v4();
        let local_observers = self.config.allow_loopback_candidates
            && self.relay_udp.is_some_and(|server| server.ip().is_loopback());
        let mut pairs = self.observed_server_pairs(local_observers);
        let mut baseline = if local_observers {
            pairs.retain(|(server, _)| server.ip().is_loopback());
            self.relay_udp.into_iter().collect()
        } else {
            self.select_punch_stun_servers(role == Role::Fixed)
        };
        pairs.sort_by_key(|(server, _)| (Self::stun_server_tier(*server, self.relay_udp), *server));
        let mut interface_attempt = round;
        if role == Role::Target {
            let alternatives: Vec<_> = self
                .secondary_udp
                .iter()
                .filter(|i| !i.mappings().is_empty())
                .collect();
            if !alternatives.is_empty() {
                interface_attempt = round / 2;
                if round % 2 == 1 {
                    let nic = alternatives[interface_attempt as usize % alternatives.len()];
                    interface_attempt = interface_attempt / alternatives.len() as u32 + 1;
                    if let IpAddr::V4(ip) = nic.local.ip() {
                        source = Some(ip);
                        pairs = nic.mappings();
                        let mut seen = HashSet::new();
                        baseline = pairs
                            .iter()
                            .filter(|(_, mapped)| seen.insert(mapped.ip()))
                            .map(|(s, _)| *s)
                            .collect();
                        for &(server, _) in &pairs {
                            if !baseline.contains(&server) {
                                baseline.push(server);
                            }
                        }
                    }
                }
            }
        }
        let servers = punch_renewal::observers_for_round(
            role,
            interface_attempt,
            &baseline,
            &pairs,
            state.sniper_endpoint.map(|endpoint| endpoint.ip()),
        );
        let request = punch_renewal::Measurement {
            peer: id,
            local_generation: state.generation,
            remote_generation: remote.generation,
            role,
            round,
            source,
        };
        let cancel = state.cancel.clone();
        let state = self.peers.get_mut(&id).unwrap().punch.as_mut().unwrap();
        state.renewal.pending = Some(request);
        state.renewal.next_at = Instant::now()
            + if role == Role::Fixed {
                punch_renewal::retry_delay(round)
            } else {
                Duration::from_secs(8)
            };
        if role == Role::Target {
            state.renewal.post_servers = servers.clone();
        }
        self.trace("punch_renewal_started", serde_json::json!({"peer":id.to_string(),"role":role,"round":round,"local_ip":source,"observers":servers}));
        punch_renewal::measure(
            request,
            servers,
            self.punch_slots.clone(),
            self.event_tx.clone(),
            cancel,
            self.config.allow_loopback_candidates,
        );
    }

    fn finish_punch_measurement(
        &mut self,
        request: punch_renewal::Measurement,
        mut measured: Vec<punch_renewal::MeasuredSocket>,
    ) -> Result<()> {
        use punch_renewal::Role;
        let id = request.peer;
        let can_renew = self.peers.get(&id).is_some_and(|p| self.can_renew_punch(p));
        let Some(p) = self.peers.get_mut(&id) else {
            return Ok(());
        };
        let Some(state) = p.punch.as_mut() else {
            return Ok(());
        };
        if state.renewal.pending != Some(request) {
            return Ok(());
        }
        state.renewal.pending = None;
        if state.generation != request.local_generation
            || p.remote_plan.as_ref().map(|r| r.generation) != Some(request.remote_generation)
            || !can_renew
        {
            return Ok(());
        }

        let mut advert_changed = false;
        measured.retain(|sample| {
            if self
                .advert
                .udp
                .iter()
                .any(|ep| ep.ip() == sample.mapped.ip())
            {
                return true;
            }
            if self.advert.udp.len() >= d2d_protocol::MAX_CANDIDATES {
                return false;
            }
            self.advert.udp.push(sample.mapped);
            advert_changed = true;
            true
        });
        if advert_changed {
            self.publish()?;
        }
        // If measurements on a secondary NIC failed, the warmup uses the
        // original group. Sample that group's uplink when bracketing its ports.
        let original_source = self.egress_v4();
        let fallback_observers = (request.role == Role::Target && measured.is_empty()
            && request.source != original_source).then(|| self.select_punch_stun_servers(false));
        let p = self.peers.get_mut(&id).unwrap();
        let state = p.punch.as_mut().unwrap();
        // Keep any reader on which we learned an authenticated return route. Other
        // supplemental sockets belong only to their round and release their permits.
        state.renewal.sockets.retain(|entry| {
            p.routes.values().any(|route| {
            matches!(route, Route::PunchedUdp { socket, .. } if Arc::ptr_eq(socket, &entry.socket))
        })
        });
        let mut fresh = Vec::new();
        for sample in measured {
            let reader = punch::SocketReader::start(
                sample.socket.clone(),
                self.event_tx.clone(),
                &state.cancel,
                Some(sample.permit),
            );
            fresh.push(sample.mapped);
            state.renewal.sockets.push(RenewalSocket {
                socket: sample.socket,
                mapped: sample.mapped,
                round: request.round,
                _reader: reader,
            });
        }
        if request.role == Role::Target {
            if let Some(servers) = fallback_observers {
                state.renewal.post_servers = servers;
                state.renewal.post_source = original_source;
            } else {
                state.renewal.post_source = request.source;
            }
            state.renewal.warmup_pending = true;
        } else {
            state.target_ready_rx = false;
            state.target_wait_until = None;
            // The same public port can be leased again. A probe from a previous
            // round is not evidence that the peer's current mapping has been checked.
            state.probed_priority.clear();
        }
        state.renewal.round = request.round;
        state.renewal.cursor = 0;
        state.renewal.next_probe = Instant::now();
        state.generation = state.generation.wrapping_add(1);
        state.early_ready = None;
        state.announced = false;
        state.fire_at = None;
        // D2D/2 fix: preserve recent bracket candidates across renewals instead of wiping them mid-sweep.
        if state.post_candidates.len() > 32 {
            let keep_from = state.post_candidates.len() - 32;
            state.post_candidates.drain(..keep_from);
        }
        let detail = serde_json::json!({"peer":id.to_string(),"role":request.role,"round":request.round,
            "generation":state.generation.to_string(),"local_ip":request.source,"measured":fresh,"fixed_endpoint":state.sniper_endpoint,
            "use_main_udp_sniper":state.use_main_udp_sniper,"original_sockets":state.sockets.len()});
        self.trace("punch_renewal_ready", detail);
        Ok(())
    }

    fn schedule_punch_fire(&self, peer: NodeId, generation: u64, fire_at: Instant) {
        let tx = self.event_tx.clone();
        let cancel = self
            .peers
            .get(&peer)
            .and_then(|p| p.punch.as_ref())
            .map(|s| s.cancel.clone())
            .unwrap_or_else(|| self.cancel.clone());
        let deadline = tokio::time::Instant::from_std(fire_at);
        tokio::spawn(async move {
            tokio::select! {
                _ = cancel.cancelled() => {},
                _ = tokio::time::sleep_until(deadline) => {
                    let _ = tx.send(NetworkEvent::PunchFire { peer, generation }).await;
                }
            }
        });
    }
    fn receive_punch_sync(&mut self, id: NodeId, sync_msg: punch::SyncMessage) {
        let peer = self.peers.get_mut(&id).unwrap();
        let Some(state) = peer
            .punch
            .as_mut()
            .filter(|s| s.generation == sync_msg.generation)
        else {
            return;
        };
        let remote = peer.remote_plan.as_ref().map(|p| p.generation);
        if remote.is_none()
            || sync_msg
                .sender_generation
                .is_some_and(|g| Some(g) != remote)
        {
            if sync_msg.action == punch::SyncAction::TargetReady {
                // 0.2.2 can send readiness before its very first plan. Use the peer's
                // actual candidates when releasing the barrier; keep only one message.
                state.early_ready = Some(sync_msg);
                self.trace(
                    "punch_ready_deferred",
                    serde_json::json!({"peer":id.to_string()}),
                );
            }
            return;
        }
        state.plan_resend_at = None;
        self.trace(
            "punch_sync_rx",
            serde_json::json!({
                "peer": id.to_string(),
                "generation": sync_msg.generation.to_string(),
                "sender_generation": sync_msg.sender_generation.map(|g| g.to_string()),
                "action": sync_msg.action,
                "fire_after_ms": sync_msg.fire_after_ms,
                "post_candidates": sync_msg.post_candidates,
            }),
        );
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
        let allow_lo = self.config.allow_loopback_candidates;
        let physical_v4 = self.egress_v4();
        let mut schedule_wakeup: Option<(u64, Instant)> = None;
        if let Some(p) = self.peers.get_mut(&id) {
            if p.needs_direct_upgrade(self.config.transport.as_deref()) {
                let peer_sniper = p.remote_plan.as_ref().and_then(|r| r.sniper_endpoint);
                let rem_candidates: Vec<SocketAddr> = p
                    .remote_plan
                    .as_ref()
                    .map(|r| {
                        r.renewal_candidates
                            .iter()
                            .chain(&r.candidates)
                            .copied()
                            .collect()
                    })
                    .unwrap_or_default();
                let mut peer_public_ips: Vec<IpAddr> = Vec::new();
                for a in rem_candidates.iter().chain(&p.advert.udp) {
                    let ok_ip = a.is_ipv4()
                        && (discovery::public_ip(a.ip())
                            || (allow_lo && a.ip().is_loopback())
                            || test_fixture_any);
                    if ok_ip && !peer_public_ips.contains(&a.ip()) {
                        peer_public_ips.push(a.ip());
                    }
                }
                let remote_prof = p.remote_profile.clone();
                if let Some(state) = p
                    .punch
                    .as_mut()
                    .filter(|s| s.generation == sync_msg.generation)
                {
                    let wait_ms = u64::from(sync_msg.fire_after_ms).min(180);
                    let fire_at = Instant::now() + Duration::from_millis(wait_ms);
                    match sync_msg.action {
                        punch::SyncAction::StageStart => {
                            state.stage1_synced = true;
                            state.fire_at = Some(fire_at);
                            schedule_wakeup = Some((state.generation, fire_at));
                        }
                        punch::SyncAction::TargetReady => {
                            state.target_ready_rx = true;
                            state.target_wait_until = None;
                            let mut new_post_samples = false;
                            // Validate post-warmup PBA sentinel endpoints (`STUN_after`):
                            // accept exact advertised blade IPs or sibling blades in the
                            // exact same public IPv4 `/24` CGNAT pool (e.g. `116.162.236.0/24`).
                            for &ep in sync_msg.post_candidates.iter().take(20) {
                                let ok_ep = ep.is_ipv4()
                                    && ep.port() >= punch::EPHEMERAL_BASE
                                    && (discovery::public_ip(ep.ip())
                                        || (allow_lo && ep.ip().is_loopback())
                                        || test_fixture_any)
                                    && peer_public_ips.iter().any(|&known| {
                                        known == ep.ip()
                                            || (discovery::public_ip(known)
                                                && discovery::public_ip(ep.ip())
                                                && match (known, ep.ip()) {
                                                    (IpAddr::V4(a), IpAddr::V4(b)) => {
                                                        a.octets()[..3] == b.octets()[..3]
                                                    }
                                                    _ => false,
                                                })
                                    });
                                if ok_ep {
                                    if !peer_public_ips.contains(&ep.ip()) {
                                        peer_public_ips.push(ep.ip());
                                    }
                                    if let Some(existing) =
                                        state.post_candidates.iter_mut().find(|a| {
                                            a.ip() == ep.ip()
                                                && (a.port() & !63) == (ep.port() & !63)
                                        })
                                    {
                                        if ep.port() > existing.port() {
                                            *existing = ep;
                                            new_post_samples = true;
                                        }
                                    } else if state.post_candidates.len() < 20 {
                                        state.post_candidates.push(ep);
                                        new_post_samples = true;
                                    }
                                }
                            }
                            if new_post_samples && let Some(remote) = remote {
                                state.pair.note_new_post_samples((state.generation, remote));
                            }
                            if state.sniper_endpoint.is_some()
                                && peer_sniper.is_none()
                                && (!state.sockets.is_empty() || state.use_main_udp_sniper)
                            {
                                state.birthday_expanded = true;
                                state.role = punch::PunchRole::ConeSniper;
                                state.attempts = state.attempts.max(96);
                                // Rebuild the post-TargetReady PBA bullseye queue across all
                                // reported blades/cores, skipping ports already probed in an
                                // earlier `TargetReady` wave so `STUN_after_2` blocks fire immediately!
                                let mut rebuilt = punch::sniper_priority_targets(
                                    &rem_candidates,
                                    &state.post_candidates,
                                    remote_prof.as_ref(),
                                    &peer_public_ips,
                                    1792,
                                );
                                rebuilt.retain(|ep| !state.probed_priority.contains(ep));
                                state.priority_targets = rebuilt;
                                state.priority_cursor = 0;
                            }
                            state.fire_at = Some(fire_at);
                            schedule_wakeup = Some((state.generation, fire_at));
                        }
                        punch::SyncAction::Stage4Start => {
                            if !state.birthday_expanded
                                && state.sniper_endpoint.is_none()
                                && peer_sniper.is_none()
                                && !state.sockets.is_empty()
                            {
                                state.birthday_expanded = true;
                                state.role = punch::PunchRole::DualSymmetric;
                                state.attempts = state.attempts.max(2048);
                                if !test_fixture_any {
                                    let (more_socks, more_readers) = punch::expand_birthday_sockets(
                                        state.sockets.len(),
                                        punch::BIRTHDAY_SOCKETS_PER_PEER,
                                        physical_v4,
                                        &self.punch_slots,
                                        &self.event_tx,
                                        &state.cancel,
                                    );
                                    state.sockets.extend(more_socks);
                                    state.readers.extend(more_readers);
                                }
                            }
                            if !state.stage4_synced {
                                state.stage4_synced = true;
                                state.feistel_cursor = 0;
                                state.fire_at = Some(fire_at);
                                schedule_wakeup = Some((state.generation, fire_at));
                            }
                        }
                    }
                }
            }
        }
        if let Some((my_gen, fire_at)) = schedule_wakeup {
            self.schedule_punch_fire(id, my_gen, fire_at);
        }
    }
    async fn send_punch_sync(&mut self, peer: NodeId, msg: &punch::SyncMessage, one_way_ms: u64) {
        let Some(state) = self
            .peers
            .get(&peer)
            .and_then(|p| p.punch.as_ref())
            .filter(|s| s.announced)
        else {
            return;
        };
        let msg = punch::SyncMessage {
            sender_generation: Some(state.generation),
            ..msg.clone()
        };
        if let Ok(encoded) = serde_json::to_vec(&msg) {
            let mut wire = Vec::with_capacity(1 + encoded.len());
            wire.push(PUNCH_SYNC);
            wire.extend_from_slice(&encoded);
            let sent = self
                .send_payload(peer, &wire, Some(Route::RelayTcp))
                .await
                .is_ok();
            self.trace(
                "punch_sync_tx",
                serde_json::json!({
                    "peer": peer.to_string(),
                    "generation": msg.generation.to_string(),
                    "sender_generation": msg.sender_generation.map(|g| g.to_string()),
                    "action": msg.action,
                    "fire_after_ms": msg.fire_after_ms,
                    "one_way_ms": one_way_ms,
                    "sent": sent,
                }),
            );
        }
    }
    async fn send_udp_probe(
        &mut self,
        id: NodeId,
        route: Route,
        nonce: u64,
        warmup_ttl: Option<u32>,
        indication: bool,
    ) -> Result<()> {
        let key = route.key();
        let body = frame::Probe::Ping(nonce).encode();
        if warmup_ttl.is_some() || indication {
            let session = self
                .peers
                .get_mut(&id)
                .and_then(|p| p.session.as_mut())
                .context("UDP probe session expired")?;
            let encrypted = session.encrypt(&body)?;
            if let (Some(ttl), Route::PunchedUdp { socket, address }) = (warmup_ttl, &route) {
                let _ = net_env::send_udp_with_ttl(socket, &encrypted, *address, ttl).await;
            }
            let wire = if indication {
                stun::wrap_indication(&encrypted)
            } else {
                encrypted
            };
            self.transmit(&route, wire).await?;
        } else {
            self.send_payload(id, &body, Some(route)).await?;
        }
        self.probes
            .insert((id, nonce), (key, Instant::now(), false));
        self.peers.get_mut(&id).unwrap().discovery_probes_sent += 1;
        Ok(())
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
        let one_way_ms = self.peers[&id]
            .relay_one_way_ms(&self.relay_statuses, self.config.allow_loopback_candidates);
        let post_warmup_servers = if !test_fixture_any {
            self.select_punch_stun_servers(false)
        } else {
            Vec::new()
        };
        let physical_v4 = self.egress_v4();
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
        let mut peer_public_ips: Vec<IpAddr> = {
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
        let remote_prof = p.remote_profile.clone();
        let Some(state) = &mut p.punch else {
            return;
        };
        // A peer must receive our plan before readiness can refer to it. PunchFire
        // may run between receipt of the remote plan and our next maintenance tick.
        if !state.announced { return; }
        for &ep in &state.post_candidates {
            if !peer_public_ips.contains(&ep.ip()) {
                peer_public_ips.push(ep.ip());
            }
        }
        if (state.sockets.is_empty() && !state.use_main_udp_sniper && state.renewal.sockets.is_empty()) || targets.is_empty() {
            return;
        }
        if let Some(fire_at) = state.fire_at {
            if fire_at.saturating_duration_since(Instant::now()) > Duration::from_millis(2) {
                return;
            }
            state.fire_at = None;
        }
        let my_sniper = state.sniper_endpoint;
        let alternative_targets = if my_sniper.is_none()
            && peer_sniper.is_none()
            && state.sockets.len() >= 2
            && !state.birthday_expanded
        {
            remote_prof.as_ref().and_then(|profile| {
                punch::pba_alternative(&remote.candidates, profile, &targets, 384)
            })
        } else {
            None
        };
        let asymmetric_pair = !legacy_fixture && (my_sniper.is_some() != peer_sniper.is_some());
        let stage1_3_limit = if !legacy_fixture && my_sniper.is_none() && peer_sniper.is_some() {
            // Remote ConeSniper already advertised its exact single `sniper_endpoint`!
            // Skip Stage 1-3 guesswork immediately so 100% of our sockets aim straight at `peer_sniper`.
            0usize
        } else if asymmetric_pair {
            // Fast ~250ms Stage 1 check while waiting for remote `TargetReady`, after which
            // `ConeSniper` runs its deterministic PBA-64 sandwich & block sweep!
            48usize.min(targets.len().max(24))
        } else {
            (targets.len() * state.sockets.len().max(1).min(16)).clamp(256, 2048)
        };

        let mut initial_target_warmup = false;
        let mut spawn_post_warmup: Option<(u64, CancellationToken)> = None;
        let mut sync_to_send: Option<punch::SyncMessage> = None;
        let mut hold_for_stage4_barrier: Option<(u64, Instant)> = None;

        if !test_fixture_any
            && state.birthday_expanded
            && !state.pending_target_warmup
            && state.pending_extra_target_from.is_none()
            && Instant::now() >= state.next_resize
        {
            state.next_resize = Instant::now() + Duration::from_secs(2);
            let cap = match state.role {
                punch::PunchRole::SymmetricTarget
                    if state.post_warmup_sampled && !state.post_warmup_received =>
                {
                    punch::SYMMETRIC_TARGET_BRACKET_SOCKETS
                }
                punch::PunchRole::SymmetricTarget => punch::SYMMETRIC_TARGET_SOCKETS,
                punch::PunchRole::DualSymmetric => punch::BIRTHDAY_SOCKETS_PER_PEER,
                _ => 0,
            };
            let previous = state.sockets.len();
            if previous < cap && self.punch_slots.available_permits() > 0 {
                let (sockets, readers) = punch::expand_birthday_sockets(
                    previous,
                    cap.min(previous + punch::SOCKETS_PER_PEER),
                    physical_v4,
                    &self.punch_slots,
                    &self.event_tx,
                    &state.cancel,
                );
                if !sockets.is_empty() && state.role == punch::PunchRole::SymmetricTarget {
                    state.pending_extra_target_from = Some(previous);
                }
                state.sockets.extend(sockets);
                state.readers.extend(readers);
            }
        }

        if state.pending_target_warmup {
            state.pending_target_warmup = false;
            state.birthday_expanded = true;
            state.role = punch::PunchRole::SymmetricTarget;
            initial_target_warmup = true;
            if !test_fixture_any {
                // Phase 1 of PBA Sandwich: expand to `SYMMETRIC_TARGET_BRACKET_SOCKETS` (`48 < 64`)
                // first so even a newly leased 64-port PBA block retains `>= 16` free ports for
                // `sample_post_warmup_blades` (`STUN_after`) to land inside that exact block!
                let phase1_cap = if !post_warmup_servers.is_empty() && !state.post_warmup_sampled {
                    punch::SYMMETRIC_TARGET_BRACKET_SOCKETS
                } else {
                    punch::SYMMETRIC_TARGET_SOCKETS
                };
                let (more_socks, more_readers) = punch::expand_birthday_sockets(
                    state.sockets.len(),
                    phase1_cap,
                    physical_v4,
                    &self.punch_slots,
                    &self.event_tx,
                    &state.cancel,
                );
                state.sockets.extend(more_socks);
                state.readers.extend(more_readers);
                if !post_warmup_servers.is_empty() && !state.post_warmup_sampled {
                    state.post_warmup_sampled = true;
                    spawn_post_warmup = Some((state.generation, state.cancel.clone()));
                }
            }
            let total_socks = state.sockets.len();
            self.log.lock().unwrap().record(
                "punch_asymmetric_target",
                serde_json::json!({
                    "peer": id.to_string(),
                    "sockets": total_socks,
                    "target_sniper_endpoint": peer_sniper,
                    "live_upgraded": true,
                }),
            );
        } else if state.attempts >= stage1_3_limit
            && !legacy_fixture
            && !state.birthday_expanded
            && !peer_public_ips.is_empty()
        {
            state.birthday_expanded = true;
            if my_sniper.is_some() && peer_sniper.is_none() {
                state.role = punch::PunchRole::ConeSniper;
                if state.priority_targets.is_empty() {
                    state.priority_targets = punch::sniper_priority_targets(
                        &remote.candidates,
                        &state.post_candidates,
                        remote_prof.as_ref(),
                        &peer_public_ips,
                        1536,
                    );
                    state.priority_cursor = 0;
                }
                if !state.target_ready_rx && remote.sync_v2 {
                    state.target_wait_until = Some(
                        Instant::now()
                            + Duration::from_millis((one_way_ms * 2 + 450).min(900)),
                    );
                }
                self.log.lock().unwrap().record(
                    "punch_asymmetric_sniper",
                    serde_json::json!({
                        "peer": id.to_string(),
                        "sniper_endpoint": my_sniper,
                        "use_main_udp_sniper": state.use_main_udp_sniper,
                        "priority_targets": state.priority_targets.len(),
                        "peer_public_ips": peer_public_ips,
                        "pps_target": punch::SNIPER_PROBES_PER_TICK * 5,
                        "awaiting_target_ready": !state.target_ready_rx && remote.sync_v2,
                    }),
                );
            } else if my_sniper.is_none() && peer_sniper.is_some() {
                state.role = punch::PunchRole::SymmetricTarget;
                initial_target_warmup = true;
                if !test_fixture_any {
                    let phase1_cap =
                        if !post_warmup_servers.is_empty() && !state.post_warmup_sampled {
                            punch::SYMMETRIC_TARGET_BRACKET_SOCKETS
                        } else {
                            punch::SYMMETRIC_TARGET_SOCKETS
                        };
                    let (more_socks, more_readers) = punch::expand_birthday_sockets(
                        state.sockets.len(),
                        phase1_cap,
                        physical_v4,
                        &self.punch_slots,
                        &self.event_tx,
                        &state.cancel,
                    );
                    state.sockets.extend(more_socks);
                    state.readers.extend(more_readers);
                    if !post_warmup_servers.is_empty() && !state.post_warmup_sampled {
                        state.post_warmup_sampled = true;
                        spawn_post_warmup = Some((state.generation, state.cancel.clone()));
                    }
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
                    let (more_socks, more_readers) = punch::expand_birthday_sockets(
                        state.sockets.len(),
                        punch::BIRTHDAY_SOCKETS_PER_PEER,
                        physical_v4,
                        &self.punch_slots,
                        &self.event_tx,
                        &state.cancel,
                    );
                    state.sockets.extend(more_socks);
                    state.readers.extend(more_readers);
                }
                let total_socks = state.sockets.len();
                if remote.sync_v2 && !state.stage4_synced {
                    state.stage4_synced = true;
                    let margin_ms = 15u32;
                    let fire_at =
                        Instant::now() + Duration::from_millis(one_way_ms + u64::from(margin_ms));
                    state.fire_at = Some(fire_at);
                    sync_to_send = Some(punch::SyncMessage {
                        sender_generation: None,
                        generation: remote.generation,
                        action: punch::SyncAction::Stage4Start,
                        fire_after_ms: margin_ms,
                        post_candidates: Vec::new(),
                    });
                    hold_for_stage4_barrier = Some((state.generation, fire_at));
                }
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

        if initial_target_warmup && remote.sync_v2 {
            sync_to_send = Some(punch::SyncMessage {
                sender_generation: None,
                generation: remote.generation,
                action: punch::SyncAction::TargetReady,
                fire_after_ms: 15,
                post_candidates: state.post_candidates.clone(),
            });
        }

        if hold_for_stage4_barrier.is_some() {
            if let Some(msg) = sync_to_send {
                self.send_punch_sync(id, &msg, one_way_ms).await;
            }
            if let Some((my_gen, fire_at)) = hold_for_stage4_barrier {
                self.schedule_punch_fire(id, my_gen, fire_at);
            }
            return;
        }

        let holding_sniper_for_target = state.role == punch::PunchRole::ConeSniper
            && !state.target_ready_rx
            && state
                .target_wait_until
                .is_some_and(|until| Instant::now() < until);

        let use_main_sniper = state.use_main_udp_sniper;
        let make_sniper_route = |addr: SocketAddr, sockets: &[Arc<tokio::net::UdpSocket>]| {
            if use_main_sniper || sockets.is_empty() {
                Route::Udp(addr)
            } else {
                Route::PunchedUdp {
                    socket: sockets[0].clone(),
                    address: addr,
                }
            }
        };

        // `(route, low_ttl, stun_wrap, skip_dup_check)`
        let mut planned_probes: Vec<(Route, bool, bool, bool)> = Vec::new();
        if my_sniper.is_some()
            && peer_sniper.is_some()
        {
            // Direct Cone <-> Cone 1-RTT crossing (`my_sniper` <-> `peer_sniper`), including
            // when one or both peers upgraded to Cone after Stage 4 started.
            for ep in peer_sniper.into_iter().chain(remote.alternate_sniper_endpoint) {
                planned_probes.push((make_sniper_route(ep, &state.sockets), false, false, true));
            }
        }
        let mut warmups = Vec::new();
        let mut retry_extra = None;
        let mut retry_renewal = false;
        let mut renewal_probes = 0;
        let renewal = &mut state.renewal;
        if renewal.round > 0
            && remote.renewal_round == Some(renewal.round)
            && Instant::now() >= renewal.next_probe
            && *global_budget >= 2 * punch_renewal::TARGET_SOCKETS
        {
            let before = planned_probes.len();
            let fresh = renewal.sockets.iter().filter(|s| s.round == renewal.round);
            if let Some(peer_fixed) = peer_sniper.filter(|_| my_sniper.is_none()) {
                for (i, entry) in fresh.enumerate() {
                    let address = remote.renewal_target_for_socket(i).unwrap_or(peer_fixed);
                    planned_probes.push((
                        Route::PunchedUdp {
                            socket: entry.socket.clone(),
                            address,
                        },
                        false,
                        false,
                        true,
                    ));
                }
                if renewal.warmup_pending {
                    // A saturated socket budget or failed observer must still allow a
                    // fresh post-warmup observation of the original socket group.
                    if planned_probes.len() == before {
                        for (i, socket) in state
                            .sockets
                            .iter()
                            .take(punch_renewal::TARGET_SOCKETS)
                            .enumerate()
                        {
                            let address = remote.target_for_socket(i).unwrap_or(peer_fixed);
                            planned_probes.push((
                                Route::PunchedUdp {
                                    socket: socket.clone(),
                                    address,
                                },
                                false,
                                false,
                                true,
                            ));
                        }
                    }
                    warmups.push(before..planned_probes.len());
                    retry_renewal = true;
                    renewal.warmup_pending = false;
                    sync_to_send = Some(punch::SyncMessage {
                        generation: remote.generation,
                        sender_generation: None,
                        action: punch::SyncAction::TargetReady,
                        fire_after_ms: 15,
                        post_candidates: Vec::new(),
                    });
                    if !renewal.post_servers.is_empty() {
                        spawn_post_warmup = Some((state.generation, state.cancel.clone()));
                    }
                }
            } else if my_sniper.is_some() && peer_sniper.is_none() {
                let fixed_socket = fresh.into_iter().next();
                for &address in &remote.renewal_candidates {
                    planned_probes.push((
                        make_sniper_route(address, &state.sockets),
                        false,
                        false,
                        true,
                    ));
                }
                if let Some(entry) = fixed_socket {
                    let endpoints: Vec<_> = remote
                        .renewal_candidates
                        .iter()
                        .chain(&state.post_candidates)
                        .copied()
                        .collect();
                    for offset in 0..endpoints.len().min(punch_renewal::TARGET_SOCKETS) {
                        let address = endpoints[(renewal.cursor + offset) % endpoints.len()];
                        planned_probes.push((
                            Route::PunchedUdp {
                                socket: entry.socket.clone(),
                                address,
                            },
                            false,
                            false,
                            true,
                        ));
                    }
                    renewal.cursor = renewal.cursor.wrapping_add(punch_renewal::TARGET_SOCKETS);
                }
            }
            renewal_probes = planned_probes.len() - before;
            *global_budget -= renewal_probes;
            state.attempts = state.attempts.saturating_add(renewal_probes);
            renewal.next_probe = Instant::now() + Duration::from_secs(1);
        }
        if initial_target_warmup {
            let first = planned_probes.len();
            // Immediately open all initial target CGNAT pinholes toward `peer_sniper` right before
            // sending `TargetReady` (and right before `sample_post_warmup_blades` brackets them!).
            for (index, sock) in state.sockets.iter().enumerate() {
                planned_probes.push((
                    Route::PunchedUdp {
                        socket: sock.clone(),
                        address: remote.target_for_socket(index).unwrap_or(targets[0]),
                    },
                    false,
                    false,
                    true,
                ));
            }
            warmups.push(first..planned_probes.len());
            state.attempts = state.attempts.saturating_add(state.sockets.len());
            *global_budget = global_budget.saturating_sub(punch::SYMMETRIC_TARGET_PROBES_PER_TICK);
        } else if let Some(extra_from) = state.pending_extra_target_from.take() {
            let first = planned_probes.len();
            retry_extra = Some(extra_from);
            // Open the Phase-2 post-bracket birthday sockets (`48..256`) toward `peer_sniper`,
            // then immediately sample `STUN_after_2` so any brand-new random 64-port PBA block
            // leased anywhere in `1024..65535` during this 208-socket burst is also captured!
            for (index, sock) in state.sockets.iter().enumerate().skip(extra_from) {
                planned_probes.push((
                    Route::PunchedUdp {
                        socket: sock.clone(),
                        address: remote.target_for_socket(index).unwrap_or(targets[0]),
                    },
                    false,
                    false,
                    true,
                ));
            }
            warmups.push(first..planned_probes.len());
            state.attempts = state
                .attempts
                .saturating_add(state.sockets.len().saturating_sub(extra_from));
            *global_budget = global_budget.saturating_sub(punch::SYMMETRIC_TARGET_PROBES_PER_TICK);
            if !test_fixture_any
                && !post_warmup_servers.is_empty()
                && !state.post_expansion_sampled
            {
                state.post_expansion_sampled = true;
                spawn_post_warmup = Some((state.generation, state.cancel.clone()));
            }
        } else {
            let desired_per_tick = if holding_sniper_for_target {
                punch::PROBES_PER_TICK
            } else {
                match state.role {
                    punch::PunchRole::ConeSniper => {
                        if test_fixture_any && discovering {
                            192
                        } else if state.priority_cursor < state.priority_targets.len() {
                            punch::SNIPER_PRIORITY_PROBES_PER_TICK
                        } else if state.sniper_probes_sent < punch::SNIPER_BURST_PROBES {
                            punch::SNIPER_PROBES_PER_TICK
                        } else {
                            punch::SNIPER_BG_PROBES_PER_TICK
                        }
                    }
                    punch::PunchRole::SymmetricTarget => punch::SYMMETRIC_TARGET_PROBES_PER_TICK,
                    punch::PunchRole::DualSymmetric if discovering => {
                        punch::DUAL_SYM_PROBES_PER_TICK
                    }
                    _ => punch::PROBES_PER_TICK,
                }
            };
            let paced = if state.role == punch::PunchRole::ConeSniper && state.renewal.round > 0
                && state.sniper_probes_sent >= punch::SNIPER_BURST_PROBES {
                desired_per_tick.min(punch::SNIPER_BG_PROBES_PER_TICK)
            } else { desired_per_tick };
            let count = paced.saturating_sub(renewal_probes).min(*global_budget);
            for _ in 0..count {
                if legacy_fixture && state.attempts >= 4096 {
                    break;
                }
                let index = state.attempts;
                if index < stage1_3_limit
                    || holding_sniper_for_target
                    || peer_public_ips.is_empty()
                    || legacy_fixture
                {
                    // If we already know our fixed Cone Sniper endpoint, concentrate Stage 1-3 probes
                    // onto our sniper socket (`sockets[0]` or `self.udp`) when facing a non-Cone peer.
                    if asymmetric_pair && my_sniper.is_some() {
                        let addr = targets[index % targets.len()];
                        let stun_wrap = !test_fixture_any && index >= 64 && index % 4 == 3;
                        planned_probes.push((
                            make_sniper_route(addr, &state.sockets),
                            false,
                            stun_wrap,
                            false,
                        ));
                    } else if !state.sockets.is_empty() {
                        let socket_index = index % state.sockets.len();
                        let target_index =
                            (index / state.sockets.len() + socket_index * 3) % targets.len();
                        // Even sockets retain the original window. Odd sockets can also try a
                        // reported block that the adjacent-port candidates would have crowded out.
                        let window = if socket_index % 2 == 1 {
                            alternative_targets.as_deref().unwrap_or(&targets)
                        } else {
                            &targets
                        };
                        let addr = window[target_index];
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
                    }
                } else {
                    match state.role {
                        punch::PunchRole::ConeSniper => {
                            // Phase A: Sweep post-TargetReady PBA-64 sandwich & block bullseye targets FIRST
                            // (without consuming Phase-B `SNIPER_BURST_PROBES`!).
                            if state.priority_cursor < state.priority_targets.len() {
                                let p_idx = state.priority_cursor;
                                let target = state.priority_targets[p_idx];
                                state.priority_cursor += 1;
                                state.probed_priority.insert(target);
                                let stun_wrap = !test_fixture_any && p_idx % 8 == 7;
                                planned_probes.push((
                                    make_sniper_route(target, &state.sockets),
                                    false,
                                    stun_wrap,
                                    true,
                                ));
                            } else {
                                // Phase B: PBA-64 Stratified Feistel bijection across all CGNAT blade IPs
                                // (Pass 0 = 4,032 probes visits 100% of all 1,008 64-port PBA blocks on all 4 blades).
                                state.sniper_probes_sent =
                                    state.sniper_probes_sent.saturating_add(1);
                                let cursor = state.feistel_cursor;
                                let ip_count = peer_public_ips.len();
                                let ip = peer_public_ips[(cursor as usize) % ip_count];
                                let port_step = cursor / (ip_count as u32);
                                let port = punch::feistel_port(port_step, state.feistel_seed);
                                let stun_wrap = !test_fixture_any && port_step % 8 == 7;
                                state.feistel_cursor = state.feistel_cursor.wrapping_add(1);
                                let full_cycle =
                                    punch::EPHEMERAL_COUNT.saturating_mul(ip_count as u32);
                                if state.feistel_cursor >= full_cycle {
                                    state.feistel_cursor = 0;
                                    state.feistel_seed =
                                        state.feistel_seed.wrapping_add(0x9E37_79B9);
                                }
                                planned_probes.push((
                                    make_sniper_route(SocketAddr::new(ip, port), &state.sockets),
                                    false,
                                    stun_wrap,
                                    true,
                                ));
                            }
                        }
                        punch::PunchRole::SymmetricTarget => {
                            if !state.sockets.is_empty() {
                                let cursor = state.feistel_cursor as usize;
                                let socket_index = cursor % state.sockets.len();
                                let target_ep = remote.target_for_socket(socket_index).unwrap_or(targets[0]);
                                let sock = state.sockets[socket_index].clone();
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
                        }
                        _ => {
                            if !state.sockets.is_empty() {
                                // Stage 4 Dual-Symmetric: 256 sockets x per-blade 64,512-port Feistel bijection
                                // with coprime blade-to-socket indexing (`dual_symmetric_socket_index`).
                                let cursor = state.feistel_cursor;
                                let ip_count = peer_public_ips.len();
                                let blade_idx = (cursor as usize) % ip_count;
                                let ip = peer_public_ips[blade_idx];
                                let port_step = cursor / (ip_count as u32);
                                let port = punch::feistel_port(port_step, state.feistel_seed);
                                let sock_idx = punch::dual_symmetric_socket_index(
                                    port_step,
                                    blade_idx,
                                    state.sockets.len(),
                                    local_adm,
                                );
                                let sock = state.sockets[sock_idx].clone();
                                let stun_wrap = !test_fixture_any && cursor % 4 == 3;
                                state.feistel_cursor = state.feistel_cursor.wrapping_add(1);
                                let full_cycle =
                                    punch::EPHEMERAL_COUNT.saturating_mul(ip_count as u32);
                                if state.feistel_cursor >= full_cycle {
                                    state.feistel_cursor = 0;
                                    state.feistel_seed =
                                        state.feistel_seed.wrapping_add(0x9E37_79B9);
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
                }
                state.attempts = state.attempts.saturating_add(1);
                *global_budget -= 1;
            }
        }

        let mut accepted = 0;
        let mut first_error = None;
        for (index, (route, low_ttl, stun_wrap, skip_dup_check)) in
            planned_probes.into_iter().enumerate()
        {
            let path = route.key();
            if !skip_dup_check
                && self
                    .probes
                    .iter()
                    .any(|((peer, _), (k, _, _))| *peer == id && *k == path)
            {
                continue;
            }
            let ttl =
                (!test_fixture_any && low_ttl).then_some(if local_double_nat { 4 } else { 3 });
            let result = self
                .send_udp_probe(
                    id,
                    route,
                    rand::random(),
                    ttl,
                    !test_fixture_any && stun_wrap,
                )
                .await;
            if warmups.iter().any(|batch| batch.contains(&index)) {
                match result {
                    Ok(()) => accepted += 1,
                    Err(e) if first_error.is_none() => first_error = Some(e.to_string()),
                    _ => {}
                }
            }
        }
        if !warmups.is_empty() {
            let planned: usize = warmups.iter().map(|r| r.len()).sum();
            self.trace("punch_target_batch", serde_json::json!({"peer":id.to_string(), "target":peer_sniper,
                "alternate":remote.alternate_sniper_endpoint, "planned":planned,"kernel_accepted":accepted,"first_error":first_error}));
            if accepted == 0 {
                if let Some(state) = self.peers.get_mut(&id).and_then(|p| p.punch.as_mut()) {
                    state.pending_target_warmup |= initial_target_warmup;
                    state.renewal.warmup_pending |= retry_renewal;
                    if let Some(from) = retry_extra {
                        state.pending_extra_target_from = Some(from);
                    }
                    if spawn_post_warmup.is_some() {
                        if initial_target_warmup {
                            state.post_warmup_sampled = false;
                        }
                        if retry_extra.is_some() {
                            state.post_expansion_sampled = false;
                        }
                    }
                    state.fire_at = Some(Instant::now() + Duration::from_millis(600));
                }
                return;
            }
        }
        // Spawn `sample_post_warmup_blades` (`STUN_after`) AFTER the 48 outbound target packets
        // have been sent to the OS socket buffer so the CGNAT allocates their pinholes first!
        if let Some((my_gen, cancel_tok)) = spawn_post_warmup {
            let (post_warmup_servers, physical_v4) = self.peers.get(&id).and_then(|p| p.punch.as_ref())
                .filter(|s| s.renewal.round > 0 && !s.renewal.post_servers.is_empty())
                .map(|s| (s.renewal.post_servers.clone(), s.renewal.post_source))
                .unwrap_or((post_warmup_servers, physical_v4));
            let expected_blades = self
                .local_profile
                .blades
                .len()
                .max(post_warmup_servers.len())
                .clamp(1, 4);
            punch::sample_post_warmup_blades(
                id,
                my_gen,
                post_warmup_servers,
                expected_blades,
                physical_v4,
                self.event_tx.clone(),
                cancel_tok,
            );
        }
        if let Some(msg) = sync_to_send {
            self.send_punch_sync(id, &msg, one_way_ms).await;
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
                        "阶段 0 · 建立加密握手".to_string(),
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
                        "阶段 5 · 确认直连主线路".to_string(),
                        92u8,
                        "直连已打通，正在与对端确认主线路…".to_string(),
                    )
                } else if !p.discovery_done {
                    if let Some(st) = p.punch.as_ref().filter(|s| s.birthday_expanded) {
                        match st.role {
                            punch::PunchRole::ConeSniper => (
                                true,
                                "cone_sniper".to_string(),
                                "阶段 4 · 固定端口高频扫洞".to_string(),
                                85u8,
                                "中继已保障通信，正在以固定端口高频扫描对端多刀片 CGNAT…".to_string(),
                            ),
                            punch::PunchRole::SymmetricTarget => (
                                true,
                                "symmetric_target".to_string(),
                                "阶段 4 · 256 路端口阵列".to_string(),
                                85u8,
                                "中继已保障通信，已展开 256 路端口阵列锁定对端锥形端口…".to_string(),
                            ),
                            _ => (
                                true,
                                "birthday_array".to_string(),
                                "阶段 4 · 双端同步生日攻击".to_string(),
                                82u8,
                                "中继已保障通信，正在执行双端多套接字阵列全端口穿洞…".to_string(),
                            ),
                        }
                    } else if p.tcp_punch_round > 0 {
                        (
                            true,
                            "tcp_punch".to_string(),
                            "阶段 3 · TCP 同步穿洞".to_string(),
                            68u8,
                            "中继已保障通信，正在执行多端口预测打洞与 TCP 同步穿洞…".to_string(),
                        )
                    } else if p.punch.is_some() {
                        (
                            true,
                            "deep_punch".to_string(),
                            "阶段 2 · 多端口夹逼打洞".to_string(),
                            54u8,
                            "中继已保障通信，正在执行同步多端口夹逼预测打洞…".to_string(),
                        )
                    } else {
                        (
                            true,
                            "probing".to_string(),
                            "阶段 1 · 直连与常规探测".to_string(),
                            34u8,
                            "中继已保障通信，正在探测 IPv6、网关自动映射与常规直连…".to_string(),
                        )
                    }
                } else {
                    (
                        false,
                        "sustained_probe".to_string(),
                        "阶段 6 · 后台持续打洞".to_string(),
                        100u8,
                        if chosen.as_ref().is_some_and(|k| k.kind == PathKind::PeerRelay) {
                            "当前通过加密跳板通信，后台继续探测两台设备之间的直连路径。".to_string()
                        } else {
                            "当前通过中继通信，后台继续探测两台设备之间的直连路径。".to_string()
                        },
                    )
                };
            let p_elapsed = p.last_rates.0.elapsed().as_secs_f64().max(0.001);
            let p_tx_bps = p.tx_bytes.saturating_sub(p.last_rates.1) as f64 / p_elapsed;
            let p_rx_bps = p.rx_bytes.saturating_sub(p.last_rates.2) as f64 / p_elapsed;
            p.last_rates = (Instant::now(), p.tx_bytes, p.rx_bytes);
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
                tx_bps: p_tx_bps,
                rx_bps: p_rx_bps,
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
                is_owner: self.room_owner == Some(p.advert.id),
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
            s.turbo_mode = self.turbo_mode;
            s.room_owner = self.room_owner.map(|id| id.to_string());
            s.is_room_owner = self.room_owner == Some(self.identity.id);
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
