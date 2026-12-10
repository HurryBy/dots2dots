//! Public TCP NAT traversal: `SO_REUSEADDR`/`SO_REUSEPORT` TCP STUN & `/whoami`
//! public endpoint discovery on the active listener port, coordinated RFC 793
//! TCP Simultaneous Open with parity-flipped cross-diagonal scan & hop-safe Low-TTL
//! SYN conntrack warm-up, and Asymmetric Cone-Opener + Symmetric-Dialer TCP socket arrays.
pub(crate) mod held;
pub(crate) const ROUND_INTERVAL: std::time::Duration = std::time::Duration::from_secs(14);
use crate::{
    discovery::{TCP_STUN_SERVERS, public_ip},
    net_env,
    transport::{self, NetworkEvent, canonical},
};
use d2d_protocol::{control::NatProfile, frame::NodeId, stun};
use rand::Rng;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpPunchRole {
    #[default]
    Simultaneous,
    ConeOpener,
    SymmetricDialer,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TcpPunchSync {
    pub round: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<u64>,
    pub candidates: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stable_endpoint: Option<SocketAddr>,
    /// Exact listener endpoint from a current lease or corroborated TCP observations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse_listener: Option<SocketAddr>,
    #[serde(default)]
    pub role_hint: TcpPunchRole,
    #[serde(default)]
    pub fire_after_ms: u32,
    #[serde(default)]
    pub sync_ack: bool,
}

impl TcpPunchSync {
    pub fn advertised_listener(
        &self,
        leased: Option<SocketAddr>,
        advertised: &[SocketAddr],
        eligible: impl Fn(&SocketAddr) -> bool,
    ) -> Option<SocketAddr> {
        self.reverse_listener
            .into_iter()
            .chain(leased)
            .find(|ep| advertised.contains(ep) && eligible(ep))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct TcpStunSample {
    pub local: SocketAddr,
    pub server: SocketAddr,
    pub mapped: SocketAddr,
    pub at: Instant,
    pub binding_observer: bool,
}

impl TcpStunSample {
    fn new(
        local: SocketAddr,
        server: SocketAddr,
        mapped: SocketAddr,
        binding_observer: bool,
    ) -> Self {
        Self {
            local,
            server,
            mapped,
            at: Instant::now(),
            binding_observer,
        }
    }
}

#[derive(Default)]
pub(crate) struct TcpObservations {
    samples: Vec<TcpStunSample>,
    last_refresh: Option<Instant>,
}

impl TcpObservations {
    /// Put the most recently measured endpoint on each WAN ahead of older hints.
    pub fn order_candidates(&self, candidates: &mut [SocketAddr], preferred: Option<IpAddr>) {
        let mut by_wan = HashMap::new();
        for sample in self
            .samples
            .iter()
            .rev()
            .filter(|s| s.at.elapsed() <= Duration::from_secs(120))
        {
            by_wan.entry(sample.mapped.ip()).or_insert(sample.mapped);
        }
        candidates.sort_by_key(|a| {
            (
                by_wan.get(&a.ip()) != Some(a),
                Some(a.ip()) != preferred,
                !a.is_ipv4(),
            )
        });
    }

    /// Recheck up to two previously responsive TCP STUN observers using the
    /// listening port. A successful direct path cancels this round's sampling.
    pub fn refresh_before_next_round(
        &mut self,
        local: SocketAddr,
        at: tokio::time::Instant,
        events: mpsc::Sender<NetworkEvent>,
        network: CancellationToken,
        direct: CancellationToken,
    ) {
        if self
            .last_refresh
            .is_some_and(|t| t.elapsed() < Duration::from_secs(12))
        {
            return;
        }
        let mut seen_wans = HashSet::new();
        let servers: Vec<_> = self
            .samples
            .iter()
            .rev()
            .filter(|s| {
                s.binding_observer && s.local == local && s.at.elapsed() <= Duration::from_secs(120)
            })
            .filter(|s| seen_wans.insert(s.mapped.ip()))
            .take(2)
            .map(|s| s.server)
            .collect();
        if servers.is_empty() {
            return;
        }
        self.last_refresh = Some(Instant::now());
        tokio::spawn(async move {
            let refresh = async {
                tokio::time::sleep_until(at).await;
                let mut requests = tokio::task::JoinSet::new();
                for server in servers {
                    requests.spawn(async move {
                        Some(TcpStunSample::new(
                            local,
                            server,
                            query_tcp_stun_once(local, server).await?,
                            true,
                        ))
                    });
                }
                while let Some(result) = requests.join_next().await {
                    if let Ok(Some(sample)) = result {
                        let _ = events
                            .send(NetworkEvent::TcpStun {
                                sample,
                                network: network.clone(),
                            })
                            .await;
                    }
                }
            };
            tokio::select! {
                biased;
                _ = network.cancelled() => {},
                _ = direct.cancelled() => {},
                _ = refresh => {},
            }
        });
    }

    pub fn record(&mut self, sample: TcpStunSample, profile: &mut NatProfile) {
        if !profile.tcp_public.contains(&sample.mapped) {
            if profile.tcp_public.len() == 12 {
                profile.tcp_public.remove(0);
            }
            profile.tcp_public.push(sample.mapped);
        }
        if !sample.mapped.is_ipv4() {
            return;
        }
        if self
            .samples
            .iter()
            .any(|s| s.local == sample.local && s.server == sample.server && s.at > sample.at)
        {
            return;
        }
        self.samples.retain(|s| {
            s.local == sample.local
                && s.server != sample.server
                && sample.at.saturating_duration_since(s.at) <= Duration::from_secs(120)
        });
        self.samples.push(sample);
        self.samples.sort_by_key(|s| s.at);
        if self.samples.len() > 32 {
            self.samples.remove(0);
        }

        // Attribute port sequences to one public IPv4, and count independent TCP
        // destinations before calling a mapping stable. The most informative WAN
        // provides the single set of hints supported by the current wire profile.
        let mut by_wan: std::collections::BTreeMap<IpAddr, Vec<&TcpStunSample>> =
            Default::default();
        for s in &self.samples {
            by_wan.entry(s.mapped.ip()).or_default().push(s);
        }
        let Some(group) = by_wan.values().max_by_key(|g| {
            let different = g.iter().any(|s| s.mapped != g[0].mapped);
            (different, g.len(), g.last().map(|s| s.at))
        }) else {
            return;
        };
        let mut ports = Vec::new();
        for s in group {
            if ports.last() != Some(&s.mapped.port()) {
                ports.push(s.mapped.port());
            }
        }
        profile.tcp_step = 0;
        profile.tcp_drift_per_sec = 0;
        profile.tcp_pba_blocks.clear();
        let mapping = match ports.as_slice() {
            [_] if group.iter().any(|s| s.server.ip() != group[0].server.ip()) => {
                "endpoint_independent"
            }
            [_] if by_wan.len() > 1 => "destination_dependent",
            [_] => "",
            [a, b] => {
                let delta = i32::from(*b) - i32::from(*a);
                if delta.abs() <= 128 {
                    profile.tcp_step = delta as i16;
                    "sequential"
                } else if let Some(width) = [256u16, 512, 1024].into_iter().find(|w| a / w == b / w)
                {
                    // A possible block on this WAN is a dialing hint, never a fixed endpoint.
                    let lo = a & !(width - 1);
                    profile.tcp_pba_blocks.push((lo, lo | (width - 1)));
                    "pba"
                } else {
                    "destination_dependent"
                }
            }
            _ => {
                let elapsed = group.last().unwrap().at.duration_since(group[0].at);
                let allocation =
                    crate::nat::analyze_port_allocation(&ports, elapsed.as_millis() as u64);
                profile.tcp_drift_per_sec = allocation.drift_per_sec;
                profile.tcp_pba_blocks = allocation.pba_blocks;
                profile.tcp_step = allocation.step;
                if allocation.step != 0 {
                    "sequential"
                } else if !profile.tcp_pba_blocks.is_empty() {
                    "pba"
                } else {
                    "destination_dependent"
                }
            }
        };
        profile.tcp_mapping = mapping.into();
    }

    pub fn confirmed_endpoint(&self, preferred: Option<IpAddr>) -> Option<SocketAddr> {
        let now = Instant::now();
        let recent =
            |s: &TcpStunSample| now.saturating_duration_since(s.at) <= Duration::from_secs(120);
        self.samples
            .iter()
            .filter(|s| recent(s))
            .filter(|s| {
                self.samples.iter().any(|other| {
                    recent(other) && other.mapped == s.mapped && other.server.ip() != s.server.ip()
                }) && !self.samples.iter().any(|other| {
                    recent(other) && other.mapped.ip() == s.mapped.ip() && other.mapped != s.mapped
                })
            })
            .max_by_key(|s| (Some(s.mapped.ip()) == preferred, s.at))
            .map(|s| s.mapped)
    }
}

#[derive(Clone, Debug)]
pub struct TcpPunchParams {
    pub round: u64,
    pub peer: NodeId,
    pub local_v4: Option<Ipv4Addr>,
    pub local_v6: Option<Ipv6Addr>,
    pub tcp_port: u16,
    pub role: TcpPunchRole,
    pub peer_stable: Option<SocketAddr>,
    pub reverse_listener: Option<SocketAddr>,
    pub targets: Vec<SocketAddr>,
    pub suppressed_targets: HashSet<SocketAddr>,
    pub held: held::Round,
    pub initial_delay: Duration,
    pub use_low_ttl: bool,
    pub double_nat: bool,
    pub observed_ttl: u8,
    pub turbo_mode: bool,
    pub direct_established: CancellationToken,
}

/// Creates a non-blocking TCP socket bound to `local_bind` with `SO_REUSEADDR`
/// (and `SO_REUSEPORT` on Unix/Android) so outbound STUN probes and simultaneous-open
/// `SYN`s share the exact NAT port mapping as the node's `TcpListener`.
pub fn reusable_tcp_socket(local_bind: SocketAddr, ttl_v4: Option<u32>) -> io::Result<TcpSocket> {
    let domain = if local_bind.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    {
        let _ = socket.set_reuse_port(true);
    }
    let _ = socket.set_tcp_nodelay(true);
    if let IpAddr::V4(v4) = local_bind.ip() {
        if !v4.is_unspecified() && !v4.is_loopback() {
            net_env::bind_socket_to_physical_v4(&socket, Some(v4), None);
        }
    }
    if let Some(ttl) = ttl_v4.filter(|_| local_bind.is_ipv4()) {
        let _ = socket.set_ttl_v4(ttl.clamp(1, 64));
    }
    socket.set_nonblocking(true)?;
    socket.bind(&local_bind.into())?;
    Ok(TcpSocket::from_std_stream(socket.into()))
}

/// Creates an ephemeral non-blocking TCP socket bound to `local_v4:0` (or `0.0.0.0:0`)
/// and pinned directly to the physical NIC for the `SymmetricDialer` multi-port source array.
pub fn ephemeral_tcp_socket(local_v4: Option<Ipv4Addr>) -> io::Result<TcpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    let _ = socket.set_tcp_nodelay(true);
    socket.set_nonblocking(true)?;
    if let Some(ip) = local_v4.filter(|ip| !ip.is_unspecified() && !ip.is_loopback()) {
        net_env::bind_socket_to_physical_v4(&socket, Some(ip), None);
        if socket.bind(&SocketAddr::new(IpAddr::V4(ip), 0).into()).is_ok() {
            return Ok(TcpSocket::from_std_stream(socket.into()));
        }
    }
    socket.bind(&SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).into())?;
    Ok(TcpSocket::from_std_stream(socket.into()))
}

async fn query_tcp_stun_once(local_bind: SocketAddr, server: SocketAddr) -> Option<SocketAddr> {
    let sock = reusable_tcp_socket(local_bind, None).ok()?;
    let mut stream = tokio::time::timeout(Duration::from_millis(1200), sock.connect(server))
        .await
        .ok()?
        .ok()?;
    let (txid, req) = stun::binding_request();
    tokio::time::timeout(Duration::from_millis(800), stream.write_all(&req))
        .await
        .ok()?
        .ok()?;
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
    while tokio::time::Instant::now() < deadline && buf.len() < 1024 {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        let n = tokio::time::timeout(remain, stream.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Ok(Some((ep, _))) = stun::parse_tcp_response(&buf, &txid) {
            // This dedicated one-transaction connection has consumed its complete
            // reply. Release the observer tuple for the next listener-port sample.
            let _ = SockRef::from(&stream).set_linger(Some(Duration::ZERO));
            return Some(canonical(ep)).filter(|ep| public_ip(ep.ip()));
        }
    }
    None
}

async fn query_relay_whoami_http(
    local_bind: SocketAddr,
    relay_addr: SocketAddr,
    host_header: &str,
) -> Option<SocketAddr> {
    let sock = reusable_tcp_socket(local_bind, None).ok()?;
    let mut stream = tokio::time::timeout(Duration::from_millis(1200), sock.connect(relay_addr))
        .await
        .ok()?
        .ok()?;
    let req = format!(
        "GET /whoami HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(Duration::from_millis(800), stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let mut raw = Vec::with_capacity(512);
    let mut limited = (&mut stream).take(4096);
    tokio::time::timeout(Duration::from_millis(1000), limited.read_to_end(&mut raw))
        .await
        .ok()?
        .ok()?;
    let text = String::from_utf8_lossy(&raw);
    let (_, body) = text.split_once("\r\n\r\n")?;
    let val: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
    if let Some(ep_str) = val.get("endpoint").and_then(|v| v.as_str()) {
        if let Ok(sa) = ep_str.parse::<SocketAddr>() {
            let sa = canonical(sa);
            if public_ip(sa.ip()) && sa.port() > 0 {
                return Some(sa);
            }
        }
    }
    None
}

/// Discovers our public TCP mapped endpoints for `tcp_port` via concurrent STUN-over-TCP
/// (RFC 5389) and plain-HTTP relay `/whoami` (avoiding 8+ second sequential head-of-line blocking).
pub fn spawn_tcp_stun(
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    tcp_port: u16,
    relay_http_whoami: Option<(SocketAddr, String)>,
    events: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
) {
    if tcp_port == 0 {
        return;
    }
    tokio::spawn(async move {
        let bind_v4 = SocketAddr::new(
            IpAddr::V4(local_v4.unwrap_or(Ipv4Addr::UNSPECIFIED)),
            tcp_port,
        );
        let task = async {
            let mut jobs: tokio::task::JoinSet<(bool, Vec<TcpStunSample>)> =
                tokio::task::JoinSet::new();
            if let Some((relay_addr, host)) = relay_http_whoami {
                if relay_addr.is_ipv4() && public_ip(relay_addr.ip()) {
                    jobs.spawn(async move {
                        let mut out = Vec::new();
                        if let Some(ep) =
                            query_relay_whoami_http(bind_v4, relay_addr, &host).await
                        {
                            out.push(TcpStunSample::new(bind_v4, relay_addr, ep, false));
                        } else {
                            // If the first SYN/connect dropped before establishing a 5-tuple,
                            // retry once after a brief backoff.
                            tokio::time::sleep(Duration::from_millis(120)).await;
                            if let Some(ep) =
                                query_relay_whoami_http(bind_v4, relay_addr, &host).await
                            {
                                out.push(TcpStunSample::new(bind_v4, relay_addr, ep, false));
                            }
                        }
                        (true, out)
                    });
                }
            }
            for &server_host in TCP_STUN_SERVERS.iter().take(6) {
                jobs.spawn(async move {
                    let mut out = Vec::new();
                    let addrs = net_env::resolve_clean(server_host, local_v4).await;
                    if let Some(v4_srv) = addrs.iter().copied().find(|a| a.is_ipv4()) {
                        if let Some(ep) = query_tcp_stun_once(bind_v4, v4_srv).await {
                            out.push(TcpStunSample::new(bind_v4, v4_srv, ep, true));
                        }
                    }
                    if let (Some(v6_local), Some(v6_srv)) =
                        (local_v6, addrs.iter().copied().find(|a| a.is_ipv6()))
                    {
                        let bind_v6 = SocketAddr::new(IpAddr::V6(v6_local), tcp_port);
                        if let Some(ep) = query_tcp_stun_once(bind_v6, v6_srv).await {
                            out.push(TcpStunSample::new(bind_v6, v6_srv, ep, true));
                        }
                    }
                    (false, out)
                });
            }

            let mut whoami_ep: Option<SocketAddr> = None;
            let mut seen_servers = 0usize;
            while let Some(res) = jobs.join_next().await {
                let Ok((is_whoami, eps)) = res else {
                    continue;
                };
                if is_whoami {
                    if let Some(&sample) = eps.first() {
                        whoami_ep = Some(sample.mapped);
                        let _ = events
                            .send(NetworkEvent::TcpStun {
                                sample,
                                network: cancel.clone(),
                            })
                            .await;
                    }
                } else if !eps.is_empty() {
                    seen_servers += 1;
                    for sample in eps {
                        let _ = events
                            .send(NetworkEvent::TcpStun {
                                sample,
                                network: cancel.clone(),
                            })
                            .await;
                    }
                    if seen_servers >= 4 && whoami_ep.is_some() {
                        jobs.abort_all();
                        break;
                    }
                }
            }
            let _ = events
                .send(NetworkEvent::Diagnostic {
                    kind: "tcp_stun_summary".into(),
                    detail: serde_json::json!({
                        "local_tcp_port": tcp_port,
                        "relay_whoami": whoami_ep,
                        "stun_servers_responded": seen_servers,
                    }),
                })
                .await;
        };
        tokio::select! {
            _ = cancel.cancelled() => {},
            _ = task => {},
        }
    });
}

/// Expands observed TCP public endpoints with parity-flipped cross-diagonal stride
/// guesses, static port-forward synthesis, and CGNAT PBA subscriber blocks.
pub fn expand_tcp_targets_with_profile(
    observed: &[SocketAddr],
    profile: Option<&NatProfile>,
    is_initiator: bool,
    max_targets: usize,
) -> Vec<SocketAddr> {
    expand_tcp_targets_filtered(observed, profile, is_initiator, max_targets, None)
}

/// Expands observed TCP public endpoints while excluding known transparent-proxy
/// dead endpoints (`suppressed`), preserving CGNAT WAN IPs for fresh port prediction.
pub fn expand_tcp_targets_filtered(
    observed: &[SocketAddr],
    profile: Option<&NatProfile>,
    is_initiator: bool,
    max_targets: usize,
    suppressed: Option<&HashSet<SocketAddr>>,
) -> Vec<SocketAddr> {
    let cap = max_targets.clamp(8, 64);
    let mut out = Vec::with_capacity(cap);
    let is_suppressed = |cand: &SocketAddr| suppressed.is_some_and(|s| s.contains(cand));
    let mut push = |cand: SocketAddr| -> bool {
        if cand.port() >= 1024
            && !is_suppressed(&cand)
            && !out.contains(&cand)
            && out.len() < cap
        {
            out.push(cand);
        }
        out.len() >= cap
    };

    let mut v4_ips: Vec<IpAddr> = Vec::new();
    for &ep in observed {
        if ep.is_ipv4() && !v4_ips.contains(&ep.ip()) {
            v4_ips.push(ep.ip());
        }
    }

    if let Some(prof) = profile {
        if let Some(upnp) = prof.upnp_tcp {
            if v4_ips.contains(&upnp.ip()) && push(upnp) {
                return out;
            }
        }
    }

    for &ep in observed {
        if push(ep) {
            return out;
        }
    }

    if let Some(prof) = profile {
        if prof.local_tcp_port >= 1024 {
            for &ip in v4_ips.iter().take(2) {
                if push(SocketAddr::new(ip, prof.local_tcp_port)) {
                    return out;
                }
            }
        }
    }

    let step = profile
        .map(|p| {
            if p.tcp_step != 0 {
                i32::from(p.tcp_step)
            } else {
                i32::from(p.step)
            }
        })
        .unwrap_or(0);
    let drift = profile
        .map(|p| {
            if p.tcp_drift_per_sec > 0 {
                i32::from(p.tcp_drift_per_sec.min(64))
            } else {
                i32::from(p.drift_per_sec.min(48))
            }
        })
        .unwrap_or(0);

    // Parity-flipped cross-diagonal order: Initiator walks 1..=16 forward; Responder walks
    // 8..=1 then 16..=9 so `a + b` hits both even and odd counter sums without parity misses!
    let k_order: [i32; 16] = if is_initiator {
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
    } else {
        [8, 7, 6, 5, 4, 3, 2, 1, 16, 15, 14, 13, 12, 11, 10, 9]
    };
    let effective_step = if step != 0 && step.abs() <= 128 {
        step
    } else {
        1
    };
    let max_k = if step != 0 && step.abs() <= 128 {
        16usize
    } else {
        6usize
    };
    for &k in k_order.iter().take(max_k) {
        for &ep in observed.iter().rev().take(3) {
            if !ep.is_ipv4() {
                continue;
            }
            for cand_port in [
                i32::from(ep.port()) + k * effective_step,
                i32::from(ep.port()) + k * effective_step + drift,
                i32::from(ep.port()) - (k.min(4)) * effective_step,
            ] {
                if (1024..=65535).contains(&cand_port)
                    && push(SocketAddr::new(ep.ip(), cand_port as u16))
                {
                    return out;
                }
            }
        }
    }

    // TCP / shared subscriber CGNAT PBA block & active tip sweep.
    if let Some(prof) = profile {
        for &tip in prof.pba_tips.iter().take(2) {
            if tip >= 1024 {
                for delta in 1..=16u16 {
                    for &ip in v4_ips.iter().take(2) {
                        if push(SocketAddr::new(ip, tip.saturating_add(delta))) {
                            return out;
                        }
                    }
                }
            }
        }
        let blocks = if !prof.tcp_pba_blocks.is_empty() {
            &prof.tcp_pba_blocks
        } else {
            &prof.pba_blocks
        };
        for &(lo, hi) in blocks.iter().take(2) {
            let lo = lo.max(1024);
            if hi >= lo {
                for p in lo..=hi {
                    for &ip in v4_ips.iter().take(2) {
                        if push(SocketAddr::new(ip, p)) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    out
}

/// Expands observed TCP public endpoints with small forward port-stride guesses
/// when TCP NAT exhibits sequential allocation.
#[cfg(test)]
pub fn expand_tcp_targets(observed: &[SocketAddr], step: i16) -> Vec<SocketAddr> {
    let mut prof = NatProfile::default();
    prof.tcp_step = step;
    expand_tcp_targets_with_profile(observed, Some(&prof), true, 16)
}

/// Executes coordinated multi-mode TCP NAT traversal:
/// - `ConeOpener`: Hop-safe Low-TTL (`TTL=3..4`) SYN spray across up to 24 predicted/PBA
///   ports on the Symmetric peer (opening local NAT4 pinholes without triggering remote
///   `TCP RST`), paired with held `SYN_SENT` sockets and the node's active `TcpListener`.
/// - `SymmetricDialer`: Concurrent 24-socket ephemeral TCP source-port array (`bind(0)`)
///   dialing the Cone peer's `peer_stable` endpoint so fresh CGNAT port allocations
///   intersect the Cone Opener's pinholes (or enter EIF/ADF/UPnP directly).
/// - `Simultaneous`: Parity-flipped cross-diagonal Low-TTL warm-up + 3 staggered waves
///   of held `SO_REUSEADDR`/`SO_REUSEPORT` `SYN_SENT` sockets.
fn listener_wave_targets(
    targets: &[SocketAddr],
    budget: usize,
    waves: u64,
    round: u64,
    wave: u64,
) -> Vec<SocketAddr> {
    if targets.len() <= budget || wave == 0 {
        return targets.iter().copied().take(budget).collect();
    }
    // Repeat the leading observations every wave. Wave zero also preserves the
    // entire original prefix on every round; later waves visit the rest in turn.
    let anchors = 2.min(budget);
    let tail = &targets[anchors..];
    let ordinal =
        u128::from(round.saturating_sub(1)) * u128::from(waves - 1) + u128::from(wave - 1);
    let offset = ((ordinal + 1) * (budget - anchors) as u128 % tail.len() as u128) as usize;
    targets[..anchors]
        .iter()
        .chain(tail.iter().cycle().skip(offset).take(budget - anchors))
        .copied()
        .collect()
}

pub fn spawn_tcp_punch(
    params: TcpPunchParams,
    events: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
) {
    let start_held = params.held.start_guard();
    if params.tcp_port == 0
        || (params.targets.is_empty()
            && params.peer_stable.is_none()
            && params.reverse_listener.is_none())
    {
        return;
    }
    let fire_at = tokio::time::Instant::now() + params.initial_delay;
    let wave_cancel = cancel.child_token();
    tokio::spawn(async move {
        // One ordinary connection can use the peer's existing listener immediately.
        // Its TCP handshake only registers a route. The normal encrypted exchange
        // decides reachability and cancels the simultaneous-open fallback.
        if let Some(listener) = params.reverse_listener {
            let events = events.clone();
            let cancel = cancel.clone();
            let confirmed = params.direct_established.clone();
            let local_v4 = params.local_v4;
            let peer = params.peer;
            let round = params.round;
            tokio::spawn(async move {
                let result = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    _ = confirmed.cancelled() => return,
                    result = tokio::time::timeout(Duration::from_millis(1800), net_env::connect_tcp_direct(listener, local_v4, None)) => result,
                };
                let (local, outcome) = match result {
                    Ok(Ok(stream)) => {
                        let local = stream.local_addr().ok().map(canonical);
                        match transport::spawn_tcp(stream, events.clone(), cancel) {
                            Ok(route) => {
                                if events
                                    .send(NetworkEvent::RouteReady { peer, route })
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                (local, "stream_registered".to_owned())
                            }
                            Err(e) => (local, e.to_string()),
                        }
                    }
                    Ok(Err(e)) => (None, e.to_string()),
                    Err(_) => (None, "connect_timeout".to_owned()),
                };
                let _ = events.send(NetworkEvent::Diagnostic {
                    kind: "tcp_reverse_dial".into(),
                    detail: serde_json::json!({"peer":peer.to_string(), "round":round, "listener":listener, "local":local, "outcome":outcome}),
                }).await;
            });
        }
        let bind_v4 = SocketAddr::new(
            IpAddr::V4(params.local_v4.unwrap_or(Ipv4Addr::UNSPECIFIED)),
            params.tcp_port,
        );
        let hop_ttl: u32 =
            crate::punch_engine::safe_warmup_ttl(params.observed_ttl, params.double_nat);
        let warmup_cap = match params.role {
            TcpPunchRole::ConeOpener => 24usize,
            TcpPunchRole::Simultaneous => 16usize,
            TcpPunchRole::SymmetricDialer => 6usize,
        };

        // Step 1: Hop-safe Low-TTL SYN local-NAT pinhole creation bounded inside the pre-`fire_at` window.
        if params.use_low_ttl {
            let now = tokio::time::Instant::now();
            let warmup_start = fire_at
                .checked_sub(Duration::from_millis(35))
                .unwrap_or(now)
                .max(now);
            if warmup_start > now {
                tokio::select! {
                    _ = wave_cancel.cancelled() => return,
                    _ = params.direct_established.cancelled() => return,
                    _ = tokio::time::sleep_until(warmup_start) => {},
                }
            }
            let warmup_deadline =
                fire_at.max(tokio::time::Instant::now() + Duration::from_millis(22));
            let mut warmups = tokio::task::JoinSet::new();
            for &target in params
                .targets
                .iter()
                .filter(|a| a.is_ipv4() && public_ip(a.ip()))
                .take(warmup_cap)
                .filter(|a| !params.held.skips_warmup(a))
            {
                warmups.spawn(async move {
                    if let Ok(sock) = reusable_tcp_socket(bind_v4, Some(hop_ttl)) {
                        let _ =
                            tokio::time::timeout_at(warmup_deadline, sock.connect(target)).await;
                    }
                });
            }
            loop {
                tokio::select! {
                    _ = wave_cancel.cancelled() => return,
                    _ = params.direct_established.cancelled() => return,
                    _ = tokio::time::sleep_until(warmup_deadline) => break,
                    next = warmups.join_next() => {
                        if next.is_none() {
                            break;
                        }
                    }
                }
            }
            warmups.shutdown().await;
        }

        if tokio::time::Instant::now() < fire_at {
            tokio::select! {
                _ = wave_cancel.cancelled() => return,
                _ = params.direct_established.cancelled() => return,
                _ = tokio::time::sleep_until(fire_at) => {},
            }
        }

        // Release the first full-TTL connect after the low-TTL socket is gone.
        // Dropping the guard on an early return also releases the held attempts.
        drop(start_held);
        let mut connect_set = tokio::task::JoinSet::new();

        // Step 2A: Asymmetric Symmetric-Dialer ephemeral source-port array (64 sockets normal, 96 turbo).
        // Delayed +25ms past `fire_at` so `ConeOpener`'s Wave 0 pinholes are guaranteed open first.
        if params.role == TcpPunchRole::SymmetricDialer {
            if let Some(stable_target) =
                params.peer_stable.or_else(|| params.targets.first().copied())
            {
                let local_v4 = params.local_v4;
                let dialer_sockets: u64 = if cfg!(test) {
                    24
                } else if params.turbo_mode {
                    96
                } else {
                    64
                };
                for idx in u64::from(params.reverse_listener.is_some())..dialer_sockets {
                    let sub_wave = idx / 16;
                    let jitter_ms = rand::thread_rng().gen_range(0..20u64);
                    let delay = Duration::from_millis(25 + sub_wave * 110 + jitter_ms);
                    let child = wave_cancel.clone();
                    connect_set.spawn(async move {
                        tokio::select! {
                            _ = child.cancelled() => return None,
                            _ = tokio::time::sleep(delay) => {},
                        }
                        if stable_target.is_ipv4() {
                            let sock = ephemeral_tcp_socket(local_v4).ok()?;
                            tokio::time::timeout(
                                Duration::from_millis(1800),
                                sock.connect(stable_target),
                            )
                            .await
                            .ok()?
                            .ok()
                        } else {
                            tokio::time::timeout(
                                Duration::from_millis(1800),
                                TcpStream::connect(stable_target),
                            )
                            .await
                            .ok()?
                            .ok()
                        }
                    });
                }
            }
        }

        // Step 2B: Held SYN_SENT Simultaneous-Open waves on `tcp_port`.
        let (waves, per_wave) = match params.role {
            TcpPunchRole::ConeOpener => (2u64, 12usize),
            TcpPunchRole::SymmetricDialer => (2u64, 6usize),
            TcpPunchRole::Simultaneous => (3u64, 14usize),
        };
        let dialed = Arc::new(std::sync::Mutex::new(HashSet::new()));
        for wave in 0..waves {
            for target in
                listener_wave_targets(&params.targets, per_wave, waves, params.round, wave)
            {
                let local_bind = held::listener_bind(target, params.tcp_port, params.local_v4, params.local_v6);
                let held = params.held.reservation(&target);
                // Tight 0..12ms jitter on Wave 0 maximizes air-crossing probability at `fire_at`.
                let jitter_cap = if wave == 0 { 12u64 } else { 24u64 };
                let jitter_ms = rand::thread_rng().gen_range(0..jitter_cap);
                let delay = Duration::from_millis(wave * 140 + jitter_ms);
                let child = wave_cancel.clone();
                let dialed = dialed.clone();
                connect_set.spawn(async move {
                    tokio::select! {
                        _ = child.cancelled() => return None,
                        _ = tokio::time::sleep(delay) => {},
                    }
                    if held.is_some_and(|active| !active.is_cancelled()) { return None; }
                    let sock = reusable_tcp_socket(local_bind, None).ok()?;
                    dialed.lock().unwrap().insert(target);
                    match tokio::time::timeout(Duration::from_millis(1800), sock.connect(target))
                        .await
                    {
                        Ok(Ok(stream)) => {
                            let sock_ref = SockRef::from(&stream);
                            let _ = sock_ref.set_ttl_v4(64);
                            Some(stream)
                        }
                        _ => None,
                    }
                });
            }
        }

        // Auxiliary unbound ephemeral connect on top 2 unsuppressed targets (for UPnP/EIF/ADF TCP),
        // delayed +260ms so campus transparent TCP proxies cannot race ahead or collide with Wave 0/1
        // `SO_REUSEADDR` simultaneous-open pinholes.
        if params.role != TcpPunchRole::SymmetricDialer {
            let aux_local_v4 = params.local_v4;
            for &primary in params
                .targets
                .iter()
                .filter(|t| !params.suppressed_targets.contains(t) && Some(**t) != params.reverse_listener)
                .take(2 - usize::from(params.reverse_listener.is_some()))
            {
                let child = wave_cancel.clone();
                connect_set.spawn(async move {
                    tokio::select! {
                        _ = child.cancelled() => return None,
                        _ = tokio::time::sleep(Duration::from_millis(260)) => {},
                    }
                    tokio::time::timeout(
                        Duration::from_millis(1500),
                        net_env::connect_tcp_direct(primary, aux_local_v4, None),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                });
            }
        }

        // IMPORTANT: Do NOT cancel `wave_cancel` on the first raw TCP 3-way handshake!
        // Campus transparent TCP proxies spoof local `SYN-ACK` in ~1ms; aborting `wave_cancel`
        // on raw `TcpStream` connect would kill all genuine `SO_REUSEADDR` simultaneous-open
        // `SYN_SENT` pinholes. Only abort early once `Engine` signals `direct_established`
        // after an authenticated E2E Noise packet/PONG arrives!
        let mut established_remotes: Vec<String> = Vec::new();
        let mut per_addr_registered: HashMap<SocketAddr, usize> = HashMap::new();
        let mut total_registered = 0usize;
        loop {
            let next = tokio::select! {
                _ = wave_cancel.cancelled() => break,
                _ = params.direct_established.cancelled() => {
                    wave_cancel.cancel();
                    break;
                }
                res = connect_set.join_next() => res,
            };
            let Some(res) = next else {
                break;
            };
            if let Ok(Some(stream)) = res {
                let peer_addr = stream.peer_addr().ok().map(canonical);
                if let Some(addr) = peer_addr {
                    let per_addr_cap = if Some(addr) == params.peer_stable {
                        4usize
                    } else {
                        2usize
                    };
                    let count = per_addr_registered.entry(addr).or_insert(0);
                    if *count >= per_addr_cap || total_registered >= 24 {
                        continue;
                    }
                    *count += 1;
                }
                let remote_str = peer_addr.map(|a| a.to_string());
                if let Ok(route) = transport::spawn_tcp(stream, events.clone(), cancel.clone()) {
                    total_registered += 1;
                    if let Some(r) = remote_str {
                        if established_remotes.len() < 8 && !established_remotes.contains(&r) {
                            established_remotes.push(r);
                        }
                    }
                    let _ = events
                        .send(NetworkEvent::RouteReady {
                            peer: params.peer,
                            route,
                        })
                        .await;
                }
            }
        }
        let mut listener_targets: Vec<_> = dialed.lock().unwrap().iter().copied().collect();
        listener_targets.sort_unstable();
        let _ = events
            .send(NetworkEvent::Diagnostic {
                kind: "tcp_punch_wave_result".into(),
                detail: serde_json::json!({
                    "peer": params.peer.to_string(),
                    "role": params.role,
                    "peer_stable": params.peer_stable,
                    "targets_count": params.targets.len(),
                    "round": params.round,
                    "listener_targets_attempted": listener_targets.len(),
                    "listener_targets": listener_targets,
                    "reverse_listener": params.reverse_listener,
                    "suppressed_count": params.suppressed_targets.len(),
                    "targets_sample": params.targets.iter().take(6).collect::<Vec<_>>(),
                    "connected": !established_remotes.is_empty(),
                    "registered_streams": total_registered,
                    "established_remote": established_remotes.first().cloned(),
                    "established_remotes": established_remotes,
                }),
            })
            .await;
    });
}

/// Runs a coordinated TCP Simultaneous Open wave against `targets`.
#[cfg(test)]
#[allow(dead_code)]
pub fn spawn_simultaneous_open(
    peer: NodeId,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    tcp_port: u16,
    targets: Vec<SocketAddr>,
    initial_delay: Duration,
    use_low_ttl: bool,
    events: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
) {
    spawn_tcp_punch(
        TcpPunchParams {
            round: 1,
            peer,
            local_v4,
            local_v6,
            tcp_port,
            role: TcpPunchRole::Simultaneous,
            peer_stable: None,
            reverse_listener: None,
            targets,
            suppressed_targets: HashSet::new(),
            held: Default::default(),
            initial_delay,
            use_low_ttl,
            double_nat: false,
            observed_ttl: 0,
            turbo_mode: false,
            direct_established: CancellationToken::new(),
        },
        events,
        cancel,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_listener_requires_an_exact_advertised_endpoint_and_accepts_legacy_sync() {
        let mut sync: TcpPunchSync = serde_json::from_str(
            r#"{"round":3,"candidates":[],"stable_endpoint":"127.0.0.1:3000"}"#,
        )
        .unwrap();
        let listener: SocketAddr = "127.0.0.1:3000".parse().unwrap();
        assert!(sync.scope.is_none());
        assert_eq!(sync.advertised_listener(None, &[listener], |_| true), None);
        sync.reverse_listener = Some("127.0.0.1:3001".parse().unwrap());
        assert_eq!(sync.advertised_listener(None, &[listener], |_| true), None);
        assert_eq!(
            sync.advertised_listener(Some(listener), &[listener], |_| true),
            Some(listener)
        );
        assert_eq!(
            sync.advertised_listener(Some(listener), &[listener], |_| false),
            None
        );
    }

    #[tokio::test]
    async fn changing_tcp_mapping_is_resampled_from_the_live_listener_before_the_next_round() {
        let bind = SocketAddr::from(([127, 0, 0, 1], 0));
        let listener = reusable_tcp_socket(bind, None).unwrap().listen(8).unwrap();
        let local = listener.local_addr().unwrap();
        let observer = tokio::net::TcpListener::bind(bind).await.unwrap();
        let server = observer.local_addr().unwrap();
        let old = SocketAddr::from(([198, 51, 100, 31], 35000));
        let new = SocketAddr::from(([198, 51, 100, 31], 40000));
        let task = tokio::spawn(async move {
            let mut streams = Vec::new();
            for mapped in [old, new] {
                let (mut stream, source) = observer.accept().await.unwrap();
                assert_eq!(source, local);
                let mut request = [0; 20];
                stream.read_exact(&mut request).await.unwrap();
                let id = stun::parse_binding_request(&request).unwrap();
                stream
                    .write_all(&stun::binding_response(&id, mapped))
                    .await
                    .unwrap();
                streams.push(stream);
            }
        });
        let mut observations = TcpObservations::default();
        let mut profile = NatProfile::default();
        let first = query_tcp_stun_once(local, server).await.unwrap();
        assert_eq!(first, old);
        observations.record(TcpStunSample::new(local, server, first, true), &mut profile);
        let (events, mut rx) = mpsc::channel(4);
        observations.refresh_before_next_round(
            local,
            tokio::time::Instant::now(),
            events,
            CancellationToken::new(),
            CancellationToken::new(),
        );
        let Some(NetworkEvent::TcpStun { sample, .. }) =
            tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap()
        else {
            panic!("listener port could not be measured again with the same observer");
        };
        assert_eq!(sample.mapped, new);
        observations.record(sample, &mut profile);
        observations.order_candidates(&mut profile.tcp_public, None);
        assert_eq!(profile.tcp_public, vec![new, old]);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn verified_tcp_listener_is_dialed_before_the_barrier_and_raw_accept_keeps_the_fallback()
    {
        let bind = SocketAddr::from(([127, 0, 0, 1], 0));
        let local_listener = reusable_tcp_socket(bind, None).unwrap().listen(8).unwrap();
        let tcp_port = local_listener.local_addr().unwrap().port();
        let mapped = tokio::net::TcpListener::bind(bind).await.unwrap();
        let fallback = tokio::net::TcpListener::bind(bind).await.unwrap();
        let cancel = CancellationToken::new();
        let (events, mut rx) = mpsc::channel(16);
        let advertised = mapped.local_addr().unwrap();
        spawn_tcp_punch(
            TcpPunchParams {
                round: 3,
                peer: NodeId([5; 16]),
                local_v4: Some(Ipv4Addr::LOCALHOST),
                local_v6: None,
                tcp_port,
                role: TcpPunchRole::Simultaneous,
                peer_stable: Some(advertised),
                reverse_listener: Some(advertised),
                targets: vec![fallback.local_addr().unwrap()],
                suppressed_targets: HashSet::new(),
                held: Default::default(),
                initial_delay: Duration::from_millis(1000),
                use_low_ttl: false,
                double_nat: false,
                observed_ttl: 0,
                turbo_mode: false,
                direct_established: cancel.child_token(),
            },
            events,
            cancel.clone(),
        );
        let (_raw_stream, _) = tokio::time::timeout(Duration::from_millis(650), mapped.accept())
            .await
            .unwrap()
            .unwrap();
        let ready = tokio::time::timeout(Duration::from_millis(300), rx.recv())
            .await
            .unwrap();
        assert!(
            matches!(ready, Some(NetworkEvent::RouteReady { route, .. }) if route.key().endpoint == advertised.to_string())
        );
        // No encrypted reply on the raw connection. Keep dialing the coordinated
        // fallback using the exact source port of the active application listener.
        let (_, source) = tokio::time::timeout(Duration::from_secs(3), fallback.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source.port(), tcp_port);
        cancel.cancel();
    }

    #[test]
    fn tcp_stability_requires_independent_observers_and_drift_uses_one_wan() {
        let mut observations = TcpObservations::default();
        let mut profile = NatProfile::default();
        let start = Instant::now();
        let sample = |observer, wan, port, seconds| TcpStunSample {
            local: SocketAddr::from(([10, 0, 0, 1], 7448)),
            server: SocketAddr::from(([192, 0, 2, observer], 3478)),
            mapped: SocketAddr::from(([198, 51, 100, wan], port)),
            at: start + Duration::from_secs(seconds),
            binding_observer: true,
        };
        for t in [0, 1] {
            observations.record(sample(1, 1, 7448, t), &mut profile);
        }
        assert!(profile.tcp_mapping.is_empty());
        assert!(observations.confirmed_endpoint(None).is_none());
        observations.record(sample(2, 1, 7448, 2), &mut profile);
        assert_eq!(profile.tcp_mapping, "endpoint_independent");
        observations = Default::default();
        for entry in [
            sample(1, 1, 10000, 0),
            sample(2, 2, 48000, 1),
            sample(3, 1, 10020, 2),
            sample(4, 1, 10040, 4),
        ] {
            observations.record(entry, &mut profile);
        }
        assert_eq!(profile.tcp_step, 20);
        assert_eq!(profile.tcp_drift_per_sec, 10);
        assert!(observations.confirmed_endpoint(None).is_none());
    }

    #[test]
    fn tcp_rounds_preserve_first_wave_and_cover_tail_within_existing_budget() {
        let targets: Vec<_> = (10000..10036)
            .map(|p| SocketAddr::from(([127, 0, 0, 1], p)))
            .collect();
        for (waves, budget) in [(2, 6), (2, 12), (3, 14)] {
            let mut seen = HashSet::new();
            for round in 1..=12 {
                assert_eq!(
                    listener_wave_targets(&targets, budget, waves, round, 0),
                    targets[..budget]
                );
                for wave in 0..waves {
                    let selected = listener_wave_targets(&targets, budget, waves, round, wave);
                    assert_eq!(selected.len(), budget);
                    assert_eq!(&selected[..2], &targets[..2]);
                    seen.extend(selected);
                }
            }
            assert_eq!(seen.len(), targets.len());
        }
    }

    #[tokio::test]
    async fn tcp_listener_port_actually_reaches_candidates_15_30_and_36() {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let source = reusable_tcp_socket(local, None).unwrap();
        let tcp_port = source.local_addr().unwrap().port();
        let mut unused = Vec::new();
        let mut listeners = Vec::new();
        let mut targets = Vec::new();
        for position in 1..=36 {
            if [15, 30, 36].contains(&position) {
                let listener = tokio::net::TcpListener::bind(local).await.unwrap();
                targets.push(listener.local_addr().unwrap());
                listeners.push(listener);
            } else {
                let socket = reusable_tcp_socket(local, None).unwrap();
                targets.push(socket.local_addr().unwrap());
                unused.push(socket);
            }
        }
        drop(source);
        let cancel = CancellationToken::new();
        let (events, _rx) = mpsc::channel(64);
        spawn_tcp_punch(
            TcpPunchParams {
                round: 1,
                peer: NodeId([1; 16]),
                local_v4: Some(Ipv4Addr::LOCALHOST),
                local_v6: None,
                tcp_port,
                role: TcpPunchRole::Simultaneous,
                peer_stable: None,
                reverse_listener: None,
                targets,
                suppressed_targets: HashSet::new(),
                held: Default::default(),
                initial_delay: Duration::ZERO,
                use_low_ttl: false,
                double_nat: false,
                observed_ttl: 0,
                turbo_mode: false,
                direct_established: cancel.child_token(),
            },
            events,
            cancel.clone(),
        );
        tokio::time::timeout(Duration::from_secs(4), async {
            for listener in &listeners {
                let (_, source) = listener.accept().await.unwrap();
                assert_eq!(source.port(), tcp_port);
            }
        })
        .await
        .unwrap();
        cancel.cancel();
    }

    #[tokio::test]
    async fn simultaneous_open_connects_two_non_listening_reusable_sockets() {
        // Reserve two distinct ephemeral ports cleanly, then drop temporary holders
        // and perform pure RFC 793 TCP Simultaneous Open without calling listen()!
        let reserve_a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_a = reserve_a.local_addr().unwrap();
        let reserve_b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_b = reserve_b.local_addr().unwrap();
        drop(reserve_a);
        drop(reserve_b);

        let task_a = tokio::spawn(async move {
            for _ in 0..5 {
                let sock = reusable_tcp_socket(addr_a, None).unwrap();
                if let Ok(Ok(mut stream)) =
                    tokio::time::timeout(Duration::from_millis(800), sock.connect(addr_b)).await
                {
                    stream.write_all(b"ping-sim-open").await.unwrap();
                    let mut buf = [0u8; 13];
                    stream.read_exact(&mut buf).await.unwrap();
                    return buf;
                }
            }
            panic!("side A simultaneous open failed");
        });
        let task_b = tokio::spawn(async move {
            for _ in 0..5 {
                let sock = reusable_tcp_socket(addr_b, None).unwrap();
                if let Ok(Ok(mut stream)) =
                    tokio::time::timeout(Duration::from_millis(800), sock.connect(addr_a)).await
                {
                    let mut buf = [0u8; 13];
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(b"pong-sim-open").await.unwrap();
                    return buf;
                }
            }
            panic!("side B simultaneous open failed");
        });

        let (rx_a, rx_b) = tokio::join!(task_a, task_b);
        assert_eq!(&rx_a.unwrap(), b"pong-sim-open");
        assert_eq!(&rx_b.unwrap(), b"ping-sim-open");
    }

    #[test]
    fn parity_flipped_cross_diagonal_and_pba_tcp_targets_cover_offsets() {
        let obs = vec!["198.51.100.20:30000".parse().unwrap()];
        let mut prof = NatProfile::default();
        prof.upnp_tcp = Some("198.51.100.20:55555".parse().unwrap());
        prof.local_tcp_port = 41234;
        prof.tcp_step = 2;
        prof.tcp_drift_per_sec = 3;
        prof.tcp_pba_blocks = vec![(42000, 42010)];

        let init = expand_tcp_targets_with_profile(&obs, Some(&prof), true, 48);
        let resp = expand_tcp_targets_with_profile(&obs, Some(&prof), false, 48);
        assert_eq!(init[0], "198.51.100.20:55555".parse().unwrap());
        assert!(init.contains(&"198.51.100.20:41234".parse().unwrap()));
        // Initiator starts at +1*step (30002), responder starts at +8*step (30016)
        let pos_init_1 = init
            .iter()
            .position(|a| a.port() == 30002)
            .expect("30002 in init");
        let pos_init_8 = init
            .iter()
            .position(|a| a.port() == 30016)
            .expect("30016 in init");
        let pos_resp_1 = resp
            .iter()
            .position(|a| a.port() == 30002)
            .expect("30002 in resp");
        let pos_resp_8 = resp
            .iter()
            .position(|a| a.port() == 30016)
            .expect("30016 in resp");
        assert!(pos_init_1 < pos_init_8);
        assert!(pos_resp_8 < pos_resp_1);
        assert!(init.contains(&"198.51.100.20:30005".parse().unwrap())); // +1*2 + drift(3)
        assert!(init.contains(&"198.51.100.20:42004".parse().unwrap())); // TCP PBA block
        assert!(expand_tcp_targets(&obs, 1).contains(&"198.51.100.20:30001".parse().unwrap()));

        // Unadvertised UPnP IP must be ignored.
        let mut spoof = NatProfile::default();
        spoof.upnp_tcp = Some("203.0.113.99:9999".parse().unwrap());
        let safe = expand_tcp_targets_with_profile(&obs, Some(&spoof), true, 16);
        assert!(!safe.iter().any(|a| a.ip().to_string() == "203.0.113.99"));
    }

    #[tokio::test]
    async fn asymmetric_cone_opener_and_symmetric_dialer_establish_tcp_route() {
        let cancel = CancellationToken::new();
        let (tx_cone, mut rx_cone) = mpsc::channel(16);
        let (tx_sym, mut rx_sym) = mpsc::channel(16);

        let listener_sock = reusable_tcp_socket("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let cone_port = listener_sock.local_addr().unwrap().port();
        let listener = listener_sock.listen(64).unwrap();
        let accept_tx = tx_cone.clone();
        let accept_cancel = cancel.clone();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                if let Ok(route) =
                    transport::spawn_tcp(stream, accept_tx.clone(), accept_cancel.clone())
                {
                    let _ = accept_tx
                        .send(NetworkEvent::RouteReady {
                            peer: NodeId([2u8; 16]),
                            route,
                        })
                        .await;
                }
            }
        });
        let cone_ep: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), cone_port);

        let sym_reserve = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sym_port = sym_reserve.local_addr().unwrap().port();
        drop(sym_reserve);

        // ConeOpener prepares local state + active listener while SymmetricDialer launches
        // its 24-socket ephemeral source-port array toward `cone_ep`.
        spawn_tcp_punch(
            TcpPunchParams {
                round: 1,
                peer: NodeId([2u8; 16]),
                local_v4: Some(Ipv4Addr::LOCALHOST),
                local_v6: None,
                tcp_port: cone_port,
                role: TcpPunchRole::ConeOpener,
                peer_stable: None,
                reverse_listener: None,
                targets: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), sym_port)],
                suppressed_targets: HashSet::new(),
                held: Default::default(),
                initial_delay: Duration::from_millis(5),
                use_low_ttl: false,
                double_nat: false,
                observed_ttl: 0,
                turbo_mode: false,
                direct_established: CancellationToken::new(),
            },
            tx_cone,
            cancel.clone(),
        );
        spawn_tcp_punch(
            TcpPunchParams {
                round: 1,
                peer: NodeId([1u8; 16]),
                local_v4: Some(Ipv4Addr::LOCALHOST),
                local_v6: None,
                tcp_port: sym_port,
                role: TcpPunchRole::SymmetricDialer,
                peer_stable: Some(cone_ep),
                reverse_listener: None,
                targets: vec![cone_ep],
                suppressed_targets: HashSet::new(),
                held: Default::default(),
                initial_delay: Duration::from_millis(5),
                use_low_ttl: false,
                double_nat: false,
                observed_ttl: 0,
                turbo_mode: false,
                direct_established: CancellationToken::new(),
            },
            tx_sym,
            cancel.clone(),
        );

        let established = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                if let Some(ev) = rx_sym.recv().await {
                    if matches!(ev, NetworkEvent::RouteReady { .. }) {
                        return true;
                    }
                }
            }
        })
        .await
        .unwrap();
        assert!(established);
        let _ = rx_cone.try_recv();
        cancel.cancel();
    }

    #[tokio::test]
    async fn spoofed_transparent_proxy_accept_does_not_abort_real_simultaneous_open_wave() {
        let cancel = CancellationToken::new();
        let (tx_a, mut rx_a) = mpsc::channel(32);
        let (tx_b, mut rx_b) = mpsc::channel(32);

        // Fake campus transparent TCP proxy on target #0: immediately accepts and holds open
        // without ever speaking D2D frames.
        let fake_proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake_proxy_addr = fake_proxy.local_addr().unwrap();
        let proxy_cancel = cancel.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                tokio::select! {
                    _ = proxy_cancel.cancelled() => break,
                    Ok((s, _)) = fake_proxy.accept() => held.push(s),
                }
            }
        });

        // Reserve two non-listening ports for genuine RFC 793 Simultaneous Open.
        let res_a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_a = res_a.local_addr().unwrap();
        let res_b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_b = res_b.local_addr().unwrap();
        drop(res_a);
        drop(res_b);

        let established_a = CancellationToken::new();
        let established_b = CancellationToken::new();

        // Side A has `fake_proxy_addr` FIRST in `targets`, followed by `addr_b`!
        // Previously `fake_proxy_addr` completed in <1ms and cancelled `wave_cancel`,
        // preventing `addr_a <-> addr_b` simultaneous open from ever succeeding.
        spawn_tcp_punch(
            TcpPunchParams {
                round: 1,
                peer: NodeId([9u8; 16]),
                local_v4: Some(Ipv4Addr::LOCALHOST),
                local_v6: None,
                tcp_port: addr_a.port(),
                role: TcpPunchRole::Simultaneous,
                peer_stable: None,
                reverse_listener: None,
                targets: vec![fake_proxy_addr, addr_b],
                suppressed_targets: HashSet::new(),
                held: Default::default(),
                initial_delay: Duration::from_millis(15),
                use_low_ttl: false,
                double_nat: false,
                observed_ttl: 0,
                turbo_mode: false,
                direct_established: established_a.clone(),
            },
            tx_a,
            cancel.clone(),
        );
        spawn_tcp_punch(
            TcpPunchParams {
                round: 1,
                peer: NodeId([8u8; 16]),
                local_v4: Some(Ipv4Addr::LOCALHOST),
                local_v6: None,
                tcp_port: addr_b.port(),
                role: TcpPunchRole::Simultaneous,
                peer_stable: None,
                reverse_listener: None,
                targets: vec![addr_a],
                suppressed_targets: HashSet::new(),
                held: Default::default(),
                initial_delay: Duration::from_millis(15),
                use_low_ttl: false,
                double_nat: false,
                observed_ttl: 0,
                turbo_mode: false,
                direct_established: established_b.clone(),
            },
            tx_b,
            cancel.clone(),
        );

        let got_real_peer = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                if let Some(NetworkEvent::RouteReady { route, .. }) = rx_a.recv().await {
                    if route.key().endpoint == addr_b.to_string() {
                        established_a.cancel();
                        established_b.cancel();
                        return true;
                    }
                }
            }
        })
        .await
        .unwrap();
        assert!(got_real_peer, "real simultaneous-open route must survive fake proxy accept");
        let _ = rx_b.try_recv();
        cancel.cancel();
    }
}
