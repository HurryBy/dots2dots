//! Public TCP NAT traversal: `SO_REUSEADDR`/`SO_REUSEPORT` TCP STUN & `/whoami`
//! public endpoint discovery on the active listener port, coordinated RFC 793
//! TCP Simultaneous Open with parity-flipped cross-diagonal scan & hop-safe Low-TTL
//! SYN conntrack warm-up, and Asymmetric Cone-Opener + Symmetric-Dialer TCP socket arrays.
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
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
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
    pub candidates: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stable_endpoint: Option<SocketAddr>,
    #[serde(default)]
    pub role_hint: TcpPunchRole,
}

#[derive(Clone, Debug)]
pub struct TcpPunchParams {
    pub peer: NodeId,
    pub local_v4: Option<Ipv4Addr>,
    pub local_v6: Option<Ipv6Addr>,
    pub tcp_port: u16,
    pub role: TcpPunchRole,
    pub peer_stable: Option<SocketAddr>,
    pub targets: Vec<SocketAddr>,
    pub initial_delay: Duration,
    pub use_low_ttl: bool,
    pub double_nat: bool,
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
    if let Some(ttl) = ttl_v4.filter(|_| local_bind.is_ipv4()) {
        let _ = socket.set_ttl_v4(ttl.clamp(1, 64));
    }
    socket.set_nonblocking(true)?;
    socket.bind(&local_bind.into())?;
    Ok(TcpSocket::from_std_stream(socket.into()))
}

/// Creates an ephemeral non-blocking TCP socket bound to `local_v4:0` (or `0.0.0.0:0`)
/// for the `SymmetricDialer` multi-port source array so each socket allocates a fresh
/// CGNAT/NAT4 port toward the `ConeOpener`'s stable endpoint.
pub fn ephemeral_tcp_socket(local_v4: Option<Ipv4Addr>) -> io::Result<TcpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    let _ = socket.set_tcp_nodelay(true);
    socket.set_nonblocking(true)?;
    if let Some(ip) = local_v4.filter(|ip| !ip.is_unspecified()) {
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

/// Discovers our public TCP mapped endpoints for `tcp_port` via STUN-over-TCP
/// (RFC 5389) and optional plain-HTTP relay `/whoami`.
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
            let mut whoami_ep: Option<SocketAddr> = None;
            if let Some((relay_addr, host)) = relay_http_whoami {
                if relay_addr.is_ipv4() && public_ip(relay_addr.ip()) {
                    if let Some(ep) = query_relay_whoami_http(bind_v4, relay_addr, &host).await {
                        whoami_ep = Some(ep);
                        let _ = events.send(NetworkEvent::TcpStun { endpoint: ep }).await;
                    }
                }
            }
            let mut seen_servers = 0usize;
            for &server_host in TCP_STUN_SERVERS.iter().take(6) {
                let addrs = net_env::resolve_clean(server_host, local_v4).await;
                if let Some(v4_srv) = addrs.iter().copied().find(|a| a.is_ipv4()) {
                    if let Some(ep) = query_tcp_stun_once(bind_v4, v4_srv).await {
                        let _ = events.send(NetworkEvent::TcpStun { endpoint: ep }).await;
                        seen_servers += 1;
                    }
                }
                if let (Some(v6_local), Some(v6_srv)) =
                    (local_v6, addrs.iter().copied().find(|a| a.is_ipv6()))
                {
                    let bind_v6 = SocketAddr::new(IpAddr::V6(v6_local), tcp_port);
                    if let Some(ep) = query_tcp_stun_once(bind_v6, v6_srv).await {
                        let _ = events.send(NetworkEvent::TcpStun { endpoint: ep }).await;
                    }
                }
                if seen_servers >= 4 {
                    break;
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
    let cap = max_targets.clamp(8, 64);
    let mut out = Vec::with_capacity(cap);
    let mut push = |cand: SocketAddr| -> bool {
        if cand.port() >= 1024 && !out.contains(&cand) && out.len() < cap {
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
pub fn spawn_tcp_punch(
    params: TcpPunchParams,
    events: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
) {
    if params.tcp_port == 0 || (params.targets.is_empty() && params.peer_stable.is_none()) {
        return;
    }
    let wave_cancel = cancel.child_token();
    tokio::spawn(async move {
        if !params.initial_delay.is_zero() {
            tokio::select! {
                _ = wave_cancel.cancelled() => return,
                _ = tokio::time::sleep(params.initial_delay) => {},
            }
        }
        let bind_v4 = SocketAddr::new(
            IpAddr::V4(params.local_v4.unwrap_or(Ipv4Addr::UNSPECIFIED)),
            params.tcp_port,
        );
        let hop_ttl: u32 = if params.double_nat { 4 } else { 3 };
        let warmup_cap = match params.role {
            TcpPunchRole::ConeOpener => 24usize,
            TcpPunchRole::Simultaneous => 16usize,
            TcpPunchRole::SymmetricDialer => 6usize,
        };

        // Step 1: Hop-safe Low-TTL SYN local-NAT pinhole creation.
        if params.use_low_ttl {
            let mut warmups = tokio::task::JoinSet::new();
            for &target in params
                .targets
                .iter()
                .filter(|a| a.is_ipv4() && public_ip(a.ip()))
                .take(warmup_cap)
            {
                warmups.spawn(async move {
                    if let Ok(sock) = reusable_tcp_socket(bind_v4, Some(hop_ttl)) {
                        let _ =
                            tokio::time::timeout(Duration::from_millis(75), sock.connect(target))
                                .await;
                    }
                });
            }
            while warmups.join_next().await.is_some() {}
        }

        let mut connect_set = tokio::task::JoinSet::new();

        // Step 2A: Asymmetric Symmetric-Dialer ephemeral source-port array (24 fresh sockets).
        if params.role == TcpPunchRole::SymmetricDialer {
            if let Some(stable_target) = params.peer_stable.or_else(|| params.targets.first().copied())
            {
                let local_v4 = params.local_v4;
                for idx in 0..24u64 {
                    let sub_wave = idx / 12;
                    let jitter_ms = rand::thread_rng().gen_range(0..30u64);
                    let delay = Duration::from_millis(45 + sub_wave * 120 + jitter_ms);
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
        for wave in 0..waves {
            for &target in params.targets.iter().take(per_wave) {
                let local_bind = if target.is_ipv6() {
                    SocketAddr::new(
                        IpAddr::V6(if target.ip().is_loopback() {
                            Ipv6Addr::LOCALHOST
                        } else {
                            params.local_v6.unwrap_or(Ipv6Addr::UNSPECIFIED)
                        }),
                        params.tcp_port,
                    )
                } else if target.ip().is_loopback() {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), params.tcp_port)
                } else {
                    bind_v4
                };
                let jitter_ms = rand::thread_rng().gen_range(0..35u64);
                let delay = Duration::from_millis(wave * 140 + jitter_ms);
                let child = wave_cancel.clone();
                connect_set.spawn(async move {
                    tokio::select! {
                        _ = child.cancelled() => return None,
                        _ = tokio::time::sleep(delay) => {},
                    }
                    let sock = reusable_tcp_socket(local_bind, None).ok()?;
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

        // Also try unbound ephemeral connect on top 2 targets (succeeds immediately when peer has UPnP/EIF/ADF TCP).
        if params.role != TcpPunchRole::SymmetricDialer {
            for &primary in params.targets.iter().take(2) {
                connect_set.spawn(async move {
                    tokio::time::timeout(Duration::from_millis(1800), TcpStream::connect(primary))
                        .await
                        .ok()
                        .and_then(Result::ok)
                });
            }
        }

        let mut established: Option<String> = None;
        loop {
            let next = tokio::select! {
                _ = wave_cancel.cancelled() => break,
                res = connect_set.join_next() => res,
            };
            let Some(res) = next else {
                break;
            };
            if let Ok(Some(stream)) = res {
                let remote_str = stream.peer_addr().ok().map(|a| a.to_string());
                if let Ok(route) = transport::spawn_tcp(stream, events.clone(), cancel.clone()) {
                    established = remote_str;
                    let _ = events
                        .send(NetworkEvent::RouteReady {
                            peer: params.peer,
                            route,
                        })
                        .await;
                    wave_cancel.cancel();
                    break;
                }
            }
        }
        let _ = events
            .send(NetworkEvent::Diagnostic {
                kind: "tcp_punch_wave_result".into(),
                detail: serde_json::json!({
                    "peer": params.peer.to_string(),
                    "role": params.role,
                    "peer_stable": params.peer_stable,
                    "targets_count": params.targets.len(),
                    "targets_sample": params.targets.iter().take(6).collect::<Vec<_>>(),
                    "connected": established.is_some(),
                    "established_remote": established,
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
            peer,
            local_v4,
            local_v6,
            tcp_port,
            role: TcpPunchRole::Simultaneous,
            peer_stable: None,
            targets,
            initial_delay,
            use_low_ttl,
            double_nat: false,
        },
        events,
        cancel,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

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
                peer: NodeId([2u8; 16]),
                local_v4: Some(Ipv4Addr::LOCALHOST),
                local_v6: None,
                tcp_port: cone_port,
                role: TcpPunchRole::ConeOpener,
                peer_stable: None,
                targets: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), sym_port)],
                initial_delay: Duration::from_millis(5),
                use_low_ttl: false,
                double_nat: false,
            },
            tx_cone,
            cancel.clone(),
        );
        spawn_tcp_punch(
            TcpPunchParams {
                peer: NodeId([1u8; 16]),
                local_v4: Some(Ipv4Addr::LOCALHOST),
                local_v6: None,
                tcp_port: sym_port,
                role: TcpPunchRole::SymmetricDialer,
                peer_stable: Some(cone_ep),
                targets: vec![cone_ep],
                initial_delay: Duration::from_millis(10),
                use_low_ttl: false,
                double_nat: false,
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
}
