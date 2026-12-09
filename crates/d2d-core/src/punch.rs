//! Multi-stage cooperative UDP hole-punching engine.
//! Every probe is an E2E Noise-authenticated D2D frame (optionally wrapped in an
//! RFC 5389 STUN Binding Indication for DPI traversal).
//!
//! Escalation stages when direct paths haven't converged yet:
//! - Stage 1: Observed STUN endpoints, UPnP/PCP mappings, peer-witnessed endpoints.
//! - Stage 2: Profile-guided stride prediction + anti-parallel cross-diagonal scan
//!            (interleaving +k and -k strides so symmetric counters cross rapidly).
//! - Stage 3: CGNAT PBA port-block sweep + multi-blade CGNAT IP interleaving +
//!            low-TTL (`TTL=3..5`) local-conntrack warm-up probes.
//! - Stage 4: Birthday-Paradox auxiliary socket expansion (up to 192 local sockets)
//!            paired with a 4-round Cycle-Walking Feistel bijection over all 64,512
//!            ephemeral ports (`1024..=65535`) for zero-duplicate 100% coverage.
use crate::{
    discovery, nat, net_env,
    transport::{NetworkEvent, Route, canonical},
};
use bytes::Bytes;
use d2d_protocol::{control::NatProfile, frame, frame::NodeId, stun};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::{
    net::UdpSocket,
    sync::{Semaphore, mpsc},
};
use tokio_util::sync::CancellationToken;

/// Initial per-peer socket array size (also matches `nat_fixture::Gateway`'s 32-port budget).
pub const SOCKETS_PER_PEER: usize = 16;
/// Expanded per-peer socket array size for Stage 4 Dual-Symmetric Birthday Paradox.
pub const BIRTHDAY_SOCKETS_PER_PEER: usize = 256;
/// Expanded socket array size for Asymmetric Symmetric-Target mode (pinned to Cone peer's fixed Sniper port).
pub const SYMMETRIC_TARGET_SOCKETS: usize = 256;
/// Global auxiliary UDP socket budget across all simultaneously punching peers.
pub const SOCKETS_TOTAL: usize = 512;
pub const PROBES_PER_TICK: usize = 32;
pub const DUAL_SYM_PROBES_PER_TICK: usize = 96;
pub const SNIPER_PROBES_PER_TICK: usize = 192;
pub const SNIPER_BG_PROBES_PER_TICK: usize = 48;
pub const SYMMETRIC_TARGET_PROBES_PER_TICK: usize = 24;
pub const EPHEMERAL_BASE: u16 = 1024;
pub const EPHEMERAL_COUNT: u32 = 64512; // 65535 - 1024 + 1

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PunchRole {
    #[default]
    Standard,
    ConeSniper,
    SymmetricTarget,
    DualSymmetric,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Plan {
    pub generation: u64,
    pub candidates: Vec<SocketAddr>,
    #[serde(default)]
    pub sniper_endpoint: Option<SocketAddr>,
}
impl Plan {
    pub fn valid(&self, advertised: &[SocketAddr], allow_loopback: bool) -> bool {
        !self.candidates.is_empty()
            && self.candidates.len() <= 64
            && self
                .sniper_endpoint
                .is_none_or(|ep| self.candidates.contains(&ep))
            && self.candidates.iter().all(|a| {
                a.is_ipv4()
                    && a.port() >= EPHEMERAL_BASE
                    && (discovery::public_ip(a.ip()) || (allow_loopback && a.ip().is_loopback()))
                    && advertised.iter().any(|b| b.ip() == a.ip())
            })
    }
}

pub fn is_cone_mapping(mapping: &str) -> bool {
    matches!(
        mapping,
        "endpoint_independent" | "endpoint_independent_observed" | "quasi_cone" | "direct"
    )
}

pub fn is_single_port_per_host_mapping(mapping: &str) -> bool {
    is_cone_mapping(mapping) || mapping == "address_dependent"
}

fn feistel_round(r: u8, round: u8, seed: u32) -> u8 {
    let mut x = (r as u32)
        .wrapping_add(seed.rotate_left((round as u32) * 7))
        .wrapping_mul(0x9E37_79B9);
    x ^= x >> 15;
    x = x.wrapping_mul(0x85EB_CA6B);
    (x >> 24) as u8
}

fn feistel16(val: u16, seed: u32) -> u16 {
    let mut l = (val >> 8) as u8;
    let mut r = (val & 0xFF) as u8;
    for round in 0..4u8 {
        let next_l = r;
        let next_r = l ^ feistel_round(r, round, seed);
        l = next_l;
        r = next_r;
    }
    ((l as u16) << 8) | (r as u16)
}

/// Strictly bijective O(1)-memory permutation mapping `index in 0..64512` onto
/// `1024..=65535` via cycle-walking on a 16-bit 4-round Feistel permutation.
/// Guarantees 0 duplicate ports across a full 64,512-port sweep.
pub fn feistel_port(index: u32, seed: u32) -> u16 {
    let mut x = (index % EPHEMERAL_COUNT) as u16;
    loop {
        x = feistel16(x, seed);
        if (x as u32) < EPHEMERAL_COUNT {
            return EPHEMERAL_BASE + x;
        }
    }
}

pub fn start(
    peer: NodeId,
    generation: u64,
    servers: Vec<SocketAddr>,
    fallback_ips: Vec<IpAddr>,
    known_cone: bool,
    physical_ip: Option<Ipv4Addr>,
    events: mpsc::Sender<NetworkEvent>,
    slots: Arc<Semaphore>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let mut jobs = tokio::task::JoinSet::new();
        for _ in 0..SOCKETS_PER_PEER {
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                break;
            };
            let servers = servers.clone();
            let fallback_ips = fallback_ips.clone();
            jobs.spawn(async move {
                let socket = Arc::new(net_env::bind_udp_v4_on(physical_ip).ok()?);
                let mut candidates = Vec::new();
                let mut answered_servers = 0usize;
                // Sequential samples on each socket preserve allocation order and discover multi-blade IPs.
                // When 2 distinct STUN servers return the exact same IP:Port, this socket is empirically
                // confirmed as Endpoint-Independent Mapping (Cone Sniper capable)!
                for server in servers.iter().take(2) {
                    if let Some((mapped, _)) = nat::binding(&socket, *server, *server, None).await {
                        if discovery::public_ip(mapped.ip()) {
                            answered_servers += 1;
                            if !candidates.contains(&mapped) {
                                candidates.push(mapped);
                            }
                        }
                    }
                }
                if candidates.is_empty() {
                    let local_port = socket
                        .local_addr()
                        .ok()
                        .map(|a| a.port().max(EPHEMERAL_BASE))
                        .unwrap_or(0);
                    if local_port >= EPHEMERAL_BASE {
                        for &ip in fallback_ips
                            .iter()
                            .filter(|ip| ip.is_ipv4() && discovery::public_ip(**ip))
                            .take(2)
                        {
                            let ep = SocketAddr::new(ip, local_port);
                            if !candidates.contains(&ep) {
                                candidates.push(ep);
                            }
                        }
                    }
                }
                if candidates.is_empty() {
                    return None;
                }
                let eim_confirmed = (answered_servers >= 2 && candidates.len() == 1)
                    || (answered_servers == 1 && known_cone && candidates.len() == 1);
                Some((socket, candidates, eim_confirmed, permit))
            });
        }
        let mut items = Vec::new();
        loop {
            let result =
                tokio::select! { _=cancel.cancelled()=>return, result=jobs.join_next()=>result };
            let Some(result) = result else {
                break;
            };
            if let Ok(Some(item)) = result {
                items.push(item);
            }
        }
        // Place EIM-confirmed sockets first so `sockets[0]` matches `sniper_endpoint` (`candidates[0]`).
        items.sort_by_key(|(_, _, eim, _)| !*eim);
        let sniper_endpoint = items
            .first()
            .filter(|(_, _, eim, _)| *eim)
            .and_then(|(_, obs, _, _)| obs.first().copied());
        let mut sockets = Vec::new();
        let mut candidates = Vec::new();
        let mut permits = Vec::new();
        for (socket, observed, _, permit) in items {
            sockets.push(socket);
            permits.push(permit);
            for ep in observed {
                if !candidates.contains(&ep) && candidates.len() < 48 {
                    candidates.push(ep);
                }
            }
        }
        let _ = events
            .send(NetworkEvent::PunchReady {
                peer,
                generation,
                sockets,
                candidates,
                sniper_endpoint,
                permits,
            })
            .await;
    });
}

/// Allocates additional local UDP sockets up to `target_total` (capped by `slots`)
/// for Stage 4 Hard-Symmetric Birthday-Paradox hole-punching.
pub fn expand_birthday_sockets(
    current: usize,
    target_total: usize,
    physical_ip: Option<Ipv4Addr>,
    slots: &Arc<Semaphore>,
    events: &mpsc::Sender<NetworkEvent>,
    cancel: &CancellationToken,
) -> (
    Vec<Arc<UdpSocket>>,
    Vec<tokio::sync::OwnedSemaphorePermit>,
) {
    let mut added_sockets = Vec::new();
    let mut added_permits = Vec::new();
    let needed = target_total.saturating_sub(current);
    for _ in 0..needed {
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            break;
        };
        let Ok(sock) = net_env::bind_udp_v4_on(physical_ip) else {
            break;
        };
        let sock = Arc::new(sock);
        read(sock.clone(), events.clone(), cancel.child_token());
        added_sockets.push(sock);
        added_permits.push(permit);
    }
    (added_sockets, added_permits)
}

pub fn read(socket: Arc<UdpSocket>, events: mpsc::Sender<NetworkEvent>, cancel: CancellationToken) {
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            tokio::select! {
                _=cancel.cancelled()=>break,
                result=socket.recv_from(&mut buffer)=>{
                    let (n,address)=match result {
                        Ok(value)=>value,
                        Err(e) if matches!(e.kind(),std::io::ErrorKind::ConnectionReset|std::io::ErrorKind::ConnectionRefused)=>continue,
                        Err(_)=>break,
                    };
                    let address = canonical(address);
                    let packet = &buffer[..n];
                    if let Some(inner) = stun::unwrap_indication(packet) {
                        if inner.len() <= d2d_protocol::MAX_FRAME && inner.len() >= 4 && inner[..4] == frame::MAGIC {
                            let _ = events.try_send(NetworkEvent::Packet {
                                bytes: Bytes::copy_from_slice(inner),
                                route: Route::PunchedUdp { socket: socket.clone(), address },
                            });
                        }
                    } else if n <= d2d_protocol::MAX_FRAME && n >= 4 && packet[..4] == frame::MAGIC {
                        let _ = events.try_send(NetworkEvent::Packet {
                            bytes: Bytes::copy_from_slice(packet),
                            route: Route::PunchedUdp { socket: socket.clone(), address },
                        });
                    }
                }
            }
        }
    });
}

/// Priority Stage 1–3 target window: observed endpoints first, followed by
/// profile-aware anti-parallel cross-stepped guesses (`+k` and `-k` interleaved)
/// and CGNAT PBA block interiors across all advertised peer IPs.
pub fn targets_with_profile(
    observed: &[SocketAddr],
    profile: Option<&NatProfile>,
    max_targets: usize,
) -> Vec<SocketAddr> {
    let mut output = Vec::with_capacity(max_targets.min(512));
    fn push(output: &mut Vec<SocketAddr>, a: SocketAddr, max_targets: usize) -> bool {
        if a.port() >= EPHEMERAL_BASE && !output.contains(&a) && output.len() < max_targets {
            output.push(a);
        }
        output.len() >= max_targets
    }
    let mut ips: Vec<IpAddr> = Vec::new();
    for &a in observed {
        if !ips.contains(&a.ip()) {
            ips.push(a.ip());
        }
        push(&mut output, a, max_targets);
    }
    if ips.is_empty() {
        return output;
    }

    if let Some(prof) = profile {
        if let Some(upnp) = prof.upnp_udp {
            if ips.contains(&upnp.ip()) {
                push(&mut output, upnp, max_targets);
            }
        }
        if prof.local_udp_port >= EPHEMERAL_BASE {
            for &ip in &ips {
                if push(&mut output, SocketAddr::new(ip, prof.local_udp_port), max_targets) {
                    return output;
                }
            }
        }
        for &sp in prof.split_eim_ports.iter().take(4) {
            for &ip in &ips {
                if push(&mut output, SocketAddr::new(ip, sp), max_targets) {
                    return output;
                }
            }
        }
        let step = i32::from(prof.step);
        if step != 0 && step.abs() <= 128 {
            let drift = i32::from(prof.drift_per_sec.min(96));
            let step_cap = (max_targets / 3).max(48);
            let mut bases: Vec<SocketAddr> = observed.iter().rev().copied().collect();
            for &q_port in prof.seq_queues.iter().take(4) {
                if q_port >= EPHEMERAL_BASE {
                    for &ip in &ips {
                        let qa = SocketAddr::new(ip, q_port);
                        if !bases.contains(&qa) {
                            bases.push(qa);
                        }
                    }
                }
            }
            'step_loop: for k in 1..=24i32 {
                for base in &bases {
                    for candidate_port in [
                        i32::from(base.port()) + k * step,
                        i32::from(base.port()) + k * step + drift,
                        i32::from(base.port()) - k * step,
                    ] {
                        if (1024..=65535).contains(&candidate_port)
                            && push(
                                &mut output,
                                SocketAddr::new(base.ip(), candidate_port as u16),
                                max_targets,
                            )
                        {
                            return output;
                        }
                        if output.len() >= step_cap {
                            break 'step_loop;
                        }
                    }
                }
            }
        }
        // Active PBA allocation tip sweep (hits next-in-block allocations immediately).
        for &tip in prof.pba_tips.iter().take(4) {
            if tip >= EPHEMERAL_BASE {
                for delta in 1..=32i32 {
                    for dir in [1i32, -1i32] {
                        if dir < 0 && delta > 12 {
                            continue;
                        }
                        let p = i32::from(tip) + dir * delta;
                        if (1024..=65535).contains(&p) {
                            for &ip in &ips {
                                if push(&mut output, SocketAddr::new(ip, p as u16), max_targets) {
                                    return output;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Tight anti-parallel cross-diagonal window (±32) around observed endpoints.
    for distance in 1..=32i32 {
        for base in observed.iter().rev() {
            for sign in [1, -1] {
                let port = i32::from(base.port()) + sign * distance;
                if (1024..=65535).contains(&port)
                    && push(
                        &mut output,
                        SocketAddr::new(base.ip(), port as u16),
                        max_targets,
                    )
                {
                    return output;
                }
            }
        }
    }

    // Stage 3: CGNAT PBA block sweep + PBA-64 boundary spillover across all observed peer blades.
    if let Some(prof) = profile {
        for &(lo, hi) in prof.pba_blocks.iter().take(2) {
            let lo = lo.max(EPHEMERAL_BASE);
            if hi >= lo {
                for p in lo..=hi {
                    for &ip in &ips {
                        if push(&mut output, SocketAddr::new(ip, p), max_targets) {
                            return output;
                        }
                    }
                }
                // Spillover into adjacent block when a busy subscriber exhausts a 64-port block.
                let spill_hi = hi.saturating_add(32);
                for p in hi.saturating_add(1)..=spill_hi {
                    for &ip in &ips {
                        if push(&mut output, SocketAddr::new(ip, p), max_targets) {
                            return output;
                        }
                    }
                }
                let spill_lo = lo.saturating_sub(16).max(EPHEMERAL_BASE);
                for p in spill_lo..lo {
                    for &ip in &ips {
                        if push(&mut output, SocketAddr::new(ip, p), max_targets) {
                            return output;
                        }
                    }
                }
            }
        }
    }

    // Wider anti-parallel window (±33..96) for remaining budget.
    for distance in 33..=96i32 {
        for base in observed.iter().rev() {
            for sign in [1, -1] {
                let port = i32::from(base.port()) + sign * distance;
                if (1024..=65535).contains(&port)
                    && push(
                        &mut output,
                        SocketAddr::new(base.ip(), port as u16),
                        max_targets,
                    )
                {
                    return output;
                }
            }
        }
    }
    output
}

/// Backwards-compatible bounded target helper (128 targets).
#[cfg(test)]
pub fn targets(observed: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut output = observed.to_vec();
    for distance in 1..=64i32 {
        for base in observed.iter().rev() {
            for sign in [1, -1] {
                let port = i32::from(base.port()) + sign * distance;
                if (1024..=65535).contains(&port) {
                    let a = SocketAddr::new(base.ip(), port as u16);
                    if !output.contains(&a) {
                        output.push(a);
                    }
                    if output.len() >= 128 {
                        return output;
                    }
                }
            }
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn plan_cannot_expand_to_unadvertised_hosts_or_unbounded_ports() {
        let allowed = vec!["203.0.113.5:40000".parse().unwrap()];
        assert!(
            Plan {
                generation: 1,
                candidates: allowed.clone(),
                sniper_endpoint: Some(allowed[0]),
            }
            .valid(&allowed, false)
        );
        assert!(
            !Plan {
                generation: 1,
                candidates: allowed.clone(),
                sniper_endpoint: Some("203.0.113.5:40001".parse().unwrap()),
            }
            .valid(&allowed, false)
        );
        assert!(
            !Plan {
                generation: 1,
                candidates: vec!["203.0.113.6:40000".parse().unwrap()],
                sniper_endpoint: None,
            }
            .valid(&allowed, false)
        );
        let window = targets(&allowed);
        assert!(window.len() <= 128);
        assert!(window.contains(&"203.0.113.5:40032".parse().unwrap()));
        assert!(window.iter().all(|a| a.ip() == allowed[0].ip()));
    }

    #[test]
    fn feistel_port_is_strict_bijection_over_entire_ephemeral_range() {
        for seed in [0x1234_5678u32, 0xDEAD_BEEFu32] {
            let mut visited = HashSet::with_capacity(EPHEMERAL_COUNT as usize);
            for idx in 0..EPHEMERAL_COUNT {
                let port = feistel_port(idx, seed);
                assert!(port >= EPHEMERAL_BASE);
                assert!(visited.insert(port), "duplicate port {port} at index {idx}");
            }
            assert_eq!(visited.len(), EPHEMERAL_COUNT as usize);
        }
    }

    #[test]
    fn multi_blade_advertised_plan_and_pba_targets_work() {
        let advertised = vec![
            "203.0.113.5:40000".parse().unwrap(),
            "203.0.113.6:40004".parse().unwrap(),
        ];
        let plan = Plan {
            generation: 2,
            candidates: vec![
                "203.0.113.5:40002".parse().unwrap(),
                "203.0.113.6:40008".parse().unwrap(),
            ],
            sniper_endpoint: None,
        };
        assert!(plan.valid(&advertised, false));
        let mut prof = NatProfile::default();
        prof.step = 4;
        prof.pba_blocks = vec![(40960, 41023)];
        let expanded = targets_with_profile(&plan.candidates, Some(&prof), 384);
        assert!(expanded.contains(&"203.0.113.6:40012".parse().unwrap()));
        assert!(expanded.contains(&"203.0.113.5:40960".parse().unwrap()));
    }

    #[test]
    fn multi_blade_feistel_covers_every_port_on_every_blade() {
        let blade_count = 4u32;
        let full_cycle = EPHEMERAL_COUNT * blade_count;
        let mut per_blade: Vec<HashSet<u16>> = (0..blade_count)
            .map(|_| HashSet::with_capacity(EPHEMERAL_COUNT as usize))
            .collect();
        for cursor in 0..full_cycle {
            let blade = (cursor % blade_count) as usize;
            let port_step = cursor / blade_count;
            let port = feistel_port(port_step, 0x9E37_79B9);
            assert!(per_blade[blade].insert(port));
        }
        for set in per_blade {
            assert_eq!(set.len(), EPHEMERAL_COUNT as usize);
        }
    }

    #[test]
    fn targets_prioritize_local_port_split_eim_multiseq_and_pba_spillover() {
        assert!(is_cone_mapping("endpoint_independent_observed"));
        assert!(is_cone_mapping("direct"));
        assert!(is_single_port_per_host_mapping("address_dependent"));
        assert!(!is_single_port_per_host_mapping("address_and_port_dependent"));

        let observed = vec!["203.0.113.9:35000".parse().unwrap()];
        let mut prof = NatProfile::default();
        prof.local_udp_port = 51820;
        prof.split_eim_ports = vec![44100, 44200];
        prof.seq_queues = vec![28000, 49000];
        prof.step = 2;
        prof.drift_per_sec = 4;
        prof.pba_tips = vec![41010];
        prof.pba_blocks = vec![(40960, 41023)];

        let out = targets_with_profile(&observed, Some(&prof), 512);
        assert!(out.contains(&"203.0.113.9:51820".parse().unwrap()));
        assert!(out.contains(&"203.0.113.9:44100".parse().unwrap()));
        assert!(out.contains(&"203.0.113.9:44200".parse().unwrap()));
        assert!(out.contains(&"203.0.113.9:28002".parse().unwrap()));
        assert!(out.contains(&"203.0.113.9:49006".parse().unwrap()));
        assert!(out.contains(&"203.0.113.9:41011".parse().unwrap()));
        // PBA-64 upper & lower spillover (`41024..=41055`, `40944..40960`)
        assert!(out.contains(&"203.0.113.9:41030".parse().unwrap()));
        assert!(out.contains(&"203.0.113.9:40950".parse().unwrap()));
    }

    #[tokio::test]
    async fn start_preserves_sockets_via_fallback_ip_when_stun_blocked() {
        let (tx, mut rx) = mpsc::channel(4);
        let slots = Arc::new(Semaphore::new(SOCKETS_TOTAL));
        let cancel = CancellationToken::new();
        let peer = NodeId([7u8; 16]);
        start(
            peer,
            99,
            Vec::new(), // All UDP :3478 STUN servers unreachable/blocked
            vec!["203.0.113.77".parse().unwrap()],
            false,
            None,
            tx,
            slots,
            cancel.clone(),
        );
        let ev = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        match ev {
            NetworkEvent::PunchReady {
                generation,
                sockets,
                candidates,
                sniper_endpoint,
                ..
            } => {
                assert_eq!(generation, 99);
                assert_eq!(sockets.len(), SOCKETS_PER_PEER);
                assert!(!candidates.is_empty());
                assert!(
                    candidates
                        .iter()
                        .all(|c| c.ip() == "203.0.113.77".parse::<IpAddr>().unwrap())
                );
                assert!(sniper_endpoint.is_none());
            }
            _ => panic!("unexpected NetworkEvent"),
        }
        cancel.cancel();
    }
}
