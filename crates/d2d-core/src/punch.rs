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
//! - Stage 4: Birthday-Paradox auxiliary socket expansion (up to 256 local sockets)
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
/// Initial bracketed socket wave for `SymmetricTarget` (`48 < 64` guarantees a newly leased
/// RFC 6888 64-port PBA block cannot overflow before post-warmup `STUN_after` brackets it).
pub const SYMMETRIC_TARGET_BRACKET_SOCKETS: usize = 48;
/// Expanded socket array size for Asymmetric Symmetric-Target mode (pinned to Cone peer's fixed Sniper port).
pub const SYMMETRIC_TARGET_SOCKETS: usize = 256;
/// Global auxiliary UDP socket budget across all simultaneously punching peers.
pub const SOCKETS_TOTAL: usize = 512;
pub const PROBES_PER_TICK: usize = 32;
pub const DUAL_SYM_PROBES_PER_TICK: usize = 96;
/// Phase-A `ConeSniper` rate for `STUN_after` PBA-64 bullseye targets (`96 * 5 = 480 pps`,
/// sweeping 1,536 multi-blade / multi-core bullseye ports in `3.2s` without consuming `SNIPER_BURST_PROBES`).
pub const SNIPER_PRIORITY_PROBES_PER_TICK: usize = 96;
/// Phase-B `ConeSniper` burst rate (`96 * 5 = 480 pps` for `SNIPER_BURST_PROBES = 4,032`,
/// completing a 100% full 4-blade PBA-64 Pass 0 across all `1,008` 64-port blocks per blade in `8.4s`
/// while staying strictly within university firewall 30s UDP session budgets).
pub const SNIPER_PROBES_PER_TICK: usize = 96;
pub const SNIPER_BURST_PROBES: usize = 4032;
/// Continuous background `ConeSniper` rate (`36 * 5 = 180 pps`) for Pass 1, 2, ... bisecting
/// every 64-port PBA block at stride `32 -> 16 -> 8 -> ...` until direct P2P converges.
pub const SNIPER_BG_PROBES_PER_TICK: usize = 36;
pub const SYMMETRIC_TARGET_PROBES_PER_TICK: usize = 24;
pub const EPHEMERAL_BASE: u16 = 1024;
pub const EPHEMERAL_COUNT: u32 = 64512; // 65535 - 1024 + 1 == 1008 * 64
pub const PBA64_BLOCK_COUNT: u16 = 1008; // Exact number of 64-port RFC 6888 PBA blocks in 1024..=65535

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alternate_sniper_endpoint: Option<SocketAddr>,
    #[serde(default)]
    pub sync_v2: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paired_checks: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub easy_sequence: Option<SequenceEvidence>,
    /// Present when this peer supports re-measuring an unsuccessful rendezvous.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_round: Option<u32>,
    /// Additional STUN measurements from sockets kept open for this round.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub renewal_candidates: Vec<SocketAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncAction {
    StageStart,
    TargetReady,
    Stage4Start,
}

/// Four ordered observations on one local socket and one external IPv4. Only
/// the following single port is inferred; the observations are never listeners.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequenceEvidence {
    pub ip: Ipv4Addr,
    pub ports: [u16; 4],
}

impl SequenceEvidence {
    pub fn next(self) -> Option<(i16, SocketAddr)> {
        let step = i32::from(self.ports[1]) - i32::from(self.ports[0]);
        if !(1..=128).contains(&step.abs()) || self.ports.iter().any(|p| *p < EPHEMERAL_BASE)
            || self.ports.windows(2).any(|w| i32::from(w[1]) - i32::from(w[0]) != step)
        { return None; }
        let next = u16::try_from(i32::from(self.ports[3]) + step).ok()?;
        (next >= EPHEMERAL_BASE).then(|| (step as i16, SocketAddr::from((self.ip, next))))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncMessage {
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_generation: Option<u64>,
    pub action: SyncAction,
    pub fire_after_ms: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post_candidates: Vec<SocketAddr>,
}
impl Plan {
    /// Dedicated single-WAN targeting for D2D/2 Phase 2A (WAN1) and Phase 2B (WAN2),
    /// ensuring 100% of SymmetricTarget sockets focus on one WAN at a time without 50/50 dilution.
    pub fn target_for_wan(&self, wan_index: u8) -> Option<SocketAddr> {
        match wan_index {
            0 => self.sniper_endpoint,
            1 => self.alternate_sniper_endpoint.or(self.sniper_endpoint),
            _ => self.sniper_endpoint,
        }
    }

    /// Each socket keeps the same destination on warmup and refresh. This preserves
    /// destination-dependent mappings on a mobile peer facing a dual-WAN host.
    pub fn target_for_socket(&self, index: usize) -> Option<SocketAddr> {
        if index % 2 == 1 {
            self.alternate_sniper_endpoint.or(self.sniper_endpoint)
        } else {
            self.sniper_endpoint
        }
    }

    pub fn renewal_target_for_socket(&self, index: usize) -> Option<SocketAddr> {
        match self.renewal_candidates.first() {
            Some(extra) if index % 2 == 0 => Some(*extra),
            Some(_) => self.target_for_socket(index / 2),
            None => self.target_for_socket(index),
        }
    }

    pub fn valid(&self, advertised: &[SocketAddr], allow_loopback: bool) -> bool {
        !self.candidates.is_empty()
            && self.easy_sequence.is_none_or(|proof| self.paired_checks && self.sync_v2 && self.sniper_endpoint.is_none()
                && proof.next().is_some_and(|(_, ep)| (discovery::public_ip(ep.ip()) || (allow_loopback && ep.ip().is_loopback()))
                    && advertised.iter().any(|a| a.ip() == ep.ip())))
            && self.candidates.len() <= 64
            && self.renewal_candidates.len() <= crate::punch_renewal::TARGET_SOCKETS
            && (self.sniper_endpoint.is_none() || self.renewal_candidates.len() <= 1)
            && (self.renewal_candidates.is_empty() || self.renewal_round.is_some_and(|r| r > 0))
            && self
                .sniper_endpoint
                .is_none_or(|ep| self.candidates.contains(&ep))
            && self.alternate_sniper_endpoint.is_none_or(|ep| {
                self.sniper_endpoint.is_some_and(|primary| primary.ip() != ep.ip())
                    && self.candidates.contains(&ep)
            })
            && self.candidates.iter().chain(&self.renewal_candidates).all(|a| {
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

fn feistel10(val: u16, seed: u32) -> u16 {
    let mut l = ((val >> 5) & 0x1F) as u8;
    let mut r = (val & 0x1F) as u8;
    for round in 0..4u8 {
        let next_l = r;
        let next_r = (l ^ (feistel_round(r, round, seed) & 0x1F)) & 0x1F;
        l = next_l;
        r = next_r;
    }
    ((l as u16) << 5) | (r as u16)
}

#[inline]
fn bit_rev6(x: u8) -> u8 {
    let x = x & 0x3F;
    ((x & 0x01) << 5)
        | ((x & 0x02) << 3)
        | ((x & 0x04) << 1)
        | ((x & 0x08) >> 1)
        | ((x & 0x10) >> 3)
        | ((x & 0x20) >> 5)
}

/// Strictly bijective O(1)-memory PBA-64 Stratified Feistel permutation mapping
/// `index in 0..64512` onto `1024..=65535` (`64,512 == 1,008 * 64`).
///
/// - **Pass 0 (`index in 0..1008`)** visits **every single one of the `1,008` RFC 6888
///   64-port PBA blocks** (`[1024 + 64*b ..= 1024 + 64*b + 63]`) with zero block collisions!
/// - **Pass 1 (`index in 1008..2016`)** probes the antipodal half-block port (`offset ^ 32`)
///   inside every 64-port block; Passes `0..4`, `0..8`, ..., `0..64` recursively bisect every
///   block at stride `64 -> 32 -> 16 -> 8 -> 4 -> 2 -> 1` while guaranteeing `0` duplicate
///   ports across the entire 64,512-port ephemeral space.
pub fn feistel_port(index: u32, seed: u32) -> u16 {
    let idx = index % EPHEMERAL_COUNT;
    let b_step = (idx % u32::from(PBA64_BLOCK_COUNT)) as u16;
    let pass = ((idx / u32::from(PBA64_BLOCK_COUNT)) & 0x3F) as u8;
    let mut blk = b_step;
    loop {
        blk = feistel10(blk, seed);
        if blk < PBA64_BLOCK_COUNT {
            break;
        }
    }
    let scramble = feistel_round(
        (blk & 0xFF) as u8,
        5,
        seed ^ u32::from(blk >> 8).wrapping_mul(0x9E37_79B9),
    ) & 0x3F;
    let in_block = u16::from(bit_rev6(pass) ^ scramble);
    EPHEMERAL_BASE + blk * 64 + in_block
}

/// Computes the local punch-socket index for Stage 4 `DualSymmetric` across multi-blade
/// CGNAT peers without `gcd(ip_count, socket_count) > 1` modulo coupling.
/// Indexing by `port_step = cursor / ip_count` with a coprime blade stride (`53`) guarantees
/// every local socket sweeps every port across every remote CGNAT blade IP uniformly,
/// while ADM (`local_adm`) dedicates `sockets[0]` on even `port_step`s across ALL blades.
pub fn dual_symmetric_socket_index(
    port_step: u32,
    blade_idx: usize,
    socket_count: usize,
    local_adm: bool,
) -> usize {
    if socket_count <= 1 {
        return 0;
    }
    if local_adm && port_step % 2 == 0 {
        0
    } else {
        ((port_step as usize).wrapping_add(blade_idx.wrapping_mul(53))) % socket_count
    }
}

pub fn start(
    peer: NodeId,
    generation: u64,
    mut servers: Vec<SocketAddr>,
    fallback_ips: Vec<IpAddr>,
    preferred_wan: Option<IpAddr>,
    known_cone: bool,
    physical_ip: Option<Ipv4Addr>,
    events: mpsc::Sender<NetworkEvent>,
    slots: Arc<Semaphore>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        // When only 1 server (e.g. `relay_udp`) was available in `Engine.observed` due to early
        // external `:3478` packet loss or multi-WAN outlier filtering, quickly resolve a 2nd
        // distinct domestic Tier-1 IPv4 STUN server so 2-server EIM verification shares the
        // commercial WAN route and completes in ~35ms.
        if servers.len() == 1 && !servers[0].ip().is_loopback() {
            let existing_ip = servers[0].ip();
            let mut dns_set = tokio::task::JoinSet::new();
            for &host in discovery::STUN_SERVERS.iter().take(4) {
                dns_set.spawn(async move { net_env::resolve_clean(host, physical_ip).await });
            }
            let dns_deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(650);
            while servers.len() < 2 {
                let next = tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep_until(dns_deadline) => None,
                    res = dns_set.join_next() => res,
                };
                let Some(res) = next else {
                    break;
                };
                if let Ok(addrs) = res {
                    if let Some(v4) = addrs
                        .into_iter()
                        .find(|a| a.is_ipv4() && discovery::public_ip(a.ip()) && a.ip() != existing_ip)
                    {
                        servers.push(v4);
                        break;
                    }
                }
            }
        }
        let mut jobs = tokio::task::JoinSet::new();
        for idx in 0..SOCKETS_PER_PEER {
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                break;
            };
            let servers = servers.clone();
            let fallback_ips = fallback_ips.clone();
            jobs.spawn(async move {
                let socket = Arc::new(net_env::bind_udp_v4_on(physical_ip).ok()?);
                let local_port = socket
                    .local_addr()
                    .ok()
                    .map(|a| a.port().max(EPHEMERAL_BASE))
                    .unwrap_or(0);
                let mut observed_pairs: Vec<(IpAddr, SocketAddr)> = Vec::new();
                // Sample across up to 4 servers (round-robin across CGNAT blades so all 4 ECMP
                // blades are captured in `STUN_before`), while running a 2nd distinct-server
                // query on the first 4 sockets (or all sockets when `servers.len() <= 2`) for
                // empirical 2-server Endpoint-Independent Mapping (`ConeSniper`) verification.
                if !servers.is_empty() {
                    let s0 = servers[idx % servers.len()];
                    let mut query_list = vec![s0];
                    if servers.len() >= 2 && (idx < 4 || servers.len() <= 2) {
                        let s1 = servers[(idx + 1) % servers.len()];
                        if s1.ip() != s0.ip() {
                            query_list.push(s1);
                        }
                    }
                    for server in query_list {
                        if let Some((mapped, _)) = nat::binding(&socket, server, server, None).await
                        {
                            if discovery::public_ip(mapped.ip())
                                && !observed_pairs.iter().any(|(sip, _)| *sip == server.ip())
                            {
                                observed_pairs.push((server.ip(), mapped));
                            }
                        }
                    }
                }
                let answered_servers = observed_pairs.len();
                let mut candidates = Vec::new();
                // On Dual-WAN PBR routers (e.g. commercial Telecom WAN `218.75.230.190` + education
                // CERNET WAN `202.197.226.187`), always place the commercial `preferred_wan` mapping
                // FIRST so `sniper_endpoint` matches the actual egress route toward the peer!
                for &(_, mapped) in &observed_pairs {
                    if Some(mapped.ip()) == preferred_wan && !candidates.contains(&mapped) {
                        candidates.push(mapped);
                    }
                }
                for &(_, mapped) in &observed_pairs {
                    if !candidates.contains(&mapped) {
                        candidates.push(mapped);
                    }
                }
                if candidates.is_empty() && local_port >= EPHEMERAL_BASE {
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
                if candidates.is_empty() {
                    return None;
                }
                let primary_ep = candidates[0];
                let on_preferred_wan = preferred_wan.is_none_or(|wan| primary_ep.ip() == wan);
                let same_primary_count = observed_pairs
                    .iter()
                    .filter(|(_, m)| *m == primary_ep)
                    .count();
                let conflicting_port_on_primary_wan = observed_pairs
                    .iter()
                    .any(|(_, m)| m.ip() == primary_ep.ip() && m.port() != primary_ep.port());
                let dual_wan_port_preserved = answered_servers >= 2
                    && !conflicting_port_on_primary_wan
                    && on_preferred_wan
                    && (known_cone
                        || (local_port >= EPHEMERAL_BASE
                            && observed_pairs.iter().all(|(_, m)| m.port() == local_port)));
                let eim_confirmed = (same_primary_count >= 2 && !conflicting_port_on_primary_wan)
                    || dual_wan_port_preserved
                    || (answered_servers == 1 && known_cone && on_preferred_wan);
                Some((idx, socket, candidates, eim_confirmed, answered_servers, permit))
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
        // Place `preferred_wan` + EIM-confirmed sockets first so `sockets[0]` always owns
        // `sniper_endpoint` (`candidates[0]`) on the commercial WAN route, never an outlier CERNET IP.
        items.sort_by_key(|(idx, _, obs, eim, ans, _)| {
            let matches_pref =
                preferred_wan.is_none_or(|wan| obs.first().is_some_and(|ep| ep.ip() == wan));
            (
                !(*eim && matches_pref),
                !(*ans > 0 && matches_pref),
                !*eim,
                *ans == 0,
                *idx,
            )
        });
        let stun_verified = items.first().is_some_and(|(_, _, _, _, ans, _)| *ans > 0);
        let sniper_endpoint = items
            .first()
            .filter(|(_, _, _, eim, ans, _)| *eim && *ans > 0)
            .and_then(|(_, _, obs, _, _, _)| obs.first().copied());
        let mut sockets = Vec::new();
        let mut per_socket_obs: Vec<Vec<SocketAddr>> = Vec::with_capacity(items.len());
        let mut bound_candidates = Vec::new();
        let mut permits = Vec::new();
        for (_, socket, observed, _, answers, permit) in items {
            if answers > 0 && let Ok(local) = socket.local_addr() {
                bound_candidates.extend(observed.iter().map(|&mapped| (local, mapped)));
            }
            sockets.push(socket);
            permits.push(permit);
            per_socket_obs.push(observed);
        }
        // Round-robin candidates across sockets so every CGNAT blade appears at the front of `candidates`.
        let mut candidates = Vec::new();
        let max_depth = per_socket_obs.iter().map(Vec::len).max().unwrap_or(0);
        for depth in 0..max_depth {
            for obs in &per_socket_obs {
                if let Some(&ep) = obs.get(depth) {
                    if !candidates.contains(&ep) && candidates.len() < 48 {
                        candidates.push(ep);
                    }
                }
            }
        }
        let _ = events
            .send(NetworkEvent::PunchReady {
                peer,
                generation,
                sockets,
                candidates,
                bound_candidates,
                sniper_endpoint,
                stun_verified,
                permits,
            })
            .await;
    });
}

/// Samples post-warmup sentinel STUN bindings (`STUN_after`) right after target pinholes have
/// been opened toward `peer_sniper`.
///
/// Crucially probes **every** blade-covering STUN server (`up to 4` servers) from **3 distinct
/// ephemeral local sockets** (`12` concurrent probes total) and waits up to `480ms` for all
/// expected blades without aborting overseas/high-RTT blades (`~240ms`) early after domestic
/// blades (`~70ms`) respond. Preserves distinct `(blade_ip, port & !63)` RFC 6888 PBA-64 blocks
/// so multi-core NPU sub-pools (e.g. `< 32768` AND `>= 32768` on the same blade IP) are both captured!
pub fn sample_post_warmup_blades(
    peer: NodeId,
    generation: u64,
    servers: Vec<SocketAddr>,
    expected_blades: usize,
    physical_ip: Option<Ipv4Addr>,
    events: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
) {
    if servers.is_empty() {
        return;
    }
    tokio::spawn(async move {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(std::time::Duration::from_millis(25)) => {}
        }
        let unique_servers: Vec<SocketAddr> = servers.iter().copied().take(4).collect();
        let mut probe_plan: Vec<SocketAddr> = Vec::with_capacity(unique_servers.len() * 3);
        for _ in 0..3 {
            for &srv in &unique_servers {
                probe_plan.push(srv);
            }
        }
        let target_blades = expected_blades.max(unique_servers.len()).clamp(1, 4);
        let mut jobs = tokio::task::JoinSet::new();
        for (idx, server) in probe_plan.into_iter().enumerate() {
            jobs.spawn(async move {
                let socket = net_env::bind_udp_v4_on(physical_ip).ok()?;
                let (mapped, _) = tokio::time::timeout(
                    std::time::Duration::from_millis(460),
                    nat::binding(&socket, server, server, None),
                )
                .await
                .ok()??;
                discovery::public_ip(mapped.ip()).then_some((idx, mapped))
            });
        }
        let mut blade_order: Vec<IpAddr> = Vec::new();
        // Per blade IP: distinct `(pba64_base, highest_observed_port)` pairs.
        let mut per_blade_blocks: Vec<Vec<(u16, u16)>> = Vec::new();
        let mut grace_deadline: Option<tokio::time::Instant> = None;
        let hard_deadline =
            tokio::time::Instant::now() + std::time::Duration::from_millis(485);
        loop {
            let deadline = grace_deadline
                .map(|g| g.min(hard_deadline))
                .unwrap_or(hard_deadline);
            let next = tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep_until(deadline) => None,
                res = jobs.join_next() => res,
            };
            let Some(res) = next else {
                break;
            };
            if let Ok(Some((_, ep))) = res {
                if ep.port() < EPHEMERAL_BASE {
                    continue;
                }
                let bi = if let Some(pos) = blade_order.iter().position(|&ip| ip == ep.ip()) {
                    pos
                } else {
                    blade_order.push(ep.ip());
                    per_blade_blocks.push(Vec::new());
                    blade_order.len() - 1
                };
                let blk_base = ep.port() & !63;
                if let Some((_, best_port)) = per_blade_blocks[bi]
                    .iter_mut()
                    .find(|(b, _)| *b == blk_base)
                {
                    if ep.port() > *best_port {
                        *best_port = ep.port();
                    }
                } else if per_blade_blocks[bi].len() < 4 {
                    per_blade_blocks[bi].push((blk_base, ep.port()));
                }
                if blade_order.len() >= target_blades {
                    // ONLY arm the quick-drain grace timer AFTER all expected blades have reported
                    // (never abort ~240ms overseas STUN blades after 2 domestic blades answer at 70ms!).
                    let quick = tokio::time::Instant::now() + std::time::Duration::from_millis(40);
                    grace_deadline = Some(grace_deadline.map_or(quick, |g| g.min(quick)));
                }
            }
        }
        jobs.abort_all();
        // Sort each blade's PBA-64 blocks newest/highest first, then emit round-robin across blades
        // so all 4 blades and both `< 32768` / `>= 32768` NPU sub-pools get top priority.
        for blocks in &mut per_blade_blocks {
            blocks.sort_by(|a, b| b.1.cmp(&a.1));
        }
        let mut candidates: Vec<SocketAddr> = Vec::new();
        let max_slots = per_blade_blocks.iter().map(Vec::len).max().unwrap_or(0);
        for slot in 0..max_slots {
            for (bi, &ip) in blade_order.iter().enumerate() {
                if let Some(&(_, port)) = per_blade_blocks[bi].get(slot) {
                    if candidates.len() < 16 {
                        candidates.push(SocketAddr::new(ip, port));
                    }
                }
            }
        }
        let _ = events
            .send(NetworkEvent::PunchPostWarmup {
                peer,
                generation,
                candidates,
            })
            .await;
    });
}

/// Builds the post-`TargetReady` high-probability PBA & live-drift bullseye queue for `ConeSniper`.
///
/// Crucially prioritizes `post_candidates` (`STUN_after` sampled right at the moment `SymmetricTarget`
/// opens its 48 pre-bracket + 208 post-bracket pinholes toward `sniper_endpoint`) AHEAD of stale
/// `candidates` (`STUN_before` sampled seconds earlier during initial STUN discovery). On high-drift
/// 4-blade carrier CGNATs (`50..200` ports/sec global blade drift, `+300..+1300` drift over 6s),
/// this samples the region around the observation; destination-dependent NATs can allocate elsewhere.
/// All phases interleave round-robin across CGNAT blade IPs so every ECMP blade is swept evenly.
pub fn sniper_priority_targets(
    candidates: &[SocketAddr],
    post_candidates: &[SocketAddr],
    profile: Option<&NatProfile>,
    blade_ips: &[IpAddr],
    max_targets: usize,
) -> Vec<SocketAddr> {
    let mut output = Vec::with_capacity(max_targets.min(1536));
    if max_targets == 0 {
        return output;
    }
    fn push(output: &mut Vec<SocketAddr>, a: SocketAddr, max_targets: usize) -> bool {
        if a.is_ipv4()
            && a.port() >= EPHEMERAL_BASE
            && !output.contains(&a)
            && output.len() < max_targets
        {
            output.push(a);
        }
        output.len() >= max_targets
    }
    fn push_blade_port(q: &mut Vec<u16>, p: i32) {
        if (i32::from(EPHEMERAL_BASE)..=65535).contains(&p) {
            let cp = p as u16;
            if !q.contains(&cp) {
                q.push(cp);
            }
        }
    }

    let mut blades: Vec<IpAddr> = Vec::new();
    for ep in post_candidates.iter().chain(candidates.iter()) {
        if ep.is_ipv4() && !blades.contains(&ep.ip()) {
            blades.push(ep.ip());
        }
    }
    for &ip in blade_ips {
        if ip.is_ipv4() && !blades.contains(&ip) {
            blades.push(ip);
        }
    }
    if blades.is_empty() {
        return output;
    }

    // Group observed ports per blade: `post_candidates` (`STUN_after`) and `candidates` (`STUN_before`).
    let mut per_blade_post: Vec<Vec<u16>> = vec![Vec::new(); blades.len()];
    let mut per_blade_pre: Vec<Vec<u16>> = vec![Vec::new(); blades.len()];
    for &ep in post_candidates {
        if let Some(bi) = blades.iter().position(|&ip| ip == ep.ip()) {
            if !per_blade_post[bi].contains(&ep.port()) {
                per_blade_post[bi].push(ep.port());
            }
        }
    }
    for &ep in candidates {
        if let Some(bi) = blades.iter().position(|&ip| ip == ep.ip()) {
            if !per_blade_pre[bi].contains(&ep.port()) {
                per_blade_pre[bi].push(ep.port());
            }
        }
    }

    let mut blade_queues: Vec<Vec<u16>> = vec![Vec::new(); blades.len()];
    for bi in 0..blades.len() {
        // Phase 1A: Exact `[STUN_before .. STUN_after]` tight sandwich (`0 < hi - lo <= 192`).
        for &p_post in &per_blade_post[bi] {
            let best_pre = per_blade_pre[bi]
                .iter()
                .copied()
                .filter(|&p_pre| p_post > p_pre && (p_post - p_pre) <= 192)
                .max_by_key(|&p_pre| p_pre);
            if let Some(lo) = best_pre {
                for p in (lo..=p_post).rev() {
                    push_blade_port(&mut blade_queues[bi], i32::from(p));
                }
            }
        }

        // Phase 1B: Live `STUN_after` inner bullseye (`[-36 ..= +36]` + aligned 64-port RFC 6888
        // PBA block `[p_post & !63 ..= p_post | 63]`, ~73 ports/blade = <0.8s across 4 blades).
        for &p_post in &per_blade_post[bi] {
            let blk_lo = i32::from((p_post & !63).max(EPHEMERAL_BASE));
            let blk_hi = i32::from(p_post | 63);
            push_blade_port(&mut blade_queues[bi], i32::from(p_post));
            for delta in 1..=64i32 {
                if delta <= 36 {
                    push_blade_port(&mut blade_queues[bi], i32::from(p_post) - delta);
                    push_blade_port(&mut blade_queues[bi], i32::from(p_post) + delta);
                }
                for dir in [-1i32, 1i32] {
                    let cand = i32::from(p_post) + dir * delta;
                    if cand >= blk_lo && cand <= blk_hi {
                        push_blade_port(&mut blade_queues[bi], cand);
                    }
                }
            }
        }

        // Quick PBA-64 block-end spillover tail `(p_pre ..= p_pre | 63]` when `p_pre` was near
        // the upper end of a 64-port PBA block (`(p_pre & 63) >= 40`) right before leasing `p_post`.
        if !per_blade_post[bi].is_empty() {
            for &p_pre in &per_blade_pre[bi] {
                if (p_pre & 63) >= 40 {
                    let tail_hi = p_pre | 63;
                    if tail_hi > p_pre {
                        for cp in (p_pre + 1)..=tail_hi {
                            push_blade_port(&mut blade_queues[bi], i32::from(cp));
                        }
                    }
                }
            }
        }

        // Phase 1C: Outer `STUN_after` post-expansion & high-drift bullseye (`[+37 ..= +192]` for
        // the 208 post-warmup sockets under heavy carrier CGNAT drift, plus `[-96 .. -36)`),
        // strictly AHEAD of full stale seconds-old `STUN_before` blocks!
        for &p_post in &per_blade_post[bi] {
            for delta in 37..=64i32 {
                push_blade_port(&mut blade_queues[bi], i32::from(p_post) + delta);
                if delta <= 48 {
                    push_blade_port(&mut blade_queues[bi], i32::from(p_post) - delta);
                }
            }
            for delta in 65..=192i32 {
                push_blade_port(&mut blade_queues[bi], i32::from(p_post) + delta);
            }
            for delta in 49..=96i32 {
                push_blade_port(&mut blade_queues[bi], i32::from(p_post) - delta);
            }
        }

        // Phase 2: `STUN_before` aligned PBA-64 block & adjacent `[-48 .. +64]` window
        // (primary target list before `post_candidates` arrives, fallback afterward).
        for &p_pre in &per_blade_pre[bi] {
            let blk_lo = i32::from((p_pre & !63).max(EPHEMERAL_BASE));
            let blk_hi = i32::from(p_pre | 63);
            for delta in 0..=64i32 {
                for dir in [1i32, -1i32] {
                    let cand = i32::from(p_pre) + dir * delta;
                    if cand >= blk_lo && cand <= blk_hi {
                        push_blade_port(&mut blade_queues[bi], cand);
                    }
                }
            }
            let next_lo = i32::from(p_pre | 63) + 1;
            for cp in next_lo..=(next_lo + 63) {
                push_blade_port(&mut blade_queues[bi], cp);
            }
            let prev_hi = i32::from(p_pre & !63);
            for cp in ((prev_hi - 48)..prev_hi).rev() {
                push_blade_port(&mut blade_queues[bi], cp);
            }
        }
    }

    // Phase 3: Profile-reported `pba_tips` and `pba_blocks` projected across all known blades
    // (critical if one of the 4 blades was only sampled during `NatReport` / `PeerAdvert`).
    if let Some(prof) = profile {
        for &tip in prof.pba_tips.iter().take(4) {
            if tip >= EPHEMERAL_BASE {
                let blk_lo = (tip & !63).max(EPHEMERAL_BASE);
                let blk_hi = (tip | 63).saturating_add(32);
                for cp in blk_lo..=blk_hi {
                    for q in &mut blade_queues {
                        push_blade_port(q, i32::from(cp));
                    }
                }
            }
        }
        for &(lo, hi) in prof.pba_blocks.iter().take(4) {
            let lo = lo.max(EPHEMERAL_BASE);
            if hi >= lo {
                for cp in lo..=hi.min(lo.saturating_add(127)) {
                    for q in &mut blade_queues {
                        push_blade_port(q, i32::from(cp));
                    }
                }
            }
        }
    }

    // Emit strictly interleaved across blades so all 4 ECMP blades get equal priority!
    let max_q = blade_queues.iter().map(Vec::len).max().unwrap_or(0);
    for idx in 0..max_q {
        for (bi, &ip) in blades.iter().enumerate() {
            if let Some(&port) = blade_queues[bi].get(idx) {
                if push(&mut output, SocketAddr::new(ip, port), max_targets) {
                    return output;
                }
            }
        }
    }
    output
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
) -> (Vec<Arc<UdpSocket>>, Vec<SocketReader>) {
    let mut added_sockets = Vec::new();
    let mut added_readers = Vec::new();
    let needed = target_total.saturating_sub(current);
    for _ in 0..needed {
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            break;
        };
        let Ok(sock) = net_env::bind_udp_v4_on(physical_ip) else {
            break;
        };
        let sock = Arc::new(sock);
        let reader = SocketReader::start(sock.clone(), events.clone(), cancel, Some(permit));
        added_sockets.push(sock);
        added_readers.push(reader);
    }
    (added_sockets, added_readers)
}

pub struct SocketReader {
    pub local: Option<SocketAddr>,
    cancel: CancellationToken,
}

impl SocketReader {
    pub fn start(
        socket: Arc<UdpSocket>,
        events: mpsc::Sender<NetworkEvent>,
        parent: &CancellationToken,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Self {
        let local = socket.local_addr().ok();
        let cancel = parent.child_token();
        read_udp(socket, events, cancel.clone(), None, permit);
        Self { local, cancel }
    }
}

impl Drop for SocketReader {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

pub(crate) fn read_udp(
    socket: Arc<UdpSocket>,
    events: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
    pending: Option<crate::shared_udp::StunTransactions>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
) {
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
                    if pending.as_ref().is_some_and(|p| crate::shared_udp::dispatch_stun_response(p, packet, address, |endpoint| {
                        events.try_send(NetworkEvent::InterfaceStun { socket: socket.clone(), server: address, endpoint }).is_ok()
                    })) { continue; }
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
        drop(socket);
        drop(permit);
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
    // Reserve 25% of `max_targets` for Stage 3 PBA blocks when `pba_blocks` is non-empty
    // so ±32 guesses can never starve CGNAT PBA block interiors.
    let pba_reserve = if profile.is_some_and(|p| !p.pba_blocks.is_empty()) {
        (max_targets / 4).max(32).min(max_targets / 2)
    } else {
        0
    };
    let tight_limit = max_targets.saturating_sub(pba_reserve);
    'tight_window: for distance in 1..=32i32 {
        for base in observed.iter().rev() {
            for sign in [1, -1] {
                let port = i32::from(base.port()) + sign * distance;
                if (1024..=65535).contains(&port)
                    && push(
                        &mut output,
                        SocketAddr::new(base.ip(), port as u16),
                        tight_limit,
                    )
                {
                    break 'tight_window;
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

/// A second bounded window for a peer with reported port blocks, alongside the original window.
pub fn pba_alternative(
    observed: &[SocketAddr],
    profile: &NatProfile,
    ordinary: &[SocketAddr],
    limit: usize,
) -> Option<Vec<SocketAddr>> {
    if ordinary.len() != limit || profile.pba_blocks.is_empty() {
        return None;
    }
    let mut ips = Vec::new();
    for ep in observed {
        if ep.is_ipv4() && !ips.contains(&ep.ip()) {
            ips.push(ep.ip());
        }
    }
    let mut missing = Vec::new();
    let reserved = (limit / 16).min(limit.saturating_sub(observed.len()));
    for position in 0..3 {
        for &(lo, hi) in profile.pba_blocks.iter().take(2) {
            if lo < EPHEMERAL_BASE || hi < lo {
                continue;
            }
            let port = [lo + (hi - lo) / 2, lo, hi][position];
            for &ip in &ips {
                let ep = SocketAddr::new(ip, port);
                if missing.len() < reserved && !ordinary.contains(&ep) && !missing.contains(&ep) {
                    missing.push(ep);
                }
            }
        }
    }
    if missing.is_empty() {
        return None;
    }
    let start = observed.len().min(ordinary.len() - missing.len());
    let mut result = ordinary[..ordinary.len() - missing.len()].to_vec();
    result.splice(start..start, missing);
    Some(result)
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
    fn saturated_adjacent_window_has_a_bounded_pba_alternative() {
        let observed: Vec<_> = (0..16)
            .map(|i| SocketAddr::from(([203, 0, 113, 1 + (i % 4) as u8], 12000 + 256 * i)))
            .collect();
        let profile = NatProfile {
            pba_blocks: vec![(32000, 32063), (44032, 44095)],
            ..Default::default()
        };
        let ordinary = targets_with_profile(&observed, Some(&profile), 384);
        let bonus = pba_alternative(&observed, &profile, &ordinary, 384).unwrap();
        assert_eq!(ordinary.len(), bonus.len());
        assert_eq!(&bonus[..observed.len()], observed.as_slice());
        for ep in &observed[..4] {
            for port in [32031, 44063] {
                assert!(bonus.contains(&SocketAddr::new(ep.ip(), port)));
            }
        }
        assert!(pba_alternative(&observed, &NatProfile::default(), &ordinary, 384).is_none());
    }

    #[tokio::test]
    async fn retired_socket_reader_releases_its_port_and_permit() {
        let budget = Arc::new(Semaphore::new(1));
        let (tx, _rx) = mpsc::channel(4);
        let parent = CancellationToken::new();
        let (sockets, readers) = expand_birthday_sockets(0, 4, None, &budget, &tx, &parent);
        assert_eq!(sockets.len(), 1);
        let local = sockets[0].local_addr().unwrap();
        drop(sockets);
        assert_eq!(budget.available_permits(), 0);
        drop(readers);
        let permit = tokio::time::timeout(std::time::Duration::from_secs(2), budget.acquire())
            .await
            .unwrap()
            .unwrap();
        let _reused = UdpSocket::bind(local).await.unwrap();
        drop(permit);
    }

    #[test]
    fn plan_cannot_expand_to_unadvertised_hosts_or_unbounded_ports() {
        let allowed = vec!["203.0.113.5:40000".parse().unwrap()];
        let legacy: Plan =
            serde_json::from_str(r#"{"generation":7,"candidates":["203.0.113.5:40000"]}"#)
                .unwrap();
        assert!(!legacy.sync_v2);
        assert!(legacy.valid(&allowed, false));
        assert!(legacy.renewal_round.is_none() && legacy.renewal_candidates.is_empty());
        assert!(legacy.easy_sequence.is_none());
        assert!(!serde_json::to_value(&legacy).unwrap().as_object().unwrap().contains_key("easy_sequence"));
        let evidence = SequenceEvidence { ip: "203.0.113.5".parse().unwrap(), ports: [40000,40001,40002,40003] };
        let mut seq = Plan { sync_v2: true, paired_checks: true, easy_sequence: Some(evidence), ..legacy.clone() };
        assert!(seq.valid(&allowed, false));
        seq.easy_sequence.as_mut().unwrap().ip = "203.0.113.9".parse().unwrap();
        assert!(!seq.valid(&allowed, false));
        let mut renewal = Plan { renewal_round: Some(1), renewal_candidates: allowed.clone(), ..legacy };
        assert!(renewal.valid(&allowed, false));
        renewal.renewal_candidates[0] = "203.0.113.6:40001".parse().unwrap();
        assert!(!renewal.valid(&allowed, false));
        assert!(
            Plan {
                generation: 1,
                candidates: allowed.clone(),
                sniper_endpoint: Some(allowed[0]),
                alternate_sniper_endpoint: None,
                sync_v2: true,
                paired_checks: true,
                easy_sequence: None,
                renewal_round: None,
                renewal_candidates: Vec::new(),
            }
            .valid(&allowed, false)
        );
        assert!(
            !Plan {
                generation: 1,
                candidates: allowed.clone(),
                sniper_endpoint: Some("203.0.113.5:40001".parse().unwrap()),
                alternate_sniper_endpoint: None,
                sync_v2: true,
                paired_checks: true,
                easy_sequence: None,
                renewal_round: None,
                renewal_candidates: Vec::new(),
            }
            .valid(&allowed, false)
        );
        assert!(
            !Plan {
                generation: 1,
                candidates: vec!["203.0.113.6:40000".parse().unwrap()],
                sniper_endpoint: None,
                alternate_sniper_endpoint: None,
                sync_v2: true,
                paired_checks: true,
                easy_sequence: None,
                renewal_round: None,
                renewal_candidates: Vec::new(),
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
            alternate_sniper_endpoint: None,
            sync_v2: true,
            paired_checks: true,
            easy_sequence: None,
            renewal_round: None,
            renewal_candidates: Vec::new(),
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
    fn dual_wan_plan_pins_each_socket_to_an_advertised_endpoint() {
        let primary = "203.0.113.7:62477".parse().unwrap();
        let alternate = "198.51.100.3:57306".parse().unwrap();
        let mut plan = Plan {
            generation: 9,
            candidates: vec![primary, alternate],
            sniper_endpoint: Some(primary),
            alternate_sniper_endpoint: Some(alternate),
            sync_v2: true,
            paired_checks: true,
            easy_sequence: None,
            renewal_round: None,
            renewal_candidates: Vec::new(),
        };
        assert!(plan.valid(&plan.candidates, false));
        assert!(!plan.valid(&[primary], false));
        for i in 0..256 {
            assert_eq!(plan.target_for_socket(i), Some(if i % 2 == 0 { primary } else { alternate }));
        }
        plan.alternate_sniper_endpoint = Some("198.51.100.3:57307".parse().unwrap());
        assert!(!plan.valid(&plan.candidates, false));
        plan.alternate_sniper_endpoint = None;
        assert_eq!(plan.target_for_socket(1), Some(primary));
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
            None,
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
                stun_verified,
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
                assert!(
                    !stun_verified,
                    "un-STUNned fallback candidates must never be marked stun_verified"
                );
            }
            _ => panic!("unexpected NetworkEvent"),
        }
        cancel.cancel();
    }

    #[test]
    fn sniper_priority_targets_brackets_pba64_sandwich_and_new_block_spillover_across_four_blades() {
        // Reproduces China Unicom 4-blade PBA-64 CGNAT (`116.162.236.{29,93,157,221}`):
        // - `STUN_before` observed `.93:65520` (near end of `[65472..65535]`), `.29:56505`, `.157:40375`, `.221:33412`.
        // - 48 target sockets opened toward ConeSniper hashed onto `.93`, filled `65521..65535`
        //   AND leased a brand-new random 64-port PBA block `[25600..25663]` (`25600..25632`),
        //   after which `STUN_after` (`post_candidates`) observed `.93:25633`!
        let pre = vec![
            "116.162.236.93:65520".parse().unwrap(),
            "116.162.236.29:56505".parse().unwrap(),
            "116.162.236.157:40375".parse().unwrap(),
            "116.162.236.221:33412".parse().unwrap(),
        ];
        let post = vec![
            "116.162.236.93:25633".parse().unwrap(),
            "116.162.236.29:56507".parse().unwrap(),
        ];
        let blades: Vec<IpAddr> = vec![
            "116.162.236.93".parse().unwrap(),
            "116.162.236.29".parse().unwrap(),
            "116.162.236.157".parse().unwrap(),
            "116.162.236.221".parse().unwrap(),
        ];
        let targets = sniper_priority_targets(&pre, &post, None, &blades, 1024);
        assert!(targets.len() <= 1024);

        // Both the newly leased `.93` PBA-64 block (`25632`, `25600`) AND the pre-spill `.93`
        // block (`65521`) AND all 4 blades must appear near the very front (`< 300` probes = `< 0.85s` at 360 pps)!
        let pos_new_block = targets
            .iter()
            .position(|&a| a == "116.162.236.93:25632".parse().unwrap())
            .expect("newly leased PBA-64 block right below STUN_after must be prioritized");
        assert!(pos_new_block < 16, "expected immediate hit, got index {pos_new_block}");

        let pos_new_block_base = targets
            .iter()
            .position(|&a| a == "116.162.236.93:25600".parse().unwrap())
            .expect("full newly leased PBA-64 block [25600..25663] must be covered");
        assert!(pos_new_block_base < 300, "got index {pos_new_block_base}");

        let pos_old_block = targets
            .iter()
            .position(|&a| a == "116.162.236.93:65521".parse().unwrap())
            .expect("pre-warmup PBA-64 tail [65521..65535] must also be covered");
        assert!(pos_old_block < 320, "got index {pos_old_block}");

        let pos_sandwich_29 = targets
            .iter()
            .position(|&a| a == "116.162.236.29:56506".parse().unwrap())
            .expect("exact [56505..56507] sandwich on blade .29 must be prioritized");
        assert!(pos_sandwich_29 < 16, "got index {pos_sandwich_29}");

        assert!(targets.contains(&"116.162.236.157:40376".parse().unwrap()));
        assert!(targets.contains(&"116.162.236.221:33413".parse().unwrap()));
    }

    #[test]
    fn sniper_priority_targets_handles_high_drift_four_blade_cgnat_from_field_log() {
        // Exact port numbers from `Dots2Dots-debug-1796823811.json` (China Unicom 4-blade CGNAT):
        // Over 6.8s between initial STUN (`pre`) and `TargetReady` (`post`), shared blade counters
        // drifted by `+324` (`.93`), `+1268` (`.29`), `+489` (`.157`), and `+611` (`.221`).
        let pre = vec![
            "116.162.236.93:10249".parse().unwrap(),
            "116.162.236.29:6757".parse().unwrap(),
            "116.162.236.157:13348".parse().unwrap(),
            "116.162.236.221:26984".parse().unwrap(),
        ];
        let post = vec![
            "116.162.236.93:10573".parse().unwrap(),
            "116.162.236.29:8025".parse().unwrap(),
            "116.162.236.157:13837".parse().unwrap(),
            "116.162.236.221:27595".parse().unwrap(),
        ];
        let blades: Vec<IpAddr> = post.iter().map(SocketAddr::ip).collect();
        let targets = sniper_priority_targets(&pre, &post, None, &blades, 1536);

        // 1. Pre-`STUN_after` sockets crossing below the 64-port boundary `10560 = 10573 & !63`
        //    (e.g. `10548` on `.93` and `27572` below `27584 = 27595 & !63` on `.221`) MUST be hit
        //    within the first ~220 probes (< 0.6s)!
        let pos_pre_cross_93 = targets
            .iter()
            .position(|&a| a == "116.162.236.93:10548".parse().unwrap())
            .expect("pre-STUN_after pinhole below 64-port boundary must be prioritized");
        let pos_pre_cross_221 = targets
            .iter()
            .position(|&a| a == "116.162.236.221:27572".parse().unwrap())
            .expect("pre-STUN_after pinhole below 64-port boundary on .221 must be prioritized");
        assert!(pos_pre_cross_93 < 240, "got {pos_pre_cross_93}");
        assert!(pos_pre_cross_221 < 240, "got {pos_pre_cross_221}");

        // 2. Post-`STUN_after` 208-socket expansion (`+1..=+60` above `p_post`, e.g. `8025+48=8073`
        //    and `13837+52=13889`) MUST be hit within the first ~460 probes (~1.25s), strictly AHEAD
        //    of 6.8-second-old dead `STUN_before` blocks (`10249`, `6757`)!
        let pos_post_expand_29 = targets
            .iter()
            .position(|&a| a == "116.162.236.29:8073".parse().unwrap())
            .expect("post-STUN_after expansion pinhole on .29 must be prioritized");
        let pos_post_expand_157 = targets
            .iter()
            .position(|&a| a == "116.162.236.157:13889".parse().unwrap())
            .expect("post-STUN_after expansion pinhole on .157 must be prioritized");
        let pos_stale_pre = targets
            .iter()
            .position(|&a| a == "116.162.236.93:10249".parse().unwrap())
            .unwrap_or(usize::MAX);
        assert!(pos_post_expand_29 < 460, "got {pos_post_expand_29}");
        assert!(pos_post_expand_157 < 460, "got {pos_post_expand_157}");
        assert!(
            pos_post_expand_29 < pos_stale_pre && pos_post_expand_157 < pos_stale_pre,
            "live post-STUN_after window must precede stale 6.8s-old STUN_before ({pos_stale_pre})"
        );
    }

    #[tokio::test]
    async fn start_selects_preferred_commercial_wan_sniper_on_dual_wan_campus_router() {
        // Simulates the exact Dual-WAN PBR Campus NAT from `Dots2Dots-debug-1796823811.json`:
        // - STUN server A (commercial relay) maps every socket `P` -> `218.75.230.190:P`
        // - STUN server B (CERNET Cloudflare route) maps every socket `P` -> `202.197.226.187:P`
        // Previously `candidates.len() == 2` broke `eim_confirmed` and promoted `202.197.226.187`!
        let srv_telecom = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_cernet = tokio::net::UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let addr_telecom = srv_telecom.local_addr().unwrap();
        let addr_cernet = srv_cernet.local_addr().unwrap();
        let wan_telecom: IpAddr = "218.75.230.190".parse().unwrap();
        let wan_cernet: IpAddr = "202.197.226.187".parse().unwrap();

        let spawn_mock_stun = |sock: tokio::net::UdpSocket, wan_ip: IpAddr, drop_first: bool| {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let mut count = 0usize;
                while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                    count += 1;
                    if drop_first && count == 1 {
                        continue;
                    }
                    if let Some(txid) = stun::transaction(&buf[..n]) {
                        let mapped = SocketAddr::new(wan_ip, src.port());
                        let resp = stun::binding_response(&txid, mapped);
                        let _ = sock.send_to(&resp, src).await;
                    }
                }
            })
        };
        // Even if the first socket experiences a packet drop on Telecom while CERNET answers,
        // `preferred_wan = Some(218.75.230.190)` MUST select `218.75.230.190` as `sniper_endpoint`!
        let t1 = spawn_mock_stun(srv_telecom, wan_telecom, true);
        let t2 = spawn_mock_stun(srv_cernet, wan_cernet, false);

        let (tx, mut rx) = mpsc::channel(4);
        let slots = Arc::new(Semaphore::new(SOCKETS_TOTAL));
        let cancel = CancellationToken::new();
        start(
            NodeId([9u8; 16]),
            42,
            vec![addr_telecom, addr_cernet],
            vec![wan_telecom],
            Some(wan_telecom),
            true,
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
                sockets,
                sniper_endpoint,
                stun_verified,
                ..
            } => {
                assert!(stun_verified);
                let sniper = sniper_endpoint.expect("Dual-WAN Cone must confirm sniper_endpoint");
                assert_eq!(
                    sniper.ip(),
                    wan_telecom,
                    "sniper_endpoint must be on commercial preferred_wan 218.75.230.190, never CERNET 202.197.226.187"
                );
                assert_eq!(
                    sockets[0].local_addr().unwrap().port(),
                    sniper.port(),
                    "sockets[0] must be the exact socket owning sniper_endpoint"
                );
            }
            _ => panic!("expected PunchReady"),
        }
        cancel.cancel();
        t1.abort();
        t2.abort();
    }

    #[test]
    fn dual_symmetric_socket_indexing_covers_all_blades_and_sockets_without_modulo_lock() {
        // 4-blade CGNAT x 256 local sockets previously suffered `gcd(4, 256) == 4` modulo lock
        // where each local socket could only probe 1 of the 4 blades. Verify uniform coverage!
        let ip_count = 4usize;
        let sock_count = 256usize;
        let mut seen_per_blade = vec![std::collections::HashSet::new(); ip_count];
        for cursor in 0..((sock_count * ip_count) as u32) {
            let blade_idx = (cursor as usize) % ip_count;
            let port_step = cursor / (ip_count as u32);
            let sock_idx = dual_symmetric_socket_index(port_step, blade_idx, sock_count, false);
            seen_per_blade[blade_idx].insert(sock_idx);
        }
        for (blade_idx, socks) in seen_per_blade.iter().enumerate() {
            assert_eq!(
                socks.len(),
                sock_count,
                "blade {blade_idx} must be probed by all {sock_count} sockets"
            );
        }

        // Verify ADM mode (`local_adm = true`) uses `socket 0` on even `port_step`s across ALL 4 blades.
        let mut adm_sock0_blades = std::collections::HashSet::new();
        for cursor in 0..16u32 {
            let blade_idx = (cursor as usize) % ip_count;
            let port_step = cursor / (ip_count as u32);
            if dual_symmetric_socket_index(port_step, blade_idx, sock_count, true) == 0 {
                adm_sock0_blades.insert(blade_idx);
            }
        }
        assert_eq!(adm_sock0_blades.len(), ip_count);
    }

    #[test]
    fn pba64_stratified_feistel_hits_all_1008_blocks_in_pass_0_and_antipodal_half_in_pass_1() {
        for &seed in &[0x1234_5678u32, 0xDEAD_BEEF, 0x9E37_79B9, 42] {
            let mut pass0_blocks = std::collections::HashSet::with_capacity(1008);
            let mut pass0_port_by_blk = [0u16; 1008];
            for step in 0..u32::from(PBA64_BLOCK_COUNT) {
                let p = feistel_port(step, seed);
                assert!(p >= EPHEMERAL_BASE);
                let blk = ((p - EPHEMERAL_BASE) / 64) as usize;
                assert!(pass0_blocks.insert(blk), "duplicate PBA-64 block in Pass 0");
                pass0_port_by_blk[blk] = p;
            }
            assert_eq!(
                pass0_blocks.len(),
                usize::from(PBA64_BLOCK_COUNT),
                "Pass 0 (1,008 probes/blade) must visit 100% of all 1,008 RFC 6888 64-port blocks"
            );
            // Pass 1 (`1008..2016`) must visit all 1,008 blocks again at exact half-block XOR distance 32.
            for step in u32::from(PBA64_BLOCK_COUNT)..(2 * u32::from(PBA64_BLOCK_COUNT)) {
                let p1 = feistel_port(step, seed);
                let blk = ((p1 - EPHEMERAL_BASE) / 64) as usize;
                let p0 = pass0_port_by_blk[blk];
                assert_eq!(
                    ((p0 - EPHEMERAL_BASE) & 63) ^ ((p1 - EPHEMERAL_BASE) & 63),
                    32,
                    "Pass 1 must bisect every 64-port block at antipodal offset ^ 32"
                );
            }
        }
    }

    #[tokio::test]
    async fn sample_post_warmup_blades_waits_for_240ms_overseas_blades_and_keeps_dual_npu_cores() {
        // Reproduces `Dots2Dots-debug-1796828764.json`:
        // - `.93` and `.29` reply in 30ms (domestic)
        // - `.157` and `.221` reply in 230ms (overseas STUN servers)
        // - Each blade allocates from TWO disjoint NPU-core PBA-64 pools (`< 32768` and `>= 32768`)!
        let mut servers = Vec::new();
        let mut tasks = Vec::new();
        let blade_configs: [(&str, u64, [u16; 2]); 4] = [
            ("116.162.236.93", 25, [10012, 62559]),
            ("116.162.236.29", 30, [12833, 63623]),
            ("116.162.236.157", 230, [17458, 40246]),
            ("116.162.236.221", 240, [30469, 50844]),
        ];
        for (blade_ip_str, delay_ms, core_ports) in blade_configs {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            servers.push(sock.local_addr().unwrap());
            let blade_ip: IpAddr = blade_ip_str.parse().unwrap();
            tasks.push(tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let mut n_req = 0usize;
                while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                    if let Some(txid) = stun::transaction(&buf[..n]) {
                        let port = core_ports[n_req % 2];
                        n_req += 1;
                        let resp = stun::binding_response(&txid, SocketAddr::new(blade_ip, port));
                        let sock_cl = std::sync::Arc::new(
                            tokio::net::UdpSocket::bind("127.0.0.1:0").await,
                        );
                        let _ = sock_cl;
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                        let _ = sock.send_to(&resp, src).await;
                    }
                }
            }));
        }
        let (tx, mut rx) = mpsc::channel(4);
        let cancel = CancellationToken::new();
        sample_post_warmup_blades(
            NodeId([7u8; 16]),
            99,
            servers,
            4,
            Some(Ipv4Addr::LOCALHOST),
            tx,
            cancel.clone(),
        );
        let ev = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        match ev {
            NetworkEvent::PunchPostWarmup { candidates, .. } => {
                // Note: per-server handler sleeps sequentially so even at 230-240ms all 4 blades MUST be present!
                let ips: std::collections::HashSet<IpAddr> =
                    candidates.iter().map(SocketAddr::ip).collect();
                assert_eq!(
                    ips.len(),
                    4,
                    "all 4 CGNAT blades (including 240ms overseas STUN blades .157 and .221) must be sampled: got {candidates:?}"
                );
                // Domestic blades (.93 and .29) also finish multiple probes within the window and preserve BOTH NPU cores!
                let ports_93: Vec<u16> = candidates
                    .iter()
                    .filter(|a| a.ip() == "116.162.236.93".parse::<IpAddr>().unwrap())
                    .map(SocketAddr::port)
                    .collect();
                assert!(
                    ports_93.contains(&10012) && ports_93.contains(&62559),
                    "both <32768 and >=32768 NPU-core PBA-64 blocks on .93 must be preserved: got {ports_93:?}"
                );
            }
            _ => panic!("expected PunchPostWarmup"),
        }
        cancel.cancel();
        for t in tasks {
            t.abort();
        }
    }
}
