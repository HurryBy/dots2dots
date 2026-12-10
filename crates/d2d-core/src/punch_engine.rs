//! D2D/2 Unified Multi-Phase P2P Hole-Punching Engine.
//!
//! Shared identically across Windows, Android, and Linux. Driven by the Relay's
//! authoritative monotonic clock (`RelayClock`) so both peers execute each window
//! in deterministic, mutually exclusive time slices — eliminating relay jitter
//! races, premature probe storms, Dual-WAN 50/50 socket dilution, and campus NAT
//! conntrack/PPS blackholes.
use d2d_protocol::{
    control::NatProfile,
    frame::NodeId,
    punch_v2::{
        PunchCapability, PunchRole, PunchStrategy, PunchV2Msg, PunchWindow,
    },
    timesync::estimated_hops_from_ttl,
};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

pub const EPHEMERAL_MIN: u16 = 1024;
pub const SUBPOOL_JUMP_DELTA: i32 = 8192;
pub const BLADE_AFFINITY_TTL: Duration = Duration::from_secs(3600);
pub const RETRANSMIT_INTERVAL: Duration = Duration::from_millis(200);
pub const MAX_RETRANSMITS: u8 = 5;

/// Classifies a peer's NAT mapping difficulty from its `PunchCapability`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatTier {
    /// Direct, EIM / Cone, or UPnP/PCP mapped.
    Cone,
    /// Endpoint-dependent with predictable small stride (`1 <= |step| <= 128`) or PBA.
    EasySym,
    /// Random/APDM or high-drift multi-blade CGNAT without predictable single stride.
    HardSym,
}

pub fn classify_nat_tier(cap: &PunchCapability) -> NatTier {
    let m = cap.mapping.as_str();
    if matches!(
        m,
        "endpoint_independent" | "endpoint_independent_observed" | "quasi_cone" | "direct"
    ) {
        return NatTier::Cone;
    }
    if cap.step != 0 && cap.step.abs() <= 128 && cap.drift_per_sec <= 80 && cap.blades.len() <= 2 {
        return NatTier::EasySym;
    }
    if matches!(cap.port_mode.as_str(), "sequential" | "sequential_pba")
        && cap.step != 0
        && cap.step.abs() <= 64
        && cap.blades.len() <= 1
    {
        return NatTier::EasySym;
    }
    NatTier::HardSym
}

/// Computes a path-aware low-TTL for TCP/UDP local-NAT conntrack warm-up using
/// the relay's `observed_ttl`, falling back safely to 3 (or 4 for double NAT).
pub fn safe_warmup_ttl(observed_ttl: u8, double_nat: bool) -> u32 {
    if let Some(hops) = estimated_hops_from_ttl(observed_ttl) {
        // Keep the warm-up packet alive past local NATs (1..=3 hops) while expiring
        // well before reaching the remote peer's firewall/ISP.
        let target = if double_nat {
            4u8.min(hops.saturating_sub(2).max(2))
        } else {
            3u8.min(hops.saturating_sub(2).max(2))
        };
        return u32::from(target.clamp(2, 5));
    }
    if double_nat { 4 } else { 3 }
}

/// Adaptive Conntrack / PPS guardrail to prevent triggering campus/enterprise
/// firewall rate-limit blackholes (as seen in Log 2 at +43.91s).
#[derive(Clone, Debug)]
pub struct ConntrackGuard {
    scale_pct: u32,
    backoff_until: Option<Instant>,
    recent_timeouts: u32,
    last_decay: Instant,
}

impl Default for ConntrackGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ConntrackGuard {
    pub fn new() -> Self {
        Self {
            scale_pct: 100,
            backoff_until: None,
            recent_timeouts: 0,
            last_decay: Instant::now(),
        }
    }

    /// Notify the guard that a STUN or relay probe timed out.
    pub fn record_timeout(&mut self) {
        self.recent_timeouts = self.recent_timeouts.saturating_add(1);
        if self.recent_timeouts >= 2 {
            self.scale_pct = (self.scale_pct / 2).max(30);
            self.backoff_until = Some(Instant::now() + Duration::from_secs(6));
            self.recent_timeouts = 0;
        }
    }

    /// Notify the guard that a STUN or relay probe succeeded cleanly.
    pub fn record_success(&mut self) {
        if self.last_decay.elapsed() >= Duration::from_secs(5) {
            self.last_decay = Instant::now();
            self.recent_timeouts = self.recent_timeouts.saturating_sub(1);
            if self.backoff_until.is_none_or(|t| Instant::now() >= t) {
                self.scale_pct = (self.scale_pct + 15).min(100);
            }
        }
    }

    /// Returns the effective PPS cap after applying conntrack protection.
    pub fn effective_pps(&self, base_pps: u32, turbo_mode: bool) -> u32 {
        let boosted = if turbo_mode {
            (base_pps.saturating_mul(135) / 100).min(600)
        } else {
            base_pps
        };
        let scaled = boosted.saturating_mul(self.scale_pct) / 100;
        scaled.max(80)
    }

    pub fn is_throttled(&self) -> bool {
        self.scale_pct < 100 || self.backoff_until.is_some_and(|t| Instant::now() < t)
    }
}

/// 1-hour CGNAT Blade Affinity Cache: remembers which public IP blade on a
/// multi-blade CGNAT peer successfully converged recently.
#[derive(Default, Debug)]
pub struct BladeAffinityCache {
    entries: HashMap<NodeId, (IpAddr, Instant)>,
}

impl BladeAffinityCache {
    pub fn record_hit(&mut self, peer: NodeId, ip: IpAddr) {
        self.entries.insert(peer, (ip, Instant::now()));
    }

    pub fn preferred_blade(&self, peer: &NodeId) -> Option<IpAddr> {
        self.entries.get(peer).and_then(|&(ip, at)| {
            if at.elapsed() <= BLADE_AFFINITY_TTL {
                Some(ip)
            } else {
                None
            }
        })
    }

    pub fn prune(&mut self) {
        self.entries.retain(|_, (_, at)| at.elapsed() <= BLADE_AFFINITY_TTL);
    }
}

/// Pending reliable control message awaiting peer ACK over the relay.
#[derive(Clone, Debug)]
pub struct PendingReliableMsg {
    pub seq: u32,
    pub payload: PunchV2Msg,
    pub next_retry: Instant,
    pub retries_left: u8,
}

#[derive(Default, Debug)]
pub struct ReliablePunchQueue {
    pending: Vec<PendingReliableMsg>,
    next_seq: u32,
}

impl ReliablePunchQueue {
    pub fn allocate_seq(&mut self) -> u32 {
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        self.next_seq
    }

    pub fn track(&mut self, seq: u32, payload: PunchV2Msg) {
        self.pending.retain(|p| p.seq != seq);
        self.pending.push(PendingReliableMsg {
            seq,
            payload,
            next_retry: Instant::now() + RETRANSMIT_INTERVAL,
            retries_left: MAX_RETRANSMITS,
        });
    }

    pub fn ack(&mut self, seq: u32) -> bool {
        let before = self.pending.len();
        self.pending.retain(|p| p.seq != seq);
        self.pending.len() != before
    }

    pub fn clear(&mut self) {
        self.pending.clear();
    }

    /// Collects any messages due for retransmission and advances their timers.
    pub fn due_retransmits(&mut self, now: Instant) -> Vec<PunchV2Msg> {
        let mut out = Vec::new();
        for item in &mut self.pending {
            if now >= item.next_retry && item.retries_left > 0 {
                out.push(item.payload.clone());
                item.retries_left -= 1;
                item.next_retry = now + RETRANSMIT_INTERVAL;
            }
        }
        self.pending.retain(|p| p.retries_left > 0);
        out
    }
}

/// Builds a deterministic, mutually-exclusive 7-phase `PunchScheduleProposal`
/// anchored to the authoritative Relay clock.
///
/// The coordinator (`local_id > remote_id`) invokes this once both capabilities
/// are known (or with defaults if the remote peer's capability hasn't arrived yet).
pub fn build_schedule(
    coordinator_cap: &PunchCapability,
    participant_cap: &PunchCapability,
    session_id: u64,
    seq: u32,
    seed: u64,
    relay_now_ms: u64,
    turbo_mode: bool,
) -> PunchV2Msg {
    let max_rtt = coordinator_cap
        .relay_rtt_ms
        .max(participant_cap.relay_rtt_ms)
        .max(20) as u64;
    let max_unc = coordinator_cap
        .clock_uncertainty_ms
        .max(participant_cap.clock_uncertainty_ms) as u64;
    // Anchor T0 far enough ahead to absorb relay RTT + clock uncertainty + ACK roundtrip.
    let lead_ms = (3 * max_rtt + 2 * max_unc + 250).clamp(500, 2500);
    let epoch_start_ms = relay_now_ms.saturating_add(lead_ms);

    let coord_tier = classify_nat_tier(coordinator_cap);
    let part_tier = classify_nat_tier(participant_cap);
    let any_turbo = turbo_mode || coordinator_cap.turbo_mode || participant_cap.turbo_mode;

    let mut windows = Vec::with_capacity(10);
    let mut cursor_ms: u64 = 0;
    let mut wid: u16 = 0;

    let mut push_window = |strategy: PunchStrategy,
                           coordinator_role: PunchRole,
                           participant_role: PunchRole,
                           duration_ms: u64,
                           warmup_ms: u64,
                           pps_cap: u32,
                           socket_budget: u16,
                           target_wan_index: u8,
                           repeat_per_port: u8| {
        windows.push(PunchWindow {
            window_id: wid,
            strategy,
            coordinator_role,
            participant_role,
            start_offset_ms: cursor_ms,
            duration_ms,
            warmup_ms,
            pps_cap,
            socket_budget,
            target_wan_index,
            repeat_per_port,
        });
        wid += 1;
        cursor_ms = cursor_ms.saturating_add(duration_ms);
    };

    // Phase 0: Direct Fast Path (LAN / IPv6 / UPnP / Same-CGN)
    push_window(
        PunchStrategy::DirectFast,
        PunchRole::DirectBoth,
        PunchRole::DirectBoth,
        1_200,
        0,
        120,
        4,
        0,
        2,
    );

    // Phase 1: Synchronized Cone<->Cone & EasySym<->Cone
    if coord_tier == NatTier::Cone || part_tier == NatTier::Cone {
        let (c_role, p_role) = match (coord_tier, part_tier) {
            (NatTier::Cone, NatTier::Cone) => (PunchRole::DirectBoth, PunchRole::DirectBoth),
            (NatTier::Cone, _) => (PunchRole::ConeSniper, PunchRole::SymmetricTarget),
            (_, NatTier::Cone) => (PunchRole::SymmetricTarget, PunchRole::ConeSniper),
            _ => unreachable!(),
        };
        push_window(
            PunchStrategy::ConeAndEasySym,
            c_role,
            p_role,
            3_500,
            600,
            if any_turbo { 320 } else { 240 },
            if coord_tier == NatTier::Cone && part_tier == NatTier::Cone {
                8
            } else {
                48
            },
            0,
            2,
        );
    }

    // Phase 2: Dedicated Dual-WAN 100%-Socket Bracket Sweep (solves Log 1 & Log 2)
    // Never splits sockets 50/50 across WANs! Window 2A dedicates 100% to WAN1,
    // and if the Cone/Dual-WAN peer has WAN2, Window 2B dedicates 100% to WAN2.
    if (coord_tier == NatTier::Cone && part_tier != NatTier::Cone)
        || (part_tier == NatTier::Cone && coord_tier != NatTier::Cone)
    {
        let (c_role, p_role, cone_wans) = if coord_tier == NatTier::Cone {
            (
                PunchRole::ConeSniper,
                PunchRole::SymmetricTarget,
                coordinator_cap.wan_ips.len().max(1),
            )
        } else {
            (
                PunchRole::SymmetricTarget,
                PunchRole::ConeSniper,
                participant_cap.wan_ips.len().max(1),
            )
        };
        let sock_budget = if any_turbo { 96 } else { 64 };
        let pps = if any_turbo { 380 } else { 280 };
        for wan_idx in 0..cone_wans.min(2) {
            push_window(
                PunchStrategy::DualWanBracket,
                c_role,
                p_role,
                8_000,
                1_200, // 800ms warmup + STUN_after + 400ms relay BracketReport safety margin
                pps,
                sock_budget,
                wan_idx as u8,
                2,
            );
        }
    }

    // Phase 3: EasySym<->EasySym & Hashed Multi-Sequence
    if coord_tier != NatTier::Cone && part_tier != NatTier::Cone {
        push_window(
            PunchStrategy::EasySymAndHashed,
            PunchRole::EasySymPeer,
            PunchRole::EasySymPeer,
            9_000,
            1_000,
            if any_turbo { 320 } else { 240 },
            48,
            0,
            2,
        );
    }

    // Phase 4: Synchronized HardSym<->HardSym Birthday Attack
    // Also runs as fallback for Dual-WAN PBR where WAN2 is actually Symmetric!
    push_window(
        PunchStrategy::HardSymBirthday,
        PunchRole::BirthdayPeer,
        PunchRole::BirthdayPeer,
        if any_turbo { 22_000 } else { 18_000 },
        1_200,
        if any_turbo { 420 } else { 300 },
        if any_turbo { 320 } else { 192 },
        0,
        1,
    );

    // Phase 5: Full Synchronized TCP Hole-Punching Suite
    let (tcp_c, tcp_p) = match (coord_tier, part_tier) {
        (NatTier::Cone, NatTier::Cone) => (PunchRole::TcpSimultaneous, PunchRole::TcpSimultaneous),
        (NatTier::Cone, _) => (PunchRole::TcpOpener, PunchRole::TcpDialer),
        (_, NatTier::Cone) => (PunchRole::TcpDialer, PunchRole::TcpOpener),
        _ => (PunchRole::TcpBirthday, PunchRole::TcpBirthday),
    };
    push_window(
        PunchStrategy::TcpSuite,
        tcp_c,
        tcp_p,
        14_000,
        600,
        120,
        if any_turbo { 96 } else { 64 },
        0,
        1,
    );

    // Phase 6: Long-Tail Sustained Multi-Strategy Background Sweep (conntrack-safe)
    let (lt_c, lt_p) = if coord_tier == NatTier::Cone && part_tier != NatTier::Cone {
        (PunchRole::LongTailSniper, PunchRole::LongTailTarget)
    } else if part_tier == NatTier::Cone && coord_tier != NatTier::Cone {
        (PunchRole::LongTailTarget, PunchRole::LongTailSniper)
    } else {
        (PunchRole::BirthdayPeer, PunchRole::BirthdayPeer)
    };
    push_window(
        PunchStrategy::LongTailSweep,
        lt_c,
        lt_p,
        60_000,
        1_200,
        if any_turbo { 240 } else { 150 },
        if any_turbo { 128 } else { 64 },
        0,
        2,
    );

    PunchV2Msg::ScheduleProposal {
        session_id,
        seq,
        seed,
        epoch_start_ms,
        windows,
    }
}

/// Builds a prioritized, quota-protected target list from a `BracketReport`
/// and optional `NatProfile`, explicitly handling:
/// - High-drift 4-blade CGNAT (e.g., Log 1: 103 ports/s; Log 2: step=4, drift=57/s)
/// - 1-hour Blade Affinity ordering (hot blade first)
/// - Subpool jump (`±8192`) detection when `|post - pre| > 4096`
/// - Independent quota for PBA blocks so `±32` guesses never starve them
/// - Multi-packet repetition (`repeat_per_port`) interleaved across passes for cellular loss
pub fn build_bracket_targets(
    pre_samples: &[SocketAddr],
    post_samples: &[SocketAddr],
    blades: &[IpAddr],
    pba_blocks: &[(u16, u16)],
    drift_per_sec: u16,
    elapsed_ms: u64,
    preferred_blade: Option<IpAddr>,
    profile: Option<&NatProfile>,
    max_unique: usize,
) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(max_unique.min(1024));
    let mut seen = HashSet::with_capacity(max_unique.min(1024));
    fn push(
        out: &mut Vec<SocketAddr>,
        seen: &mut HashSet<SocketAddr>,
        addr: SocketAddr,
        limit: usize,
    ) -> bool {
        if addr.port() >= EPHEMERAL_MIN && out.len() < limit && seen.insert(addr) {
            out.push(addr);
        }
        out.len() >= limit
    }

    // Order blades: preferred (affinity cache) first, then post_samples IPs, then declared blades.
    let mut ordered_blades: Vec<IpAddr> = Vec::new();
    if let Some(pb) = preferred_blade {
        ordered_blades.push(pb);
    }
    for s in post_samples.iter().chain(pre_samples.iter()) {
        if s.is_ipv4() && !ordered_blades.contains(&s.ip()) {
            ordered_blades.push(s.ip());
        }
    }
    for &b in blades {
        if b.is_ipv4() && !ordered_blades.contains(&b) {
            ordered_blades.push(b);
        }
    }
    if ordered_blades.is_empty() {
        return out;
    }

    // Drift margin scaled to elapsed time since warmup (capped to avoid explosion).
    let drift_margin = ((u64::from(drift_per_sec) * elapsed_ms.max(500)) / 1000)
        .clamp(12, 220) as i32;

    // 1. Direct observed post & pre endpoints first.
    for &ep in post_samples.iter().rev().chain(pre_samples.iter().rev()) {
        if push(&mut out, &mut seen, ep, max_unique) {
            return out;
        }
    }

    // 2. Per-blade strict bracket `[lo - 8 .. hi + drift_margin]` (60% budget).
    let bracket_quota = (max_unique * 60 / 100).max(64).min(max_unique);
    let mut subpool_jump_bases: Vec<(IpAddr, u16)> = Vec::new();
    for &ip in &ordered_blades {
        let mut ports: Vec<u16> = pre_samples
            .iter()
            .chain(post_samples.iter())
            .filter(|a| a.ip() == ip && a.port() >= EPHEMERAL_MIN)
            .map(|a| a.port())
            .collect();
        ports.sort_unstable();
        ports.dedup();
        if ports.is_empty() {
            continue;
        }
        // Detect subpool jumps (e.g., CGNAT switching 8192-port subpools).
        if ports.len() >= 2 {
            let span = i32::from(*ports.last().unwrap()) - i32::from(*ports.first().unwrap());
            if span > 4096 {
                subpool_jump_bases.push((ip, *ports.last().unwrap()));
            }
        }
        // Cluster ports within 320 of each other so distant stale samples don't create huge empty spans.
        let mut clusters: Vec<(u16, u16)> = Vec::new();
        for p in ports {
            if let Some(last) = clusters.last_mut() {
                if p.saturating_sub(last.1) <= 320 {
                    last.1 = p;
                    continue;
                }
            }
            clusters.push((p, p));
        }
        for (lo, hi) in clusters.into_iter().rev() {
            let start = (i32::from(lo) - 8).max(i32::from(EPHEMERAL_MIN));
            let end = (i32::from(hi) + drift_margin).min(65535);
            // Sweep outward from the midpoint/upper edge (most recent allocations) first.
            let anchor = i32::from(hi);
            for dist in 0..=(end - start) {
                let fwd = anchor + dist;
                if fwd <= end && push(&mut out, &mut seen, SocketAddr::new(ip, fwd as u16), bracket_quota) {
                    break;
                }
                if dist > 0 {
                    let bwd = anchor - dist;
                    if bwd >= start && push(&mut out, &mut seen, SocketAddr::new(ip, bwd as u16), bracket_quota) {
                        break;
                    }
                }
            }
            if out.len() >= bracket_quota {
                break;
            }
        }
        if out.len() >= bracket_quota {
            break;
        }
    }

    // 3. Dedicated PBA-block quota (25% budget — never starved by step/bracket guesses).
    let pba_quota = (out.len() + (max_unique * 25 / 100).max(32)).min(max_unique);
    let all_blocks: Vec<(u16, u16)> = pba_blocks
        .iter()
        .copied()
        .chain(
            profile
                .into_iter()
                .flat_map(|p| p.pba_blocks.iter().copied()),
        )
        .collect();
    for (lo, hi) in all_blocks.into_iter().take(4) {
        let lo = lo.max(EPHEMERAL_MIN);
        if hi < lo || hi.saturating_sub(lo) > 256 {
            continue;
        }
        for p in lo..=hi {
            for &ip in &ordered_blades {
                if push(&mut out, &mut seen, SocketAddr::new(ip, p), pba_quota) {
                    break;
                }
            }
            if out.len() >= pba_quota {
                break;
            }
        }
        if out.len() >= pba_quota {
            break;
        }
    }

    // 4. Subpool jump (±8192) & sequential stride candidates for remaining budget.
    for (ip, base_port) in subpool_jump_bases {
        for sign in [1i32, -1i32] {
            let jumped = i32::from(base_port) + sign * SUBPOOL_JUMP_DELTA;
            for delta in -16..=32i32 {
                let p = jumped + delta;
                if (i32::from(EPHEMERAL_MIN)..=65535).contains(&p)
                    && push(&mut out, &mut seen, SocketAddr::new(ip, p as u16), max_unique)
                {
                    return out;
                }
            }
        }
    }

    // 5. Cross-blade mirror of post_samples (handles multi-blade CGNAT hashing peer IP to another blade).
    for &ep in post_samples.iter().rev() {
        for delta in 0..=48i32 {
            for sign in [1i32, -1i32] {
                if delta == 0 && sign < 0 {
                    continue;
                }
                let p = i32::from(ep.port()) + sign * delta;
                if (i32::from(EPHEMERAL_MIN)..=65535).contains(&p) {
                    for &ip in &ordered_blades {
                        if push(&mut out, &mut seen, SocketAddr::new(ip, p as u16), max_unique) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    out
}

/// FastP2P-inspired banded affine permutation over the 64,512 ephemeral ports
/// (`1024..=65535`) so Dual-Symmetric Birthday Attack covers distinct bands without
/// collisions across peers sharing `seed`.
pub fn banded_birthday_port(seed: u64, socket_index: usize, step: u32) -> u16 {
    // 64,512 = 1008 * 64. Pick an odd coprime multiplier derived from seed & socket_index.
    const N: u64 = 64_512;
    let mix = seed
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add((socket_index as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    // Ensure multiplier is coprime to 64512 = 2^10 * 3^2 * 7 (avoid multiples of 2, 3, 7).
    let mut stride = (mix % 4096) | 1;
    while stride % 3 == 0 || stride % 7 == 0 {
        stride += 2;
    }
    let start = (mix >> 16) % N;
    let offset = (start + (step as u64).wrapping_mul(stride)) % N;
    EPHEMERAL_MIN + offset as u16
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn schedule_dedicates_separate_windows_for_dual_wan_and_includes_fallback_phases() {
        let win_cap = PunchCapability {
            protocol_version: 2,
            has_ipv4: true,
            has_ipv6: false,
            wan_ips: vec![
                IpAddr::V4(Ipv4Addr::new(218, 75, 230, 180)),
                IpAddr::V4(Ipv4Addr::new(202, 197, 226, 95)),
            ],
            mapping: "endpoint_independent".into(),
            filtering: "port_restricted".into(),
            relay_rtt_ms: 45,
            clock_uncertainty_ms: 8,
            ..Default::default()
        };
        let android_cap = PunchCapability {
            protocol_version: 2,
            has_ipv4: true,
            has_ipv6: true,
            wan_ips: vec![IpAddr::V4(Ipv4Addr::new(116, 162, 94, 245))],
            mapping: "endpoint_dependent".into(),
            filtering: "address_and_port_restricted".into(),
            port_mode: "pba".into(),
            drift_per_sec: 103,
            blades: vec![
                IpAddr::V4(Ipv4Addr::new(116, 162, 94, 245)),
                IpAddr::V4(Ipv4Addr::new(116, 162, 94, 181)),
                IpAddr::V4(Ipv4Addr::new(116, 162, 94, 117)),
                IpAddr::V4(Ipv4Addr::new(116, 162, 94, 53)),
            ],
            relay_rtt_ms: 60,
            clock_uncertainty_ms: 12,
            ..Default::default()
        };

        let msg = build_schedule(&win_cap, &android_cap, 99, 1, 777, 10_000, false);
        let PunchV2Msg::ScheduleProposal {
            epoch_start_ms,
            windows,
            ..
        } = msg
        else {
            panic!("expected ScheduleProposal");
        };
        assert!(epoch_start_ms >= 10_500);
        let dual_wan_windows: Vec<_> = windows
            .iter()
            .filter(|w| w.strategy == PunchStrategy::DualWanBracket)
            .collect();
        assert_eq!(dual_wan_windows.len(), 2);
        assert_eq!(dual_wan_windows[0].target_wan_index, 0);
        assert_eq!(dual_wan_windows[1].target_wan_index, 1);
        assert!(windows.iter().any(|w| w.strategy == PunchStrategy::HardSymBirthday));
        assert!(windows.iter().any(|w| w.strategy == PunchStrategy::TcpSuite));
        assert!(windows.iter().any(|w| w.strategy == PunchStrategy::LongTailSweep));
        // Windows must be strictly sequential and non-overlapping.
        for pair in windows.windows(2) {
            assert_eq!(
                pair[0].start_offset_ms + pair[0].duration_ms,
                pair[1].start_offset_ms
            );
        }
    }

    #[test]
    fn bracket_targets_cover_high_drift_4_blade_and_pba_quota() {
        let blades = vec![
            IpAddr::V4(Ipv4Addr::new(116, 162, 94, 245)),
            IpAddr::V4(Ipv4Addr::new(116, 162, 94, 181)),
            IpAddr::V4(Ipv4Addr::new(116, 162, 94, 117)),
            IpAddr::V4(Ipv4Addr::new(116, 162, 94, 53)),
        ];
        let pre = vec![SocketAddr::new(blades[0], 30000)];
        let post = vec![SocketAddr::new(blades[0], 30080)];
        let pba = vec![(41000, 41063)];
        let targets = build_bracket_targets(
            &pre,
            &post,
            &blades,
            &pba,
            103,
            1000,
            Some(blades[1]),
            None,
            512,
        );
        // Must cover high-drift port 30080 + 90 = 30170 on blade 0.
        assert!(targets.contains(&SocketAddr::new(blades[0], 30170)));
        // Must also include PBA block port 41010 (not starved by bracket!).
        assert!(targets.contains(&SocketAddr::new(blades[1], 41010)));
    }

    #[test]
    fn conntrack_guard_throttles_on_stun_timeouts() {
        let mut guard = ConntrackGuard::new();
        assert_eq!(guard.effective_pps(300, false), 300);
        guard.record_timeout();
        guard.record_timeout();
        assert!(guard.is_throttled());
        assert_eq!(guard.effective_pps(300, false), 150);
    }

    #[test]
    fn banded_birthday_port_is_bijection() {
        let mut seen = HashSet::new();
        for step in 0..64_512u32 {
            let p = banded_birthday_port(0x1234_5678, 7, step);
            assert!(p >= EPHEMERAL_MIN);
            assert!(seen.insert(p));
        }
        assert_eq!(seen.len(), 64_512);
    }
}
