//! Bounded candidate planning; independent implementation, no upstream engine.
use d2d_protocol::control::NatProfile;
use std::net::{IpAddr, SocketAddr};

pub const DISCOVERY_SECONDS: u64 = 20;
pub const KEEPALIVE_SECONDS: u64 = 10;
pub const STUN_SERVERS: &[&str] = &[
    "stun.miwifi.com:3478",
    "stun.chat.bilibili.com:3478",
    "stun.hitv.com:3478",
    "stun.qq.com:3478",
    "stun.cloudflare.com:3478",
    "stun.syncthing.net:3478",
    "stun.nextcloud.com:3478",
    "stun.l.google.com:19302",
    "stun.sonetel.com:3478",
];
pub const TCP_STUN_SERVERS: &[&str] = &[
    "stun.cloudflare.com:3478",
    "stun.syncthing.net:3478",
    "stun.nextcloud.com:3478",
    "stun.sipnet.net:3478",
    "stun.sonetel.com:3478",
    "fwa.lifesizecloud.com:3478",
];

pub fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let a = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && a[0] != 0
                && a[0] < 224
                && !(a[0] == 100 && (64..=127).contains(&a[1]))
                && !(a[0] == 198 && (a[1] == 18 || a[1] == 19))
        }
        IpAddr::V6(ip) => (ip.segments()[0] & 0xe000) == 0x2000,
    }
}

/// Interleave public and LAN endpoints so adding interfaces cannot hide a
/// public candidate beyond a fixed prefix. Every advertised candidate gets a
/// turn, including the reverse TCP direction.
pub fn ordered_candidates(endpoints: &[SocketAddr], has_global_v6: bool) -> Vec<SocketAddr> {
    let mut public = Vec::new();
    let mut local = Vec::new();
    for &a in endpoints {
        if a.is_ipv6() && public_ip(a.ip()) && !has_global_v6 {
            continue;
        }
        let list = if public_ip(a.ip()) {
            &mut public
        } else {
            &mut local
        };
        if !list.contains(&a) {
            list.push(a);
        }
    }
    let mut result = Vec::new();
    for i in 0..public.len().max(local.len()) {
        if let Some(a) = public.get(i) {
            result.push(*a);
        }
        if let Some(a) = local.get(i) {
            result.push(*a);
        }
    }
    result
}

/// Predict only a small window on the authenticated peer's observed IP. The
/// peer's mappings determine the window, never this host's own NAT behavior.
/// There is deliberately no blind full-port or multi-host scan.
pub fn adjacent_candidates(endpoints: &[SocketAddr]) -> Vec<SocketAddr> {
    let observed: Vec<_> = endpoints
        .iter()
        .copied()
        .filter(|a| a.is_ipv4() && public_ip(a.ip()))
        .collect();
    let mut output = Vec::new();
    for base in observed.iter().rev().take(2) {
        let varying = observed
            .iter()
            .any(|a| a.ip() == base.ip() && a.port() != base.port());
        let span = if varying { 32 } else { 8 };
        for delta in 1..=span {
            for direction in [1, -1] {
                let port = i32::from(base.port()) + delta * direction;
                if !(1024..=65535).contains(&port) {
                    continue;
                }
                let candidate = SocketAddr::new(base.ip(), port as u16);
                if !endpoints.contains(&candidate) && !output.contains(&candidate) {
                    output.push(candidate);
                }
                if output.len() == 64 {
                    return output;
                }
            }
        }
    }
    output
}

/// Predicts high-probability ports on the authenticated peer's advertised IPs
/// using its exchanged `NatProfile` (port stride, drift velocity, UPnP lease,
/// and CGNAT PBA port blocks) before falling back to symmetric ±window expansion.
pub fn profiled_candidates(
    endpoints: &[SocketAddr],
    profile: Option<&NatProfile>,
) -> Vec<SocketAddr> {
    let observed: Vec<_> = endpoints
        .iter()
        .copied()
        .filter(|a| a.is_ipv4() && public_ip(a.ip()))
        .collect();
    if observed.is_empty() {
        return Vec::new();
    }
    let allowed_ips: Vec<IpAddr> = {
        let mut ips = Vec::new();
        for a in &observed {
            if !ips.contains(&a.ip()) {
                ips.push(a.ip());
            }
        }
        ips
    };
    let mut output = Vec::new();
    let mut push = |cand: SocketAddr| -> bool {
        if cand.port() >= 1024
            && allowed_ips.contains(&cand.ip())
            && !endpoints.contains(&cand)
            && !output.contains(&cand)
            && output.len() < 96
        {
            output.push(cand);
        }
        output.len() >= 96
    };

    if let Some(prof) = profile {
        if let Some(upnp) = prof.upnp_udp {
            push(upnp);
        }
        if prof.local_udp_port >= 1024 {
            for &ip in allowed_ips.iter().take(2) {
                push(SocketAddr::new(ip, prof.local_udp_port));
            }
        }
        for &sp in prof.split_eim_ports.iter().take(4) {
            for &ip in allowed_ips.iter().take(2) {
                push(SocketAddr::new(ip, sp));
            }
        }
        let step = i32::from(prof.step);
        if step != 0 && step.abs() <= 128 {
            let mut bases: Vec<SocketAddr> = observed.iter().rev().take(3).copied().collect();
            for &q_port in prof.seq_queues.iter().take(4) {
                if q_port >= 1024 {
                    for &ip in allowed_ips.iter().take(2) {
                        let qa = SocketAddr::new(ip, q_port);
                        if !bases.contains(&qa) {
                            bases.push(qa);
                        }
                    }
                }
            }
            for base in bases {
                let drift = i32::from(prof.drift_per_sec.min(64));
                for k in 1..=20 {
                    let forward = i32::from(base.port()) + k * step + drift;
                    if (1024..=65535).contains(&forward) {
                        push(SocketAddr::new(base.ip(), forward as u16));
                    }
                    let nodrift = i32::from(base.port()) + k * step;
                    if (1024..=65535).contains(&nodrift) {
                        push(SocketAddr::new(base.ip(), nodrift as u16));
                    }
                }
                for k in 1..=4 {
                    let backward = i32::from(base.port()) - k * step;
                    if (1024..=65535).contains(&backward) {
                        push(SocketAddr::new(base.ip(), backward as u16));
                    }
                }
            }
        }
        for &tip in prof.pba_tips.iter().take(4) {
            if tip >= 1024 {
                for &ip in allowed_ips.iter().take(2) {
                    for delta in 1..=16u16 {
                        push(SocketAddr::new(ip, tip.saturating_add(delta)));
                    }
                }
            }
        }
        for &(lo, hi) in prof.pba_blocks.iter().take(2) {
            if lo >= 1024 && hi >= lo {
                for &ip in allowed_ips.iter().take(2) {
                    let mid = lo.saturating_add((hi - lo) / 2);
                    for p in [lo, lo.saturating_add(1), mid, hi] {
                        push(SocketAddr::new(ip, p));
                    }
                }
            }
        }
    }

    for cand in adjacent_candidates(endpoints) {
        if push(cand) {
            break;
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_candidates_are_not_starved_by_lan_interfaces() {
        let candidates: Vec<SocketAddr> = [
            "10.1.0.1:7",
            "10.2.0.1:7",
            "10.3.0.1:7",
            "10.4.0.1:7",
            "203.0.113.2:55",
            "[2001:db8::1]:55",
        ]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
        let ordered = ordered_candidates(&candidates, true);
        assert_eq!(ordered[0], candidates[4]);
        assert_eq!(ordered.len(), candidates.len());
        let mobile = [candidates[5], candidates[0], candidates[1], candidates[4]];
        assert_eq!(ordered_candidates(&mobile, false), [candidates[4], candidates[0], candidates[1]]);
        assert!(!public_ip("198.18.0.1".parse().unwrap()));
        assert!(!public_ip("100.64.0.1".parse().unwrap()));
    }
    #[test]
    fn peer_mapping_window_is_bounded_and_covers_both_directions() {
        let endpoints = vec![
            "203.0.113.4:40000".parse().unwrap(),
            "203.0.113.4:40010".parse().unwrap(),
        ];
        let plan = adjacent_candidates(&endpoints);
        assert!(plan.contains(&"203.0.113.4:40030".parse().unwrap()));
        assert!(plan.contains(&"203.0.113.4:39990".parse().unwrap()));
        assert!(plan.len() <= 64);
        assert!(plan.iter().all(|a| a.ip() == endpoints[0].ip()));
        assert!(adjacent_candidates(&["192.168.1.1:80".parse().unwrap()]).is_empty());
    }
}
