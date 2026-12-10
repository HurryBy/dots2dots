//! Multi-provider RFC 5780 NAT behavioral & port-allocation profiler.
//! Produces both an honest human-readable `NatReport` and a compact `NatProfile`
//! (quasi-cone majority vote, ADM vs APDM, EIF/ADF/APDF filtering, sequential
//! stride, background port velocity, CGNAT PBA blocks, and multi-blade IPs).
use crate::{
    discovery::{STUN_SERVERS, public_ip},
    net_env,
};
use d2d_protocol::{control::NatProfile, stun};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NatReport {
    pub kind: String,
    pub label: String,
    pub detail: String,
    pub mapping: String,
    pub filtering: String,
    pub samples: usize,
    #[serde(default)]
    pub profile: NatProfile,
}
impl Default for NatReport {
    fn default() -> Self {
        Self {
            kind: "unknown".into(),
            label: "未知 / STUN 未响应".into(),
            detail: "未取得足够的公网 UDP 观测；不能据此判定 UDP 完全不可用。".into(),
            mapping: "unknown".into(),
            filtering: "unknown".into(),
            samples: 0,
            profile: NatProfile::default(),
        }
    }
}

/// Detailed port-allocation inference result covering single/multi-queue sequential
/// strides, Split-EIM static pools, power-of-2 / decimal-aligned / tight unaligned
/// CGNAT PBA subscriber blocks, and active allocation tips.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllocationAnalysis {
    pub port_mode: String,
    pub step: i16,
    pub drift_per_sec: u16,
    pub pba_blocks: Vec<(u16, u16)>,
    pub pba_tips: Vec<u16>,
    pub seq_queues: Vec<u16>,
    pub split_eim_ports: Vec<u16>,
}

fn detect_pba_blocks(ports: &[u16]) -> (Vec<(u16, u16)>, Vec<u16>) {
    let valid: Vec<u16> = ports.iter().copied().filter(|&p| p >= 1024).collect();
    if valid.len() < 3 {
        return (Vec::new(), Vec::new());
    }
    let mut pba_blocks = Vec::new();
    for &block_size in &[64u16, 128, 256, 512, 1024] {
        // Evaluate binary power-of-2 (`0`), RFC/ISP `1000`-aligned, and carrier `10000`-aligned
        // PBA pools, choosing the alignment that covers the most samples with the fewest blocks
        // (so a single `10000`-aligned 64-port block beats splitting across two `0`-aligned blocks).
        let mut best_for_size: Option<((usize, usize), Vec<(u16, u16)>)> = None;
        for &origin in &[0u16, 1000, 10000] {
            if origin > 0 && block_size > 512 {
                continue;
            }
            let mut counts: HashMap<u16, usize> = HashMap::new();
            for &p in &valid {
                if p < origin {
                    continue;
                }
                let base = if origin == 0 {
                    p & !(block_size - 1)
                } else {
                    origin.saturating_add(((p - origin) / block_size) * block_size)
                };
                *counts.entry(base).or_default() += 1;
            }
            let clustered: Vec<u16> = counts
                .iter()
                .filter(|&(_, &c)| c >= 2)
                .map(|(&base, _)| base)
                .collect();
            let covered: usize = counts.values().copied().filter(|&c| c >= 2).sum();
            if !clustered.is_empty() && covered * 3 >= valid.len() * 2 && clustered.len() <= 2 {
                let mut bases = clustered;
                bases.sort_unstable();
                let mut candidate_blocks = Vec::new();
                for lo in bases {
                    let lo_clamped = lo.max(1024);
                    let hi = lo.saturating_add(block_size - 1);
                    if hi > lo_clamped {
                        candidate_blocks.push((lo_clamped, hi));
                    }
                }
                if !candidate_blocks.is_empty() {
                    let score = (covered, usize::MAX - candidate_blocks.len());
                    if best_for_size.as_ref().is_none_or(|(best_s, _)| score > *best_s) {
                        best_for_size = Some((score, candidate_blocks));
                    }
                }
            }
        }
        if let Some((_, blocks)) = best_for_size {
            pba_blocks = blocks;
            break;
        }
        // Fallback: tight unaligned subscriber block (e.g. arbitrary ISP `port-range 5000..` crossing a boundary).
        if block_size <= 512 {
            let min_p = *valid.iter().min().unwrap();
            let max_p = *valid.iter().max().unwrap();
            if max_p > min_p && (max_p - min_p) < block_size {
                let pad = (block_size - (max_p - min_p)) / 2;
                let lo = min_p.saturating_sub(pad.min(16)).max(1024);
                let hi = lo.saturating_add(block_size - 1);
                if hi > lo {
                    pba_blocks.push((lo, hi));
                    break;
                }
            }
        }
    }

    let mut tips = Vec::new();
    for &(lo, hi) in &pba_blocks {
        if let Some(&last_in_block) = valid.iter().rev().find(|&&p| p >= lo && p <= hi) {
            if !tips.contains(&last_in_block) && tips.len() < 4 {
                tips.push(last_in_block);
            }
        }
        if let Some(&max_in_block) = valid.iter().filter(|&&p| p >= lo && p <= hi).max() {
            if !tips.contains(&max_in_block) && tips.len() < 4 {
                tips.push(max_in_block);
            }
        }
    }
    (pba_blocks, tips)
}

pub fn analyze_port_allocation(ports: &[u16], elapsed_ms: u64) -> AllocationAnalysis {
    if ports.len() < 3 {
        return AllocationAnalysis {
            port_mode: "unknown".into(),
            ..Default::default()
        };
    }
    let mut split_eim_ports = Vec::new();
    for &p in ports {
        if p >= 1024 && !split_eim_ports.contains(&p) {
            split_eim_ports.push(p);
        }
    }
    let is_split_eim =
        ports.len() >= 4 && (2..=3).contains(&split_eim_ports.len()) && split_eim_ports.len() < ports.len();
    if !is_split_eim {
        split_eim_ports.clear();
    }

    let mut deltas = Vec::with_capacity(ports.len() - 1);
    for pair in ports.windows(2) {
        deltas.push(i32::from(pair[1]) - i32::from(pair[0]));
    }
    let all_pos = deltas.iter().all(|&d| (1..=128).contains(&d));
    let all_neg = deltas.iter().all(|&d| (-128..=-1).contains(&d));
    let mut step = 0i16;
    let mut sequential = false;
    let mut multi_queue = false;
    let mut seq_queues = Vec::new();
    if all_pos || all_neg {
        let mut sorted = deltas.clone();
        sorted.sort_unstable();
        let med = sorted[sorted.len() / 2];
        let tol = (med.abs() / 4).max(4);
        if sorted.iter().all(|&d| (d - med).abs() <= tol) {
            step = med as i16;
            sequential = true;
            if let Some(&last) = ports.last().filter(|&&p| p >= 1024) {
                seq_queues.push(last);
            }
        }
    }

    // Rescue <=4 destination-hashed sequential CGNAT queues (where raw deltas jump across subpools).
    if !sequential && !is_split_eim && ports.len() >= 4 {
        let mut queues: Vec<Vec<u16>> = Vec::new();
        let mut fits_four = true;
        for &p in ports {
            if p < 1024 {
                continue;
            }
            let best_q = queues
                .iter()
                .enumerate()
                .filter_map(|(idx, q)| {
                    let last = *q.last()?;
                    let diff = (i32::from(p) - i32::from(last)).abs();
                    (1..=96).contains(&diff).then_some((idx, diff))
                })
                .min_by_key(|&(_, diff)| diff)
                .map(|(idx, _)| idx);
            if let Some(idx) = best_q {
                queues[idx].push(p);
            } else if queues.len() < 4 {
                queues.push(vec![p]);
            } else {
                fits_four = false;
                break;
            }
        }
        if fits_four && queues.len() >= 2 {
            let mut intra_deltas = Vec::new();
            let mut active_members = 0usize;
            for q in &queues {
                if q.len() >= 2 {
                    active_members += q.len();
                    for pair in q.windows(2) {
                        intra_deltas.push(i32::from(pair[1]) - i32::from(pair[0]));
                    }
                }
            }
            let q_pos = !intra_deltas.is_empty() && intra_deltas.iter().all(|&d| (1..=64).contains(&d));
            let q_neg = !intra_deltas.is_empty() && intra_deltas.iter().all(|&d| (-64..=-1).contains(&d));
            if (q_pos || q_neg) && active_members >= 3 {
                intra_deltas.sort_unstable();
                let med = intra_deltas[intra_deltas.len() / 2];
                if intra_deltas.iter().all(|&d| (d - med).abs() <= 4) {
                    step = med as i16;
                    sequential = true;
                    multi_queue = true;
                    for q in &queues {
                        if let Some(&anchor) = q.last() {
                            if !seq_queues.contains(&anchor) && seq_queues.len() < 4 {
                                seq_queues.push(anchor);
                            }
                        }
                    }
                }
            }
        }
    }

    let (pba_blocks, pba_tips) = detect_pba_blocks(ports);

    let span = if multi_queue {
        i32::from(step.unsigned_abs()) * (ports.len() as i32)
    } else {
        (i32::from(*ports.last().unwrap()) - i32::from(ports[0]))
            .abs()
    } as u64;
    let drift_per_sec = if elapsed_ms >= 50 {
        ((span * 1000) / elapsed_ms).min(2000) as u16
    } else {
        0
    };

    let mode = if is_split_eim {
        "split_eim"
    } else {
        match (sequential, multi_queue, !pba_blocks.is_empty()) {
            (true, true, true) => "multiseq_pba",
            (true, true, false) => "multiseq",
            (true, false, true) => "sequential_pba",
            (true, false, false) => "sequential",
            (false, _, true) => "pba",
            (false, _, false) => "random",
        }
    };

    AllocationAnalysis {
        port_mode: mode.into(),
        step,
        drift_per_sec,
        pba_blocks,
        pba_tips,
        seq_queues,
        split_eim_ports,
    }
}

/// Infers `(port_mode, step, drift_per_sec, pba_blocks)` from consecutive
/// local-socket STUN observations on the same server.
pub fn infer_port_allocation(
    ports: &[u16],
    elapsed_ms: u64,
) -> (String, i16, u16, Vec<(u16, u16)>) {
    let a = analyze_port_allocation(ports, elapsed_ms);
    (a.port_mode, a.step, a.drift_per_sec, a.pba_blocks)
}

pub fn from_observations(samples: &[(SocketAddr, SocketAddr)], local_port: u16) -> NatReport {
    let v4: Vec<_> = samples
        .iter()
        .filter(|(s, a)| s.is_ipv4() && a.is_ipv4())
        .collect();
    let servers: HashSet<_> = v4.iter().map(|(s, _)| s.ip()).collect();
    let endpoints: HashSet<_> = v4.iter().map(|(_, a)| *a).collect();
    let mut blades = Vec::new();
    let mut latest_ports = Vec::new();
    for &&(_, addr) in &v4 {
        if !blades.contains(&addr.ip()) && blades.len() < 8 {
            blades.push(addr.ip());
        }
        if !latest_ports.contains(&addr.port()) && latest_ports.len() < 12 {
            latest_ports.push(addr.port());
        }
    }
    let mut report = NatReport {
        samples: v4.len(),
        ..Default::default()
    };
    if servers.len() >= 4 && (2..=3).contains(&latest_ports.len()) {
        report.profile.split_eim_ports = latest_ports.clone();
    }
    report.profile.blades = blades;
    report.profile.latest_ports = latest_ports;

    // Check Quasi-Cone majority vote (>= 3 distinct STUN servers, >= 2/3 agree on exact endpoint).
    let mut endpoint_servers: HashMap<SocketAddr, HashSet<IpAddr>> = HashMap::new();
    let mut endpoint_counts: HashMap<SocketAddr, usize> = HashMap::new();
    for &&(srv, ep) in &v4 {
        endpoint_servers.entry(ep).or_default().insert(srv.ip());
        *endpoint_counts.entry(ep).or_default() += 1;
    }
    let majority_cone = if servers.len() >= 3 && endpoints.len() > 1 {
        endpoint_counts
            .iter()
            .max_by_key(|&(_, c)| *c)
            .filter(|&(ep, &count)| {
                count * 3 >= v4.len() * 2
                    && endpoint_servers.get(ep).is_some_and(|s| s.len() >= 2)
            })
            .map(|(&ep, _)| ep)
    } else {
        None
    };

    if let Some(_dominant) = majority_cone {
        report.kind = "quasi_cone".into();
        report.label = "准锥形 NAT（多数服务器映射一致）".into();
        report.mapping = "quasi_cone".into();
        report.detail =
            "多数独立 STUN 服务器观察到同一公网映射，个别节点因多出口或网关策略存在偏差。".into();
    } else if endpoints.len() > 1 && servers.len() > 1 {
        report.kind = "symmetric".into();
        report.label = "对称 NAT（目标相关映射）".into();
        report.mapping = "destination_dependent".into();
        report.detail =
            "同一 UDP 套接字访问不同服务器时公网映射不同；映射类型已观察，过滤行为需另测。".into();
    } else if !endpoints.is_empty() {
        let address = *endpoints.iter().next().unwrap();
        let is_local = if_addrs::get_if_addrs()
            .unwrap_or_default()
            .iter()
            .any(|i| i.ip() == address.ip());
        if is_local && address.port() == local_port && public_ip(address.ip()) {
            report.kind = "public".into();
            report.label = "公网直出（防火墙另测）".into();
            report.mapping = "direct".into();
            report.detail = "STUN 地址与本机地址/端口一致；不代表入站防火墙开放。".into();
        } else if servers.len() > 1 {
            report.kind = "cone_unknown".into();
            report.label = "锥形映射 / 过滤待确认".into();
            report.mapping = "endpoint_independent_observed".into();
            report.detail = "多个服务器观察到相同映射；未确认全锥、受限锥或端口受限锥。".into();
        } else {
            report.kind = "mapping_observed".into();
            report.label = "已发现映射 / 类型待确认".into();
            report.detail = "只有一个有效服务器样本，不能完整分类 NAT。".into();
        }
    }
    report.profile.mapping = report.mapping.clone();
    report
}

pub(crate) async fn binding(
    socket: &UdpSocket,
    server: SocketAddr,
    expected: SocketAddr,
    change: Option<(bool, bool)>,
) -> Option<(SocketAddr, Vec<u8>)> {
    let (id, request) = change
        .map(|(ip, port)| stun::change_request(ip, port))
        .unwrap_or_else(stun::binding_request);
    let mut buffer = [0u8; 2048];
    for wait in [250, 450] {
        socket.send_to(&request, server).await.ok()?;
        let receive = async {
            loop {
                let (n, source) = match socket.recv_from(&mut buffer).await {
                    Ok(value) => value,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => return None,
                };
                if source != expected {
                    continue;
                }
                if let Ok(mapped) = stun::parse_response(&buffer[..n], &id) {
                    return Some((mapped, buffer[..n].to_vec()));
                }
            }
        };
        if let Ok(Some(result)) = tokio::time::timeout(Duration::from_millis(wait), receive).await {
            return Some(result);
        }
    }
    None
}

pub async fn detect() -> NatReport {
    detect_with_physical(None).await
}

pub async fn detect_with_physical(physical_ip: Option<Ipv4Addr>) -> NatReport {
    tokio::time::timeout(Duration::from_secs(16), detect_inner(physical_ip))
        .await
        .unwrap_or_default()
}

async fn detect_inner(physical_ip: Option<Ipv4Addr>) -> NatReport {
    let physical_ip = physical_ip.or_else(net_env::default_physical_v4);
    let Ok(socket) = net_env::bind_udp_v4_on(physical_ip) else {
        return NatReport::default();
    };
    let mut samples = Vec::new();
    let mut filtering = "unknown";
    let mut mapping = None;
    let mut behavior_tested = false;
    let mut responsive_server: Option<SocketAddr> = None;

    for host in STUN_SERVERS.iter().take(6) {
        let addresses = net_env::resolve_clean(host, physical_ip).await;
        let Some(server) = addresses
            .into_iter()
            .find(|a| a.is_ipv4() && public_ip(a.ip()))
        else {
            continue;
        };
        if samples.iter().any(|(s, _): &(SocketAddr, SocketAddr)| s.ip() == server.ip()) {
            continue;
        }
        let Some((first, response)) = binding(&socket, server, server, None).await else {
            continue;
        };
        if responsive_server.is_none() {
            responsive_server = Some(server);
        }
        samples.push((server, first));
        if !behavior_tested {
            if let Some(other) = stun::other_address(&response).filter(|a| {
                a.port() > 0
                    && public_ip(a.ip())
                    && a.ip() != server.ip()
                    && a.port() != server.port()
            }) {
                behavior_tested = true;
                // Run filtering before sending anything to the alternate host.
                if binding(&socket, server, other, Some((true, true)))
                    .await
                    .is_some()
                {
                    filtering = "endpoint_independent";
                } else {
                    let port_only = SocketAddr::new(server.ip(), other.port());
                    if binding(&socket, server, port_only, Some((false, true)))
                        .await
                        .is_some()
                    {
                        filtering = "address_dependent";
                    } else if binding(&socket, server, server, None).await.is_some() {
                        filtering = "address_port_dependent_inferred";
                    }
                }
                // Check same-IP alternate-port first so ADM vs APDM is cleanly distinguished.
                let same_ip_alt_port = SocketAddr::new(server.ip(), other.port());
                let alt_ip = SocketAddr::new(other.ip(), server.port());
                if let Some((second, _)) = binding(&socket, alt_ip, alt_ip, None).await {
                    samples.push((alt_ip, second));
                    if second == first {
                        mapping = Some("endpoint_independent");
                    } else if let Some((third, _)) = binding(&socket, other, other, None).await {
                        samples.push((other, third));
                        mapping = Some(if second == third {
                            "address_dependent"
                        } else {
                            "address_port_dependent"
                        });
                    } else if let Some((same_ip_ep, _)) =
                        binding(&socket, same_ip_alt_port, same_ip_alt_port, None).await
                    {
                        mapping = Some(if same_ip_ep == first {
                            "address_dependent"
                        } else {
                            "address_port_dependent"
                        });
                    }
                }
            }
        }
        if samples.len() >= 4 && behavior_tested {
            break;
        }
        if samples.len() >= 5 {
            break;
        }
    }

    let mut report =
        from_observations(&samples, socket.local_addr().map(|a| a.port()).unwrap_or(0));
    if let Some(m) = mapping {
        // Keep quasi_cone when >=3 distinct servers voted 2/3+ identical and no strict APDM was proven.
        if !(report.kind == "quasi_cone" && m == "endpoint_independent") {
            report.mapping = m.into();
            report.profile.mapping = m.into();
        }
    }
    report.filtering = filtering.into();
    report.profile.filtering = filtering.into();

    // Sample consecutive local sockets on the fastest responsive server to profile stride, PBA & blades.
    if let Some(probe_srv) = responsive_server {
        let started = Instant::now();
        let mut seq_ports = Vec::with_capacity(6);
        for _ in 0..6 {
            let Ok(aux) = net_env::bind_udp_v4_on(physical_ip) else {
                break;
            };
            if let Some((mapped, _)) = binding(&aux, probe_srv, probe_srv, None).await {
                if public_ip(mapped.ip()) {
                    if !report.profile.blades.contains(&mapped.ip())
                        && report.profile.blades.len() < 8
                    {
                        report.profile.blades.push(mapped.ip());
                    }
                    seq_ports.push(mapped.port());
                }
            }
        }
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let mut alloc = analyze_port_allocation(&seq_ports, elapsed_ms);
        if alloc.port_mode == "random" && samples.len() >= 4 {
            let sample_ports: Vec<u16> = samples.iter().map(|(_, ep)| ep.port()).collect();
            let alt = analyze_port_allocation(&sample_ports, elapsed_ms.max(200));
            if alt.port_mode != "random" && alt.port_mode != "unknown" {
                alloc = alt;
            }
        }
        report.profile.port_mode = alloc.port_mode;
        report.profile.step = alloc.step;
        report.profile.drift_per_sec = alloc.drift_per_sec;
        report.profile.pba_blocks = alloc.pba_blocks;
        report.profile.pba_tips = alloc.pba_tips;
        report.profile.seq_queues = alloc.seq_queues;
        if !alloc.split_eim_ports.is_empty() {
            report.profile.split_eim_ports = alloc.split_eim_ports;
        }
        for p in seq_ports {
            if !report.profile.latest_ports.contains(&p) && report.profile.latest_ports.len() < 16 {
                report.profile.latest_ports.push(p);
            }
        }
    }

    if report.kind == "cone_unknown" {
        match filtering {
            "endpoint_independent" => {
                report.kind = "full_cone".into();
                report.label = "全锥形 NAT".into();
                report.detail = "映射稳定，收到未访问的替代 IP/端口响应，符合端点无关过滤。".into();
            }
            "address_dependent" => {
                report.kind = "restricted_cone".into();
                report.label = "受限锥形 NAT".into();
                report.detail =
                    "映射稳定，替代 IP 无响应，同 IP 替代端口有响应，符合地址相关过滤。".into();
            }
            "address_port_dependent_inferred" => {
                report.kind = "port_restricted_cone".into();
                report.label = "端口受限锥形 NAT（推断）".into();
                report.detail =
                    "映射稳定，替代来源无响应，原来源重试成功，推断地址与端口相关过滤。".into();
            }
            _ => {}
        }
    } else if report.kind == "symmetric" && report.profile.step != 0 {
        report.label = format!("对称 NAT（步进 {:+}）", report.profile.step);
    } else if report.kind == "symmetric" && !report.profile.pba_blocks.is_empty() {
        report.label = "对称 NAT（CGNAT 端口块分配）".into();
    }

    report
        .detail
        .push_str(" 检测为当前网络上的有限采样；切网后会刷新。");
    if filtering == "address_port_dependent_inferred" {
        report.detail.push_str(
            " 过滤结论依据 RFC 5780 变更来源请求无应答推断，也可能受服务端或链路丢包影响。",
        );
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classification_requires_distinct_destinations() {
        let a = "1.1.1.1:3478".parse().unwrap();
        let b = "8.8.8.8:3478".parse().unwrap();
        let x = "203.0.113.1:40000".parse().unwrap();
        let y = "203.0.113.1:40002".parse().unwrap();
        assert_eq!(from_observations(&[(a, x)], 20).kind, "mapping_observed");
        assert_eq!(
            from_observations(&[(a, x), (b, x)], 20).kind,
            "cone_unknown"
        );
        assert_eq!(from_observations(&[(a, x), (b, y)], 20).kind, "symmetric");
        assert_eq!(from_observations(&[], 20).kind, "unknown");
    }

    #[test]
    fn quasi_cone_majority_vote_tolerates_single_outlier_server() {
        let s1 = "1.1.1.1:3478".parse().unwrap();
        let s2 = "8.8.8.8:3478".parse().unwrap();
        let s3 = "9.9.9.9:3478".parse().unwrap();
        let main = "203.0.113.5:41000".parse().unwrap();
        let outlier = "203.0.113.6:52111".parse().unwrap();
        let rep = from_observations(&[(s1, main), (s2, main), (s3, outlier)], 12345);
        assert_eq!(rep.kind, "quasi_cone");
        assert_eq!(rep.profile.blades.len(), 2);
    }

    #[test]
    fn port_allocation_detects_sequential_pba_and_random() {
        let (mode, step, _, pba) = infer_port_allocation(&[40962, 40964, 40966, 40968], 200);
        assert_eq!(step, 2);
        assert!(mode.starts_with("sequential"));
        assert!(!pba.is_empty());

        let (mode_pba, step_pba, _, pba_only) =
            infer_port_allocation(&[32770, 32820, 32785, 32810], 200);
        assert_eq!(step_pba, 0);
        assert_eq!(mode_pba, "pba");
        assert_eq!(pba_only, vec![(32768, 32831)]);

        let (mode_rand, step_rand, _, pba_rand) =
            infer_port_allocation(&[12005, 29410, 48112, 61003], 200);
        assert_eq!(mode_rand, "random");
        assert_eq!(step_rand, 0);
        assert!(pba_rand.is_empty());
    }

    #[test]
    fn port_allocation_rescues_multi_queue_decimal_pba_and_split_eim() {
        // 2-queue destination-hashed CGNAT (queues around 14000 and 48200, stride +2)
        let mq = analyze_port_allocation(&[14002, 48200, 14004, 48202, 14006], 250);
        assert_eq!(mq.step, 2);
        assert!(mq.port_mode.starts_with("multiseq"));
        assert_eq!(mq.seq_queues, vec![14006, 48202]);

        // Carrier decimal-10000 aligned 64-port PBA block [10128..=10191] (not 128-aligned: 10128 % 128 == 16)
        let dec_pba = analyze_port_allocation(&[10135, 10188, 10142, 10179], 200);
        assert_eq!(dec_pba.port_mode, "pba");
        assert_eq!(dec_pba.pba_blocks, vec![(10128, 10191)]);
        assert!(dec_pba.pba_tips.contains(&10179));
        assert!(dec_pba.pba_tips.contains(&10188));

        // Unaligned tight subscriber block crossing binary boundary (32760..32805, span 45 < 64)
        let unaligned = analyze_port_allocation(&[32760, 32805, 32772, 32791], 200);
        assert_eq!(unaligned.port_mode, "pba");
        assert_eq!(unaligned.pba_blocks.len(), 1);
        let (lo, hi) = unaligned.pba_blocks[0];
        assert!(lo <= 32760 && hi >= 32805 && (hi - lo) < 64);

        // Split-EIM static 2-port pool across 5 samples
        let split = analyze_port_allocation(&[25100, 39200, 25100, 39200, 25100], 200);
        assert_eq!(split.port_mode, "split_eim");
        assert_eq!(split.split_eim_ports, vec![25100, 39200]);
    }
}
