//! Loopback measurements of the actual node engine. Not a public NAT success survey.
use crate::{
    node::{NodeHandle, start_node},
    relay::{RelayConfig, spawn_relay, unix_seconds},
};
use anyhow::{Context, Result, ensure};
use d2d_protocol::{config::NodeConfig, frame::NodeId};
use futures_util::{StreamExt, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

pub fn ipv4_packet(
    source: std::net::Ipv4Addr,
    destination: std::net::Ipv4Addr,
    length: usize,
    tag: u8,
    sequence: u64,
) -> Vec<u8> {
    let mut p = vec![0u8; length];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&source.octets());
    p[16..20].copy_from_slice(&destination.octets());
    p[20..22].copy_from_slice(&12345u16.to_be_bytes());
    p[22..24].copy_from_slice(&12345u16.to_be_bytes());
    p[24..26].copy_from_slice(&((length - 20) as u16).to_be_bytes());
    p[28] = tag;
    p[29..37].copy_from_slice(&sequence.to_be_bytes());
    checksum(&mut p);
    p
}
fn checksum(p: &mut [u8]) {
    p[10] = 0;
    p[11] = 0;
    let mut sum = p[..20]
        .chunks_exact(2)
        .map(|w| u16::from_be_bytes([w[0], w[1]]) as u32)
        .sum::<u32>();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}
fn echo_packet(mut p: Vec<u8>) -> Vec<u8> {
    for i in 0..4 {
        p.swap(12 + i, 16 + i);
    }
    checksum(&mut p);
    p
}

#[derive(Clone)]
pub struct BenchOptions {
    pub seconds: u64,
    pub latency_samples: usize,
    pub payload_size: usize,
    pub relay: Option<String>,
    pub paths: Vec<String>,
}
impl Default for BenchOptions {
    fn default() -> Self {
        Self {
            seconds: 3,
            latency_samples: 200,
            payload_size: 1200,
            relay: None,
            paths: ["udp", "quic", "tcp", "relay_udp", "relay_quic", "relay_tcp"]
                .map(String::from)
                .to_vec(),
        }
    }
}
#[derive(Serialize, Deserialize, Debug)]
pub struct CaseResult {
    pub transport: String,
    pub status: String,
    pub detail: String,
    pub payload_bytes: usize,
    pub rtt_samples: usize,
    pub rtt_timeouts: usize,
    pub rtt_p50_ms: Option<f64>,
    pub rtt_p95_ms: Option<f64>,
    pub rtt_p99_ms: Option<f64>,
    pub throughput_seconds: f64,
    pub sent_packets: u64,
    pub received_packets: u64,
    pub receive_goodput_mbps: f64,
    pub delivery_pct: f64,
}
#[derive(Serialize, Deserialize, Debug)]
pub struct BenchReport {
    pub schema: u8,
    pub unix_timestamp: u64,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub build: String,
    pub topology: String,
    pub tun_included: bool,
    pub public_nat_success_rate: Option<f64>,
    pub comparisons: Vec<CaseResult>,
    pub notes: Vec<String>,
}
pub async fn wait_peer(
    handle: &NodeHandle,
    peer: NodeId,
    path: Option<&str>,
    timeout: Duration,
) -> Result<()> {
    let mut status = handle.status.clone();
    tokio::time::timeout(timeout, async {
        loop {
            let ready = status.borrow().peers.iter().any(|p| {
                p.id == peer.to_string()
                    && p.connected
                    && p.selection_revision > 0
                    && path.is_none_or(|path| p.transport.as_deref() == Some(path))
            });
            if ready {
                return Ok::<_, anyhow::Error>(());
            }
            status.changed().await?;
        }
    })
    .await
    .context("peer/path did not become ready")?
}
fn percentile(samples: &mut [f64], q: f64) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_by(f64::total_cmp);
    Some(samples[((samples.len() - 1) as f64 * q).round() as usize])
}

pub async fn run(options: BenchOptions) -> Result<BenchReport> {
    ensure!(
        (1..=60).contains(&options.seconds)
            && options.latency_samples > 0
            && options.latency_samples <= 10000,
        "invalid benchmark duration/sample count"
    );
    ensure!(
        (64..=1280).contains(&options.payload_size),
        "payload must be 64–1280 bytes"
    );
    let local_relay = if options.relay.is_none() {
        Some(
            spawn_relay(RelayConfig {
                listen: "127.0.0.1:0".parse()?,
                udp_listen: "127.0.0.1:0".parse()?,
                quic_listen: "127.0.0.1:0".parse()?,
                bytes_per_second: 1024 * 1024 * 1024,
                ..Default::default()
            })
            .await?,
        )
    } else {
        None
    };
    let relay = options
        .relay
        .clone()
        .unwrap_or_else(|| format!("ws://{}/connect", local_relay.as_ref().unwrap().http));
    let config = NodeConfig {
        relay,
        network: format!("benchmark-{:016x}", rand::random::<u64>()),
        password: "benchmark-only-strong-local-password".into(),
        node_name: "bench-a".into(),
        no_tun: true,
        allow_loopback_candidates: true,
        ..Default::default()
    };
    let mut b_config = config.clone();
    b_config.node_name = "bench-b".into();
    let mut a = start_node(config)?;
    let mut b = start_node(b_config)?;
    let a_online = a.wait_online(Duration::from_secs(40)).await?;
    let b_online = b.wait_online(Duration::from_secs(40)).await?;
    let a_id = NodeId::parse(&a_online.node_id)?;
    let b_id = NodeId::parse(&b_online.node_id)?;
    let a_ip = a_online.local_ip.as_ref().unwrap().parse()?;
    let b_ip = b_online.local_ip.as_ref().unwrap().parse()?;
    wait_peer(&a, b_id, None, Duration::from_secs(15)).await?;
    wait_peer(&b, a_id, None, Duration::from_secs(15)).await?;
    let a = Arc::new(a);
    let b = Arc::new(b);
    let cancel = CancellationToken::new();
    let echo_cancel = cancel.clone();
    let echo = b.clone();
    let received = Arc::new(AtomicU64::new(0));
    let rx_count = received.clone();
    let echo_task = tokio::spawn(async move {
        let mut inbox = echo.inbox.lock().await;
        loop {
            tokio::select! {
                _=echo_cancel.cancelled()=>break,
                packet=inbox.recv()=>{let Some(packet)=packet else{break;};if packet.payload.get(28)==Some(&1){let _=echo.send_ipv4(echo_packet(packet.payload)).await;}else if packet.payload.get(28)==Some(&2){rx_count.fetch_add(1,Ordering::Relaxed);}}
            }
        }
    });
    let mut cases = Vec::new();
    for path in &options.paths {
        tracing::info!(%path,"measuring transport");
        a.force_path_for_test(Some(path.clone())).await?;
        b.force_path_for_test(Some(path.clone())).await?;
        let mut result = CaseResult {
            transport: path.clone(),
            status: "ok".into(),
            detail: String::new(),
            payload_bytes: options.payload_size,
            rtt_samples: 0,
            rtt_timeouts: 0,
            rtt_p50_ms: None,
            rtt_p95_ms: None,
            rtt_p99_ms: None,
            throughput_seconds: 0.0,
            sent_packets: 0,
            received_packets: 0,
            receive_goodput_mbps: 0.0,
            delivery_pct: 0.0,
        };
        if wait_peer(&a, b_id, Some(path), Duration::from_secs(8))
            .await
            .is_err()
            || wait_peer(&b, a_id, Some(path), Duration::from_secs(8))
                .await
                .is_err()
        {
            result.status = "unavailable".into();
            result.detail = "No authenticated, healthy path of this type in this topology".into();
            cases.push(result);
            continue;
        }
        let mut samples = Vec::new();
        let mut inbox = a.inbox.lock().await;
        while inbox.try_recv().is_ok() {}
        for index in 0..options.latency_samples + 20 {
            let payload = ipv4_packet(a_ip, b_ip, 64, 1, index as u64);
            let expected = echo_packet(payload.clone());
            let start = Instant::now();
            if a.send_ipv4(payload).await.is_err() {
                if index >= 20 {
                    result.rtt_timeouts += 1;
                }
                continue;
            }
            let reply = tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    let packet = inbox.recv().await.context("inbox closed")?;
                    if packet.source == b_id && packet.payload == expected {
                        return Ok::<_, anyhow::Error>(());
                    }
                }
            })
            .await;
            if index >= 20 {
                if matches!(reply, Ok(Ok(()))) {
                    samples.push(start.elapsed().as_secs_f64() * 1000.0);
                } else {
                    result.rtt_timeouts += 1;
                }
            }
        }
        drop(inbox);
        result.rtt_samples = samples.len();
        result.rtt_p50_ms = percentile(&mut samples, 0.5);
        result.rtt_p95_ms = percentile(&mut samples, 0.95);
        result.rtt_p99_ms = percentile(&mut samples, 0.99);
        let start_rx = received.load(Ordering::Relaxed);
        let start = Instant::now();
        let mut sequence = 0u64;
        while start.elapsed() < Duration::from_secs(options.seconds) {
            let mut flight = FuturesUnordered::new();
            for _ in 0..32 {
                let data = ipv4_packet(a_ip, b_ip, options.payload_size, 2, sequence);
                sequence += 1;
                flight.push(a.send_ipv4(data));
            }
            while let Some(sent) = flight.next().await {
                if sent.is_ok() {
                    result.sent_packets += 1;
                }
            }
        }
        let send_duration = start.elapsed().as_secs_f64();
        tokio::time::sleep(Duration::from_millis(350)).await;
        result.received_packets = received.load(Ordering::Relaxed) - start_rx;
        result.throughput_seconds = send_duration;
        // Include drain time in goodput; do not divide delayed deliveries by only send time.
        result.receive_goodput_mbps =
            result.received_packets as f64 * options.payload_size as f64 * 8.0
                / start.elapsed().as_secs_f64()
                / 1_000_000.0;
        result.delivery_pct = if result.sent_packets == 0 {
            0.0
        } else {
            result.received_packets as f64 / result.sent_packets as f64 * 100.0
        };
        cases.push(result);
    }
    cancel.cancel();
    let _ = echo_task.await;
    a.cancel();
    b.cancel();
    if let Ok(a) = Arc::try_unwrap(a) {
        a.stop().await;
    }
    if let Ok(b) = Arc::try_unwrap(b) {
        b.stop().await;
    }
    if let Some(relay) = local_relay {
        relay.stop().await;
    }
    Ok(BenchReport{schema:1,unix_timestamp:unix_seconds(),version:env!("CARGO_PKG_VERSION").into(),os:std::env::consts::OS.into(),arch:std::env::consts::ARCH.into(),build:if cfg!(debug_assertions){"debug"}else{"release"}.into(),topology:if options.relay.is_some(){"same-host nodes / user-supplied relay / in-memory TUN"}else{"same host / real loopback sockets / independent nodes / in-memory TUN"}.into(),tun_included:false,public_nat_success_rate:None,comparisons:cases,notes:vec!["Complete IPv4 packets traverse the real routing, source-IP validation, Noise, fragmentation and receive paths; the OS TUN is replaced by memory channels.".into(),"RTT: 64-byte IPv4 packets, 20 warmups. Goodput: delivered inner IPv4 bytes including IP/UDP headers, excluding tunnel overhead; drain time is included.".into(),"Transport overrides are benchmark-only. These are D2D transport comparisons, not EasyTier/FastP2P/WireGuard product results.".into(),"No public NAT coverage percentage or WAN speedup can be inferred from loopback results.".into()]})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn all_six_transports_deliver_authenticated_payloads() {
        let report = run(BenchOptions {
            seconds: 1,
            latency_samples: 5,
            payload_size: 1280,
            ..Default::default()
        })
        .await
        .unwrap();
        for case in report.comparisons {
            assert_eq!(case.status, "ok", "{}: {}", case.transport, case.detail);
            assert_eq!(case.rtt_samples, 5, "{}", case.transport);
            assert!(case.received_packets > 0, "{}", case.transport);
            assert!(case.delivery_pct <= 100.0, "replay/duplicate delivery");
        }
    }
}
