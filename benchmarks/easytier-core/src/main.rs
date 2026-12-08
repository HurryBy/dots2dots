mod host;
use anyhow::{Context, Result, ensure};
use clap::Parser;
use cpu_time::ProcessTime;
use d2d_core::{
    NodeHandle,
    benchmark::{ipv4_packet, wait_peer},
    protocol::{config::NodeConfig, frame::NodeId},
    relay::{RelayConfig, RelayHandle, spawn_relay},
    start_node,
};
use easytier_core::{
    config::toml::{ConfigLoader, TomlConfig},
    host::packet::{HostPacket, HostPacketReceiver},
    instance::{
        CoreHostAdapters, CoreInstance, CoreInstanceHostConfig, CorePacketPlane, PacketEgressHost,
    },
    process_runtime::CoreProcessRuntime,
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use serde::Serialize;
use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

const REVISION: &str = "4efa852c54018ccfb8a86a577827dabc821dd75a";
#[derive(Parser, Debug)]
struct Options {
    #[arg(long,value_parser=["d2d","easytier"])]
    implementation: String,
    #[arg(long,default_value="udp",value_parser=["udp","tcp"])]
    transport: String,
    #[arg(long,default_value="aes-gcm",value_parser=["aes-gcm","chacha20"])]
    easytier_cipher: String,
    #[arg(long, default_value_t = 4)]
    threads: usize,
    #[arg(long, default_value_t = 3)]
    seconds: u64,
    #[arg(long, default_value_t = 1000)]
    samples: usize,
    #[arg(long, default_value_t = 100)]
    warmups: usize,
    /// Force D2D through a live WSS relay (read secrets from an environment variable).
    #[arg(long)]
    relay_env: Option<String>,
    #[arg(long, default_value_t = 1200)]
    payload: usize,
    #[arg(long, default_value_t = 32)]
    concurrency: usize,
    #[arg(long, default_value_t = 1000)]
    drain_ms: u64,
    #[arg(long, default_value_t = 0.0)]
    offered_mbps: f64,
    #[arg(long)]
    output: std::path::PathBuf,
}
struct Egress(Mutex<Option<HostPacketReceiver>>);
#[async_trait::async_trait]
impl PacketEgressHost for Egress {
    async fn start(&self, receiver: HostPacketReceiver) -> Result<()> {
        *self.0.lock().await = Some(receiver);
        Ok(())
    }
    async fn stop(&self) {
        self.0.lock().await.take();
    }
}
enum Tx {
    D2d(Arc<NodeHandle>),
    Easytier(Arc<CorePacketPlane>),
}
impl Tx {
    async fn send(&self, packet: Vec<u8>) -> Result<()> {
        match self {
            Self::D2d(node) => node.send_ipv4(packet).await,
            Self::Easytier(plane) => {
                plane
                    .send_ip_packet(HostPacket::copy_from_payload(&packet))
                    .await
            }
        }
    }
}
enum Rx {
    D2d(Arc<NodeHandle>),
    Easytier(HostPacketReceiver),
}
impl Rx {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::D2d(node) => node.inbox.lock().await.recv().await.map(|p| p.payload),
            Self::Easytier(receiver) => receiver.recv().await.map(|p| p.payload().to_vec()),
        }
    }
}
struct Endpoints {
    a: Arc<Tx>,
    b: Arc<Tx>,
    arx: Rx,
    brx: Rx,
    aip: Ipv4Addr,
    bip: Ipv4Addr,
    et: Vec<Arc<CoreInstance<host::Host>>>,
    relay: Option<RelayHandle>,
}

async fn endpoints(options: &Options) -> Result<Endpoints> {
    if options.implementation == "d2d" {
        let relay = if options.relay_env.is_none() {
            Some(
                spawn_relay(RelayConfig {
                    listen: "127.0.0.1:0".parse()?,
                    udp_listen: "127.0.0.1:0".parse()?,
                    quic_listen: "127.0.0.1:0".parse()?,
                    ..Default::default()
                })
                .await?,
            )
        } else {
            None
        };
        let relay_address = match &options.relay_env {
            Some(name) => std::env::var(name).context("relay environment variable missing")?,
            None => format!("ws://{}", relay.as_ref().unwrap().http),
        };
        let path = if options.relay_env.is_some() {
            "relay_tcp"
        } else {
            &options.transport
        };
        let config = NodeConfig {
            relay: relay_address,
            network: format!("compare-{}", rand::random::<u64>()),
            password: "local-test-strong-password".into(),
            no_tun: true,
            allow_loopback_candidates: true,
            transport: Some(path.into()),
            ..Default::default()
        };
        let mut a = start_node(config.clone())?;
        let mut b = start_node(config)?;
        let sa = a.wait_online(Duration::from_secs(40)).await?;
        let sb = b.wait_online(Duration::from_secs(40)).await?;
        wait_peer(
            &a,
            NodeId::parse(&sb.node_id)?,
            Some(path),
            Duration::from_secs(20),
        )
        .await?;
        wait_peer(
            &b,
            NodeId::parse(&sa.node_id)?,
            Some(path),
            Duration::from_secs(20),
        )
        .await?;
        let a = Arc::new(a);
        let b = Arc::new(b);
        return Ok(Endpoints {
            a: Arc::new(Tx::D2d(a.clone())),
            b: Arc::new(Tx::D2d(b.clone())),
            arx: Rx::D2d(a),
            brx: Rx::D2d(b),
            aip: sa.local_ip.context("no IP")?.parse()?,
            bip: sb.local_ip.context("no IP")?.parse()?,
            et: Vec::new(),
            relay,
        });
    }
    let network = format!("compare-{}", rand::random::<u64>());
    let mut nodes = Vec::new();
    let mut receivers = Vec::new();
    for index in 1..=2 {
        let toml = TomlConfig::new_from_str(&format!(
            r#"
instance_name = "benchmark-{index}"
hostname = "benchmark-{index}"
ipv4 = "10.79.0.{index}/24"
stun_servers = []
tcp_stun_servers = []
stun_servers_v6 = []
listeners = ["{}://127.0.0.1:0"]
[network_identity]
network_name = "{network}"
network_secret = "local-test-strong-password"
[flags]
enable_encryption = true
encryption_algorithm = "{}"
mtu = 1280
bind_device = false
enable_ipv6 = false
disable_p2p = true
disable_udp_hole_punching = true
disable_tcp_hole_punching = true
disable_upnp = true
"#,
            options.transport, options.easytier_cipher
        ))?;
        let flags = toml.get_flags();
        ensure!(
            flags.enable_encryption && flags.encryption_algorithm == options.easytier_cipher,
            "upstream crypto configuration mismatch"
        );
        ensure!(
            flags.data_compress_algo == easytier_proto::common::CompressionAlgoPb::None as i32,
            "comparison requires compression disabled"
        );
        let host = Arc::new(host::Host);
        let egress = Arc::new(Egress(Mutex::new(None)));
        let mut adapters = CoreHostAdapters::new_with_packet_egress(
            host.clone(),
            host,
            egress.clone(),
            CoreProcessRuntime::new(),
        );
        adapters.config = CoreInstanceHostConfig {
            gateway_enabled: false,
            proxy_enabled: false,
            vpn_portal_enabled: false,
            magic_dns_enabled: false,
            kcp_enabled: false,
            quic_enabled: false,
            udp_broadcast_enabled: false,
            upnp_enabled: false,
            tcp_hole_punching_enabled: false,
            allow_interface_bind: false,
            ..Default::default()
        };
        let node = CoreInstance::from_toml(toml, adapters)?;
        node.start().await?;
        receivers.push(
            egress
                .0
                .lock()
                .await
                .take()
                .context("packet egress absent")?,
        );
        nodes.push(node);
    }
    let listener = nodes[1]
        .running_listeners()
        .into_iter()
        .find(|u| u.scheme() == options.transport)
        .context("listener not ready")?;
    nodes[0].add_connector(listener)?;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if nodes[0]
                .connected_peers()
                .await
                .contains(&nodes[1].peer_id())
                && nodes[1]
                    .connected_peers()
                    .await
                    .contains(&nodes[0].peer_id())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .context("EasyTier handshake timeout")?;
    let brx = receivers.pop().unwrap();
    let arx = receivers.pop().unwrap();
    Ok(Endpoints {
        a: Arc::new(Tx::Easytier(nodes[0].packet_plane())),
        b: Arc::new(Tx::Easytier(nodes[1].packet_plane())),
        arx: Rx::Easytier(arx),
        brx: Rx::Easytier(brx),
        aip: "10.79.0.1".parse()?,
        bip: "10.79.0.2".parse()?,
        et: nodes,
        relay: None,
    })
}
fn echo(mut packet: Vec<u8>) -> Vec<u8> {
    for i in 0..4 {
        packet.swap(12 + i, 16 + i);
    }
    packet
}
fn quantile(values: &mut [f64], q: f64) -> Option<f64> {
    values.sort_by(f64::total_cmp);
    (!values.is_empty()).then(|| values[((values.len() - 1) as f64 * q).round() as usize])
}
#[derive(Serialize)]
struct Measurement {
    implementation: String,
    version: String,
    reference_revision: Option<String>,
    transport: String,
    crypto: String,
    runtime_threads: usize,
    send_concurrency: usize,
    payload_bytes: usize,
    offered_mbps: f64,
    rtt_samples: usize,
    rtt_timeouts: usize,
    rtt_p50_ms: Option<f64>,
    rtt_p95_ms: Option<f64>,
    rtt_p99_ms: Option<f64>,
    loaded_rtt_samples: usize,
    loaded_rtt_timeouts: usize,
    loaded_rtt_p50_ms: Option<f64>,
    loaded_rtt_p95_ms: Option<f64>,
    loaded_rtt_p99_ms: Option<f64>,
    sent_packets: u64,
    attempted_packets: u64,
    delivery_of_attempted_pct: f64,
    sampled_encrypted_udp_frames: u64,
    sampled_clear_udp_frames: u64,
    received_unique_packets: u64,
    duplicates: u64,
    send_failures: u64,
    delivery_pct: f64,
    send_seconds: f64,
    measurement_seconds: f64,
    receive_goodput_mbps: f64,
    process_cpu_seconds: f64,
    cpu_seconds_per_gbit: f64,
    unix_timestamp: u64,
    notes: Vec<String>,
}
async fn run(options: &Options) -> Result<Measurement> {
    let pair = endpoints(options).await?;
    let Endpoints {
        a,
        b,
        mut arx,
        mut brx,
        aip,
        bip,
        et,
        relay,
    } = pair;
    let cancel = CancellationToken::new();
    let echo_cancel = cancel.clone();
    let echo_tx = b.clone();
    let received = Arc::new(AtomicU64::new(0));
    let duplicates = Arc::new(AtomicU64::new(0));
    let rx = received.clone();
    let dup = duplicates.clone();
    let echo_task = tokio::spawn(async move {
        let mut seen = Vec::<u64>::new();
        loop {
            tokio::select! {_=echo_cancel.cancelled()=>break,p=brx.recv()=>{let Some(p)=p else{break;};
                match p.get(28){Some(1)=>{let _=echo_tx.send(echo(p)).await;},Some(2)=>{
                    let sequence=u64::from_be_bytes(p[29..37].try_into().unwrap())as usize;let word=sequence/64;
                    if word>=seen.len(){seen.resize(word+1,0);}let mask=1u64<<(sequence%64);
                    if seen[word]&mask==0{seen[word]|=mask;rx.fetch_add(1,Ordering::Relaxed);}else{dup.fetch_add(1,Ordering::Relaxed);}
                },_=>{}}
            }}
        }
    });
    // Wait for the route table as well as the authenticated transport.
    let ready = Instant::now();
    loop {
        let packet = ipv4_packet(aip, bip, 64, 1, u64::MAX);
        let expected = echo(packet.clone());
        let _ = a.send(packet).await;
        let reply = tokio::time::timeout(Duration::from_secs(2), arx.recv()).await;
        if matches!(reply,Ok(Some(ref p)) if *p==expected) {
            break;
        }
        ensure!(
            ready.elapsed() < Duration::from_secs(30),
            "route did not become ready"
        );
    }
    let mut latencies = Vec::new();
    let mut timeouts = 0;
    for sequence in 0..options.samples + options.warmups {
        let packet = ipv4_packet(aip, bip, 64, 1, sequence as u64);
        let expected = echo(packet.clone());
        let start = Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            a.send(packet).await?;
            loop {
                let p = arx.recv().await.context("receive closed")?;
                if p == expected {
                    return Ok::<(), anyhow::Error>(());
                }
            }
        })
        .await;
        if sequence >= options.warmups {
            if matches!(result, Ok(Ok(()))) {
                latencies.push(start.elapsed().as_secs_f64() * 1000.0);
            } else {
                timeouts += 1;
            }
        }
    }
    let start = Instant::now();
    if options.implementation == "easytier" && options.transport == "udp" {
        ensure!(
            host::ENCRYPTED_SAMPLES.load(Ordering::Relaxed) > 0
                && host::CLEAR_SAMPLES.load(Ordering::Relaxed) == 0,
            "wire audit did not confirm encrypted EasyTier IP frames"
        );
    }
    let cpu = ProcessTime::now();
    let loaded_tx = a.clone();
    let duration = Duration::from_secs(options.seconds);
    let loaded_task = tokio::spawn(async move {
        let mut values = Vec::new();
        let mut missed = 0;
        let mut seq = 1u64 << 62;
        while start.elapsed() < duration {
            let packet = ipv4_packet(aip, bip, 64, 1, seq);
            seq += 1;
            let expected = echo(packet.clone());
            let tick = Instant::now();
            let result = tokio::time::timeout(Duration::from_secs(2), async {
                loaded_tx.send(packet).await?;
                loop {
                    if arx.recv().await.context("receive closed")? == expected {
                        return Ok::<(), anyhow::Error>(());
                    }
                }
            })
            .await;
            if matches!(result, Ok(Ok(()))) {
                values.push(tick.elapsed().as_secs_f64() * 1000.0);
            } else {
                missed += 1;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        (values, missed)
    });
    let mut sent = 0u64;
    let mut failures = 0;
    let mut sequence = 0;
    while start.elapsed() < Duration::from_secs(options.seconds) {
        if options.offered_mbps > 0.0 {
            let due = Duration::from_secs_f64(
                sequence as f64 * options.payload as f64 * 8.0 / (options.offered_mbps * 1e6),
            );
            if due > start.elapsed() {
                tokio::time::sleep(due.saturating_sub(start.elapsed())).await;
            }
            if start.elapsed() >= Duration::from_secs(options.seconds) {
                break;
            }
        }
        let mut flight = FuturesUnordered::new();
        for _ in 0..options.concurrency {
            flight.push(a.send(ipv4_packet(aip, bip, options.payload, 2, sequence)));
            sequence += 1;
        }
        while let Some(result) = flight.next().await {
            if result.is_ok() {
                sent += 1
            } else {
                failures += 1
            }
        }
        // Bound injection work even when an engine's queue returns immediately.
        tokio::task::yield_now().await;
    }
    let send_seconds = start.elapsed().as_secs_f64();
    tokio::time::sleep(Duration::from_millis(options.drain_ms)).await;
    let measurement_seconds = start.elapsed().as_secs_f64();
    let cpu_seconds = cpu.elapsed().as_secs_f64();
    let rx = received.load(Ordering::Relaxed);
    let (mut loaded, loaded_timeouts) = loaded_task.await?;
    let measured=Measurement{implementation:options.implementation.clone(),version:if options.implementation=="d2d"{"0.1.0"}else{"2.7.1"}.into(),reference_revision:(options.implementation=="easytier").then(||REVISION.into()),transport:if options.relay_env.is_some(){"relay_wss".into()}else{options.transport.clone()},crypto:if options.implementation=="d2d"{"Noise IKpsk2 / ChaCha20-Poly1305".into()}else{format!("upstream encrypted peer data plane / {}",options.easytier_cipher)},runtime_threads:options.threads,send_concurrency:options.concurrency,payload_bytes:options.payload,offered_mbps:options.offered_mbps,rtt_samples:latencies.len(),rtt_timeouts:timeouts,rtt_p50_ms:quantile(&mut latencies,0.5),rtt_p95_ms:quantile(&mut latencies,0.95),rtt_p99_ms:quantile(&mut latencies,0.99),loaded_rtt_samples:loaded.len(),loaded_rtt_timeouts:loaded_timeouts,loaded_rtt_p50_ms:quantile(&mut loaded,0.5),loaded_rtt_p95_ms:quantile(&mut loaded,0.95),loaded_rtt_p99_ms:quantile(&mut loaded,0.99),sent_packets:sent,attempted_packets:sequence,delivery_of_attempted_pct:rx as f64/sequence.max(1) as f64*100.0,sampled_encrypted_udp_frames:host::ENCRYPTED_SAMPLES.load(Ordering::Relaxed),sampled_clear_udp_frames:host::CLEAR_SAMPLES.load(Ordering::Relaxed),received_unique_packets:rx,duplicates:duplicates.load(Ordering::Relaxed),send_failures:failures,delivery_pct:rx as f64/sent.max(1)as f64*100.0,send_seconds,measurement_seconds,receive_goodput_mbps:rx as f64*options.payload as f64*8.0/measurement_seconds/1e6,process_cpu_seconds:cpu_seconds,cpu_seconds_per_gbit:cpu_seconds/(rx.max(1)as f64*options.payload as f64*8.0/1e9),unix_timestamp:std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs(),notes:vec!["Single shared harness: complete IPv4 packets, real loopback sockets, configurable warmups, identical sender, payloads, concurrency, receiver sequence bitmap and timing. Both engines use the same Tokio thread count and release profile.".into(),"EasyTier core source is unmodified. Host adapter supplies only real socket/DNS mechanics and receives IP packets directly at the native TUN seam; routing, peer handshake, encryption, protocol framing and internal queues are upstream.".into(),"D2D uses its normal engine and memory TUN; EasyTier uses CorePacketPlane and the native packet egress seam. There is no Python/UDP-port-forward/smoltcp gateway in the measurement.".into(),"Two instances share one process. Process CPU includes both nodes and their control tasks. No public NAT, physical NIC, OS TUN or WAN conclusion.".into()]};
    cancel.cancel();
    let _ = echo_task.await;
    for tx in [&a, &b] {
        if let Tx::D2d(node) = tx.as_ref() {
            node.cancel();
        }
    }
    for node in et {
        node.stop().await;
    }
    if let Some(relay) = relay {
        relay.stop().await;
    }
    Ok(measured)
}
fn main() -> Result<()> {
    let options = Options::parse();
    ensure!(
        (1..=60).contains(&options.seconds)
            && (1..=10000).contains(&options.samples)
            && (64..=1280).contains(&options.payload)
            && (1..=256).contains(&options.concurrency)
            && (1..=32).contains(&options.threads)
            && options.warmups <= 10000
            && options.drain_ms <= 30000
            && options.offered_mbps.is_finite()
            && options.offered_mbps >= 0.0
            && (options.relay_env.is_none() || options.implementation == "d2d"),
        "invalid options"
    );
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "off".into()),
        )
        .with_writer(std::io::stderr)
        .try_init();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(options.threads)
        .enable_all()
        .build()?;
    let report = runtime.block_on(run(&options))?;
    if let Some(parent) = options.output.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&options.output, serde_json::to_vec_pretty(&report)?)?;
    println!(
        "{} {}: RTT p50 {:?} ms, {:.2} Mbps, delivery {:.3}%, CPU {:.3}s/Gbit",
        report.implementation,
        report.transport,
        report.rtt_p50_ms,
        report.receive_goodput_mbps,
        report.delivery_pct,
        report.cpu_seconds_per_gbit
    );
    Ok(())
}
