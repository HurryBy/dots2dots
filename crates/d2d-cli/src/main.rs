use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use d2d_core::{
    benchmark::{BenchOptions, run as benchmark},
    protocol::config::{NodeConfig, TunnelMode},
    relay::{RelayConfig, spawn_relay},
    start_node,
};
use std::{net::SocketAddr, path::PathBuf, time::Duration};

#[derive(Parser)]
#[command(name = "d2d", version, about = "Dots2Dots — 自研 D2D/1 加密覆盖网络")]
struct Args {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    TunFd {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        address: std::net::Ipv4Addr,
        #[arg(long)]
        cidr: String,
        #[arg(long)]
        ipv6: Option<String>,
        #[arg(long)]
        tap: bool,
        #[arg(long)]
        mac: Option<String>,
        #[arg(long)]
        bridge: Option<String>,
    },
    /// Run the native WebSocket/TCP, UDP and QUIC relay (supports multi-relay cluster federation).
    Relay {
        #[arg(long, default_value = "0.0.0.0:29800")]
        listen: SocketAddr,
        #[arg(long, default_value = "0.0.0.0:29801")]
        udp: SocketAddr,
        #[arg(long, default_value = "0.0.0.0:29802")]
        quic: SocketAddr,
        #[arg(long, env = "D2D_RELAY_TOKEN", hide_env_values = true)]
        token: Option<String>,
        #[arg(long, default_value_t = 512)]
        max_connections: usize,
        #[arg(long, default_value_t = 64)]
        peer_mib_per_second: u64,
        #[arg(long, help = "Optional unique relay identifier in a multi-relay cluster")]
        relay_id: Option<String>,
        #[arg(long, help = "Public ws:///wss:// connect URL advertised to clients in the cluster")]
        public_url: Option<String>,
        #[arg(long, value_delimiter = ',', help = "Comma-separated ws:///wss:// /cluster URLs of peer relays")]
        peers: Vec<String>,
        #[arg(long, env = "D2D_CLUSTER_SECRET", hide_env_values = true, help = "Shared HMAC secret for /cluster federation")]
        cluster_secret: Option<String>,
    },
    /// Join a network. Password is read from the JSON config or D2D_PASSWORD.
    Join {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long, value_delimiter = ',', help = "Additional relay URLs for multi-relay cluster racing & failover")]
        relays: Vec<String>,
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        identity: Option<PathBuf>,
        #[arg(long, help = "Enable Layer-2 Ethernet TAP mode instead of Layer-3 TUN")]
        tap: bool,
        #[arg(long, help = "Optional host bridge interface to attach TAP to (Linux)")]
        bridge: Option<String>,
        #[arg(long, help = "Disable dual-stack IPv6 overlay address assignment")]
        no_ipv6: bool,
        #[arg(long, help = "Explicit /64 IPv6 overlay subnet CIDR (defaults to deterministic ULA)")]
        ipv6_cidr: Option<String>,
        #[arg(long, help = "Advertise this node as an Internet Exit Node")]
        advertise_exit_node: bool,
        #[arg(long, help = "Route internet traffic via an Exit Node ('auto', peer name, IP, or NodeId)")]
        exit_node: Option<String>,
        #[arg(long, help = "Diagnostic mode: no virtual adapter is created")]
        no_tun: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, help = "Optional exit timeout for automated diagnostics")]
        duration: Option<u64>,
        #[arg(long, help = "Export local and room diagnostic metadata when leaving")]
        debug_output: Option<PathBuf>,
    },
    /// Benchmark real encrypted paths between two local node instances.
    Bench {
        #[arg(long, default_value_t = 3)]
        seconds: u64,
        #[arg(long, default_value_t = 200)]
        samples: usize,
        #[arg(long, default_value_t = 1200)]
        payload: usize,
        #[arg(long)]
        relay: Option<String>,
        #[arg(
            long,
            value_delimiter = ',',
            default_value = "udp,quic,tcp,relay_udp,relay_quic,relay_tcp"
        )]
        paths: Vec<String>,
        #[arg(long, default_value = "benchmark.json")]
        output: PathBuf,
    },
    /// Print a complete example configuration without a usable password.
    Config,
    /// Verify a real temporary system TUN with OS ping (requires administrator/root).
    VerifyTun {
        #[arg(long, default_value = "tun-verification.json")]
        output: PathBuf,
    },
}
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "d2d_core=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    match Args::parse().command {
        #[cfg(target_os = "linux")]
        Command::TunFd {
            socket,
            address,
            cidr,
            ipv6,
            tap,
            mac,
            bridge,
        } => d2d_core::linux_helper::serve(
            &socket,
            address,
            &cidr,
            ipv6.as_deref(),
            tap,
            mac.as_deref(),
            bridge.as_deref(),
        )?,
        Command::Relay {
            listen,
            udp,
            quic,
            token,
            max_connections,
            peer_mib_per_second,
            relay_id,
            public_url,
            peers,
            cluster_secret,
        } => {
            let relay = spawn_relay(RelayConfig {
                listen,
                udp_listen: udp,
                quic_listen: quic,
                access_token: token,
                max_connections,
                bytes_per_second: peer_mib_per_second.saturating_mul(1024 * 1024),
                relay_id: relay_id.unwrap_or_default(),
                public_url,
                cluster_peers: peers,
                cluster_secret,
            })
            .await?;
            println!(
                "Dots2Dots relay v{} ready\nTCP/WebSocket: {}\nUDP: {}\nQUIC: {}",
                env!("CARGO_PKG_VERSION"),
                relay.http,
                relay.udp,
                relay.quic
            );
            tokio::signal::ctrl_c().await?;
            relay.stop().await;
        }
        Command::Join {
            config,
            relay,
            relays,
            network,
            name,
            identity,
            tap,
            bridge,
            no_ipv6,
            ipv6_cidr,
            advertise_exit_node,
            exit_node,
            no_tun,
            json,
            duration,
            debug_output,
        } => {
            let mut c = if let Some(path) = config {
                serde_json::from_slice::<NodeConfig>(&std::fs::read(path)?)?
            } else {
                NodeConfig::default()
            };
            if let Some(v) = relay {
                c.relay = v;
            }
            if !relays.is_empty() {
                c.relays = relays;
            }
            if let Some(v) = network {
                c.network = v;
            }
            if let Some(v) = name {
                c.node_name = v;
            }
            if let Some(v) = identity {
                c.identity_path = Some(v.to_string_lossy().into_owned());
            }
            if tap {
                c.dev_mode = TunnelMode::Tap;
            }
            if let Some(br) = bridge {
                c.bridge_interface = Some(br);
            }
            if no_ipv6 {
                c.ip.enable_ipv6 = false;
            }
            if let Some(v6_cidr) = ipv6_cidr {
                c.ip.ipv6_cidr = Some(v6_cidr.parse().context("无效的 IPv6 /64 网段")?);
            }
            if advertise_exit_node {
                c.advertise_exit_node = true;
            }
            if let Some(ex) = exit_node {
                c.exit_node = Some(ex);
            }
            if no_tun {
                c.no_tun = true;
            }
            if let Ok(password) = std::env::var("D2D_PASSWORD") {
                c.password = password;
            }
            c.validate().context("配置无效；使用 d2d config 查看模板")?;
            let node = start_node(c)?;
            let mut status = node.status.clone();
            let deadline = tokio::time::sleep(Duration::from_secs(duration.unwrap_or(365 * 86400)));
            tokio::pin!(deadline);
            loop {
                tokio::select! {_=tokio::signal::ctrl_c()=>break,_=&mut deadline=>break,changed=status.changed()=>{
                    if changed.is_err(){break;}
                    let s=status.borrow().clone();
                    if json {
                        println!("{}",serde_json::to_string(&s)?);
                    } else {
                        let peer_vers = if s.peers.is_empty() {
                            String::new()
                        } else {
                            let items: Vec<String> = s.peers.iter().map(|p| {
                                let v = if p.version.is_empty() { "?" } else { p.version.as_str() };
                                format!("{}(v{})", p.name, v)
                            }).collect();
                            format!(" [{}]", items.join(", "))
                        };
                        println!(
                            "{}  client=v{} relay=v{} mode={} IP={} IPv6={}  peers={} direct={} relay={}{}  {}",
                            s.state,
                            if s.client_version.is_empty() { env!("CARGO_PKG_VERSION") } else { &s.client_version },
                            if s.relay_version.is_empty() { "—" } else { &s.relay_version },
                            if s.dev_mode.is_empty() { "tun" } else { &s.dev_mode },
                            s.local_ip.as_deref().unwrap_or("—"),
                            s.local_ipv6.as_deref().unwrap_or("—"),
                            s.peers.len(),
                            s.direct_peers,
                            s.relay_peers,
                            peer_vers,
                            s.message
                        );
                    }
                }}
            }
            if let Some(path) = debug_output {
                std::fs::write(path, serde_json::to_vec_pretty(&node.export_debug().await)?)?;
            }
            node.stop().await;
        }
        Command::Bench {
            seconds,
            samples,
            payload,
            relay,
            paths,
            output,
        } => {
            let report = benchmark(BenchOptions {
                seconds,
                latency_samples: samples,
                payload_size: payload,
                relay,
                paths,
            })
            .await?;
            if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&output, serde_json::to_vec_pretty(&report)?)?;
            for case in &report.comparisons {
                println!(
                    "{:<12} {:<12} RTT p50={:>8.3} ms  delivered={:>9.2} Mbps  delivery={:>6.2}%",
                    case.transport,
                    case.status,
                    case.rtt_p50_ms.unwrap_or(f64::NAN),
                    case.receive_goodput_mbps,
                    case.delivery_pct
                );
            }
            println!("Report: {}", output.display());
        }
        Command::Config => {
            let c = NodeConfig {
                network: "my-private-network".into(),
                password: "CHANGE-THIS-PASSWORD".into(),
                ..Default::default()
            };
            println!("{}", serde_json::to_string_pretty(&c)?);
        }
        Command::VerifyTun { output } => {
            let report = d2d_core::verification::verify_system_tun().await?;
            if let Some(p) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(p)?;
            }
            let bytes = serde_json::to_vec_pretty(&report)?;
            std::fs::write(output, &bytes)?;
            println!("{}", String::from_utf8_lossy(&bytes));
        }
    }
    Ok(())
}
