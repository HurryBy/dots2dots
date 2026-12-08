use crate::{
    benchmark::wait_peer,
    relay::{RelayConfig, spawn_relay, unix_seconds},
    start_node,
};
use anyhow::{Context, Result, ensure};
use d2d_protocol::{
    config::{IpConfig, IpMode, NodeConfig},
    frame::NodeId,
};
use serde::Serialize;
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

#[derive(Serialize)]
pub struct TunVerification {
    pub timestamp: u64,
    pub os: String,
    pub interface: String,
    pub local_ip: String,
    pub remote_ip: String,
    pub ping_success: bool,
    pub received_echo_requests: u64,
    pub note: String,
}
fn checksum(p: &mut [u8], offset: usize) {
    p[offset] = 0;
    p[offset + 1] = 0;
    let mut sum = 0u32;
    for pair in p.chunks(2) {
        sum += ((pair[0] as u32) << 8) + pair.get(1).copied().unwrap_or(0) as u32;
    }
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    p[offset..offset + 2].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

/// Creates a temporary real TUN and pings an in-memory peer across a real encrypted UDP path.
/// The second peer owns no OS address, so the host cannot short-circuit the packet locally.
pub async fn verify_system_tun() -> Result<TunVerification> {
    let relay = spawn_relay(RelayConfig {
        listen: "127.0.0.1:0".parse()?,
        udp_listen: "127.0.0.1:0".parse()?,
        quic_listen: "127.0.0.1:0".parse()?,
        ..Default::default()
    })
    .await?;
    let ip = IpConfig {
        mode: IpMode::Static,
        cidr: "10.243.99.0/24".parse()?,
        address: Some("10.243.99.2".parse()?),
        ..Default::default()
    };
    let config = NodeConfig {
        relay: format!("ws://{}/connect", relay.http),
        network: format!("tun-check-{}", rand::random::<u64>()),
        password: "temporary-verification-key".into(),
        node_name: "system-tun".into(),
        ip,
        allow_loopback_candidates: true,
        transport: Some("udp".into()),
        ..Default::default()
    };
    let mut peer_config = config.clone();
    peer_config.no_tun = true;
    peer_config.node_name = "memory-peer".into();
    peer_config.ip.address = Some("10.243.99.3".parse()?);
    let mut a = start_node(config)?;
    let mut b = start_node(peer_config)?;
    let a_status = a.wait_online(Duration::from_secs(40)).await?;
    let b_status = b.wait_online(Duration::from_secs(40)).await?;
    wait_peer(
        &a,
        NodeId::parse(&b_status.node_id)?,
        Some("udp"),
        Duration::from_secs(12),
    )
    .await?;
    wait_peer(
        &b,
        NodeId::parse(&a_status.node_id)?,
        Some("udp"),
        Duration::from_secs(12),
    )
    .await?;
    let b = Arc::new(b);
    let echo = b.clone();
    let cancel = CancellationToken::new();
    let echo_cancel = cancel.clone();
    let echo_task = tokio::spawn(async move {
        let mut inbox = echo.inbox.lock().await;
        let mut requests = 0u64;
        loop {
            tokio::select! {
                _=echo_cancel.cancelled()=>break,
                packet=inbox.recv()=>{let Some(packet)=packet else{break;};let mut p=packet.payload;
                    if p.len()<28||p[9]!=1{continue;}let header=(p[0]&15)as usize*4;if p.len()<header+8||p[header]!=8{continue;}
                    requests+=1;for i in 0..4{p.swap(12+i,16+i);}p[header]=0;checksum(&mut p[header..],2);checksum(&mut p[..header],10);let _=echo.send_ipv4(p).await;
                }
            }
        }
        requests
    });
    let remote_ip = b_status.local_ip.context("missing IP")?;
    let mut ping = tokio::process::Command::new("ping");
    #[cfg(target_os = "windows")]
    ping.args(["-n", "3", "-w", "2000", &remote_ip]);
    #[cfg(not(target_os = "windows"))]
    ping.args(["-c", "3", "-W", "2", &remote_ip]);
    let output = tokio::time::timeout(Duration::from_secs(12), ping.output()).await;
    cancel.cancel();
    let requests = echo_task.await.unwrap_or(0);
    a.stop().await;
    if let Ok(b) = Arc::try_unwrap(b) {
        b.stop().await;
    }
    relay.stop().await;
    let output = output.context("OS ping timed out")??;
    let success = output.status.success()
        && requests == 3
        && String::from_utf8_lossy(&output.stdout)
            .to_lowercase()
            .contains("ttl=");
    ensure!(
        success,
        "系统 TUN ping 失败：received_echo_requests={requests}, output={}",
        String::from_utf8_lossy(&output.stdout)
    );
    Ok(TunVerification{timestamp:unix_seconds(),os:std::env::consts::OS.into(),interface:a_status.interface_name.unwrap_or_default(),local_ip:a_status.local_ip.unwrap_or_default(),remote_ip,ping_success:success,received_echo_requests:requests,note:"Real OS ICMP -> real TUN -> D2D/1 over loopback UDP -> memory peer -> encrypted reply -> real TUN -> OS. Temporary interface closed after test.".into()})
}
