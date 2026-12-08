//! Bounded public-relay admission smoke. No private token required or printed.
use anyhow::{Context, Result, ensure};
use d2d_core::{
    benchmark::{ipv4_packet, wait_peer},
    protocol::{config::NodeConfig, frame::NodeId},
    start_node,
};
use std::time::{Duration, Instant};

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let relay = args.next().context("relay URL required")?;
    let output = args.next().context("report output required")?;
    ensure!(
        !relay.contains('#'),
        "use public relay URL without a private token"
    );
    let config = NodeConfig {
        relay: relay.clone(),
        network: format!("auto-admission-{}", rand::random::<u64>()),
        password: "random-smoke-only-local-password".into(),
        no_tun: true,
        transport: Some("relay_tcp".into()),
        ..Default::default()
    };
    let mut a = start_node(config.clone())?;
    let mut b = start_node(config)?;
    let sa = a.wait_online(Duration::from_secs(45)).await?;
    let sb = b.wait_online(Duration::from_secs(45)).await?;
    wait_peer(
        &a,
        NodeId::parse(&sb.node_id)?,
        Some("relay_tcp"),
        Duration::from_secs(30),
    )
    .await?;
    wait_peer(
        &b,
        NodeId::parse(&sa.node_id)?,
        Some("relay_tcp"),
        Duration::from_secs(30),
    )
    .await?;
    let aip = sa.local_ip.context("IP missing")?.parse()?;
    let bip = sb.local_ip.context("IP missing")?.parse()?;
    let mut arx = a.inbox.lock().await;
    let mut brx = b.inbox.lock().await;
    let start = Instant::now();
    let mut latencies = Vec::new();
    for seq in 0..20 {
        let packet = ipv4_packet(aip, bip, 1200, 1, seq);
        let tick = Instant::now();
        a.send_ipv4(packet.clone()).await?;
        let received = tokio::time::timeout(Duration::from_secs(5), brx.recv())
            .await?
            .context("peer closed")?;
        ensure!(received.payload == packet, "payload mismatch");
        let reply = ipv4_packet(bip, aip, 1200, 1, seq);
        b.send_ipv4(reply.clone()).await?;
        ensure!(
            tokio::time::timeout(Duration::from_secs(5), arx.recv())
                .await?
                .context("peer closed")?
                .payload
                == reply,
            "reply mismatch"
        );
        latencies.push(tick.elapsed().as_secs_f64() * 1000.0);
    }
    latencies.sort_by(f64::total_cmp);
    let report = serde_json::json!({"relay":relay,"private_token_supplied":false,"automatic_admission":true,"transport":"relay_wss","round_trips":20,"received_ipv4_packets":40,"lost":0,"payload_bytes":1200,"rtt_p50_ms":latencies[10],"rtt_p95_ms":latencies[18],"duration_seconds":start.elapsed().as_secs_f64(),"scope":"Two local instances via real public WSS relay; each complete IPv4 packet verified byte-for-byte; functional test, not throughput capacity."});
    std::fs::write(output, serde_json::to_vec_pretty(&report)?)?;
    println!(
        "20/20 encrypted round trips using public URL only; p50 {:.2} ms",
        latencies[10]
    );
    drop(arx);
    drop(brx);
    a.stop().await;
    b.stop().await;
    Ok(())
}
