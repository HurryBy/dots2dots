use crate::{
    benchmark::wait_peer,
    relay::{RelayConfig, spawn_relay},
    start_node,
};
use d2d_protocol::{config::NodeConfig, frame::NodeId};
use std::time::Duration;

fn config(relay: String) -> NodeConfig {
    NodeConfig {
        relay,
        network: format!("test-{}", rand::random::<u64>()),
        password: "correct-test-password".into(),
        no_tun: true,
        allow_loopback_candidates: true,
        ..Default::default()
    }
}
fn relay_config() -> RelayConfig {
    RelayConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        udp_listen: "127.0.0.1:0".parse().unwrap(),
        quic_listen: "127.0.0.1:0".parse().unwrap(),
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_nodes_nominate_the_secondary_stun_socket_and_exchange_data() {
    secondary_udp_round_trip(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn committed_main_udp_recovers_through_secondary_after_link_loss() {
    secondary_udp_round_trip(true).await;
}

async fn secondary_udp_round_trip(lose_primary: bool) {
    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut c = config(format!("ws://{}/connect", relay.http));
    let initial = if lose_primary { "udp" } else { "relay_tcp" };
    c.transport = Some(initial.into());
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    let aid = NodeId::parse(
        &a.wait_online(Duration::from_secs(20))
            .await
            .unwrap()
            .node_id,
    )
    .unwrap();
    let bid = NodeId::parse(
        &b.wait_online(Duration::from_secs(20))
            .await
            .unwrap()
            .node_id,
    )
    .unwrap();
    for node in [&a, &b] {
        node.block_kind_for_test(d2d_protocol::path::PathKind::Tcp, true)
            .await;
        node.block_kind_for_test(d2d_protocol::path::PathKind::Quic, true)
            .await;
    }
    wait_peer(&a, bid, Some(initial), Duration::from_secs(12))
        .await
        .unwrap();
    if lose_primary {
        agreed_pair(&a, &b, false, Duration::from_secs(12)).await;
    } else {
        for node in [&a, &b] {
            node.candidate_for_test("127.0.0.1:9".parse().unwrap())
                .await
                .unwrap();
        }
    }
    let ap = a.secondary_only_for_test(relay.udp, std::net::Ipv4Addr::LOCALHOST).await;
    let bp = b.secondary_only_for_test(relay.udp, std::net::Ipv4Addr::LOCALHOST).await;
    if !lose_primary {
        for node in [&a, &b] {
            node.force_path_for_test(None).await.unwrap();
        }
    }
    // Losing a committed primary exercises the real keepalive/health timeout.
    let deadline = Duration::from_secs(if lose_primary { 60 } else { 15 });
    let converged = tokio::time::timeout(deadline, async {
        loop {
            if [(&a, ap, bp), (&b, bp, ap)]
                .into_iter()
                .all(|(node, local, remote)| {
                    node.status.borrow().peers.iter().any(|p| {
                        p.selection_revision > 0
                            && p.paths.iter().any(|path| {
                                path.active
                                    && path.transport == "udp"
                                    && path.local_port == local.port()
                                    && path.endpoint == remote.to_string()
                            })
                    })
                })
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    })
    .await;
    if converged.is_err() {
        for node in [&a, &b] {
            let report = node.export_debug().await;
            eprintln!("secondary election: {}", report["negotiation_summary"]);
            for e in report["local"]["events"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| {
                    matches!(
                        e["kind"].as_str(),
                        Some(
                            "selection_rx"
                                | "selection_tx"
                                | "interface_stun_mapping"
                                | "primary_failed"
                        )
                    )
                })
            {
                eprintln!("{}", e);
            }
        }
        panic!("secondary candidate was not paired with its own socket");
    }
    for (src, dst, id) in [(&a, &b, bid), (&b, &a, aid)] {
        src.send_application(id, b"interface-udp".to_vec())
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), dst.inbox.lock().await.recv())
                .await
                .unwrap()
                .unwrap()
                .payload,
            b"interface-udp"
        );
    }
    let report = a.export_debug().await;
    let summary = &report["negotiation_summary"];
    assert!(
        summary["interface_stun_observations"][0]["mappings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|pair| pair[1] == ap.to_string())
    );
    assert!(
        !summary["stun_observations"]
            .as_object()
            .unwrap()
            .values()
            .any(|v| *v == ap.to_string())
    );
    assert!(
        !summary["local_advert"]["quic"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| *v == ap.to_string())
    );
    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_change_preserves_a_healthy_committed_direct_path() {
    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut c = config(format!("ws://{}/connect", relay.http));
    c.transport = Some("udp".into());
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    a.wait_online(Duration::from_secs(20)).await.unwrap();
    let bid = NodeId::parse(
        &b.wait_online(Duration::from_secs(20))
            .await
            .unwrap()
            .node_id,
    )
    .unwrap();
    agreed_pair(&a, &b, false, Duration::from_secs(12)).await;
    let before = a.status.borrow().peers[0].clone();
    a.change_gateway_for_test().await;
    a.send_application(bid, b"after-gateway-change".to_vec())
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), b.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"after-gateway-change"
    );
    let summary = a.export_debug().await;
    let peer = &summary["negotiation_summary"]["peers"][0];
    assert_eq!(peer["active_revision"], before.selection_revision);
    assert_eq!(peer["active_transport"], "udp");
    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provisional_relay_reports_real_data_path_without_pinning_selection() {
    let relay = spawn_relay(relay_config()).await.unwrap();
    let c = config(format!("ws://{}/connect", relay.http));
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    let sa = a.wait_online(Duration::from_secs(40)).await.unwrap();
    let sb = b.wait_online(Duration::from_secs(40)).await.unwrap();
    let bid = NodeId::parse(&sb.node_id).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut status = a.status.clone();
        loop {
            if status.borrow().peers.iter().any(|p| p.connected) {
                break;
            }
            status.changed().await.unwrap();
        }
    }).await.unwrap();
    let peer = a.status.borrow().peers[0].clone();
    assert_eq!(peer.transport.as_deref(), Some("relay_tcp"));
    assert_eq!(peer.selection_revision, 0);
    assert_eq!(peer.primary_changes, 0);
    assert_eq!(a.status.borrow().relay_peers, 1);
    assert!(peer.paths.iter().any(|p| p.transport == "relay_tcp" && p.active && p.healthy));
    // Check real encrypted IP delivery during nomination, not just the label.
    let packet = crate::benchmark::ipv4_packet(sa.local_ip.unwrap().parse().unwrap(), sb.local_ip.unwrap().parse().unwrap(), 1200, 1, 1);
    a.send_ipv4(packet.clone()).await.unwrap();
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), b.inbox.lock().await.recv()).await.unwrap().unwrap().payload, packet);
    agreed_pair(&a, &b, false, Duration::from_secs(12)).await;
    let peer = a.status.borrow().peers[0].clone();
    assert!(!peer.transport.unwrap().starts_with("relay_"));
    assert_eq!(peer.primary_changes, 1);
    // An unavailable explicitly forced test path must not silently show/use relay.
    a.force_path_for_test(Some("unavailable-test-path".into())).await.unwrap();
    let peer = a.status.borrow().peers[0].clone();
    assert!(!peer.connected && peer.transport.is_none());
    assert!(a.send_application(bid, b"must not fallback".to_vec()).await.is_err());
    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_burst_keeps_route_and_delivers_unique_packets() {
    use futures_util::{StreamExt, stream::FuturesUnordered};
    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut c = config(format!("ws://{}/connect", relay.http));
    c.transport = Some("tcp".into());
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    let sa = a.wait_online(Duration::from_secs(40)).await.unwrap();
    let sb = b.wait_online(Duration::from_secs(40)).await.unwrap();
    let bid = NodeId::parse(&sb.node_id).unwrap();
    wait_peer(&a, bid, Some("tcp"), Duration::from_secs(15))
        .await
        .unwrap();
    let aip = sa.local_ip.unwrap().parse().unwrap();
    let bip = sb.local_ip.unwrap().parse().unwrap();
    let inbox = b.inbox.clone();
    let reader = tokio::spawn(async move {
        let mut rx = inbox.lock().await;
        let mut seen = std::collections::HashSet::new();
        while seen.len() < 8192 {
            let packet = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(packet.payload.len(), 1200);
            let seq = u64::from_be_bytes(packet.payload[29..37].try_into().unwrap());
            assert!(
                seq < 8192 && seen.insert(seq),
                "duplicate or invalid packet"
            );
        }
    });
    for batch in 0..64 {
        let mut flight = FuturesUnordered::new();
        for offset in 0..128 {
            flight.push(a.send_ipv4(crate::benchmark::ipv4_packet(
                aip,
                bip,
                1200,
                2,
                batch * 128 + offset,
            )));
        }
        while let Some(result) = flight.next().await {
            result.unwrap();
        }
    }
    reader.await.unwrap();
    wait_peer(&a, bid, Some("tcp"), Duration::from_secs(3))
        .await
        .unwrap();
    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "150-second real socket key-rotation soak"]
async fn rekeys_without_losing_application_packets() {
    let relay = spawn_relay(relay_config()).await.unwrap();
    let c = config(format!("ws://{}/connect", relay.http));
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    let aid = NodeId::parse(
        &a.wait_online(Duration::from_secs(40))
            .await
            .unwrap()
            .node_id,
    )
    .unwrap();
    let bid = NodeId::parse(
        &b.wait_online(Duration::from_secs(40))
            .await
            .unwrap()
            .node_id,
    )
    .unwrap();
    wait_peer(&a, bid, None, Duration::from_secs(12))
        .await
        .unwrap();
    wait_peer(&b, aid, None, Duration::from_secs(12))
        .await
        .unwrap();
    let mut ai = a.inbox.lock().await;
    let mut bi = b.inbox.lock().await;
    let start = std::time::Instant::now();
    let mut packets = 0u64;
    while start.elapsed() < Duration::from_secs(150) {
        let payload = packets.to_be_bytes().to_vec();
        a.send_application(bid, payload.clone()).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), bi.recv())
                .await
                .unwrap()
                .unwrap()
                .payload,
            payload
        );
        b.send_application(aid, payload.clone()).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), ai.recv())
                .await
                .unwrap()
                .unwrap()
                .payload,
            payload
        );
        packets += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.status.borrow().key_rotations >= 1);
    assert!(b.status.borrow().key_rotations >= 1);
    println!(
        "{}",
        serde_json::json!({"duration_seconds":start.elapsed().as_secs_f64(),"round_trips":packets,"lost":0,"a_key_rotations":a.status.borrow().key_rotations,"b_key_rotations":b.status.borrow().key_rotations})
    );
    drop(ai);
    drop(bi);
    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_password_is_rejected_in_named_room() {
    let relay = spawn_relay(relay_config()).await.unwrap();
    let c = config(format!("ws://{}/connect", relay.http));
    let mut other = c.clone();
    other.password = "different-test-password".into();
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();

    let aid = a
        .wait_online(Duration::from_secs(40))
        .await
        .unwrap()
        .node_id;
    let bid = b
        .wait_online(Duration::from_secs(40))
        .await
        .unwrap()
        .node_id;
    let mut outsider = start_node(other).unwrap();
    assert!(outsider.wait_online(Duration::from_secs(15)).await.is_err());
    assert_eq!(outsider.status.borrow().state, "rejected");
    assert!(outsider.status.borrow().message.contains("密码错误"));
    let oid = outsider.status.borrow().node_id.clone();
    wait_peer(
        &a,
        NodeId::parse(&bid).unwrap(),
        None,
        Duration::from_secs(12),
    )
    .await
    .unwrap();
    wait_peer(
        &b,
        NodeId::parse(&aid).unwrap(),
        None,
        Duration::from_secs(12),
    )
    .await
    .unwrap();
    assert!(outsider.status.borrow().peers.is_empty());
    assert_eq!(a.status.borrow().peers.len(), 1);
    assert!(
        a.send_application(NodeId::parse(&oid).unwrap(), b"not authorized".to_vec())
            .await
            .is_err()
    );
    let bad = crate::benchmark::ipv4_packet(
        "10.0.0.99".parse().unwrap(),
        "10.0.0.1".parse().unwrap(),
        64,
        1,
        0,
    );
    assert!(a.send_ipv4(bad).await.is_err());
    a.stop().await;
    b.stop().await;
    outsider.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loss_of_all_direct_paths_falls_back_without_preempting_relay_on_recovery() {
    let relay = spawn_relay(relay_config()).await.unwrap();
    let c = config(format!("ws://{}/connect", relay.http));
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    let aid = NodeId::parse(
        &a.wait_online(Duration::from_secs(40))
            .await
            .unwrap()
            .node_id,
    )
    .unwrap();
    let bid = NodeId::parse(
        &b.wait_online(Duration::from_secs(40))
            .await
            .unwrap()
            .node_id,
    )
    .unwrap();
    wait_peer(&a, bid, None, Duration::from_secs(12))
        .await
        .unwrap();
    wait_peer(&b, aid, None, Duration::from_secs(12))
        .await
        .unwrap();
    a.block_direct_for_test(true).await.unwrap();
    b.block_direct_for_test(true).await.unwrap();
    let mut status = a.status.clone();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if status.borrow().peers.iter().any(|p| {
                p.connected
                    && p.selection_revision > 0
                    && p.transport
                        .as_ref()
                        .is_some_and(|s| s.starts_with("relay_"))
            }) {
                break;
            }
            status.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    a.send_application(bid, b"fallback works".to_vec())
        .await
        .unwrap();
    let mut inbox = b.inbox.lock().await;
    let received = tokio::time::timeout(Duration::from_secs(2), inbox.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.payload, b"fallback works");
    drop(inbox);
    a.block_direct_for_test(false).await.unwrap();
    b.block_direct_for_test(false).await.unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(
        a.status.borrow().peers[0]
            .transport
            .as_ref()
            .unwrap()
            .starts_with("relay_")
    );
    assert_eq!(
        a.status.borrow().peers[0].transport,
        b.status.borrow().peers[0].transport
    );
    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_access_token_is_enforced() {
    let mut rc = relay_config();
    rc.access_token = Some("test-relay-access-token".into());
    let relay = spawn_relay(rc).await.unwrap();
    let mut denied =
        start_node(config(format!("ws://{}/connect#wrong-token", relay.http))).unwrap();
    assert!(denied.wait_online(Duration::from_secs(40)).await.is_err());
    denied.stop().await;
    let mut allowed = start_node(config(format!(
        "ws://{}/connect#test-relay-access-token",
        relay.http
    )))
    .unwrap();
    allowed.wait_online(Duration::from_secs(40)).await.unwrap();
    allowed.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovery_settles_and_stops_alternate_measurements() {
    let relay = spawn_relay(relay_config()).await.unwrap();
    let c = config(format!("ws://{}/connect", relay.http));
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    a.wait_online(Duration::from_secs(40)).await.unwrap();
    b.wait_online(Duration::from_secs(40)).await.unwrap();
    let mut status = a.status.clone();
    tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            if status
                .borrow()
                .peers
                .first()
                .is_some_and(|p| p.discovery_complete && p.connected)
            {
                break;
            }
            status.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    let before = status.borrow().peers[0].clone();
    tokio::time::sleep(Duration::from_secs(12)).await;
    let after = status.borrow().peers[0].clone();
    assert_eq!(
        before.discovery_probes_sent, after.discovery_probes_sent,
        "alternate measurements continued after selection"
    );
    assert_eq!(before.transport, after.transport);
    assert_eq!(
        before.rtt_ms, after.rtt_ms,
        "keepalive must not rescore latency"
    );
    assert!(after.connected && after.discovery_complete);
    assert!(after.keepalives_sent > before.keepalives_sent);
    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_observed_source_port_replaces_stale_candidate() {
    use tokio::net::UdpSocket;
    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut c = config(format!("ws://{}/connect", relay.http));
    c.transport = Some("udp".into());
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    let sa = a.wait_online(Duration::from_secs(40)).await.unwrap();
    let sb = b.wait_online(Duration::from_secs(40)).await.unwrap();
    let a_addr = a.udp_address_for_test().await;
    let b_addr = b.udp_address_for_test().await;
    let advertised = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let translated = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let candidate = advertised.local_addr().unwrap();
    let actual = translated.local_addr().unwrap();
    // All packets pass real sockets and the normal encrypted engine. The
    // proxy makes the reply's source port differ from the advertised mapping.
    let proxy = tokio::spawn(async move {
        let mut front = [0u8; 4096];
        let mut back = [0u8; 4096];
        loop {
            tokio::select! {
                result=advertised.recv_from(&mut front)=>{let (n,_)=result.unwrap();translated.send_to(&front[..n],b_addr).await.unwrap();},
                result=translated.recv_from(&mut back)=>{let (n,source)=result.unwrap();let dest=if source==b_addr{a_addr}else{b_addr};translated.send_to(&back[..n],dest).await.unwrap();}
            }
        }
    });
    a.candidate_for_test(blackhole.local_addr().unwrap())
        .await
        .unwrap();
    b.candidate_for_test(candidate).await.unwrap();
    let aid = NodeId::parse(&sa.node_id).unwrap();
    let bid = NodeId::parse(&sb.node_id).unwrap();
    let mut status = a.status.clone();
    tokio::time::timeout(Duration::from_secs(18), async {
        loop {
            if status.borrow().peers.iter().any(|p| {
                p.connected
                    && p.transport.as_deref() == Some("udp")
                    && p.endpoint.as_deref() == Some(&actual.to_string())
            }) {
                break;
            }
            status.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    wait_peer(&b, aid, Some("udp"), Duration::from_secs(12))
        .await
        .unwrap();
    a.send_application(bid, b"mapped-source-confirmed".to_vec())
        .await
        .unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(2), b.inbox.lock().await.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(packet.payload, b"mapped-source-confirmed");
    a.stop().await;
    b.stop().await;
    relay.stop().await;
    proxy.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_address_dependent_nat_with_port_filter_uses_socket_array() {
    use crate::nat_fixture::Gateway;
    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut c = config(format!("ws://{}/connect", relay.http));
    c.transport = Some("udp".into());
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    let sa = a.wait_online(Duration::from_secs(40)).await.unwrap();
    let sb = b.wait_online(Duration::from_secs(40)).await.unwrap();
    let aid = NodeId::parse(&sa.node_id).unwrap();
    let bid = NodeId::parse(&sb.node_id).unwrap();
    // Wait for initial session, then replace all candidate paths with isolated
    // NAT external IPs. Ordinary direct UDP is blackholed by the test adapter.
    wait_peer(&a, bid, Some("udp"), Duration::from_secs(12))
        .await
        .unwrap();
    let ga = Gateway::new("127.0.0.2".parse().unwrap()).await;
    let gb = Gateway::new("127.0.0.3".parse().unwrap()).await;
    a.punch_fixture(ga.clone(), false).await;
    b.punch_fixture(gb.clone(), false).await;
    a.candidate_for_test("127.0.0.2:19001".parse().unwrap())
        .await
        .unwrap();
    b.candidate_for_test("127.0.0.3:19001".parse().unwrap())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    a.punch_fixture(ga.clone(), true).await;
    b.punch_fixture(gb.clone(), true).await;
    let ready = tokio::time::timeout(Duration::from_secs(22), async {
        loop {
            let ready_a = a.status.borrow().peers.iter().any(|p| {
                p.connected
                    && p.transport.as_deref() == Some("udp")
                    && p.endpoint
                        .as_ref()
                        .is_some_and(|s| s.starts_with("127.0.0.3:"))
            });
            let ready_b = b.status.borrow().peers.iter().any(|p| {
                p.connected
                    && p.transport.as_deref() == Some("udp")
                    && p.endpoint
                        .as_ref()
                        .is_some_and(|s| s.starts_with("127.0.0.2:"))
            });
            if ready_a && ready_b {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(
        ready.is_ok(),
        "A {:?}\nB {:?}",
        a.status.borrow().peers,
        b.status.borrow().peers
    );
    assert!(
        a.status.borrow().peers[0]
            .paths
            .iter()
            .any(|p| p.active && p.local_port != 0)
    );
    assert!(
        b.status.borrow().peers[0]
            .paths
            .iter()
            .any(|p| p.active && p.local_port != 0)
    );
    a.send_application(bid, b"dual-symmetric-a-to-b".to_vec())
        .await
        .unwrap();
    b.send_application(aid, b"dual-symmetric-b-to-a".to_vec())
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), b.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"dual-symmetric-a-to-b"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), a.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"dual-symmetric-b-to-a"
    );
    a.stop().await;
    b.stop().await;
    relay.stop().await;
    ga.cancel.cancel();
    gb.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn asymmetric_cone_sniper_punches_four_blade_random_symmetric_cgnat() {
    four_blade_round_trip(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cone_and_four_blade_address_port_dependent_nat_exchange_encrypted_data() {
    four_blade_round_trip(true).await;
}

async fn four_blade_round_trip(apdm: bool) {
    use crate::nat_fixture::Gateway;
    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut c = config(format!("ws://{}/connect", relay.http));
    c.transport = Some("udp".into());
    let mut cone = start_node(c.clone()).unwrap();
    let mut sym = start_node(c).unwrap();
    let s_cone = cone.wait_online(Duration::from_secs(40)).await.unwrap();
    let s_sym = sym.wait_online(Duration::from_secs(40)).await.unwrap();
    let cone_id = NodeId::parse(&s_cone.node_id).unwrap();
    let sym_id = NodeId::parse(&s_sym.node_id).unwrap();
    wait_peer(&cone, sym_id, Some("udp"), Duration::from_secs(12))
        .await
        .unwrap();

    // Replicate real-world failure case:
    // - `cone`: Port-Restricted Cone NAT (`127.0.0.2`, EIM + strict port-restricted filter)
    // - `sym`:  4-Blade Random-Port Symmetric CGNAT (`127.0.0.{3,4,5,6}`, unpredictable OS ports)
    let g_cone = Gateway::new_port_restricted_cone("127.0.0.2".parse().unwrap()).await;
    let blades = vec![
        "127.0.0.3".parse().unwrap(),
        "127.0.0.4".parse().unwrap(),
        "127.0.0.5".parse().unwrap(),
        "127.0.0.6".parse().unwrap(),
    ];
    let g_sym = if apdm {
        use crate::nat_fixture::Dependency::AddressPort;
        Gateway::configured(blades, AddressPort, AddressPort)
    } else {
        Gateway::new_multi_blade_cgnat(blades).await
    };
    cone.candidate_for_test("127.0.0.2:19001".parse().unwrap())
        .await
        .unwrap();
    sym.candidate_for_test("127.0.0.3:19001".parse().unwrap())
        .await
        .unwrap();
    cone.punch_fixture(g_cone.clone(), false).await;
    sym.punch_fixture(g_sym.clone(), false).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    cone.punch_fixture(g_cone.clone(), true).await;
    sym.punch_fixture(g_sym.clone(), true).await;

    let ready = tokio::time::timeout(Duration::from_secs(32), async {
        loop {
            let ready_cone = cone.status.borrow().peers.iter().any(|p| {
                p.connected
                    && p.transport.as_deref() == Some("udp")
                    && p.endpoint.as_ref().is_some_and(|s| {
                        s.starts_with("127.0.0.3:")
                            || s.starts_with("127.0.0.4:")
                            || s.starts_with("127.0.0.5:")
                            || s.starts_with("127.0.0.6:")
                    })
            });
            let ready_sym = sym.status.borrow().peers.iter().any(|p| {
                p.connected
                    && p.transport.as_deref() == Some("udp")
                    && p.endpoint
                        .as_ref()
                        .is_some_and(|s| s.starts_with("127.0.0.2:"))
            });
            if ready_cone && ready_sym {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(
        ready.is_ok(),
        "Cone={:?}\nSym={:?}",
        cone.status.borrow().peers,
        sym.status.borrow().peers
    );

    cone.send_application(sym_id, b"sniper-to-4blade-cgnat".to_vec())
        .await
        .unwrap();
    sym.send_application(cone_id, b"4blade-cgnat-to-sniper".to_vec())
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), sym.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"sniper-to-4blade-cgnat"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), cone.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"4blade-cgnat-to-sniper"
    );

    cone.stop().await;
    sym.stop().await;
    relay.stop().await;
    g_cone.cancel.cancel();
    g_sym.cancel.cancel();
}

async fn agreed_pair(
    a: &crate::NodeHandle,
    b: &crate::NodeHandle,
    settled: bool,
    timeout: Duration,
) {
    tokio::time::timeout(timeout, async {
        loop {
            let x = a.status.borrow().clone();
            let y = b.status.borrow().clone();
            if let (Some(x), Some(y)) = (x.peers.first(), y.peers.first()) {
                if x.connected
                    && y.connected
                    && x.transport == y.transport
                    && x.selection_revision > 0
                    && x.selection_revision == y.selection_revision
                    && (!settled || (x.discovery_complete && y.discovery_complete))
                {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("peers did not agree on one primary");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn primary_is_shared_backups_survive_idle_and_only_failure_switches() {
    use d2d_protocol::path::PathKind;
    let relay = spawn_relay(relay_config()).await.unwrap();
    let c = config(format!("ws://{}/connect", relay.http));
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    a.wait_online(Duration::from_secs(40)).await.unwrap();
    b.wait_online(Duration::from_secs(40)).await.unwrap();
    agreed_pair(&a, &b, true, Duration::from_secs(45)).await;
    let initial = a.status.borrow().peers[0].clone();
    assert!(!initial.transport.as_ref().unwrap().starts_with("relay_"));
    // Beyond both TCP's 35-second read timeout and scheduler's old expiry.
    tokio::time::sleep(Duration::from_secs(37)).await;
    for handle in [&a, &b] {
        let status = handle.status.borrow();
        let p = &status.peers[0];
        assert_eq!(p.transport, initial.transport);
        assert_eq!(p.primary_changes, 1);
        assert!(p.paths.iter().any(|p| p.transport == "udp" && p.healthy));
        assert!(p.paths.iter().any(|p| p.transport == "quic" && p.healthy));
    }
    a.candidates_changed_for_test().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(b.status.borrow().peers[0].transport, initial.transport);
    assert_eq!(b.status.borrow().peers[0].primary_changes, 1);
    let failed = match initial.transport.as_deref().unwrap() {
        "udp" => PathKind::Udp,
        "quic" => PathKind::Quic,
        "tcp" => PathKind::Tcp,
        _ => unreachable!(),
    };
    // Only the follower observes failure first; both must select the fallback.
    let aid = NodeId::parse(&a.status.borrow().node_id).unwrap();
    let bid = NodeId::parse(&b.status.borrow().node_id).unwrap();
    let follower = if aid > bid { &a } else { &b };
    follower.block_kind_for_test(failed, true).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    agreed_pair(&a, &b, false, Duration::from_secs(12)).await;
    let after = a.status.borrow().peers[0].clone();
    assert_ne!(after.transport, initial.transport);
    assert_eq!(after.primary_changes, 2);
    a.send_application(bid, b"after-failure".to_vec())
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), b.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"after-failure"
    );
    follower.block_kind_for_test(failed, false).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(a.status.borrow().peers[0].transport, after.transport);
    assert_eq!(b.status.borrow().peers[0].transport, after.transport);
    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn either_identity_can_join_first_after_delayed_vpn_readiness() {
    use d2d_protocol::crypto::Identity;
    let relay = spawn_relay(relay_config()).await.unwrap();
    let temp = std::env::temp_dir().join(format!("d2d-order-{}", rand::random::<u64>()));
    std::fs::create_dir(&temp).unwrap();
    let ap = temp.join("a.key");
    let bp = temp.join("b.key");
    let ai = Identity::load_or_create(&ap).unwrap();
    let bi = Identity::load_or_create(&bp).unwrap();
    let (low, high) = if ai.id < bi.id { (ap, bp) } else { (bp, ap) };
    for first_low in [true, false] {
        let mut first = config(format!("ws://{}/connect", relay.http));
        first.identity_path = Some(
            if first_low { &low } else { &high }
                .to_string_lossy()
                .into_owned(),
        );
        let mut second = first.clone();
        second.identity_path = Some(
            if first_low { &high } else { &low }
                .to_string_lossy()
                .into_owned(),
        );
        second.node_name = format!("delayed-vpn-{}", rand::random::<u64>());
        crate::node::delay_start_for_test(&second.node_name, Duration::from_secs(15));
        let mut a = start_node(first).unwrap();
        a.wait_online(Duration::from_secs(40)).await.unwrap();
        let mut b = start_node(second).unwrap();
        b.wait_online(Duration::from_secs(40)).await.unwrap();
        agreed_pair(&a, &b, false, Duration::from_secs(12)).await;
        assert!(
            !a.status.borrow().peers[0]
                .transport
                .as_ref()
                .unwrap()
                .starts_with("relay_")
        );
        let bid = NodeId::parse(&b.status.borrow().node_id).unwrap();
        a.send_application(bid, b"both-join-orders".to_vec())
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), b.inbox.lock().await.recv())
                .await
                .unwrap()
                .unwrap()
                .payload,
            b"both-join-orders"
        );
        a.stop().await;
        b.stop().await;
    }
    relay.stop().await;
    std::fs::remove_file(low).unwrap();
    std::fs::remove_file(high).unwrap();
    std::fs::remove_dir(temp).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn export_contains_both_peers_without_credentials() {
    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut c = config(format!("ws://{}/connect", relay.http));
    c.transport = Some("relay_tcp".into());
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    let sa = a.wait_online(Duration::from_secs(40)).await.unwrap();
    let sb = b.wait_online(Duration::from_secs(40)).await.unwrap();
    agreed_pair(&a, &b, false, Duration::from_secs(15)).await;
    tokio::time::sleep(Duration::from_secs(7)).await;
    let exported = a.export_debug().await;
    assert_eq!(exported["room"]["available"], true);
    assert_eq!(exported["schema"], 2);
    assert_eq!(exported["negotiation_summary"]["node_id"], sa.node_id);
    let room_events = exported["room"]["events"].as_array().unwrap();
    let summary_nodes: std::collections::HashSet<&str> = room_events
        .iter()
        .filter(|e| {
            e["kind"] == "client" && e["detail"]["kind"] == "peer_negotiation_summary"
        })
        .filter_map(|e| e["node"].as_str())
        .collect();
    assert!(
        summary_nodes.contains(sa.node_id.as_str())
            && summary_nodes.contains(sb.node_id.as_str()),
        "both peers must upload peer_negotiation_summary on DebugCollect: {summary_nodes:?}"
    );
    let text = exported.to_string();
    assert!(text.contains(&sa.node_id) && text.contains(&sb.node_id));
    assert!(
        !text.contains("correct-test-password")
            && !text.contains("credential")
            && !text.contains("session_token")
    );
    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_fallback_automatically_upgrades_back_to_direct_after_cooldown() {
    let relay = spawn_relay(relay_config()).await.unwrap();
    let c = config(format!("ws://{}/connect", relay.http));
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    let aid = NodeId::parse(&a.wait_online(Duration::from_secs(40)).await.unwrap().node_id).unwrap();
    let bid = NodeId::parse(&b.wait_online(Duration::from_secs(40)).await.unwrap().node_id).unwrap();
    wait_peer(&a, bid, None, Duration::from_secs(12)).await.unwrap();
    wait_peer(&b, aid, None, Duration::from_secs(12)).await.unwrap();

    // Force direct-path failure so both commit a server relay primary.
    a.block_direct_for_test(true).await.unwrap();
    b.block_direct_for_test(true).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let ta = a.status.borrow().peers.first().and_then(|p| p.transport.clone());
            let tb = b.status.borrow().peers.first().and_then(|p| p.transport.clone());
            if ta.as_deref().is_some_and(|s| s.starts_with("relay_")) && ta == tb {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();

    // Restore direct connectivity: after the 12-second anti-flap hold, background
    // P2P discovery must automatically upgrade the live relay primary back to direct!
    a.block_direct_for_test(false).await.unwrap();
    b.block_direct_for_test(false).await.unwrap();
    tokio::time::timeout(Duration::from_secs(24), async {
        loop {
            let pa = a.status.borrow().peers.first().cloned();
            let pb = b.status.borrow().peers.first().cloned();
            if let (Some(pa), Some(pb)) = (pa, pb) {
                if pa.connected
                    && pb.connected
                    && pa.selection_revision == pb.selection_revision
                    && pa.transport == pb.transport
                    && pa
                        .transport
                        .as_deref()
                        .is_some_and(|t| matches!(t, "udp" | "quic" | "tcp"))
                {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .expect("relay primary did not upgrade back to direct after cooldown");

    a.send_application(bid, b"upgraded-direct".to_vec()).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), b.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"upgraded-direct"
    );
    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_node_peer_relay_forwards_end_to_end_encrypted_packets() {
    let relay = spawn_relay(relay_config()).await.unwrap();
    let c_cfg = config(format!("ws://{}/connect", relay.http));
    let mut a = start_node(c_cfg.clone()).unwrap();
    let mut b = start_node(c_cfg.clone()).unwrap();
    let mut c = start_node(c_cfg).unwrap();

    let sa = a.wait_online(Duration::from_secs(40)).await.unwrap();
    let sb = b.wait_online(Duration::from_secs(40)).await.unwrap();
    let sc = c.wait_online(Duration::from_secs(40)).await.unwrap();
    let aid = NodeId::parse(&sa.node_id).unwrap();
    let bid = NodeId::parse(&sb.node_id).unwrap();
    let cid = NodeId::parse(&sc.node_id).unwrap();

    // Block direct paths ONLY between A and B; A <-> C and B <-> C remain direct.
    a.block_peer_direct_for_test(bid, true).await.unwrap();
    b.block_peer_direct_for_test(aid, true).await.unwrap();

    // Wait for C to establish direct links with both A and B.
    wait_peer(&c, aid, None, Duration::from_secs(12)).await.unwrap();
    wait_peer(&c, bid, None, Duration::from_secs(12)).await.unwrap();

    // A and B must automatically select PeerRelay(C) over server relay!
    let res = tokio::time::timeout(Duration::from_secs(26), async {
        loop {
            let pa = a
                .status
                .borrow()
                .peers
                .iter()
                .find(|p| p.id == sb.node_id)
                .cloned();
            let pb = b
                .status
                .borrow()
                .peers
                .iter()
                .find(|p| p.id == sa.node_id)
                .cloned();
            if let (Some(pa), Some(pb)) = (pa, pb) {
                if pa.transport.as_deref() == Some("peer_relay")
                    && pb.transport.as_deref() == Some("peer_relay")
                    && pa.endpoint.as_deref() == Some(&cid.to_string())
                    && pa.selection_revision > 0
                    && pa.selection_revision == pb.selection_revision
                {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await;
    assert!(
        res.is_ok(),
        "A={:?}\nB={:?}\nC={:?}",
        a.status.borrow().peers,
        b.status.borrow().peers,
        c.status.borrow().peers
    );

    // Verify 1200-byte IP packet fragmentation + E2E Noise delivery through PeerRelay(C)!
    let aip = sa.local_ip.unwrap().parse().unwrap();
    let bip = sb.local_ip.unwrap().parse().unwrap();
    let ip_pkt = crate::benchmark::ipv4_packet(aip, bip, 1200, 9, 42);
    a.send_ipv4(ip_pkt.clone()).await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(3), b.inbox.lock().await.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.source, aid);
    assert_eq!(received.payload, ip_pkt);

    a.stop().await;
    b.stop().await;
    c.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_pba64_cgnat_punches_direct_udp_via_profiled_port_blocks() {
    use crate::nat_fixture::Gateway;
    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut c = config(format!("ws://{}/connect", relay.http));
    c.transport = Some("udp".into());
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    let sa = a.wait_online(Duration::from_secs(40)).await.unwrap();
    let sb = b.wait_online(Duration::from_secs(40)).await.unwrap();
    let aid = NodeId::parse(&sa.node_id).unwrap();
    let bid = NodeId::parse(&sb.node_id).unwrap();
    wait_peer(&a, bid, Some("udp"), Duration::from_secs(12))
        .await
        .unwrap();

    // Both peers sit behind ISP CGNATs allocating shuffled (non-monotonic) ports
    // inside disjoint 64-port PBA subscriber blocks with strict port-restricted filters.
    let ga = Gateway::new_pba64_cgnat("127.0.0.2".parse().unwrap()).await;
    let gb = Gateway::new_pba64_cgnat("127.0.0.3".parse().unwrap()).await;
    a.punch_fixture(ga.clone(), false).await;
    b.punch_fixture(gb.clone(), false).await;
    a.candidate_for_test("127.0.0.2:19001".parse().unwrap())
        .await
        .unwrap();
    b.candidate_for_test("127.0.0.3:19001".parse().unwrap())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    a.punch_fixture(ga.clone(), true).await;
    b.punch_fixture(gb.clone(), true).await;

    let ready = tokio::time::timeout(Duration::from_secs(24), async {
        loop {
            let ready_a = a.status.borrow().peers.iter().any(|p| {
                p.connected
                    && p.transport.as_deref() == Some("udp")
                    && p.endpoint
                        .as_ref()
                        .is_some_and(|s| s.starts_with("127.0.0.3:"))
            });
            let ready_b = b.status.borrow().peers.iter().any(|p| {
                p.connected
                    && p.transport.as_deref() == Some("udp")
                    && p.endpoint
                        .as_ref()
                        .is_some_and(|s| s.starts_with("127.0.0.2:"))
            });
            if ready_a && ready_b {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(
        ready.is_ok(),
        "PBA-64 punch failed:\nA={:?}\nB={:?}",
        a.status.borrow().peers,
        b.status.borrow().peers
    );

    a.send_application(bid, b"pba64-cgnat-a-to-b".to_vec())
        .await
        .unwrap();
    b.send_application(aid, b"pba64-cgnat-b-to-a".to_vec())
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), b.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"pba64-cgnat-a-to-b"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), a.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"pba64-cgnat-b-to-a"
    );

    a.stop().await;
    b.stop().await;
    relay.stop().await;
    ga.cancel.cancel();
    gb.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_udp_stun_and_cooperative_tcp_punch_sync_work_end_to_end() {
    let relay = spawn_relay(relay_config()).await.unwrap();

    // 1. Verify built-in RFC 5389 STUN responder on D2D UDP relay port (fallback when :3478 is blocked).
    let probe_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let expected_local = probe_sock.local_addr().unwrap();
    let (txid, req) = d2d_protocol::stun::binding_request();
    probe_sock.send_to(&req, relay.udp).await.unwrap();
    let mut buf = [0u8; 128];
    let (n, from) = tokio::time::timeout(Duration::from_secs(3), probe_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, relay.udp);
    let mapped = d2d_protocol::stun::parse_response(&buf[..n], &txid).unwrap();
    assert_eq!(mapped, expected_local);

    // 2. Verify end-to-end `NAT_PROFILE_MSG` + `TCP_PUNCH_SYNC` stride-predicted direct TCP punch!
    let mut c = config(format!("ws://{}/connect", relay.http));
    c.transport = Some("tcp".into());
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    let sa = a.wait_online(Duration::from_secs(40)).await.unwrap();
    let sb = b.wait_online(Duration::from_secs(40)).await.unwrap();
    let aid = NodeId::parse(&sa.node_id).unwrap();
    let bid = NodeId::parse(&sb.node_id).unwrap();
    wait_peer(&a, bid, Some("tcp"), Duration::from_secs(15))
        .await
        .unwrap();

    // Shift both peers' advertised TCP ports to unbound base ports while publishing their
    // exact sequential `tcp_step` via `NAT_PROFILE_MSG` + `TCP_PUNCH_SYNC`.
    let (real_a, shifted_a, _step_a) = a.tcp_shift_fixture_for_test().await;
    let (real_b, shifted_b, _step_b) = b.tcp_shift_fixture_for_test().await;
    assert_ne!(real_a, shifted_a.port());
    assert_ne!(real_b, shifted_b.port());

    let converged = tokio::time::timeout(Duration::from_secs(24), async {
        loop {
            let pa = a.status.borrow().peers.first().cloned();
            let pb = b.status.borrow().peers.first().cloned();
            if let (Some(pa), Some(pb)) = (pa, pb) {
                if pa.connected
                    && pb.connected
                    && pa.transport.as_deref() == Some("tcp")
                    && pb.transport.as_deref() == Some("tcp")
                    && pa.selection_revision > 0
                    && pa.selection_revision == pb.selection_revision
                    && pa.primary_changes >= 2
                    && pb.primary_changes >= 2
                {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(
        converged.is_ok(),
        "TCP_PUNCH_SYNC stride recovery failed:\nA={:?}\nB={:?}",
        a.status.borrow().peers,
        b.status.borrow().peers
    );

    a.send_application(bid, b"tcp-punch-sync-verified".to_vec())
        .await
        .unwrap();
    b.send_application(aid, b"tcp-punch-sync-ack".to_vec())
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), b.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"tcp-punch-sync-verified"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), a.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"tcp-punch-sync-ack"
    );

    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn version_propagation_and_single_relay_no_standby_keepalive() {
    let relay = spawn_relay(relay_config()).await.unwrap();
    let c = config(format!("ws://{}/connect", relay.http));
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    let sa = a.wait_online(Duration::from_secs(40)).await.unwrap();
    let sb = b.wait_online(Duration::from_secs(40)).await.unwrap();
    assert_eq!(sa.client_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(sa.relay_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(sb.client_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(sb.relay_version, env!("CARGO_PKG_VERSION"));

    let aid = NodeId::parse(&sa.node_id).unwrap();
    let bid = NodeId::parse(&sb.node_id).unwrap();
    agreed_pair(&a, &b, false, Duration::from_secs(15)).await;

    let peer_on_a = a.status.borrow().peers[0].clone();
    assert_eq!(peer_on_a.version, env!("CARGO_PKG_VERSION"));
    assert!(
        !peer_on_a.paths.iter().any(|p| p.transport.starts_with("relay_")),
        "direct-pinned peer must not keep standby relay paths alive: {:?}",
        peer_on_a.paths
    );

    // Force RelayUdp and verify RelayTcp / RelayQuic are NOT kept alive in standby.
    a.force_path_for_test(Some("relay_udp".into())).await.unwrap();
    b.force_path_for_test(Some("relay_udp".into())).await.unwrap();
    wait_peer(&a, bid, Some("relay_udp"), Duration::from_secs(12))
        .await
        .unwrap();
    wait_peer(&b, aid, Some("relay_udp"), Duration::from_secs(12))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let pa = a.status.borrow().peers[0].clone();
            if pa.selection_revision > 0 && pa.transport.as_deref() == Some("relay_udp") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    let pa = a.status.borrow().peers[0].clone();
    assert!(
        pa.paths.iter().any(|p| p.transport == "relay_udp" && p.active)
            && pa
                .paths
                .iter()
                .filter(|p| p.transport.starts_with("relay_"))
                .all(|p| p.transport == "relay_udp"),
        "only the selected relay path may stay alive without standby TCP/QUIC relays, got: {:?}",
        pa.paths
    );

    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_stack_ipv6_overlay_delivers_packets_and_rejects_spoofing() {
    let relay = spawn_relay(relay_config()).await.unwrap();
    let c = config(format!("ws://{}/connect", relay.http));
    let mut a = start_node(c.clone()).unwrap();
    let mut b = start_node(c).unwrap();
    let sa = a.wait_online(Duration::from_secs(40)).await.unwrap();
    let sb = b.wait_online(Duration::from_secs(40)).await.unwrap();
    let bid = NodeId::parse(&sb.node_id).unwrap();
    wait_peer(&a, bid, None, Duration::from_secs(15))
        .await
        .unwrap();

    let a_v6: std::net::Ipv6Addr = sa.local_ipv6.expect("local_ipv6 assigned").parse().unwrap();
    let b_v6: std::net::Ipv6Addr = sb.local_ipv6.expect("peer_ipv6 assigned").parse().unwrap();
    assert_ne!(a_v6, b_v6);
    assert_eq!(a_v6.segments()[0] & 0xfe00, 0xfc00);

    let payload = b"ipv6-overlay-e2e-payload";
    let mut pkt = Vec::with_capacity(40 + payload.len());
    pkt.extend_from_slice(&[0x60, 0, 0, 0]);
    pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt.push(59);
    pkt.push(64);
    pkt.extend_from_slice(&a_v6.octets());
    pkt.extend_from_slice(&b_v6.octets());
    pkt.extend_from_slice(payload);

    a.send_ip(pkt.clone()).await.unwrap();
    let rx = tokio::time::timeout(Duration::from_secs(3), b.inbox.lock().await.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx.payload, pkt);

    let mut spoofed = pkt.clone();
    spoofed[23] ^= 0xff;
    assert!(a.send_ip(spoofed).await.is_err());

    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tap_layer2_ethernet_bridging_mac_learning_and_tun_proxy_arp_interop() {
    use d2d_protocol::{config::TunnelMode, frame::parse_mac};

    let relay = spawn_relay(relay_config()).await.unwrap();
    let base = config(format!("ws://{}/connect", relay.http));

    let mut cfg_tap_a = base.clone();
    cfg_tap_a.node_name = "tap-a".into();
    cfg_tap_a.dev_mode = TunnelMode::Tap;

    let mut cfg_tap_b = base.clone();
    cfg_tap_b.node_name = "tap-b".into();
    cfg_tap_b.dev_mode = TunnelMode::Tap;

    let mut cfg_tun_c = base;
    cfg_tun_c.node_name = "tun-c".into();
    cfg_tun_c.dev_mode = TunnelMode::Tun;

    let mut tap_a = start_node(cfg_tap_a).unwrap();
    let mut tap_b = start_node(cfg_tap_b).unwrap();
    let mut tun_c = start_node(cfg_tun_c).unwrap();

    let sa = tap_a.wait_online(Duration::from_secs(40)).await.unwrap();
    let sb = tap_b.wait_online(Duration::from_secs(40)).await.unwrap();
    let sc = tun_c.wait_online(Duration::from_secs(40)).await.unwrap();

    let id_b = NodeId::parse(&sb.node_id).unwrap();
    let id_c = NodeId::parse(&sc.node_id).unwrap();
    wait_peer(&tap_a, id_b, None, Duration::from_secs(15)).await.unwrap();
    wait_peer(&tap_a, id_c, None, Duration::from_secs(15)).await.unwrap();
    wait_peer(&tap_b, NodeId::parse(&sa.node_id).unwrap(), None, Duration::from_secs(15))
        .await
        .unwrap();
    wait_peer(&tun_c, NodeId::parse(&sa.node_id).unwrap(), None, Duration::from_secs(15))
        .await
        .unwrap();

    let mac_a = parse_mac(sa.local_mac.as_deref().unwrap()).unwrap();
    let mac_b = parse_mac(sb.local_mac.as_deref().unwrap()).unwrap();
    let mac_c = parse_mac(sc.local_mac.as_deref().unwrap()).unwrap();

    // 1. Full 1514-byte L2 Ethernet frame (custom EtherType 0x88b5) between TAP A and TAP B
    let mut big_eth = Vec::with_capacity(1514);
    big_eth.extend_from_slice(&mac_b);
    big_eth.extend_from_slice(&mac_a);
    big_eth.extend_from_slice(&0x88b5u16.to_be_bytes());
    big_eth.extend((0..1500).map(|i| (i % 251) as u8));
    tap_a.send_ethernet(big_eth.clone()).await.unwrap();
    let rx_b = tokio::time::timeout(Duration::from_secs(3), tap_b.inbox.lock().await.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx_b.payload, big_eth);

    // 2. Dynamic MAC learning: Bridged container behind TAP B sends from secondary MAC `02:bb:cc:dd:ee:01`
    let container_mac = [0x02, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    let mut from_container = Vec::new();
    from_container.extend_from_slice(&mac_a);
    from_container.extend_from_slice(&container_mac);
    from_container.extend_from_slice(&0x88b5u16.to_be_bytes());
    from_container.extend_from_slice(b"bridged-vm-hello");
    tap_b.send_ethernet(from_container.clone()).await.unwrap();
    let rx_a = tokio::time::timeout(Duration::from_secs(3), tap_a.inbox.lock().await.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx_a.payload, from_container);

    let mut reply_to_container = Vec::new();
    reply_to_container.extend_from_slice(&container_mac);
    reply_to_container.extend_from_slice(&mac_a);
    reply_to_container.extend_from_slice(&0x88b5u16.to_be_bytes());
    reply_to_container.extend_from_slice(b"bridged-vm-ack");
    tap_a.send_ethernet(reply_to_container.clone()).await.unwrap();
    let rx_b2 = tokio::time::timeout(Duration::from_secs(3), tap_b.inbox.lock().await.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx_b2.payload, reply_to_container);

    // 3. Proxy ARP on TAP A for L3-only TUN peer C + L2<->L3 seamless translation
    let ip_a: std::net::Ipv4Addr = sa.local_ip.unwrap().parse().unwrap();
    let ip_c: std::net::Ipv4Addr = sc.local_ip.unwrap().parse().unwrap();
    let mut arp_req = Vec::with_capacity(42);
    arp_req.extend_from_slice(&[0xff; 6]);
    arp_req.extend_from_slice(&mac_a);
    arp_req.extend_from_slice(&0x0806u16.to_be_bytes());
    arp_req.extend_from_slice(&[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01]);
    arp_req.extend_from_slice(&mac_a);
    arp_req.extend_from_slice(&ip_a.octets());
    arp_req.extend_from_slice(&[0u8; 6]);
    arp_req.extend_from_slice(&ip_c.octets());
    tap_a.send_ethernet(arp_req).await.unwrap();

    let arp_reply = tokio::time::timeout(Duration::from_secs(3), tap_a.inbox.lock().await.recv())
        .await
        .unwrap()
        .unwrap()
        .payload;
    assert_eq!(&arp_reply[12..14], &0x0806u16.to_be_bytes());
    assert_eq!(&arp_reply[20..22], &[0x00, 0x02]);
    assert_eq!(&arp_reply[22..28], &mac_c);

    let l3_pkt = crate::benchmark::ipv4_packet(ip_a, ip_c, 128, 7, 42);
    let mut eth_ipv4 = Vec::with_capacity(14 + l3_pkt.len());
    eth_ipv4.extend_from_slice(&mac_c);
    eth_ipv4.extend_from_slice(&mac_a);
    eth_ipv4.extend_from_slice(&0x0800u16.to_be_bytes());
    eth_ipv4.extend_from_slice(&l3_pkt);
    tap_a.send_ethernet(eth_ipv4).await.unwrap();
    let rx_c = tokio::time::timeout(Duration::from_secs(3), tun_c.inbox.lock().await.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx_c.payload, l3_pkt);

    let l3_back = crate::benchmark::ipv4_packet(ip_c, ip_a, 128, 8, 43);
    tun_c.send_ip(l3_back.clone()).await.unwrap();
    let rx_a_from_c = tokio::time::timeout(Duration::from_secs(3), tap_a.inbox.lock().await.recv())
        .await
        .unwrap()
        .unwrap()
        .payload;
    assert_eq!(&rx_a_from_c[0..6], &mac_a);
    assert_eq!(&rx_a_from_c[6..12], &mac_c);
    assert_eq!(&rx_a_from_c[12..14], &0x0800u16.to_be_bytes());
    assert_eq!(&rx_a_from_c[14..], l3_back.as_slice());

    tap_a.stop().await;
    tap_b.stop().await;
    tun_c.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn internet_exit_node_routes_external_udp_and_tcp_end_to_end() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_target = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        if let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let mut out = b"udp-exit:".to_vec();
            out.extend_from_slice(&buf[..n]);
            let _ = udp_echo.send_to(&out, peer).await;
        }
    });

    let tcp_echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_target = tcp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = tcp_echo.accept().await {
            let mut buf = [0u8; 512];
            if let Ok(n) = s.read(&mut buf).await {
                let mut out = b"tcp-exit:".to_vec();
                out.extend_from_slice(&buf[..n]);
                let _ = s.write_all(&out).await;
            }
        }
    });

    let relay = spawn_relay(relay_config()).await.unwrap();
    let base = config(format!("ws://{}/connect", relay.http));

    let mut cfg_exit = base.clone();
    cfg_exit.node_name = "exit-gw".into();
    cfg_exit.advertise_exit_node = true;

    let mut cfg_client = base;
    cfg_client.node_name = "road-warrior".into();
    cfg_client.exit_node = Some("auto".into());

    let mut exit_node = start_node(cfg_exit).unwrap();
    let mut client = start_node(cfg_client).unwrap();

    let s_exit = exit_node.wait_online(Duration::from_secs(40)).await.unwrap();
    let s_client = client.wait_online(Duration::from_secs(40)).await.unwrap();
    let exit_id = NodeId::parse(&s_exit.node_id).unwrap();
    wait_peer(&client, exit_id, None, Duration::from_secs(15)).await.unwrap();
    wait_peer(&exit_node, NodeId::parse(&s_client.node_id).unwrap(), None, Duration::from_secs(15))
        .await
        .unwrap();

    let client_ip: std::net::Ipv4Addr = s_client.local_ip.unwrap().parse().unwrap();

    let msg = b"ping-internet";
    let udp_len = 8 + msg.len();
    let total_len = 20 + udp_len;
    let mut udp_pkt = vec![0u8; total_len];
    udp_pkt[0] = 0x45;
    udp_pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    udp_pkt[8] = 64;
    udp_pkt[9] = 17;
    udp_pkt[12..16].copy_from_slice(&client_ip.octets());
    udp_pkt[16..20].copy_from_slice(&[127, 0, 0, 1]);
    udp_pkt[20..22].copy_from_slice(&40001u16.to_be_bytes());
    udp_pkt[22..24].copy_from_slice(&udp_target.port().to_be_bytes());
    udp_pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp_pkt[28..].copy_from_slice(msg);
    client.send_ip(udp_pkt).await.unwrap();

    let mut client_rx = client.inbox.lock().await;
    let reply_udp = tokio::time::timeout(Duration::from_secs(5), client_rx.recv())
        .await
        .unwrap()
        .unwrap()
        .payload;
    assert_eq!(reply_udp[9], 17);
    assert_eq!(&reply_udp[16..20], &client_ip.octets());
    assert_eq!(&reply_udp[28..], b"udp-exit:ping-internet");

    let build_tcp = |seq: u32, ack: u32, flags: u8, payload: &[u8]| -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let ip_len = 20 + tcp_len;
        let mut p = vec![0u8; ip_len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&client_ip.octets());
        p[16..20].copy_from_slice(&[127, 0, 0, 1]);
        p[20..22].copy_from_slice(&40002u16.to_be_bytes());
        p[22..24].copy_from_slice(&tcp_target.port().to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 5 << 4;
        p[33] = flags;
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        let mut sum = 0u32;
        for c in client_ip.octets().chunks_exact(2).chain([127u8, 0, 0, 1].chunks_exact(2)) {
            sum += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        sum += 6u32 + tcp_len as u32;
        let mut i = 20;
        while i + 1 < p.len() {
            sum += u16::from_be_bytes([p[i], p[i + 1]]) as u32;
            i += 2;
        }
        if i < p.len() {
            sum += (p[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        p[36..38].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        p
    };

    client.send_ip(build_tcp(1000, 0, 0x02, &[])).await.unwrap();
    let syn_ack = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let pkt = client_rx.recv().await.unwrap().payload;
            if pkt.get(9) == Some(&6) && (pkt[33] & 0x12) == 0x12 {
                return pkt;
            }
        }
    })
    .await
    .unwrap();
    let srv_isn = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap());
    client
        .send_ip(build_tcp(1001, srv_isn.wrapping_add(1), 0x18, b"hello-web"))
        .await
        .unwrap();

    let tcp_data = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let pkt = client_rx.recv().await.unwrap().payload;
            if pkt.get(9) == Some(&6) {
                let ihl = (pkt[0] & 0x0f) as usize * 4;
                let doff = (pkt[ihl + 12] >> 4) as usize * 4;
                if pkt.len() > ihl + doff {
                    return pkt[ihl + doff..].to_vec();
                }
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(tcp_data, b"tcp-exit:hello-web");
    drop(client_rx);

    client.stop().await;
    exit_node.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_relay_cluster_federates_peers_and_forwards_encrypted_traffic() {
    let secret = Some("test-cluster-shared-secret-020".to_string());
    let mut rc1 = relay_config();
    rc1.relay_id = "relay-node-1".into();
    rc1.cluster_secret = secret.clone();
    let relay1 = spawn_relay(rc1).await.unwrap();

    let mut rc2 = relay_config();
    rc2.relay_id = "relay-node-2".into();
    rc2.public_url = Some(format!("ws://{}/connect", relay1.http));
    rc2.cluster_peers = vec![format!("ws://{}/cluster", relay1.http)];
    rc2.cluster_secret = secret;
    let relay2 = spawn_relay(rc2).await.unwrap();

    tokio::time::sleep(Duration::from_millis(300)).await;

    let room = format!("cluster-room-{}", rand::random::<u64>());
    let mut cfg_a = config(format!("ws://{}/connect", relay1.http));
    cfg_a.network = room.clone();
    cfg_a.node_name = "peer-on-relay-1".into();
    cfg_a.transport = Some("relay_tcp".into());

    let mut cfg_b = config(format!("ws://{}/connect", relay2.http));
    cfg_b.network = room;
    cfg_b.node_name = "peer-on-relay-2".into();
    cfg_b.transport = Some("relay_tcp".into());

    let mut a = start_node(cfg_a).unwrap();
    let mut b = start_node(cfg_b).unwrap();

    let sa = a.wait_online(Duration::from_secs(40)).await.unwrap();
    let sb = b.wait_online(Duration::from_secs(40)).await.unwrap();
    assert_ne!(sa.local_ip, sb.local_ip, "cluster must prevent duplicate DHCP leases");

    let aid = NodeId::parse(&sa.node_id).unwrap();
    let bid = NodeId::parse(&sb.node_id).unwrap();
    wait_peer(&a, bid, Some("relay_tcp"), Duration::from_secs(15))
        .await
        .unwrap();
    wait_peer(&b, aid, Some("relay_tcp"), Duration::from_secs(15))
        .await
        .unwrap();

    assert_eq!(a.status.borrow().peers[0].version, env!("CARGO_PKG_VERSION"));
    assert_eq!(b.status.borrow().peers[0].version, env!("CARGO_PKG_VERSION"));

    a.send_application(bid, b"cross-relay-a-to-b".to_vec())
        .await
        .unwrap();
    b.send_application(aid, b"cross-relay-b-to-a".to_vec())
        .await
        .unwrap();

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), b.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"cross-relay-a-to-b"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), a.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"cross-relay-b-to-a"
    );

    a.stop().await;
    b.stop().await;
    relay1.stop().await;
    relay2.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_quasi_cone_upgrade_and_target_ready_barrier_punch_four_blade_cgnat() {
    use crate::nat_fixture::Gateway;
    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut c = config(format!("ws://{}/connect", relay.http));
    c.transport = Some("udp".into());
    let mut cone = start_node(c.clone()).unwrap();
    let mut sym = start_node(c).unwrap();
    let s_cone = cone.wait_online(Duration::from_secs(40)).await.unwrap();
    let s_sym = sym.wait_online(Duration::from_secs(40)).await.unwrap();
    let cone_id = NodeId::parse(&s_cone.node_id).unwrap();
    let sym_id = NodeId::parse(&s_sym.node_id).unwrap();
    wait_peer(&cone, sym_id, Some("udp"), Duration::from_secs(12))
        .await
        .unwrap();

    // Verify Bug #4 fix: repeated public IPv6 TCP STUN observations must NOT overwrite
    // IPv4 multi-port CGNAT `pba` / `destination_dependent` `tcp_mapping` into `"endpoint_independent"`.
    let tcp_map_pba = sym
        .simulate_tcp_stun_sequence_for_test(vec![
            "116.162.236.93:53913".parse().unwrap(),
            "[2408:8470:1804:f9c2::2]:36157".parse().unwrap(),
            "116.162.236.29:40653".parse().unwrap(),
            "116.162.236.93:54119".parse().unwrap(),
            "[2408:8470:1804:f9c2::2]:36157".parse().unwrap(),
        ])
        .await;
    assert_eq!(
        tcp_map_pba, "pba",
        "IPv6 TCP STUN repeat must preserve IPv4 PBA tcp_mapping"
    );
    let tcp_map_sym = sym
        .simulate_tcp_stun_sequence_for_test(vec![
            "116.162.236.93:15200".parse().unwrap(),
            "[2408:8470:1804:f9c2::2]:36157".parse().unwrap(),
            "116.162.236.29:40653".parse().unwrap(),
            "116.162.236.93:54119".parse().unwrap(),
            "[2408:8470:1804:f9c2::2]:36157".parse().unwrap(),
        ])
        .await;
    assert_eq!(
        tcp_map_sym, "destination_dependent",
        "IPv6 TCP STUN repeat must never pollute IPv4 symmetric tcp_mapping"
    );

    // Replicate exact real-world race from `Dots2Dots-debug-1796814138.json`:
    // 1. `cone` (Port-Restricted Cone NAT `127.0.0.2`) starts UDP punch BEFORE `NatReport`
    //    finishes (`suppress_initial_sniper = true` -> initial `PUNCH_PLAN` has `sniper_endpoint: None`).
    // 2. `sym` sits behind 4-Blade Random-Port Symmetric CGNAT (`127.0.0.{3,4,5,6}`).
    // 3. 1.1s later (< 4s plan cooldown!), `cone` receives late `quasi_cone` classification,
    //    upgrades its active punch to `ConeSniper`, re-announces `PUNCH_PLAN`, `sym` accepts
    //    immediately, fires 256 target pinholes + `TargetReady` barrier, and establishes 1-hop UDP!
    let g_cone = Gateway::new_port_restricted_cone("127.0.0.2".parse().unwrap()).await;
    let g_sym = Gateway::new_multi_blade_cgnat(vec![
        "127.0.0.3".parse().unwrap(),
        "127.0.0.4".parse().unwrap(),
        "127.0.0.5".parse().unwrap(),
        "127.0.0.6".parse().unwrap(),
    ])
    .await;
    cone.candidate_for_test("127.0.0.2:19001".parse().unwrap())
        .await
        .unwrap();
    sym.candidate_for_test("127.0.0.3:19001".parse().unwrap())
        .await
        .unwrap();
    cone.punch_fixture_opts(g_cone.clone(), false, true).await;
    sym.punch_fixture(g_sym.clone(), false).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    cone.punch_fixture_opts(g_cone.clone(), true, true).await;
    sym.punch_fixture(g_sym.clone(), true).await;

    // Wait 1.1s so initial `sniper_endpoint: None` plans are already exchanged (< 4s cooldown!),
    // then deliver late `quasi_cone` `NatReport` on `cone`.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    cone.simulate_late_nat_mapping_for_test("quasi_cone").await;

    let ready = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let ready_cone = cone.status.borrow().peers.iter().any(|p| {
                p.connected
                    && p.transport.as_deref() == Some("udp")
                    && p.endpoint.as_ref().is_some_and(|s| {
                        s.starts_with("127.0.0.3:")
                            || s.starts_with("127.0.0.4:")
                            || s.starts_with("127.0.0.5:")
                            || s.starts_with("127.0.0.6:")
                    })
            });
            let ready_sym = sym.status.borrow().peers.iter().any(|p| {
                p.connected
                    && p.transport.as_deref() == Some("udp")
                    && p.endpoint
                        .as_ref()
                        .is_some_and(|s| s.starts_with("127.0.0.2:"))
            });
            if ready_cone && ready_sym {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(
        ready.is_ok(),
        "late quasi_cone upgrade + TargetReady sync failed: CONE={:?} SYM={:?}",
        cone.status.borrow().peers,
        sym.status.borrow().peers,
    );

    cone.send_application(sym_id, b"late-sniper-sync-ok".to_vec())
        .await
        .unwrap();
    sym.send_application(cone_id, b"four-blade-target-ready-ok".to_vec())
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), sym.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"late-sniper-sync-ok"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), cone.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"four-blade-target-ready-ok"
    );

    cone.stop().await;
    sym.stop().await;
    relay.stop().await;
    g_cone.cancel.cancel();
    g_sym.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn campus_stun_timeout_main_udp_fallback_and_pba64_post_warmup_sandwich_punch_four_blade_cgnat()
{
    campus_main_udp_round_trip(crate::node::ConeFixture::AuxiliaryTimeout).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corroborated_main_udp_reaches_peer_when_stun_also_answers_on_auxiliary_socket() {
    campus_main_udp_round_trip(crate::node::ConeFixture::ObservedAuxiliary).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alternate_wan_udp_reaches_peer_when_primary_mapping_is_unreachable() {
    campus_main_udp_round_trip(crate::node::ConeFixture::AlternateWanOnly).await;
}

async fn campus_main_udp_round_trip(fixture: crate::node::ConeFixture) {
    use crate::nat_fixture::Gateway;
    use crate::node::ConeFixture;
    use std::net::SocketAddr;
    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut c = config(format!("ws://{}/connect", relay.http));
    let forced = (fixture != crate::node::ConeFixture::AlternateWanOnly).then_some("udp");
    c.transport = forced.map(str::to_owned);
    let mut cone = start_node(c.clone()).unwrap();
    let mut sym = start_node(c).unwrap();
    let s_cone = cone.wait_online(Duration::from_secs(40)).await.unwrap();
    let s_sym = sym.wait_online(Duration::from_secs(40)).await.unwrap();
    let cone_id = NodeId::parse(&s_cone.node_id).unwrap();
    let sym_id = NodeId::parse(&s_sym.node_id).unwrap();
    wait_peer(&cone, sym_id, forced, Duration::from_secs(12))
        .await
        .unwrap();

    // 1. China Unicom 4-Blade PBA-64 Spillover CGNAT on `sym`:
    //    `STUN_before` (`observe`) sees ONLY Block #1 on `127.0.0.{3,4,5,6}`, then Block #1
    //    overflows and `sym`'s ONLY 2 target sockets spill over `>= 8,192` ports away into a
    //    brand-new 64-port PBA block `[blk2_base..blk2_base+63]` on `127.0.0.4`, captured ONLY
    //    by `STUN_after` (`post_sentinel`)!
    let (g_sym, post_sentinel) = Gateway::new_four_blade_pba64_spillover(
        vec![
            "127.0.0.3".parse().unwrap(),
            "127.0.0.4".parse().unwrap(),
            "127.0.0.5".parse().unwrap(),
            "127.0.0.6".parse().unwrap(),
        ],
        4,
        4,
    )
    .await;

    let real_cone_udp = cone.udp_address_for_test().await;
    let fake_lan_port = if real_cone_udp.port() == 58444 {
        58445
    } else {
        58444
    };
    // Advertise fake un-STUNned port `58444` in `cone`'s PeerAdvert (and `127.0.0.3:19001` on `sym`)
    // so ordinary `Advert.udp` probing CANNOT connect!
    cone.candidate_for_test(SocketAddr::new("127.0.0.1".parse().unwrap(), fake_lan_port))
        .await
        .unwrap();
    sym.candidate_for_test("127.0.0.3:19001".parse().unwrap())
        .await
        .unwrap();
    sym.punch_fixture(g_sym.clone(), false).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    // 2. Verify STUN server selector (`relay_udp` + domestic fast server, 4-blade coverage) AND
    //    auxiliary STUN timeout guard (`stun_verified: false` must reject fake `58444` and fall
    //    back to `self.udp`'s verified `real_cone_udp` with `use_main_udp_sniper = true`!).
    let (sniper_ep, use_main, cone_servers, sym_servers) = cone
        .simulate_cone_punch_for_test(fake_lan_port, fixture)
        .await;
    if matches!(fixture, ConeFixture::ObservedAuxiliary | ConeFixture::AlternateWanOnly) {
        let log = cone.log.lock().unwrap().export();
        assert!(log["events"].as_array().unwrap().iter().any(|e|
            e["kind"] == "punch_ready" && e["detail"]["sockets"] == crate::punch::SOCKETS_PER_PEER));
    }
    assert_eq!(
        cone_servers,
        vec![
            "117.72.222.251:6969".parse().unwrap(),
            "175.6.157.107:3478".parse().unwrap(),
        ],
        "Cone selector must pick relay_udp first + domestic same-WAN server, rejecting overseas 46.x/52.x & CERNET outlier"
    );
    assert_eq!(
        sym_servers.len(),
        4,
        "4-blade CGNAT selector must sample all 4 distinct CGNAT blades: {sym_servers:?}"
    );
    assert_eq!(
        sym_servers[0],
        "117.72.222.251:6969".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        sniper_ep,
        Some(if fixture == crate::node::ConeFixture::AlternateWanOnly {
            SocketAddr::from(([127, 0, 0, 8], fake_lan_port))
        } else {
            real_cone_udp
        }),
        "the independently corroborated main port must take precedence over auxiliary {fake_lan_port}"
    );
    assert!(use_main, "must activate use_main_udp_sniper on self.udp");

    // 3. Start `sym` behind the 4-blade PBA-64 spillover gateway, then deliver `PunchPostWarmup`
    //    (`STUN_after` = `post_sentinel`) so `TargetReady.post_candidates` guides `cone` straight
    //    into the newly leased 64-port PBA block `[blk2_base..blk2_base+63]` on `127.0.0.4`!
    sym.punch_fixture(g_sym.clone(), true).await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    sym.simulate_post_warmup_for_test(vec![post_sentinel]).await;

    // With only 2 target sockets across 4 blades (`2 / 258,048` random hit rate), blind scanning
    // would take >2 minutes; PBA-64 `post_candidates` bullseye must punch in < 5 seconds!
    let ready = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let ready_cone = cone.status.borrow().peers.iter().any(|p| {
                p.connected
                    && p.transport.as_deref() == Some("udp")
                    && p.endpoint
                        .as_ref()
                        .is_some_and(|s| s.starts_with("127.0.0.4:"))
            });
            let ready_sym = sym.status.borrow().peers.iter().any(|p| {
                p.connected
                    && p.transport.as_deref() == Some("udp")
                    && p.endpoint.as_deref() == Some(&real_cone_udp.to_string())
            });
            if ready_cone && ready_sym {
                break;
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    })
    .await;
    assert!(
        ready.is_ok(),
        "campus main-UDP fallback + 4-blade PBA-64 post-warmup sandwich failed: CONE={:?} SYM={:?}",
        cone.status.borrow().peers,
        sym.status.borrow().peers,
    );

    // Verify automatic nomination as well as reachability when both relays and
    // direct routes are allowed. Both nodes must commit the same UDP revision.
    if forced.is_none() {
        agreed_pair(&cone, &sym, false, Duration::from_secs(8)).await;
        assert_eq!(cone.status.borrow().peers[0].transport.as_deref(), Some("udp"));
        assert_eq!(sym.status.borrow().peers[0].transport.as_deref(), Some("udp"));
    }

    cone.send_application(sym_id, b"campus-main-udp-sniper-ok".to_vec())
        .await
        .unwrap();
    sym.send_application(cone_id, b"unicom-pba64-sandwich-ok".to_vec())
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), sym.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"campus-main-udp-sniper-ok"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), cone.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"unicom-pba64-sandwich-ok"
    );

    cone.stop().await;
    sym.stop().await;
    relay.stop().await;
    g_sym.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_round_recovers_on_a_fresh_secondary_port_and_stays_direct() {
    stalled_round_trip(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_round_recovers_when_both_original_ports_are_unusable() {
    stalled_round_trip(true).await;
}

async fn stalled_round_trip(replace_fixed: bool) {
    use crate::{nat_fixture::Gateway, node::ConeFixture};
    use d2d_protocol::path::PathKind;
    use std::net::{Ipv4Addr, SocketAddr};

    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut c = config(format!("ws://{}/connect", relay.http));
    c.transport = Some("relay_tcp".into());
    let mut fixed = start_node(c.clone()).unwrap();
    let mut target = start_node(c).unwrap();
    let fixed_id = NodeId::parse(
        &fixed
            .wait_online(Duration::from_secs(20))
            .await
            .unwrap()
            .node_id,
    )
    .unwrap();
    let target_id = NodeId::parse(
        &target
            .wait_online(Duration::from_secs(20))
            .await
            .unwrap()
            .node_id,
    )
    .unwrap();
    wait_peer(
        &fixed,
        target_id,
        Some("relay_tcp"),
        Duration::from_secs(12),
    )
    .await
    .unwrap();
    for node in [&fixed, &target] {
        node.block_kind_for_test(PathKind::Tcp, true).await;
        node.block_kind_for_test(PathKind::Quic, true).await;
    }
    let fixed_listener = fixed.udp_address_for_test().await;
    let obsolete = if fixed_listener.port() == 58444 {
        58445
    } else {
        58444
    };
    fixed
        .candidate_for_test(SocketAddr::from(([127, 0, 0, 1], obsolete)))
        .await
        .unwrap();
    target
        .candidate_for_test("127.0.0.3:19001".parse().unwrap())
        .await
        .unwrap();
    let secondary = Ipv4Addr::new(127, 0, 0, 7);
    let stale = target.secondary_only_for_test(relay.udp, secondary).await;
    let blades = (3..=6).map(|n| Ipv4Addr::new(127, 0, 0, n)).collect();
    let gateway = Gateway::stale_uplinks(blades, stale, replace_fixed.then_some(fixed_listener));
    let observer = if replace_fixed {
        let mut config = relay_config();
        config.udp_listen = "127.0.0.9:0".parse().unwrap();
        Some(spawn_relay(config).await.unwrap())
    } else {
        None
    };
    let fixture = observer
        .as_ref()
        .map_or(ConeFixture::ObservedAuxiliary, |r| {
            ConeFixture::AdditionalObserver(r.udp)
        });
    target.punch_fixture(gateway.clone(), false).await;
    for node in [&fixed, &target] {
        node.force_path_for_test(None).await.unwrap();
    }
    fixed.simulate_cone_punch_for_test(obsolete, fixture).await;
    // Reproduce the wire order in the 0.2.2 log with its actual legacy encoding.
    tokio::time::timeout(Duration::from_secs(6), async {
        while !target.send_early_legacy_ready_for_test().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    target.punch_fixture(gateway, true).await;

    let ready = tokio::time::timeout(
        Duration::from_secs(if replace_fixed { 52 } else { 36 }),
        async {
            loop {
                let a = fixed.status.borrow().clone();
                let b = target.status.borrow().clone();
                if let (Some(a), Some(b)) = (a.peers.first(), b.peers.first())
                    && a.transport.as_deref() == Some("udp")
                    && b.transport.as_deref() == Some("udp")
                    && a.selection_revision > 0
                    && a.selection_revision == b.selection_revision
                    && let Some(addr) = a
                        .endpoint
                        .as_ref()
                        .and_then(|s| s.parse::<SocketAddr>().ok())
                    && addr.ip()
                        == if replace_fixed {
                            Ipv4Addr::LOCALHOST
                        } else {
                            secondary
                        }
                    && addr != stale
                    && let Some(path) = b
                        .paths
                        .iter()
                        .find(|p| p.active && p.local_port == addr.port())
                    && let Ok(other) = path.endpoint.parse::<SocketAddr>()
                    && (other != fixed_listener) == replace_fixed
                {
                    break (addr, other);
                }
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        },
    )
    .await;
    if ready.is_err() {
        for node in [&fixed, &target] {
            let log = node.log.lock().unwrap().export();
            for event in log["events"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["kind"].as_str().unwrap().starts_with("punch_"))
            {
                eprintln!("{event}");
            }
            eprintln!("paths: {:?}", node.status.borrow().peers);
        }
    }
    let (elected, fixed_port) =
        ready.expect("automatic renewal did not elect a newly measured socket");
    let fixed_log = fixed.log.lock().unwrap().export();
    let received = fixed_log["events"].as_array().unwrap();
    let round = if replace_fixed { 2 } else { 1 };
    if replace_fixed {
        let measured = received
            .iter()
            .find(|e| e["kind"] == "punch_renewal_ready" && e["detail"]["round"] == round)
            .unwrap();
        assert_eq!(measured["detail"]["measured"][0], fixed_port.to_string());
    }
    let deferred = received
        .iter()
        .position(|e| e["kind"] == "punch_ready_deferred")
        .unwrap();
    let accepted = received
        .iter()
        .position(|e| e["kind"] == "punch_plan_received" && e["detail"]["accepted"] == true)
        .unwrap();
    let applied = received
        .iter()
        .position(|e| {
            e["kind"] == "punch_sync_rx"
                && e["detail"]["action"] == "target_ready"
                && e["detail"]["sender_generation"].is_null()
        })
        .unwrap();
    assert!(deferred < accepted && accepted < applied);
    let log = target.log.lock().unwrap().export();
    let events = log["events"].as_array().unwrap();
    let renewal = events
        .iter()
        .find(|e| e["kind"] == "punch_renewal_ready" && e["detail"]["round"] == round)
        .unwrap();
    assert!(
        renewal["detail"]["measured"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == &elected.to_string())
    );
    assert!(
        events
            .iter()
            .any(|e| e["kind"] == "punch_sync_tx" && e["detail"]["action"] == "target_ready")
    );
    for ready in events
        .iter()
        .filter(|e| e["kind"] == "punch_sync_tx" && e["detail"]["action"] == "target_ready")
    {
        assert!(events.iter().any(|e| e["kind"] == "punch_plan_sent"
            && e["detail"]["sent"] == true
            && e["detail"]["generation"] == ready["detail"]["sender_generation"]
            && e["seq"].as_u64() < ready["seq"].as_u64()));
    }
    // Cross the next renewal deadline and exercise the retained socket readers.
    tokio::time::sleep(crate::punch_renewal::retry_delay(round) + Duration::from_secs(1)).await;
    for (src, dst, id, data) in [
        (&fixed, &target, target_id, b"to-phone".as_slice()),
        (&target, &fixed, fixed_id, b"to-desktop"),
    ] {
        assert_eq!(
            src.status.borrow().peers[0].transport.as_deref(),
            Some("udp")
        );
        src.send_application(id, data.to_vec()).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), dst.inbox.lock().await.recv())
                .await
                .unwrap()
                .unwrap()
                .payload,
            data
        );
        let log = src.log.lock().unwrap().export();
        assert_eq!(
            log["events"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["kind"] == "punch_renewal_started")
                .count(),
            round as usize
        );
    }
    fixed.stop().await;
    target.stop().await;
    if let Some(observer) = observer {
        observer.stop().await;
    }
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn advertised_auxiliary_listener_opens_a_paired_udp_path_after_a_failed_warmup() {
    use crate::{
        nat_fixture::{Dependency, Gateway},
        node::ConeFixture,
    };
    use d2d_protocol::path::PathKind;
    use std::net::{Ipv4Addr, SocketAddr};

    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut c = config(format!("ws://{}/connect", relay.http));
    c.transport = Some("relay_tcp".into());
    let mut fixed = start_node(c.clone()).unwrap();
    let mut mobile = start_node(c).unwrap();
    let fixed_id = NodeId::parse(
        &fixed
            .wait_online(Duration::from_secs(20))
            .await
            .unwrap()
            .node_id,
    )
    .unwrap();
    let mobile_id = NodeId::parse(
        &mobile
            .wait_online(Duration::from_secs(20))
            .await
            .unwrap()
            .node_id,
    )
    .unwrap();
    wait_peer(
        &fixed,
        mobile_id,
        Some("relay_tcp"),
        Duration::from_secs(12),
    )
    .await
    .unwrap();
    for node in [&fixed, &mobile] {
        node.block_kind_for_test(PathKind::Quic, true).await;
        node.block_kind_for_test(PathKind::Tcp, true).await;
    }
    let main = fixed.udp_address_for_test().await;
    fixed
        .candidate_for_test("127.0.0.1:9".parse().unwrap())
        .await
        .unwrap();
    mobile
        .candidate_for_test("127.0.0.3:19001".parse().unwrap())
        .await
        .unwrap();
    let gateway = Gateway::configured(
        (3..=6).map(|n| Ipv4Addr::new(127, 0, 0, n)).collect(),
        Dependency::AddressPort,
        Dependency::AddressPort,
    );
    mobile.punch_fixture(gateway.clone(), false).await;
    mobile.block_direct_for_test(true).await.unwrap();
    for node in [&fixed, &mobile] {
        node.force_path_for_test(None).await.unwrap();
    }
    fixed
        .simulate_cone_punch_for_test(58444, ConeFixture::RetainedListenerOnly)
        .await;
    mobile.punch_fixture(gateway, true).await;
    let failed = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let log = mobile.log.lock().unwrap().export();
            if let Some(event) = log["events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["kind"] == "udp_pair_probe_tx" && e["detail"]["sent"] == false)
            {
                break event["detail"]["transaction"].clone();
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("missing rejected socket write");
    mobile.block_direct_for_test(false).await.unwrap();
    let elected = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            let a = fixed.status.borrow().clone();
            let b = mobile.status.borrow().clone();
            if let (Some(a), Some(b)) = (a.peers.first(), b.peers.first())
                && a.transport.as_deref() == Some("udp")
                && b.transport == a.transport
                && a.selection_revision > 0
                && a.selection_revision == b.selection_revision
                && let Some(endpoint) = b
                    .endpoint
                    .as_ref()
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                && endpoint != main
                && a.paths
                    .iter()
                    .any(|p| p.active && p.local_port == endpoint.port())
            {
                break endpoint;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    if elected.is_err() {
        for n in [&fixed, &mobile] {
            let log = n.log.lock().unwrap().export();
            for e in log["events"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["kind"].as_str().unwrap().starts_with("udp_pair"))
            {
                eprintln!("{e}");
            }
        }
    }
    let endpoint =
        elected.expect("the advertised secondary listener did not carry the direct election");
    for (src, dst, id, body) in [
        (&fixed, &mobile, mobile_id, b"fixed-to-mobile".as_slice()),
        (&mobile, &fixed, fixed_id, b"mobile-to-fixed"),
    ] {
        src.send_application(id, body.to_vec()).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), dst.inbox.lock().await.recv())
                .await
                .unwrap()
                .unwrap()
                .payload,
            body
        );
    }
    let m = mobile.log.lock().unwrap().export();
    let events = m["events"].as_array().unwrap();
    assert!(!events.iter().any(|e| e["kind"] == "udp_pair_control_tx"
        && e["detail"]["phase"] == "Ready"
        && e["detail"]["transaction"] == failed));
    assert!(events.iter().any(|e| e["kind"] == "udp_pair_probe_tx"
        && e["detail"]["remote"] == endpoint.to_string()
        && e["detail"]["sent"] == true));
    let f = fixed.log.lock().unwrap().export();
    assert!(
        f["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "udp_pair_pong"
                && e["detail"]["matched"] == true
                && e["detail"]["local_port"] == endpoint.port())
    );
    fixed.stop().await;
    mobile.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d2d_v2_relay_timesync_converges_and_turbo_mode_toggles() {
    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut cfg = config(format!("ws://{}/connect", relay.http));
    cfg.transport = Some("relay_tcp".into());
    let mut a = start_node(cfg.clone()).unwrap();
    let mut b = start_node(cfg).unwrap();
    let _a_id = NodeId::parse(&a.wait_online(Duration::from_secs(15)).await.unwrap().node_id).unwrap();
    let _b_id = NodeId::parse(&b.wait_online(Duration::from_secs(15)).await.unwrap().node_id).unwrap();

    // Wait for both nodes to complete at least one D2D/2 Relay TimeSync round-trip.
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let a_ok = a.log.lock().unwrap().export()["events"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["kind"] == "timesync_pong");
            let b_ok = b.log.lock().unwrap().export()["events"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["kind"] == "timesync_pong");
            if a_ok && b_ok {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("both nodes should converge on D2D/2 relay timesync");

    assert!(!a.status.borrow().turbo_mode);
    a.set_turbo_mode(true).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if a.status.borrow().turbo_mode {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("turbo_mode should toggle true in NodeSnapshot");

    a.set_turbo_mode(false).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if !a.status.borrow().turbo_mode {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("turbo_mode should toggle false in NodeSnapshot");

    a.stop().await;
    b.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d2d_v2_log1_high_drift_4_blade_pba_converges() {
    use crate::nat_fixture::Gateway;
    use d2d_protocol::path::PathKind;

    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut cfg = config(format!("ws://{}/connect", relay.http));
    cfg.transport = Some("relay_tcp".into());
    let mut desktop = start_node(cfg.clone()).unwrap();
    let mut phone = start_node(cfg).unwrap();
    let desktop_id =
        NodeId::parse(&desktop.wait_online(Duration::from_secs(15)).await.unwrap().node_id)
            .unwrap();
    let phone_id =
        NodeId::parse(&phone.wait_online(Duration::from_secs(15)).await.unwrap().node_id).unwrap();
    wait_peer(
        &desktop,
        phone_id,
        Some("relay_tcp"),
        Duration::from_secs(10),
    )
    .await
    .unwrap();

    for node in [&desktop, &phone] {
        node.block_kind_for_test(PathKind::Quic, true).await;
        node.block_kind_for_test(PathKind::Tcp, true).await;
    }

    // Simulate Log 1: Cone desktop <-> 4-blade CGNAT PBA-64 spillover mobile.
    let desktop_gw = Gateway::new_port_restricted_cone("127.0.0.2".parse().unwrap()).await;
    let (phone_gw, _sentinel) = Gateway::new_four_blade_pba64_spillover(
        (3..=6).map(|n| std::net::Ipv4Addr::new(127, 0, 0, n)).collect(),
        8,
        24,
    )
    .await;
    desktop.punch_fixture(desktop_gw.clone(), false).await;
    phone.punch_fixture(phone_gw.clone(), false).await;
    desktop
        .candidate_for_test("127.0.0.2:19001".parse().unwrap())
        .await
        .unwrap();
    phone
        .candidate_for_test("127.0.0.3:19001".parse().unwrap())
        .await
        .unwrap();
    for node in [&desktop, &phone] {
        node.force_path_for_test(None).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    desktop.punch_fixture(desktop_gw, true).await;
    phone.punch_fixture(phone_gw, true).await;

    // Direct UDP must converge and carry bidirectional app traffic.
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let a = desktop.status.borrow().clone();
            let b = phone.status.borrow().clone();
            if let (Some(ap), Some(bp)) = (a.peers.first(), b.peers.first())
                && ap.transport.as_deref() == Some("udp")
                && bp.transport.as_deref() == Some("udp")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("Log 1 4-blade PBA-64 spillover topology did not converge to direct UDP");

    for (src, dst, id, body) in [
        (&desktop, &phone, phone_id, b"d2d-v2-desktop-to-phone".as_slice()),
        (&phone, &desktop, desktop_id, b"d2d-v2-phone-to-desktop"),
    ] {
        src.send_application(id, body.to_vec()).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), dst.inbox.lock().await.recv())
                .await
                .unwrap()
                .unwrap()
                .payload,
            body
        );
    }

    desktop.stop().await;
    phone.stop().await;
    relay.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d2d_v2_log2_guardrail_and_post_candidate_retention_converge() {
    use crate::nat_fixture::Gateway;
    use d2d_protocol::path::PathKind;

    let relay = spawn_relay(relay_config()).await.unwrap();
    let mut cfg = config(format!("ws://{}/connect", relay.http));
    cfg.transport = Some("relay_tcp".into());
    let mut campus = start_node(cfg.clone()).unwrap();
    let mut mobile = start_node(cfg).unwrap();
    let campus_id =
        NodeId::parse(&campus.wait_online(Duration::from_secs(15)).await.unwrap().node_id).unwrap();
    let mobile_id =
        NodeId::parse(&mobile.wait_online(Duration::from_secs(15)).await.unwrap().node_id).unwrap();
    wait_peer(
        &campus,
        mobile_id,
        Some("relay_tcp"),
        Duration::from_secs(10),
    )
    .await
    .unwrap();

    for node in [&campus, &mobile] {
        node.block_kind_for_test(PathKind::Quic, true).await;
        node.block_kind_for_test(PathKind::Tcp, true).await;
    }

    // Enable Turbo Mode on campus node and simulate PBA-64 CGNAT mobile.
    campus.set_turbo_mode(true).await;
    let campus_gw = Gateway::new_port_restricted_cone("127.0.0.7".parse().unwrap()).await;
    let mobile_gw = Gateway::new_pba64_cgnat("127.0.0.8".parse().unwrap()).await;
    campus.punch_fixture(campus_gw.clone(), false).await;
    mobile.punch_fixture(mobile_gw.clone(), false).await;
    campus
        .candidate_for_test("127.0.0.7:19001".parse().unwrap())
        .await
        .unwrap();
    mobile
        .candidate_for_test("127.0.0.8:19001".parse().unwrap())
        .await
        .unwrap();
    for node in [&campus, &mobile] {
        node.force_path_for_test(None).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    campus.punch_fixture(campus_gw, true).await;
    mobile.punch_fixture(mobile_gw, true).await;

    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let a = campus.status.borrow().clone();
            let b = mobile.status.borrow().clone();
            if let (Some(ap), Some(bp)) = (a.peers.first(), b.peers.first())
                && ap.transport.as_deref() == Some("udp")
                && bp.transport.as_deref() == Some("udp")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("Log 2 campus-to-PBA64 topology did not converge to direct UDP");

    campus
        .send_application(mobile_id, b"campus-turbo-ok".to_vec())
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), mobile.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"campus-turbo-ok"
    );

    mobile
        .send_application(campus_id, b"mobile-reply-ok".to_vec())
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), campus.inbox.lock().await.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"mobile-reply-ok"
    );

    campus.stop().await;
    mobile.stop().await;
    relay.stop().await;
}

#[tokio::test]
async fn room_create_join_owner_and_turbo_broadcast_rules() {
    use d2d_protocol::config::RoomAction;

    async fn wait_status(
        rx: &tokio::sync::watch::Receiver<d2d_protocol::control::NodeSnapshot>,
        pred: impl Fn(&d2d_protocol::control::NodeSnapshot) -> bool,
    ) {
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if pred(&rx.borrow()) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("timed out waiting for expected node snapshot");
    }

    let relay = spawn_relay(RelayConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        udp_listen: "127.0.0.1:0".parse().unwrap(),
        quic_listen: "127.0.0.1:0".parse().unwrap(),
        ..Default::default()
    })
    .await
    .unwrap();
    let url = format!("ws://{}/connect", relay.http);
    let room = "strict-room-rules";

    let make_cfg = |name: &str, action: RoomAction| {
        let mut c = config(url.clone());
        c.network = room.into();
        c.node_name = name.into();
        c.room_action = action;
        c
    };

    // 1. Joining a non-existent room must be rejected.
    let early = start_node(make_cfg("guest-early", RoomAction::Join)).unwrap();
    wait_status(&early.status, |s| s.state == "rejected").await;
    assert!(
        early.status.borrow().message.contains("房间不存在"),
        "expected missing room rejection, got: {}",
        early.status.borrow().message
    );
    early.stop().await;

    // 2. Creating a fresh room succeeds and makes creator the room owner.
    let owner = start_node(make_cfg("room-owner", RoomAction::Create)).unwrap();
    wait_status(&owner.status, |s| s.state == "online").await;
    let owner_id = owner.status.borrow().node_id.clone();
    assert!(owner.status.borrow().is_room_owner);
    assert_eq!(
        owner.status.borrow().room_owner.as_deref(),
        Some(owner_id.as_str())
    );

    // 3. Creating an already-existing room must be rejected.
    let dup = start_node(make_cfg("dup-creator", RoomAction::Create)).unwrap();
    wait_status(&dup.status, |s| s.state == "rejected").await;
    assert!(
        dup.status.borrow().message.contains("房间已存在"),
        "expected duplicate room rejection, got: {}",
        dup.status.borrow().message
    );
    dup.stop().await;

    // 4. Joining the existing room succeeds as a non-owner member.
    let member = start_node(make_cfg("room-member", RoomAction::Join)).unwrap();
    wait_status(&member.status, |s| {
        s.state == "online" && s.peers.iter().any(|p| p.connected)
    })
    .await;
    assert!(!member.status.borrow().is_room_owner);
    assert_eq!(
        member.status.borrow().room_owner.as_deref(),
        Some(owner_id.as_str())
    );
    assert!(member.status.borrow().peers.iter().any(|p| p.is_owner));

    // 5. Non-owner cannot toggle room-wide turbo mode.
    member.set_turbo_mode(true).await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(!member.status.borrow().turbo_mode);
    assert!(!owner.status.borrow().turbo_mode);

    // 6. Owner enables turbo mode -> broadcasts to the entire virtual network.
    owner.set_turbo_mode(true).await;
    wait_status(&owner.status, |s| s.turbo_mode).await;
    wait_status(&member.status, |s| s.turbo_mode).await;

    // 7. Owner leaves -> member automatically inherits room ownership.
    owner.stop().await;
    wait_status(&member.status, |s| s.is_room_owner).await;

    member.stop().await;
    relay.stop().await;
}
