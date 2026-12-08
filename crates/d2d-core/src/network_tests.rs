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
