use super::*;
use crate::{
    benchmark::wait_peer,
    node::{Command, NodeHandle},
    relay::{RelayConfig, spawn_relay},
    start_node,
    transport::{NetworkEvent, Route},
};
use bytes::Bytes;
use d2d_protocol::{config::NodeConfig, path::PathKind, stun};
use std::{collections::HashMap, sync::Mutex};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct Mappings {
    inside: Option<u16>,
    by_destination: HashMap<SocketAddr, usize>,
    incoming: Option<(SocketAddr, Arc<UdpSocket>, mpsc::Sender<NetworkEvent>)>,
}

/// One new socket may obtain four STUN mappings and one peer mapping. All five
/// external ports are real sockets. Replies on the fifth port must match the
/// complete remote tuple of the outbound packet that opened the filter.
pub(in crate::node) struct Gateway {
    pub(in crate::node) address: SocketAddr,
    pub(in crate::node) observers: Vec<SocketAddr>,
    pub(in crate::node) step: i16,
    external: Vec<Arc<UdpSocket>>,
    mappings: Arc<Mutex<Mappings>>,
    cancel: CancellationToken,
}

impl Gateway {
    async fn new(ip: Ipv4Addr, step: i16) -> Arc<Self> {
        let mut external = Vec::new();
        for _ in 0..100 {
            external.clear();
            let base = 24000 + rand::random::<u16>() % 12000;
            for i in 0..5 {
                let port = (i32::from(base) + i * i32::from(step)) as u16;
                let Ok(socket) = UdpSocket::bind((ip, port)).await else {
                    break;
                };
                external.push(Arc::new(socket));
            }
            if external.len() == 5 {
                break;
            }
        }
        assert_eq!(external.len(), 5);
        let endpoints: Vec<_> = external.iter().map(|s| s.local_addr().unwrap()).collect();
        let mappings = Arc::new(Mutex::new(Mappings::default()));
        let cancel = CancellationToken::new();
        let mut observers = Vec::new();
        for suffix in 91..95 {
            let server = UdpSocket::bind((Ipv4Addr::new(127, 9, 0, suffix), 0))
                .await
                .unwrap();
            let address = server.local_addr().unwrap();
            observers.push(address);
            let (maps, ends, stop) = (mappings.clone(), endpoints.clone(), cancel.clone());
            tokio::spawn(async move {
                let mut buffer = [0u8; 256];
                loop {
                    let (n, inside) = tokio::select! { _=stop.cancelled()=>return, v=server.recv_from(&mut buffer)=>v.unwrap() };
                    let Some(txid) = stun::parse_binding_request(&buffer[..n]) else {
                        continue;
                    };
                    let mapped = {
                        let mut m = maps.lock().unwrap();
                        if *m.inside.get_or_insert(inside.port()) != inside.port() {
                            continue;
                        }
                        let next = m.by_destination.len();
                        ends[*m.by_destination.entry(address).or_insert(next)]
                    };
                    server
                        .send_to(&stun::binding_response(&txid, mapped), inside)
                        .await
                        .unwrap();
                }
            });
        }
        let public = external[4].clone();
        let (maps, stop) = (mappings.clone(), cancel.clone());
        tokio::spawn(async move {
            let mut data = [0u8; 4096];
            loop {
                let received =
                    tokio::select! { _=stop.cancelled()=>return, v=public.recv_from(&mut data)=>v };
                let Ok((n, source)) = received else {
                    continue;
                };
                if let Some((expected, inside, events)) = maps.lock().unwrap().incoming.clone()
                    && expected == source
                {
                    let _ = events.try_send(NetworkEvent::Packet {
                        bytes: Bytes::copy_from_slice(&data[..n]),
                        route: Route::PunchedUdp {
                            socket: inside,
                            address: source,
                        },
                    });
                }
            }
        });
        Arc::new(Self {
            address: endpoints[0],
            observers,
            step,
            external,
            mappings,
            cancel,
        })
    }

    pub(in crate::node) async fn send(
        &self,
        socket: Arc<UdpSocket>,
        remote: SocketAddr,
        packet: &[u8],
        events: mpsc::Sender<NetworkEvent>,
    ) -> std::io::Result<()> {
        let inside = socket.local_addr()?.port();
        let slot = {
            let mut m = self.mappings.lock().unwrap();
            if m.inside != Some(inside) || m.by_destination.len() < 4 {
                return Ok(());
            }
            let next = m.by_destination.len();
            let slot = *m.by_destination.entry(remote).or_insert(next);
            if slot != 4 {
                return Ok(());
            }
            m.incoming = Some((remote, socket, events));
            slot
        };
        self.external[slot].send_to(packet, remote).await?;
        Ok(())
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[test]
fn four_observations_require_one_signed_step_within_port_bounds() {
    let proof = |ports| SequenceEvidence {
        ip: Ipv4Addr::LOCALHOST,
        ports,
    };
    assert_eq!(
        proof([5000, 5002, 5004, 5006]).next().unwrap().1.port(),
        5008
    );
    assert_eq!(
        proof([5006, 5004, 5002, 5000]).next().unwrap().1.port(),
        4998
    );
    for ports in [
        [5000, 5001, 5003, 5004],
        [5000, 5001, 5000, 5001],
        [5000; 4],
        [65532, 65533, 65534, 65535],
        [1027, 1026, 1025, 1024],
    ] {
        assert!(proof(ports).next().is_none());
    }
    let mut profile = NatProfile {
        mapping: "destination_dependent".into(),
        port_mode: "random".into(),
        step: 1,
        ..Default::default()
    };
    assert_eq!(reported_step(&profile), None);
    profile.port_mode = "multiseq".into();
    assert_eq!(reported_step(&profile), None);
}

#[tokio::test]
async fn a_missing_or_different_wan_observation_cannot_publish_a_prediction() {
    for silent_last in [false, true] {
        let a = Gateway::new(Ipv4Addr::new(127, 10, 1, 1), 1).await;
        let b = Gateway::new(Ipv4Addr::new(127, 10, 2, 1), 1).await;
        let silent = UdpSocket::bind((Ipv4Addr::new(127, 10, 0, 99), 0))
            .await
            .unwrap();
        let last = if silent_last {
            silent.local_addr().unwrap()
        } else {
            b.observers[3]
        };
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let outcome = measure(
            1,
            None,
            [a.observers[0], a.observers[1], a.observers[2], last],
            1,
            slots.clone().try_acquire_owned().unwrap(),
            true,
        )
        .await;
        assert_eq!(outcome.reports.len(), 4);
        assert_eq!(outcome.reports[3].1.is_none(), silent_last);
        assert!(outcome.bound.is_none());
        assert_eq!(slots.available_permits(), 1);
    }
}

async fn configure(node: &NodeHandle, network: Arc<Gateway>) {
    node.candidate_for_test(SocketAddr::new(network.address.ip(), 19001))
        .await
        .unwrap();
    for kind in [PathKind::Quic, PathKind::Tcp] {
        node.block_kind_for_test(kind, true).await;
    }
    let adapter = crate::nat_fixture::Gateway::new(match network.address.ip() {
        IpAddr::V4(ip) => ip,
        _ => unreachable!(),
    })
    .await;
    node.punch_fixture(adapter, true).await;
    let (tx, rx) = oneshot::channel();
    node.commands
        .send(Command::SequenceNetwork(network, tx))
        .await
        .unwrap();
    rx.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_directional_nat_uses_the_next_port_on_both_measured_sockets() {
    let relay = spawn_relay(RelayConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        udp_listen: "127.0.0.1:0".parse().unwrap(),
        quic_listen: "127.0.0.1:0".parse().unwrap(),
        ..Default::default()
    })
    .await
    .unwrap();
    let config = NodeConfig {
        relay: format!("ws://{}/connect", relay.http),
        network: format!("seq-{}", rand::random::<u64>()),
        password: "test-sequence-password".into(),
        no_tun: true,
        allow_loopback_candidates: true,
        transport: Some("relay_tcp".into()),
        ..Default::default()
    };
    let mut a = start_node(config.clone()).unwrap();
    let mut b = start_node(config).unwrap();
    let aid = NodeId::parse(
        &a.wait_online(Duration::from_secs(25))
            .await
            .unwrap()
            .node_id,
    )
    .unwrap();
    let bid = NodeId::parse(
        &b.wait_online(Duration::from_secs(25))
            .await
            .unwrap()
            .node_id,
    )
    .unwrap();
    wait_peer(&a, bid, Some("relay_tcp"), Duration::from_secs(15))
        .await
        .unwrap();
    let ga = Gateway::new(Ipv4Addr::new(127, 9, 1, 1), 3).await;
    let gb = Gateway::new(Ipv4Addr::new(127, 9, 2, 1), -2).await;
    configure(&a, ga.clone()).await;
    configure(&b, gb.clone()).await;
    for n in [&a, &b] {
        n.force_path_for_test(None).await.unwrap();
    }
    let ready = tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            let (sa, sb) = (a.status.borrow().clone(), b.status.borrow().clone());
            if let (Some(x), Some(y)) = (sa.peers.first(), sb.peers.first())
                && x.transport.as_deref() == Some("udp")
                && y.transport.as_deref() == Some("udp")
                && x.selection_revision > 0
                && x.selection_revision == y.selection_revision
                && x.endpoint == Some(gb.external[4].local_addr().unwrap().to_string())
                && y.endpoint == Some(ga.external[4].local_addr().unwrap().to_string())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    })
    .await;
    for (n, gw, peer) in [(&a, &ga, &gb), (&b, &gb, &ga)] {
        let log = n.log.lock().unwrap().export();
        let events = log["events"].as_array().unwrap();
        if ready.is_err() {
            for e in events.iter().filter(|e| {
                let k = e["kind"].as_str().unwrap();
                k.contains("pair_")
                    || k.contains("easy_sequence")
                    || k == "punch_plan_received"
                    || k == "nat_profile_rx"
            }) {
                eprintln!("{e}");
            }
        }
        assert!(
            events
                .iter()
                .any(|e| e["kind"] == "udp_easy_sequence_measured"
                    && e["detail"]["predicted"]
                        == gw.external[4].local_addr().unwrap().to_string())
        );
        assert!(events.iter().any(|e| e["kind"] == "udp_pair_control_tx"
            && e["detail"]["attempt"] == d2d_protocol::rendezvous::SEQUENCE_ATTEMPT));
        assert!(events.iter().any(|e| e["kind"] == "udp_pair_pong"
            && e["detail"]["matched"] == true
            && e["detail"]["actual_endpoint"]
                == peer.external[4].local_addr().unwrap().to_string()));
    }
    ready.unwrap();
    for (src, dst, id, data) in [
        (&a, &b, bid, b"increasing".as_slice()),
        (&b, &a, aid, b"decreasing"),
    ] {
        src.send_application(id, data.to_vec()).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), dst.inbox.lock().await.recv())
                .await
                .unwrap()
                .unwrap()
                .payload,
            data
        );
    }
    a.stop().await;
    b.stop().await;
    relay.stop().await;
}
