use super::*;
use d2d_protocol::crypto::{Identity, NetworkKey, PendingHandshake, respond};
use std::net::Ipv4Addr;

#[test]
fn initial_rendezvous_leaves_both_original_target_batches_time_to_finish() {
    let now = Instant::now();
    let mut pair = State::default();
    assert!(pair.waiting_for_warmup((10, 20), 0, now));
    pair.note_new_post_samples((10, 20));
    assert!(pair.waiting_for_warmup((10, 20), 0, now));
    pair.note_new_post_samples((10, 20));
    assert!(!pair.waiting_for_warmup((10, 20), 0, now));
    assert_eq!(pair.opening((10, 20), now).ordinal, 0);
    assert!(pair.waiting_for_warmup((11, 21), 1, now));
    assert_eq!(pair.opening((11, 21), now).ordinal, 1);
    pair.note_new_post_samples((11, 21));
    assert!(!pair.waiting_for_warmup((11, 21), 1, now));
    assert!(pair.waiting_for_warmup((12, 22), 1, now));
    assert!(!pair.waiting_for_warmup((12, 22), 1, now + Duration::from_millis(900)));
}

struct Mapping {
    external: UdpSocket,
    owner: Arc<UdpSocket>,
    endpoint: SocketAddrV4,
}

fn socket(ip: Ipv4Addr) -> UdpSocket {
    let socket: socket2::Socket = std::net::UdpSocket::bind((ip, 0)).unwrap().into();
    crate::net_env::disable_windows_udp_connreset(&socket);
    socket.set_nonblocking(true).unwrap();
    UdpSocket::from_std(socket.into()).unwrap()
}

/// All mappings remain live for the entire test. The gateway's connected
/// external sockets let the OS enforce the remote-address/port filter. Only
/// one entry admits the peer; every other entry stays pinned to the other
/// sender. Two external WAN addresses share one internal main socket.
async fn exchange_through_only_mapping(admitted: usize, last_round: u64, renew: bool) -> (u64, u8) {
    const AUXILIARY: usize = 16;
    let mobile = socket(Ipv4Addr::LOCALHOST);
    let busy = socket(Ipv4Addr::LOCALHOST);
    let main = Arc::new(socket(Ipv4Addr::LOCALHOST));
    let gateway = socket(Ipv4Addr::LOCALHOST);
    let SocketAddr::V4(gateway_address) = gateway.local_addr().unwrap() else {
        unreachable!()
    };
    let mut mappings = Vec::new();
    for index in 0..AUXILIARY + 2 {
        let wan = if index == AUXILIARY + 1 { 11 } else { 10 };
        let external = socket(Ipv4Addr::new(127, 0, 0, wan));
        let permitted = if index == admitted { &mobile } else { &busy };
        external
            .connect(permitted.local_addr().unwrap())
            .await
            .unwrap();
        let SocketAddr::V4(endpoint) = external.local_addr().unwrap() else {
            unreachable!()
        };
        let owner = if index < AUXILIARY {
            Arc::new(socket(Ipv4Addr::LOCALHOST))
        } else {
            main.clone()
        };
        mappings.push(Mapping {
            external,
            owner,
            endpoint,
        });
    }

    let a = Identity::generate();
    let b = Identity::generate();
    let key = NetworkKey::from_bytes([5; 32]);
    let (handshake, hello) = PendingHandshake::initiate(&a, &b.public, &key).unwrap();
    let (mut receiver, reply) = respond(&b, &a.public, &key, &hello).unwrap();
    let mut sender = handshake.finish(&reply).unwrap();
    let mut buf = [0; 256];
    for round in 0..=last_round {
        for slot in 0..ATTEMPTS {
            let auxiliary = mappings[..AUXILIARY]
                .iter()
                .map(|m| Listener {
                    mapped: m.endpoint,
                    socket: Some(m.owner.clone()),
                })
                .collect();
            let wans = mappings[AUXILIARY..].iter().map(|m| Listener {
                mapped: m.endpoint,
                socket: None,
            });
            let renewed = usize::from(renew && round > 0);
            let choice = choose_listener(slot, round, auxiliary, renewed, wans).unwrap();
            let mapping = mappings
                .iter()
                .find(|m| m.endpoint == choice.mapped)
                .unwrap();
            let body = b"mobile to held listener";
            mobile
                .send_to(&sender.encrypt(body).unwrap(), choice.mapped)
                .await
                .unwrap();
            let Ok(recv) =
                tokio::time::timeout(Duration::from_millis(55), mapping.external.recv(&mut buf))
                    .await
            else {
                continue;
            };
            let n = recv.unwrap();
            gateway
                .send_to(&buf[..n], mapping.owner.local_addr().unwrap())
                .await
                .unwrap();
            let selected_owner = match choice.route(gateway_address) {
                Route::Udp(_) => main.clone(),
                Route::PunchedUdp { socket, .. } => socket,
                _ => unreachable!(),
            };
            let (n, source) =
                tokio::time::timeout(Duration::from_secs(1), selected_owner.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(receiver.decrypt(&buf[..n]).unwrap(), body);
            let answer = b"held listener to mobile";
            selected_owner
                .send_to(&receiver.encrypt(answer).unwrap(), source)
                .await
                .unwrap();
            let (n, inside) = gateway.recv_from(&mut buf).await.unwrap();
            assert_eq!(inside, mapping.owner.local_addr().unwrap());
            mapping.external.send(&buf[..n]).await.unwrap();
            let (n, source) = mobile.recv_from(&mut buf).await.unwrap();
            assert_eq!(source, SocketAddr::V4(mappings[admitted].endpoint));
            assert_eq!(sender.decrypt(&buf[..n]).unwrap(), answer);
            return (round, slot);
        }
    }
    panic!("the held listener was never offered within the peer's mapping lifetime")
}

#[tokio::test]
async fn saturated_auxiliary_list_still_checks_both_main_wans_and_rotates_held_ports() {
    tokio::time::timeout(Duration::from_secs(8), async {
        assert_eq!(exchange_through_only_mapping(16, 0, false).await, (0, 1));
        assert_eq!(exchange_through_only_mapping(17, 0, false).await, (0, 2));
        assert_eq!(exchange_through_only_mapping(0, 0, false).await, (0, 0));
        assert_eq!(exchange_through_only_mapping(3, 3, false).await, (3, 0));
        assert_eq!(exchange_through_only_mapping(2, 2, true).await, (2, 0));
    })
    .await
    .expect("the chosen UDP socket must remain usable in both directions");
}
