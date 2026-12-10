//! D2D datagrams, STUN and QUIC share one local UDP socket and port.
//! The NAT's public mapping can depend on the destination.
//! One Tokio registration and one Quinn UDP state own all sends and receives.
//! Raw datagrams report OS send errors; Quinn applies its own retry semantics.
use crate::transport::{NetworkEvent, Route, canonical};
use bytes::Bytes;
use d2d_protocol::{MAX_FRAME, crypto, frame, stun};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit, UdpSocketState},
};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
};
use tokio::{io::Interest, net::UdpSocket, sync::mpsc};
use tokio_util::sync::{CancellationToken, ReusableBoxFuture};

pub(crate) type StunTransactions = Arc<Mutex<HashMap<[u8; 12], SocketAddr>>>;

pub(crate) fn dispatch_stun_response(
    pending: &StunTransactions,
    packet: &[u8],
    source: SocketAddr,
    deliver: impl FnOnce(SocketAddr) -> bool,
) -> bool {
    let Some(id) = stun::transaction(packet) else {
        return false;
    };
    let mut entries = pending.lock().unwrap();
    if entries.get(&id) != Some(&source) {
        return false;
    }
    let Ok(mapped) = stun::parse_response(packet, &id) else {
        return false;
    };
    // A full receiver must leave the original transaction open for its timed retry.
    if deliver(mapped) {
        entries.remove(&id);
    }
    true
}

/// A secondary IPv4 interface has its own NAT mapping and a single packet reader.
pub(crate) struct InterfaceUdp {
    pub socket: Arc<UdpSocket>,
    pub local: SocketAddr,
    pending: StunTransactions,
    cancel: CancellationToken,
    mappings: Mutex<Vec<(SocketAddr, SocketAddr)>>,
}

impl InterfaceUdp {
    pub fn new(
        socket: UdpSocket,
        events: mpsc::Sender<NetworkEvent>,
        parent: &CancellationToken,
    ) -> io::Result<Arc<Self>> {
        let local = socket.local_addr()?;
        let interface = Arc::new(Self {
            socket: Arc::new(socket),
            local,
            pending: Default::default(),
            cancel: parent.child_token(),
            mappings: Default::default(),
        });
        crate::punch::read_udp(
            interface.socket.clone(),
            events,
            interface.cancel.clone(),
            Some(interface.pending.clone()),
            None,
        );
        Ok(interface)
    }

    pub fn probe(&self, server: SocketAddr) {
        let (id, request) = stun::binding_request();
        let mut entries = self.pending.lock().unwrap();
        if self.cancel.is_cancelled()
            || entries.len() >= 32
            || entries.values().any(|s| *s == server)
        {
            return;
        }
        entries.insert(id, server);
        drop(entries);
        let pending = self.pending.clone();
        let socket = self.socket.clone();
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            let query = async {
                for ms in [250, 500, 1000] {
                    if !pending.lock().unwrap().contains_key(&id) {
                        break;
                    }
                    let _ = socket.send_to(&request, server).await;
                    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                }
            };
            tokio::select! { _ = cancel.cancelled() => {}, _ = query => {} }
            pending.lock().unwrap().remove(&id);
        });
    }

    pub fn retire(&self) {
        self.cancel.cancel();
    }

    pub fn note_mapping(&self, server: SocketAddr, mapped: SocketAddr) {
        let mut mappings = self.mappings.lock().unwrap();
        mappings.retain(|(s, _)| *s != server);
        if mappings.len() >= 16 {
            mappings.remove(0);
        }
        mappings.push((server, mapped));
    }

    pub fn mappings(&self) -> Vec<(SocketAddr, SocketAddr)> {
        self.mappings.lock().unwrap().clone()
    }
}

struct Pending {
    bytes: Bytes,
    meta: RecvMeta,
}
struct Receiver {
    scratch: Vec<u8>,
    quic: VecDeque<Pending>,
}
pub struct SharedUdp {
    socket: UdpSocket,
    state: UdpSocketState,
    address: SocketAddr,
    receiver: Mutex<Receiver>,
    events: mpsc::Sender<NetworkEvent>,
    stun: Arc<Mutex<HashMap<[u8; 12], SocketAddr>>>,
    send_errors: AtomicU64,
    queue_drops: AtomicU64,
}

#[derive(Debug)]
struct WriteReady {
    udp: Arc<SharedUdp>,
    wait: ReusableBoxFuture<'static, io::Result<()>>,
}

impl UdpPoller for WriteReady {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = ready!(self.wait.poll(cx));
        let next = self.udp.clone().wait_writable();
        self.wait.set(next);
        Poll::Ready(result)
    }
}
impl fmt::Debug for SharedUdp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedUdp")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}
impl SharedUdp {
    pub fn new(
        socket: std::net::UdpSocket,
        events: mpsc::Sender<NetworkEvent>,
        stun: Arc<Mutex<HashMap<[u8; 12], SocketAddr>>>,
    ) -> io::Result<Arc<Self>> {
        let address = socket.local_addr()?;
        let state = UdpSocketState::new((&socket).into())?;
        Ok(Arc::new(Self {
            socket: UdpSocket::from_std(socket)?,
            state,
            address,
            receiver: Mutex::new(Receiver {
                scratch: vec![0; 65536],
                quic: VecDeque::new(),
            }),
            events,
            stun,
            send_errors: AtomicU64::new(0),
            queue_drops: AtomicU64::new(0),
        }))
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.address)
    }
    pub fn map_addr(&self, address: SocketAddr) -> SocketAddr {
        if self.address.is_ipv6() {
            if let IpAddr::V4(ip) = address.ip() {
                return SocketAddr::new(ip.to_ipv6_mapped().into(), address.port());
            }
        }
        address
    }
    pub async fn send_to(&self, bytes: &[u8], address: SocketAddr) -> io::Result<usize> {
        self.send_to_from(bytes, address, None).await
    }
    pub async fn send_to_from(
        &self,
        bytes: &[u8],
        address: SocketAddr,
        src_ip: Option<IpAddr>,
    ) -> io::Result<usize> {
        let mut transmit = Transmit {
            destination: self.map_addr(address),
            ecn: None,
            contents: bytes,
            segment_size: None,
            src_ip,
        };
        let mut sent = self.send_raw(&transmit).await;
        if let Err(error) = &sent
            && src_ip.is_some()
            && matches!(
                error.kind(),
                io::ErrorKind::AddrNotAvailable | io::ErrorKind::InvalidInput
            )
        {
            // The interface may have lost this address since receiving the packet.
            // The original route through the same socket may still be reachable.
            self.note_send_error("udp_source_unavailable", address, src_ip, error);
            transmit.src_ip = None;
            sent = self.send_raw(&transmit).await;
        }
        if let Err(error) = &sent {
            self.note_send_error("udp_send_error", address, transmit.src_ip, error);
        }
        sent.map(|()| bytes.len())
    }
    async fn send_raw(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.socket
            .async_io(Interest::WRITABLE, || {
                self.state.try_send((&self.socket).into(), transmit)
            })
            .await
    }
    fn note_send_error(
        &self,
        kind: &str,
        address: SocketAddr,
        src_ip: Option<IpAddr>,
        error: &io::Error,
    ) {
        let total = self
            .send_errors
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        if total.is_power_of_two() {
            let _ = self.events.try_send(NetworkEvent::Diagnostic {
                kind: kind.into(),
                detail: serde_json::json!({"total":total,"destination":canonical(address),
                    "local_port":self.address.port(),"source_ip":src_ip,"error":error.to_string(),"os_error":error.raw_os_error()}),
            });
        }
    }
    async fn wait_writable(self: Arc<Self>) -> io::Result<()> {
        self.socket.writable().await
    }
    pub(crate) fn io_counters(&self) -> serde_json::Value {
        serde_json::json!({
            "os_send_errors": self.send_errors.load(Ordering::Relaxed),
            "receive_queue_drops": self.queue_drops.load(Ordering::Relaxed),
        })
    }
    fn enqueue_datagram(&self, event: NetworkEvent) -> bool {
        match self.events.try_send(event) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.queue_drops.fetch_add(1, Ordering::Relaxed);
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }
    fn route_plain(&self, packet: &[u8], source: SocketAddr, destination_ip: Option<IpAddr>) {
        let source = canonical(source);
        if let Some(inner) = stun::unwrap_indication(packet) {
            if inner.len() >= 4
                && inner.len() <= MAX_FRAME + 128
                && (inner[..4] == frame::MAGIC || inner[..4] == crypto::RELAY_MAGIC)
            {
                self.enqueue_datagram(NetworkEvent::Packet {
                    bytes: Bytes::copy_from_slice(inner),
                    route: Route::received_udp(source, destination_ip),
                });
            }
            return;
        }
        if dispatch_stun_response(&self.stun, packet, source, |endpoint| {
            self.enqueue_datagram(NetworkEvent::Stun {
                server: source,
                endpoint,
                received: std::time::Instant::now(),
            })
        }) {
            return;
        }
        if packet.len() >= 4
            && packet.len() <= MAX_FRAME + 128
            && (packet[..4] == frame::MAGIC || packet[..4] == crypto::RELAY_MAGIC)
        {
            self.enqueue_datagram(NetworkEvent::Packet {
                bytes: Bytes::copy_from_slice(packet),
                route: Route::received_udp(source, destination_ip),
            });
        }
    }
}
impl AsyncUdpSocket for SharedUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(WriteReady {
            wait: ReusableBoxFuture::new(self.clone().wait_writable()),
            udp: self,
        })
    }
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.socket.try_io(Interest::WRITABLE, || {
            self.state.send((&self.socket).into(), transmit)
        })
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.address)
    }
    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }
    // GRO is expanded into individual datagrams here, before QUIC sees it.
    fn max_receive_segments(&self) -> usize {
        1
    }
    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.receiver.lock().unwrap();
        for _ in 0..32 {
            if !state.quic.is_empty() {
                let mut count = 0;
                while count < bufs.len().min(meta.len()) {
                    let Some(pending) = state.quic.pop_front() else {
                        break;
                    };
                    let buf = &mut bufs[count];
                    let out = &mut meta[count];
                    if pending.bytes.len() > buf.len() {
                        continue;
                    }
                    buf[..pending.bytes.len()].copy_from_slice(&pending.bytes);
                    *out = pending.meta;
                    count += 1;
                }
                if count > 0 {
                    return Poll::Ready(Ok(count));
                }
            }
            let mut received = [RecvMeta::default()];
            let mut buffer = [IoSliceMut::new(&mut state.scratch)];
            ready!(self.socket.poll_recv_ready(cx))?;
            match self.socket.try_io(Interest::READABLE, || {
                self.state
                    .recv((&self.socket).into(), &mut buffer, &mut received)
            }) {
                Ok(_) => {}
                // As in Quinn's Tokio adapter, a datagram error (e.g. ICMP or an
                // interface rebinding) never shuts down the shared endpoint.
                Err(_) => continue,
            }
            let incoming = received[0];
            let stride = incoming.stride.max(1);
            let length = incoming.len.min(state.scratch.len());
            for offset in (0..length).step_by(stride) {
                let end = (offset + stride).min(length);
                let packet = &state.scratch[offset..end];
                // QUIC's fixed bit is negotiated as non-greased. D2D's magic has
                // this bit clear, making classification deterministic, not heuristic.
                if packet.first().is_some_and(|b| b & 0x40 != 0) {
                    let bytes = Bytes::copy_from_slice(packet);
                    let mut m = incoming;
                    m.len = bytes.len();
                    m.stride = bytes.len();
                    if state.quic.len() < 128 {
                        state.quic.push_back(Pending { bytes, meta: m });
                    }
                } else {
                    self.route_plain(packet, incoming.addr, incoming.dst_ip);
                }
            }
        }
        // A stream of raw D2D packets must not monopolize Quinn's driver task.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn congested_receiver_retries_the_same_stun_transaction() {
        let (tx, mut rx) = mpsc::channel(1);
        let pending: StunTransactions = Default::default();
        let udp = SharedUdp::new(
            crate::transport::dual_stack_socket().unwrap(),
            tx.clone(),
            pending.clone(),
        )
        .unwrap();
        let observer = SocketAddr::from(([127, 0, 0, 1], 3478));
        let mapped = SocketAddr::from(([127, 0, 0, 1], 42424));
        let (id, _) = stun::binding_request();
        pending.lock().unwrap().insert(id, observer);
        let response = stun::binding_response(&id, mapped);
        tx.try_send(NetworkEvent::Diagnostic {
            kind: "other".into(),
            detail: serde_json::Value::Null,
        })
        .unwrap();
        udp.route_plain(&response, observer, None);
        assert_eq!(pending.lock().unwrap().get(&id), Some(&observer));
        rx.recv().await.unwrap();
        udp.route_plain(&response, observer, None);
        assert!(
            matches!(rx.recv().await, Some(NetworkEvent::Stun {endpoint,server,..}) if endpoint == mapped && server == observer)
        );
        assert!(pending.lock().unwrap().is_empty());
        assert_eq!(udp.io_counters()["receive_queue_drops"], 1);
    }

    #[tokio::test]
    async fn shared_socket_reports_kernel_send_rejection() {
        let (tx, mut rx) = mpsc::channel(4);
        let udp = SharedUdp::new(
            crate::transport::dual_stack_socket().unwrap(),
            tx,
            Default::default(),
        )
        .unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = receiver.local_addr().unwrap();
        // Exceeds the IPv4 UDP payload limit, independently of route or MTU.
        assert!(udp.send_to(&vec![0; 65536], remote).await.is_err());
        let Some(NetworkEvent::Diagnostic { kind, detail }) = rx.recv().await else {
            panic!("missing kernel error")
        };
        assert_eq!(kind, "udp_send_error");
        assert_eq!(detail["destination"], remote.to_string());
        assert_eq!(detail["total"], 1);
        udp.send_to(b"valid", remote).await.unwrap();
        let mut buf = [0; 16];
        let (n, source) = receiver.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"valid");
        assert_eq!(source.port(), udp.local_addr().unwrap().port());
    }

    #[tokio::test]
    async fn shared_socket_stun_handshake_and_data_keep_the_local_destination() {
        use crypto::{Identity, NetworkKey, PendingHandshake};
        let (tx, mut rx) = mpsc::channel(8);
        let pending: StunTransactions = Default::default();
        let udp = SharedUdp::new(
            crate::transport::dual_stack_socket().unwrap(),
            tx,
            pending.clone(),
        )
        .unwrap();
        let (_quic, _) = crate::transport::make_shared_quic_endpoint(udp.clone()).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = peer.local_addr().unwrap();
        // Windows permits binding unassigned 127/8 aliases but rejects their
        // use as IP_PKTINFO sources. Its assigned loopback address is 127.0.0.1.
        let dst_ip = if cfg!(windows) {
            [127, 0, 0, 1]
        } else {
            [127, 0, 0, 2]
        };
        let dest = SocketAddr::from((dst_ip, udp.local_addr().unwrap().port()));
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let mut buf = [0; 2048];
            let (id, request) = stun::binding_request();
            pending.lock().unwrap().insert(id, remote);
            udp.send_to(&request, remote).await.unwrap();
            let (n, observed) = peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(stun::parse_binding_request(&buf[..n]), Some(id));
            assert_eq!(observed.port(), dest.port());
            peer.send_to(&stun::binding_response(&id, observed), observed).await.unwrap();
            assert!(matches!(rx.recv().await, Some(NetworkEvent::Stun {server,endpoint,..}) if server == remote && endpoint == observed));

            let a = Identity::generate();
            let b = Identity::generate();
            let key = NetworkKey::from_bytes([7;32]);
            let (handshake, hello) = PendingHandshake::initiate(&a, &b.public, &key).unwrap();
            peer.send_to(&hello, dest).await.unwrap();
            let Some(NetworkEvent::Packet { bytes, route }) = rx.recv().await else { panic!("missing handshake") };
            assert_eq!(route.key(), Route::Udp(remote).key());
            let (address, local) = route.main_udp().unwrap();
            assert_eq!((address, local), (remote, Some(dest.ip())));
            let (mut responder, reply) = crypto::respond(&b, &a.public, &key, &bytes).unwrap();
            udp.send_to_from(&reply, address, local).await.unwrap();
            let (n, from) = peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, dest);
            let mut initiator = handshake.finish(&buf[..n]).unwrap();
            let encrypted = initiator.encrypt(b"from peer").unwrap();
            peer.send_to(&stun::wrap_indication(&encrypted), dest).await.unwrap();
            let Some(NetworkEvent::Packet { bytes, route }) = rx.recv().await else { panic!("missing encrypted data") };
            assert_eq!(responder.decrypt(&bytes).unwrap(), b"from peer");
            assert_eq!(route.main_udp(), Some((remote, Some(dest.ip()))));
            let encrypted = responder.encrypt(b"from shared socket").unwrap();
            udp.send_to_from(&encrypted, address, local).await.unwrap();
            let (n, from) = peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, dest);
            assert_eq!(initiator.decrypt(&buf[..n]).unwrap(), b"from shared socket");

            if udp.local_addr().unwrap().is_ipv6() {
                let peer6 = UdpSocket::bind("[::1]:0").await.unwrap();
                let dest6 = SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), dest.port());
                peer6.send_to(&initiator.encrypt(b"ipv6").unwrap(), dest6).await.unwrap();
                let Some(NetworkEvent::Packet { bytes, route }) = rx.recv().await else { panic!("missing IPv6 data") };
                assert_eq!(responder.decrypt(&bytes).unwrap(), b"ipv6");
                let (remote6, source6) = route.main_udp().unwrap();
                assert_eq!((remote6, source6), (peer6.local_addr().unwrap(), Some(dest6.ip())));
                udp.send_to_from(&responder.encrypt(b"reply6").unwrap(), remote6, source6).await.unwrap();
                let (n, from) = peer6.recv_from(&mut buf).await.unwrap();
                assert_eq!(from, dest6);
                assert_eq!(initiator.decrypt(&buf[..n]).unwrap(), b"reply6");
            }
        }).await.unwrap();
    }

    #[tokio::test]
    async fn equal_udp_ports_on_two_interfaces_have_distinct_path_keys() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = a.local_addr().unwrap().port();
        let b = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 2], port)))
            .await
            .unwrap();
        let address = SocketAddr::from(([127, 0, 0, 3], 4242));
        let route = |socket| {
            Route::PunchedUdp {
                socket: Arc::new(socket),
                address,
            }
            .key()
        };
        let (a, b) = (route(a), route(b));
        assert_eq!(a.local_port, b.local_port);
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn interface_demultiplexes_concurrent_stun_and_uses_same_data_socket() {
        let (tx, mut rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let interface = InterfaceUdp::new(udp, tx, &cancel).unwrap();
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 128];
        let mut answers = Vec::new();
        for server in [&a, &b] {
            interface.probe(server.local_addr().unwrap());
            let (n, from) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                server.recv_from(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(from, interface.local);
            answers.push(stun::binding_response(
                &stun::transaction(&buf[..n]).unwrap(),
                from,
            ));
        }
        // Wrong observer for A's transaction, then B's valid answer and a D2D frame.
        b.send_to(&answers[0], interface.local).await.unwrap();
        b.send_to(&answers[1], interface.local).await.unwrap();
        a.send_to(&frame::MAGIC, interface.local).await.unwrap();
        a.send_to(&answers[0], interface.local).await.unwrap();
        let mut observers = std::collections::HashSet::new();
        let mut data = false;
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !data || observers.len() < 2 {
                match rx.recv().await.unwrap() {
                    NetworkEvent::InterfaceStun {
                        socket,
                        server,
                        endpoint,
                    } => {
                        assert!(Arc::ptr_eq(&socket, &interface.socket));
                        assert_eq!(endpoint, interface.local);
                        assert!(observers.insert(server));
                    }
                    NetworkEvent::Packet {
                        route: Route::PunchedUdp { socket, address },
                        ..
                    } => {
                        assert!(Arc::ptr_eq(&socket, &interface.socket));
                        socket.send_to(b"data reply", address).await.unwrap();
                        data = true;
                    }
                    _ => panic!("misattributed interface datagram"),
                }
            }
        })
        .await
        .unwrap();
        let (n, from) = a.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..n], from), (&b"data reply"[..], interface.local));
        cancel.cancel();
    }
}
