//! D2D datagrams, STUN and QUIC share one real UDP socket and NAT mapping.
//! The underlying Quinn UDP adapter preserves GRO/GSO and serializes Windows
//! segmentation socket options for BOTH raw datagrams and QUIC transmits.
use crate::transport::{NetworkEvent, Route, canonical};
use bytes::Bytes;
use d2d_protocol::{MAX_FRAME, crypto, frame, stun};
use quinn::{
    AsyncUdpSocket, Runtime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::{net::UdpSocket, sync::mpsc};
use tokio_util::sync::CancellationToken;

pub(crate) type StunTransactions = Arc<Mutex<HashMap<[u8; 12], SocketAddr>>>;

pub(crate) fn take_stun_response(
    pending: &StunTransactions,
    packet: &[u8],
    source: SocketAddr,
) -> Option<SocketAddr> {
    let id = stun::transaction(packet)?;
    let mut entries = pending.lock().unwrap();
    if entries.get(&id) != Some(&source) {
        return None;
    }
    let mapped = stun::parse_response(packet, &id).ok()?;
    entries.remove(&id);
    Some(mapped)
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
    inner: Arc<dyn AsyncUdpSocket>,
    address: SocketAddr,
    receiver: Mutex<Receiver>,
    events: mpsc::Sender<NetworkEvent>,
    stun: Arc<Mutex<HashMap<[u8; 12], SocketAddr>>>,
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
        let inner = quinn::TokioRuntime.wrap_udp_socket(socket)?;
        Ok(Arc::new(Self {
            inner,
            address,
            receiver: Mutex::new(Receiver {
                scratch: vec![0; 65536],
                quic: VecDeque::new(),
            }),
            events,
            stun,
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
    pub async fn send_to(self: &Arc<Self>, bytes: &[u8], address: SocketAddr) -> io::Result<usize> {
        self.send_to_from(bytes, address, None).await
    }
    pub async fn send_to_from(
        self: &Arc<Self>,
        bytes: &[u8],
        address: SocketAddr,
        src_ip: Option<IpAddr>,
    ) -> io::Result<usize> {
        let transmit = Transmit {
            destination: self.map_addr(address),
            ecn: None,
            contents: bytes,
            segment_size: None,
            src_ip,
        };
        let mut poller = None;
        loop {
            match self.inner.try_send(&transmit) {
                Ok(()) => return Ok(bytes.len()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let poller =
                        poller.get_or_insert_with(|| self.inner.clone().create_io_poller());
                    futures_util::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?;
                }
                Err(error) => return Err(error),
            }
        }
    }
    fn route_plain(&self, packet: &[u8], source: SocketAddr) {
        let source = canonical(source);
        if let Some(inner) = stun::unwrap_indication(packet) {
            if inner.len() >= 4
                && inner.len() <= MAX_FRAME + 128
                && (inner[..4] == frame::MAGIC || inner[..4] == crypto::RELAY_MAGIC)
            {
                let _ = self.events.try_send(NetworkEvent::Packet {
                    bytes: Bytes::copy_from_slice(inner),
                    route: Route::Udp(source),
                });
            }
            return;
        }
        if let Some(endpoint) = take_stun_response(&self.stun, packet, source) {
            let _ = self.events.try_send(NetworkEvent::Stun {
                server: source,
                endpoint,
                received: std::time::Instant::now(),
            });
        } else if packet.len() >= 4
            && packet.len() <= MAX_FRAME + 128
            && (packet[..4] == frame::MAGIC || packet[..4] == crypto::RELAY_MAGIC)
        {
            let _ = self.events.try_send(NetworkEvent::Packet {
                bytes: Bytes::copy_from_slice(packet),
                route: Route::Udp(source),
            });
        }
    }
}
impl AsyncUdpSocket for SharedUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.address)
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    // GRO is expanded into individual datagrams here, before QUIC sees it.
    fn max_receive_segments(&self) -> usize {
        1
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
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
            match self.inner.poll_recv(cx, &mut buffer, &mut received) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(0)) => return Poll::Pending,
                Poll::Ready(Ok(_)) => {}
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
                    self.route_plain(packet, incoming.addr);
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
