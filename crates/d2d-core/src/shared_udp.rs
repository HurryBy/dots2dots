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
use tokio::sync::mpsc;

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
        if let Some(transaction) = stun::transaction(packet) {
            let expected = self.stun.lock().unwrap().get(&transaction).copied();
            if expected == Some(source) {
                if let Ok(endpoint) = stun::parse_response(packet, &transaction) {
                    self.stun.lock().unwrap().remove(&transaction);
                    let _ = self.events.try_send(NetworkEvent::Stun {
                        server: source,
                        endpoint,
                    });
                }
            }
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
