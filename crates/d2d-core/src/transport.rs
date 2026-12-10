use anyhow::{Result, ensure};
use bytes::Bytes;
use d2d_protocol::{
    MAX_FRAME, QUEUE_DEPTH,
    path::{PathKey, PathKind},
};
use futures_util::{SinkExt, StreamExt};
use quinn::{Endpoint, ServerConfig, TransportConfig};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpStream, sync::mpsc};
use tokio_util::{
    codec::{Framed, LengthDelimitedCodec},
    sync::CancellationToken,
};

#[derive(Clone)]
pub enum Route {
    Udp(SocketAddr),
    UdpFrom {
        address: SocketAddr,
        local_ip: IpAddr,
    },
    PunchedUdp {
        socket: Arc<tokio::net::UdpSocket>,
        address: SocketAddr,
    },
    Quic(quinn::Connection),
    Tcp {
        address: SocketAddr,
        sender: mpsc::Sender<Bytes>,
        connection_id: u64,
    },
    PeerRelay(d2d_protocol::frame::NodeId),
    RelayUdp,
    RelayQuic(quinn::Connection),
    RelayTcp,
}
impl Route {
    pub(crate) fn received_udp(address: SocketAddr, dst: Option<IpAddr>) -> Self {
        let address = canonical(address);
        let local_ip = dst.map(|ip| canonical(SocketAddr::new(ip, 0)).ip());
        let usable = local_ip.filter(|ip| {
            ip.is_ipv4() == address.is_ipv4()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
                // RecvMeta carries an IP without the link-local interface scope.
                && !matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
        });
        usable.map_or(Self::Udp(address), |local_ip| Self::UdpFrom { address, local_ip })
    }

    pub(crate) fn remote_addr(&self) -> Option<SocketAddr> {
        match *self {
            Self::Udp(a) | Self::UdpFrom { address: a, .. } | Self::PunchedUdp { address: a, .. } => {
                Some(a)
            }
            Self::Tcp { address, .. } => Some(address),
            Self::Quic(ref c) => Some(canonical(c.remote_address())),
            _ => None,
        }
    }

    pub(crate) fn main_udp(&self) -> Option<(SocketAddr, Option<IpAddr>)> {
        match *self {
            Self::Udp(address) => Some((address, None)),
            Self::UdpFrom { address, local_ip } => Some((address, Some(local_ip))),
            _ => None,
        }
    }

    pub fn key(&self) -> PathKey {
        match self {
            // A reply supplying the local address still confirms the same shared
            // socket and remote endpoint as the original outgoing check.
            Self::Udp(a) | Self::UdpFrom { address: a, .. } => PathKey::new(PathKind::Udp, a),
            Self::PunchedUdp { socket, address } => {
                let mut key = PathKey::new(PathKind::Udp, address);
                if let Ok(local) = socket.local_addr() {
                    key.local_port = local.port();
                    // The same UDP port can be bound on distinct physical IPv4 interfaces.
                    // Include the source address in the existing local route discriminator.
                    if let IpAddr::V4(ip) = local.ip() {
                        key.connection_id = u64::from(u32::from(ip));
                    }
                }
                key
            }
            Self::Quic(c) => {
                let mut key = PathKey::new(PathKind::Quic, canonical(c.remote_address()));
                key.connection_id = c.stable_id() as u64;
                key
            }
            Self::Tcp {
                address,
                connection_id,
                ..
            } => {
                let mut key = PathKey::new(PathKind::Tcp, address);
                key.connection_id = *connection_id;
                key
            }
            Self::PeerRelay(via) => PathKey::new(PathKind::PeerRelay, via.to_string()),
            Self::RelayUdp => PathKey::new(PathKind::RelayUdp, "relay"),
            Self::RelayQuic(_) => PathKey::new(PathKind::RelayQuic, "relay"),
            Self::RelayTcp => PathKey::new(PathKind::RelayTcp, "relay"),
        }
    }
    pub fn alive(&self) -> bool {
        match self {
            Self::Quic(c) | Self::RelayQuic(c) => c.close_reason().is_none(),
            Self::Tcp { sender, .. } => !sender.is_closed(),
            _ => true,
        }
    }
    pub fn max_payload(&self) -> usize {
        let frame_size = match self {
            Self::Quic(c) | Self::RelayQuic(c) => c.max_datagram_size().unwrap_or(1100),
            Self::PeerRelay(_) => MAX_FRAME.saturating_sub(d2d_protocol::frame::HEADER_LEN + 32),
            _ => MAX_FRAME,
        };
        frame_size.saturating_sub(d2d_protocol::frame::HEADER_LEN + 16)
    }
}

pub enum NetworkEvent {
    Diagnostic {
        kind: String,
        detail: serde_json::Value,
    },
    Packet {
        bytes: Bytes,
        route: Route,
    },
    RouteReady {
        peer: d2d_protocol::frame::NodeId,
        route: Route,
    },
    HeldTcpFinished {
        peer: d2d_protocol::frame::NodeId,
        target: SocketAddr,
        ticket: u64,
        result: std::io::Result<TcpStream>,
    },
    RelayQuicReady(quinn::Connection),
    Control(d2d_protocol::control::Control),
    ControlClosed(String),
    TunPacket(Vec<u8>),
    TunClosed(String),
    Stun {
        server: SocketAddr,
        endpoint: SocketAddr,
        received: std::time::Instant,
    },
    InterfaceStun {
        socket: Arc<tokio::net::UdpSocket>,
        server: SocketAddr,
        endpoint: SocketAddr,
    },
    NatReport {
        report: crate::nat::NatReport,
        network: CancellationToken,
    },
    PunchReady {
        peer: d2d_protocol::frame::NodeId,
        generation: u64,
        sockets: Vec<Arc<tokio::net::UdpSocket>>,
        candidates: Vec<SocketAddr>,
        bound_candidates: Vec<(SocketAddr, SocketAddr)>,
        sniper_endpoint: Option<SocketAddr>,
        stun_verified: bool,
        permits: Vec<tokio::sync::OwnedSemaphorePermit>,
    },
    PunchPostWarmup {
        peer: d2d_protocol::frame::NodeId,
        generation: u64,
        candidates: Vec<SocketAddr>,
    },
    PunchFire {
        peer: d2d_protocol::frame::NodeId,
        generation: u64,
    },
    PairPulse {
        peer: d2d_protocol::frame::NodeId,
        local_generation: u64,
        remote_generation: u64,
        transaction: u64,
        index: u8,
    },
    PunchMeasured {
        request: crate::punch_renewal::Measurement,
        sockets: Vec<crate::punch_renewal::MeasuredSocket>,
    },
    TcpStun {
        sample: crate::tcp_punch::TcpStunSample,
        network: CancellationToken,
    },
    PortMapped {
        network: CancellationToken,
        udp: Option<SocketAddr>,
        tcp: Option<SocketAddr>,
        wan_ip: Option<IpAddr>,
        double_nat: bool,
        backend: String,
    },
}

pub fn dual_stack_socket() -> Result<std::net::UdpSocket> {
    dual_stack_socket_on(None, None)
}

pub fn dual_stack_socket_on(
    physical_v4: Option<std::net::Ipv4Addr>,
    physical_if_v4: Option<u32>,
) -> Result<std::net::UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
        .and_then(|s| {
            s.set_only_v6(false)?;
            s.bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())?;
            Ok(s)
        })
        .or_else(|_| {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            s.bind(&"0.0.0.0:0".parse::<SocketAddr>().unwrap().into())?;
            Ok::<_, std::io::Error>(s)
        })?;
    if physical_v4.is_some() || physical_if_v4.is_some() {
        crate::net_env::bind_socket_to_physical_v4(&socket, physical_v4, physical_if_v4);
    }
    crate::net_env::disable_windows_udp_connreset(&socket);
    socket.set_nonblocking(true)?;
    let _ = socket.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(4 * 1024 * 1024);
    Ok(socket.into())
}
pub fn socket_addr_for(socket: &crate::shared_udp::SharedUdp, addr: SocketAddr) -> SocketAddr {
    if socket.local_addr().is_ok_and(|local| local.is_ipv6()) && addr.is_ipv4() {
        if let IpAddr::V4(ip) = addr.ip() {
            return SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), addr.port());
        }
    }
    addr
}
pub fn canonical(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(a) = addr {
        if let Some(ip) = a.ip().to_ipv4_mapped() {
            return SocketAddr::new(ip.into(), a.port());
        }
    }
    addr
}

pub fn make_quic_endpoint(bind: Option<SocketAddr>) -> Result<(Endpoint, String)> {
    let (server, fingerprint) = quic_server()?;
    let socket = if let Some(addr) = bind {
        let s = std::net::UdpSocket::bind(addr)?;
        s.set_nonblocking(true)?;
        s
    } else {
        dual_stack_socket()?
    };
    let mut config = quinn::EndpointConfig::default();
    config.grease_quic_bit(false);
    let endpoint = Endpoint::new(config, Some(server), socket, Arc::new(quinn::TokioRuntime))?;
    Ok((endpoint, fingerprint))
}
pub(crate) fn make_shared_quic_endpoint(
    socket: Arc<crate::shared_udp::SharedUdp>,
) -> Result<(Endpoint, String)> {
    let (server, fingerprint) = quic_server()?;
    let mut config = quinn::EndpointConfig::default();
    config.grease_quic_bit(false);
    Ok((
        Endpoint::new_with_abstract_socket(
            config,
            Some(server),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?,
        fingerprint,
    ))
}
fn quic_server() -> Result<(ServerConfig, String)> {
    let cert = rcgen::generate_simple_self_signed(vec!["d2d.local".into()])?;
    let fingerprint = hex::encode(Sha256::digest(cert.cert.der()));
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())?;
    tls.alpn_protocols = vec![b"d2d/1".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut server = ServerConfig::with_crypto(Arc::new(crypto));
    server.transport_config(Arc::new(quic_transport()));
    Ok((server, fingerprint))
}
fn quic_transport() -> TransportConfig {
    let mut t = TransportConfig::default();
    t.max_concurrent_bidi_streams(4u32.into())
        .max_concurrent_uni_streams(0u32.into());
    t.datagram_receive_buffer_size(Some(1024 * 1024))
        .datagram_send_buffer_size(1024 * 1024);
    t.keep_alive_interval(Some(Duration::from_secs(10)))
        .max_idle_timeout(Some(Duration::from_secs(35).try_into().unwrap()));
    t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    t
}

#[derive(Debug)]
struct PinVerifier {
    fingerprint: Vec<u8>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}
impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if Sha256::digest(end.as_ref()).as_slice() == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "D2D certificate pin mismatch".into(),
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            msg,
            cert,
            sig,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            msg,
            cert,
            sig,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
// D2D/1 uses a classical Noise suite; ring also keeps TLS portable across all three targets.
#[allow(deprecated)]
pub async fn connect_quic(
    endpoint: &Endpoint,
    address: SocketAddr,
    fingerprint: &str,
) -> Result<quinn::Connection> {
    let fingerprint = hex::decode(fingerprint)?;
    ensure!(fingerprint.len() == 32, "bad certificate pin");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier {
            fingerprint,
            provider,
        }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"d2d/1".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(quic_transport()));
    let address = if endpoint.local_addr()?.is_ipv6() && address.is_ipv4() {
        if let IpAddr::V4(ip) = address.ip() {
            SocketAddr::new(ip.to_ipv6_mapped().into(), address.port())
        } else {
            address
        }
    } else {
        address
    };
    Ok(tokio::time::timeout(
        Duration::from_secs(4),
        endpoint.connect_with(config, address, "d2d.local")?,
    )
    .await??)
}

pub fn spawn_quic_reader(
    connection: quinn::Connection,
    relay: bool,
    tx: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
) {
    spawn_quic_reader_guarded(connection, relay, tx, cancel, None);
}
pub(crate) fn spawn_quic_reader_guarded(
    connection: quinn::Connection,
    relay: bool,
    tx: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
) {
    tokio::spawn(async move {
        let _permit = permit;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                packet = connection.read_datagram() => {
                    let Ok(bytes) = packet else { break; }; if bytes.len() > MAX_FRAME { continue; }
                    let route = if relay { Route::RelayQuic(connection.clone()) } else { Route::Quic(connection.clone()) };
                    // Never block the network receive loop behind a full user queue.
                    let _ = tx.try_send(NetworkEvent::Packet { bytes, route });
                }
            }
        }
        connection.close(0u32.into(), b"session closed");
    });
}

pub fn spawn_tcp(
    stream: TcpStream,
    tx: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
) -> Result<Route> {
    spawn_tcp_guarded(stream, tx, cancel, None)
}
pub(crate) fn spawn_tcp_guarded(
    stream: TcpStream,
    tx: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> Result<Route> {
    let cancel = cancel.child_token();
    stream.set_nodelay(true)?;
    let socket = socket2::SockRef::from(&stream);
    let _ = socket.set_send_buffer_size(2 * 1024 * 1024);
    let _ = socket.set_recv_buffer_size(2 * 1024 * 1024);
    let address = canonical(stream.peer_addr()?);
    let codec = LengthDelimitedCodec::builder()
        .max_frame_length(MAX_FRAME)
        .new_codec();
    let (mut write, mut read) = Framed::new(stream, codec).split();
    let (send, mut receive) = mpsc::channel::<Bytes>(QUEUE_DEPTH);
    let route = Route::Tcp {
        address,
        sender: send,
        connection_id: rand::random(),
    };
    let read_route = route.clone();
    let read_cancel = cancel.clone();
    tokio::spawn(async move {
        let _permit = permit;
        loop {
            tokio::select! {
                _ = read_cancel.cancelled() => break,
                frame = tokio::time::timeout(Duration::from_secs(35),read.next()) => match frame {
                    Ok(Some(Ok(bytes))) => { if d2d_protocol::frame::Header::parse(&bytes).is_err(){break;} if tx.send(NetworkEvent::Packet { bytes: bytes.freeze(), route: read_route.clone() }).await.is_err() { break; } },
                    _ => break,
                }
            }
        }
        read_cancel.cancel();
    });
    tokio::spawn(async move {
        loop {
            tokio::select! { _ = cancel.cancelled() => break, bytes = receive.recv() => {
                let Some(bytes) = bytes else { break; };
                let batch=async{write.feed(bytes).await?;for _ in 1..32{let Ok(next)=receive.try_recv()else{break;};write.feed(next).await?;}write.flush().await};
                match tokio::time::timeout(Duration::from_secs(3), batch).await { Ok(Ok(())) => {}, _ => break }
            } }
        }
        cancel.cancel();
    });
    Ok(route)
}
