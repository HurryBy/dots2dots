//! Mechanical loopback socket adapter for unmodified upstream EasyTier core.
//! No routing, framing, crypto, queues or protocol logic is replaced here.
use anyhow::{Result, bail};
use async_trait::async_trait;
use bytes::BytesMut;
use easytier_core::{
    connectivity::{
        direct::DirectConnectorHost,
        manual::{ManualConnectorHost, ManualInterfaceAddrs},
    },
    host::dns::{DnsQuery, DnsRecordResolver, DnsResolver, DnsSrvRecord},
    socket::{
        SocketContext,
        tcp::{
            TcpConnectOptions, TcpListenOptions, VirtualTcpListener, VirtualTcpListenerFactory,
            VirtualTcpSocket, VirtualTcpSocketFactory, VirtualTcpSplit,
        },
        udp::{
            PreferredIpv6Source, UdpBindOptions, UdpSocketDatagram, UdpSocketRecvMeta,
            VirtualUdpSocket, VirtualUdpSocketFactory,
        },
    },
};
use easytier_proto::peer_rpc::GetIpListResponse;
use std::{
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
};
use url::Url;

#[derive(Default)]
pub struct Host;
// Sample only the first 64 UDP IP frames, before timing. Header positions are
// upstream UDPTunnelHeader (8 bytes) + PeerManagerHeader (type=8, flags=9).
pub static ENCRYPTED_SAMPLES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static CLEAR_SAMPLES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub struct Tcp(TcpStream);
pub struct Listener(TcpListener);
pub struct Udp(UdpSocket);

#[cfg(windows)]
fn tune_socket<T: std::os::windows::io::AsSocket>(socket: &T) -> io::Result<()> {
    let socket = socket2::SockRef::from(socket);
    socket.set_send_buffer_size(4 * 1024 * 1024)?;
    socket.set_recv_buffer_size(4 * 1024 * 1024)
}
#[cfg(unix)]
fn tune_socket<T: std::os::fd::AsFd>(socket: &T) -> io::Result<()> {
    let socket = socket2::SockRef::from(socket);
    socket.set_send_buffer_size(4 * 1024 * 1024)?;
    socket.set_recv_buffer_size(4 * 1024 * 1024)
}

impl AsyncRead for Tcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Tcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }
}
impl VirtualTcpSocket for Tcp {
    fn into_split(self) -> VirtualTcpSplit {
        let (a, b) = self.0.into_split();
        (Box::new(a), Box::new(b))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.0.peer_addr()
    }
}
#[async_trait]
impl VirtualTcpSocketFactory for Host {
    type Socket = Tcp;
    async fn connect_tcp(&self, options: TcpConnectOptions) -> Result<Tcp> {
        anyhow::ensure!(
            options.remote_addr.ip().is_loopback(),
            "benchmark sockets must stay on loopback"
        );
        let socket = if options.remote_addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        if let Some(local) = options.bind.local_addr {
            socket.bind(local)?;
        }
        let stream = socket.connect(options.remote_addr).await?;
        stream.set_nodelay(true)?;
        tune_socket(&stream)?;
        Ok(Tcp(stream))
    }
}
#[async_trait]
impl VirtualTcpListener for Listener {
    type Socket = Tcp;
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
    async fn accept(&self) -> io::Result<(Tcp, SocketAddr)> {
        let (stream, remote) = self.0.accept().await?;
        stream.set_nodelay(true)?;
        tune_socket(&stream)?;
        Ok((Tcp(stream), remote))
    }
}
#[async_trait]
impl VirtualTcpListenerFactory for Host {
    type Listener = Listener;
    async fn bind_tcp(&self, options: TcpListenOptions) -> Result<Arc<Listener>> {
        let addr = options.bind.local_addr.unwrap_or("127.0.0.1:0".parse()?);
        anyhow::ensure!(
            addr.ip().is_loopback() || addr.ip().is_unspecified(),
            "benchmark listener must stay on loopback"
        );
        Ok(Arc::new(Listener(TcpListener::bind(addr).await?)))
    }
}
#[async_trait]
impl VirtualUdpSocket for Udp {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        use std::sync::atomic::Ordering::Relaxed;
        if ENCRYPTED_SAMPLES.load(Relaxed) + CLEAR_SAMPLES.load(Relaxed) < 64
            && data.len() >= 24
            && data[4] == 3
            && data[16] == 1
        {
            if data[17] & 1 == 1 {
                ENCRYPTED_SAMPLES.fetch_add(1, Relaxed);
            } else {
                CLEAR_SAMPLES.fetch_add(1, Relaxed);
            }
        }
        self.0.send_to(data, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.0.recv_from(buf).await
    }
    async fn recv_datagram(&self) -> io::Result<UdpSocketDatagram> {
        let mut payload = BytesMut::with_capacity(65536);
        let (_, remote_addr) = self.0.recv_buf_from(&mut payload).await?;
        Ok(UdpSocketDatagram {
            payload,
            remote_addr,
            meta: UdpSocketRecvMeta::default(),
        })
    }
    async fn recv_session_datagram(&self) -> io::Result<UdpSocketDatagram> {
        let mut payload = BytesMut::with_capacity(8193);
        let (_, remote_addr) = self.0.recv_buf_from(&mut payload).await?;
        Ok(UdpSocketDatagram {
            payload,
            remote_addr,
            meta: UdpSocketRecvMeta::default(),
        })
    }
}
#[async_trait]
impl VirtualUdpSocketFactory for Host {
    type Socket = Udp;
    async fn bind_udp(&self, options: UdpBindOptions) -> Result<Arc<Udp>> {
        let addr = options.local_addr.unwrap_or("127.0.0.1:0".parse()?);
        anyhow::ensure!(
            addr.ip().is_loopback() || addr.ip().is_unspecified(),
            "benchmark socket must stay on loopback"
        );
        let socket = UdpSocket::bind(addr).await?;
        tune_socket(&socket)?;
        Ok(Arc::new(Udp(socket)))
    }
}
#[async_trait]
impl ManualConnectorHost for Host {
    async fn local_addr_for_remote(
        &self,
        remote: SocketAddr,
        _context: SocketContext,
    ) -> Result<SocketAddr> {
        Ok(if remote.is_ipv4() {
            "127.0.0.1:0".parse()?
        } else {
            "[::1]:0".parse()?
        })
    }
    async fn interface_addrs(&self) -> Result<ManualInterfaceAddrs> {
        Ok(ManualInterfaceAddrs {
            interface_ipv4s: vec![],
            interface_ipv6s: vec![],
            public_ipv6: None,
        })
    }
}
#[async_trait]
impl DirectConnectorHost for Host {
    async fn collect_ip_addrs(&self, _: &SocketContext) -> GetIpListResponse {
        GetIpListResponse::default()
    }
    fn mapped_listeners(&self) -> Vec<Url> {
        Vec::new()
    }
    fn is_local_ip(&self, ip: &IpAddr) -> bool {
        ip.is_loopback()
    }
    async fn preferred_ipv6_source(
        &self,
        _: Ipv6Addr,
        _: SocketContext,
    ) -> Option<PreferredIpv6Source> {
        None
    }
}
#[async_trait]
impl DnsResolver for Host {
    async fn resolve(&self, query: DnsQuery) -> Result<Vec<IpAddr>> {
        let ip: IpAddr = query.host.parse()?;
        anyhow::ensure!(
            ip.is_loopback(),
            "external DNS disabled in loopback benchmark"
        );
        Ok(vec![ip])
    }
}
#[async_trait]
impl DnsRecordResolver for Host {
    async fn resolve_txt(&self, _: DnsQuery) -> Result<String> {
        bail!("TXT discovery disabled in benchmark")
    }
    async fn resolve_srv(&self, _: DnsQuery) -> Result<Vec<DnsSrvRecord>> {
        bail!("SRV discovery disabled in benchmark")
    }
}
