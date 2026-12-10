//! Test-only UDP NAT adapter. Public packets use real OS sockets. Mapping and
//! inbound filtering can independently depend on the remote address and port.
//! The adapter changes no D2D frames, authentication, path selection or timers.
use crate::transport::{NetworkEvent, Route};
use bytes::Bytes;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::mpsc};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FixtureMode {
    LegacySequential,
    PortRestrictedCone,
    MultiBladeRandomSymmetric,
    Pba64Symmetric,
    FourBladePba64Spillover,
    StalePorts { secondary: SocketAddr, old_fixed: Option<SocketAddr> },
    Configured(Dependency, Dependency, Option<(usize, Duration)>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dependency {
    Independent,
    Address,
    AddressPort,
}

impl Dependency {
    fn key(self, remote: SocketAddr) -> SocketAddr {
        match self {
            Self::Independent => SocketAddr::from(([0, 0, 0, 0], 0)),
            Self::Address => SocketAddr::new(remote.ip(), 0),
            Self::AddressPort => remote,
        }
    }
}

struct Mapping {
    socket: Arc<UdpSocket>,
    destinations: Arc<Mutex<HashSet<SocketAddr>>>,
    last_outbound: Arc<Mutex<Instant>>,
    cancel: CancellationToken,
}
impl Drop for Mapping {
    fn drop(&mut self) { self.cancel.cancel(); }
}
pub struct Gateway {
    mode: FixtureMode,
    mappings: tokio::sync::Mutex<HashMap<(SocketAddr, SocketAddr), Mapping>>,
    blades: Vec<Ipv4Addr>,
    allocations: tokio::sync::Mutex<Vec<Arc<UdpSocket>>>,
    next_blade: std::sync::atomic::AtomicUsize,
    pub cancel: CancellationToken,
}
impl Gateway {
    pub async fn new(public_ip: Ipv4Addr) -> Arc<Self> {
        for _ in 0..100 {
            let base = 20000 + rand::random::<u16>() % 20000;
            let Ok(first) = UdpSocket::bind((public_ip, base)).await else {
                continue;
            };
            let mut sockets = vec![Arc::new(first)];
            for p in base + 1..base + 32 {
                let Ok(s) = UdpSocket::bind((public_ip, p)).await else {
                    break;
                };
                sockets.push(Arc::new(s));
            }
            if sockets.len() == 32 {
                sockets.reverse();
                return Arc::new(Self {
                    mode: FixtureMode::LegacySequential,
                    mappings: Default::default(),
                    blades: vec![public_ip],
                    allocations: tokio::sync::Mutex::new(sockets),
                    next_blade: std::sync::atomic::AtomicUsize::new(0),
                    cancel: CancellationToken::new(),
                });
            }
        }
        panic!("cannot reserve NAT fixture socket block");
    }

    pub async fn new_port_restricted_cone(public_ip: Ipv4Addr) -> Arc<Self> {
        Arc::new(Self {
            mode: FixtureMode::PortRestrictedCone,
            mappings: Default::default(),
            blades: vec![public_ip],
            allocations: Default::default(),
            next_blade: std::sync::atomic::AtomicUsize::new(0),
            cancel: CancellationToken::new(),
        })
    }

    pub async fn new_multi_blade_cgnat(blades: Vec<Ipv4Addr>) -> Arc<Self> {
        assert!(!blades.is_empty());
        Arc::new(Self {
            mode: FixtureMode::MultiBladeRandomSymmetric,
            mappings: Default::default(),
            blades,
            allocations: Default::default(),
            next_blade: std::sync::atomic::AtomicUsize::new(0),
            cancel: CancellationToken::new(),
        })
    }

    pub fn configured(
        blades: Vec<Ipv4Addr>,
        mapping: Dependency,
        filtering: Dependency,
    ) -> Arc<Self> {
        assert!(!blades.is_empty());
        Arc::new(Self {
            mode: FixtureMode::Configured(mapping, filtering, None),
            mappings: Default::default(),
            blades,
            allocations: Default::default(),
            next_blade: Default::default(),
            cancel: CancellationToken::new(),
        })
    }

    /// The primary and the old secondary port still reach STUN, but only new
    /// ports bound to the secondary interface can exchange peer datagrams.
    pub fn stale_uplinks(blades: Vec<Ipv4Addr>, secondary: SocketAddr, old_fixed: Option<SocketAddr>) -> Arc<Self> {
        let mut gateway = Self::configured(blades, Dependency::AddressPort, Dependency::AddressPort);
        Arc::get_mut(&mut gateway).unwrap().mode = FixtureMode::StalePorts { secondary, old_fixed };
        gateway
    }

    /// Reserves an aligned 64-port subscriber PBA block (`base % 64 == 0`) on `public_ip`
    /// and shuffles its port pool so outbound destination-dependent allocations are
    /// completely non-monotonic inside the 64-port block (strict `address_and_port` filter).
    pub async fn new_pba64_cgnat(public_ip: Ipv4Addr) -> Arc<Self> {
        use rand::seq::SliceRandom;
        for _ in 0..100 {
            let block_idx = 512 + (rand::random::<u16>() % 256);
            let base = block_idx * 64;
            let mut sockets = Vec::with_capacity(64);
            for p in base..base + 64 {
                let Ok(s) = std::net::UdpSocket::bind((public_ip, p)) else {
                    break;
                };
                let sock2: socket2::Socket = s.into();
                crate::net_env::disable_windows_udp_connreset(&sock2);
                sock2.set_nonblocking(true).unwrap();
                sockets.push(Arc::new(UdpSocket::from_std(sock2.into()).unwrap()));
            }
            if sockets.len() == 64 {
                sockets.shuffle(&mut rand::thread_rng());
                return Arc::new(Self {
                    mode: FixtureMode::Pba64Symmetric,
                    mappings: Default::default(),
                    blades: vec![public_ip],
                    allocations: tokio::sync::Mutex::new(sockets),
                    next_blade: std::sync::atomic::AtomicUsize::new(0),
                    cancel: CancellationToken::new(),
                });
            }
        }
        panic!("cannot reserve PBA-64 NAT fixture socket block");
    }

    /// Simulates China Unicom's 4-Blade PBA-64 CGNAT where `STUN_before` (`observe`) fills the
    /// last slots of Block #1 on one blade, and subsequent `SymmetricTarget` sockets toward the
    /// remote ConeSniper spill over into a brand-new randomly leased 64-port PBA block `[base2..base2+63]`
    /// (`>= 4,096` ports away from Block #1), returning `(gateway, post_warmup_sentinel)` where
    /// `post_warmup_sentinel` is the `STUN_after` observation inside that newly leased 64-port block.
    pub async fn new_four_blade_pba64_spillover(
        blades: Vec<Ipv4Addr>,
        observe_sockets: usize,
        target_sockets: usize,
    ) -> (Arc<Self>, SocketAddr) {
        assert_eq!(blades.len(), 4);
        for _ in 0..100 {
            // Block #1 across the 4 blades (used ONLY by initial `observe()` = `STUN_before`):
            let blk1_base = (320 + (rand::random::<u16>() % 128)) * 64;
            // Block #2 on blade[1] (`>= 8,192` ports away from `blk1_base`!), where target sockets
            // and `STUN_after` (`post_warmup_sentinel`) land after Block #1 overflows:
            let blk2_base = blk1_base + 8192 + (rand::random::<u16>() % 64) * 64;

            let mut pre_socks = Vec::with_capacity(observe_sockets);
            for i in 0..observe_sockets {
                let blade = blades[i % blades.len()];
                let port = blk1_base + 50 + (i as u16 % 14);
                let Ok(s) = std::net::UdpSocket::bind((blade, port)) else {
                    break;
                };
                let sock2: socket2::Socket = s.into();
                crate::net_env::disable_windows_udp_connreset(&sock2);
                sock2.set_nonblocking(true).unwrap();
                pre_socks.push(Arc::new(UdpSocket::from_std(sock2.into()).unwrap()));
            }
            if pre_socks.len() != observe_sockets {
                continue;
            }

            let target_blade = blades[1];
            let mut post_block_socks = Vec::with_capacity(target_sockets);
            for i in 0..target_sockets {
                let port = blk2_base + 18 + (i as u16);
                let Ok(s) = std::net::UdpSocket::bind((target_blade, port)) else {
                    break;
                };
                let sock2: socket2::Socket = s.into();
                crate::net_env::disable_windows_udp_connreset(&sock2);
                sock2.set_nonblocking(true).unwrap();
                post_block_socks.push(Arc::new(UdpSocket::from_std(sock2.into()).unwrap()));
            }
            if post_block_socks.len() != target_sockets {
                continue;
            }
            let sentinel_port = blk2_base + 18 + (target_sockets as u16);
            let post_sentinel = SocketAddr::new(IpAddr::V4(target_blade), sentinel_port);

            // `allocations` is a LIFO stack (`pop()`): push `post_block_socks` first, then `pre_socks`
            // on top so `observe()` consumes `pre_socks` (`blk1_base`) and subsequent peer-directed
            // target sockets consume `post_block_socks` (`blk2_base`)!
            let mut stack = Vec::with_capacity(observe_sockets + target_sockets);
            for s in post_block_socks.into_iter().rev() {
                stack.push(s);
            }
            for s in pre_socks.into_iter().rev() {
                stack.push(s);
            }
            return (
                Arc::new(Self {
                    mode: FixtureMode::FourBladePba64Spillover,
                    mappings: Default::default(),
                    blades,
                    allocations: tokio::sync::Mutex::new(stack),
                    next_blade: std::sync::atomic::AtomicUsize::new(0),
                    cancel: CancellationToken::new(),
                }),
                post_sentinel,
            );
        }
        panic!("cannot reserve 4-blade PBA-64 spillover NAT fixture blocks");
    }

    pub fn is_legacy_sequential(&self) -> bool {
        self.mode == FixtureMode::LegacySequential
    }

    pub fn is_pba(&self) -> bool {
        self.mode == FixtureMode::Pba64Symmetric
    }

    pub fn is_four_blade_spillover(&self) -> bool {
        self.mode == FixtureMode::FourBladePba64Spillover
    }

    pub fn is_cone(&self) -> bool {
        matches!(
            self.mode,
            FixtureMode::PortRestrictedCone | FixtureMode::Configured(Dependency::Independent, ..)
        )
    }

    pub fn blade_ips(&self) -> &[Ipv4Addr] {
        &self.blades
    }

    /// Reserve a NAT mapping as if contacting a STUN server, without creating
    /// a peer filter. The next destination IP gets a different external port
    /// unless this gateway uses Endpoint-Independent Mapping (`PortRestrictedCone`).
    pub async fn observe(
        &self,
        local: Arc<UdpSocket>,
        events: mpsc::Sender<NetworkEvent>,
    ) -> SocketAddr {
        let server = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 9).into(), 3478);
        self.mapping(local, server, events)
            .await
            .local_addr()
            .unwrap()
    }
    async fn mapping(
        &self,
        local: Arc<UdpSocket>,
        remote: SocketAddr,
        events: mpsc::Sender<NetworkEvent>,
    ) -> Arc<UdpSocket> {
        let (mapping, filter, limits) = match self.mode {
            FixtureMode::Configured(mapping, filtering, limits) => (mapping, filtering, limits),
            FixtureMode::PortRestrictedCone => (Dependency::Independent, Dependency::AddressPort, None),
            _ => (Dependency::Address, Dependency::AddressPort, None),
        };
        let key = (local.local_addr().unwrap(), mapping.key(remote));
        let mut entries = self.mappings.lock().await;
        if let Some((_, idle)) = limits {
            entries.retain(|_, m| m.last_outbound.lock().unwrap().elapsed() < idle);
        }
        if let Some(mapping) = entries.get(&key) {
            if limits.is_some() { *mapping.last_outbound.lock().unwrap() = Instant::now(); }
            mapping
                .destinations
                .lock()
                .unwrap()
                .insert(filter.key(remote));
            return mapping.socket.clone();
        }
        if let Some((capacity, _)) = limits && entries.len() >= capacity &&
            let Some(oldest) = entries.iter().min_by_key(|(_, m)| *m.last_outbound.lock().unwrap()).map(|(k, _)| *k) {
            entries.remove(&oldest);
        }
        let external = match self.mode {
            FixtureMode::LegacySequential
            | FixtureMode::Pba64Symmetric
            | FixtureMode::FourBladePba64Spillover => self
                .allocations
                .lock()
                .await
                .pop()
                .expect("fixture allocation limit"),
            FixtureMode::PortRestrictedCone => {
                let s = std::net::UdpSocket::bind((self.blades[0], 0)).unwrap();
                let sock2: socket2::Socket = s.into();
                crate::net_env::disable_windows_udp_connreset(&sock2);
                sock2.set_nonblocking(true).unwrap();
                Arc::new(UdpSocket::from_std(sock2.into()).unwrap())
            }
            FixtureMode::MultiBladeRandomSymmetric | FixtureMode::Configured(..) | FixtureMode::StalePorts { .. } => {
                let idx = self
                    .next_blade
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let blade = self.blades[idx % self.blades.len()];
                let s = std::net::UdpSocket::bind((blade, 0)).unwrap();
                let sock2: socket2::Socket = s.into();
                crate::net_env::disable_windows_udp_connreset(&sock2);
                sock2.set_nonblocking(true).unwrap();
                Arc::new(UdpSocket::from_std(sock2.into()).unwrap())
            }
        };
        let allowed = Arc::new(Mutex::new(HashSet::from([filter.key(remote)])));
        let cancel = self.cancel.child_token();
        let last_outbound = Arc::new(Mutex::new(Instant::now()));
        entries.insert(
            key,
            Mapping {
                socket: external.clone(),
                destinations: allowed.clone(),
                last_outbound: last_outbound.clone(),
                cancel: cancel.clone(),
            },
        );
        let socket = external.clone();
        tokio::spawn(async move {
            let mut data = [0u8; 4096];
            loop {
                tokio::select! {
                    biased;
                    _=cancel.cancelled()=>break,
                    packet=socket.recv_from(&mut data)=>{
                        let (n,source)=match packet {
                            Ok(value)=>value,
                            Err(e) if matches!(e.kind(),std::io::ErrorKind::ConnectionReset|std::io::ErrorKind::ConnectionRefused)=>continue,
                            Err(_)=>break,
                        };
                        if !allowed.lock().unwrap().contains(&filter.key(source)) {continue;}
                        if limits.is_some_and(|(_, idle)| last_outbound.lock().unwrap().elapsed() >= idle) { continue; }
                        let _=events.try_send(NetworkEvent::Packet { bytes:Bytes::copy_from_slice(&data[..n]), route:Route::PunchedUdp {socket:local.clone(),address:source} });
                    }
                }
            }
        });
        external
    }
    pub async fn send(
        &self,
        local: Arc<UdpSocket>,
        remote: SocketAddr,
        packet: &[u8],
        events: mpsc::Sender<NetworkEvent>,
    ) -> std::io::Result<()> {
        if let FixtureMode::StalePorts { secondary, old_fixed } = self.mode {
            let source = local.local_addr()?;
            let live = match old_fixed {
                Some(stale) => source.ip().is_unspecified() && remote != stale,
                None => source.ip() == secondary.ip() && source != secondary,
            };
            if live {
                local.send_to(packet, remote).await?;
            }
            return Ok(());
        }
        assert!(!self.blades.iter().any(|&b| IpAddr::V4(b) == remote.ip()));
        let socket = self.mapping(local, remote, events).await;
        socket.send_to(packet, remote).await?;
        Ok(())
    }
}
impl Drop for Gateway {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[tokio::test]
async fn bounded_apdm_table_evicts_idle_mappings_and_reopens_them_on_outbound() {
    let mut g = Gateway::configured(
        vec![Ipv4Addr::new(127, 0, 0, 2)],
        Dependency::AddressPort,
        Dependency::AddressPort,
    );
    Arc::get_mut(&mut g).unwrap().mode = FixtureMode::Configured(
        Dependency::AddressPort,
        Dependency::AddressPort,
        Some((2, Duration::from_secs(5))),
    );
    let local = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let source = local.local_addr().unwrap();
    let (events, mut rx) = mpsc::channel(8);
    let mut peers = Vec::new();
    for _ in 0..3 {
        peers.push(UdpSocket::bind("127.0.0.3:0").await.unwrap());
    }
    let (a, b, c) = (
        peers[0].local_addr().unwrap(),
        peers[1].local_addr().unwrap(),
        peers[2].local_addr().unwrap(),
    );
    let first = g.mapping(local.clone(), a, events.clone()).await;
    g.mapping(local.clone(), b, events.clone()).await;
    g.mapping(local.clone(), a, events.clone()).await;
    let active = g.mapping(local.clone(), c, events.clone()).await;
    {
        let entries = g.mappings.lock().await;
        assert_eq!(entries.len(), 2);
        assert!(!entries.contains_key(&(source, b)));
        *entries[&(source, a)].last_outbound.lock().unwrap() =
            Instant::now() - Duration::from_secs(6);
    }
    peers[0]
        .send_to(b"expired", first.local_addr().unwrap())
        .await
        .unwrap();
    let blocked = tokio::time::timeout(Duration::from_millis(120), rx.recv()).await;
    assert!(blocked.is_err());
    peers[2]
        .send_to(b"active", active.local_addr().unwrap())
        .await
        .unwrap();
    assert!(
        matches!(tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap(), Some(NetworkEvent::Packet { bytes, .. }) if bytes == &b"active"[..])
    );
    let reopened = g.mapping(local, a, events).await;
    assert!(!Arc::ptr_eq(&first, &reopened));
    peers[0]
        .send_to(b"renewed", reopened.local_addr().unwrap())
        .await
        .unwrap();
    assert!(
        matches!(tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap(), Some(NetworkEvent::Packet { bytes, .. }) if bytes == &b"renewed"[..])
    );
}

#[tokio::test]
async fn mapping_and_filtering_are_independent_for_all_nine_combinations() {
    use Dependency::{Address, AddressPort, Independent};
    use std::time::Duration;
    let bind = |ip| UdpSocket::bind((Ipv4Addr::new(127, 0, 0, ip), 0));
    let local = Arc::new(bind(1).await.unwrap());
    let a = bind(3).await.unwrap();
    let b = bind(3).await.unwrap();
    let c = bind(4).await.unwrap();
    for mapping in [Independent, Address, AddressPort] {
        for filtering in [Independent, Address, AddressPort] {
            let g = Gateway::configured(vec![Ipv4Addr::new(127, 0, 0, 2)], mapping, filtering);
            let (events, mut rx) = mpsc::channel(16);
            let mut packet = [0u8; 16];
            g.send(
                local.clone(),
                a.local_addr().unwrap(),
                b"open",
                events.clone(),
            )
            .await
            .unwrap();
            let (_, external) = a.recv_from(&mut packet).await.unwrap();
            // A permitted packet after both challenges is a positive end marker.
            b.send_to(b"same-ip", external).await.unwrap();
            c.send_to(b"other-ip", external).await.unwrap();
            a.send_to(b"end", external).await.unwrap();
            let mut seen = HashSet::new();
            tokio::time::timeout(Duration::from_secs(2), async {
                while let Some(NetworkEvent::Packet { bytes, .. }) = rx.recv().await {
                    if bytes == &b"end"[..] {
                        break;
                    }
                    seen.insert(bytes);
                }
            })
            .await
            .unwrap();
            assert_eq!(seen.contains(&b"same-ip"[..]), filtering != AddressPort);
            assert_eq!(seen.contains(&b"other-ip"[..]), filtering == Independent);
            for (peer, reuse) in [
                (&b, mapping != AddressPort),
                (&c, mapping == Independent),
                (&a, true),
            ] {
                g.send(
                    local.clone(),
                    peer.local_addr().unwrap(),
                    b"check",
                    events.clone(),
                )
                .await
                .unwrap();
                let (_, source) = peer.recv_from(&mut packet).await.unwrap();
                assert_eq!(source == external, reuse, "{mapping:?}/{filtering:?}");
            }
            g.cancel.cancel();
        }
    }
}
