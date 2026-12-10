//! Test-only UDP NAT adapter. Public packets use real OS sockets. Mapping is
//! address-dependent, filtering is address-and-port-dependent on BOTH gateways.
//! The adapter changes no D2D frames, authentication, path selection or timers.
use crate::transport::{NetworkEvent, Route};
use bytes::Bytes;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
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
}

struct Mapping {
    socket: Arc<UdpSocket>,
    destinations: Arc<Mutex<HashSet<SocketAddr>>>,
}
pub struct Gateway {
    mode: FixtureMode,
    mappings: tokio::sync::Mutex<HashMap<(u16, IpAddr), Mapping>>,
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
        self.mode == FixtureMode::PortRestrictedCone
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
        let local_port = local.local_addr().unwrap().port();
        let key = match self.mode {
            FixtureMode::PortRestrictedCone => (local_port, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            FixtureMode::LegacySequential
            | FixtureMode::MultiBladeRandomSymmetric
            | FixtureMode::Pba64Symmetric
            | FixtureMode::FourBladePba64Spillover => (local_port, remote.ip()),
        };
        let mut entries = self.mappings.lock().await;
        if let Some(mapping) = entries.get(&key) {
            mapping.destinations.lock().unwrap().insert(remote);
            return mapping.socket.clone();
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
            FixtureMode::MultiBladeRandomSymmetric => {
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
        let allowed = Arc::new(Mutex::new(HashSet::from([remote])));
        entries.insert(
            key,
            Mapping {
                socket: external.clone(),
                destinations: allowed.clone(),
            },
        );
        let socket = external.clone();
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            let mut data = [0u8; 4096];
            loop {
                tokio::select! {
                    _=cancel.cancelled()=>break,
                    packet=socket.recv_from(&mut data)=>{
                        let (n,source)=match packet {
                            Ok(value)=>value,
                            Err(e) if matches!(e.kind(),std::io::ErrorKind::ConnectionReset|std::io::ErrorKind::ConnectionRefused)=>continue,
                            Err(_)=>break,
                        };
                        if !allowed.lock().unwrap().contains(&source) {continue;}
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
