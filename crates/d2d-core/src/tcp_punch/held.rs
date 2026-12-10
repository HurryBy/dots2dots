//! A listener-bound kernel connect can outlive the rendezvous round that started it.
//! Only exact endpoints from this peer's authenticated plan and signed TCP advert
//! are eligible. Short-lived predicted candidates stay in the ordinary wave.
use super::{TcpPunchParams, TcpPunchSync, reusable_tcp_socket};
use crate::transport::NetworkEvent;
use d2d_protocol::{control::NatProfile, frame::NodeId};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::{CancellationToken, DropGuard};

const PER_PEER: usize = 2;
pub(crate) const GLOBAL_LIMIT: usize = 16;
// A normal round is 14 seconds. Hold across two later rendezvous rounds,
// subject to the kernel ending the connection earlier (RST, timeout, etc.).
const MAX_AGE: Duration = Duration::from_secs(3 * super::ROUND_INTERVAL.as_secs());

#[derive(Clone, Debug, Default)]
pub(crate) struct Round {
    start: CancellationToken,
    active: HashMap<SocketAddr, CancellationToken>,
    carried: HashSet<SocketAddr>,
}

impl Round {
    pub(super) fn start_guard(&self) -> DropGuard {
        self.start.clone().drop_guard()
    }

    pub(super) fn reserves(&self, target: &SocketAddr) -> bool {
        self.active
            .get(target)
            .is_some_and(|end| !end.is_cancelled())
    }

    pub(super) fn reservation(&self, target: &SocketAddr) -> Option<CancellationToken> {
        self.active.get(target).cloned()
    }

    pub(super) fn skips_warmup(&self, target: &SocketAddr) -> bool {
        self.carried.contains(target) && self.reserves(target)
    }
}

impl TcpPunchSync {
    pub(crate) fn held_endpoints(
        &self,
        reverse: Option<SocketAddr>,
        profile: Option<&NatProfile>,
        signed: &[SocketAddr],
        eligible: impl Fn(&SocketAddr) -> bool,
    ) -> Vec<SocketAddr> {
        let mut result = Vec::new();
        for ep in reverse.into_iter().chain(self.candidates.iter().copied()) {
            let measured = Some(ep) == reverse
                || profile.is_some_and(|p| p.tcp_public.contains(&ep) || p.upnp_tcp == Some(ep));
            if measured && signed.contains(&ep) && eligible(&ep) && !result.contains(&ep) {
                result.push(ep);
            }
        }
        result
    }
}

pub(super) fn listener_bind(
    target: SocketAddr,
    port: u16,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
) -> SocketAddr {
    let ip = match target.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_loopback() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V4(_) => IpAddr::V4(v4.unwrap_or(Ipv4Addr::UNSPECIFIED)),
        IpAddr::V6(_) => IpAddr::V6(v6.unwrap_or(Ipv6Addr::UNSPECIFIED)),
    };
    SocketAddr::new(ip, port)
}

#[derive(Clone, Copy)]
pub(crate) struct Attempt {
    pub ticket: u64,
    pub scope: u64,
    pub born_round: u64,
    pub last_round: u64,
    pub started: Instant,
    pub bound: SocketAddr,
    pub target: SocketAddr,
}

impl Attempt {
    pub(crate) fn detail(&self, peer: NodeId, phase: &str) -> serde_json::Value {
        serde_json::json!({"peer":peer.to_string(), "phase":phase, "ticket":self.ticket.to_string(),
            "scope":self.scope.to_string(), "born_round":self.born_round,"round":self.last_round,
            "local":self.bound,"target":self.target,"age_ms":self.started.elapsed().as_millis()})
    }
}

struct Pending {
    attempt: Attempt,
    active: CancellationToken,
    stop: CancellationToken,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.stop.cancel();
        self.active.cancel();
    }
}

#[derive(Default)]
pub(crate) struct HeldConnects {
    pending: HashMap<SocketAddr, Pending>,
    registered: VecDeque<(u64, Attempt)>,
}

impl HeldConnects {
    pub(crate) fn withdraw(&mut self, signed: &[SocketAddr]) {
        self.pending.retain(|target, _| signed.contains(target));
    }

    pub(crate) fn cancel_pending(&mut self) {
        self.pending.clear();
    }

    pub(crate) fn reconcile(
        &mut self,
        params: &TcpPunchParams,
        scope: u64,
        eligible: &[SocketAddr],
        slots: &Arc<Semaphore>,
        events: &mpsc::Sender<NetworkEvent>,
        network: &CancellationToken,
    ) -> Round {
        self.pending.retain(|target, entry| {
            !entry.stop.is_cancelled()
                && entry.attempt.scope == scope
                && entry.attempt.bound
                    == listener_bind(*target, params.tcp_port, params.local_v4, params.local_v6)
                && !params.suppressed_targets.contains(target)
        });
        let log = |a: &Attempt, phase| {
            let _ = events.try_send(NetworkEvent::Diagnostic {
                kind: "tcp_held_connect".into(),
                detail: a.detail(params.peer, phase),
            });
        };
        let mut round = Round::default();
        for (target, entry) in self.pending.iter_mut() {
            if !entry.active.is_cancelled() {
                round.carried.insert(*target);
            }
            if round.carried.contains(target) && entry.attempt.last_round < params.round {
                entry.attempt.last_round = params.round;
                log(&entry.attempt, "retained");
            }
        }
        for &target in eligible {
            if self.pending.len() == PER_PEER {
                break;
            }
            if self.pending.contains_key(&target) {
                continue;
            }
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                break;
            };
            let bound = listener_bind(target, params.tcp_port, params.local_v4, params.local_v6);
            let attempt = Attempt {
                ticket: rand::random(),
                scope,
                born_round: params.round,
                last_round: params.round,
                started: Instant::now(),
                bound,
                target,
            };
            let stop = network.child_token();
            let active = CancellationToken::new();
            self.pending.insert(
                target,
                Pending {
                    attempt,
                    active: active.clone(),
                    stop: stop.clone(),
                },
            );
            let events = events.clone();
            let peer = params.peer;
            let start = round.start.clone();
            let fire_at = tokio::time::Instant::now() + params.initial_delay;
            tokio::spawn(async move {
                let _mark_ended = active.clone().drop_guard();
                let connect = async {
                    tokio::time::sleep_until(fire_at).await;
                    start.cancelled().await;
                    let socket = reusable_tcp_socket(bound, None)?;
                    let _ = events.try_send(NetworkEvent::Diagnostic {
                        kind: "tcp_held_connect".into(),
                        detail: attempt.detail(peer, "started"),
                    });
                    tokio::time::timeout(MAX_AGE, socket.connect(target))
                        .await
                        .unwrap_or_else(|_| {
                            Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "held connect deadline",
                            ))
                        })
                };
                let result = tokio::select! {
                    biased;
                    _ = stop.cancelled() => return,
                    result = connect => result,
                };
                active.cancel();
                drop(permit);
                let _ = events
                    .send(NetworkEvent::HeldTcpFinished {
                        peer,
                        ticket: attempt.ticket,
                        target,
                        result,
                    })
                    .await;
            });
        }
        round.active = self
            .pending
            .iter()
            .map(|(ep, e)| (*ep, e.active.clone()))
            .collect();
        round
    }

    pub(crate) fn finish(&mut self, target: SocketAddr, ticket: u64) -> Option<Attempt> {
        let entry = self.pending.get(&target)?;
        if entry.attempt.ticket != ticket {
            return None;
        }
        self.pending.remove(&target).map(|e| e.attempt)
    }

    pub(crate) fn registered(&mut self, connection: u64, attempt: Attempt) {
        if self.registered.len() >= 2 * PER_PEER {
            self.registered.pop_front();
        }
        self.registered.push_back((connection, attempt));
    }

    pub(crate) fn authenticated(&mut self, connection: u64, target: SocketAddr) -> Option<Attempt> {
        let index = self
            .registered
            .iter()
            .position(|(id, a)| *id == connection && a.target == target)?;
        self.registered.remove(index).map(|(_, a)| a)
    }
}

#[cfg(test)]
mod tests {
    use super::super::TcpPunchRole;
    use super::*;
    use crate::transport::{self, Route};
    use d2d_protocol::crypto::{Identity, NetworkKey, PendingHandshake, respond};
    use tokio::net::{TcpListener, TcpStream};

    fn params(local: SocketAddr) -> TcpPunchParams {
        TcpPunchParams {
            round: 1,
            peer: NodeId([1; 16]),
            local_v4: Some(Ipv4Addr::LOCALHOST),
            local_v6: None,
            tcp_port: local.port(),
            role: TcpPunchRole::Simultaneous,
            peer_stable: None,
            reverse_listener: None,
            targets: vec![],
            suppressed_targets: Default::default(),
            held: Default::default(),
            initial_delay: Duration::ZERO,
            use_low_ttl: false,
            double_nat: false,
            observed_ttl: 0,
            turbo_mode: false,
            direct_established: CancellationToken::new(),
        }
    }

    /// Hold the accept backlog full. Subsequent loopback connects must wait
    /// for a kernel retry. Queue capacity differs on Winsock and Linux.
    async fn full_backlog() -> (TcpListener, Vec<TcpStream>) {
        let server = reusable_tcp_socket("127.0.0.1:0".parse().unwrap(), None)
            .unwrap()
            .listen(1)
            .unwrap();
        let target = server.local_addr().unwrap();
        let mut filled = Vec::new();
        for _ in 0..16 {
            match tokio::time::timeout(Duration::from_millis(100), TcpStream::connect(target)).await
            {
                Ok(Ok(stream)) => filled.push(stream),
                _ if !filled.is_empty() => return (server, filled),
                _ => panic!("empty listener backlog did not accept local connection"),
            }
        }
        panic!("could not fill one-slot local backlog")
    }

    /// Winsock keeps the client's real handshake pending until this listener
    /// accepts it. The option is set on a loopback-only test listener.
    #[cfg(windows)]
    fn deferred_listener() -> std::net::TcpListener {
        use socket2::{Domain, Protocol, Socket, Type};
        use std::os::windows::io::AsRawSocket;
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn setsockopt(
                socket: usize,
                level: i32,
                name: i32,
                value: *const u8,
                length: i32,
            ) -> i32;
        }
        const SOL_SOCKET: i32 = 0xffff;
        const SO_CONDITIONAL_ACCEPT: i32 = 0x3002;
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        let enabled = 1i32;
        // SAFETY: The live socket owns this handle and Winsock reads one BOOL.
        let rc = unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_CONDITIONAL_ACCEPT,
                (&raw const enabled).cast(),
                std::mem::size_of_val(&enabled) as i32,
            )
        };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
        socket
            .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
            .unwrap();
        socket.listen(4).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket.into()
    }

    #[test]
    fn holds_require_exact_signed_and_measured_tcp_endpoints() {
        let observed: SocketAddr = "203.0.113.9:29010".parse().unwrap();
        let predicted: SocketAddr = "203.0.113.9:29011".parse().unwrap();
        let unsigned: SocketAddr = "203.0.113.9:29012".parse().unwrap();
        let reverse: SocketAddr = "203.0.113.5:10320".parse().unwrap();
        let profile = NatProfile {
            tcp_public: vec![observed, unsigned],
            ..Default::default()
        };
        let plan = TcpPunchSync {
            round: 2,
            scope: Some(7),
            candidates: vec![predicted, unsigned, observed],
            stable_endpoint: Some(predicted),
            reverse_listener: Some(reverse),
            role_hint: TcpPunchRole::Simultaneous,
            fire_after_ms: 10,
            sync_ack: false,
        };
        let signed = [reverse, predicted, observed];
        assert_eq!(
            plan.held_endpoints(Some(reverse), Some(&profile), &signed, |_| true),
            vec![reverse, observed]
        );
        assert_eq!(
            plan.held_endpoints(Some(reverse), Some(&profile), &signed, |ep| *ep != reverse),
            vec![observed]
        );
        assert!(
            plan.held_endpoints(None, None, &signed, |_| true)
                .is_empty()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn one_kernel_connect_is_retained_in_a_later_round_and_carries_authenticated_data() {
        #[cfg(not(windows))]
        let (server, fillers) = full_backlog().await;
        #[cfg(windows)]
        let server = deferred_listener();
        let target = server.local_addr().unwrap();
        let listener = reusable_tcp_socket("127.0.0.1:0".parse().unwrap(), None)
            .unwrap()
            .listen(4)
            .unwrap();
        let bound = listener.local_addr().unwrap();
        let mut params = params(bound);
        let network = CancellationToken::new();
        let slots = Arc::new(Semaphore::new(1));
        let (tx, mut rx) = mpsc::channel(16);
        let mut held = HeldConnects::default();
        let first = held.reconcile(&params, 7, &[target], &slots, &tx, &network);
        let original = held.pending[&target].attempt;
        assert!(first.reserves(&target) && !first.skips_warmup(&target));
        assert!(rx.try_recv().is_err());
        drop(first.start_guard());
        let started = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(started, NetworkEvent::Diagnostic { detail, .. } if detail["phase"] == "started")
        );
        #[cfg(windows)]
        tokio::time::sleep(super::super::ROUND_INTERVAL + Duration::from_millis(100)).await;
        #[cfg(not(windows))]
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(rx.try_recv().is_err() && first.reserves(&target));
        // An authenticated packet may end the short wave before either peer
        // has committed a bidirectional direct path.
        params.direct_established.cancel();
        // On Windows the original SYN has waited the full production interval.
        // Other kernels exercise the same round transition with a full backlog.
        params.round += 1;
        let carried = held.reconcile(&params, 7, &[target], &slots, &tx, &network);
        assert_eq!(held.pending.len(), 1);
        assert_eq!(held.pending[&target].attempt.ticket, original.ticket);
        assert_eq!(held.pending[&target].attempt.last_round, 2);
        assert_eq!(slots.available_permits(), 0);
        assert!(carried.reserves(&target) && carried.skips_warmup(&target));
        #[cfg(not(windows))]
        for filler in fillers {
            let (_s, from) = server.accept().await.unwrap();
            assert_eq!(from.port(), filler.local_addr().unwrap().port());
        }
        let (client, accepted) = tokio::time::timeout(Duration::from_secs(8), async {
            #[cfg(not(windows))]
            let (accepted, from) = server.accept().await.unwrap();
            #[cfg(windows)]
            let (accepted, from) = loop {
                match server.accept() {
                    Ok((stream, from)) => {
                        stream.set_nonblocking(true).unwrap();
                        break (TcpStream::from_std(stream).unwrap(), from);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(10)).await
                    }
                    Err(e) => panic!("deferred listener failed: {e}"),
                }
            };
            assert_eq!(from, bound);
            loop {
                if let NetworkEvent::HeldTcpFinished {
                    ticket,
                    target: remote,
                    result,
                    ..
                } = rx.recv().await.unwrap()
                {
                    let attempt = held.finish(remote, ticket).unwrap();
                    assert_eq!(
                        (attempt.born_round, attempt.last_round, attempt.ticket),
                        (1, 2, original.ticket)
                    );
                    assert_eq!(remote, target);
                    break (result.unwrap(), accepted);
                }
            }
        })
        .await
        .expect("original queued connect did not complete");
        assert_eq!(client.local_addr().unwrap(), bound);
        assert_eq!(client.peer_addr().unwrap(), target);
        assert_eq!(slots.available_permits(), 1);
        assert!(held.pending.is_empty());

        // Adopt that same kernel stream on both ends, then exercise the normal
        // framed TCP carrier and the Noise session in both directions.
        let (a, b) = (Identity::generate(), Identity::generate());
        let key = NetworkKey::from_bytes([9; 32]);
        let (pending, init) = PendingHandshake::initiate(&a, &b.public, &key).unwrap();
        let (mut right, reply) = respond(&b, &a.public, &key, &init).unwrap();
        let mut left = pending.finish(&reply).unwrap();
        let (lt, mut lr) = mpsc::channel(8);
        let (rt, mut rr) = mpsc::channel(8);
        let ar = transport::spawn_tcp(client, lt, network.clone()).unwrap();
        let br = transport::spawn_tcp(accepted, rt, network.clone()).unwrap();
        held.registered(ar.key().connection_id, original);
        assert!(held.authenticated(br.key().connection_id, target).is_none());
        let Route::Tcp {
            sender: a_sender, ..
        } = &ar
        else {
            unreachable!()
        };
        let Route::Tcp {
            sender: b_sender, ..
        } = &br
        else {
            unreachable!()
        };
        a_sender
            .send(left.encrypt(b"held-first-direction").unwrap().into())
            .await
            .unwrap();
        let Some(NetworkEvent::Packet { bytes, route }) =
            tokio::time::timeout(Duration::from_secs(2), rr.recv())
                .await
                .unwrap()
        else {
            panic!("remote packet missing")
        };
        assert_eq!(route.key().connection_id, br.key().connection_id);
        assert_eq!(right.decrypt(&bytes).unwrap(), b"held-first-direction");
        b_sender
            .send(right.encrypt(b"held-second-direction").unwrap().into())
            .await
            .unwrap();
        let Some(NetworkEvent::Packet { bytes, route }) =
            tokio::time::timeout(Duration::from_secs(2), lr.recv())
                .await
                .unwrap()
        else {
            panic!("local packet missing")
        };
        assert_eq!(left.decrypt(&bytes).unwrap(), b"held-second-direction");
        assert_eq!(
            held.authenticated(route.key().connection_id, target)
                .unwrap()
                .ticket,
            original.ticket
        );
        network.cancel();
    }

    #[tokio::test]
    async fn withdrawing_an_endpoint_drops_its_attempt_and_late_completion_cannot_replace_a_new_one()
     {
        let (server, _fillers) = full_backlog().await;
        let target = server.local_addr().unwrap();
        let listener = reusable_tcp_socket("127.0.0.1:0".parse().unwrap(), None)
            .unwrap()
            .listen(4)
            .unwrap();
        let mut p = params(listener.local_addr().unwrap());
        p.initial_delay = Duration::from_secs(2);
        let network = CancellationToken::new();
        let slots = Arc::new(Semaphore::new(1));
        let (events, _rx) = mpsc::channel(4);
        let mut held = HeldConnects::default();
        let first = held.reconcile(&p, 7, &[target], &slots, &events, &network);
        let old = held.pending[&target].attempt.ticket;
        held.withdraw(&[]);
        assert!(!first.reserves(&target));
        let permit = tokio::time::timeout(Duration::from_secs(1), slots.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
        p.round += 1;
        let second = held.reconcile(&p, 8, &[target], &slots, &events, &network);
        assert!(held.finish(target, old).is_none());
        assert_eq!(held.pending[&target].attempt.scope, 8);
        network.cancel();
        tokio::time::timeout(Duration::from_secs(1), second.active[&target].cancelled())
            .await
            .unwrap();
        let permit = tokio::time::timeout(Duration::from_secs(1), slots.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
    }
}
