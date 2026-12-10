//! A transaction checks one pair of socket-owned, peer-advertised IPv4 endpoints.
//! A control acknowledgement never supplies a path metric. Only an encrypted
//! data-plane PONG with an outstanding nonce can do that.
use super::{Engine, Peer, PunchState};
use crate::transport::{NetworkEvent, Route};
use d2d_protocol::{
    frame::NodeId,
    path::PathKey,
    rendezvous::{ATTEMPTS, Check, Phase, SEQUENCE_ATTEMPT},
};
use std::{
    net::{SocketAddr, SocketAddrV4},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

#[cfg(test)]
mod tests;

const LIFETIME: Duration = Duration::from_secs(2);
const PULSES_MS: [u64; 3] = [0, 90, 250];

#[derive(Clone, Copy)]
enum ProbeStep {
    Warmup,
    Scheduled(u8),
    Observed,
}

impl ProbeStep {
    fn tag(self) -> (&'static str, u8) {
        match self {
            Self::Warmup => ("warmup", 0),
            Self::Scheduled(index) => ("scheduled", index + 1),
            Self::Observed => ("observed", 4),
        }
    }
}

#[derive(Clone)]
struct Listener {
    mapped: SocketAddrV4,
    socket: Option<Arc<UdpSocket>>,
}

impl Listener {
    fn route(&self, remote: SocketAddrV4) -> Route {
        match &self.socket {
            Some(socket) => Route::PunchedUdp {
                socket: socket.clone(),
                address: remote.into(),
            },
            None => Route::Udp(remote.into()),
        }
    }
}

#[derive(Default)]
pub(super) struct State {
    first_window: Option<Opening>,
    exchange: Option<Exchange>,
}

struct Opening {
    scope: (u64, u64),
    ordinal: u64,
    deadline: Instant,
    sampled_batches: u8,
}

impl State {
    fn opening(&mut self, scope: (u64, u64), now: Instant) -> &mut Opening {
        if self
            .first_window
            .as_ref()
            .is_none_or(|old| old.scope != scope)
        {
            // A late NAT profile can replace either generation without a renewal.
            let ordinal = self
                .first_window
                .as_ref()
                .map_or(0, |old| old.ordinal.saturating_add(1));
            self.first_window = Some(Opening {
                scope,
                ordinal,
                deadline: now + Duration::from_millis(900),
                sampled_batches: 0,
            });
        }
        self.first_window.as_mut().unwrap()
    }

    pub(super) fn note_new_post_samples(&mut self, scope: (u64, u64)) {
        let opening = self.opening(scope, Instant::now());
        opening.sampled_batches = opening.sampled_batches.saturating_add(1);
    }

    fn waiting_for_warmup(&mut self, scope: (u64, u64), round: u32, now: Instant) -> bool {
        // The first TargetReady can have no samples, even before the second
        // batch of original sockets has opened any mappings. The initial round
        // brackets two batches; a renewal brackets one. A missing STUN reply
        // must not indefinitely suppress the additional listener checks.
        let wanted = if round == 0 { 2 } else { 1 };
        let opening = self.opening(scope, now);
        now < opening.deadline && opening.sampled_batches < wanted
    }

    pub(super) fn release_unused(&mut self, keep: &std::collections::HashSet<u16>) {
        if self
            .exchange
            .as_ref()
            .and_then(|x| x.local.socket.as_ref())
            .is_some_and(|s| !s.local_addr().is_ok_and(|ep| keep.contains(&ep.port())))
        {
            self.exchange = None;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Offered,
    Prepared,
    Armed,
}

struct Exchange {
    offer: Check,
    local: Listener,
    remote: Option<SocketAddrV4>,
    observed: Option<SocketAddrV4>,
    coordinator: bool,
    triggered: bool,
    step: Step,
    expires: Instant,
    // Warmup, three scheduled probes and one check of the observed source.
    nonces: Vec<u64>,
    next_pulse: u8,
}

impl Exchange {
    fn new(offer: Check, local: Listener, remote: Option<SocketAddrV4>, step: Step) -> Self {
        let coordinator = remote.is_none();
        Self {
            offer,
            local,
            remote,
            observed: None,
            coordinator,
            triggered: false,
            step,
            expires: Instant::now() + LIFETIME,
            nonces: Vec::with_capacity(5),
            next_pulse: 0,
        }
    }
    fn matches(&self, message: Check) -> bool {
        let scope = (self.offer.sender_generation, self.offer.receiver_generation);
        let message_scope = if message.phase == Phase::Ready {
            (message.receiver_generation, message.sender_generation)
        } else {
            (message.sender_generation, message.receiver_generation)
        };
        self.offer.attempt == message.attempt
            && self.offer.transaction == message.transaction
            && scope == message_scope
            && self.expires > Instant::now()
    }
}

impl PunchState {
    /// Prefer an additional retained mapping in the first trial. The ordinary
    /// puncher already exercises the main socket and its two WAN mappings.
    fn listener(
        &mut self,
        attempt: u8,
        peer_generation: u64,
        affinity: Option<(&crate::punch::Plan, SocketAddrV4)>,
    ) -> Option<Listener> {
        if attempt == SEQUENCE_ATTEMPT {
            let held = self.sequence.held.as_ref()?;
            let (_, SocketAddr::V4(mapped)) = held.evidence.next()? else {
                return None;
            };
            return Some(Listener {
                mapped,
                socket: Some(held.socket.clone()),
            });
        }
        // A target socket that has already opened its NAT filter to WAN B should
        // keep that destination when the coordinator selects a listener on B.
        let affinity = affinity.filter(|(p, _)| p.alternate_sniper_endpoint.is_some());
        let matches_wan = |index, renewal| {
            affinity.is_none_or(|(plan, want)| {
                let target = if renewal {
                    plan.renewal_target_for_socket(index)
                } else {
                    plan.target_for_socket(index)
                };
                target.is_some_and(|ep| ep.ip() == std::net::IpAddr::V4(*want.ip()))
            })
        };
        let primary = self.sniper_endpoint.filter(|_| self.use_main_udp_sniper);
        let alternate = self.alternate_sniper_endpoint.filter(|_| primary.is_some());
        let mut listeners = Vec::new();
        let mut insert =
            |mapped: SocketAddr, socket: Arc<UdpSocket>, preferred: bool, renewed: bool| {
                if [primary, alternate].contains(&Some(mapped)) {
                    return;
                }
                if let SocketAddr::V4(mapped) = mapped
                    && !listeners
                        .iter()
                        .any(|(_, _, l): &(bool, bool, Listener)| l.mapped == mapped)
                {
                    listeners.push((
                        preferred,
                        renewed,
                        Listener {
                            mapped,
                            socket: Some(socket),
                        },
                    ));
                }
            };
        for (i, entry) in self
            .renewal
            .sockets
            .iter()
            .filter(|s| s.round == self.renewal.round)
            .enumerate()
        {
            insert(
                entry.mapped,
                entry.socket.clone(),
                matches_wan(i, true),
                true,
            );
        }
        for &(local, mapped) in &self.bound_candidates {
            if self.candidates.contains(&mapped)
                && let Some((i, socket)) = self
                    .sockets
                    .iter()
                    .enumerate()
                    .find(|(_, s)| s.local_addr().ok() == Some(local))
            {
                insert(mapped, socket.clone(), matches_wan(i, false), false);
            }
        }
        if listeners.iter().any(|(preferred, _, _)| *preferred) {
            listeners.retain(|(preferred, _, _)| *preferred);
        }
        let renewed = listeners.partition_point(|(_, renewed, _)| *renewed);
        let auxiliary = listeners.into_iter().map(|(_, _, l)| l).collect();
        let main = [primary, alternate]
            .into_iter()
            .flatten()
            .filter_map(|a| match a {
                SocketAddr::V4(mapped) => Some(Listener {
                    mapped,
                    socket: None,
                }),
                _ => None,
            });
        let ordinal = self
            .pair
            .opening((self.generation, peer_generation), Instant::now())
            .ordinal;
        choose_listener(
            attempt,
            ordinal.max(u64::from(self.renewal.round)),
            auxiliary,
            renewed,
            main,
        )
    }
}

/// Each observed WAN on the main socket gets a slot alongside the auxiliary
/// sockets. Advance the older measurements across rounds even when the array
/// itself outlives a failed renewal.
fn choose_listener(
    attempt: u8,
    round: u64,
    mut auxiliary: Vec<Listener>,
    renewed: usize,
    main: impl Iterator<Item = Listener>,
) -> Option<Listener> {
    let main: Vec<_> = main.collect();
    let slots = usize::from(ATTEMPTS) - main.len();
    let (new, original) = auxiliary.split_at_mut(renewed);
    let original_turn = if renewed == 0 { round } else { round / 2 };
    for (listeners, turn) in [(new, round.saturating_sub(1) / 2), (original, original_turn)] {
        if !listeners.is_empty() {
            let n = listeners.len() as u64;
            let offset = (turn % n) * slots as u64 % n;
            listeners.rotate_left(offset as usize);
        }
    }
    if renewed > 0 && round.is_multiple_of(2) {
        auxiliary.rotate_left(renewed);
    }
    let mut auxiliary = auxiliary.into_iter();
    let mut window: Vec<_> = auxiliary
        .next()
        .into_iter()
        .chain(main)
        .chain(auxiliary)
        .take(usize::from(ATTEMPTS))
        .collect();
    if window.is_empty() {
        return None;
    }
    let index = usize::from(attempt) % window.len();
    Some(window.swap_remove(index))
}

/// The fixed listener coordinates an asymmetric pair. All other combinations
/// elect one coordinator by persistent identity, independently of join order.
fn scope(p: &Peer, local_id: NodeId) -> Option<(u64, u64, bool)> {
    let state = p.punch.as_ref()?;
    let remote = p.remote_plan.as_ref()?;
    if !state.announced
        || !remote.paired_checks
        || remote.renewal_round != Some(state.renewal.round)
    {
        return None;
    }
    let coordinator = match (
        state.sniper_endpoint.is_some(),
        remote.sniper_endpoint.is_some(),
    ) {
        (true, false) => true,
        (false, true) => false,
        _ => local_id < p.advert.id,
    };
    Some((state.generation, remote.generation, coordinator))
}

fn sequence_remote(
    p: &Peer,
    local_profile: &d2d_protocol::control::NatProfile,
) -> Option<SocketAddr> {
    let state = p.punch.as_ref()?;
    let plan = p.remote_plan.as_ref()?;
    if state.sniper_endpoint.is_some() || plan.sniper_endpoint.is_some() {
        return None;
    }
    let held = state.sequence.held.as_ref()?;
    if held.measured_at.elapsed() > super::easy_sequence::MAX_AGE
        || p.last_plan_rx.elapsed() > super::easy_sequence::MAX_AGE
    {
        return None;
    }
    let (our_step, _) = held.evidence.next()?;
    let (their_step, predicted) = plan.easy_sequence?.next()?;
    (Some(our_step) == super::easy_sequence::reported_step(local_profile)
        && Some(their_step)
            == p.remote_profile
                .as_ref()
                .and_then(super::easy_sequence::reported_step))
    .then_some(predicted)
}

fn attempt_order(attempt: u8) -> u8 {
    if attempt == SEQUENCE_ATTEMPT {
        0
    } else {
        attempt + 1
    }
}

impl Engine<'_> {
    pub(super) async fn start_pair_check(&mut self, id: NodeId) {
        let p = &self.peers[&id];
        if !self.can_renew_punch(p) {
            return;
        }
        let Some((sender_generation, receiver_generation, true)) = scope(p, self.identity.id)
        else {
            return;
        };
        let sequence = sequence_remote(p, &self.local_profile).is_some();
        // D2D/2 guardrail: skip legacy single-port udp_pair storms against multi-blade,
        // PBA, or high-drift Symmetric peers (unless exact easy_sequence applies), preventing
        // the campus NAT PPS/conntrack blackhole observed in v0.2.4.
        let remote_is_hard_sym = p.remote_profile.as_ref().is_some_and(|prof| {
            !crate::punch::is_cone_mapping(&prof.mapping)
                && (prof.blades.len() > 1
                    || prof.port_mode == "pba"
                    || prof.port_mode == "sequential_pba"
                    || prof.drift_per_sec > 30)
        });
        if remote_is_hard_sym && !sequence {
            return;
        }
        let wait_for_target = p
            .remote_plan
            .as_ref()
            .is_some_and(|r| r.sniper_endpoint.is_none());
        let state = self.peers.get_mut(&id).unwrap().punch.as_mut().unwrap();
        if wait_for_target
            && state.sniper_endpoint.is_some()
            && state.pair.waiting_for_warmup(
                (sender_generation, receiver_generation),
                state.renewal.round,
                Instant::now(),
            )
        {
            return;
        }
        let attempt = match &state.pair.exchange {
            Some(x)
                if x.offer.sender_generation == sender_generation
                    && x.offer.receiver_generation == receiver_generation =>
            {
                if x.expires > Instant::now() {
                    return;
                }
                if x.offer.attempt == SEQUENCE_ATTEMPT {
                    0
                } else if x.offer.attempt + 1 < ATTEMPTS {
                    x.offer.attempt + 1
                } else {
                    return;
                }
            }
            _ if sequence => SEQUENCE_ATTEMPT,
            _ => 0,
        };
        let Some(local) = state.listener(attempt, receiver_generation, None) else {
            return;
        };
        let offer = Check {
            phase: Phase::Offer,
            attempt,
            sender_generation,
            receiver_generation,
            transaction: rand::random(),
            endpoint: local.mapped,
            delay_ms: 0,
        };
        state.pair.exchange = Some(Exchange::new(offer, local, None, Step::Offered));
        self.send_pair_control(id, offer).await;
    }

    async fn send_pair_control(&mut self, id: NodeId, message: Check) -> bool {
        let sent = self
            .send_payload(id, &message.encode(), Some(Route::RelayTcp))
            .await
            .is_ok();
        self.trace("udp_pair_control_tx", serde_json::json!({"peer":id.to_string(),"phase":format!("{:?}",message.phase),
            "transaction":message.transaction.to_string(),"attempt":message.attempt,"generation":message.sender_generation.to_string(),
            "peer_generation":message.receiver_generation.to_string(),"endpoint":message.endpoint,"delay_ms":message.delay_ms,"sent":sent}));
        sent
    }

    pub(super) async fn receive_pair_check(&mut self, id: NodeId, message: Check) {
        let p = &self.peers[&id];
        let Some((local_gen, remote_gen, coordinator)) = scope(p, self.identity.id) else {
            return;
        };
        if (message.receiver_generation, message.sender_generation) != (local_gen, remote_gen)
            || !p.needs_direct_upgrade(self.config.transport.as_deref())
            || !self.config.transport.as_deref().is_none_or(|t| t == "udp")
        {
            return;
        }
        let plan = p.remote_plan.as_ref().unwrap();
        let endpoint = SocketAddr::V4(message.endpoint);
        let authorized = if message.attempt == SEQUENCE_ATTEMPT {
            sequence_remote(p, &self.local_profile) == Some(endpoint)
        } else {
            plan.candidates
                .iter()
                .chain(&plan.renewal_candidates)
                .any(|ep| *ep == endpoint)
        };
        if !authorized || !p.advert.udp.iter().any(|ep| ep.ip() == endpoint.ip()) {
            return;
        }
        let one_way =
            p.relay_one_way_ms(&self.relay_statuses, self.config.allow_loopback_candidates);
        let peer = self.peers.get_mut(&id).unwrap();
        let plan = peer.remote_plan.as_ref().unwrap();
        let state = peer.punch.as_mut().unwrap();
        match message.phase {
            Phase::Offer if !coordinator => {
                if state.pair.exchange.as_ref().is_some_and(|x| {
                    x.offer.sender_generation == remote_gen
                        && x.offer.receiver_generation == local_gen
                        && attempt_order(message.attempt) <= attempt_order(x.offer.attempt)
                }) {
                    return;
                }
                let Some(local) =
                    state.listener(message.attempt, remote_gen, Some((plan, message.endpoint)))
                else {
                    return;
                };
                let reply = Check {
                    phase: Phase::Ready,
                    sender_generation: local_gen,
                    receiver_generation: remote_gen,
                    endpoint: local.mapped,
                    ..message
                };
                state.pair.exchange = Some(Exchange::new(
                    message,
                    local,
                    Some(message.endpoint),
                    Step::Offered,
                ));
                if self.send_pair_probe(id, ProbeStep::Warmup).await
                    && self.send_pair_control(id, reply).await
                {
                    self.peers
                        .get_mut(&id)
                        .unwrap()
                        .punch
                        .as_mut()
                        .unwrap()
                        .pair
                        .exchange
                        .as_mut()
                        .unwrap()
                        .step = Step::Prepared;
                }
            }
            Phase::Ready if coordinator => {
                let Some(x) = &mut state.pair.exchange else {
                    return;
                };
                if !x.matches(message) || x.step != Step::Offered {
                    return;
                }
                x.remote = Some(message.endpoint);
                x.step = Step::Prepared;
                let delay_ms = (one_way + 20).clamp(40, 300) as u16;
                let go = Check {
                    phase: Phase::Go,
                    delay_ms,
                    ..x.offer
                };
                if self.send_pair_probe(id, ProbeStep::Warmup).await
                    && self.send_pair_control(id, go).await
                {
                    self.arm_pair(
                        id,
                        local_gen,
                        remote_gen,
                        message.transaction,
                        one_way + u64::from(delay_ms),
                    );
                }
            }
            Phase::Go if !coordinator => {
                let Some(x) = &state.pair.exchange else {
                    return;
                };
                if x.step == Step::Prepared
                    && x.matches(message)
                    && x.remote == Some(message.endpoint)
                    && !x.nonces.is_empty()
                {
                    self.arm_pair(
                        id,
                        local_gen,
                        remote_gen,
                        message.transaction,
                        u64::from(message.delay_ms),
                    );
                }
            }
            _ => {}
        }
    }

    fn arm_pair(&mut self, id: NodeId, local: u64, remote: u64, transaction: u64, delay_ms: u64) {
        let state = self.peers.get_mut(&id).unwrap().punch.as_mut().unwrap();
        let x = state.pair.exchange.as_mut().unwrap();
        x.step = Step::Armed;
        x.expires = Instant::now() + LIFETIME;
        let start = tokio::time::Instant::now() + Duration::from_millis(delay_ms);
        let cancel = state.cancel.clone();
        let events = self.event_tx.clone();
        tokio::spawn(async move {
            for (index, offset) in PULSES_MS.iter().enumerate() {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep_until(start + Duration::from_millis(*offset)) => {},
                }
                if events
                    .send(NetworkEvent::PairPulse {
                        peer: id,
                        local_generation: local,
                        remote_generation: remote,
                        transaction,
                        index: index as u8,
                    })
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
    }

    pub(super) async fn pulse_pair(
        &mut self,
        id: NodeId,
        local: u64,
        remote: u64,
        token: u64,
        index: u8,
    ) {
        let Some(p) = self.peers.get(&id) else { return };
        if !p.needs_direct_upgrade(self.config.transport.as_deref())
            || !scope(p, self.identity.id).is_some_and(|(l, r, _)| (l, r) == (local, remote))
        {
            return;
        }
        let Some(x) = self
            .peers
            .get_mut(&id)
            .and_then(|p| p.punch.as_mut())
            .and_then(|p| p.pair.exchange.as_mut())
        else {
            return;
        };
        if x.step != Step::Armed
            || x.offer.transaction != token
            || Instant::now() >= x.expires
            || x.next_pulse != index
        {
            return;
        }
        x.next_pulse += 1;
        self.send_pair_probe(id, ProbeStep::Scheduled(index)).await;
    }

    async fn send_pair_probe(&mut self, id: NodeId, step: ProbeStep) -> bool {
        let x = self.peers[&id]
            .punch
            .as_ref()
            .unwrap()
            .pair
            .exchange
            .as_ref()
            .unwrap();
        let Some(remote) = x.observed.or(x.remote) else {
            return false;
        };
        let route = x.local.route(remote);
        let transaction = x.offer.transaction;
        let mapped = x.local.mapped;
        let local_port = x
            .local
            .socket
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .or_else(|| self.udp.local_addr().ok())
            .map(|ep| ep.port());
        let (phase, sequence) = step.tag();
        let nonce = x.offer.probe_nonce(x.coordinator, sequence);
        let result = self.send_udp_probe(id, route, nonce, None, false).await;
        let sent = result.is_ok();
        if sent {
            self.peers
                .get_mut(&id)
                .unwrap()
                .punch
                .as_mut()
                .unwrap()
                .pair
                .exchange
                .as_mut()
                .unwrap()
                .nonces
                .push(nonce);
        }
        self.trace("udp_pair_probe_tx", serde_json::json!({"peer":id.to_string(),"transaction":transaction.to_string(),
            "phase":phase,"local_port":local_port,"mapped":mapped,"remote":remote,"sent":sent,"error":result.err().map(|e|e.to_string())}));
        sent
    }

    pub(super) async fn observe_pair_ping(&mut self, id: NodeId, nonce: u64, route: &Route) {
        let p = self.peers.get_mut(&id).unwrap();
        let Some((local, remote, coordinator)) = scope(p, self.identity.id) else {
            return;
        };
        let Some(x) = p.punch.as_mut().and_then(|s| s.pair.exchange.as_mut()) else {
            return;
        };
        let offer_scope = if coordinator {
            (local, remote)
        } else {
            (remote, local)
        };
        if x.expires <= Instant::now()
            || x.triggered
            || (x.offer.sender_generation, x.offer.receiver_generation) != offer_scope
        {
            return;
        }
        let address = match (route, &x.local.socket) {
            (Route::PunchedUdp { socket, address }, Some(held)) if Arc::ptr_eq(held, socket) => {
                Some(*address)
            }
            (incoming, None) => incoming.main_udp().map(|(address, _)| address),
            _ => None,
        };
        let Some(SocketAddr::V4(source)) = address else {
            return;
        };
        if !(0..=4).any(|i| x.offer.probe_nonce(!coordinator, i) == nonce) {
            return;
        }
        x.observed = Some(source);
        x.triggered = true;
        let detail = serde_json::json!({"peer":id.to_string(),"transaction":x.offer.transaction.to_string(),
            "remote_plan_endpoint":x.remote,"source":source,"listener":x.local.mapped});
        self.trace("udp_pair_observed_source", detail);
        self.send_pair_probe(id, ProbeStep::Observed).await;
    }

    pub(super) fn check_pair_pong(
        &self,
        id: NodeId,
        nonce: u64,
        sent: &PathKey,
        received: &PathKey,
    ) -> bool {
        let Some(x) = self.peers[&id]
            .punch
            .as_ref()
            .and_then(|s| s.pair.exchange.as_ref())
            .filter(|x| x.nonces.contains(&nonce))
        else {
            return true;
        };
        let matched = sent.kind == received.kind
            && sent.local_port == received.local_port
            && (sent.connection_id == 0 || sent.connection_id == received.connection_id);
        self.trace("udp_pair_pong", serde_json::json!({"peer":id.to_string(),"transaction":x.offer.transaction.to_string(),
            "sent_endpoint":sent.endpoint,"actual_endpoint":received.endpoint,"local_port":received.local_port,"matched":matched}));
        matched
    }
}
