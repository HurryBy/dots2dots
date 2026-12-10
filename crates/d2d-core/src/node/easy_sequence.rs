//! A single predicted endpoint per side, measured on a dedicated socket.
use super::Engine;
use crate::{
    discovery, nat, net_env,
    punch::{SequenceEvidence, SocketReader},
};
use d2d_protocol::{control::NatProfile, frame::NodeId};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{OwnedSemaphorePermit, oneshot},
};

#[cfg(test)]
pub(super) mod tests;

pub(super) const MAX_AGE: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(super) struct State {
    attempted: bool,
    pending: Option<oneshot::Receiver<Measurement>>,
    pub(super) held: Option<Held>,
}

pub(super) struct Held {
    pub(super) evidence: SequenceEvidence,
    pub(super) socket: Arc<UdpSocket>,
    pub(super) measured_at: Instant,
    _reader: SocketReader,
}

impl State {
    pub(super) fn release_unused(&mut self, keep: &std::collections::HashSet<u16>) {
        self.pending = None;
        if self.held.as_ref().is_some_and(|s| {
            !s.socket
                .local_addr()
                .is_ok_and(|a| keep.contains(&a.port()))
        }) {
            self.held = None;
        }
    }
}

pub(super) fn reported_step(profile: &NatProfile) -> Option<i16> {
    (matches!(
        profile.mapping.as_str(),
        "destination_dependent" | "address_dependent" | "address_port_dependent"
    ) && matches!(profile.port_mode.as_str(), "sequential" | "sequential_pba")
        && (1..=128).contains(&profile.step.unsigned_abs()))
    .then_some(profile.step)
}

fn observers(pairs: Vec<(SocketAddr, SocketAddr)>, local_only: bool) -> Option<[SocketAddr; 4]> {
    let mut groups: BTreeMap<IpAddr, Vec<SocketAddr>> = BTreeMap::new();
    for (server, mapped) in pairs {
        if !server.is_ipv4() || !mapped.is_ipv4() || (local_only && !server.ip().is_loopback()) {
            continue;
        }
        let group = groups.entry(mapped.ip()).or_default();
        if !group.iter().any(|s| s.ip() == server.ip()) {
            group.push(server);
        }
    }
    let mut group = groups.into_values().max_by_key(|v| v.len())?;
    group.sort_unstable();
    group.get(..4)?.try_into().ok()
}

struct Measurement {
    generation: u64,
    measured_at: Instant,
    reports: Vec<(SocketAddr, Option<SocketAddr>)>,
    bound: Option<(Arc<UdpSocket>, OwnedSemaphorePermit, SequenceEvidence)>,
}

async fn measure(
    generation: u64,
    source: Option<Ipv4Addr>,
    servers: [SocketAddr; 4],
    step: i16,
    permit: OwnedSemaphorePermit,
    allow_loopback: bool,
) -> Measurement {
    let mut result = Measurement {
        generation,
        measured_at: Instant::now(),
        reports: Vec::new(),
        bound: None,
    };
    let Ok(socket) = net_env::bind_udp_v4_on(source) else {
        return result;
    };
    if source.is_some_and(|ip| !socket.local_addr().is_ok_and(|a| a.ip() == IpAddr::V4(ip))) {
        return result;
    }
    let mut ports = [0; 4];
    let mut wan = None;
    for (i, server) in servers.into_iter().enumerate() {
        let mapped = tokio::time::timeout(
            Duration::from_secs(1),
            nat::binding(&socket, server, server, None),
        )
        .await
        .ok()
        .flatten()
        .map(|r| r.0);
        result.reports.push((server, mapped));
        let Some(SocketAddr::V4(mapped)) = mapped else {
            return result;
        };
        if !(discovery::public_ip(IpAddr::V4(*mapped.ip()))
            || (allow_loopback && mapped.ip().is_loopback()))
            || wan.is_some_and(|ip| ip != *mapped.ip())
        {
            return result;
        }
        wan = Some(*mapped.ip());
        ports[i] = mapped.port();
    }
    let evidence = SequenceEvidence {
        ip: wan.unwrap(),
        ports,
    };
    if evidence
        .next()
        .is_some_and(|(observed_step, _)| observed_step == step)
    {
        result.measured_at = Instant::now();
        result.bound = Some((Arc::new(socket), permit, evidence));
    }
    result
}

impl Engine<'_> {
    pub(super) fn maintain_easy_sequence(&mut self, id: NodeId) {
        let peer = &self.peers[&id];
        let Some(state) = peer.punch.as_ref() else {
            return;
        };
        let Some(remote) = &peer.remote_plan else {
            return;
        };
        let Some(local_step) = reported_step(&self.local_profile) else {
            return;
        };
        if !self.can_renew_punch(peer)
            || !remote.paired_checks
            || !state.announced
            || state.sniper_endpoint.is_some()
            || remote.sniper_endpoint.is_some()
            || peer
                .remote_profile
                .as_ref()
                .and_then(reported_step)
                .is_none()
        {
            return;
        }
        if !state.sequence.attempted {
            let local_only = self.config.allow_loopback_candidates
                && self.relay_udp.is_some_and(|s| s.ip().is_loopback());
            let Some(servers) = observers(self.observed_server_pairs(local_only), local_only)
            else {
                return;
            };
            let Ok(permit) = self.punch_slots.clone().try_acquire_owned() else {
                return;
            };
            let source = self.egress_v4();
            let (tx, rx) = oneshot::channel();
            let generation = state.generation;
            let cancel = state.cancel.clone();
            let sequence = &mut self
                .peers
                .get_mut(&id)
                .unwrap()
                .punch
                .as_mut()
                .unwrap()
                .sequence;
            sequence.attempted = true;
            sequence.pending = Some(rx);
            tokio::spawn(async move {
                tokio::select! {
                    _ = cancel.cancelled() => {},
                    result = measure(generation, source, servers, local_step, permit, local_only) => { let _ = tx.send(result); }
                }
            });
            return;
        }
        let state = self.peers.get_mut(&id).unwrap().punch.as_mut().unwrap();
        let Some(pending) = state.sequence.pending.as_mut() else {
            return;
        };
        let result = match pending.try_recv() {
            Ok(result) => result,
            Err(oneshot::error::TryRecvError::Empty) => return,
            Err(oneshot::error::TryRecvError::Closed) => {
                state.sequence.pending = None;
                return;
            }
        };
        state.sequence.pending = None;
        let mut inferred = None;
        if state.generation == result.generation
            && result.measured_at.elapsed() <= MAX_AGE
            && let Some((socket, permit, evidence)) = result.bound
            && let Some((step, next)) = evidence.next()
            && step == local_step
            && self.advert.udp.iter().any(|a| a.ip() == next.ip())
        {
            let reader = SocketReader::start(
                socket.clone(),
                self.event_tx.clone(),
                &state.cancel,
                Some(permit),
            );
            inferred = Some((socket.local_addr().ok(), next));
            state.sequence.held = Some(Held {
                socket,
                evidence,
                measured_at: result.measured_at,
                _reader: reader,
            });
            state.generation = state.generation.wrapping_add(1);
            state.announced = false;
            state.early_ready = None;
        }
        self.trace("udp_easy_sequence_measured", serde_json::json!({"peer":id.to_string(), "observations":result.reports,
            "profile_step":local_step, "local_socket":inferred.and_then(|v| v.0), "predicted":inferred.map(|v| v.1)}));
    }
}
