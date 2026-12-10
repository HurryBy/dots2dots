//! Fresh, socket-owned measurements for a stalled authenticated UDP rendezvous.
use crate::{discovery, nat, net_env, transport::NetworkEvent};
use d2d_protocol::frame::NodeId;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
};
use tokio_util::sync::CancellationToken;

pub const TARGET_SOCKETS: usize = 8;
pub(super) const MAX_OBSERVERS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Fixed,
    Target,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Measurement {
    pub peer: NodeId,
    pub local_generation: u64,
    pub remote_generation: u64,
    pub round: u32,
    pub role: Role,
    pub source: Option<Ipv4Addr>,
}

pub struct MeasuredSocket {
    pub socket: Arc<UdpSocket>,
    pub mapped: SocketAddr,
    pub permit: OwnedSemaphorePermit,
}

pub fn retry_delay(completed: u32) -> Duration {
    Duration::from_secs(match completed {
        0 => 12,
        1 => 16,
        2 => 24,
        3 => 40,
        _ => 90,
    })
}

/// Keep the first-pass paths available. A single public IP can have several
/// independent allocation sequences, so just counting public IPs loses evidence.
pub(super) fn observers_for_round(
    role: Role,
    attempt: u32,
    baseline: &[SocketAddr],
    pairs: &[(SocketAddr, SocketAddr)],
    fixed_wan: Option<IpAddr>,
) -> Vec<SocketAddr> {
    let mut result = Vec::with_capacity(MAX_OBSERVERS);
    for &server in baseline {
        if result.len() < MAX_OBSERVERS
            && !result.iter().any(|s: &SocketAddr| s.ip() == server.ip())
        {
            result.push(server);
        }
    }
    if role == Role::Fixed {
        for preferred in [true, false] {
            for &(server, mapped) in pairs {
                if (Some(mapped.ip()) == fixed_wan) == preferred
                    && result.len() < MAX_OBSERVERS
                    && !result.iter().any(|s| s.ip() == server.ip())
                {
                    result.push(server);
                }
            }
        }
    } else if attempt % 2 == 1 {
        // Substitute at most one observer on odd attempts on this interface.
        // The largest *observed* separation gets the first turn. Each substitute
        // represents the same public IP as the slot it replaces.
        let mut alternatives = Vec::new();
        for &(server, mapped) in pairs {
            if result.iter().any(|s| s.ip() == server.ip()) {
                continue;
            }
            let closest = pairs
                .iter()
                .filter(|(_, m)| m.ip() == mapped.ip())
                .filter_map(|(s, m)| {
                    let slot = result.iter().position(|p| p.ip() == s.ip())?;
                    Some((m.port().abs_diff(mapped.port()), slot))
                })
                .min();
            if let Some((distance, slot)) = closest.filter(|(d, _)| *d > 0) {
                alternatives.push((std::cmp::Reverse(distance), slot, server));
            }
        }
        alternatives.sort_unstable();
        if !alternatives.is_empty() {
            let (_, slot, server) = alternatives[(attempt as usize / 2) % alternatives.len()];
            result[slot] = server;
        }
    }
    result
}

async fn bind(request: Measurement, allow_loopback: bool) -> std::io::Result<UdpSocket> {
    let socket = match request.source {
        Some(ip) if allow_loopback && ip.is_loopback() => UdpSocket::bind((ip, 0)).await?,
        source => net_env::bind_udp_v4_on(source)?,
    };
    let local = socket.local_addr()?;
    if request
        .source
        .is_some_and(|ip| local.ip() != IpAddr::V4(ip))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "requested measurement interface unavailable",
        ));
    }
    Ok(socket)
}

async fn observe(socket: &UdpSocket, server: SocketAddr) -> Option<SocketAddr> {
    let (mapped, _) = tokio::time::timeout(
        Duration::from_secs(1),
        nat::binding(socket, server, server, None),
    )
    .await
    .ok()??;
    Some(mapped)
}

fn usable(endpoint: SocketAddr, allow_loopback: bool) -> bool {
    endpoint.is_ipv4()
        && endpoint.port() >= 1024
        && (discovery::public_ip(endpoint.ip()) || (allow_loopback && endpoint.ip().is_loopback()))
}

/// Every query uses the same receive queue. `nat::binding` verifies both the
/// remote address and the transaction ID and performs two bounded attempts.
async fn measure_fixed(
    request: Measurement,
    servers: &[SocketAddr],
    slots: &Arc<Semaphore>,
    allow_loopback: bool,
) -> (Option<MeasuredSocket>, serde_json::Value) {
    let mut observed: Vec<(SocketAddr, Option<SocketAddr>)> = Vec::new();
    let mut local_socket = None;
    let result = async {
        if servers.len() < 2 {
            return Err("insufficient_observers");
        }
        let permit = slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| "socket_budget_exhausted")?;
        let socket = bind(request, allow_loopback)
            .await
            .map_err(|_| "bind_failed")?;
        local_socket = socket.local_addr().ok();
        for &server in servers {
            let mapped = observe(&socket, server).await;
            observed.push((server, mapped));
        }
        let mut conflict = false;
        for mapped in observed
            .iter()
            .filter_map(|(_, ep)| *ep)
            .filter(|ep| usable(*ep, allow_loopback))
        {
            let same_wan = observed
                .iter()
                .filter_map(|(_, ep)| *ep)
                .filter(|ep| ep.ip() == mapped.ip());
            if same_wan.clone().any(|ep| ep != mapped) {
                conflict = true;
                continue;
            }
            if same_wan.count() >= 2 {
                return Ok(MeasuredSocket {
                    socket: Arc::new(socket),
                    mapped,
                    permit,
                });
            }
        }
        Err(if conflict {
            "conflicting_ports"
        } else {
            "insufficient_agreement"
        })
    }
    .await;
    let observations: Vec<_> = observed
        .iter()
        .map(|(server, mapped)| serde_json::json!({"server": server, "mapped": mapped}))
        .collect();
    let detail = serde_json::json!({"peer": request.peer.to_string(), "round": request.round,
        "local_ip": request.source, "local_socket": local_socket, "local_generation": request.local_generation.to_string(),
        "remote_generation": request.remote_generation.to_string(),
        "outcome": result.as_ref().err().copied().unwrap_or("confirmed"),
        "selected": result.as_ref().ok().map(|s| s.mapped), "observations": observations});
    (result.ok(), detail)
}

pub fn measure(
    request: Measurement,
    servers: Vec<SocketAddr>,
    slots: Arc<Semaphore>,
    events: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
    allow_loopback: bool,
) {
    tokio::spawn(async move {
        let mut observers = Vec::new();
        for server in servers {
            if server.is_ipv4()
                && (discovery::public_ip(server.ip())
                    || (allow_loopback && server.ip().is_loopback()))
                && !observers.iter().any(|s: &SocketAddr| s.ip() == server.ip())
            {
                observers.push(server);
                if observers.len() == MAX_OBSERVERS {
                    break;
                }
            }
        }
        if request.role == Role::Fixed {
            let (socket, detail) = tokio::select! {
                _ = cancel.cancelled() => return,
                result = measure_fixed(request, &observers, &slots, allow_loopback) => result,
            };
            let _ = events
                .send(NetworkEvent::PunchMeasured {
                    request,
                    sockets: socket.into_iter().collect(),
                })
                .await;
            let _ = events
                .send(NetworkEvent::Diagnostic {
                    kind: "punch_fixed_observations".into(),
                    detail,
                })
                .await;
            return;
        }
        let mut jobs = tokio::task::JoinSet::new();
        let count = if observers.is_empty() {
            0
        } else {
            TARGET_SOCKETS
        };
        for index in 0..count {
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                break;
            };
            let first = observers[index % observers.len()];
            jobs.spawn(async move {
                let socket = bind(request, allow_loopback).await.ok()?;
                let mapped = observe(&socket, first).await?;
                if !usable(mapped, allow_loopback) {
                    return None;
                }
                Some((
                    index,
                    MeasuredSocket {
                        socket: Arc::new(socket),
                        mapped,
                        permit,
                    },
                ))
            });
        }
        let mut measured = Vec::new();
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return,
                job = jobs.join_next() => match job {
                    Some(Ok(Some(item))) => measured.push(item),
                    Some(_) => {}, None => break,
                }
            }
        }
        measured.sort_by_key(|(index, _)| *index);
        let sockets = measured.into_iter().map(|(_, item)| item).collect();
        let _ = events
            .send(NetworkEvent::PunchMeasured { request, sockets })
            .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use d2d_protocol::stun;

    #[test]
    fn renewals_sample_the_second_allocation_range_on_a_four_exit_network() {
        let server = |n| SocketAddr::from(([192, 0, 2, n], 3478));
        let mapped = |n, port| SocketAddr::from(([198, 51, 100, n], port));
        let pairs = [
            (server(1), mapped(245, 43374)),
            (server(2), mapped(181, 1692)),
            (server(3), mapped(53, 39807)),
            (server(4), mapped(117, 16208)),
            (server(5), mapped(245, 25004)),
            (server(6), mapped(181, 1725)),
            (server(7), mapped(245, 43399)),
        ];
        let baseline = [server(1), server(2), server(3), server(4)];
        assert_eq!(
            observers_for_round(Role::Target, 1, &baseline, &pairs, None),
            [server(5), server(2), server(3), server(4)]
        );
        assert_eq!(
            observers_for_round(Role::Target, 2, &baseline, &pairs, None),
            baseline
        );
        assert_eq!(
            observers_for_round(Role::Target, 3, &baseline, &pairs, None),
            [server(1), server(6), server(3), server(4)]
        );
        assert_eq!(
            observers_for_round(
                Role::Fixed,
                1,
                &baseline[..1],
                &pairs,
                Some(mapped(245, 0).ip())
            ),
            [server(1), server(5), server(7), server(2)]
        );
    }

    #[tokio::test]
    async fn fixed_measurement_survives_one_silent_observer_but_checks_every_reply_for_conflicts() {
        let request = Measurement {
            peer: NodeId([1; 16]),
            local_generation: 5,
            remote_generation: 7,
            round: 1,
            role: Role::Fixed,
            source: Some(Ipv4Addr::LOCALHOST),
        };
        for conflict in [false, true] {
            let mut servers = Vec::new();
            for last in 11..=14 {
                let socket = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, last), 0))
                    .await
                    .unwrap();
                servers.push(socket.local_addr().unwrap());
                tokio::spawn(async move {
                    let mut buf = [0; 128];
                    let (n, source) = socket.recv_from(&mut buf).await.unwrap();
                    if last == 11 {
                        return;
                    }
                    let id = stun::parse_binding_request(&buf[..n]).unwrap();
                    let mapped = if last == 14 && conflict {
                        SocketAddr::new(
                            source.ip(),
                            if source.port() == 40000 { 40001 } else { 40000 },
                        )
                    } else {
                        source
                    };
                    socket
                        .send_to(&stun::binding_response(&id, mapped), source)
                        .await
                        .unwrap();
                });
            }
            let (events, mut rx) = mpsc::channel(2);
            let slots = Arc::new(Semaphore::new(1));
            measure(
                request,
                servers,
                slots.clone(),
                events,
                CancellationToken::new(),
                true,
            );
            let Some(NetworkEvent::PunchMeasured { sockets, .. }) =
                tokio::time::timeout(Duration::from_secs(4), rx.recv())
                    .await
                    .unwrap()
            else {
                panic!("expected measure result")
            };
            let Some(NetworkEvent::Diagnostic { detail, .. }) = rx.recv().await else {
                panic!("expected observer evidence")
            };
            assert_eq!(detail["observations"].as_array().unwrap().len(), 4);
            assert!(detail["observations"][0]["mapped"].is_null());
            if conflict {
                assert!(sockets.is_empty());
                assert_eq!(detail["outcome"], "conflicting_ports");
            } else {
                assert_eq!(sockets.len(), 1);
                assert_eq!(sockets[0].socket.local_addr().unwrap(), sockets[0].mapped);
                assert_eq!(detail["outcome"], "confirmed");
            }
            drop(sockets);
            assert_eq!(slots.available_permits(), 1);
        }
    }

    #[tokio::test]
    async fn conflicting_observers_cannot_supply_a_fixed_endpoint() {
        let mut servers = Vec::new();
        for last in [11, 12] {
            let socket = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, last), 0))
                .await
                .unwrap();
            servers.push(socket.local_addr().unwrap());
            tokio::spawn(async move {
                let mut buf = [0; 128];
                let (n, source) = socket.recv_from(&mut buf).await.unwrap();
                let id = stun::parse_binding_request(&buf[..n]).unwrap();
                let mapped = SocketAddr::new(source.ip(), 40000 + u16::from(last));
                socket
                    .send_to(&stun::binding_response(&id, mapped), source)
                    .await
                    .unwrap();
            });
        }
        let (events, mut rx) = mpsc::channel(1);
        let slots = Arc::new(Semaphore::new(1));
        let request = Measurement {
            peer: NodeId([1; 16]),
            local_generation: 5,
            remote_generation: 7,
            round: 2,
            role: Role::Fixed,
            source: Some(Ipv4Addr::LOCALHOST),
        };
        measure(
            request,
            servers,
            slots.clone(),
            events,
            CancellationToken::new(),
            true,
        );
        let result = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap();
        assert!(
            matches!(result, Some(NetworkEvent::PunchMeasured { request: r, sockets }) if r == request && sockets.is_empty())
        );
        assert_eq!(slots.available_permits(), 1);
    }
}
