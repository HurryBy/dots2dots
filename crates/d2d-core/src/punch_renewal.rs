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
                if observers.len() == 4 {
                    break;
                }
            }
        }
        let mut jobs = tokio::task::JoinSet::new();
        let count = match request.role {
            Role::Fixed if observers.len() >= 2 => 1,
            Role::Target if !observers.is_empty() => TARGET_SOCKETS,
            _ => 0,
        };
        for index in 0..count {
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                break;
            };
            let first = observers[index % observers.len()];
            let second = (request.role == Role::Fixed).then(|| observers[1]);
            jobs.spawn(async move {
                // Exact binding matters on multi-homed devices. A wildcard fallback
                // could measure the primary interface again under a secondary label.
                let socket = match request.source {
                    Some(ip) if allow_loopback && ip.is_loopback() => {
                        UdpSocket::bind((ip, 0)).await.ok()?
                    }
                    source => net_env::bind_udp_v4_on(source).ok()?,
                };
                let local = socket.local_addr().ok()?;
                if request
                    .source
                    .is_some_and(|ip| local.ip() != IpAddr::V4(ip))
                {
                    return None;
                }
                let query = |server| {
                    tokio::time::timeout(
                        Duration::from_secs(1),
                        nat::binding(&socket, server, server, None),
                    )
                };
                let (mapped, _) = query(first).await.ok()??;
                if !mapped.is_ipv4()
                    || mapped.port() < 1024
                    || !(discovery::public_ip(mapped.ip())
                        || (allow_loopback && mapped.ip().is_loopback()))
                {
                    return None;
                }
                if let Some(server) = second
                    && query(server).await.ok()??.0 != mapped
                {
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
