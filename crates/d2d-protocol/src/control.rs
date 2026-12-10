use crate::{
    address::Lease,
    config::{IpConfig, RoomAction},
    crypto::{NetworkKey, mac, verify_mac},
    frame::{NodeId, parse_mac},
};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn is_false(b: &bool) -> bool {
    !*b
}

/// Compact authenticated NAT behavioral profile exchanged over the peer's E2E Noise session.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NatProfile {
    #[serde(default)]
    pub mapping: String,
    #[serde(default)]
    pub filtering: String,
    #[serde(default)]
    pub port_mode: String,
    #[serde(default)]
    pub step: i16,
    #[serde(default)]
    pub drift_per_sec: u16,
    #[serde(default)]
    pub pba_blocks: Vec<(u16, u16)>,
    #[serde(default)]
    pub blades: Vec<IpAddr>,
    #[serde(default)]
    pub latest_ports: Vec<u16>,
    #[serde(default)]
    pub tcp_mapping: String,
    #[serde(default)]
    pub tcp_step: i16,
    #[serde(default)]
    pub tcp_public: Vec<SocketAddr>,
    #[serde(default)]
    pub upnp_udp: Option<SocketAddr>,
    #[serde(default)]
    pub upnp_tcp: Option<SocketAddr>,
    #[serde(default)]
    pub double_nat: bool,
    #[serde(default)]
    pub nat_hops: u8,
    #[serde(default)]
    pub lan_subnets: Vec<Ipv4Net>,
    #[serde(default)]
    pub direct_neighbors: Vec<NodeId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seq_queues: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub split_eim_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pba_tips: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgn_upnp_udp: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgn_upnp_tcp: Option<SocketAddr>,
    #[serde(default)]
    pub local_udp_port: u16,
    #[serde(default)]
    pub local_tcp_port: u16,
    #[serde(default)]
    pub tcp_drift_per_sec: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_pba_blocks: Vec<(u16, u16)>,
    #[serde(default)]
    pub tcp_addr_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerAdvert {
    pub id: NodeId,
    pub public_key: String,
    pub name: String,
    #[serde(default)]
    pub device_type: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    pub ip: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tap_mode: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub exit_node: bool,
    pub revision: u64,
    pub udp: Vec<SocketAddr>,
    pub tcp: Vec<SocketAddr>,
    pub quic: Vec<SocketAddr>,
    pub quic_fingerprint: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_peers: Vec<NodeId>,
    pub proof: String,
}
impl PeerAdvert {
    fn signed_bytes(&self) -> Result<Vec<u8>> {
        let mut copy = self.clone();
        copy.proof.clear();
        Ok(serde_json::to_vec(&copy)?)
    }
    pub fn sign(&mut self, key: &NetworkKey) -> Result<()> {
        self.proof = B64.encode(mac(key.psk.as_ref(), &self.signed_bytes()?));
        Ok(())
    }
    pub fn public_bytes(&self) -> Result<[u8; 32]> {
        B64.decode(&self.public_key)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid public key"))
    }
    pub fn verify(&self, key: &NetworkKey) -> Result<()> {
        ensure!(
            self.name.len() <= 96
                && self.version.len() <= 32
                && self.udp.len() <= crate::MAX_CANDIDATES
                && self.tcp.len() <= crate::MAX_CANDIDATES
                && self.quic.len() <= crate::MAX_CANDIDATES
                && self.direct_peers.len() <= crate::MAX_PEERS,
            "invalid peer advertisement size"
        );
        if let Some(mac_str) = &self.mac {
            let parsed = parse_mac(mac_str)?;
            ensure!(
                parsed[0] & 0x01 == 0 && parsed != [0; 6],
                "invalid peer unicast MAC"
            );
        }
        if let Some(v6) = self.ipv6 {
            ensure!(
                (v6.octets()[0] & 0xfe) == 0xfc && !v6.is_unspecified() && !v6.is_multicast(),
                "invalid peer overlay IPv6"
            );
        }
        ensure!(
            NodeId::from_public_key(&self.public_bytes()?) == self.id,
            "invalid peer identity"
        );
        ensure!(
            hex::decode(&self.quic_fingerprint)?.len() == 32,
            "invalid QUIC certificate fingerprint"
        );
        for endpoint in self.udp.iter().chain(&self.tcp).chain(&self.quic) {
            ensure!(
                endpoint.port() > 0
                    && !endpoint.ip().is_multicast()
                    && !endpoint.ip().is_unspecified(),
                "invalid candidate endpoint"
            );
        }
        verify_mac(
            key.psk.as_ref(),
            &self.signed_bytes()?,
            &B64.decode(&self.proof)?,
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Control {
    Hello {
        version: u8,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        client_version: String,
        network_id: String,
        node_id: NodeId,
        public_key: String,
        name: String,
        #[serde(default)]
        auth_version: u8,
        #[serde(default)]
        credential: String,
        ip: IpConfig,
        #[serde(default)]
        relay_token: Option<String>,
        #[serde(default)]
        room_action: RoomAction,
    },
    Welcome {
        lease: Lease,
        peers: Vec<PeerAdvert>,
        udp_port: Option<u16>,
        quic_port: Option<u16>,
        quic_fingerprint: Option<String>,
        session_token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_addr: Option<String>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        relay_version: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        cluster_relays: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        room_owner: Option<NodeId>,
        #[serde(default)]
        room_turbo_mode: bool,
    },
    Advertise {
        peer: PeerAdvert,
    },
    Peers {
        peers: Vec<PeerAdvert>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        room_owner: Option<NodeId>,
        #[serde(default)]
        room_turbo_mode: bool,
    },
    SetRoomTurbo {
        enabled: bool,
    },
    Heartbeat,
    HeartbeatAck {
        expires_at: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_addr: Option<String>,
    },
    TimeSyncPing {
        seq: u32,
        client_tx_ms: u64,
    },
    TimeSyncPong {
        seq: u32,
        client_tx_ms: u64,
        relay_rx_ms: u64,
        relay_tx_ms: u64,
        #[serde(default)]
        observed_ttl: u8,
    },
    QuicObserved {
        address: SocketAddr,
    },
    DebugUpload {
        events: Vec<DebugEvent>,
    },
    DebugCollect,
    DebugExport {
        request: u64,
        cursor: u64,
    },
    DebugPage {
        request: u64,
        events: Vec<serde_json::Value>,
        next: Option<u64>,
    },
    Error {
        message: String,
    },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RelayStatusSnapshot {
    pub url: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub healthy: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerSnapshot {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub device_type: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub version: String,
    pub ip: String,
    #[serde(default)]
    pub ipv6: Option<String>,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub tap_mode: bool,
    #[serde(default)]
    pub exit_node: bool,
    #[serde(default)]
    pub using_as_exit: bool,
    pub connected: bool,
    pub transport: Option<String>,
    pub endpoint: Option<String>,
    pub rtt_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: Option<f64>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bps: f64,
    #[serde(default)]
    pub rx_bps: f64,
    pub paths: Vec<PathSnapshot>,
    #[serde(default)]
    pub discovery_complete: bool,
    #[serde(default)]
    pub discovery_probes_sent: u64,
    #[serde(default)]
    pub keepalives_sent: u64,
    #[serde(default)]
    pub connection_detail: String,
    #[serde(default)]
    pub selection_revision: u64,
    #[serde(default)]
    pub primary_changes: u64,
    #[serde(default)]
    pub negotiating: bool,
    #[serde(default)]
    pub negotiation_stage: String,
    #[serde(default)]
    pub negotiation_label: String,
    #[serde(default)]
    pub negotiation_progress: u8,
    #[serde(default)]
    pub is_owner: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DebugEvent {
    pub seq: u64,
    pub at_ms: u64,
    pub kind: String,
    pub detail: serde_json::Value,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PathSnapshot {
    pub transport: String,
    pub endpoint: String,
    #[serde(default)]
    pub local_port: u16,
    #[serde(default)]
    pub connection_id: u64,
    pub rtt_ms: Option<f64>,
    pub loss_pct: f64,
    pub active: bool,
    pub healthy: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeSnapshot {
    pub state: String,
    pub message: String,
    pub node_id: String,
    #[serde(default)]
    pub client_version: String,
    #[serde(default)]
    pub relay_version: String,
    #[serde(default)]
    pub active_relay: String,
    #[serde(default)]
    pub relays: Vec<RelayStatusSnapshot>,
    pub local_ip: Option<String>,
    #[serde(default)]
    pub local_ipv6: Option<String>,
    #[serde(default)]
    pub local_mac: Option<String>,
    #[serde(default)]
    pub dev_mode: String,
    #[serde(default)]
    pub advertise_exit_node: bool,
    #[serde(default)]
    pub active_exit_node: Option<String>,
    pub interface_name: Option<String>,
    pub network: String,
    pub peers: Vec<PeerSnapshot>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_bps: f64,
    pub rx_bps: f64,
    pub uptime_seconds: u64,
    pub reconnects: u32,
    pub mtu: u16,
    pub encrypted: bool,
    pub tun_active: bool,
    pub direct_peers: usize,
    pub relay_peers: usize,
    pub dropped_packets: u64,
    pub key_rotations: u64,
    pub nat: String,
    #[serde(default)]
    pub nat_label: String,
    #[serde(default)]
    pub nat_detail: String,
    #[serde(default)]
    pub nat_filtering: String,
    pub lease_expires_at: Option<u64>,
    #[serde(default)]
    pub discovery_diagnostic: String,
    #[serde(default)]
    pub public_udp_candidates: usize,
    #[serde(default)]
    pub turbo_mode: bool,
    #[serde(default)]
    pub room_owner: Option<String>,
    #[serde(default)]
    pub is_room_owner: bool,
}
impl Default for NodeSnapshot {
    fn default() -> Self {
        Self {
            state: "disconnected".into(),
            message: "尚未连接网络".into(),
            node_id: String::new(),
            client_version: env!("CARGO_PKG_VERSION").into(),
            relay_version: String::new(),
            active_relay: String::new(),
            relays: vec![],
            local_ip: None,
            local_ipv6: None,
            local_mac: None,
            dev_mode: "tun".into(),
            advertise_exit_node: false,
            active_exit_node: None,
            interface_name: None,
            network: String::new(),
            peers: vec![],
            tx_bytes: 0,
            rx_bytes: 0,
            tx_bps: 0.0,
            rx_bps: 0.0,
            uptime_seconds: 0,
            reconnects: 0,
            mtu: crate::MTU,
            encrypted: false,
            tun_active: false,
            direct_peers: 0,
            relay_peers: 0,
            dropped_packets: 0,
            key_rotations: 0,
            nat: "unknown".into(),
            nat_label: String::new(),
            nat_detail: String::new(),
            nat_filtering: String::new(),
            lease_expires_at: None,
            discovery_diagnostic: String::new(),
            public_udp_candidates: 0,
            turbo_mode: false,
            room_owner: None,
            is_room_owner: false,
        }
    }
}
