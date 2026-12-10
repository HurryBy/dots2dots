//! D2D/2 relay-anchored monotonic clock synchronization messages.
//! Supports both JSON control-plane framing and compact UDP binary framing.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

/// 4-byte wire magic for Native UDP TimeSync datagrams (bit 0x40 clear so QUIC can share the port).
pub const UDP_MAGIC: [u8; 4] = *b"-2TS";
pub const KIND_PING: u8 = 1;
pub const KIND_PONG: u8 = 2;
pub const PING_WIRE_LEN: usize = 17;
pub const PONG_WIRE_LEN: usize = 34;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeSyncPing {
    pub seq: u32,
    pub client_tx_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeSyncPong {
    pub seq: u32,
    pub client_tx_ms: u64,
    pub relay_rx_ms: u64,
    pub relay_tx_ms: u64,
    /// IP TTL observed by the relay when receiving the client's packet (0 if unavailable).
    #[serde(default)]
    pub observed_ttl: u8,
}

impl TimeSyncPing {
    pub fn encode_udp(self) -> [u8; PING_WIRE_LEN] {
        let mut out = [0u8; PING_WIRE_LEN];
        out[0..4].copy_from_slice(&UDP_MAGIC);
        out[4] = KIND_PING;
        out[5..9].copy_from_slice(&self.seq.to_be_bytes());
        out[9..17].copy_from_slice(&self.client_tx_ms.to_be_bytes());
        out
    }

    pub fn decode_udp(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == PING_WIRE_LEN && bytes[0..4] == UDP_MAGIC && bytes[4] == KIND_PING,
            "invalid UDP TimeSyncPing"
        );
        Ok(Self {
            seq: u32::from_be_bytes(bytes[5..9].try_into()?),
            client_tx_ms: u64::from_be_bytes(bytes[9..17].try_into()?),
        })
    }
}

impl TimeSyncPong {
    pub fn encode_udp(self) -> [u8; PONG_WIRE_LEN] {
        let mut out = [0u8; PONG_WIRE_LEN];
        out[0..4].copy_from_slice(&UDP_MAGIC);
        out[4] = KIND_PONG;
        out[5..9].copy_from_slice(&self.seq.to_be_bytes());
        out[9..17].copy_from_slice(&self.client_tx_ms.to_be_bytes());
        out[17..25].copy_from_slice(&self.relay_rx_ms.to_be_bytes());
        out[25..33].copy_from_slice(&self.relay_tx_ms.to_be_bytes());
        out[33] = self.observed_ttl;
        out
    }

    pub fn decode_udp(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == PONG_WIRE_LEN && bytes[0..4] == UDP_MAGIC && bytes[4] == KIND_PONG,
            "invalid UDP TimeSyncPong"
        );
        Ok(Self {
            seq: u32::from_be_bytes(bytes[5..9].try_into()?),
            client_tx_ms: u64::from_be_bytes(bytes[9..17].try_into()?),
            relay_rx_ms: u64::from_be_bytes(bytes[17..25].try_into()?),
            relay_tx_ms: u64::from_be_bytes(bytes[25..33].try_into()?),
            observed_ttl: bytes[33],
        })
    }
}

/// Estimates path hop count from the IP TTL observed by a remote receiver
/// assuming standard OS initial TTLs (64 for Linux/Android/macOS, 128 for Windows, 255 for network gear).
pub fn estimated_hops_from_ttl(observed_ttl: u8) -> Option<u8> {
    if observed_ttl == 0 {
        return None;
    }
    let initial = if observed_ttl <= 64 {
        64u8
    } else if observed_ttl <= 128 {
        128u8
    } else {
        255u8
    };
    Some(initial.saturating_sub(observed_ttl))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_timesync_roundtrip_and_bounds() {
        let ping = TimeSyncPing {
            seq: 42,
            client_tx_ms: 1_700_000_123_456,
        };
        let wire = ping.encode_udp();
        assert_eq!(TimeSyncPing::decode_udp(&wire).unwrap(), ping);
        assert!(TimeSyncPing::decode_udp(&wire[..wire.len() - 1]).is_err());

        let pong = TimeSyncPong {
            seq: 42,
            client_tx_ms: 1_700_000_123_456,
            relay_rx_ms: 98_765,
            relay_tx_ms: 98_766,
            observed_ttl: 54,
        };
        let pwire = pong.encode_udp();
        assert_eq!(TimeSyncPong::decode_udp(&pwire).unwrap(), pong);
        assert!(TimeSyncPong::decode_udp(&pwire[..pwire.len() - 1]).is_err());
        assert_eq!(estimated_hops_from_ttl(54), Some(10));
        assert_eq!(estimated_hops_from_ttl(118), Some(10));
        assert_eq!(estimated_hops_from_ttl(0), None);
    }
}
