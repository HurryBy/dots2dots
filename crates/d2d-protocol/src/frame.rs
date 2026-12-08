use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fmt, net::Ipv4Addr};

// Bit 0x40 is clear so D2D and non-greased QUIC can share a UDP port.
pub const MAGIC: [u8; 4] = *b"-2D\x01";
pub const HEADER_LEN: usize = 53;
pub const HANDSHAKE_INIT: u8 = 1;
pub const HANDSHAKE_REPLY: u8 = 2;
pub const TRANSPORT: u8 = 3;
pub const IP_PACKET: u8 = 1;
pub const PING: u8 = 2;
pub const PONG: u8 = 3;
pub const APP_DATA: u8 = 4;

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub [u8; 16]);
impl NodeId {
    pub fn from_public_key(key: &[u8]) -> Self {
        Self(Sha256::digest(key)[..16].try_into().unwrap())
    }
    pub fn parse(s: &str) -> Result<Self> {
        let b = hex::decode(s)?;
        Ok(Self(
            b.try_into()
                .map_err(|_| anyhow::anyhow!("invalid node ID"))?,
        ))
    }
}
impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}
impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl Serialize for NodeId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}
impl<'de> Deserialize<'de> for NodeId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub kind: u8,
    pub source: NodeId,
    pub destination: NodeId,
    pub session: u64,
    pub counter: u64,
}
impl Header {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&MAGIC);
        out.push(self.kind);
        out.extend_from_slice(&self.source.0);
        out.extend_from_slice(&self.destination.0);
        out.extend_from_slice(&self.session.to_be_bytes());
        out.extend_from_slice(&self.counter.to_be_bytes());
    }
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < HEADER_LEN || data.len() > crate::MAX_FRAME || data[..4] != MAGIC {
            bail!("invalid D2D frame");
        }
        if !(HANDSHAKE_INIT..=TRANSPORT).contains(&data[4]) {
            bail!("unknown frame type");
        }
        Ok(Self {
            kind: data[4],
            source: NodeId(data[5..21].try_into().unwrap()),
            destination: NodeId(data[21..37].try_into().unwrap()),
            session: u64::from_be_bytes(data[37..45].try_into().unwrap()),
            counter: u64::from_be_bytes(data[45..53].try_into().unwrap()),
        })
    }
}

/// Returns source/destination only for well-formed IPv4 packets within the tunnel MTU.
pub fn inspect_ipv4(packet: &[u8]) -> Result<(Ipv4Addr, Ipv4Addr)> {
    if packet.len() < 20 || packet.len() > crate::MTU as usize || packet[0] >> 4 != 4 {
        bail!("invalid IPv4 packet");
    }
    let ihl = (packet[0] & 15) as usize * 4;
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if ihl < 20 || ihl > packet.len() || total != packet.len() {
        bail!("invalid IPv4 length");
    }
    Ok((
        Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    proptest! { #[test] fn arbitrary_input_never_panics(b in proptest::collection::vec(any::<u8>(), 0..4096)) { let _ = Header::parse(&b); let _ = inspect_ipv4(&b); } }
}
