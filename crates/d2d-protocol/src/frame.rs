use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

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
pub const ETHERNET_FRAME: u8 = 14;

/// The authenticated probe body is exactly one tag followed by a 64-bit nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    Ping(u64),
    Pong(u64),
}

impl Probe {
    pub fn encode(self) -> [u8; 9] {
        let (tag, nonce) = match self {
            Self::Ping(n) => (PING, n),
            Self::Pong(n) => (PONG, n),
        };
        let mut out = [0; 9];
        out[0] = tag;
        out[1..].copy_from_slice(&nonce.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let [tag, nonce @ ..] = bytes else {
            bail!("empty probe")
        };
        let n = u64::from_be_bytes(nonce.try_into()?);
        match *tag {
            PING => Ok(Self::Ping(n)),
            PONG => Ok(Self::Pong(n)),
            _ => bail!("invalid probe type"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpPacketInfo {
    V4 { src: Ipv4Addr, dst: Ipv4Addr },
    V6 { src: Ipv6Addr, dst: Ipv6Addr },
}

impl IpPacketInfo {
    pub fn src(&self) -> IpAddr {
        match *self {
            Self::V4 { src, .. } => IpAddr::V4(src),
            Self::V6 { src, .. } => IpAddr::V6(src),
        }
    }
    pub fn dst(&self) -> IpAddr {
        match *self {
            Self::V4 { dst, .. } => IpAddr::V4(dst),
            Self::V6 { dst, .. } => IpAddr::V6(dst),
        }
    }
}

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
    /// Deterministic locally-administered unicast MAC address (`02:d2:...`).
    pub fn virtual_mac(&self) -> [u8; 6] {
        [0x02, 0xd2, self.0[0], self.0[1], self.0[2], self.0[3]]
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

pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_mac(raw: &str) -> Result<[u8; 6]> {
    let mut out = [0u8; 6];
    let parts: Vec<&str> = raw.split([':', '-']).collect();
    if parts.len() != 6 {
        bail!("invalid MAC address");
    }
    for (idx, part) in parts.into_iter().enumerate() {
        if part.len() != 2 {
            bail!("invalid MAC octet");
        }
        out[idx] = u8::from_str_radix(part, 16)?;
    }
    Ok(out)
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

/// Returns source/destination only for well-formed IPv4 packets within the tunnel/L2 MTU.
pub fn inspect_ipv4(packet: &[u8]) -> Result<(Ipv4Addr, Ipv4Addr)> {
    if packet.len() < 20 || packet.len() > 1500 || packet[0] >> 4 != 4 {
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

/// Returns source/destination only for well-formed IPv6 packets within the tunnel/L2 MTU.
pub fn inspect_ipv6(packet: &[u8]) -> Result<(Ipv6Addr, Ipv6Addr)> {
    if packet.len() < 40 || packet.len() > 1500 || packet[0] >> 4 != 6 {
        bail!("invalid IPv6 packet");
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if 40 + payload_len != packet.len() {
        bail!("invalid IPv6 length");
    }
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
    Ok((src, dst))
}

/// Inspects either an IPv4 or IPv6 L3 packet.
pub fn inspect_ip(packet: &[u8]) -> Result<IpPacketInfo> {
    if packet.is_empty() {
        bail!("empty IP packet");
    }
    match packet[0] >> 4 {
        4 => {
            let (src, dst) = inspect_ipv4(packet)?;
            Ok(IpPacketInfo::V4 { src, dst })
        }
        6 => {
            let (src, dst) = inspect_ipv6(packet)?;
            Ok(IpPacketInfo::V6 { src, dst })
        }
        _ => bail!("unsupported IP version"),
    }
}

/// Inspects an IEEE 802.3 Ethernet II frame `(dst_mac, src_mac, ethertype, payload)`.
pub fn inspect_ethernet(frame: &[u8]) -> Result<([u8; 6], [u8; 6], u16, &[u8])> {
    if frame.len() < 14 || frame.len() > crate::ETHERNET_MTU {
        bail!("invalid Ethernet frame length");
    }
    let dst: [u8; 6] = frame[0..6].try_into().unwrap();
    let src: [u8; 6] = frame[6..12].try_into().unwrap();
    if src[0] & 0x01 != 0 || src == [0; 6] {
        bail!("invalid source MAC address");
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    Ok((dst, src, ethertype, &frame[14..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn arbitrary_input_never_panics(b in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let _ = Header::parse(&b);
            let _ = inspect_ipv4(&b);
            let _ = inspect_ipv6(&b);
            let _ = inspect_ip(&b);
            let _ = inspect_ethernet(&b);
        }
    }
    #[test]
    fn parses_valid_ipv6_and_ethernet() {
        let mut v6 = vec![0x60, 0, 0, 0, 0, 4, 58, 64];
        v6.extend_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 2).octets());
        v6.extend_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 3).octets());
        v6.extend_from_slice(&[128, 0, 0, 0]);
        let info = inspect_ip(&v6).unwrap();
        assert_eq!(
            info,
            IpPacketInfo::V6 {
                src: Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 2),
                dst: Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 3),
            }
        );
        let mac = NodeId([0xaa; 16]).virtual_mac();
        assert_eq!(parse_mac(&format_mac(mac)).unwrap(), mac);
    }
}
