//! D2D/1 negotiated UDP candidate-pair checks. This control record travels
//! inside a Noise transport frame. All multibyte integers are big endian.
use anyhow::{Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, SocketAddrV4};

pub const MESSAGE: u8 = 15;
pub const SIZE: usize = 36;
pub const ATTEMPTS: u8 = 3;
/// Optional additional trial for two exact directional port sequences.
pub const SEQUENCE_ATTEMPT: u8 = ATTEMPTS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Phase {
    Offer = 1,
    Ready,
    Go,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Check {
    pub phase: Phase,
    pub attempt: u8,
    pub sender_generation: u64,
    pub receiver_generation: u64,
    pub transaction: u64,
    pub endpoint: SocketAddrV4,
    pub delay_ms: u16,
}

impl Check {
    /// Both parties derive probe nonces from the original Offer. The Noise
    /// frame authenticates the peer, the nonce associates its source with this
    /// check even when the NAT maps it differently for STUN and for the peer.
    pub fn probe_nonce(self, from_coordinator: bool, sequence: u8) -> u64 {
        let mut h = Sha256::new();
        h.update(b"D2D/1 paired UDP ping\0");
        h.update(self.encode());
        h.update([u8::from(from_coordinator), sequence]);
        u64::from_be_bytes(h.finalize()[..8].try_into().unwrap())
    }
    pub fn encode(self) -> [u8; SIZE] {
        let mut out = [0; SIZE];
        out[..4].copy_from_slice(&[MESSAGE, 1, self.phase as u8, self.attempt]);
        out[4..12].copy_from_slice(&self.sender_generation.to_be_bytes());
        out[12..20].copy_from_slice(&self.receiver_generation.to_be_bytes());
        out[20..28].copy_from_slice(&self.transaction.to_be_bytes());
        out[28..32].copy_from_slice(&self.endpoint.ip().octets());
        out[32..34].copy_from_slice(&self.endpoint.port().to_be_bytes());
        out[34..36].copy_from_slice(&self.delay_ms.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == SIZE && bytes[..2] == [MESSAGE, 1],
            "invalid paired-check record"
        );
        let phase = match bytes[2] {
            1 => Phase::Offer,
            2 => Phase::Ready,
            3 => Phase::Go,
            _ => bail!("unknown paired-check phase"),
        };
        let attempt = bytes[3];
        let port = u16::from_be_bytes(bytes[32..34].try_into()?);
        let delay_ms = u16::from_be_bytes(bytes[34..36].try_into()?);
        ensure!(
            attempt <= SEQUENCE_ATTEMPT && port >= 1024,
            "invalid paired-check slot or port"
        );
        ensure!(
            match phase {
                Phase::Go => (20..=500).contains(&delay_ms),
                _ => delay_ms == 0,
            },
            "invalid paired-check delay"
        );
        Ok(Self {
            phase,
            attempt,
            sender_generation: u64::from_be_bytes(bytes[4..12].try_into()?),
            receiver_generation: u64::from_be_bytes(bytes[12..20].try_into()?),
            transaction: u64::from_be_bytes(bytes[20..28].try_into()?),
            endpoint: SocketAddrV4::new(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[28..32])?), port),
            delay_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interoperable_wire_vector_and_strict_record_boundaries() {
        let bytes =
            hex::decode("0f010302010203040506070811121314151617182122232425262728cb007107c3500064")
                .unwrap();
        let check = Check {
            phase: Phase::Go,
            attempt: 2,
            sender_generation: 0x0102030405060708,
            receiver_generation: 0x1112131415161718,
            transaction: 0x2122232425262728,
            endpoint: "203.0.113.7:50000".parse().unwrap(),
            delay_ms: 100,
        };
        assert_eq!(Check::decode(&bytes).unwrap(), check);
        assert_eq!(check.encode().as_slice(), bytes);
        for len in 0..SIZE {
            assert!(Check::decode(&bytes[..len]).is_err());
        }
        assert!(Check::decode(&[bytes.as_slice(), &[0]].concat()).is_err());
        for (index, value) in [(0, 0), (1, 2), (2, 0), (3, 4), (32, 0), (34, 255), (2, 2)] {
            let mut invalid = bytes.clone();
            invalid[index] = value;
            assert!(Check::decode(&invalid).is_err());
        }
    }
}
