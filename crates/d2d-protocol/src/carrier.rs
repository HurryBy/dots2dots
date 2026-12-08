//! Bounded WebSocket carrier batches. Each contained frame keeps its own AEAD
//! tag and replay counter; batching never changes the end-to-end protocol.
use crate::{
    MAX_FRAME,
    frame::{HEADER_LEN, Header},
};
use anyhow::{Result, ensure};
use std::ops::Range;

pub const MAGIC: [u8; 4] = *b"-2B\x01";
pub const MAX_PACKETS: usize = 32;
pub const MAX_BYTES: usize = 4 + MAX_PACKETS * (2 + MAX_FRAME);

/// One packet uses the original raw frame. Multiple packets use a magic prefix
/// and repeated big-endian u16 lengths. There are no nested carrier batches.
pub fn encode<T: AsRef<[u8]>>(packets: &[T]) -> Result<Vec<u8>> {
    ensure!(
        !packets.is_empty() && packets.len() <= MAX_PACKETS,
        "invalid carrier packet count"
    );
    for packet in packets {
        Header::parse(packet.as_ref())?;
    }
    if packets.len() == 1 {
        return Ok(packets[0].as_ref().to_vec());
    }
    let size = 4 + packets
        .iter()
        .map(|packet| packet.as_ref().len() + 2)
        .sum::<usize>();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&MAGIC);
    for packet in packets {
        let packet = packet.as_ref();
        out.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        out.extend_from_slice(packet);
    }
    Ok(out)
}

/// Validate the entire carrier before returning zero-copy slice ranges.
pub fn decode(bytes: &[u8]) -> Result<Vec<Range<usize>>> {
    ensure!(bytes.len() <= MAX_BYTES, "carrier too large");
    if !bytes.starts_with(&MAGIC) {
        Header::parse(bytes)?;
        return Ok(vec![0..bytes.len()]);
    }
    let mut packets = Vec::new();
    let mut cursor = 4;
    while cursor < bytes.len() {
        ensure!(
            packets.len() < MAX_PACKETS && cursor + 2 <= bytes.len(),
            "invalid carrier length or count"
        );
        let size = u16::from_be_bytes([bytes[cursor], bytes[cursor + 1]]) as usize;
        cursor += 2;
        ensure!(
            (HEADER_LEN..=MAX_FRAME).contains(&size) && size <= bytes.len() - cursor,
            "truncated carrier frame"
        );
        let end = cursor + size;
        Header::parse(&bytes[cursor..end])?;
        packets.push(cursor..end);
        cursor = end;
    }
    ensure!(!packets.is_empty(), "empty carrier");
    Ok(packets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{NodeId, TRANSPORT};
    fn packet(counter: u64) -> Vec<u8> {
        let mut out = Vec::new();
        Header {
            kind: TRANSPORT,
            source: NodeId([1; 16]),
            destination: NodeId([2; 16]),
            session: 1,
            counter,
        }
        .encode(&mut out);
        out.extend_from_slice(&[7; 32]);
        out
    }
    #[test]
    fn preserves_all_frames_and_single_packet_wire_compatibility() {
        let packets: Vec<_> = (0..32).map(packet).collect();
        let encoded = encode(&packets).unwrap();
        let ranges = decode(&encoded).unwrap();
        assert_eq!(ranges.len(), 32);
        for (index, range) in ranges.into_iter().enumerate() {
            assert_eq!(&encoded[range], &packets[index]);
        }
        assert_eq!(encode(&packets[..1]).unwrap(), packets[0]);
    }
    #[test]
    fn rejects_truncation_nesting_and_packet_count_overflow() {
        let packets = vec![packet(1), packet(2)];
        let encoded = encode(&packets).unwrap();
        assert!(decode(&encoded[..encoded.len() - 1]).is_err());
        assert!(decode(&MAGIC).is_err());
        assert!(encode(&vec![packet(0); 33]).is_err());
        let mut nested = MAGIC.to_vec();
        nested.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
        nested.extend_from_slice(&encoded);
        assert!(decode(&nested).is_err());
        let mut too_many = encode(&vec![packet(0); 32]).unwrap();
        too_many.extend_from_slice(&(packets[0].len() as u16).to_be_bytes());
        too_many.extend_from_slice(&packets[0]);
        assert!(decode(&too_many).is_err());
    }
}
