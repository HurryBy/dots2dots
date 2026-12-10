//! RFC 8489 Binding transactions, TCP STUN framing and the legacy D2D private envelope.
use anyhow::{Context, Result, bail, ensure};
use rand::RngCore;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
pub const COOKIE: u32 = 0x2112A442;
pub const BINDING_INDICATION: u16 = 0x0011;
pub const ATTR_DATA: u16 = 0x0013;
pub fn binding_request() -> ([u8; 12], Vec<u8>) {
    let mut id = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut id);
    let mut out = vec![0, 1, 0, 0];
    out.extend_from_slice(&COOKIE.to_be_bytes());
    out.extend_from_slice(&id);
    (id, out)
}
pub fn change_request(change_ip: bool, change_port: bool) -> ([u8; 12], Vec<u8>) {
    let (id, mut out) = binding_request();
    out[3] = 8;
    out.extend_from_slice(&[0, 3, 0, 4]);
    out.extend_from_slice(
        &((if change_ip { 4u32 } else { 0 }) | if change_port { 2 } else { 0 }).to_be_bytes(),
    );
    (id, out)
}

fn body(bytes: &[u8], message_type: u16) -> Option<&[u8]> {
    let header = bytes.get(..20)?;
    let n = usize::from(u16::from_be_bytes([header[2], header[3]]));
    (header[..2] == message_type.to_be_bytes()
        && header[4..8] == COOKIE.to_be_bytes()
        && n % 4 == 0
        && n == bytes.len() - 20)
        .then_some(&bytes[20..])
}

fn take_attribute<'a>(body: &mut &'a [u8]) -> Option<(u16, &'a [u8])> {
    let header = body.get(..4)?;
    let kind = u16::from_be_bytes([header[0], header[1]]);
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let value = body.get(4..4 + len)?;
    *body = body.get(4 + ((len + 3) & !3)..)?;
    Some((kind, value))
}

/// RFC 5780 addresses are hints only; callers also verify source and transaction.
pub fn other_address(bytes: &[u8]) -> Option<SocketAddr> {
    let mut body = body(bytes, 0x0101)?;
    let mut other = None;
    while !body.is_empty() {
        let (kind, a) = take_attribute(&mut body)?;
        if kind == 0x802c && a.len() == 8 && a[1] == 1 {
            other.get_or_insert_with(|| {
                SocketAddr::new(
                    Ipv4Addr::new(a[4], a[5], a[6], a[7]).into(),
                    u16::from_be_bytes([a[2], a[3]]),
                )
            });
        }
    }
    other
}
pub fn transaction(bytes: &[u8]) -> Option<[u8; 12]> {
    if bytes.len() >= 20 && bytes[0] & 0xc0 == 0 && bytes[4..8] == COOKIE.to_be_bytes() {
        Some(bytes[8..20].try_into().unwrap())
    } else {
        None
    }
}

/// Parses a standard 20-byte RFC 5389 STUN Binding Request (`0x0001`), returning its 96-bit transaction ID.
pub fn parse_binding_request(bytes: &[u8]) -> Option<[u8; 12]> {
    if bytes.len() < 20 || bytes[..2] != [0, 1] || bytes[4..8] != COOKIE.to_be_bytes() {
        return None;
    }
    let attr_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if attr_len % 4 != 0 || 20 + attr_len != bytes.len() {
        return None;
    }
    Some(bytes[8..20].try_into().unwrap())
}

/// Builds a compact RFC 5389 STUN Binding Success Response (`0x0101`) with `XOR-MAPPED-ADDRESS` (`0x0020`).
pub fn binding_response(id: &[u8; 12], mapped: SocketAddr) -> Vec<u8> {
    match mapped {
        SocketAddr::V4(v4) => {
            let mut out = Vec::with_capacity(32);
            out.extend_from_slice(&[0x01, 0x01, 0x00, 12]);
            out.extend_from_slice(&COOKIE.to_be_bytes());
            out.extend_from_slice(id);
            out.extend_from_slice(&[0x00, 0x20, 0x00, 8, 0x00, 0x01]);
            out.extend_from_slice(&(v4.port() ^ 0x2112).to_be_bytes());
            out.extend_from_slice(&(u32::from(*v4.ip()) ^ COOKIE).to_be_bytes());
            out
        }
        SocketAddr::V6(v6) => {
            let mut out = Vec::with_capacity(44);
            out.extend_from_slice(&[0x01, 0x01, 0x00, 24]);
            out.extend_from_slice(&COOKIE.to_be_bytes());
            out.extend_from_slice(id);
            out.extend_from_slice(&[0x00, 0x20, 0x00, 20, 0x00, 0x02]);
            out.extend_from_slice(&(v6.port() ^ 0x2112).to_be_bytes());
            let cookie_bytes = COOKIE.to_be_bytes();
            let octets = v6.ip().octets();
            for i in 0..16 {
                let mask = if i < 4 { cookie_bytes[i] } else { id[i - 4] };
                out.push(octets[i] ^ mask);
            }
            out
        }
    }
}
pub fn parse_response(bytes: &[u8], expected: &[u8; 12]) -> Result<SocketAddr> {
    ensure!(
        bytes.len() >= 20 && bytes[..2] == [1, 1] && transaction(bytes).as_ref() == Some(expected),
        "unmatched STUN response"
    );
    let mut body = body(bytes, 0x0101).context("invalid STUN length")?;
    let mut mapped = None;
    let mut xor_mapped = None;
    while !body.is_empty() {
        let (kind, a) = take_attribute(&mut body).context("truncated STUN attribute")?;
        if kind == 0x20 || kind == 1 {
            let len = a.len();
            ensure!(len == 8 || len == 20, "invalid mapped address");
            let port =
                u16::from_be_bytes(a[2..4].try_into()?) ^ if kind == 0x20 { 0x2112 } else { 0 };
            let ip = match (a[1], len) {
                (1, 8) => {
                    let v = u32::from_be_bytes(a[4..8].try_into()?)
                        ^ if kind == 0x20 { COOKIE } else { 0 };
                    IpAddr::V4(Ipv4Addr::from(v))
                }
                (2, 20) => {
                    let mask = [COOKIE.to_be_bytes().as_slice(), expected].concat();
                    let mut v = [0u8; 16];
                    for i in 0..16 {
                        v[i] = a[4 + i] ^ if kind == 0x20 { mask[i] } else { 0 };
                    }
                    IpAddr::V6(Ipv6Addr::from(v))
                }
                _ => bail!("unknown STUN address family"),
            };
            ensure!(
                port > 0 && !ip.is_unspecified() && !ip.is_multicast(),
                "invalid STUN address"
            );
            let ep = SocketAddr::new(ip, port);
            if kind == 0x20 {
                xor_mapped.get_or_insert(ep);
            } else {
                mapped.get_or_insert(ep);
            }
        }
    }
    xor_mapped.or(mapped).context("missing mapped address")
}

/// Incremental parser for STUN Binding Success responses over a TCP stream.
/// Returns `Ok(None)` when more bytes are needed, `Ok(Some((addr, consumed)))` on complete frame.
pub fn parse_tcp_response(
    bytes: &[u8],
    expected: &[u8; 12],
) -> Result<Option<(SocketAddr, usize)>> {
    if bytes.len() < 20 {
        return Ok(None);
    }
    let length = u16::from_be_bytes(bytes[2..4].try_into()?) as usize;
    ensure!(length % 4 == 0 && length <= 1024, "invalid TCP STUN length");
    let total = 20 + length;
    if bytes.len() < total {
        return Ok(None);
    }
    let mapped = parse_response(&bytes[..total], expected)?;
    Ok(Some((mapped, total)))
}

/// Legacy private D2D envelope using a STUN header and a DATA attribute.
pub fn wrap_indication(payload: &[u8]) -> Vec<u8> {
    let padded_attr = (payload.len() + 3) & !3;
    let body_len = 4 + padded_attr;
    let mut id = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut id);
    let mut out = Vec::with_capacity(20 + body_len);
    out.extend_from_slice(&BINDING_INDICATION.to_be_bytes());
    out.extend_from_slice(&(body_len as u16).to_be_bytes());
    out.extend_from_slice(&COOKIE.to_be_bytes());
    out.extend_from_slice(&id);
    out.extend_from_slice(&ATTR_DATA.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out.resize(20 + body_len, 0);
    out
}

/// Extracts the inner `DATA` (`0x0013`) payload from a STUN Binding Indication (`0x0011`).
pub fn unwrap_indication(bytes: &[u8]) -> Option<&[u8]> {
    let mut body = body(bytes, BINDING_INDICATION)?;
    let mut payload = None;
    while !body.is_empty() {
        let (kind, data) = take_attribute(&mut body)?;
        if kind == ATTR_DATA {
            payload.get_or_insert(data);
        }
    }
    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decodes_rfc_mapping_and_rejects_wrong_transaction() {
        let (id, mut p) = binding_request();
        p[0] = 1;
        p[1] = 1;
        p[3] = 12;
        p.extend_from_slice(&[0, 0x20, 0, 8, 0, 1]);
        p.extend_from_slice(&(54321u16 ^ 0x2112).to_be_bytes());
        p.extend_from_slice(&(u32::from(Ipv4Addr::new(203, 0, 113, 9)) ^ COOKIE).to_be_bytes());
        assert_eq!(
            parse_response(&p, &id).unwrap(),
            "203.0.113.9:54321".parse().unwrap()
        );
        assert!(parse_response(&p, &[0; 12]).is_err());
        p.pop();
        assert!(parse_response(&p, &id).is_err());
    }
    #[test]
    fn accepts_legacy_mapped_and_prefers_xor_when_both_exist() {
        let (id, mut p) = binding_request();
        p[0] = 1;
        p[3] = 12;
        p.extend_from_slice(&[0, 1, 0, 8, 0, 1]);
        p.extend_from_slice(&40000u16.to_be_bytes());
        p.extend_from_slice(&[203, 0, 113, 1]);
        assert_eq!(
            parse_response(&p, &id).unwrap(),
            "203.0.113.1:40000".parse().unwrap()
        );
        p[3] = 24;
        p.extend_from_slice(&[0, 0x20, 0, 8, 0, 1]);
        p.extend_from_slice(&(41000u16 ^ 0x2112).to_be_bytes());
        p.extend_from_slice(&(u32::from(Ipv4Addr::new(203, 0, 113, 2)) ^ COOKIE).to_be_bytes());
        assert_eq!(
            parse_response(&p, &id).unwrap(),
            "203.0.113.2:41000".parse().unwrap()
        );
    }
    #[test]
    fn behavior_request_and_other_address_are_bounded() {
        let (id, request) = change_request(true, true);
        assert_eq!(transaction(&request), Some(id));
        assert_eq!(&request[20..], &[0, 3, 0, 4, 0, 0, 0, 6]);
        let mut response = binding_response(&id, "203.0.113.1:40000".parse().unwrap());
        response[2..4].copy_from_slice(&24u16.to_be_bytes());
        response.extend_from_slice(&[0x80, 0x2c, 0, 8, 0, 1, 0x0d, 0x96, 203, 0, 113, 9]);
        assert_eq!(
            other_address(&response),
            Some("203.0.113.9:3478".parse().unwrap())
        );
        response.pop();
        assert!(other_address(&response).is_none());
    }
    #[test]
    fn complete_attribute_boundaries_are_required_after_a_valid_first_attribute() {
        let id = [7; 12];
        let mut response = binding_response(&id, "203.0.113.7:40000".parse().unwrap());
        response.extend_from_slice(&[0x80, 0x2c, 0, 8]);
        response[2..4].copy_from_slice(&16u16.to_be_bytes());
        assert!(parse_response(&response, &id).is_err());
        assert!(other_address(&response).is_none());
        let mut private = wrap_indication(b"valid");
        private.extend_from_slice(&[0, 1, 0, 10]);
        let length = (private.len() - 20) as u16;
        private[2..4].copy_from_slice(&length.to_be_bytes());
        assert!(unwrap_indication(&private).is_none());
    }
    #[test]
    fn stun_indication_roundtrips_and_keeps_quic_bit_clear() {
        let frame = b"-2D\x01\x03encrypted-payload-test";
        let wrapped = wrap_indication(frame);
        assert_eq!(wrapped[0] & 0x40, 0);
        assert_eq!(unwrap_indication(&wrapped), Some(frame.as_slice()));
    }
    #[test]
    fn relay_stun_binding_request_and_response_roundtrip_v4_and_v6() {
        let (id, req) = binding_request();
        assert_eq!(parse_binding_request(&req), Some(id));
        assert!(parse_binding_request(&req[..19]).is_none());
        assert!(parse_binding_request(&wrap_indication(b"test")).is_none());

        let v4: SocketAddr = "203.0.113.42:51820".parse().unwrap();
        let resp_v4 = binding_response(&id, v4);
        assert!(parse_binding_request(&resp_v4).is_none());
        assert_eq!(parse_response(&resp_v4, &id).unwrap(), v4);
        assert_eq!(
            parse_tcp_response(&resp_v4, &id).unwrap(),
            Some((v4, resp_v4.len()))
        );

        let v6: SocketAddr = "[2001:db8:abcd::42]:51821".parse().unwrap();
        let resp_v6 = binding_response(&id, v6);
        assert_eq!(parse_response(&resp_v6, &id).unwrap(), v6);
        assert_eq!(
            parse_tcp_response(&resp_v6, &id).unwrap(),
            Some((v6, resp_v6.len()))
        );
    }
}
