//! Pure-Rust automatic gateway port mapping: RFC 6887 PCP v2, RFC 6886 NAT-PMP,
//! and UPnP IGD v1/v2 (`WANIPConnection:2`, `WANIPConnection:1`, `WANPPPConnection:1`).
//! Preserves inner-router leases even under Double NAT ("inner-shell peeling")
//! while reporting `double_nat` accurately to the NAT profiler.
use crate::{discovery, net_env, transport::NetworkEvent};
use rand::RngCore;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;

const LEASE_SECS: u32 = 300;
const RENEW_INTERVAL: Duration = Duration::from_secs(220);
const PCP_PORT: u16 = 5351;
const SSDP_ADDR: SocketAddr =
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900));

#[derive(Clone, Debug)]
enum Backend {
    Pcp {
        gateway: SocketAddr,
        local_ip: IpAddr,
        nonce_udp: [u8; 12],
        nonce_tcp: [u8; 12],
    },
    NatPmp {
        gateway: SocketAddr,
    },
    Upnp {
        control_url: String,
        service_type: String,
        local_ip: Ipv4Addr,
        ext_udp: Option<u16>,
        ext_tcp: Option<u16>,
    },
}

#[derive(Clone, Debug)]
struct ActiveLease {
    backend: Backend,
    backend_name: &'static str,
    wan_ip: IpAddr,
    udp_ext: Option<u16>,
    tcp_ext: Option<u16>,
}

/// Encodes a 60-byte RFC 6887 PCP v2 `MAP` request (`opcode = 1`).
pub fn encode_pcp_map(
    client_ip: IpAddr,
    nonce: &[u8; 12],
    protocol: u8,
    internal_port: u16,
    suggested_ext_port: u16,
    lifetime_secs: u32,
) -> [u8; 60] {
    let mut buf = [0u8; 60];
    buf[0] = 2; // PCP v2
    buf[1] = 1; // MAP opcode
    buf[4..8].copy_from_slice(&lifetime_secs.to_be_bytes());
    let client_v6 = match client_ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    buf[8..24].copy_from_slice(&client_v6.octets());
    buf[24..36].copy_from_slice(nonce);
    buf[36] = protocol;
    buf[40..42].copy_from_slice(&internal_port.to_be_bytes());
    buf[42..44].copy_from_slice(&suggested_ext_port.to_be_bytes());
    // Suggested external IP: IPv4-mapped 0.0.0.0 when IPv4, :: when IPv6
    if client_ip.is_ipv4() {
        buf[54] = 0xff;
        buf[55] = 0xff;
    }
    buf
}

/// Decodes a 60-byte RFC 6887 PCP v2 `MAP` response (`opcode = 0x81`, `result = 0`).
pub fn decode_pcp_map_response(
    pkt: &[u8],
    expected_nonce: &[u8; 12],
    expected_proto: u8,
    expected_internal_port: u16,
) -> Option<(IpAddr, u16)> {
    if pkt.len() < 60 || pkt[0] != 2 || pkt[1] != 0x81 || pkt[3] != 0 {
        return None;
    }
    if &pkt[24..36] != expected_nonce || pkt[36] != expected_proto {
        return None;
    }
    let int_port = u16::from_be_bytes([pkt[40], pkt[41]]);
    if int_port != expected_internal_port {
        return None;
    }
    let ext_port = u16::from_be_bytes([pkt[42], pkt[43]]);
    let raw_v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[44..60]).ok()?);
    let ext_ip = match raw_v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(raw_v6),
    };
    if ext_ip.is_unspecified() {
        return None;
    }
    Some((ext_ip, ext_port))
}

/// Encodes a 12-byte RFC 6886 NAT-PMP mapping request (`opcode = 1` UDP, `2` TCP).
pub fn encode_natpmp_map(
    opcode: u8,
    internal_port: u16,
    suggested_ext_port: u16,
    lifetime_secs: u32,
) -> [u8; 12] {
    let mut buf = [0u8; 12];
    buf[0] = 0;
    buf[1] = opcode;
    buf[4..6].copy_from_slice(&internal_port.to_be_bytes());
    buf[6..8].copy_from_slice(&suggested_ext_port.to_be_bytes());
    buf[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
    buf
}

pub fn decode_natpmp_wan_ip(pkt: &[u8]) -> Option<Ipv4Addr> {
    if pkt.len() < 12 || pkt[0] != 0 || pkt[1] != 128 {
        return None;
    }
    if u16::from_be_bytes([pkt[2], pkt[3]]) != 0 {
        return None;
    }
    let ip = Ipv4Addr::new(pkt[8], pkt[9], pkt[10], pkt[11]);
    (!ip.is_unspecified()).then_some(ip)
}

pub fn decode_natpmp_map_response(
    pkt: &[u8],
    expected_opcode: u8,
    expected_internal_port: u16,
) -> Option<u16> {
    if pkt.len() < 16 || pkt[0] != 0 || pkt[1] != 128 + expected_opcode {
        return None;
    }
    if u16::from_be_bytes([pkt[2], pkt[3]]) != 0 {
        return None;
    }
    let int_port = u16::from_be_bytes([pkt[8], pkt[9]]);
    if int_port != expected_internal_port {
        return None;
    }
    Some(u16::from_be_bytes([pkt[10], pkt[11]]))
}

async fn try_pcp_gateway(
    gateway: Ipv4Addr,
    local_ip: Ipv4Addr,
    udp_port: u16,
    tcp_port: u16,
    nonce_udp: [u8; 12],
    nonce_tcp: [u8; 12],
) -> Option<ActiveLease> {
    let gw = SocketAddr::new(IpAddr::V4(gateway), PCP_PORT);
    let sock = net_env::bind_udp_v4_on(Some(local_ip)).ok()?;
    let mut wan_ip = None;
    let mut udp_ext = None;
    let mut tcp_ext = None;
    let mut buf = [0u8; 256];

    if udp_port > 0 {
        let req = encode_pcp_map(
            IpAddr::V4(local_ip),
            &nonce_udp,
            17,
            udp_port,
            udp_port,
            LEASE_SECS,
        );
        let _ = sock.send_to(&req, gw).await;
        if let Ok(Ok((n, from))) =
            tokio::time::timeout(Duration::from_millis(450), sock.recv_from(&mut buf)).await
        {
            if from.ip() == gw.ip() {
                if let Some((ip, port)) = decode_pcp_map_response(&buf[..n], &nonce_udp, 17, udp_port)
                {
                    wan_ip = Some(ip);
                    if port > 0 {
                        udp_ext = Some(port);
                    }
                }
            }
        }
    }
    if wan_ip.is_none() && udp_port > 0 {
        return None;
    }
    if tcp_port > 0 {
        let req = encode_pcp_map(
            IpAddr::V4(local_ip),
            &nonce_tcp,
            6,
            tcp_port,
            tcp_port,
            LEASE_SECS,
        );
        let _ = sock.send_to(&req, gw).await;
        if let Ok(Ok((n, from))) =
            tokio::time::timeout(Duration::from_millis(450), sock.recv_from(&mut buf)).await
        {
            if from.ip() == gw.ip() {
                if let Some((ip, port)) = decode_pcp_map_response(&buf[..n], &nonce_tcp, 6, tcp_port)
                {
                    wan_ip = wan_ip.or(Some(ip));
                    if port > 0 {
                        tcp_ext = Some(port);
                    }
                }
            }
        }
    }
    let wan_ip = wan_ip?;
    if udp_ext.is_none() && tcp_ext.is_none() {
        return None;
    }
    Some(ActiveLease {
        backend: Backend::Pcp {
            gateway: gw,
            local_ip: IpAddr::V4(local_ip),
            nonce_udp,
            nonce_tcp,
        },
        backend_name: "pcp",
        wan_ip,
        udp_ext,
        tcp_ext,
    })
}

async fn try_natpmp_gateway(
    gateway: Ipv4Addr,
    local_ip: Ipv4Addr,
    udp_port: u16,
    tcp_port: u16,
) -> Option<ActiveLease> {
    let gw = SocketAddr::new(IpAddr::V4(gateway), PCP_PORT);
    let sock = net_env::bind_udp_v4_on(Some(local_ip)).ok()?;
    let mut buf = [0u8; 128];

    sock.send_to(&[0u8, 0u8], gw).await.ok()?;
    let (n, from) = tokio::time::timeout(Duration::from_millis(450), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    if from.ip() != gw.ip() {
        return None;
    }
    let wan_v4 = decode_natpmp_wan_ip(&buf[..n])?;

    let mut udp_ext = None;
    let mut tcp_ext = None;
    if udp_port > 0 {
        let req = encode_natpmp_map(1, udp_port, udp_port, LEASE_SECS);
        let _ = sock.send_to(&req, gw).await;
        if let Ok(Ok((n, f))) =
            tokio::time::timeout(Duration::from_millis(450), sock.recv_from(&mut buf)).await
        {
            if f.ip() == gw.ip() {
                udp_ext = decode_natpmp_map_response(&buf[..n], 1, udp_port).filter(|&p| p > 0);
            }
        }
    }
    if tcp_port > 0 {
        let req = encode_natpmp_map(2, tcp_port, tcp_port, LEASE_SECS);
        let _ = sock.send_to(&req, gw).await;
        if let Ok(Ok((n, f))) =
            tokio::time::timeout(Duration::from_millis(450), sock.recv_from(&mut buf)).await
        {
            if f.ip() == gw.ip() {
                tcp_ext = decode_natpmp_map_response(&buf[..n], 2, tcp_port).filter(|&p| p > 0);
            }
        }
    }
    if udp_ext.is_none() && tcp_ext.is_none() {
        return None;
    }
    Some(ActiveLease {
        backend: Backend::NatPmp { gateway: gw },
        backend_name: "nat-pmp",
        wan_ip: IpAddr::V4(wan_v4),
        udp_ext,
        tcp_ext,
    })
}

fn parse_http_url_private(url: &str) -> Option<(SocketAddr, String, String)> {
    let rest = url.trim().strip_prefix("http://")?;
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (host_port, 80u16),
    };
    let ip: Ipv4Addr = host.parse().ok()?;
    // Guard against SSRF: UPnP IGD descriptions must reside on a private RFC1918 / CGNAT LAN router.
    let is_lan = ip.is_private() || matches!(ip.octets(), [100, 64..=127, _, _]);
    if !is_lan {
        return None;
    }
    Some((SocketAddr::new(IpAddr::V4(ip), port), host_port.to_string(), path))
}

async fn http_request(
    url: &str,
    method: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> Option<(u16, String)> {
    let (addr, host_header, path) = parse_http_url_private(url)?;
    let io = async {
        let mut stream = TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream.write_all(req.as_bytes()).await?;
        let mut buf = Vec::with_capacity(4096);
        let mut limited = (&mut stream).take(65536);
        limited.read_to_end(&mut buf).await?;
        Ok::<Vec<u8>, io::Error>(buf)
    };
    let raw = tokio::time::timeout(Duration::from_millis(1400), io)
        .await
        .ok()?
        .ok()?;
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text.split_once("\r\n\r\n")?;
    let status = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    Some((status, resp_body.to_string()))
}

fn xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let lower = xml.to_ascii_lowercase();
    let t_low = tag.to_ascii_lowercase();
    let open_pat = format!("<{t_low}>");
    let ns_pat = format!(":{t_low}>");
    let content_start = if let Some(idx) = lower.find(&open_pat) {
        idx + open_pat.len()
    } else if let Some(idx) = lower.find(&ns_pat) {
        idx + ns_pat.len()
    } else {
        return None;
    };
    let tail_low = &lower[content_start..];
    let close_plain = format!("</{t_low}>");
    let close_ns = format!(":{t_low}>");
    let content_len = if let Some(end) = tail_low.find(&close_plain) {
        end
    } else if let Some(ns_pos) = tail_low.find(&close_ns) {
        tail_low[..ns_pos].rfind("</")?
    } else {
        return None;
    };
    Some(xml[content_start..content_start + content_len].trim())
}

/// Extracts `(service_type, absolute_control_url)` from a UPnP root description XML.
pub fn extract_upnp_control(base_location: &str, xml: &str) -> Option<(String, String)> {
    const SERVICES: &[&str] = &[
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    let (addr, _, _) = parse_http_url_private(base_location)?;
    let origin = format!("http://{addr}");
    for &svc in SERVICES {
        if let Some(pos) = xml.find(svc) {
            let block = &xml[pos..];
            let end_service = block
                .to_ascii_lowercase()
                .find("</service>")
                .unwrap_or(block.len());
            if let Some(ctrl) = xml_tag(&block[..end_service], "controlURL") {
                let abs = if ctrl.starts_with("http://") {
                    parse_http_url_private(ctrl)?;
                    ctrl.to_string()
                } else if ctrl.starts_with('/') {
                    format!("{origin}{ctrl}")
                } else {
                    format!("{origin}/{ctrl}")
                };
                return Some((svc.to_string(), abs));
            }
        }
    }
    None
}

async fn soap_call(
    control_url: &str,
    service_type: &str,
    action: &str,
    inner_xml: &str,
) -> Option<(u16, String)> {
    let body = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{service_type}\">{inner_xml}</u:{action}></s:Body></s:Envelope>"
    );
    let soap_action = format!("\"{service_type}#{action}\"");
    http_request(
        control_url,
        "POST",
        &[
            ("Content-Type", "text/xml; charset=\"utf-8\""),
            ("SOAPAction", &soap_action),
        ],
        &body,
    )
    .await
}

async fn upnp_map_protocol(
    control_url: &str,
    service_type: &str,
    local_ip: Ipv4Addr,
    proto: &str,
    internal_port: u16,
    preferred_ext: u16,
) -> Option<u16> {
    if service_type.ends_with(":2") {
        let args = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{preferred_ext}</NewExternalPort><NewProtocol>{proto}</NewProtocol><NewInternalPort>{internal_port}</NewInternalPort><NewInternalClient>{local_ip}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>d2d</NewPortMappingDescription><NewLeaseDuration>{LEASE_SECS}</NewLeaseDuration>"
        );
        if let Some((200..=299, resp)) =
            soap_call(control_url, service_type, "AddAnyPortMapping", &args).await
        {
            if let Some(p) = xml_tag(&resp, "NewReservedPort").and_then(|s| s.parse::<u16>().ok()) {
                if p > 0 {
                    return Some(p);
                }
            }
        }
    }
    let mut candidates = vec![preferred_ext];
    for _ in 0..3 {
        let mut r = [0u8; 2];
        rand::rngs::OsRng.fill_bytes(&mut r);
        let p = 20000 + (u16::from_be_bytes(r) % 40000);
        candidates.push(p);
    }
    for ext in candidates {
        for lease_secs in [LEASE_SECS, 0u32] {
            let args = format!(
                "<NewRemoteHost></NewRemoteHost><NewExternalPort>{ext}</NewExternalPort><NewProtocol>{proto}</NewProtocol><NewInternalPort>{internal_port}</NewInternalPort><NewInternalClient>{local_ip}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>d2d</NewPortMappingDescription><NewLeaseDuration>{lease_secs}</NewLeaseDuration>"
            );
            match soap_call(control_url, service_type, "AddPortMapping", &args).await {
                Some((200..=299, _)) => return Some(ext),
                Some((_, fault))
                    if lease_secs > 0
                        && (fault.contains("725")
                            || fault
                                .to_ascii_lowercase()
                                .contains("onlypermanentleasessupported")) =>
                {
                    continue;
                }
                _ => break,
            }
        }
    }
    None
}

async fn try_upnp(
    local_ip: Ipv4Addr,
    gateways: &[Ipv4Addr],
    udp_port: u16,
    tcp_port: u16,
) -> Option<ActiveLease> {
    let sock = net_env::bind_udp_v4_on(Some(local_ip)).ok()?;
    for st in [
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ] {
        // Send unicast SSDP M-SEARCH directly to discovered gateways BEFORE multicast so
        // stateful host firewalls (e.g. Windows Firewall) permit the router's unicast reply.
        for &gw in gateways.iter().take(4) {
            let gw_ssdp = SocketAddr::new(IpAddr::V4(gw), 1900);
            let unicast = format!(
                "M-SEARCH * HTTP/1.1\r\nHOST: {gw}:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n"
            );
            let _ = sock.send_to(unicast.as_bytes(), gw_ssdp).await;
        }
        let msearch = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n"
        );
        let _ = sock.send_to(msearch.as_bytes(), SSDP_ADDR).await;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(950);
    let mut locations = Vec::new();
    let mut buf = [0u8; 2048];
    while tokio::time::Instant::now() < deadline && locations.len() < 3 {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        let Ok(Ok((n, _))) = tokio::time::timeout(remain, sock.recv_from(&mut buf)).await else {
            break;
        };
        let text = String::from_utf8_lossy(&buf[..n]);
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("location") {
                    let loc = v.trim().to_string();
                    if parse_http_url_private(&loc).is_some() && !locations.contains(&loc) {
                        locations.push(loc);
                    }
                }
            }
        }
    }
    for loc in locations {
        let Some((200..=299, xml)) = http_request(&loc, "GET", &[], "").await else {
            continue;
        };
        let Some((service_type, control_url)) = extract_upnp_control(&loc, &xml) else {
            continue;
        };
        let Some((200..=299, ip_xml)) =
            soap_call(&control_url, &service_type, "GetExternalIPAddress", "").await
        else {
            continue;
        };
        let Some(wan_v4) =
            xml_tag(&ip_xml, "NewExternalIPAddress").and_then(|s| s.parse::<Ipv4Addr>().ok())
        else {
            continue;
        };
        if wan_v4.is_unspecified() {
            continue;
        }
        let udp_ext = if udp_port > 0 {
            upnp_map_protocol(&control_url, &service_type, local_ip, "UDP", udp_port, udp_port)
                .await
        } else {
            None
        };
        let tcp_ext = if tcp_port > 0 {
            upnp_map_protocol(&control_url, &service_type, local_ip, "TCP", tcp_port, tcp_port)
                .await
        } else {
            None
        };
        if udp_ext.is_none() && tcp_ext.is_none() {
            continue;
        }
        return Some(ActiveLease {
            backend: Backend::Upnp {
                control_url,
                service_type,
                local_ip,
                ext_udp: udp_ext,
                ext_tcp: tcp_ext,
            },
            backend_name: "upnp",
            wan_ip: IpAddr::V4(wan_v4),
            udp_ext,
            tcp_ext,
        });
    }
    None
}

async fn acquire_lease(
    physical_v4: &[Ipv4Addr],
    gateways: &[Ipv4Addr],
    udp_port: u16,
    tcp_port: u16,
) -> Option<ActiveLease> {
    let local_ip = *physical_v4.first()?;
    let mut nonce_udp = [0u8; 12];
    let mut nonce_tcp = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_udp);
    rand::rngs::OsRng.fill_bytes(&mut nonce_tcp);

    for &gw in gateways.iter().take(4) {
        if let Some(lease) =
            try_pcp_gateway(gw, local_ip, udp_port, tcp_port, nonce_udp, nonce_tcp).await
        {
            return Some(lease);
        }
        if let Some(lease) = try_natpmp_gateway(gw, local_ip, udp_port, tcp_port).await {
            return Some(lease);
        }
    }
    try_upnp(local_ip, gateways, udp_port, tcp_port).await
}

async fn renew_lease(lease: &mut ActiveLease, udp_port: u16, tcp_port: u16) -> bool {
    match &lease.backend {
        Backend::Pcp {
            gateway,
            local_ip,
            nonce_udp,
            nonce_tcp,
        } => {
            if let IpAddr::V4(v4) = *local_ip {
                if let IpAddr::V4(gw) = gateway.ip() {
                    if let Some(updated) =
                        try_pcp_gateway(gw, v4, udp_port, tcp_port, *nonce_udp, *nonce_tcp).await
                    {
                        *lease = updated;
                        return true;
                    }
                }
            }
            false
        }
        Backend::NatPmp { gateway } => {
            if let IpAddr::V4(gw) = gateway.ip() {
                if let Ok(sock) = net_env::bind_udp_v4_on(None) {
                    let mut ok = false;
                    let mut buf = [0u8; 128];
                    if udp_port > 0 {
                        let req = encode_natpmp_map(
                            1,
                            udp_port,
                            lease.udp_ext.unwrap_or(udp_port),
                            LEASE_SECS,
                        );
                        let _ = sock.send_to(&req, *gateway).await;
                        if let Ok(Ok((n, _))) =
                            tokio::time::timeout(Duration::from_millis(450), sock.recv_from(&mut buf))
                                .await
                        {
                            if let Some(p) = decode_natpmp_map_response(&buf[..n], 1, udp_port) {
                                lease.udp_ext = Some(p);
                                ok = true;
                            }
                        }
                    }
                    if tcp_port > 0 {
                        let req = encode_natpmp_map(
                            2,
                            tcp_port,
                            lease.tcp_ext.unwrap_or(tcp_port),
                            LEASE_SECS,
                        );
                        let _ = sock.send_to(&req, *gateway).await;
                        if let Ok(Ok((n, _))) =
                            tokio::time::timeout(Duration::from_millis(450), sock.recv_from(&mut buf))
                                .await
                        {
                            if let Some(p) = decode_natpmp_map_response(&buf[..n], 2, tcp_port) {
                                lease.tcp_ext = Some(p);
                                ok = true;
                            }
                        }
                    }
                    if ok {
                        let _ = gw;
                        return true;
                    }
                }
            }
            false
        }
        Backend::Upnp {
            control_url,
            service_type,
            local_ip,
            ext_udp,
            ext_tcp,
        } => {
            let mut ok = false;
            if udp_port > 0 {
                if let Some(p) = upnp_map_protocol(
                    control_url,
                    service_type,
                    *local_ip,
                    "UDP",
                    udp_port,
                    ext_udp.unwrap_or(udp_port),
                )
                .await
                {
                    lease.udp_ext = Some(p);
                    ok = true;
                }
            }
            if tcp_port > 0 {
                if let Some(p) = upnp_map_protocol(
                    control_url,
                    service_type,
                    *local_ip,
                    "TCP",
                    tcp_port,
                    ext_tcp.unwrap_or(tcp_port),
                )
                .await
                {
                    lease.tcp_ext = Some(p);
                    ok = true;
                }
            }
            ok
        }
    }
}

async fn release_lease(lease: &ActiveLease, udp_port: u16, tcp_port: u16) {
    let cleanup = async {
        match &lease.backend {
            Backend::Pcp {
                gateway,
                local_ip,
                nonce_udp,
                nonce_tcp,
            } => {
                if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
                    if udp_port > 0 {
                        let req = encode_pcp_map(*local_ip, nonce_udp, 17, udp_port, 0, 0);
                        let _ = sock.send_to(&req, *gateway).await;
                    }
                    if tcp_port > 0 {
                        let req = encode_pcp_map(*local_ip, nonce_tcp, 6, tcp_port, 0, 0);
                        let _ = sock.send_to(&req, *gateway).await;
                    }
                }
            }
            Backend::NatPmp { gateway } => {
                if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
                    if udp_port > 0 {
                        let _ = sock
                            .send_to(&encode_natpmp_map(1, udp_port, 0, 0), *gateway)
                            .await;
                    }
                    if tcp_port > 0 {
                        let _ = sock
                            .send_to(&encode_natpmp_map(2, tcp_port, 0, 0), *gateway)
                            .await;
                    }
                }
            }
            Backend::Upnp {
                control_url,
                service_type,
                ext_udp,
                ext_tcp,
                ..
            } => {
                for (proto, ext) in [("UDP", *ext_udp), ("TCP", *ext_tcp)] {
                    if let Some(ext) = ext {
                        let args = format!(
                            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{ext}</NewExternalPort><NewProtocol>{proto}</NewProtocol>"
                        );
                        let _ =
                            soap_call(control_url, service_type, "DeletePortMapping", &args).await;
                    }
                }
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_millis(350), cleanup).await;
}

fn emit_mapped(
    events: &mpsc::Sender<NetworkEvent>,
    lease: &ActiveLease,
    network: &CancellationToken,
) {
    let double_nat = !discovery::public_ip(lease.wan_ip);
    let udp = lease
        .udp_ext
        .map(|port| SocketAddr::new(lease.wan_ip, port));
    let tcp = lease
        .tcp_ext
        .map(|port| SocketAddr::new(lease.wan_ip, port));
    let _ = events.try_send(NetworkEvent::PortMapped {
        network: network.clone(),
        udp,
        tcp,
        wan_ip: Some(lease.wan_ip),
        double_nat,
        backend: lease.backend_name.to_string(),
    });
}

/// Spawns background PCP / NAT-PMP / UPnP lease acquisition, periodic renewal,
/// and deterministic teardown on `cancel`.
pub fn spawn_port_mapper(
    physical_v4: Vec<Ipv4Addr>,
    gateways: Vec<Ipv4Addr>,
    udp_port: u16,
    tcp_port: u16,
    events: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
    previous: Option<tokio::task::JoinHandle<()>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // A delayed delete from the previous task must finish before a new lease
        // can reuse the same gateway, internal port and external port.
        if let Some(previous) = previous {
            let _ = previous.await;
        }
        if cancel.is_cancelled() || physical_v4.is_empty() || (udp_port == 0 && tcp_port == 0) {
            return;
        }
        let mut active: Option<ActiveLease> = None;
        let mut reported_failure = false;
        loop {
            if active.is_none() {
                if let Some(lease) = acquire_lease(&physical_v4, &gateways, udp_port, tcp_port).await
                {
                    emit_mapped(&events, &lease, &cancel);
                    active = Some(lease);
                } else if !reported_failure {
                    reported_failure = true;
                    let _ = events
                        .send(NetworkEvent::Diagnostic {
                            kind: "port_mapping_unavailable".into(),
                            detail: serde_json::json!({
                                "physical_v4": physical_v4,
                                "gateways": gateways,
                                "udp_port": udp_port,
                                "tcp_port": tcp_port,
                                "note": "PCP v2, NAT-PMP, and UPnP IGD did not grant a lease on local gateway(s)"
                            }),
                        })
                        .await;
                }
            }
            let wait = if active.is_some() {
                RENEW_INTERVAL
            } else {
                Duration::from_secs(45)
            };
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(wait) => {
                    if let Some(mut lease) = active.take() {
                        if renew_lease(&mut lease, udp_port, tcp_port).await {
                            emit_mapped(&events, &lease, &cancel);
                            active = Some(lease);
                        }
                    }
                }
            }
        }
        if let Some(lease) = active {
            release_lease(&lease, udp_port, tcp_port).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcp_and_natpmp_codecs_roundtrip() {
        let nonce = [7u8; 12];
        let req = encode_pcp_map(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            &nonce,
            17,
            45000,
            45000,
            300,
        );
        assert_eq!(req[0], 2);
        assert_eq!(req[1], 1);
        let mut resp = req;
        resp[1] = 0x81; // response opcode
        resp[3] = 0; // SUCCESS
        resp[42..44].copy_from_slice(&51234u16.to_be_bytes());
        let mapped_ip = Ipv4Addr::new(203, 0, 113, 88).to_ipv6_mapped().octets();
        resp[44..60].copy_from_slice(&mapped_ip);
        assert_eq!(
            decode_pcp_map_response(&resp, &nonce, 17, 45000),
            Some((IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88)), 51234))
        );

        let pmp = encode_natpmp_map(1, 45000, 45000, 300);
        assert_eq!(pmp.len(), 12);
        let mut pmp_resp = [0u8; 16];
        pmp_resp[1] = 129;
        pmp_resp[8..10].copy_from_slice(&45000u16.to_be_bytes());
        pmp_resp[10..12].copy_from_slice(&52000u16.to_be_bytes());
        assert_eq!(decode_natpmp_map_response(&pmp_resp, 1, 45000), Some(52000));
    }

    #[test]
    fn upnp_xml_extracts_wanip_v2_and_blocks_public_ssrf_locations() {
        let xml = r#"
            <root>
              <device>
                <serviceList>
                  <service>
                    <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
                    <controlURL>/ctl/IPConn</controlURL>
                  </service>
                </serviceList>
              </device>
            </root>
        "#;
        let (svc, url) = extract_upnp_control("http://192.168.1.1:5000/rootDesc.xml", xml).unwrap();
        assert_eq!(svc, "urn:schemas-upnp-org:service:WANIPConnection:2");
        assert_eq!(url, "http://192.168.1.1:5000/ctl/IPConn");
        assert!(extract_upnp_control("http://203.0.113.10:5000/rootDesc.xml", xml).is_none());
    }
}
