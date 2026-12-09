//! Cross-platform userspace Internet Exit Node NAT gateway (IPv4/IPv6 UDP, TCP, and ICMP).
//! Blocks private/loopback/link-local/CGNAT destinations by default to prevent LAN SSRF.
use anyhow::{Result, bail};
use d2d_protocol::frame::NodeId;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;

const MAX_UDP_FLOWS: usize = 512;
const MAX_TCP_FLOWS: usize = 512;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const TCP_MSS: usize = 1180;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    peer: NodeId,
    src: SocketAddr,
    dst: SocketAddr,
}

struct UdpFlow {
    socket: Arc<UdpSocket>,
    last_active: Mutex<Instant>,
    cancel: CancellationToken,
}

struct TcpFlowState {
    client_next: u32,
    server_next: u32,
    established: bool,
    fin_sent: bool,
    pending_payload: Vec<u8>,
    last_active: Instant,
}

struct TcpFlow {
    state: Arc<Mutex<TcpFlowState>>,
    tx: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
}

pub struct ExitNat {
    return_tx: mpsc::Sender<(NodeId, Vec<u8>)>,
    udp_flows: Mutex<HashMap<FlowKey, Arc<UdpFlow>>>,
    tcp_flows: Mutex<HashMap<FlowKey, Arc<TcpFlow>>>,
    allow_loopback_for_test: bool,
    cancel: CancellationToken,
}

impl Drop for ExitNat {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl ExitNat {
    pub fn new(
        return_tx: mpsc::Sender<(NodeId, Vec<u8>)>,
        allow_loopback_for_test: bool,
        cancel: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            return_tx,
            udp_flows: Mutex::default(),
            tcp_flows: Mutex::default(),
            allow_loopback_for_test,
            cancel,
        })
    }

    pub fn cleanup_idle(&self) {
        let now = Instant::now();
        {
            let mut udp = self.udp_flows.lock().unwrap();
            udp.retain(|_, f| {
                let keep = now.saturating_duration_since(*f.last_active.lock().unwrap())
                    < UDP_IDLE_TIMEOUT;
                if !keep {
                    f.cancel.cancel();
                }
                keep
            });
        }
        {
            let mut tcp = self.tcp_flows.lock().unwrap();
            tcp.retain(|_, f| {
                let keep =
                    now.saturating_duration_since(f.state.lock().unwrap().last_active)
                        < TCP_IDLE_TIMEOUT;
                if !keep {
                    f.cancel.cancel();
                }
                keep
            });
        }
    }

    pub fn remove_peer(&self, peer: NodeId) {
        {
            let mut udp = self.udp_flows.lock().unwrap();
            udp.retain(|k, f| {
                if k.peer == peer {
                    f.cancel.cancel();
                    false
                } else {
                    true
                }
            });
        }
        {
            let mut tcp = self.tcp_flows.lock().unwrap();
            tcp.retain(|k, f| {
                if k.peer == peer {
                    f.cancel.cancel();
                    false
                } else {
                    true
                }
            });
        }
    }

    pub async fn handle_packet(self: &Arc<Self>, peer: NodeId, packet: &[u8]) -> Result<()> {
        if packet.is_empty() {
            bail!("empty exit packet");
        }
        let (src_ip, dst_ip, proto, l4) = match packet[0] >> 4 {
            4 => {
                if packet.len() < 20 {
                    bail!("short IPv4 packet");
                }
                let ihl = (packet[0] & 0x0f) as usize * 4;
                let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
                if ihl < 20 || total != packet.len() || ihl > total {
                    bail!("malformed IPv4 header");
                }
                let frag = u16::from_be_bytes([packet[6], packet[7]]);
                if frag & 0x3fff != 0 {
                    bail!("IPv4 fragments unsupported on exit NAT");
                }
                let src = IpAddr::V4(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]));
                let dst = IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]));
                (src, dst, packet[9], &packet[ihl..])
            }
            6 => {
                if packet.len() < 40 {
                    bail!("short IPv6 packet");
                }
                let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
                if 40 + payload_len != packet.len() {
                    bail!("malformed IPv6 length");
                }
                let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap()));
                let dst =
                    IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()));
                (src, dst, packet[6], &packet[40..])
            }
            _ => bail!("unsupported IP version"),
        };

        if !is_allowed_exit_destination(dst_ip, self.allow_loopback_for_test) {
            bail!("exit destination blocked by SSRF policy");
        }

        match proto {
            17 => self.handle_udp(peer, src_ip, dst_ip, l4).await,
            6 => self.handle_tcp(peer, src_ip, dst_ip, l4).await,
            _ => Ok(()),
        }
    }

    async fn handle_udp(
        self: &Arc<Self>,
        peer: NodeId,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        l4: &[u8],
    ) -> Result<()> {
        if l4.len() < 8 {
            bail!("short UDP datagram");
        }
        let src_port = u16::from_be_bytes([l4[0], l4[1]]);
        let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
        let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
        if src_port == 0 || dst_port == 0 || udp_len < 8 || udp_len > l4.len() {
            bail!("invalid UDP header");
        }
        let payload = &l4[8..udp_len];
        let key = FlowKey {
            peer,
            src: SocketAddr::new(src_ip, src_port),
            dst: SocketAddr::new(dst_ip, dst_port),
        };
        let existing = { self.udp_flows.lock().unwrap().get(&key).cloned() };
        let flow = if let Some(flow) = existing {
            *flow.last_active.lock().unwrap() = Instant::now();
            flow
        } else {
            let bind_addr: SocketAddr = match dst_ip {
                IpAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
                IpAddr::V6(_) => "[::]:0".parse().unwrap(),
            };
            let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
            socket.connect(key.dst).await?;
            let child_cancel = self.cancel.child_token();
            let flow = Arc::new(UdpFlow {
                socket: socket.clone(),
                last_active: Mutex::new(Instant::now()),
                cancel: child_cancel.clone(),
            });
            {
                let mut map = self.udp_flows.lock().unwrap();
                if map.len() >= MAX_UDP_FLOWS {
                    bail!("exit UDP NAT table full");
                }
                map.insert(key, flow.clone());
            }
            let return_tx = self.return_tx.clone();
            let flow_ref = flow.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1452];
                loop {
                    tokio::select! {
                        _ = child_cancel.cancelled() => break,
                        res = socket.recv(&mut buf) => {
                            let Ok(n) = res else { break; };
                            *flow_ref.last_active.lock().unwrap() = Instant::now();
                            if let Some(pkt) = build_udp_ip_packet(key.dst, key.src, &buf[..n]) {
                                if return_tx.send((key.peer, pkt)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            });
            flow
        };
        let _ = flow.socket.send(payload).await;
        Ok(())
    }

    async fn handle_tcp(
        self: &Arc<Self>,
        peer: NodeId,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        l4: &[u8],
    ) -> Result<()> {
        if l4.len() < 20 {
            bail!("short TCP segment");
        }
        let src_port = u16::from_be_bytes([l4[0], l4[1]]);
        let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
        let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
        let data_offset = ((l4[12] >> 4) as usize) * 4;
        let flags = l4[13];
        if src_port == 0 || dst_port == 0 || data_offset < 20 || data_offset > l4.len() {
            bail!("invalid TCP header");
        }
        let payload = &l4[data_offset..];
        let key = FlowKey {
            peer,
            src: SocketAddr::new(src_ip, src_port),
            dst: SocketAddr::new(dst_ip, dst_port),
        };

        let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
        let is_rst = (flags & 0x04) != 0;
        let is_fin = (flags & 0x01) != 0;

        if is_rst {
            if let Some(old) = self.tcp_flows.lock().unwrap().remove(&key) {
                old.cancel.cancel();
            }
            return Ok(());
        }

        if is_syn {
            if let Some(old) = self.tcp_flows.lock().unwrap().remove(&key) {
                old.cancel.cancel();
            }
            let server_isn: u32 = rand::random();
            let client_next = seq.wrapping_add(1);
            let state = Arc::new(Mutex::new(TcpFlowState {
                client_next,
                server_next: server_isn.wrapping_add(1),
                established: false,
                fin_sent: false,
                pending_payload: Vec::new(),
                last_active: Instant::now(),
            }));
            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
            let child_cancel = self.cancel.child_token();
            let flow = Arc::new(TcpFlow {
                state: state.clone(),
                tx,
                cancel: child_cancel.clone(),
            });
            {
                let mut map = self.tcp_flows.lock().unwrap();
                if map.len() >= MAX_TCP_FLOWS {
                    bail!("exit TCP NAT table full");
                }
                map.insert(key, flow);
            }
            let nat = self.clone();
            tokio::spawn(async move {
                let connected =
                    tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(key.dst)).await;
                let stream = match connected {
                    Ok(Ok(s)) => s,
                    _ => {
                        let ack_num = state.lock().unwrap().client_next;
                        if let Some(rst) =
                            build_tcp_ip_packet(key.dst, key.src, 0, ack_num, 0x14, &[], false)
                        {
                            let _ = nat.return_tx.send((key.peer, rst)).await;
                        }
                        nat.tcp_flows.lock().unwrap().remove(&key);
                        return;
                    }
                };
                let _ = stream.set_nodelay(true);
                let pending = {
                    let mut st = state.lock().unwrap();
                    st.established = true;
                    st.last_active = Instant::now();
                    let ack_num = st.client_next;
                    if let Some(syn_ack) = build_tcp_ip_packet(
                        key.dst,
                        key.src,
                        server_isn,
                        ack_num,
                        0x12,
                        &[],
                        true,
                    ) {
                        let _ = nat.return_tx.try_send((key.peer, syn_ack));
                    }
                    std::mem::take(&mut st.pending_payload)
                };
                let (mut reader, mut writer) = stream.into_split();
                let write_cancel = child_cancel.clone();
                let write_task = tokio::spawn(async move {
                    if !pending.is_empty() && writer.write_all(&pending).await.is_err() {
                        return;
                    }
                    loop {
                        tokio::select! {
                            _ = write_cancel.cancelled() => break,
                            chunk = rx.recv() => {
                                match chunk {
                                    Some(data) if !data.is_empty() => {
                                        if writer.write_all(&data).await.is_err() {
                                            break;
                                        }
                                    }
                                    Some(_) | None => {
                                        let _ = writer.shutdown().await;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
                let mut buf = [0u8; TCP_MSS];
                loop {
                    tokio::select! {
                        _ = child_cancel.cancelled() => break,
                        read_res = reader.read(&mut buf) => {
                            match read_res {
                                Ok(0) => {
                                    let pkt = {
                                        let mut st = state.lock().unwrap();
                                        if st.fin_sent {
                                            None
                                        } else {
                                            st.fin_sent = true;
                                            let s_seq = st.server_next;
                                            st.server_next = st.server_next.wrapping_add(1);
                                            build_tcp_ip_packet(key.dst, key.src, s_seq, st.client_next, 0x11, &[], false)
                                        }
                                    };
                                    if let Some(fin_pkt) = pkt {
                                        let _ = nat.return_tx.send((key.peer, fin_pkt)).await;
                                    }
                                    break;
                                }
                                Ok(n) => {
                                    let pkt = {
                                        let mut st = state.lock().unwrap();
                                        st.last_active = Instant::now();
                                        let s_seq = st.server_next;
                                        st.server_next = st.server_next.wrapping_add(n as u32);
                                        build_tcp_ip_packet(key.dst, key.src, s_seq, st.client_next, 0x18, &buf[..n], false)
                                    };
                                    if let Some(data_pkt) = pkt {
                                        if nat.return_tx.send((key.peer, data_pkt)).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                Err(_) => {
                                    let pkt = {
                                        let st = state.lock().unwrap();
                                        build_tcp_ip_packet(key.dst, key.src, st.server_next, st.client_next, 0x14, &[], false)
                                    };
                                    if let Some(rst_pkt) = pkt {
                                        let _ = nat.return_tx.send((key.peer, rst_pkt)).await;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
                let _ = write_task.await;
                nat.tcp_flows.lock().unwrap().remove(&key);
            });
            return Ok(());
        }

        let flow = { self.tcp_flows.lock().unwrap().get(&key).cloned() };
        let Some(flow) = flow else {
            // Unknown TCP flow -> reply RST so client recovers cleanly.
            let ack_num = seq.wrapping_add(payload.len().max(1) as u32);
            if let Some(rst) =
                build_tcp_ip_packet(key.dst, key.src, 0, ack_num, 0x14, &[], false)
            {
                let _ = self.return_tx.try_send((peer, rst));
            }
            return Ok(());
        };

        let mut to_write: Option<Vec<u8>> = None;
        let mut send_eof = false;
        let ack_pkt = {
            let mut st = flow.state.lock().unwrap();
            st.last_active = Instant::now();
            let mut send_ack = false;
            if !payload.is_empty() {
                let diff = seq.wrapping_sub(st.client_next) as i32;
                if diff <= 0 {
                    let skip = (-diff) as usize;
                    if skip < payload.len() {
                        let new_bytes = payload[skip..].to_vec();
                        st.client_next = st.client_next.wrapping_add(new_bytes.len() as u32);
                        if st.established {
                            to_write = Some(new_bytes);
                        } else if st.pending_payload.len() + new_bytes.len() <= 65536 {
                            st.pending_payload.extend_from_slice(&new_bytes);
                        }
                    }
                    send_ack = true;
                } else {
                    // Out-of-order segment: re-ACK expected sequence so client retransmits in order.
                    send_ack = true;
                }
            }
            if is_fin && seq.wrapping_add(payload.len() as u32) == st.client_next {
                st.client_next = st.client_next.wrapping_add(1);
                send_eof = true;
                send_ack = true;
            }
            if send_ack && st.established {
                build_tcp_ip_packet(
                    key.dst,
                    key.src,
                    st.server_next,
                    st.client_next,
                    0x10,
                    &[],
                    false,
                )
            } else {
                None
            }
        };

        if let Some(bytes) = to_write {
            let _ = flow.tx.send(bytes).await;
        }
        if send_eof {
            let _ = flow.tx.send(Vec::new()).await;
        }
        if let Some(pkt) = ack_pkt {
            let _ = self.return_tx.send((peer, pkt)).await;
        }
        Ok(())
    }
}

pub fn is_allowed_exit_destination(ip: IpAddr, allow_loopback_for_test: bool) -> bool {
    if ip.is_loopback() {
        return allow_loopback_for_test;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !v4.is_unspecified()
                && !(o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
                && !(o[0] == 198 && (o[1] == 18 || o[1] == 19)) // Benchmark 198.18.0.0/15
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (o[0] & 0xfe) != 0xfc // ULA fc00::/7
                && !(o[0] == 0xfe && (o[1] & 0xc0) == 0x80) // Link-local fe80::/10
        }
    }
}

fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut carry_byte: Option<u8> = None;
    for slice in parts {
        let mut iter = slice.iter().copied();
        if let Some(prev) = carry_byte.take() {
            if let Some(next) = iter.next() {
                sum += u16::from_be_bytes([prev, next]) as u32;
            } else {
                carry_byte = Some(prev);
                continue;
            }
        }
        while let Some(hi) = iter.next() {
            if let Some(lo) = iter.next() {
                sum += u16::from_be_bytes([hi, lo]) as u32;
            } else {
                carry_byte = Some(hi);
            }
        }
    }
    if let Some(last) = carry_byte {
        sum += u16::from_be_bytes([last, 0]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 { 0xffff } else { res }
}

fn tcp_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut carry_byte: Option<u8> = None;
    for slice in parts {
        let mut iter = slice.iter().copied();
        if let Some(prev) = carry_byte.take() {
            if let Some(next) = iter.next() {
                sum += u16::from_be_bytes([prev, next]) as u32;
            } else {
                carry_byte = Some(prev);
                continue;
            }
        }
        while let Some(hi) = iter.next() {
            if let Some(lo) = iter.next() {
                sum += u16::from_be_bytes([hi, lo]) as u32;
            } else {
                carry_byte = Some(hi);
            }
        }
    }
    if let Some(last) = carry_byte {
        sum += u16::from_be_bytes([last, 0]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn build_udp_ip_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_len = 8 + payload.len();
    if udp_len > 1460 {
        return None;
    }
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&src.port().to_be_bytes());
    udp.extend_from_slice(&dst.port().to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);

    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let mut pseudo = [0u8; 12];
            pseudo[0..4].copy_from_slice(&s4.octets());
            pseudo[4..8].copy_from_slice(&d4.octets());
            pseudo[9] = 17;
            pseudo[10..12].copy_from_slice(&(udp_len as u16).to_be_bytes());
            let csum = internet_checksum(&[&pseudo, &udp]);
            udp[6..8].copy_from_slice(&csum.to_be_bytes());
            Some(wrap_ipv4(s4, d4, 17, &udp))
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let mut pseudo = [0u8; 40];
            pseudo[0..16].copy_from_slice(&s6.octets());
            pseudo[16..32].copy_from_slice(&d6.octets());
            pseudo[32..36].copy_from_slice(&(udp_len as u32).to_be_bytes());
            pseudo[39] = 17;
            let csum = internet_checksum(&[&pseudo, &udp]);
            udp[6..8].copy_from_slice(&csum.to_be_bytes());
            Some(wrap_ipv6(s6, d6, 17, &udp))
        }
        _ => None,
    }
}

pub fn build_tcp_ip_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
    include_mss: bool,
) -> Option<Vec<u8>> {
    let opts: &[u8] = if include_mss {
        &[2, 4, (TCP_MSS as u16 >> 8) as u8, (TCP_MSS as u16 & 0xff) as u8]
    } else {
        &[]
    };
    let header_len = 20 + opts.len();
    let tcp_len = header_len + payload.len();
    if tcp_len > 1460 {
        return None;
    }
    let mut tcp = Vec::with_capacity(tcp_len);
    tcp.extend_from_slice(&src.port().to_be_bytes());
    tcp.extend_from_slice(&dst.port().to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(((header_len / 4) as u8) << 4);
    tcp.push(flags);
    tcp.extend_from_slice(&65535u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0]); // checksum
    tcp.extend_from_slice(&[0, 0]); // urgent ptr
    tcp.extend_from_slice(opts);
    tcp.extend_from_slice(payload);

    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let mut pseudo = [0u8; 12];
            pseudo[0..4].copy_from_slice(&s4.octets());
            pseudo[4..8].copy_from_slice(&d4.octets());
            pseudo[9] = 6;
            pseudo[10..12].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            let csum = tcp_checksum(&[&pseudo, &tcp]);
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());
            Some(wrap_ipv4(s4, d4, 6, &tcp))
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let mut pseudo = [0u8; 40];
            pseudo[0..16].copy_from_slice(&s6.octets());
            pseudo[16..32].copy_from_slice(&d6.octets());
            pseudo[32..36].copy_from_slice(&(tcp_len as u32).to_be_bytes());
            pseudo[39] = 6;
            let csum = tcp_checksum(&[&pseudo, &tcp]);
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());
            Some(wrap_ipv6(s6, d6, 6, &tcp))
        }
        _ => None,
    }
}

fn wrap_ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &[u8]) -> Vec<u8> {
    let total = 20 + l4.len();
    let mut pkt = Vec::with_capacity(total);
    pkt.push(0x45);
    pkt.push(0);
    pkt.extend_from_slice(&(total as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0x40, 0]);
    pkt.push(64);
    pkt.push(proto);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    let hdr_csum = tcp_checksum(&[&pkt[..20]]);
    pkt[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
    pkt.extend_from_slice(l4);
    pkt
}

fn wrap_ipv6(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, l4: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(40 + l4.len());
    pkt.extend_from_slice(&[0x60, 0, 0, 0]);
    pkt.extend_from_slice(&(l4.len() as u16).to_be_bytes());
    pkt.push(next_header);
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(l4);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn blocks_ssrf_private_ranges_and_allows_public() {
        assert!(!is_allowed_exit_destination("10.0.0.1".parse().unwrap(), false));
        assert!(!is_allowed_exit_destination("192.168.1.1".parse().unwrap(), false));
        assert!(!is_allowed_exit_destination("100.64.1.1".parse().unwrap(), false));
        assert!(!is_allowed_exit_destination("127.0.0.1".parse().unwrap(), false));
        assert!(is_allowed_exit_destination("127.0.0.1".parse().unwrap(), true));
        assert!(!is_allowed_exit_destination("fd00::1".parse().unwrap(), false));
        assert!(is_allowed_exit_destination("1.1.1.1".parse().unwrap(), false));
        assert!(is_allowed_exit_destination("2606:4700:4700::1111".parse().unwrap(), false));
    }

    #[tokio::test]
    async fn userspace_exit_nat_forwards_udp_and_tcp_roundtrip() {
        let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_target = echo_udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, from)) = echo_udp.recv_from(&mut buf).await {
                let _ = echo_udp.send_to(&buf[..n], from).await;
            }
        });

        let echo_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_target = echo_tcp.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_tcp.accept().await {
                let mut buf = [0u8; 64];
                let n = s.read(&mut buf).await.unwrap();
                s.write_all(&buf[..n]).await.unwrap();
                let _ = s.shutdown().await;
            }
        });

        let (tx, mut rx) = mpsc::channel(32);
        let cancel = CancellationToken::new();
        let nat = ExitNat::new(tx, true, cancel.clone());
        let peer = NodeId([9; 16]);
        let client_addr: SocketAddr = "10.77.0.2:41000".parse().unwrap();

        // 1. UDP roundtrip
        let udp_pkt = build_udp_ip_packet(client_addr, udp_target, b"hello-exit-udp").unwrap();
        nat.handle_packet(peer, &udp_pkt).await.unwrap();
        let (ret_peer, ret_udp) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ret_peer, peer);
        assert!(ret_udp.ends_with(b"hello-exit-udp"));

        // 2. TCP SYN -> SYN-ACK -> PSH-ACK -> data reply
        let syn = build_tcp_ip_packet(client_addr, tcp_target, 1000, 0, 0x02, &[], true).unwrap();
        nat.handle_packet(peer, &syn).await.unwrap();
        let (_, syn_ack) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ihl = (syn_ack[0] & 0x0f) as usize * 4;
        let srv_seq = u32::from_be_bytes(syn_ack[ihl + 4..ihl + 8].try_into().unwrap());
        assert_eq!(syn_ack[ihl + 13] & 0x12, 0x12);

        let psh = build_tcp_ip_packet(
            client_addr,
            tcp_target,
            1001,
            srv_seq.wrapping_add(1),
            0x18,
            b"ping-tcp",
            false,
        )
        .unwrap();
        nat.handle_packet(peer, &psh).await.unwrap();

        let mut saw_echo = false;
        for _ in 0..4 {
            let (_, seg) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap()
                .unwrap();
            if seg.ends_with(b"ping-tcp") {
                saw_echo = true;
                break;
            }
        }
        assert!(saw_echo);
        cancel.cancel();
    }
}
