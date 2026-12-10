//! Clean network environment discovery: physical NIC / active-egress selection,
//! proxy/Fake-IP TUN filtering, and direct RFC 1035 UDP/TCP DNS fallback.
use crate::discovery;
use d2d_protocol::Ipv4Net;
use rand::Rng;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

const PUBLIC_DNS_V4: &[SocketAddr] = &[
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(223, 5, 5, 5), 53)),
    SocketAddr::V4(std::net::SocketAddrV4::new(
        Ipv4Addr::new(119, 29, 29, 29),
        53,
    )),
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)),
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53)),
];

const OUTBOUND_PROBE_V4: &[SocketAddr] = &[
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(223, 5, 5, 5), 80)),
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 80)),
];

const OUTBOUND_PROBE_V6: &[SocketAddr] = &[
    SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1),
        80,
        0,
        0,
    )),
    SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
        80,
        0,
        0,
    )),
];

#[derive(Clone, Debug, Default)]
pub struct LocalNetEnv {
    pub local_ips: Vec<IpAddr>,
    pub physical_v4: Vec<Ipv4Addr>,
    pub lan_subnets: Vec<Ipv4Net>,
    pub gateways: Vec<Ipv4Addr>,
    pub primary_if_v4: Option<u32>,
    pub primary_if_name: Option<String>,
}

/// Returns true for RFC 2544 / Clash / Sing-box Fake-IP (`198.18.0.0/15`).
pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => matches!(v4.octets(), [198, 18 | 19, _, _]),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .is_some_and(|v4| matches!(v4.octets(), [198, 18 | 19, _, _])),
    }
}

/// Heuristic filter for virtual/VPN/proxy/container TUN/TAP adapters that
/// should not pollute physical LAN/WAN candidate lists.
pub fn is_virtual_adapter(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "clash",
        "mihomo",
        "sing-box",
        "singbox",
        "nekobox",
        "hiddify",
        "karing",
        "v2ray",
        "xray",
        "surge",
        "wintun",
        "wireguard",
        "tailscale",
        "zerotier",
        "easytier",
        "dots2dots",
        "d2d",
        "docker",
        "vethernet",
        "hyper-v",
        "wsl",
        "virbr",
        "vboxnet",
        "vmnet",
        "radmin",
        "hamachi",
    ];
    if KEYWORDS.iter().any(|k| lower.contains(k)) {
        return true;
    }
    lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("utun")
        || lower.starts_with("ppp")
        || lower.starts_with("br-")
        || lower.starts_with("veth")
        || lower.starts_with("et_")
}

fn usable_global_v6(v6: Ipv6Addr) -> bool {
    !v6.is_loopback()
        && !v6.is_unspecified()
        && !v6.is_multicast()
        && !v6.is_unicast_link_local()
        && (v6.segments()[0] & 0xfe00) != 0xfc00
        && v6.to_ipv4_mapped().is_none()
}

fn probe_outbound_v4() -> Option<Ipv4Addr> {
    for target in OUTBOUND_PROBE_V4 {
        let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") else {
            continue;
        };
        if sock.connect(target).is_ok() {
            if let Ok(SocketAddr::V4(local)) = sock.local_addr() {
                let ip = *local.ip();
                if !ip.is_unspecified() && !ip.is_loopback() && !is_fake_ip(IpAddr::V4(ip)) {
                    return Some(ip);
                }
            }
        }
    }
    None
}

fn probe_outbound_v6() -> Option<Ipv6Addr> {
    for target in OUTBOUND_PROBE_V6 {
        let Ok(sock) = std::net::UdpSocket::bind("[::]:0") else {
            continue;
        };
        if sock.connect(target).is_ok() {
            if let Ok(SocketAddr::V6(local)) = sock.local_addr() {
                let ip = *local.ip();
                if usable_global_v6(ip) {
                    return Some(ip);
                }
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn os_default_gateways() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let Ok(text) = std::fs::read_to_string("/proc/net/route") else {
        return out;
    };
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 || is_virtual_adapter(cols[0]) {
            continue;
        }
        if cols[1] == "00000000" {
            if let Ok(raw) = u32::from_str_radix(cols[2], 16) {
                let gw = Ipv4Addr::from(raw.to_ne_bytes());
                if !gw.is_unspecified() && !gw.is_loopback() && !out.contains(&gw) {
                    out.push(gw);
                }
            }
        }
    }
    out
}

#[cfg(windows)]
fn windows_default_routes_v4() -> Vec<(u32, Ipv4Addr, u32)> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpForwardRow {
        dw_forward_dest: u32,
        dw_forward_mask: u32,
        dw_forward_policy: u32,
        dw_forward_next_hop: u32,
        dw_forward_if_index: u32,
        dw_forward_type: u32,
        dw_forward_proto: u32,
        dw_forward_age: u32,
        dw_forward_next_hop_as: u32,
        dw_forward_metric1: u32,
        dw_forward_metric2: u32,
        dw_forward_metric3: u32,
        dw_forward_metric4: u32,
        dw_forward_metric5: u32,
    }
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIpForwardTable(
            p_ip_forward_table: *mut u8,
            pdw_size: *mut u32,
            b_order: i32,
        ) -> u32;
    }
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    let mut size: u32 = 0;
    let first = unsafe { GetIpForwardTable(core::ptr::null_mut(), &raw mut size, 0) };
    if first != ERROR_INSUFFICIENT_BUFFER || size < 4 || size > 4 * 1024 * 1024 {
        return Vec::new();
    }
    let word_len = (size as usize + 3) / 4;
    let mut aligned = vec![0u32; word_len];
    let mut actual = (word_len * 4) as u32;
    let status = unsafe {
        GetIpForwardTable(aligned.as_mut_ptr().cast::<u8>(), &raw mut actual, 0)
    };
    if status != 0 || (actual as usize) < 4 {
        return Vec::new();
    }
    let count = aligned[0] as usize;
    let row_bytes = core::mem::size_of::<MibIpForwardRow>();
    let max_rows = (aligned.len() * 4).saturating_sub(4) / row_bytes;
    let rows = unsafe {
        core::slice::from_raw_parts(
            aligned.as_ptr().add(1).cast::<MibIpForwardRow>(),
            count.min(max_rows),
        )
    };
    let mut candidates: Vec<(u32, Ipv4Addr, u32)> = Vec::new();
    for row in rows {
        if row.dw_forward_dest == 0 && row.dw_forward_mask == 0 {
            let gw = Ipv4Addr::from(row.dw_forward_next_hop.to_ne_bytes());
            if !gw.is_unspecified() && !gw.is_loopback() && !is_fake_ip(IpAddr::V4(gw)) {
                candidates.push((row.dw_forward_metric1, gw, row.dw_forward_if_index));
            }
        }
    }
    candidates.sort_by_key(|&(metric, _, _)| metric);
    candidates
}

#[cfg(windows)]
fn os_default_gateways() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for (_, gw, _) in windows_default_routes_v4() {
        if !out.contains(&gw) && out.len() < 6 {
            out.push(gw);
        }
    }
    out
}

#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
fn os_default_gateways() -> Vec<Ipv4Addr> {
    Vec::new()
}

/// Resolves the OS network interface index owning `ip` (used for kernel-level
/// `IP_UNICAST_IF` / `IP_BOUND_IF` physical NIC routing that bypasses proxy TUN routes).
#[cfg(windows)]
pub fn ipv4_if_index(ip: Ipv4Addr) -> Option<u32> {
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpAddrRow {
        dw_addr: u32,
        dw_index: u32,
        dw_mask: u32,
        dw_bcast_addr: u32,
        dw_reasm_size: u32,
        unused1: u16,
        w_type: u16,
    }
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIpAddrTable(p_ip_addr_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
    }
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    let mut size: u32 = 0;
    let first = unsafe { GetIpAddrTable(core::ptr::null_mut(), &raw mut size, 0) };
    if first != ERROR_INSUFFICIENT_BUFFER || size < 4 || size > 4 * 1024 * 1024 {
        return None;
    }
    let word_len = (size as usize + 3) / 4;
    let mut aligned = vec![0u32; word_len];
    let mut actual = (word_len * 4) as u32;
    let status =
        unsafe { GetIpAddrTable(aligned.as_mut_ptr().cast::<u8>(), &raw mut actual, 0) };
    if status != 0 || (actual as usize) < 4 {
        return None;
    }
    let count = aligned[0] as usize;
    let row_bytes = core::mem::size_of::<MibIpAddrRow>();
    let max_rows = (aligned.len() * 4).saturating_sub(4) / row_bytes;
    let rows = unsafe {
        core::slice::from_raw_parts(
            aligned.as_ptr().add(1).cast::<MibIpAddrRow>(),
            count.min(max_rows),
        )
    };
    for row in rows {
        let addr = Ipv4Addr::from(row.dw_addr.to_ne_bytes());
        if addr == ip && row.dw_index != 0 {
            return Some(row.dw_index);
        }
    }
    None
}

#[cfg(unix)]
pub fn ipv4_if_index(ip: Ipv4Addr) -> Option<u32> {
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    let interfaces = if_addrs::get_if_addrs().ok()?;
    for iface in interfaces {
        if iface.ip() == IpAddr::V4(ip) && !iface.name.contains('\0') {
            let mut c_name = Vec::with_capacity(iface.name.len() + 1);
            c_name.extend_from_slice(iface.name.as_bytes());
            c_name.push(0);
            let idx = unsafe { libc::if_nametoindex(c_name.as_ptr().cast()) };
            if idx != 0 {
                return Some(idx);
            }
        }
    }
    None
}

#[cfg(not(any(windows, unix)))]
pub fn ipv4_if_index(_ip: Ipv4Addr) -> Option<u32> {
    None
}

/// Generates RFC-compliant gateway candidates for `/16..=/30` IPv4 subnets:
/// `network + 1`, `broadcast - 1`, and the host's local `/24` `.1`/`.254`.
pub fn subnet_gateway_candidates(local_v4: Ipv4Addr, net: Ipv4Net) -> Vec<Ipv4Addr> {
    let mut out = Vec::with_capacity(4);
    let first_host = Ipv4Addr::from(u32::from(net.network()).saturating_add(1));
    let last_host = Ipv4Addr::from(u32::from(net.broadcast()).saturating_sub(1));
    let local_oct = local_v4.octets();
    let local_24_1 = Ipv4Addr::new(local_oct[0], local_oct[1], local_oct[2], 1);
    let local_24_254 = Ipv4Addr::new(local_oct[0], local_oct[1], local_oct[2], 254);
    for cand in [first_host, local_24_1, last_host, local_24_254] {
        if cand != local_v4 && net.contains(&cand) && !out.contains(&cand) {
            out.push(cand);
        }
    }
    out
}

#[cfg(any(not(windows), test))]
fn unix_egress_rank(
    ip: Ipv4Addr,
    subnet: Option<Ipv4Net>,
    active: Option<Ipv4Addr>,
    default_gateways: &[Ipv4Addr],
) -> (bool, usize) {
    let gateway_rank = subnet.and_then(|net| default_gateways.iter().position(|gw| net.contains(gw)));
    (Some(ip) != active, gateway_rank.unwrap_or(usize::MAX))
}

/// Enumerates clean local endpoints, putting active outbound global IPv6 and
/// physical default-gateway IPv4 addresses first so multi-NIC / Docker / proxy-TUN
/// machines (`FlClash`, `Mihomo`, `Sing-box`, `EasyTier`, `WSL`) never hijack real egress routes.
pub fn discover_local_endpoints(overlay: Ipv4Net, allow_loopback: bool) -> LocalNetEnv {
    let mut env = LocalNetEnv {
        gateways: os_default_gateways(),
        ..Default::default()
    };
    let active_v4 = probe_outbound_v4();
    let active_v6 = probe_outbound_v6();
    #[cfg(not(windows))]
    let default_gateway_count = env.gateways.len();

    let mut v6_phys = Vec::new();
    let mut phys_v4_entries: Vec<(Ipv4Addr, String, Option<Ipv4Net>, Option<u32>)> = Vec::new();
    let mut v4_fallback = Vec::new();

    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for iface in interfaces {
            let ip = iface.ip();
            if ip.is_unspecified() || ip.is_multicast() || is_fake_ip(ip) || ip.is_loopback() {
                continue;
            }
            let virtual_if = is_virtual_adapter(&iface.name);
            match iface.addr {
                if_addrs::IfAddr::V4(v4_if) => {
                    let v4 = v4_if.ip;
                    if overlay.contains(&v4) || v4.is_link_local() {
                        continue;
                    }
                    if virtual_if {
                        if !v4_fallback.contains(&v4) {
                            v4_fallback.push(v4);
                        }
                        continue;
                    }
                    let prefix = u32::from(v4_if.netmask).leading_ones() as u8;
                    let subnet = (16..=30)
                        .contains(&prefix)
                        .then(|| Ipv4Net::new(v4, prefix).ok().map(|n| n.trunc()))
                        .flatten();
                    if let Some(net) = subnet {
                        if !env.lan_subnets.contains(&net) && env.lan_subnets.len() < 12 {
                            env.lan_subnets.push(net);
                        }
                        for candidate in subnet_gateway_candidates(v4, net) {
                            if !env.gateways.contains(&candidate) {
                                env.gateways.push(candidate);
                            }
                        }
                    }
                    if !phys_v4_entries.iter().any(|(existing, _, _, _)| *existing == v4) {
                        let if_idx = ipv4_if_index(v4);
                        phys_v4_entries.push((v4, iface.name.clone(), subnet, if_idx));
                    }
                }
                if_addrs::IfAddr::V6(v6_if) => {
                    let v6 = v6_if.ip;
                    if !virtual_if && usable_global_v6(v6) && !v6_phys.contains(&v6) {
                        v6_phys.push(v6);
                    }
                }
            }
        }
    }

    // Windows can rank physical default routes by interface index. Android cellular
    // interfaces may have a /32 and no visible gateway while a tethering interface has
    // a /24. Gateway guesses for UPnP cannot tell which interface carries Internet traffic.
    #[cfg(windows)]
    let win_routes = windows_default_routes_v4();
    phys_v4_entries.sort_by_key(|(v4, _, subnet, if_idx)| {
        #[cfg(windows)]
        {
            let _ = subnet;
            let route_rank = if_idx.and_then(|idx| win_routes.iter().position(|&(_, _, i)| i == idx));
            (route_rank.unwrap_or(usize::MAX), Some(*v4) != active_v4)
        }
        #[cfg(not(windows))]
        {
            let _ = if_idx;
            unix_egress_rank(*v4, *subnet, active_v4, &env.gateways[..default_gateway_count])
        }
    });

    let mut v4_phys: Vec<Ipv4Addr> = phys_v4_entries.iter().map(|(v4, _, _, _)| *v4).collect();
    let has_real_phys = !v4_phys.is_empty();
    if !has_real_phys {
        if let Some(v4) = active_v4.filter(|v4| !overlay.contains(v4)) {
            v4_phys.push(v4);
        }
        for v4 in v4_fallback.into_iter().take(4) {
            if !v4_phys.contains(&v4) {
                v4_phys.push(v4);
            }
        }
    }

    let mut v6_list = Vec::new();
    if let Some(v6) = active_v6.filter(|v6| v6_phys.is_empty() || v6_phys.contains(v6)) {
        v6_list.push(v6);
    }
    for v6 in v6_phys {
        if !v6_list.contains(&v6) {
            v6_list.push(v6);
        }
    }

    // Interleave active global IPv6 first, then physical IPv4s, then remaining global IPv6s.
    if let Some(&first_v6) = v6_list.first() {
        env.local_ips.push(IpAddr::V6(first_v6));
    }
    for &v4 in &v4_phys {
        if env.local_ips.len() < 18 && !env.local_ips.contains(&IpAddr::V4(v4)) {
            env.local_ips.push(IpAddr::V4(v4));
        }
    }
    for &v6 in v6_list.iter().skip(1) {
        if env.local_ips.len() < 18 && !env.local_ips.contains(&IpAddr::V6(v6)) {
            env.local_ips.push(IpAddr::V6(v6));
        }
    }
    if allow_loopback && !env.local_ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)) {
        env.local_ips.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    if !allow_loopback && has_real_phys {
        if let Some((_, name, _, if_idx)) = phys_v4_entries.first() {
            env.primary_if_v4 = *if_idx;
            env.primary_if_name = Some(name.clone());
        }
    }
    env.physical_v4 = v4_phys;
    env
}

/// Returns the primary physical IPv4 address for standalone probes/diagnostics.
pub fn default_physical_v4() -> Option<Ipv4Addr> {
    let dummy = Ipv4Net::new(Ipv4Addr::new(100, 127, 255, 0), 24)
        .unwrap()
        .trunc();
    discover_local_endpoints(dummy, false)
        .physical_v4
        .into_iter()
        .next()
}

/// Disables Winsock's `SIO_UDP_CONNRESET` behavior on Windows UDP sockets so
/// incoming ICMP Port Unreachable replies during high-rate hole-punching sweeps
/// do not wake `recv_from` with spurious `WSAECONNRESET` (`10054`) errors.
pub fn disable_windows_udp_connreset(socket: &Socket) {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn WSAIoctl(
                s: usize,
                dwIoControlCode: u32,
                lpvInBuffer: *const core::ffi::c_void,
                cbInBuffer: u32,
                lpvOutBuffer: *mut core::ffi::c_void,
                cbOutBuffer: u32,
                lpcbBytesReturned: *mut u32,
                lpOverlapped: *mut core::ffi::c_void,
                lpCompletionRoutine: *const core::ffi::c_void,
            ) -> i32;
        }
        const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
        let enable: u32 = 0;
        let mut returned: u32 = 0;
        unsafe {
            let _ = WSAIoctl(
                socket.as_raw_socket() as usize,
                SIO_UDP_CONNRESET,
                (&raw const enable).cast(),
                core::mem::size_of::<u32>() as u32,
                core::ptr::null_mut(),
                0,
                &raw mut returned,
                core::ptr::null_mut(),
                core::ptr::null(),
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = socket;
    }
}

/// Pins an IPv4 or dual-stack (`AF_INET6` with `IPV6_V6ONLY = 0`) socket's IPv4 egress
/// directly to the physical NIC in the OS kernel (`IP_UNICAST_IF` on Windows, `IP_BOUND_IF`
/// on macOS, opportunistic `SO_BINDTODEVICE` on Linux).
///
/// On Windows, `bind("172.25.1.162:0")` alone is NOT enough when `FlClash` / `Mihomo` /
/// `Sing-box` TUN installs `0.0.0.0/1` + `128.0.0.0/1` routes: Windows' weak-host routing
/// still forwards packets into the virtual TUN unless `IP_UNICAST_IF` (in network byte order!)
/// explicitly pins the physical interface index. Never applied to loopback sockets/targets.
pub fn bind_socket_to_physical_v4(
    socket: &Socket,
    physical_ip: Option<Ipv4Addr>,
    if_index_hint: Option<u32>,
) {
    if physical_ip.is_some_and(|ip| ip.is_loopback()) {
        return;
    }
    let if_idx = if_index_hint.or_else(|| {
        physical_ip
            .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
            .and_then(ipv4_if_index)
    });
    #[cfg(windows)]
    if let Some(idx) = if_idx.filter(|&i| i != 0) {
        use std::os::windows::io::AsRawSocket;
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn setsockopt(
                s: usize,
                level: i32,
                optname: i32,
                optval: *const u8,
                optlen: i32,
            ) -> i32;
        }
        const IPPROTO_IP: i32 = 0;
        const IP_UNICAST_IF: i32 = 31;
        let net_order = idx.to_be_bytes();
        unsafe {
            let _ = setsockopt(
                socket.as_raw_socket() as usize,
                IPPROTO_IP,
                IP_UNICAST_IF,
                net_order.as_ptr(),
                net_order.len() as i32,
            );
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(idx) = if_idx.filter(|&i| i != 0) {
        use std::os::fd::AsRawFd;
        const IP_BOUND_IF: libc::c_int = 25;
        unsafe {
            let _ = libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                IP_BOUND_IF,
                (&raw const idx).cast(),
                core::mem::size_of::<u32>() as libc::socklen_t,
            );
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = if_idx;
        if let Some(ip) = physical_ip.filter(|ip| !ip.is_unspecified() && !ip.is_loopback()) {
            if let Ok(interfaces) = if_addrs::get_if_addrs() {
                if let Some(iface) = interfaces
                    .into_iter()
                    .find(|i| i.ip() == IpAddr::V4(ip) && !is_virtual_adapter(&i.name))
                {
                    if !iface.name.is_empty() && !iface.name.contains('\0') {
                        use std::os::fd::AsRawFd;
                        let mut c_name = Vec::with_capacity(iface.name.len() + 1);
                        c_name.extend_from_slice(iface.name.as_bytes());
                        c_name.push(0);
                        unsafe {
                            let _ = libc::setsockopt(
                                socket.as_raw_fd(),
                                libc::SOL_SOCKET,
                                libc::SO_BINDTODEVICE,
                                c_name.as_ptr().cast(),
                                c_name.len() as libc::socklen_t,
                            );
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = (socket, if_idx);
    }
}

/// Binds an IPv4 UDP socket to a specific physical NIC IPv4 and pins its kernel egress
/// interface (`IP_UNICAST_IF` / `IP_BOUND_IF`) so STUN & hole-punching packets completely
/// bypass virtual proxy TUN (`FlClash` / `Mihomo` / `Sing-box`) default routes.
pub fn bind_udp_v4_on(physical_ip: Option<Ipv4Addr>) -> io::Result<UdpSocket> {
    let try_bind = |ip: Ipv4Addr, pin_if: bool| -> io::Result<UdpSocket> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        disable_windows_udp_connreset(&socket);
        if pin_if && !ip.is_unspecified() && !ip.is_loopback() {
            bind_socket_to_physical_v4(&socket, Some(ip), None);
        }
        socket.set_nonblocking(true)?;
        let _ = socket.set_recv_buffer_size(1024 * 1024);
        let _ = socket.set_send_buffer_size(1024 * 1024);
        socket.bind(&SocketAddr::new(IpAddr::V4(ip), 0).into())?;
        UdpSocket::from_std(socket.into())
    };
    if let Some(ip) = physical_ip.filter(|ip| !ip.is_unspecified() && !ip.is_loopback()) {
        if let Ok(sock) = try_bind(ip, true) {
            return Ok(sock);
        }
    }
    try_bind(Ipv4Addr::UNSPECIFIED, false)
}

/// Connects an outbound TCP stream pinned directly to the physical NIC (`IP_UNICAST_IF` /
/// `IP_BOUND_IF`), preventing local TUN proxies (`FlClash` / `Sing-box`) from intercepting
/// P2P TCP dials, DNS fallback queries, or relay connections with 1ms fake `SYN-ACK`s.
pub async fn connect_tcp_direct(
    target: SocketAddr,
    physical_v4: Option<Ipv4Addr>,
    if_index_v4: Option<u32>,
) -> io::Result<TcpStream> {
    if target.ip().is_loopback()
        || target.is_ipv6()
        || (physical_v4.is_none() && if_index_v4.is_none())
    {
        return TcpStream::connect(target).await;
    }
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    let _ = socket.set_tcp_nodelay(true);
    socket.set_nonblocking(true)?;
    bind_socket_to_physical_v4(&socket, physical_v4, if_index_v4);
    let bind_ip = physical_v4
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    if socket
        .bind(&SocketAddr::new(IpAddr::V4(bind_ip), 0).into())
        .is_err()
        && bind_ip != Ipv4Addr::UNSPECIFIED
    {
        socket.bind(&SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).into())?;
    }
    let tcp_sock = tokio::net::TcpSocket::from_std_stream(socket.into());
    tcp_sock.connect(target).await
}

/// Sends a single UDP datagram with a custom IPv4 TTL (used for low-TTL local-NAT
/// pinhole creation that expires in transit before provoking remote CGNAT ICMP errors),
/// immediately restoring the default TTL (`64`).
pub async fn send_udp_with_ttl(
    socket: &UdpSocket,
    bytes: &[u8],
    target: SocketAddr,
    ttl: u32,
) -> io::Result<usize> {
    let sock_ref = SockRef::from(socket);
    let _ = sock_ref.set_ttl_v4(ttl.clamp(1, 64));
    let res = socket.send_to(bytes, target).await;
    let _ = sock_ref.set_ttl_v4(64);
    res
}

/// Encodes a minimal RFC 1035 standard query for `qtype` (`1` = A, `28` = AAAA).
pub fn encode_dns_query(txid: u16, host: &str, qtype: u16) -> Option<Vec<u8>> {
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Some(pkt)
}

fn skip_dns_name(msg: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumped = false;
    let mut end_offset = 0usize;
    for _ in 0..32 {
        let len = *msg.get(offset)?;
        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            return Some(end_offset);
        }
        if (len & 0xC0) == 0xC0 {
            let b2 = *msg.get(offset + 1)? as usize;
            let ptr = (((len as usize) & 0x3F) << 8) | b2;
            if ptr >= msg.len() {
                return None;
            }
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
        } else if (len & 0xC0) == 0 {
            offset = offset.checked_add(1 + len as usize)?;
            if offset > msg.len() {
                return None;
            }
        } else {
            return None;
        }
    }
    None
}

/// Parses RFC 1035 DNS `A` (`1`) and `AAAA` (`28`) answer records, rejecting
/// mismatched transaction IDs, non-zero RCODEs, and Fake-IP (`198.18.0.0/15`).
pub fn decode_dns_response(msg: &[u8], expected_txid: u16) -> Vec<IpAddr> {
    if msg.len() < 12 {
        return Vec::new();
    }
    let txid = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if txid != expected_txid || (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(msg, pos) else {
            return Vec::new();
        };
        if next + 4 > msg.len() {
            return Vec::new();
        }
        pos = next + 4;
    }
    let mut out = Vec::new();
    for _ in 0..ancount.min(32) {
        let Some(next) = skip_dns_name(msg, pos) else {
            break;
        };
        if next + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[next], msg[next + 1]]);
        let rclass = u16::from_be_bytes([msg[next + 2], msg[next + 3]]);
        let rdlen = u16::from_be_bytes([msg[next + 8], msg[next + 9]]) as usize;
        let rdata_start = next + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            break;
        };
        if rdata_end > msg.len() {
            break;
        }
        if rclass == 1 {
            if rtype == 1 && rdlen == 4 {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    msg[rdata_start],
                    msg[rdata_start + 1],
                    msg[rdata_start + 2],
                    msg[rdata_start + 3],
                ));
                if discovery::public_ip(ip) && !is_fake_ip(ip) && !out.contains(&ip) {
                    out.push(ip);
                }
            } else if rtype == 28 && rdlen == 16 {
                let bytes: [u8; 16] = msg[rdata_start..rdata_end].try_into().unwrap();
                let ip = IpAddr::V6(Ipv6Addr::from(bytes));
                if discovery::public_ip(ip) && !is_fake_ip(ip) && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        pos = rdata_end;
    }
    out
}

async fn query_dns_udp(
    server: SocketAddr,
    host: &str,
    qtype: u16,
    physical_ip: Option<Ipv4Addr>,
) -> Vec<IpAddr> {
    let txid: u16 = rand::thread_rng().r#gen();
    let Some(query) = encode_dns_query(txid, host, qtype) else {
        return Vec::new();
    };
    let Ok(socket) = bind_udp_v4_on(physical_ip) else {
        return Vec::new();
    };
    if socket.send_to(&query, server).await.is_err() {
        return Vec::new();
    }
    let mut buf = [0u8; 1500];
    let Ok(Ok((n, from))) =
        tokio::time::timeout(Duration::from_millis(900), socket.recv_from(&mut buf)).await
    else {
        return Vec::new();
    };
    if from.ip() != server.ip() {
        return Vec::new();
    }
    decode_dns_response(&buf[..n], txid)
}

async fn query_dns_tcp(
    server: SocketAddr,
    host: &str,
    qtype: u16,
    physical_ip: Option<Ipv4Addr>,
) -> Vec<IpAddr> {
    let txid: u16 = rand::thread_rng().r#gen();
    let Some(query) = encode_dns_query(txid, host, qtype) else {
        return Vec::new();
    };
    let io = async {
        let mut stream = connect_tcp_direct(server, physical_ip, None).await?;
        let _ = stream.set_nodelay(true);
        let len = (query.len() as u16).to_be_bytes();
        stream.write_all(&len).await?;
        stream.write_all(&query).await?;
        let mut rlen_buf = [0u8; 2];
        stream.read_exact(&mut rlen_buf).await?;
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        if !(12..=4096).contains(&rlen) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad dns length"));
        }
        let mut body = vec![0u8; rlen];
        stream.read_exact(&mut body).await?;
        Ok::<Vec<IpAddr>, io::Error>(decode_dns_response(&body, txid))
    };
    tokio::time::timeout(Duration::from_millis(1200), io)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

fn split_host_port(host_port: &str) -> Option<(&str, u16)> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        return Some((host, port_part.parse().ok()?));
    }
    let (host, port_part) = host_port.rsplit_once(':')?;
    Some((host, port_part.parse().ok()?))
}

/// Resolves `host:port` to clean public `SocketAddr`s, automatically bypassing
/// Fake-IP (`198.18.0.0/15`) or poisoned local DNS via direct UDP/TCP RFC 1035 queries.
pub async fn resolve_clean(host_port: &str, physical_ip: Option<Ipv4Addr>) -> Vec<SocketAddr> {
    if let Ok(addr) = host_port.parse::<SocketAddr>() {
        if discovery::public_ip(addr.ip()) && !is_fake_ip(addr.ip()) {
            return vec![addr];
        }
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Ok(Ok(resolved)) =
        tokio::time::timeout(Duration::from_millis(1200), tokio::net::lookup_host(host_port)).await
    {
        for addr in resolved {
            let addr = crate::transport::canonical(addr);
            if discovery::public_ip(addr.ip()) && !is_fake_ip(addr.ip()) && !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    if !out.is_empty() {
        return out;
    }
    let Some((host, port)) = split_host_port(host_port) else {
        return out;
    };
    let mut set = HashSet::new();
    let mut tasks = tokio::task::JoinSet::new();
    for &dns in PUBLIC_DNS_V4.iter().take(3) {
        let h1 = host.to_string();
        tasks.spawn(async move { query_dns_udp(dns, &h1, 1, physical_ip).await });
        let h2 = host.to_string();
        tasks.spawn(async move { query_dns_udp(dns, &h2, 28, physical_ip).await });
    }
    while let Some(res) = tasks.join_next().await {
        if let Ok(ips) = res {
            for ip in ips {
                let sa = SocketAddr::new(ip, port);
                if set.insert(sa) {
                    out.push(sa);
                }
            }
        }
    }
    if out.is_empty() {
        for &dns in PUBLIC_DNS_V4.iter().take(2) {
            for qtype in [1u16, 28u16] {
                for ip in query_dns_tcp(dns, host, qtype, physical_ip).await {
                    let sa = SocketAddr::new(ip, port);
                    if set.insert(sa) {
                        out.push(sa);
                    }
                }
            }
            if !out.is_empty() {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_cellular_source_precedes_tethering_subnet() {
        let cell = Ipv4Addr::new(10, 59, 201, 157);
        let hotspot = Ipv4Addr::new(10, 102, 214, 134);
        let subnet = Ipv4Net::new(hotspot, 24).unwrap().trunc();
        for gateways in [vec![], vec![Ipv4Addr::new(10, 102, 214, 1)]] {
            assert!(unix_egress_rank(cell, None, Some(cell), &gateways)
                < unix_egress_rank(hotspot, Some(subnet), Some(cell), &gateways));
        }
    }

    #[test]
    fn fake_ip_and_virtual_adapters_are_filtered() {
        assert!(is_fake_ip("198.18.0.15".parse().unwrap()));
        assert!(is_fake_ip("198.19.255.254".parse().unwrap()));
        assert!(!is_fake_ip("198.51.100.10".parse().unwrap()));
        assert!(is_virtual_adapter("Clash"));
        assert!(is_virtual_adapter("Mihomo-TUN"));
        assert!(is_virtual_adapter("utun4"));
        assert!(is_virtual_adapter("vEthernet (WSL)"));
        assert!(!is_virtual_adapter("Ethernet"));
        assert!(!is_virtual_adapter("Wi-Fi"));
        assert!(!is_virtual_adapter("wlan0"));
    }

    #[test]
    fn dns_codec_parses_compressed_answers_and_drops_fake_ip() {
        let q = encode_dns_query(0x4242, "stun.cloudflare.com", 1).unwrap();
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x4242u16.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response, no error
        resp.extend_from_slice(&1u16.to_be_bytes()); // QD=1
        resp.extend_from_slice(&2u16.to_be_bytes()); // AN=2
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&q[12..]); // question section

        // Answer 1: Fake-IP 198.18.0.99 (must be rejected!)
        resp.extend_from_slice(&[0xC0, 0x0C]); // compressed name pointer to offset 12
        resp.extend_from_slice(&1u16.to_be_bytes()); // A
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[198, 18, 0, 99]);

        // Answer 2: Clean public IP 162.159.207.0 (must be accepted!)
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[162, 159, 207, 0]);

        let parsed = decode_dns_response(&resp, 0x4242);
        assert_eq!(parsed, vec!["162.159.207.0".parse::<IpAddr>().unwrap()]);

        // Loop compression pointer must fail closed without infinite loop.
        let looped = [
            0x11, 0x22, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1,
        ];
        assert!(decode_dns_response(&looped, 0x1122).is_empty());
    }

    #[test]
    fn subnet_gateways_handle_slash16_slash24_and_os_route_table() {
        let net16 = Ipv4Net::new("172.16.5.20".parse().unwrap(), 16)
            .unwrap()
            .trunc();
        let gws16 = subnet_gateway_candidates("172.16.5.20".parse().unwrap(), net16);
        assert_eq!(
            gws16,
            vec![
                "172.16.0.1".parse::<Ipv4Addr>().unwrap(),
                "172.16.5.1".parse::<Ipv4Addr>().unwrap(),
                "172.16.255.254".parse::<Ipv4Addr>().unwrap(),
                "172.16.5.254".parse::<Ipv4Addr>().unwrap(),
            ]
        );

        let net24 = Ipv4Net::new("192.168.50.10".parse().unwrap(), 24)
            .unwrap()
            .trunc();
        let gws24 = subnet_gateway_candidates("192.168.50.10".parse().unwrap(), net24);
        assert_eq!(
            gws24,
            vec![
                "192.168.50.1".parse::<Ipv4Addr>().unwrap(),
                "192.168.50.254".parse::<Ipv4Addr>().unwrap(),
            ]
        );

        for gw in os_default_gateways() {
            assert!(!gw.is_unspecified());
            assert!(!gw.is_loopback());
            assert!(!is_fake_ip(IpAddr::V4(gw)));
        }

        let overlay = Ipv4Net::new("100.127.255.0".parse().unwrap(), 24)
            .unwrap()
            .trunc();
        let lo_env = discover_local_endpoints(overlay, true);
        assert!(
            lo_env.primary_if_v4.is_none(),
            "loopback test mode must never pin IP_UNICAST_IF"
        );
        let prod_env = discover_local_endpoints(overlay, false);
        for &ip in &prod_env.physical_v4 {
            assert!(!is_fake_ip(IpAddr::V4(ip)));
            assert!(!ip.is_loopback());
        }
        if let Some(&first_v4) = prod_env.physical_v4.first() {
            if let Some(idx) = ipv4_if_index(first_v4) {
                assert!(idx > 0);
            }
        }
    }
}
