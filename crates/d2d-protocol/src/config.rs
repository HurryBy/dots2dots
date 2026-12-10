use anyhow::{Context, Result, bail};
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, Ipv6Addr};
use url::Url;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IpMode {
    Dhcp,
    Static,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TunnelMode {
    #[default]
    Tun,
    Tap,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoomAction {
    #[default]
    Auto,
    Create,
    Join,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct IpConfig {
    pub mode: IpMode,
    pub cidr: Ipv4Net,
    pub address: Option<Ipv4Addr>,
    pub pool_start: Option<Ipv4Addr>,
    pub pool_end: Option<Ipv4Addr>,
    pub lease_seconds: u32,
    pub dns: Vec<Ipv4Addr>,
    pub enable_ipv6: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_cidr: Option<Ipv6Net>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_address: Option<Ipv6Addr>,
}

impl Default for IpConfig {
    fn default() -> Self {
        Self {
            mode: IpMode::Dhcp,
            cidr: "10.77.0.0/24".parse().unwrap(),
            address: None,
            pool_start: None,
            pool_end: None,
            lease_seconds: 3600,
            dns: vec![],
            enable_ipv6: true,
            ipv6_cidr: None,
            ipv6_address: None,
        }
    }
}

impl IpConfig {
    pub fn validate(&self) -> Result<()> {
        let prefix = self.cidr.prefix_len();
        if !(16..=29).contains(&prefix) {
            bail!("虚拟网段前缀必须在 /16 到 /29 之间");
        }
        if self.cidr.addr() != self.cidr.network() {
            bail!("CIDR 必须填写网络地址，例如 10.77.0.0/24");
        }
        if !self.cidr.network().is_private() {
            bail!("虚拟网段必须使用 RFC1918 私有 IPv4 地址");
        }
        if !(60..=604800).contains(&self.lease_seconds) {
            bail!("租期必须在 60 到 604800 秒之间");
        }
        let usable = |ip: Ipv4Addr| {
            self.cidr.contains(&ip) && ip != self.cidr.network() && ip != self.cidr.broadcast()
        };
        let (start, end) = self.pool();
        if !usable(start) || !usable(end) || u32::from(start) > u32::from(end) {
            bail!("DHCP 地址池必须位于网段内，且起始地址不大于结束地址");
        }
        if self.mode == IpMode::Static && !self.address.is_some_and(usable) {
            bail!("静态 IP 必须是网段内可用的主机地址");
        }
        if self.dns.len() > 3
            || self
                .dns
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
        {
            bail!("最多填写 3 个有效的 DNS IPv4 地址");
        }
        if let Some(v6) = self.ipv6_cidr {
            if !(48..=112).contains(&v6.prefix_len()) {
                bail!("IPv6 覆盖网段前缀必须在 /48 到 /112 之间");
            }
            if v6.addr() != v6.network() {
                bail!("IPv6 CIDR 必须填写网络前缀地址，例如 fd77:d2d0::/64");
            }
            if (v6.network().octets()[0] & 0xfe) != 0xfc {
                bail!("IPv6 覆盖网段必须使用 ULA 私有地址 (fc00::/7)");
            }
        }
        if let Some(addr6) = self.ipv6_address {
            if (addr6.octets()[0] & 0xfe) != 0xfc || addr6.is_unspecified() || addr6.is_multicast() {
                bail!("静态 IPv6 地址必须使用有效的 ULA 私有地址 (fc00::/7)");
            }
            if let Some(v6) = self.ipv6_cidr {
                if !v6.contains(&addr6) || addr6 == v6.network() {
                    bail!("静态 IPv6 地址必须位于 IPv6 覆盖网段内");
                }
            }
        }
        Ok(())
    }

    pub fn pool(&self) -> (Ipv4Addr, Ipv4Addr) {
        (
            self.pool_start
                .unwrap_or_else(|| (u32::from(self.cidr.network()) + 2).into()),
            self.pool_end
                .unwrap_or_else(|| (u32::from(self.cidr.broadcast()) - 1).into()),
        )
    }

    pub fn same_network_policy(&self, other: &Self) -> bool {
        self.cidr == other.cidr
            && self.pool() == other.pool()
            && self.lease_seconds == other.lease_seconds
            && self.dns == other.dns
            && match (self.ipv6_cidr, other.ipv6_cidr) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    }

    /// Deterministically derives an RFC 4193 ULA /64 prefix for `network_id` unless explicitly overridden.
    pub fn effective_ipv6_net(&self, network_id: &str) -> Option<Ipv6Net> {
        if !self.enable_ipv6 {
            return None;
        }
        if let Some(net) = self.ipv6_cidr {
            return Some(net);
        }
        let digest = Sha256::digest(format!("D2D/1-ipv6:{network_id}").as_bytes());
        let prefix = Ipv6Addr::from([
            0xfd, digest[0], digest[1], digest[2], digest[3], digest[4], 0x00, 0x01, 0, 0, 0, 0, 0,
            0, 0, 0,
        ]);
        Ipv6Net::new(prefix, 64).ok()
    }

    /// Derives a deterministic, collision-free overlay IPv6 address paired with the node's IPv4 lease.
    pub fn overlay_ipv6_for(&self, network_id: &str, ipv4: Ipv4Addr) -> Option<Ipv6Addr> {
        if !self.enable_ipv6 {
            return None;
        }
        if self.mode == IpMode::Static {
            if let Some(addr6) = self.ipv6_address {
                return Some(addr6);
            }
        }
        let net = self.effective_ipv6_net(network_id)?;
        let host_offset = u32::from(ipv4)
            .saturating_sub(u32::from(self.cidr.network()))
            .max(1) as u128;
        Some(Ipv6Addr::from(u128::from(net.network()) | host_offset))
    }
}

/// This object contains a password. Never log it or serialize it into diagnostics.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeConfig {
    pub relay: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<String>,
    pub network: String,
    pub password: String,
    pub node_name: String,
    #[serde(default)]
    pub room_action: RoomAction,
    pub ip: IpConfig,
    pub no_tun: bool,
    #[serde(default)]
    pub dev_mode: TunnelMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_interface: Option<String>,
    #[serde(default)]
    pub advertise_exit_node: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node: Option<String>,
    /// Harness-only override; the normal client always uses adaptive selection.
    pub transport: Option<String>,
    pub allow_loopback_candidates: bool,
    pub identity_path: Option<String>,
    /// Android's VpnService owns this file descriptor until the session ends.
    #[serde(skip)]
    pub android_tun_fd: Option<i32>,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            relay: "ws://127.0.0.1:29800/connect".into(),
            relays: vec![],
            network: String::new(),
            password: String::new(),
            node_name: "我的设备".into(),
            room_action: RoomAction::Auto,
            ip: IpConfig::default(),
            no_tun: false,
            dev_mode: TunnelMode::Tun,
            bridge_interface: None,
            advertise_exit_node: false,
            exit_node: None,
            transport: None,
            allow_loopback_candidates: false,
            identity_path: None,
            android_tun_fd: None,
        }
    }
}

impl NodeConfig {
    pub fn normalize_relay_str(raw: &str) -> Result<Url> {
        let raw = raw.trim();
        if raw.is_empty() {
            bail!("中继地址不能为空");
        }
        let raw = if raw.contains("://") {
            raw.to_owned()
        } else {
            let authority = raw
                .split(&['/', '?', '#'][..])
                .next()
                .unwrap_or(raw);
            let is_non_tls_ip = if let Some(rest) = authority.strip_prefix('[') {
                if let Some((v6, after)) = rest.split_once(']') {
                    v6.parse::<Ipv6Addr>().is_ok() && after != ":443" && !after.is_empty()
                } else {
                    false
                }
            } else if let Some((h, port_str)) = authority.rsplit_once(':') {
                h.parse::<Ipv4Addr>().is_ok() && port_str.parse::<u16>().is_ok_and(|p| p != 443)
            } else {
                authority.parse::<Ipv4Addr>().is_ok()
            };
            if is_non_tls_ip {
                format!("ws://{raw}")
            } else {
                format!("wss://{raw}")
            }
        };
        let mut url = Url::parse(&raw).context("中继地址格式错误")?;
        match url.scheme() {
            "http" => {
                url.set_scheme("ws").unwrap();
            }
            "https" => {
                url.set_scheme("wss").unwrap();
            }
            "ws" | "wss" => {}
            _ => bail!("中继地址须为 ws:// 或 wss:// 地址"),
        }
        if url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {
            bail!("中继地址不能包含用户名或密码");
        }
        if url.path() == "/" || url.path().is_empty() {
            url.set_path("/connect");
        }
        Ok(url)
    }

    pub fn relay_urls(&self) -> Result<Vec<Url>> {
        let mut out = Vec::new();
        for item in self
            .relay
            .split(|c: char| matches!(c, ',' | ';' | '\n' | '\r') || c.is_whitespace())
            .chain(self.relays.iter().map(String::as_str))
        {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let url = Self::normalize_relay_str(trimmed)?;
            if !out.contains(&url) {
                out.push(url);
            }
        }
        if out.is_empty() {
            bail!("至少需要填写一个有效的中继地址");
        }
        if out.len() > 16 {
            bail!("集群中继数量最多支持 16 个");
        }
        Ok(out)
    }

    pub fn relay_url(&self) -> Result<Url> {
        self.relay_urls()?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("至少需要填写一个有效的中继地址"))
    }

    pub fn validate(&self) -> Result<()> {
        self.relay_urls()?;
        if self.network.trim().is_empty() || self.network.len() > 128 {
            bail!("虚拟网络名须为 1–128 字节");
        }
        if self.password.chars().count() < 8 || self.password.len() > 256 {
            bail!("网络密码至少 8 个字符，最多 256 字节");
        }
        if self.node_name.trim().is_empty()
            || self.node_name.len() > 96
            || self.node_name.chars().any(char::is_control)
        {
            bail!("设备名称须为 1–96 字节");
        }
        if let Some(br) = &self.bridge_interface {
            let br = br.trim();
            if !br.is_empty()
                && (br.len() > 32
                    || !br
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            {
                bail!("网桥接口名称须为 1–32 个字母、数字或 -_. 字符");
            }
        }
        if let Some(exit) = &self.exit_node {
            let exit = exit.trim();
            if !exit.is_empty() && (exit.len() > 96 || exit.chars().any(char::is_control)) {
                bail!("互联网出口节点标识须为 1–96 字节有效字符");
            }
        }
        if let Some(t) = &self.transport {
            if ![
                "udp",
                "quic",
                "tcp",
                "peer_relay",
                "relay_udp",
                "relay_quic",
                "relay_tcp",
            ]
            .contains(&t.as_str())
            {
                bail!("未知传输测试选项");
            }
        }
        self.ip.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_network_and_pool() {
        let mut c = IpConfig::default();
        assert!(c.validate().is_ok());
        c.cidr = "8.8.8.0/24".parse().unwrap();
        assert!(c.validate().is_err());
        c.cidr = "10.77.0.1/24".parse().unwrap();
        assert!(c.validate().is_err());
        c.cidr = "10.77.0.0/24".parse().unwrap();
        c.mode = IpMode::Static;
        c.address = Some("10.77.0.255".parse().unwrap());
        assert!(c.validate().is_err());
        c.address = Some("10.77.0.42".parse().unwrap());
        assert!(c.validate().is_ok());
        c.pool_start = Some("10.78.0.2".parse().unwrap());
        assert!(c.validate().is_err());
    }
    #[test]
    fn normalizes_relay_and_cluster_list() {
        let c = NodeConfig {
            relay: "https://relay.example.org, 117.72.222.251:6969".into(),
            relays: vec!["wss://relay.example.org/connect".into()],
            ..Default::default()
        };
        let urls = c.relay_urls().unwrap();
        assert_eq!(urls.len(), 2);
        assert_eq!(urls[0].as_str(), "wss://relay.example.org/connect");
        assert_eq!(urls[1].as_str(), "ws://117.72.222.251:6969/connect");
    }
    #[test]
    fn derives_deterministic_ula_ipv6_addresses() {
        let c = IpConfig::default();
        let net = c.effective_ipv6_net("net-alpha").unwrap();
        assert_eq!(net.prefix_len(), 64);
        let ip_a = c
            .overlay_ipv6_for("net-alpha", "10.77.0.2".parse().unwrap())
            .unwrap();
        let ip_b = c
            .overlay_ipv6_for("net-alpha", "10.77.0.3".parse().unwrap())
            .unwrap();
        assert!(net.contains(&ip_a) && net.contains(&ip_b));
        assert_ne!(ip_a, ip_b);
    }
}
