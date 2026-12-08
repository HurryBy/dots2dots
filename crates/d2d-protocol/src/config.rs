use anyhow::{Context, Result, bail};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use url::Url;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IpMode {
    Dhcp,
    Static,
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
    }
}

/// This object contains a password. Never log it or serialize it into diagnostics.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeConfig {
    pub relay: String,
    pub network: String,
    pub password: String,
    pub node_name: String,
    pub ip: IpConfig,
    pub no_tun: bool,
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
            network: String::new(),
            password: String::new(),
            node_name: "我的设备".into(),
            ip: IpConfig::default(),
            no_tun: false,
            transport: None,
            allow_loopback_candidates: false,
            identity_path: None,
            android_tun_fd: None,
        }
    }
}

impl NodeConfig {
    pub fn relay_url(&self) -> Result<Url> {
        let raw = self.relay.trim();
        let raw = if raw.contains("://") {
            raw.to_owned()
        } else {
            let authority = raw
                .split(&['/', '?', '#'][..])
                .next()
                .unwrap_or(raw);
            let is_non_tls_ip = if let Some(rest) = authority.strip_prefix('[') {
                if let Some((v6, after)) = rest.split_once(']') {
                    v6.parse::<std::net::Ipv6Addr>().is_ok()
                        && after != ":443"
                        && !after.is_empty()
                } else {
                    false
                }
            } else if let Some((h, port_str)) = authority.rsplit_once(':') {
                h.parse::<Ipv4Addr>().is_ok()
                    && port_str.parse::<u16>().is_ok_and(|p| p != 443)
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

    pub fn validate(&self) -> Result<()> {
        self.relay_url()?;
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
    fn normalizes_relay() {
        let c = NodeConfig {
            relay: "https://relay.example.org".into(),
            ..Default::default()
        };
        assert_eq!(
            c.relay_url().unwrap().as_str(),
            "wss://relay.example.org/connect"
        );
        let ip_relay = NodeConfig {
            relay: "117.72.222.251:6969".into(),
            ..Default::default()
        };
        assert_eq!(
            ip_relay.relay_url().unwrap().as_str(),
            "ws://117.72.222.251:6969/connect"
        );
    }
}
