use crate::transport::NetworkEvent;
#[cfg(feature = "tun")]
use anyhow::Context;
use anyhow::Result;
#[cfg(feature = "tun")]
use d2d_protocol::{ETHERNET_MTU, MTU};
#[cfg(all(feature = "tun", not(target_os = "android")))]
use d2d_protocol::config::TunnelMode;
use d2d_protocol::config::NodeConfig;
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(feature = "tun")]
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub struct DeviceHandle {
    pub name: String,
    pub is_tap: bool,
    pub writer: mpsc::Sender<Vec<u8>>,
}

#[cfg(feature = "tun")]
pub async fn open(
    config: &NodeConfig,
    address: Ipv4Addr,
    ipv6: Option<(Ipv6Addr, u8)>,
    mac: [u8; 6],
    events: mpsc::Sender<NetworkEvent>,
    cancel: CancellationToken,
) -> Result<DeviceHandle> {
    #[cfg(target_os = "android")]
    let is_tap = false;
    #[cfg(not(target_os = "android"))]
    let is_tap = config.dev_mode == TunnelMode::Tap;

    #[cfg(target_os = "android")]
    let _ = (address, ipv6, mac);
    #[cfg(target_os = "android")]
    let device = {
        let fd = config
            .android_tun_fd
            .context("Android VPN 尚未获得系统授权")?;
        // Duplicate the Java-owned descriptor. Rust closes only its own duplicate.
        let owned = unsafe { libc::dup(fd) };
        if owned < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        unsafe { tun_rs::AsyncDevice::from_fd(owned) }.context("无法打开 Android VPN 接口")?
    };
    #[cfg(not(target_os = "android"))]
    let device = {
        let interface_name = if cfg!(target_os = "windows") {
            format!(
                "Dots2Dots-{}{}",
                if is_tap { "TAP-" } else { "" },
                address.octets()[3]
            )
        } else if cfg!(target_os = "macos") {
            "utun".to_string()
        } else {
            format!("{}{}", if is_tap { "d2dtap" } else { "d2d" }, address.octets()[3])
        };
        #[cfg(target_os = "linux")]
        let use_helper = unsafe { libc::geteuid() } != 0;
        #[cfg(not(target_os = "linux"))]
        let use_helper = false;
        if use_helper {
            #[cfg(target_os = "linux")]
            {
                tokio::select! {
                    _ = cancel.cancelled() => anyhow::bail!("连接已取消"),
                    result = crate::linux_helper::open(
                        address,
                        config.ip.cidr.to_string(),
                        ipv6,
                        is_tap,
                        mac,
                        config.bridge_interface.clone(),
                    ) => result?
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                unreachable!()
            }
        } else {
            let mut builder = tun_rs::DeviceBuilder::new()
                .name(interface_name.clone())
                .mtu(MTU)
                .ipv4(address, config.ip.cidr.prefix_len(), None);
            if let Some((v6_addr, v6_prefix)) = ipv6 {
                builder = builder.ipv6(v6_addr, v6_prefix);
            }
            if is_tap {
                builder = builder.layer(tun_rs::Layer::L2).mac_addr(mac);
            }
            let dev = builder.build_async().context(
                "创建虚拟网卡失败：Windows 请以管理员身份运行；Linux 需要 root 或 CAP_NET_ADMIN",
            )?;
            #[cfg(target_os = "linux")]
            if is_tap {
                if let Some(br) = config
                    .bridge_interface
                    .as_deref()
                    .map(str::trim)
                    .filter(|b| !b.is_empty())
                {
                    let dev_name = dev.name().unwrap_or(interface_name);
                    let output = tokio::process::Command::new("ip")
                        .args(["link", "set", "dev", &dev_name, "master", br])
                        .output()
                        .await
                        .context("无法调用 ip 命令挂载网桥")?;
                    if !output.status.success() {
                        anyhow::bail!(
                            "无法将 TAP 接口挂载到网桥 {br}：{}",
                            String::from_utf8_lossy(&output.stderr)
                        );
                    }
                }
            }
            dev
        }
    };
    #[cfg(target_os = "android")]
    let name = "Dots2Dots VPN".to_string();
    #[cfg(not(target_os = "android"))]
    let name = device.name().unwrap_or_else(|_| "Dots2Dots".into());
    #[cfg(target_os = "windows")]
    if !config.ip.dns.is_empty() {
        for (index, dns) in config.ip.dns.iter().enumerate() {
            let mut cmd = tokio::process::Command::new("netsh.exe");
            cmd.args([
                "interface",
                "ipv4",
                if index == 0 { "set" } else { "add" },
                "dnsservers",
            ])
            .arg(format!("name={name}"))
            .arg(format!("address={dns}"));
            if index == 0 {
                cmd.arg("source=static");
            } else {
                cmd.arg(format!("index={}", index + 1));
            }
            cmd.arg("validate=no");
            let output = cmd.output().await.context("无法设置虚拟网卡 DNS")?;
            if !output.status.success() {
                anyhow::bail!(
                    "虚拟网卡 DNS 设置失败：{}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if !config.ip.dns.is_empty() {
        let result = tokio::process::Command::new("resolvectl")
            .arg("dns")
            .arg(&name)
            .args(config.ip.dns.iter().map(ToString::to_string))
            .output()
            .await;
        match result {
            Ok(o) if o.status.success() => {}
            _ => anyhow::bail!("设置 DNS 需要可用的 systemd-resolved；留空 DNS 可保留系统设置"),
        }
    }

    // Configure split-default routes when an exit node is requested on desktop.
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    if config
        .exit_node
        .as_deref()
        .is_some_and(|e| !e.trim().is_empty())
    {
        configure_exit_routes(&name, address, cancel.clone()).await;
    }

    let max_read = if is_tap {
        ETHERNET_MTU
    } else {
        MTU as usize
    };
    let device = Arc::new(device);
    let reader = device.clone();
    let read_cancel = cancel.clone();
    let read_events = events.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            tokio::select! {
                _ = read_cancel.cancelled() => break,
                result = reader.recv(&mut buf) => match result {
                    Ok(n) if n <= max_read => { let _ = read_events.try_send(NetworkEvent::TunPacket(buf[..n].to_vec())); },
                    Ok(_) => {},
                    Err(e) => { let _ = read_events.send(NetworkEvent::TunClosed(e.to_string())).await; break; }
                }
            }
        }
    });
    let (writer, mut packets) = mpsc::channel::<Vec<u8>>(d2d_protocol::QUEUE_DEPTH);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                packet = packets.recv() => { let Some(packet) = packet else { break; }; if let Err(e) = device.send(&packet).await { let _ = events.send(NetworkEvent::TunClosed(e.to_string())).await; break; } }
            }
        }
    });
    Ok(DeviceHandle {
        name,
        is_tap,
        writer,
    })
}

#[cfg(all(feature = "tun", target_os = "windows"))]
async fn configure_exit_routes(name: &str, address: Ipv4Addr, cancel: CancellationToken) {
    let gw = Ipv4Addr::from(u32::from(address) ^ 1);
    for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
        let _ = tokio::process::Command::new("netsh.exe")
            .args([
                "interface",
                "ipv4",
                "add",
                "route",
                prefix,
                name,
                &gw.to_string(),
                "metric=5",
                "store=active",
            ])
            .output()
            .await;
    }
    let iface = name.to_string();
    tokio::spawn(async move {
        cancel.cancelled().await;
        for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = tokio::process::Command::new("netsh.exe")
                .args(["interface", "ipv4", "delete", "route", prefix, &iface])
                .output()
                .await;
        }
    });
}

#[cfg(all(feature = "tun", target_os = "linux"))]
async fn configure_exit_routes(name: &str, _address: Ipv4Addr, cancel: CancellationToken) {
    for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
        let _ = tokio::process::Command::new("ip")
            .args(["route", "replace", prefix, "dev", name, "metric", "50"])
            .output()
            .await;
    }
    let iface = name.to_string();
    tokio::spawn(async move {
        cancel.cancelled().await;
        for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = tokio::process::Command::new("ip")
                .args(["route", "del", prefix, "dev", &iface])
                .output()
                .await;
        }
    });
}

#[cfg(not(feature = "tun"))]
pub async fn open(
    _: &NodeConfig,
    _: Ipv4Addr,
    _: Option<(Ipv6Addr, u8)>,
    _: [u8; 6],
    _: mpsc::Sender<NetworkEvent>,
    _: CancellationToken,
) -> Result<DeviceHandle> {
    anyhow::bail!("当前构建未启用 TUN 支持")
}
