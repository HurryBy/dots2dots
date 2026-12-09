//! A short-lived privileged helper passes only a configured TUN/TAP descriptor.
//! The webview and networking engine retain the user's ordinary privileges.
use anyhow::{Context, Result, ensure};
use d2d_protocol::{
    Ipv6Net, MTU,
    config::{IpConfig, IpMode},
    frame::parse_mac,
};
use nix::sys::socket::{self, ControlMessage, ControlMessageOwned, MsgFlags, sockopt};
use std::{
    io::{IoSlice, IoSliceMut},
    net::Ipv4Addr,
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd},
        unix::{fs::MetadataExt, net::UnixStream},
    },
    path::{Path, PathBuf},
    time::Duration,
};

pub fn serve(
    socket_path: &Path,
    address: Ipv4Addr,
    cidr: &str,
    ipv6: Option<&str>,
    tap: bool,
    mac: Option<&str>,
    bridge: Option<&str>,
) -> Result<()> {
    ensure!(nix::unistd::geteuid().is_root(), "TUN helper requires root");
    let ip = IpConfig {
        mode: IpMode::Static,
        cidr: cidr.parse()?,
        address: Some(address),
        ..Default::default()
    };
    ip.validate()?;
    let caller = std::env::var("PKEXEC_UID")
        .unwrap_or_else(|_| "0".into())
        .parse::<u32>()?;
    let parent = socket_path.parent().context("missing socket directory")?;
    let meta = std::fs::symlink_metadata(parent)?;
    ensure!(
        meta.is_dir() && meta.uid() == caller && meta.mode() & 0o077 == 0,
        "unsafe helper socket directory"
    );
    let meta = std::fs::symlink_metadata(socket_path)?;
    ensure!(meta.uid() == caller, "helper socket owner mismatch");
    let stream = UnixStream::connect(socket_path)?;
    let credentials = socket::getsockopt(&stream, sockopt::PeerCredentials)?;
    ensure!(credentials.uid() == caller, "helper peer UID mismatch");
    let name = format!("{}{}", if tap { "d2dtap" } else { "d2d" }, address.octets()[3]);
    let mut builder = tun_rs::DeviceBuilder::new()
        .name(name.clone())
        .mtu(MTU)
        .ipv4(address, ip.cidr.prefix_len(), None);
    if let Some(v6_str) = ipv6 {
        let v6_net: Ipv6Net = v6_str.parse()?;
        builder = builder.ipv6(v6_net.addr(), v6_net.prefix_len());
    }
    if tap {
        builder = builder.layer(tun_rs::Layer::L2);
        if let Some(mac_str) = mac {
            builder = builder.mac_addr(parse_mac(mac_str)?);
        }
    }
    let device = builder.build_sync()?;
    if tap {
        if let Some(br) = bridge.map(str::trim).filter(|b| !b.is_empty()) {
            ensure!(
                br.len() <= 32
                    && br
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
                "invalid bridge interface name"
            );
            let status = std::process::Command::new("ip")
                .args(["link", "set", "dev", &name, "master", br])
                .status()
                .context("failed to invoke ip link set master")?;
            ensure!(status.success(), "无法将 TAP 接口挂载到网桥 {br}");
        }
    }
    let descriptors = [device.as_raw_fd()];
    let data = [IoSlice::new(b"D2DF")];
    let sent = socket::sendmsg::<()>(
        stream.as_raw_fd(),
        &data,
        &[ControlMessage::ScmRights(&descriptors)],
        MsgFlags::empty(),
        None,
    )?;
    ensure!(sent == 4, "failed to transfer TUN descriptor");
    Ok(())
}

pub async fn open(
    address: Ipv4Addr,
    cidr: String,
    ipv6: Option<(std::net::Ipv6Addr, u8)>,
    tap: bool,
    mac: [u8; 6],
    bridge: Option<String>,
) -> Result<tun_rs::AsyncDevice> {
    let temp = tempfile::Builder::new().prefix("dots2dots-").tempdir()?;
    let socket_path = temp.path().join("tun.sock");
    let listener = tokio::net::UnixListener::bind(&socket_path)?;
    let executable = std::env::current_exe()?;
    let helper: PathBuf = executable
        .parent()
        .context("missing executable directory")?
        .join("d2d");
    ensure!(
        helper.is_file(),
        "找不到同目录的 d2d 权限助手；请安装完整 Linux 包"
    );
    let mut cmd = tokio::process::Command::new("pkexec");
    cmd.arg(&helper)
        .arg("tun-fd")
        .arg("--socket")
        .arg(&socket_path)
        .arg("--address")
        .arg(address.to_string())
        .arg("--cidr")
        .arg(&cidr);
    if let Some((v6_addr, v6_prefix)) = ipv6 {
        cmd.arg("--ipv6").arg(format!("{v6_addr}/{v6_prefix}"));
    }
    if tap {
        cmd.arg("--tap")
            .arg("--mac")
            .arg(d2d_protocol::frame::format_mac(mac));
        if let Some(br) = bridge.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            cmd.arg("--bridge").arg(br);
        }
    }
    let mut child = cmd
        .kill_on_drop(true)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("启动权限助手失败：请安装 polkit/pkexec")?;
    let accept = tokio::time::timeout(Duration::from_secs(120), listener.accept());
    let stream = tokio::select! {
        result=accept=>result.context("管理员授权超时")??.0,
        status=child.wait()=>{ensure!(status?.success(),"管理员授权被取消，或权限助手启动失败");tokio::time::timeout(Duration::from_secs(2),listener.accept()).await??.0}
    };
    let stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let fd = tokio::task::spawn_blocking(move || -> Result<OwnedFd> {
        let credentials = socket::getsockopt(&stream, sockopt::PeerCredentials)?;
        ensure!(
            credentials.uid() == 0,
            "TUN descriptor was not supplied by root"
        );
        let mut marker = [0u8; 4];
        let mut data = [IoSliceMut::new(&mut marker)];
        let mut control = nix::cmsg_space!([i32; 4]);
        let msg = socket::recvmsg::<()>(
            stream.as_raw_fd(),
            &mut data,
            Some(&mut control),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )?;
        let truncated = msg
            .flags
            .intersects(MsgFlags::MSG_CTRUNC | MsgFlags::MSG_TRUNC);
        let bytes = msg.bytes;
        let mut descriptors = Vec::new();
        for c in msg.cmsgs()? {
            if let ControlMessageOwned::ScmRights(fds) = c {
                for fd in fds {
                    descriptors.push(unsafe { OwnedFd::from_raw_fd(fd) });
                }
            }
        }
        ensure!(
            !truncated && bytes == 4 && marker == *b"D2DF" && descriptors.len() == 1,
            "invalid TUN descriptor response"
        );
        Ok(descriptors.pop().unwrap())
    })
    .await??;
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    // SAFETY: only an authenticated root helper's owned TUN descriptor reaches here.
    unsafe { tun_rs::AsyncDevice::from_fd(fd.into_raw_fd()) }.context("无法接管 TUN 接口")
}
