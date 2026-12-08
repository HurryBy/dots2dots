# Dots2Dots · 点点相连

Rust 网络核心，Tauri 2 + Vue 3 + Element Plus 界面。使用自研 **D2D/1** 覆盖网络协议，将 Windows、Linux、Android 设备接入同一个加密 IPv4 网络。

客户端填写中继地址、网络名、密码，以及默认自动获取、可自行修改的显示名称；本机地址可自动分配，也可配置静态 IP、网段、地址池、租期和 DNS。节点列表、线路、延迟和流量来自真实运行状态。NAT 类型自动检测、只读展示，不需用户填写。

**这是 0.1 版本。没有证据支持“公网 99% 打洞”或“比所有协议快 1000 倍”，本项目不会作这样的承诺。** 测试范围、实际结果和未验证项目见 [交付报告](reports/REPORT.md)。

当前交付 **0.1.6**：加密会话与中继连接可用后，协商期间立即显示“TCP 中继”；详情标识“临时传输”，直连仍按双方协商结果选择。新增握手完成、多套接字准备、打洞计划收发和发现结束诊断，日志中的 64 位会话标识使用字符串以保留精度。详见 [0.1.6 发布说明](reports/RELEASE-0.1.6.md)。

本轮更新 Windows、Linux、Android 客户端；与 0.1.5 兼容。公共 Workers 保持已部署的 **0.1.5**，可直接接收新增日志字段，无需重新部署。中继地址仍填 `wss://dots2dots-relay.hurryos.workers.dev`。0.1.4 及更早客户端仍需升级以兼容命名房间准入。

复现失败时保持双方在线，在任意一端“网络调试”中点击“导出网络日志”。桌面保存到下载目录，Android 弹出系统分享；文件包含 IP/设备与连接元数据，不含密码、密钥或应用内容。中继日志限量保留，建议失败后及时导出。

[Android APK](dist/Dots2Dots-0.1.6-android-arm64-test.apk) · [全部交付](dist/START-HERE.md)。本轮 40 项 Rust、5 项前端检查通过，并完成三平台编译与产物校验。Worker 19 项测试及公网双方日志导出属于 0.1.5 验证记录。本轮没有重新测量性能或实机跨网络打洞率。用户提供的私有日志及对应诊断报告未打包到源码或安装包。

## 运行

Windows 客户端为 `Dots2Dots.exe`，命令行为 `d2d.exe`。创建 Wintun 需要管理员权限，图形客户端会请求系统授权。Windows 驱动已通过 `tun-rs` 嵌入，不需要手动寻找 DLL。WebView2 是 Tauri 的运行依赖。

Linux 图形包面向 Ubuntu 24.04 / 兼容的 x86_64 系统，需要 GTK 3、WebKitGTK 4.1 和 polkit。普通用户启动图形界面；短生命周期的权限助手仅创建 TUN 并传递文件描述符，界面不以 root 运行。另提供静态链接的 Linux 命令行中继。

Android 使用系统 `VpnService`，不需要 root。第一次连接会出现 Android 的 VPN 授权界面。该版本只接管所配置的虚拟网段，默认网关保持原样。

在作为中继的机器运行：

```sh
d2d relay --listen 0.0.0.0:29800 --udp 0.0.0.0:29801 --quic 0.0.0.0:29802
```

同机体验时，客户端中继地址填 `ws://127.0.0.1:29800`。在其他设备填中继机器的实际地址。公网部署请按 [部署指南](docs/DEPLOYMENT.md) 配置 WSS；也可以部署 Cloudflare Workers 版中继。

两个设备填写相同的网络名、密码和 IP 策略，然后点击“连接网络”。连接后可使用节点的虚拟 IP 访问 SSH、HTTP、文件服务等。默认网段为 `10.77.0.0/24`。不要选择与本机已有物理网络重叠的网段。

## 实现范围

- 自研报文、协调消息、地址租约、路径评分、状态机、重连与分片重组。
- 标准 Noise IKpsk2 / X25519 / ChaCha20-Poly1305 / BLAKE2s；Argon2id 派生网络密钥；会话每 120 秒轮换，具有防重放和发送计数器保护。
- **UDP / QUIC 共用同一个 UDP 套接字**，复用 STUN 与双向探测建立的 NAT 映射。TCP 直接尝试已知可达端点。
- 基础直连无健康结果时，有限多套接字映射交换与预测；已通过一类双地址相关映射、严格 IP/端口过滤、顺序分配的回归夹具，不代表任意双对称 NAT。
- IPv4 / IPv6 底层候选；STUN 映射发现、认证探测、有限的相邻端口预测；原生 UDP / QUIC / WebSocket 中继兜底。
- Workers Durable Object 中继，持久化租约和 WebSocket 节点协调。Workers 不监听 UDP；客户端间仍可建立 UDP / QUIC 直连。
- 路径选择结合 RTT、抖动、失败估计和传输代价，连接双方就绪后进行有限发现并共同确认主线路，成功备用连接每 10 秒保活；正常主线路不切换，失效后双方共同选择备用或中继。候选/网络变化只能补充备用，不抢占当前线路。TCP 按现有队列聚合；WebSocket 支持最多 32 个独立密文包的有界批量载体，不设置凑批定时器。
- IPv4 TUN，静态地址冲突检测，DHCP 式租约分配。这里的“DHCP”通过协调协议分配地址，不是在 TUN 上运行传统 UDP 67/68 DHCP 服务。

未实现的功能包括 TAP 二层桥接、IPv6 覆盖地址、互联网出口、多中继集群、任意对称 NAT 保证打洞、TCP 同时打开、生日悖论大范围端口扫描。macOS/iOS 未作为本次交付目标构建或验收。

## 命令行与验证

```sh
d2d config > client.json
# 编辑 client.json，或通过 D2D_PASSWORD 环境变量提供网络密码。
d2d join --config client.json

# 不创建虚拟网卡，只检查协调和端到端网络核心。
d2d join --config client.json --no-tun --json

# 真实套接字、完整 IPv4 数据包、内存 TUN 的可复现性能测试。
d2d bench --seconds 3 --samples 200 --payload 1200 --output benchmark.json

# 管理员/root：系统 ping -> 真实 TUN -> 加密通道 -> 对端 -> 真实 TUN。
d2d verify-tun --output tun-verification.json
```

测试模式强制传输只用于控制实验，图形客户端使用自动选路。`--no-tun` 不会建立操作系统 VPN。

## 工程

| 路径 | 内容 |
|---|---|
| `crates/d2d-protocol` | 报文、Noise、安全边界、租约、STUN、调度策略 |
| `crates/d2d-core` | 套接字复用、数据面、平台 TUN、原生中继、实验工具 |
| `crates/d2d-cli` | 原生中继与命令行客户端 |
| `apps/desktop` | Tauri / Vue / Element Plus 客户端及 Android VpnService |
| `workers/relay` | Cloudflare Workers / Durable Objects 中继 |
| `benchmarks` | WireGuard 与其他参考实现的独立测量入口 |
| `reports` | 原始结果、验证记录及交付报告 |

[协议说明](docs/PROTOCOL.md) · [部署指南](docs/DEPLOYMENT.md) · [构建指南](docs/BUILD.md) · [安全边界](docs/SECURITY.md) · [参考与许可](docs/REFERENCES.md)
