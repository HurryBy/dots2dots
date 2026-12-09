<div align="center">

# Dots2Dots · 点点相连

**零信任端到端加密、运营商级 CGNAT 高穿透、跨平台自组织覆盖网络（Overlay Mesh VPN）**

[![Version](https://img.shields.io/badge/version-v0.2.0-2563eb?style=flat-square)](Cargo.toml)
[![Protocol](https://img.shields.io/badge/protocol-D2D%2F1%20(Noise%20IKpsk2)-0f766e?style=flat-square)](docs/PROTOCOL.md)
[![Rust](https://img.shields.io/badge/core-Rust%202021-b45309?style=flat-square)](crates/d2d-core)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20Android%20%7C%20Cloudflare%20Workers-4f46e5?style=flat-square)](#快速开始)

[核心优势](#-核心优势) · [完整特性矩阵](#-v020-完整功能矩阵) · [八款组网工具源码级打洞对比](#-八款主流组网工具源码级-nat-打洞深度对比) · [快速开始](#-快速开始) · [架构与目录](#-工程架构)

</div>

---

## 简介

**Dots2Dots** 是一款基于 **Rust 异步网络引擎 + Tauri 2（Vue 3 / Element Plus）** 构建的现代化跨平台点对点虚拟组网工具，支持 **Windows、Linux、Android** 客户端以及 **原生高并发中继集群 / Cloudflare Workers 无服务器中继**。

只需输入相同的 **网络名称** 与 **房间密码**，分布在家用宽带、企业内网、校园网、4G/5G 移动网络及多刀片运营商 CGNAT 后的设备即可自动组建一个 **IPv4 + IPv6 双栈三层（TUN）或二层以太网桥接（TAP）** 加密私有网络——无需中心化账号体系，中继节点零明文可见性，且在极端物理阻断环境下实现零断流多级兜底。

---

## ✨ 核心优势

- **🔐 真正的零信任端到端加密（Zero-Trust E2E）**
  基于标准 `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` 协议与 `Argon2id` 房间密钥派生；每 **120 秒**自动无感轮换会话密钥，具备严格滑动窗口防重放、发送计数器保护与源 IP/MAC 防欺骗校验。无论是自建中继集群、第三方 `PeerRelay` 跳板还是 Cloudflare Workers，**均无法解密任何二/三层业务载荷**。
- **🚀 业界领先的 CGNAT / 对称 NAT 穿透引擎**
  融合并超越主流开源组网方案的穿透策略：内置 **单 UDP 套接字多路复用（`SharedUdp` 同时承载 D2D 密文、QUIC 与 RFC 5389 STUN）**、**256 路套接字生日悖论阵列 + 4 轮 Cycle-Walking Feistel 全端口零重复双射扫描**、**运营商多队列步进 / PBA 端口块（二进制与十进制对齐 + 活跃游标 + 跨界溢出）建模**、**`ADM` 一维精准定靶**、**三模态公网 TCP 同时打开与非对称 `ConeOpener × SymmetricDialer` 穿洞**，以及 **外部 `:3478` 封锁下的中继端口 STUN 自举**。
- **🌐 L3 双栈 TUN + L2 以太网 TAP 全互通**
  同时支持轻量三层 **TUN**（含 Android 免 Root `VpnService`）与完整二层 **TAP 以太网桥接**（支持动态 MAC 转发表学习、自定义二层协议 `0x88b5`/广播组播透传、系统网桥绑定）。内置 **Proxy ARP 与 Proxy ICMPv6 NDP 硬件地址代答及 L2↔L3 自动转换**，让桌面/服务器 TAP 桥接节点与 Android TUN 节点无缝互访。
- **🌍 零配置双栈 IPv6 覆盖网络与互联网出口节点（Exit Node）**
  除 IPv4 自动租约（默认 `10.77.0.0/24`）外，自动从网络标识确定性派生 `fd00::/64` ULA **IPv6 覆盖地址**；任一桌面/服务器节点均可一键开启 **互联网出口节点（Advertise Exit Node）**，基于用户态有状态 TCP/UDP NAT 网关与 SSRF 私网安全过滤，为全网节点提供安全的加密公网出口（支持 `auto` 最低延迟自动选路或指定节点）。
- **🔗 多中继联邦集群与单中继按需极简保活**
  多台 `d2d relay` 可通过 HMAC 认证的 `/cluster` 联邦通道实时同步租约、节点通告与跨中继加密转发；客户端支持配置多个中继地址进行并发健康竞速与故障自动切换。**直连建立后不保留冗余的备用 TCP/UDP/QUIC 中继保活心跳**；处于中继兜底时亦仅维持当前唯一选定中继通道，大幅降低移动端功耗与服务器负载。
- **📊 全链路版本透明与可观测诊断**
  客户端加入网络后，界面与命令行实时展示 **本机客户端版本号、当前连接中继版本号、集群节点数以及网络内每一台在线设备的具体版本号**、实时 RTT、丢包率、NAT 行为画像与一键脱敏诊断日志导出。

---

## 🧩 v0.2.0 完整功能矩阵

| 模块领域 | 已实现能力说明 |
| :--- | :--- |
| **隧道与二/三层转发** | **IPv4 + IPv6 双栈 TUN**、**TAP 二层以太网交换**（1518 字节标准帧 + 自动分片重组）、动态 MAC 学习（FDB）、Linux `--bridge` 网桥挂载、**TAP ↔ TUN Proxy ARP / Proxy NDP 跨层互通** |
| **互联网出口（Exit Node）** | 用户态跨平台有状态 NAT44 / NAT66 出口网关（TCP 流代理 + UDP 会话映射 + SSRF 内网隔离），客户端支持 `auto` 最低延迟自动优选或指定节点出口，支持双栈默认路由下发 |
| **NAT 穿透（UDP）** | `SharedUdp` 单端口复用、多刀片（2~4 IP）CGNAT 全覆盖、**256 路 `SymmetricTarget × ConeSniper` 生日悖论 + 4 轮 Feistel 全端口零重复扫描**、**192×192 双纯随机对称 NAT 生日阵列**、`seq_queues` 多队列哈希步进恢复、`Split-EIM`、十进制/二进制/非对齐 `PBA` 端口块与溢出追踪、`ADM` 降维定靶 |
| **NAT 穿透（TCP & 映射）** | **RFC 793 TCP 同时打开（奇偶翻转交叉扫描）**、**TCP `ConeOpener`（跳数安全 Low-TTL `SYN`）× 24 路 `SymmetricDialer` 非对称穿洞**、Windows 原生路由表网关探测、单播优先 SSDP UPnP（兼容 IGDv1 `725` 永久租期）+ NAT-PMP + PCP、`100.64.0.0/10` 共享 CGNAT 单/双边旁路、手动 DNAT 静态端口合成 |
| **高可用中继与选路** | **多中继联邦集群（`/cluster` 实时状态同步与跨中继密文转发）**、客户端多中继 RTT 竞速与自动容灾、一跳加密节点跳板 **`PeerRelay`**、`RelayQuic` / `RelayUdp` / `RelayTcp` 兜底、**单路径极简保活（无冗余双中继后台心跳）** |
| **跨平台客户端与无服部署** | Windows（内嵌 `wintun`，支持 GUI 与 CLI）、Linux（GUI 最小权限 Polkit Helper + 静态 `musl` CLI/Relay）、Android（免 Root `VpnService`，断开连接即时回收系统 VPN 接口与前台服务）、Cloudflare Workers + Durable Objects 中继 |

---

## 🔬 八款主流组网工具源码级 NAT 打洞深度对比

以下对比基于各开源项目**真实上游最新源码**逐行核对打洞状态机与本项目的确定性 NAT 仿真测试验证（涵盖 **EasyTier、ZeroTier、Tailscale、NetBird、Netmaker、Nebula、FastP2P** 与 **Dots2Dots `v0.2.0`**）：

> [!NOTE]
> **源码级事实澄清**：社区常有传言称“Tailscale 或 ZeroTier 实现了生日悖论多端口扫描与对称 NAT 步进预测”。核查各项目最新上游源码（`tailscale/wgengine/magicsock`、`ZeroTierOne/node`、`netbirdio/ice`、`netmaker`、`nebula/punchy.go`）可确认：上述五款工具均未在开源客户端中实现多套接字生日阵列或步进端口预测——在无 UPnP/PCP 的 `Port-Restricted Cone × Symmetric` 或 `Symmetric × Symmetric` 场景下均直接回退至中继。

### 1. 打洞技术演进梯队架构

```mermaid
flowchart TD
    subgraph Tier1["第一梯队：单/三端口标准 ICE / Disco 派（无多套接字阵列、无端口预测）"]
        NM["Netmaker / Netclient\n单次 STUN 后关句柄重绑 WG\n仅靠 WG Keepalive=20s 互发"]
        NB["Nebula\n无 STUN / 无 UPnP\nLighthouse 观测 + punchy.delay=1s\npunchy.respond=5s 反向握手"]
        NBD["NetBird (pion/ice)\n单端口 BPF 复用 WG+STUN\nRFC 8445 ICE + UPnP 725 修复"]
        ZT["ZeroTier\n9993 + 随机次端口(休眠重掷)\nVERB_RENDEZVOUS + TTL=2 预穿洞"]
        TS["Tailscale (magicsock)\n单端口 ReSTUN <27s 保鲜\n单播优先 UPnP + LocalPort DNAT 猜测"]
    end
    subgraph Tier2["第二梯队：多套接字生日悖论派"]
        ET["EasyTier\nSym 侧 84 UDP 套接字 × Cone 侧 600~800/轮扫描\nEasySym 25 套接字 × ±20 步进\nTCP 同时打开 + TcpListener"]
    end
    subgraph Tier3["第三梯队：运营商 CGNAT 深度建模 + 全模态 UDP/TCP 协同派"]
        FP["FastP2P (2.0.189)\n多刀片/多队列步进/十进制 PBA/Split-EIM/ADM\n100.64/10 共享 CGNAT 旁路\nTCP ConeOpener(Low-TTL) × SymDialer 阵列"]
        D2D["Dots2Dots v0.2.0\n融合全部 7 款工具核心打洞机制\n+ 4 轮 Cycle-Walking Feistel 全端口零重复双射\n+ STUN:3478 封锁中继自举 + E2E Noise 双栈 L2/L3 组网"]
    end
    Tier1 -->|"在 Sym×Port-Restricted Cone\n与 Sym×Sym 下直连失败"| Tier2
    Tier2 -->|"在多刀片 CGNAT / PBA 块 /\nTCP Cone×Sym 下直连失败"| Tier3
```

### 2. S01～S23 全场景打洞能力对比总表

符号说明：**✅ 稳定直连**（源码具备确定性机制打通一跳 P2P） · **⚠️ 条件直连**（仅在宽松过滤、极小步长或特定窗口下可通） · **❌ 无法直连**（源码无对应打洞机制，必然退化至中继）

| 编号 | 真实网络 / NAT 组合场景 (`Peer A × Peer B`) | EasyTier | ZeroTier | Tailscale | NetBird | Netmaker | Nebula | FastP2P | **Dots2Dots (`v0.2.0`)** |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **S01** | 公网 IPv4 / 全双栈全局 IPv6 直连 | ✅ | ✅ | ✅ | ✅ | ⚠️ *(v4覆盖v6缺陷)* | ✅ | ✅ | **✅** |
| **S02** | 同局域网 LAN 直连（公网 Hairpin 回环损坏） | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **✅** |
| **S03** | `Full/Restricted Cone × Full/Restricted Cone` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **✅** |
| **S04** | `Port-Restricted Cone × Port-Restricted Cone` | ✅ | ✅ | ✅ | ✅ | ⚠️ *(关STUN重绑竞态)* | ✅ | ✅ | **✅** |
| **S05** | 任一端开启 UPnP-IGDv2 / NAT-PMP / PCP | ✅ | ✅ *(无PCP)* | ✅ | ✅ | ❌ | ❌ | ✅ | **✅** |
| **S06** | 老旧光猫 UPnP IGDv1 `725` 仅永久租期 + 主机防火墙拦组播 SSDP | ⚠️ | ⚠️ *(无单播SSDP)* | ⚠️ *(无725回退)* | ⚠️ *(无单播SSDP)* | ❌ | ❌ | ⚠️ | **✅** |
| **S07** | 手动静态端口转发（DNAT），但出站 NAT 随机改写源端口 | ❌ | ❌ | ✅ | ✅ | ✅ *(静态配置)* | ✅ *(静态配置)* | ✅ | **✅** |
| **S08** | `EIF / ADF 宽松 Cone × Hard-Symmetric` | ✅ | ✅ | ✅ | ✅ | ⚠️ | ✅ *(`respond`)* | ✅ | **✅** |
| **S09** | `Port-Restricted Cone × Easy-Symmetric`（固定步长递增/递减） | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | **✅** |
| **S10** | `Port-Restricted Cone × 单IP Hard-Symmetric`（纯随机端口） | ✅ *(84×750随机)* | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | **✅ *(256×零重复Feistel双射)*** |
| **S11** | `Port-Restricted Cone × 多刀片(2~4 IP)随机对称 CGNAT` | ⚠️ *(漏刀片/有重复)* | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | **✅ *(实测4刀片秒通)*** |
| **S12** | `Easy-Symmetric × Easy-Symmetric`（单队列步进 + 背景漂移） | ✅ *(±20窗口)* | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | **✅** |
| **S13** | `多队列哈希步进 CGNAT (2~4 Queues) × 对称/锥形 NAT` | ❌ *(误判HardSym)* | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | **✅ (`seq_queues`)** |
| **S14** | `Split-EIM (2~3 固定端口池) × 对称/锥形 NAT` | ⚠️ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | **✅ (`split_eim`)** |
| **S15** | `运营商 PBA 端口块 CGNAT (二进制/十进制/非对齐 64~512 块) × PBA CGNAT` | ❌ *(误判HardSym)* | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | **✅ *(全对齐+游标+溢出)*** |
| **S16** | `ADM (仅地址相关映射) × 多刀片 Hard-Symmetric CGNAT` | ⚠️ *(当普通Sym扫)* | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | **✅ *(降维1D精准定靶)*** |
| **S17** | `单IP Hard-Symmetric × 单IP Hard-Symmetric`（双纯随机 64512 端口） | ❌ *(源码跳过)* | ❌ | ❌ | ❌ | ❌ | ❌ | ⚠️ *(生日阵列概率通)* | **✅ *(192×192+Feistel)*** |
| **S18** | 同运营商共享 CGNAT (`100.64.0.0/10`) 双层 NAT 内层路由单/双边 UPnP/PCP | ❌ | ⚠️ *(仅同网段直达)* | ❌ | ❌ | ❌ | ❌ | ✅ | **✅ (`cgn_upnp_*`)** |
| **S19** | 企业/校园网封死全部外部 UDP `:3478` STUN（但允许业务 UDP 出站） | ❌ | ✅ *(Root自观测)* | ✅ *(DERP自观测)* | ⚠️ *(需自建STUN)* | ❌ | ✅ *(Lighthouse)* | ⚠️ | **✅ *(Relay内置STUN+种子)*** |
| **S20** | DPI / 状态防火墙拦截非标 UDP 载荷或低 TTL 惩罚拦截 | ⚠️ *(仅FakeTCP)* | ✅ *(TTL=2预热)* | ❌ | ✅ *(原生STUN头)* | ❌ | ❌ | ✅ | **✅ *(Low-TTL+STUN封装)*** |
| **S21** | **UDP 全封锁** → 公网 TCP `Cone × Cone` / `Stepped × Stepped` 同时打开 | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | **✅ *(奇偶翻转交叉扫描)*** |
| **S22** | **UDP 全封锁** → 公网 TCP `Cone × Symmetric` 非对称穿洞 | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | **✅ (`ConeOpener×SymDialer`)** |
| **S23** | 极端物理不可直连（如双 4 刀片纯随机 CGNAT + 严苛 PPS 限速 / 纯 HTTP 代理网） | ✅ *(OSPF跳板)* | ✅ *(Moon/Planet)* | ✅ *(PeerRelay/DERP)* | ✅ *(WorkerRelay)* | ✅ *(Pro Relay)* | ✅ *(Mesh Relay)* | ✅ *(Relay)* | **✅ *(PeerRelay+多中继集群零断流)*** |

### 3. 客观物理边界说明

本项目坚持工程诚实原则，不做违背数学与物理规律的夸大承诺。以下三类极端网络受客观物理边界制约，在任何用户态无特权软件中无法强求一跳直连，Dots2Dots 会自动通过加密 `PeerRelay` 或中继集群保障 **0 丢包通信**：
1. **双端多刀片纯随机 CGNAT 叠加严苛 PPS 限速**（如双端均为 `4-Blade` 随机出口 IP 且运营商限速 `< 100 PPS`、UDP 状态超时 `< 15s`）：状态空间达 $4 \times 64512 = 258,048$，碰撞期望耗时超出映射存活窗口；此时若组网房间内存在任一公网/Cone 节点，流量将自动切入低延迟端到端加密 `PeerRelay` 一跳跳板。
2. **UDP 全封锁且双端均为无规律随机 TCP 对称 NAT（远端网关对未知 `SYN` 立即回发 `TCP RST`）**：因内核收到 `RST` 会立即销毁 `SYN_SENT` 半连接，双随机 TCP 无法像单边 Cone/步进那样靠 Low-TTL `SYN` 预开针孔，此时自动走 `RelayQuic` / `RelayTcp`。
3. **仅放行带认证 HTTP CONNECT / SOCKS5 代理的隔离企业内网**：底层无三层直连路由，由 WebSocket (`ws://` / `wss://`) 加密隧道承载。

---

## 🚀 快速开始

### 1. 各平台运行说明

- **Windows**：图形界面为 `Dots2Dots.exe`（安装包 `Dots2Dots_0.2.0_x64-setup.exe`），命令行与中继工具为 `d2d.exe`。`wintun` 驱动已内嵌，首次建立虚拟网卡时会自动请求管理员授权。
- **Linux**：提供 `x86_64` 静态链接的 `d2d`（零外部依赖，可直接部署于任意发行版充当中继或客户端）及桌面客户端（通过最小权限 Polkit Helper 创建 TUN/TAP 接口，UI 无需以 `root` 运行）。
- **Android**：安装 `Dots2Dots-0.2.0-android-arm64-test.apk`，基于系统标准 `VpnService` 运行（无需 Root），支持 IPv4/IPv6 双栈路由与远程出口节点接管，断开连接时自动彻底关闭系统 VPN 服务与状态栏通知。

### 2. 部署单节点或多中继联邦集群

#### 单节点中继（同时启用 WebSocket/HTTP、UDP 中继与内置 STUN、QUIC 中继）

```bash
d2d relay \
  --listen 0.0.0.0:6969 \
  --udp 0.0.0.0:6969 \
  --quic 0.0.0.0:29802 \
  --max-connections 1024 \
  --peer-mib-per-second 64
```

健康检查与中继版本查询：`curl http://127.0.0.1:6969/health`（返回 `version: "0.2.0"`、在线节点数与集群状态）。

#### 多中继高可用集群（Relay Cluster Federation）

```bash
# 华北节点 relay-cn-north
d2d relay \
  --listen 0.0.0.0:6969 --udp 0.0.0.0:6969 --quic 0.0.0.0:29802 \
  --relay-id relay-cn-north \
  --public-url ws://north.example.com:6969/connect \
  --peers ws://south.example.com:6969/cluster \
  --cluster-secret "your-hmac-cluster-secret"

# 华南节点 relay-cn-south
d2d relay \
  --listen 0.0.0.0:6969 --udp 0.0.0.0:6969 --quic 0.0.0.0:29802 \
  --relay-id relay-cn-south \
  --public-url ws://south.example.com:6969/connect \
  --peers ws://north.example.com:6969/cluster \
  --cluster-secret "your-hmac-cluster-secret"
```

### 3. 命令行客户端常用示例

```bash
# 生成默认配置文件
d2d config > client.json

# 标准双栈（IPv4 + IPv6 ULA）加入网络，并配置多中继自动容灾
D2D_PASSWORD="your-room-password" d2d join \
  --config client.json \
  --relays ws://north.example.com:6969/connect,ws://south.example.com:6969/connect

# 开启 TAP 二层以太网模式并挂载到 Linux 系统网桥 br0
sudo D2D_PASSWORD="your-room-password" d2d join \
  --config client.json \
  --tap --bridge br0

# 作为互联网出口节点（Exit Node）共享本机公网出口
sudo D2D_PASSWORD="your-room-password" d2d join \
  --config client.json \
  --advertise-exit-node

# 客户端自动选择延迟最低的出口节点接管全网公网流量
sudo D2D_PASSWORD="your-room-password" d2d join \
  --config client.json \
  --exit-node auto
```

### 4. 性能基准与自动化验证

```bash
# 运行全工作区单元与确定性多刀片/PBA/TCP/双栈/TAP/出口节点/集群集成测试
cargo test --workspace

# 真实套接字、完整加密数据包、内存 TUN 吞吐与延迟基准测试
d2d bench --seconds 3 --samples 200 --payload 1200 --output benchmark.json

# 管理员/root 端到端真实操作系统虚拟网卡验证
d2d verify-tun --output tun-verification.json
```

---

## 🏗️ 工程架构

| 路径 | 说明 |
| :--- | :--- |
| [`crates/d2d-protocol`](crates/d2d-protocol) | `D2D/1` 报文编解码、`Noise IKpsk2` 会话状态机、双栈 IPv4/IPv6 与二层以太网帧解析、DHCP 租约池、RFC 5389 STUN、多路径调度器 |
| [`crates/d2d-core`](crates/d2d-core) | `SharedUdp` 单端口复用、UDP/TCP 全模态 CGNAT 穿透引擎、TAP 二层交换与 Proxy ARP/NDP、`ExitNat` 用户态互联网出口网关、多中继联邦集群、确定性 NAT 仿真测试集 |
| [`crates/d2d-cli`](crates/d2d-cli) | `d2d` 原生中继服务器、命令行组网客户端、基准测试与 Polkit TUN/TAP 权限助手 |
| [`apps/desktop`](apps/desktop) | Tauri 2 + Vue 3 + Element Plus 桌面端（Windows / Linux）与 Android `VpnService` 移动端应用 |
| [`workers/relay`](workers/relay) | Cloudflare Workers + Durable Objects 边缘无服务器协调与 WebSocket 中继 |
| [`docs`](docs) | [协议规范](docs/PROTOCOL.md) · [部署指南](docs/DEPLOYMENT.md) · [构建指南](docs/BUILD.md) · [安全边界](docs/SECURITY.md) · [参考与许可](docs/REFERENCES.md) |
