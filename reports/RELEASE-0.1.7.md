# Dots2Dots 0.1.7

日期：2026-12-07（Asia/Shanghai）。Windows / Linux / Android 客户端与 Cloudflare Workers 中继同步更新至 `0.1.7`。

本版本完成 P0–P3 全链路 P2P 打洞率升级，保留“连接即走中继秒通、后台持续打洞并在成功后自动无感升级直连”的分层选路模型。

## 核心改动（P0–P3 全链路打洞增强）

- **P0 网络环境净室与双栈优先**：
  - 物理网卡与真实出网路由探测（`net_env.rs`），自动剔除代理虚拟网卡（Clash / Mihomo / Sing-box / Wintun / EasyTier `et_` / WSL / Docker）与 Fake-IP（`198.18.0.0/15`）干扰，并内置直连 RFC 1035 UDP/TCP DNS 回退解析器。
  - 优先并发探测公网全局 IPv6 直连候选；连接建立后中继保底秒通，后台持续执行多轮打洞并在直连打通后按防抖冷却窗口（协调方 12s / 响应方 9s）平滑升级至一跳直连（`Direct > PeerRelay > Relay`）。
- **P1 网关自动开孔与 NAT 画像建模**：
  - 纯 Rust 零新增外部依赖实现 **PCP v2 (RFC 6887) → NAT-PMP (RFC 6886) → UPnP IGD v1/v2** 自动 UDP/TCP 端口映射、租期续约、双层 NAT 内层剥壳与退出清理（`port_mapping.rs`）。
  - 多 STUN 准锥形多数票判定、等差步长（Stride）预测、运营商 CGNAT PBA 端口块推断（64/128/256 对齐块）与跨节点 `NAT_PROFILE_MSG` 画像交换、对角交叉扫描。
- **P2 生日悖论阵列扩容、全端口 Feistel 遍历与 STUN 伪装**：
  - 对称 NAT 生日悖论阵列扩容至 **192 个并发探测套接字**（总槽位 256），并使用 **4 轮 16-bit Cycle-Walking Feistel 置换**无重复均匀遍历全部 `64,512` 个临时端口（`1024..=65535`）。
  - 盲扫探测帧支持 RFC 5389 STUN Binding Indication（`0x0011` + `DATA 0x0013`）封装与解封装，降低运营商/防火墙对高频未知 UDP 载荷的限速丢包概率。
  - 低 TTL（`TTL=3/5`）本端 conntrack 预热，避免首轮对端入站包被本端路由器状态表丢弃。
- **P3 TCP Simultaneous Open 穿洞与三方 P2P 端到端加密跳板**：
  - 基于 `SO_REUSEADDR`/`SO_REUSEPORT` 的 TCP STUN + 中继 `/whoami` 公网端口观测，以及控制信道时钟同步的 RFC 793 **TCP Simultaneous Open** 并发穿洞（`tcp_punch.rs`）。
  - 新增 `PathKind::PeerRelay`（前端展示为 `P2P 跳板`）：双对称 NAT 极端场景下可通过双方均直连的第三方房间节点进行端到端 Noise 加密盲转发（中间节点无法解密虚拟内网载荷），大幅降低公网中继带宽压力。
  - Cloudflare Workers 与原生中继新增 `GET /whoami` 反射接口与 `Welcome` / `HeartbeatAck` 的 `observed_addr` 字段下发。

## 验证摘要

- **Rust 核心与协议测试**：`cargo test --workspace` **52/52 全部通过**（`d2d-core` 29 项 + `d2d-protocol` 23 项，0 警告），包含中继保底自动升级直连、三节点端到端加密 `PeerRelay` 跳板、双对称 NAT 套接字阵列、Feistel 全端口双射与 STUN Indication 封装测试。
- **Cloudflare Workers 中继**：`tsc --noEmit` 类型检查通过，Vitest **20/20 全部通过**（含 `/whoami` 反射验证），`wrangler deploy --dry-run` 打包通过（`26.42 KiB / gzip 7.86 KiB`）。
- **桌面/移动端前端**：`vue-tsc --noEmit` + Vite 构建通过，Vitest **5/5 全部通过**。
- **多端构建与结构校验**：
  - Windows x64：NSIS 安装包与便携版（`Dots2Dots.exe` + `d2d.exe`）正式版编译及 PE 校验通过。
  - Linux x64：GNU 桌面端（`Dots2Dots` + `d2d`）`.deb` / `.tar.gz` 与 musl 纯静态 `d2d` 交叉编译及 ELF 校验通过（未在 Linux 实机运行测试）。
  - Android arm64：`0.1.7`（`versionCode 1007`）沿用相同测试签名证书以支持保留数据覆盖升级，通过 APK Signature Scheme v2/v3 校验及 16 KB ELF/ZIP 页对齐检查（未在本轮真机/模拟器重跑 UI 启动验收）。
