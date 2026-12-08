"""Generate shareable figures and a Chinese delivery report from measured JSON."""
import html
import json
import pathlib
import statistics
import sys

root = pathlib.Path(__file__).resolve().parents[1]
runtime = root / ".tools/report-runtime"
if runtime.exists():
    sys.path.insert(0, str(runtime))
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import markdown
import numpy as np

reports = root / "reports"
figures = reports / "figures"
figures.mkdir(exist_ok=True)
summary = json.loads((reports / "summary.json").read_text(encoding="utf-8"))
verification = json.loads((reports / "verification.json").read_text(encoding="utf-8"))
native = summary["d2d_native"]["comparisons"]
workers = summary["workers_local"]["comparisons"]
wireguard = summary["wireguard_go"]
baseline = summary["workers_unbatched_baseline"]["comparisons"]
names = {"udp": "UDP 直连", "quic": "QUIC 直连", "tcp": "TCP 直连", "relay_udp": "UDP 中继", "relay_quic": "QUIC 中继", "relay_tcp": "WebSocket 中继"}
labels = {"udp": "D2D / direct UDP", "quic": "D2D / direct QUIC", "tcp": "D2D / direct TCP",
          "relay_udp": "D2D / relay UDP", "relay_quic": "D2D / relay QUIC", "relay_tcp": "D2D / relay WebSocket"}


def median(case, metric):
    return case[metric]["median"]


def save(fig, name):
    fig.savefig(figures / f"{name}.png", dpi=180, bbox_inches="tight", facecolor="white")
    fig.savefig(figures / f"{name}.svg", bbox_inches="tight", facecolor="white")
    plt.close(fig)


plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.spines.left": False, "axes.spines.bottom": False,
                     "axes.titleweight": "bold", "axes.labelcolor": "#4B5B70", "text.color": "#17243B",
                     "xtick.color": "#4B5B70", "ytick.color": "#17243B", "svg.fonttype": "none"})
items = native + [wireguard]
item_labels = [labels[c["transport"]] for c in native] + ["wireguard-go / UDP"]
colors = ["#386DF0"] * 3 + ["#839ACB"] * 3 + ["#13897B"]
fig, axes = plt.subplots(1, 2, figsize=(13.5, 5.5), gridspec_kw={"width_ratios": [1.12, 1]})
y = np.arange(len(items))
for ax, metric, scale, title, xlabel in [
    (axes[0], "receive_goodput_mbps", 1, "Delivered throughput", "Inner IPv4 goodput (Mbps) · higher is better"),
    (axes[1], "rtt_p50_ms", 1000, "Round-trip latency", "64-byte IPv4 RTT p50 (microseconds) · lower is better"),
]:
    values = np.array([median(c, metric) * scale for c in items])
    low = np.array([c[metric]["min"] * scale for c in items])
    high = np.array([c[metric]["max"] * scale for c in items])
    ax.barh(y, values, height=0.57, color=colors, xerr=[values - low, high - values],
            error_kw={"ecolor": "#17243B", "capsize": 3, "elinewidth": 1})
    ax.set_yticks(y, item_labels if ax is axes[0] else [])
    ax.invert_yaxis()
    ax.set_title(title, loc="left", pad=15)
    ax.set_xlabel(xlabel, labelpad=13)
    ax.set_xlim(0, max(high) * 1.25)
    ax.grid(axis="x", alpha=0.12)
    ax.set_axisbelow(True)
    for pos, value, right in zip(y, values, high):
        ax.text(right + max(high) * 0.025, pos, f"{value:,.1f}", va="center", fontsize=10)
fig.suptitle("Dots2Dots 0.1 · measured loopback data paths", x=0.02, ha="left", fontsize=17, fontweight="bold")
fig.text(0.02, 0.015, "Three final trials: median bars, min–max whiskers. Memory TUN; Windows 11 / i5-14600KF. Not WAN or public-NAT results.", fontsize=9, color="#5D6B7E")
fig.tight_layout(rect=[0, 0.07, 1, 0.93], w_pad=3)
save(fig, "native-comparison")

old = next(c for c in baseline if c["transport"] == "relay_tcp")
new = next(c for c in workers if c["transport"] == "relay_tcp")
fig, axes = plt.subplots(1, 2, figsize=(10.5, 4.8))
for ax, metric, title, unit in [
    (axes[0], "receive_goodput_mbps", "Delivered throughput", "Mbps"),
    (axes[1], "rtt_p50_ms", "Round-trip latency", "RTT p50 (ms)"),
]:
    cases = [old, new]
    values = [median(c, metric) for c in cases]
    ax.bar([0, 1], values, color=["#B1BED6", "#386DF0"], width=0.52,
           yerr=[[v - c[metric]["min"] for c, v in zip(cases, values)], [c[metric]["max"] - v for c, v in zip(cases, values)]],
           capsize=4, error_kw={"elinewidth": 1, "ecolor": "#17243B"})
    ax.set_xticks([0, 1], ["Original single-frame", "Bounded batch carrier"])
    ax.set_ylabel(unit)
    ax.set_title(title, loc="left", pad=16)
    ax.set_ylim(0, max(c[metric]["max"] for c in cases) * 1.28)
    ax.grid(axis="y", alpha=0.12)
    ax.set_axisbelow(True)
    for i, c in enumerate(cases):
        ax.text(i, c[metric]["max"] + ax.get_ylim()[1] * 0.035, f"{values[i]:.2f}", ha="center", weight="bold")
fig.suptitle("Workers relay · local workerd only", x=0.02, ha="left", fontsize=17, fontweight="bold")
fig.text(0.02, 0.015, "Three trials per version; 1 GiB/s quota override. Median and min–max. No Cloudflare edge deployment or WAN claim.", fontsize=9, color="#5D6B7E")
fig.tight_layout(rect=[0, 0.07, 1, 0.93], w_pad=4)
save(fig, "workers-before-after")

easytier = summary["easytier_application_gateway"]["cases"]
fig, axes = plt.subplots(1, 2, figsize=(11, 4.8))
for case, color in zip(easytier, ["#A4ADBB", "#386DF0", "#13897B", "#C6812D"]):
    loads = case["offered_loads"]
    name = "Python loopback baseline" if case["underlay"] == "baseline" else f"EasyTier / {case['underlay'].upper()}"
    x = [l["actual_send_mbps"] for l in loads]
    axes[0].plot(x, [l["receive_goodput_mbps"] for l in loads], "o-", label=name, color=color, markersize=4)
    axes[1].plot(x, [l["delivery_pct"] for l in loads], "o-", label=name, color=color, markersize=4)
for ax, title, ylabel in [(axes[0], "Received application payload", "Goodput (Mbps, including drain)"),
                         (axes[1], "Packet delivery under offered load", "Unique-packet delivery (%)")]:
    ax.set_title(title, loc="left", pad=13)
    ax.set_xlabel("Actual offered load (Mbps)")
    ax.set_ylabel(ylabel)
    ax.set_xlim(0, 105)
    ax.set_ylim(bottom=0)
    ax.grid(alpha=0.13)
axes[0].legend(frameon=False, fontsize=8, loc="upper left")
axes[1].set_ylim(0, 105)
fig.suptitle("EasyTier 2.6.4 · separate application-gateway workload", x=0.02, ha="left", fontsize=16, fontweight="bold")
fig.text(0.02, 0.015, "One sweep per transport; 3 s per load, 1,200-byte UDP application payload. Includes Python and user-space forwarding; not memory-TUN capacity.", fontsize=8.5, color="#5D6B7E")
fig.tight_layout(rect=[0, 0.07, 1, 0.93], w_pad=3)
save(fig, "easytier-offered-load")

table = "| 路径 / 实现 | 有效吞吐 Mbps，中位数 | 三轮范围 Mbps | RTT p50 ms | RTT p95 ms | 交付率，中位数 |\n|---|---:|---:|---:|---:|---:|\n"
for case, name in [(c, "D2D " + names[c["transport"]]) for c in native] + [(wireguard, "wireguard-go UDP")]:
    table += f"| {name} | {median(case, 'receive_goodput_mbps'):,.2f} | {case['receive_goodput_mbps']['min']:,.2f}–{case['receive_goodput_mbps']['max']:,.2f} | {median(case, 'rtt_p50_ms'):.4f} | {median(case, 'rtt_p95_ms'):.4f} | {median(case, 'delivery_pct'):.3f}% |\n"
worker_table = "| 使用 Workers 协调的路径 | 有效吞吐 Mbps | RTT p50 ms | RTT p95 ms | 交付率 |\n|---|---:|---:|---:|---:|\n"
for case in workers:
    worker_table += f"| {names[case['transport']]} | {median(case, 'receive_goodput_mbps'):,.2f} | {median(case, 'rtt_p50_ms'):.4f} | {median(case, 'rtt_p95_ms'):.4f} | {median(case, 'delivery_pct'):.3f}% |\n"
gateway_table = "| 应用网关测试 | RTT p50 ms | RTT p95 ms | ≥99% 交付率的最高已测负载 Mbps | 该档有效吞吐 Mbps |\n|---|---:|---:|---:|---:|\n"
for case in easytier:
    best = case["best_measured_load_with_at_least_99pct_delivery"]
    name = "Python 本机基线" if case["underlay"] == "baseline" else "EasyTier " + case["underlay"].upper()
    gateway_table += f"| {name} | {case['rtt_p50_ms']:.4f} | {case['rtt_p95_ms']:.4f} | {best['requested_load_mbps']:.0f} | {best['receive_goodput_mbps']:.2f} |\n"
ratios = summary["scoped_ratios"]
soak = verification["rekey_soak"]
report = f"""# Dots2Dots 0.1.6 交付与历史实测报告

日期：2026 年 12 月 5 日（Asia/Shanghai） · 协议：D2D/1 · 主目标：Windows / Linux / Android

**本报告第 3–6 节保留首批交付的历史性能口径。最新同口径原版 EasyTier 2.7.1 对比、D2D 优化前后结果及公网中继测量见 [补充报告](EASYTIER-COMPARISON.html)。安装包已更新为本轮优化后的核心；不能将历史 WireGuard 比值当成更新后的同轮测量。**

交付包含 Rust 网络核心、Tauri 2 + Vue 3 + Element Plus 中文界面、原生/Workers 中继、三平台产物与复现源码。本轮执行 40 项核心协议/网络回归、5 项前端测试和构建校验；Worker 19 项检查为未修改的 0.1.5 历史记录；TLS 回归属于 0.1.3 历史记录，Windows GUI/Wintun、Android 模拟器启动等运行结果属于 0.1.1 历史记录。

**本次没有实现或验证“99% 公网打洞率”“延迟和速度提升 1000 倍”或“超过所有现有协议”。** 自主受控的公网 NAT 验收样本数为 0；本轮另分析了 1 份用户提供的失败日志，不能据此统计成功率。测得的结果显示：D2D UDP 小包 RTT p50 较本机 wireguard-go 低约 {ratios['d2d_udp_rtt_p50_reduction_vs_wireguard_go_pct']:.1f}%，UDP 有效吞吐约为它的 {ratios['d2d_udp_goodput_divided_by_wireguard_go'] * 100:.1f}%。这是一份可检验的 0.1 版本交付，不代表已完成生产级网络覆盖或独立安全审计。

当前 0.1.6 修复协商期间已可用 TCP 中继的显示，并补充打洞诊断。Workers 保持已部署的 0.1.5，客户端兼容该版本，见 [发布说明](RELEASE-0.1.6.md)。以下性能数字仍为 0.1.0 历史数据。

## 1. 可直接取得的产物

| 产物 | 文件 | 已完成的验证 |
|---|---|---|
| Windows x64 安装包 | [Dots2Dots_0.1.6_x64-setup.exe](../dist/Dots2Dots_0.1.6_x64-setup.exe) | Tauri/NSIS 构建；嵌入页面和权限 manifest；本轮未运行 GUI 验收 |
| Windows x64 便携包 | [Dots2Dots-0.1.6-windows-x64.zip](../dist/Dots2Dots-0.1.6-windows-x64.zip) | GUI、d2d CLI、示例、许可、文档及报告 |
| Linux x64 桌面 DEB | [dots2dots_0.1.6_amd64.deb](../dist/dots2dots_0.1.6_amd64.deb) | Ubuntu 24.04 sysroot 交叉编译；ELF 与包内容校验 |
| Linux x64 桌面 tar.gz | [Dots2Dots-0.1.6-linux-x86_64.tar.gz](../dist/Dots2Dots-0.1.6-linux-x86_64.tar.gz) | GUI 与权限助手 CLI 同目录，附说明 |
| Linux x64 静态 CLI / 中继 | [Dots2Dots-0.1.6-linux-x86_64-static.tar.gz](../dist/Dots2Dots-0.1.6-linux-x86_64-static.tar.gz) | musl 构建；无动态加载器或共享库依赖 |
| Android arm64 APK | [Dots2Dots-0.1.6-android-arm64-test.apk](../dist/Dots2Dots-0.1.6-android-arm64-test.apk) | 测试签名 v2/v3、16 KB 对齐、VPN Service 清单、许可检查 |
| Cloudflare Workers 部署包 | [Dots2Dots-0.1.6-workers-relay.zip](../dist/Dots2Dots-0.1.6-workers-relay.zip) | 包含未修改的 Worker 0.1.5；19 项测试与公网验证为该版本历史记录 |
| 完整源码包 | [Dots2Dots-0.1.6-source.zip](../dist/Dots2Dots-0.1.6-source.zip) | 源代码、锁文件、构建/测量脚本、报告；排除本机密钥与缓存 |

交付校验文件为 [SHA256SUMS.txt](../dist/SHA256SUMS.txt) 和 [artifact-manifest.json](../dist/artifact-manifest.json)。Windows 需要 WebView2；创建 Wintun 时图形进程需要管理员权限。Linux GUI 需要 glibc 2.39、GTK 3、WebKitGTK 4.1 和 polkit。Android 面向 Android 7.0+ 的 arm64 设备，使用本地测试签名，未作为应用商店发行版签名。macOS / iOS 没有构建或验收。

## 2. 功能和独立实现范围

客户端主界面只要求中继地址、虚拟网络名和密码，展示本机与已登录节点的 IP、当前线路、实测延迟和流量。地址配置支持 RFC1918 网段 /16–/29、静态地址、自动地址池、60–604800 秒租期与最多 3 个 IPv4 DNS。这里的 DHCP 是控制协议租约分配，并未在虚拟网卡上实现传统 UDP 67/68 DHCP 服务。

产品没有调用 EasyTier、FastP2P 或 wireguard-go 的网络引擎。D2D 帧、协调协议、租约、状态机、源地址约束、路径评分、分片、套接字复用与批量载体由本项目实现。密码学使用标准 `snow` Noise，QUIC 使用 Quinn/rustls，虚拟网卡使用 tun-rs；没有自创未经分析的密码算法。参考源码版本、许可证和调研范围见 [REFERENCES.md](../docs/REFERENCES.md)。

| 设计 | 实现价值 | 成本与边界 |
|---|---|---|
| 单 UDP 端口承载 D2D、STUN、QUIC | QUIC 可以利用同一端口已建立的 NAT 映射；处理 GRO/GSO | 对端相关映射和严格过滤仍可能失败 |
| Noise IKpsk2 + 广告认证 | 绑定网络凭据、节点公钥、虚拟 IP 和 QUIC 证书指纹 | 共享密码不是逐节点 ACL；仍需第三方安全审计 |
| 六条传输路径 | 直接 UDP/QUIC/TCP，原生 UDP/QUIC/WS 中继，支持故障回退 | TCP 只拨号可达端点，没有同时打开；多中继集群未实现 |
| 共同主线路与备用 | 双方确认后固定；已有备用保活；只有故障才能重新共同选择 | 启发式不保证全局最优，不主动跑满用户链路估计带宽 |
| 120 秒重协商 | 独立收发 nonce、防重放、旧接收世代短暂保留 | 重放可用窗口 1984 包；不含后量子握手 |
| MTU 1280 与有界分片 | QUIC DATAGRAM 容量与 IPv6 路径更保守，认证后重组 | 最多 8 片；未实现完整主动 PMTUD |
| WebSocket 批量载体 | 每批最多 32 个独立密文包，减少回调次数 | 不保证每次形成满批；低流量不等候凑批 |
| Linux 权限助手 / Android VpnService | Linux GUI 不以 root 运行；Android 无需 root | 两平台本次没有实机验证；Linux 自定义 DNS 依赖 systemd-resolved |

普通加密帧头为 53 字节，另有 16 字节 AEAD 标签和 1 字节内部载荷类型，IP 包封装约增加 70 字节，再加实际外层协议头。WireGuard 数据报封装为 32 字节，因此 D2D 并非封装开销更小。更长的源/目标标识便于中继路由，但会消耗带宽。详细字段、握手和评分公式见 [PROTOCOL.md](../docs/PROTOCOL.md)。

## 3. 测量方法

测试机：Intel Core i5-14600KF，14 核 / 20 线程，31.79 GiB RAM，Windows 11 10.0.26100。Rust 1.95.0、Go 1.27.0、Node 24.19.0。完整环境记录见 [environment.json](environment.json)。这是共用的开发主机；本项目的编译与性能测量串行执行，未关闭用户的其他应用。

D2D 与 wireguard-go 都使用真实回环 UDP/TCP 套接字、真实加密路径、两端独立会话及内存 TUN。RTT 使用 64 字节完整 IPv4 包，预热 20 次后测 200 次；吞吐使用 1200 字节完整 IPv4 包，发送 3 秒，再排空 350 ms。有效吞吐按接收的内部 IPv4 字节计算，分母包含排空时间。每条最终路径重复三轮，表格为各轮指标的中位数；范围是三轮最小值到最大值，**不是置信区间**。p95 是三轮 p95 的中位数，不是合并原始样本后的 p95。

WireGuard 使用固定提交 `b3bc704ef0ee21a36298601a9e1e5ff90377ac52` 的官方 `device`、`conn.NewDefaultBind` 和 `ChannelTUN`，未改动引擎。Windows 亚毫秒计时改用 QPC，避免 Go 时间源量化为 0。两套夹具的运行时、线程和队列实现仍不同，结果只描述这台机器的这些负载。

这些吞吐数字不包含 OS TUN、真实网卡、跨机传播或公网 NAT；OS TUN 仅另做功能验证。所有路径每轮 200 个测量 RTT 均收到回复。饱和吞吐时的交付率另列，不能用少量探测成功掩盖数据包丢失。

## 4. 原生数据面与 WireGuard 实测

{table}

![三轮原生路径与 WireGuard 实测](figures/native-comparison.png)

D2D UDP 的 RTT p50 为 0.0466 ms，wireguard-go 为 0.0619 ms，在这个负载下约降低 24.7%；但 D2D UDP 的吞吐 730.16 Mbps 低于 wireguard-go 的 1085.50 Mbps。QUIC 直连约 1020.99 Mbps。TCP 和 WebSocket 中继在回环上受益于队列聚合，出现超过 2 Gbps 的吞吐；不能据此认为公网中继优于直连，也不能据此声称 TCP 能在任何链路上优于 WireGuard。自动调度主要优化 RTT、抖动与失败估计，通常会选择低延迟 UDP，并不以本机吞吐榜自动选 TCP。

原生 UDP 中继在饱和注入下交付率最低约 99.704%；QUIC 中继最低约 96.623%，存在排队丢失。WebSocket 中继三轮吞吐在 1708.76–2667.10 Mbps 之间，波动明显。当前实现不能宣称所有负载零丢包或拥有稳定的带宽上限。

原始结果：[D2D 聚合](d2d-native.json)、[WireGuard 聚合](wireguard-go.json)、[逐轮文件](runs-final/)、[汇总与比值](summary.json)。

## 5. Cloudflare Workers 版本

Workers 使用 Durable Object 对每个网络分配房间，持久化租约、协调节点并转发端到端密文。入口是 WS/WSS，不能监听入站 UDP 或原生 QUIC。通过 Workers 发现的客户端仍可尝试 UDP、QUIC、TCP 直连。

本次运行的是本机 workerd / Wrangler。为测量引擎，将 `BYTES_PER_SECOND` 临时提升到每节点 1 GiB/s；正式配置默认每节点 4 MiB/s。以上表格是首批本地历史数据。随后已实际部署到用户的 Cloudflare 账户，地址为 `wss://dots2dots-relay.hurryos.workers.dev/connect`，健康与令牌检查及真实 WSS 收发通过。最新公网数据和测量条件见 [补充报告](EASYTIER-COMPARISON.html)；没有做多地域覆盖或计费成本测量。

{worker_table}

![Workers 批量化前后](figures/workers-before-after.png)

WebSocket 中继最终三轮为 {new['receive_goodput_mbps']['min']:.2f}–{new['receive_goodput_mbps']['max']:.2f} Mbps，中位数 {median(new, 'receive_goodput_mbps'):.2f} Mbps。批量载体实现前中位数为 {median(old, 'receive_goodput_mbps'):.2f} Mbps，提升约 {(ratios['workers_batched_goodput_divided_by_unbatched'] - 1) * 100:.1f}%。开发中的单轮 19 Mbps 没有在最终三轮中稳定复现，未作为结论使用。RTT p50 中位数为 {median(new, 'rtt_p50_ms'):.4f} ms，三个最终样本的交付率均为 100%。

Workers 性能仍是这个版本的明显限制。大流量应优先直连或原生中继。原始数据见 [workers-local.json](workers-local.json)、[优化前基线](baseline/) 和 [部署指南](../docs/DEPLOYMENT.md)。

## 6. 早期 EasyTier 应用网关与 FastP2P 测试

原版 EasyTier 2.7.1 的直接 IP 数据面测量现已补齐，见 [最新源码比较](EASYTIER-COMPARISON.html)。以下 2.6.4 网关数据仅作历史记录，不参与最新性能倍数计算。

EasyTier 使用官方 2.6.4 Windows 二进制，AES-GCM、4 个运行时线程；两个进程通过显式回环对端连接，关闭外部 STUN/UPnP 与自动打洞。脚本从 UDP 应用端口转发进入其用户态 IP 栈，再送到 Python 接收器。该工作负载与内存 TUN 不同：RTT 是 64 字节 UDP 应用载荷，吞吐统计 1200 字节 UDP 应用字节，不包含内部 IP/UDP 头。

使用 1、5、10、25、50、100 Mbps 负载阶梯，每档 3 秒，另测同一个 Python 夹具的纯回环基线。下表“最高已测负载”是抽样阶梯中的结果，不能当作精确容量上限或 NAT 成功率。

{gateway_table}

![EasyTier 应用网关负载阶梯](figures/easytier-offered-load.png)

三种 EasyTier 路径在 10 Mbps 注入时均达到 100% 交付，较高负载下出现排队丢包；纯 Python 回环基线在 100 Mbps 注入时仍为 100%。这定位到本次应用转发负载的瓶颈，**不能解释为 EasyTier VPN 数据面只有 10 Mbps**，也不能将 D2D 内存 TUN 吞吐除以上表数值声称快几十倍。每种路径只做了一次阶梯测量，尚无重复试验的稳定性统计。见 [easytier.json](easytier.json)。

FastP2P 使用官方 2.0.168 二进制与固定提交中的本地 TLS 协调测试夹具。客户端完成协调连接并建立 TCP 隧道，但 35 秒内未收到有效的 UDP 应用转发包，因此没有可用的延迟和吞吐数字。报告保留 [不可用结果](fastp2p.json)，不填 0，不据此判断其产品性能或公网穿透能力。其 Windows 参考程序会操作全局命名防火墙规则，复现脚本要求隔离测试机；没有继续在当前共用主机运行它。

## 7. 功能、故障与打包验证

| 验证 | 结果 | 证据与边界 |
|---|---|---|
| Rust 协议及网络核心（0.1.6） | {verification["rust_tests_passed"]} 项通过 | 包含加密篡改、错误密码/身份、防重放、帧输入、租约冲突、六路径、隔离、令牌、故障回退与恢复 |
| 0.1.3 WSS 信任根（历史） | 空系统根下上线，0 次重连 | 旧版相同条件复现；未知 CA、错误域名、过期证书均拒绝；非 Android 运行验收 |
| Workers 0.1.5（未修改） | 历史 19 项通过，已部署 | TypeScript/dry-run；本地与公网同名密码、三次锁定、双方日志导出为 0.1.5 验证结果 |
| Vue 前端 | 5 项通过 | 输入、名称、地址与流量历史逻辑；当前构建通过 |
| 150 秒跨密钥轮换（0.1.1 历史） | {soak['round_trips']} 次双向往返，0 丢失 | 两端各轮换一次；持续时间 {soak['duration_seconds']:.2f} 秒；不等价于数日稳定性测试 |
| Windows 真实虚拟网卡（0.1.1 历史） | 3/3 ICMP 回复 | OS ping → Wintun → 加密 UDP → 内存对端 → 回程；不是 ping 到本机另一个已分配 IP |
| Windows GUI（0.1.1 历史） | 已启动并检查 | 内置页面、主界面与 IP 配置对话框；未覆盖真实跨机 GUI 组网 |
| Linux GUI/CLI/static | 构建与结构通过 | ELF 架构、依赖、静态 CLI 无加载器；没有 Linux 运行环境验收 |
| Android APK | 当前签名/结构通过 | arm64、minSdk 24、targetSdk 35、v2/v3、16 KB 对齐；模拟器五次启动属于 0.1.1，本轮未复测 |
| Clippy（0.1.1 历史） | 命令通过，保留风格警告 | 本轮未重复运行 |

机器可读证据：[verification.json](verification.json)、[windows-tun.json](windows-tun.json)、[Android 签名](android-signature.txt)、[Android 依赖](android-dependencies.json)、[Linux sysroot 包清单](linux-build-packages.json)。

## 8. 未达到的目标与后续验收条件

- **公网打洞率：未测。** 没有跨运营商、移动网络、双重 NAT 或随机对称 NAT 的系统性对照样本，因此无法给出 99%。有限的相邻端口预测也不覆盖任意对称 NAT；有限多套接字、双端地址相关映射+严格端口过滤的顺序分配夹具已通过；尚无随机 APDM 或全覆盖保证，未实现 TCP 同时打开、UPnP/PCP、大规模生日策略。
- **性能全球最优与 1000 倍提升：未达到。** UDP 吞吐低于本次 wireguard-go；Workers 中继吞吐有限。短时本地 RTT 差异不等于 WAN 延迟改善，无法消除真实传播距离和物理链路限制。
- **平台实机：未完成 Linux/Android 验收。** Android 的 VPN 授权、后台保活、切换 Wi-Fi/移动网络和厂商电源管理仍需实机测试；Linux 的 polkit、WebKitGTK、路由和自定义 DNS 需运行验证。
- **长期稳定性与安全：未达到生产认证。** 只有 150 秒轮换测试，没有数日运行、独立安全审计、模糊测试覆盖率或大规模节点压力结果。共享网络密码没有逐节点撤销。
- **控制面可用性：存在中断边界。** 控制中继断开时会重建会话/TUN；原生租约在内存中，重启后可能重分配；没有多中继控制面故障转移。
- **覆盖功能：IPv4 三层网络。** 不含 TAP、IPv6 覆盖地址、互联网出口、任意远端子网路由、多跳 Mesh 或 macOS/iOS 发布产物。

公网验收应分别记录“认证直连成功”和“只能中继可达”，按映射、过滤、运营商与 IPv4/IPv6 分层，记录连接时间、长时 RTT/p95、丢包、恢复时间、实际 TCP/UDP 有效吞吐与失败原因。不能用中继可达率冒充打洞成功率。以上限制在 [SECURITY.md](../docs/SECURITY.md) 和 [PROTOCOL.md](../docs/PROTOCOL.md) 中也有说明。

## 9. 运行与复现

在原生服务器运行 `d2d relay`，客户端填写可达的 WS/WSS 中继地址、相同的网络名和强密码，即可加入网络。公共 Worker 使用普通 WSS 地址自动协商凭据；自建私有中继可配置独立令牌；本地体验可使用 `ws://127.0.0.1:29800`。两个设备的网段、地址池、租期和 DNS 策略须一致，各静态地址须唯一。界面默认只接管虚拟网段，不更改默认网关。

构建命令、Android 兼容处理和测试签名步骤见 [BUILD.md](../docs/BUILD.md)；原生、Docker/systemd、Caddy 和 Workers 部署见 [DEPLOYMENT.md](../docs/DEPLOYMENT.md)；测试夹具与完整命令见 [benchmarks/README.md](../benchmarks/README.md)。测量原始 JSON、图表脚本和报告渲染脚本均随源代码提供。
"""
(reports / "REPORT.md").write_text(report, encoding="utf-8")
body = markdown.markdown(report, extensions=["tables", "fenced_code", "toc"])
page = """<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Dots2Dots · 交付与实测报告</title>
<style>
:root{color-scheme:light}*{box-sizing:border-box}body{margin:0;background:#f3f6fa;color:#17243b;font:16px/1.85 system-ui,-apple-system,'Segoe UI','Microsoft YaHei',sans-serif}main{max-width:1150px;margin:40px auto;padding:48px 58px;background:white;border:1px solid #dce3ed;border-radius:18px}h1{font-size:32px;line-height:1.3;margin:0 0 16px;color:#173a78}h2{font-size:23px;line-height:1.5;margin:42px 0 18px;padding-top:12px;border-top:1px solid #e2e8f1}a{color:#2862d5;text-decoration:none}a:hover{text-decoration:underline}strong{color:#17243b}table{border-collapse:collapse;width:100%;font-size:14px;line-height:1.65;margin:22px 0;display:block;overflow-x:auto}th{background:#ecf2fc;text-align:left;font-weight:650;white-space:nowrap}td,th{padding:11px 13px;border-bottom:1px solid #e0e6ef}tr:nth-child(even) td{background:#f9fbfe}img{max-width:100%;height:auto;display:block;margin:24px auto;border:1px solid #e1e7f0;border-radius:10px}code{font:13px/1.6 Consolas,monospace;padding:2px 5px;background:#eef2f8;border-radius:4px}li{margin:12px 0}p{margin:17px 0}.badge{font-size:12px;letter-spacing:.06em;color:#386df0;font-weight:700;margin-bottom:18px}.foot{border-top:1px solid #dce3ed;margin-top:38px;padding-top:18px;color:#6d7c91;font-size:13px}@media(max-width:700px){main{margin:0;padding:25px 18px;border:0;border-radius:0}h1{font-size:26px}h2{font-size:20px}body{font-size:15px}}@media print{body{background:white}main{border:0;margin:0;padding:0}h2{break-after:avoid}img,table{break-inside:avoid}}
</style><main><div class="badge">DOTS2DOTS / D2D-1 / MEASURED DELIVERY</div>""" + body + '<div class="foot">Generated from reports/summary.json and reports/verification.json · Source and raw measurements included.</div></main></html>'
(reports / "REPORT.html").write_text(page, encoding="utf-8")
print("Generated REPORT.md, REPORT.html and three PNG/SVG figures")
