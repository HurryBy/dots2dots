"""Aggregate every recorded trial; render explicit source comparison and cloud evidence."""
import json
from pathlib import Path
import statistics as stats
import sys

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / ".tools/report-runtime"))
import markdown
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

reports = root / "reports"
folder = reports / "easytier-core"
metrics = ["receive_goodput_mbps", "rtt_p50_ms", "rtt_p95_ms", "rtt_p99_ms", "loaded_rtt_p50_ms",
           "loaded_rtt_p95_ms", "loaded_rtt_p99_ms", "delivery_pct", "delivery_of_attempted_pct",
           "send_failures", "cpu_seconds_per_gbit"]

def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))

def key(case):
    return case["implementation"] + "/" + (case["crypto"].split(" / ")[-1] if case["implementation"]=="easytier" else "noise") + "/" + case["transport"]

def group(profile):
    cases = [(p,load(p)) for p in sorted((folder/profile).glob("[123]-*.json"))]
    result = {}
    for p,c in cases:
        assert c["rtt_samples"] == 1000 and c["rtt_timeouts"] == 0
        assert c["received_unique_packets"] <= c["attempted_packets"]
        assert c["duplicates"] == 0
        if c["implementation"]=="easytier" and c["transport"]=="udp":
            assert c["sampled_encrypted_udp_frames"]==64 and c["sampled_clear_udp_frames"]==0
        result.setdefault(key(c),[]).append((p,c))
    assert len(result)==6, (profile,list(result))
    summary={}
    for name, entries in result.items():
        assert len(entries)==3
        data=[c for _,c in entries]
        item={"source_files":[p.relative_to(reports).as_posix() for p,_ in entries],"trials":3}
        for metric in metrics:
            v=[c[metric] for c in data if c[metric] is not None]
            item[metric]={"median":stats.median(v) if v else None,"min":min(v) if v else None,"max":max(v) if v else None}
        item["loaded_probe_successes"]=sum(c["loaded_rtt_samples"] for c in data)
        item["loaded_probe_failures"]=sum(c["loaded_rtt_timeouts"] for c in data)
        item["idle_rtt_successes"]=sum(c["rtt_samples"] for c in data)
        summary[name]=item
    return summary

profiles={name:group(name) for name in ["before","after","final","paced","small"]}
result={"date":"2026-12-05","timezone":"Asia/Shanghai","upstream_version":"2.7.1",
        "upstream_revision":"4efa852c54018ccfb8a86a577827dabc821dd75a", "profiles":profiles,
        "aggregation":"median of three trial metrics; range is min-max, not confidence interval",
        "topology":"two instances, one Windows process, loopback sockets, memory TUN seams",
        "public_nat_trials":0}
(reports/"easytier-core-summary.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
names=[f"{impl}/{crypto}/{transport}" for transport in ["udp","tcp"] for impl,crypto in [("d2d","noise"),("easytier","aes-gcm"),("easytier","chacha20")]]
labels={k:k.replace("d2d/noise/","D2D / ").replace("easytier/aes-gcm/","EasyTier AES / ").replace("easytier/chacha20/","EasyTier ChaCha / ").replace("udp","UDP").replace("tcp","TCP") for k in names}
def med(profile,k,m):return profiles[profile][k][m]["median"]

plt.rcParams.update({"font.family":"DejaVu Sans","font.size":10,"axes.spines.top":False,"axes.spines.right":False})
fig,axes=plt.subplots(1,2,figsize=(13,5.1))
colors=["#2166d1" if k.startswith("d2d") else "#95abc7" for k in names]
for ax,metric,title,scale in [(axes[0],"receive_goodput_mbps","Received goodput (Gbps)",0.001),(axes[1],"rtt_p50_ms","Idle RTT p50 (microseconds)",1000)]:
    values=[med("final",k,metric)*scale for k in names]
    lower=[v-profiles["final"][k][metric]["min"]*scale for k,v in zip(names,values)]
    upper=[profiles["final"][k][metric]["max"]*scale-v for k,v in zip(names,values)]
    bars=ax.barh([labels[k] for k in names],values,color=colors,xerr=[lower,upper],capsize=3)
    ax.invert_yaxis();ax.set_xlabel(title);ax.grid(axis="x",alpha=.15);ax.set_axisbelow(True)
    ax.set_xlim(0,max(values)*1.25)
    for bar,v,hi in zip(bars,values,upper):ax.text(v+hi+max(values)*.04,bar.get_y()+bar.get_height()/2,f"{v:.2f}",va="center",fontsize=9)
fig.suptitle("Unmodified EasyTier 2.7.1 core vs D2D/1 · same IP-plane harness",fontsize=15,fontweight="bold")
fig.text(.02,.015,"Windows loopback · 4 workers · 3 trials · real AEAD · 1200 B throughput / 64 B RTT · bars=median, whiskers=min-max",fontsize=9,color="#52647a")
fig.tight_layout(rect=[0,.06,1,.94])
for ext in ["png","svg"]:fig.savefig(reports/f"figures/easytier-core-comparison.{ext}",dpi=180,bbox_inches="tight")
plt.close(fig)

def table(profile):
    rows=[]
    for k in names:
        c=profiles[profile][k]; g=c["receive_goodput_mbps"];r=c["rtt_p50_ms"];p=c["loaded_rtt_p95_ms"]
        rows.append(f"| {labels[k]} | {g['median']:.2f} ({g['min']:.2f}–{g['max']:.2f}) | {r['median']:.4f} | {c['rtt_p95_ms']['median']:.4f} | {p['median']:.4f} | {c['loaded_probe_failures']}/{c['loaded_probe_successes']+c['loaded_probe_failures']} | {c['delivery_pct']['median']:.3f}% | {c['send_failures']['median']:,.0f} | {c['cpu_seconds_per_gbit']['median']:.3f} |")
    return "| 协议 / 传输 | 接收 Mbps（范围） | 空载 p50 ms | 空载 p95 ms | 带载 p95 ms¹ | 带载失败/尝试² | 已接受包交付率 | 发送拒收/轮 | CPU 秒/Gbit |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|\n"+"\n".join(rows)

udp_gain=med("final","d2d/noise/udp","receive_goodput_mbps")/med("before","d2d/noise/udp","receive_goodput_mbps")-1
tcp_gain=med("final","d2d/noise/tcp","receive_goodput_mbps")/med("before","d2d/noise/tcp","receive_goodput_mbps")-1
udp_ratio=med("final","d2d/noise/udp","receive_goodput_mbps")/med("final","easytier/aes-gcm/udp","receive_goodput_mbps")
tcp_ratio=med("final","d2d/noise/tcp","receive_goodput_mbps")/med("final","easytier/aes-gcm/tcp","receive_goodput_mbps")
latency_change=1-med("final","d2d/noise/udp","rtt_p50_ms")/med("final","easytier/aes-gcm/udp","rtt_p50_ms")
cloud=load(reports/"cloudflare-paced.json")
text=f"""# EasyTier 源码对比、D2D 优化与 Cloudflare 部署

日期：2026-12-05（Asia/Shanghai）。本报告保留 0.1.0 的源码性能比较结果。当前交付为 0.1.6，修复协商期间 TCP 中继显示并补充诊断，Workers 保持 0.1.5，见 [发布说明](RELEASE-0.1.6.md)。本表没有重新测量 0.1.6 性能。

**已补上原版 EasyTier 的同口径 IP 数据通道对比。结果不支持“已经比 EasyTier 快很多倍”：本机最终 D2D UDP 吞吐为 EasyTier 默认 AES-GCM 的 {udp_ratio:.2f} 倍，TCP 为 {tcp_ratio:.2f} 倍；UDP 空载 RTT p50 低约 {latency_change*100:.1f}%。** 本轮 D2D 自身 UDP 吞吐提升 {udp_gain*100:.1f}%，TCP 提升 {tcp_gain*100:.1f}%。这些是当前 Windows 回环工作负载的结果，不是 WAN 或所有平台结论。

## 1. 如何保证对比可审查

EasyTier 直接编译官方仓库 **2.7.1**、提交 `4efa852c54018ccfb8a86a577827dabc821dd75a`，未改动其源码。独立测试程序使用 `CorePacketPlane::send_ip_packet` 和 `PacketEgressHost`，保留上游握手、加密、路由、帧、缓冲区与队列。适配器只提供 Tokio 套接字和 IP 包出口。原来的 EasyTier 2.6.4 UDP 应用端口转发测试不用于这里的倍数计算。

两者使用同一 Rust 测试程序、相同 release 优化、4 个 Tokio 工作线程、同一数据生成器和接收端去重计数。两端实例运行在同一 Windows 进程，经真实 UDP/TCP 回环套接字加密通信。D2D 使用常规内存 TUN 接口；EasyTier 使用原生 IP 接口。EasyTier 的应用网关、smoltcp、压缩、STUN 和打洞关闭；D2D 仍有普通控制面和候选探测，其开销计入 CPU。适配器与产品的队列深度、调用完成语义并不相同，这些是解释过载行为时必须保留的边界。

EasyTier 开启 `ring-crypto`，分别测默认 AES-GCM 与 ChaCha20；D2D 使用 Noise IKpsk2 / ChaCha20-Poly1305。EasyTier 采用其默认网络共享密钥模式，没有额外启用 secure mode；两者身份认证和密钥派生语义并不完全相同。UDP 数据在计时前抽查 64 个 IP 帧，全部置位加密标志，无明文数据帧。TCP 使用相同的已校验加密配置，但没有另做 TCP 抓包审计。

每轮先预热 100 次，再测 1000 次 64 字节完整 IPv4 包的往返延迟。吞吐发送 1200 字节完整 IPv4 包，持续 5 秒，再排空 1 秒；接收有效 Mbps 的分母包含这 1 秒。每批最多 32 个发送任务；接收端只统计唯一序号。带载 RTT 在吞吐期间约每 10 ms 尝试一次。三轮按不同顺序串行执行；测量期间没有同时运行本项目构建任务。主机上用户的其他应用未关闭。三轮范围不是置信区间，p95 是各轮 p95 的中位数。

## 2. 最终饱和负载结果

![同口径吞吐与延迟](figures/easytier-core-comparison.png)

{table('final')}

¹ 带载延迟只统计成功往返，必须与失败次数一起读。² `loaded_rtt_timeouts` 包含立即发送拒收和等待回复超时，报告称为“带载失败”；不能当作公网丢包率。发送拒收指引擎未接受该注入包；“已接受包交付率”不包含这些拒收。完整 JSON 还提供对所有尝试包的交付率。饱和注入下两者能接受的速率不同，因此不能拿这一行的带载延迟单独宣称同速率下低几倍。

## 3. 相同 500 Mbps 注入负载

此测试对两者注入相同目标负载，不以最快发送速度挤满队列。由于吞吐分母包括 1 秒排空，5 秒 × 500 Mbps 完整交付对应约 416.7 Mbps，不能将此值误判为容量只有 416.7 Mbps。

{table('paced')}

## 4. 64 字节小包饱和负载

小包负载更突出逐包调度与队列开销，不能只展示 1200 字节大包的有利结果。把表中 Mbps × 1,000,000 / 512 可换算为相同测量窗口的包/秒。

{table('small')}

## 5. 实际优化与失败实验

- 标准 AEAD 使用显式 RingResolver，直接写入最终密文缓冲；解密分配在交给 TUN 时复用。保留完整头部认证、防重放、源地址校验和 nonce 规则。新增与原默认 resolver 的双向互通测试。
- 单播不再创建临时目标数组；普通未分片包不再创建额外堆分配的帧数组。每次至多处理 16 条已就绪命令/事件，不等待凑批。
- 全部线路评分移到 200 ms 控制周期，每包检查当前线路健康；三次新探测的迟滞、过期和失败回退仍保留。
- 识别并修复“本地发送队列满被当作线路失效”的问题。TCP 允许最多 20 ms 背压；拥塞不增加线路失效计数，已关闭任务与传输错误仍增加。新增 8192 包 TCP 突发去重与完整交付回归测试。

| D2D 自身 | 优化前 Mbps | 最终 Mbps | 提升 |
|---|---:|---:|---:|
| UDP | {med('before','d2d/noise/udp','receive_goodput_mbps'):.2f} | {med('final','d2d/noise/udp','receive_goodput_mbps'):.2f} | {udp_gain*100:.1f}% |
| TCP | {med('before','d2d/noise/tcp','receive_goodput_mbps'):.2f} | {med('final','d2d/noise/tcp','receive_goodput_mbps'):.2f} | {tcp_gain*100:.1f}% |

中间实验只加批量调度而未修正拥塞分类，TCP 三轮中位数下降到 {med('after','d2d/noise/tcp','receive_goodput_mbps'):.2f} Mbps；该结果保留在 `easytier-core/after/`，并未用它充当最终版本，也未隐去失败实验。基线在 `before/`，最终在 `final/`，同速率在 `paced/`，小包在 `small/`。每个目录都保存比较程序 SHA-256 和原始三轮 JSON。

## 6. Cloudflare 已实际部署

公网中继：`wss://dots2dots-relay.hurryos.workers.dev/connect`。健康检查：[HTTPS /health](https://dots2dots-relay.hurryos.workers.dev/health)。部署由用户授权的 Cloudflare MCP 完成，启用 `NetworkRoom` SQLite Durable Object、每房间 128 个节点、每客户端 4 MiB/s 令牌桶；访问令牌保存在 secret binding 中。健康检查返回 200，无令牌与错误令牌均返回 401。

以上为 0.1.0 历史部署记录。0.1.1 起已改为只填 `wss://dots2dots-relay.hurryos.workers.dev`，软件自动取得短期连接凭据，无需用户填写 token。另含 Android 启动修复和实时流量图，详见 [0.1.1 发布说明](RELEASE-0.1.1.md)。

正式公网功能验证强制走 WSS：两个本机节点经真实 Cloudflare 中继，20 次空载 RTT，目标 5 秒按 1 Mbps 注入、再排空 5 秒。计时器和最后一批发送使实际发送窗口为 {cloud['send_seconds']:.3f} 秒。测得 RTT p50 **{cloud['rtt_p50_ms']:.2f} ms**、p95 **{cloud['rtt_p95_ms']:.2f} ms**，收到 **{cloud['received_unique_packets']}/{cloud['attempted_packets']}** 个唯一包，尝试包交付率 **{cloud['delivery_of_attempted_pct']:.3f}%**，无重复。按含排空的总窗口计算有效吞吐 **{cloud['receive_goodput_mbps']:.3f} Mbps**，这是限速功能验证，不是带宽上限。公网 JSON 复用了夹具的通用 notes 字段，其中关于回环和 EasyTier 的说明只适用于本地比较；本次公网拓扑以 `transport=relay_wss` 和本节说明为准。

最早的 `cloudflare-live.json` 为未限速冒烟测试，仅排空 350 ms，短于实际 WAN RTT；其中低交付率不能独立证明永久丢包，故保留历史并用本次长排空、限速实测补充。Workers 只提供 WSS 协调/中继，UDP 和 QUIC 直连由客户端完成。当前主机到云中继存在数百毫秒延迟，不能把部署成功说成低延迟已优化。没有跨设备 NAT 打洞率样本。

## 7. 复现与结论边界

[共享测试程序说明](../benchmarks/easytier-core/README.md) · [机器可读汇总](easytier-core-summary.json) · [公网部署记录](cloudflare-deployment.json) · [公网数据](cloudflare-paced.json) · [协议](../docs/PROTOCOL.md) · [交付说明](../dist/START-HERE.md)

本轮给出了原版 EasyTier 的直接可复现比较和可用公网中继，也改善了 D2D 的实现。**目前仍没有实现或证明“比 EasyTier 快很多倍”“99% 公网打洞”“1000 倍延迟/速度提升”**。更高吞吐仍需要继续消除逐包套接字与单所有者引擎的成本，UDP 批量系统调用/GSO、多核按 peer 分片应单独开发并测量；它们没有作为已实现能力列入交付。Linux/Android 已重建与结构校验，但没有真机运行性能结果；150 秒轮换测试也不能代替数日稳定性或独立安全审计。
"""
(reports/"EASYTIER-COMPARISON.md").write_text(text,encoding="utf-8")
body=markdown.markdown(text,extensions=["tables","fenced_code"])
page='<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Dots2Dots · EasyTier 源码对比</title><style>body{font:16px/1.85 system-ui,"Microsoft YaHei",sans-serif;color:#17243b;background:#f3f6fa;margin:0}main{max-width:1240px;margin:32px auto;background:white;padding:44px;border-radius:14px}h1{line-height:1.4;color:#174482}h2{margin-top:36px;border-top:1px solid #ddd;padding-top:22px}table{border-collapse:collapse;width:100%;display:block;overflow:auto;font-size:13px}td,th{padding:10px;border-bottom:1px solid #dce3ed;white-space:nowrap}th{background:#edf3fc}img{max-width:100%}a{color:#2166d1}code{background:#edf2f8;padding:2px 4px}li{margin:10px 0}@media(max-width:700px){main{margin:0;padding:20px;border-radius:0}}</style><main>'+body+'</main></html>'
(reports/"EASYTIER-COMPARISON.html").write_text(page,encoding="utf-8")
print(json.dumps({"d2d_udp_gain_pct":udp_gain*100,"d2d_tcp_gain_pct":tcp_gain*100,"d2d_vs_easytier_udp":udp_ratio,"d2d_vs_easytier_tcp":tcp_ratio,"rtt_reduction_pct":latency_change*100},indent=2))
