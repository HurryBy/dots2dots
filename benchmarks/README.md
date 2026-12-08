# 性能测量入口

先构建当前版本的 `d2d`。运行测量时关闭本项目的编译任务，按顺序运行各项测试；不要将多个吞吐测试同时运行。每项均保留原始 JSON，不能只选最快一轮。

## D2D 与 wireguard-go 的内存 TUN 测试

两个端点交换完整 IPv4 包，使用真实操作系统套接字和实际加密数据路径。64 字节包测 RTT，1200 字节包测吞吐，20 次预热不计入 RTT。吞吐按接收字节计算，并把 350 ms 排空期计入分母。测试不创建 OS TUN，不经过物理网卡。

```sh
d2d bench --seconds 3 --samples 200 --payload 1200 --output reports/d2d-native.json

# 参考代码不随产品源码包分发，先检出固定版本。
git clone https://github.com/WireGuard/wireguard-go .reference/wireguard-go
git -C .reference/wireguard-go checkout b3bc704ef0ee21a36298601a9e1e5ff90377ac52
cd benchmarks/wireguard-go
go mod download
go build -o ../../wireguard-benchmark .
cd ../..
./wireguard-benchmark -seconds 3 -samples 200 -payload 1200 -revision b3bc704ef0ee21a36298601a9e1e5ff90377ac52 -output reports/wireguard-go.json
```

Windows 使用生成的 `.exe`。WireGuard 引擎保持官方源码原样；本目录仅实现外部测试夹具。两者的运行时、工作线程和内存队列实现仍有差异，因此结论限定在本机与这组负载内。

## Workers

在单独终端运行：

```sh
cd workers/relay
npm ci
npx wrangler dev --ip 127.0.0.1 --port 8788 --var BYTES_PER_SECOND:1073741824
```

然后回到工程根目录：

```sh
d2d bench --relay ws://127.0.0.1:8788 --paths udp,quic,tcp,relay_tcp --seconds 3 --samples 200 --payload 1200 --output reports/workers-local.json
```

高带宽预算只用于测量，不改变正式配置的默认配额。本地 workerd/Wrangler 结果不能替代 Cloudflare 公网多地域测试。`reports/baseline` 保存批量载体实现前的测量，最终版本见 `reports/runs`。

## EasyTier 原始核心同口径对比

新增 [easytier-core/README.md](easytier-core/README.md) 的共享 Rust 夹具，固定并编译原版 EasyTier 2.7.1 源码，直接在 IP 包入口和出口比较。包含 UDP/TCP、AES-GCM/ChaCha20、饱和负载、500 Mbps 固定负载、64 字节小包、带载 RTT 与 CPU/Gbit。此测试用于与 D2D 比较；以下旧应用网关测试仅保留作历史记录。

## EasyTier 与 FastP2P 的应用网关测试

从项目的官方 Releases 获取指定二进制（EasyTier 2.6.4、FastP2P 2.0.168）。产品交付包不包含这些参考二进制。

```sh
python benchmarks/easytier.py --binary /path/to/easytier-core --seconds 3 --samples 200 --rates 1,5,10,25,50,100 --output reports/easytier.json
```

该脚本通过 UDP 应用端口转发测量，包含 EasyTier 用户态 IP 栈和 Python 夹具。它另测纯本机 UDP 基线，逐档记录实际注入速率和交付率。**不能把这个接口的吞吐直接除到内存 TUN 的吞吐上生成产品性能倍数。**

FastP2P 需先检出上游协调测试夹具：

```sh
git clone https://github.com/windows0041/fastp2p .reference/fastp2p
git -C .reference/fastp2p checkout 61b434f668dfa12ae0c673fcf1f306a7a10dfe15
python -m pip install cryptography
# 只在专用隔离测试机中运行；Windows 参考程序会管理全局防火墙规则。
python benchmarks/fastp2p.py --binary /path/to/fastp2p --isolated-host --output reports/fastp2p.json
```

本次 FastP2P 的官方客户端与本地协调夹具完成了连接，但应用转发未形成有效测量；报告标记为不可用。不能把测量失败解释为产品吞吐为零，或解释为其公网打洞能力差。

## 公网 NAT 验收

当前没有公网分层样本。后续应分别统计“认证直连建立”和“仅中继可达”，覆盖不同运营商、移动网络、双重 NAT、端点相关映射、UDP 禁用和 IPv6 环境，并保留失败原因。回环测试或 100% 本地数据包交付率不是 99% 公网打洞率的证据。
