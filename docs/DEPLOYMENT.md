# 中继部署

## 原生服务器

Linux 中继不需要 root 或 TUN 权限。使用交付的静态 `d2d` 二进制，或自行构建。

```sh
./d2d relay --listen 127.0.0.1:29800 --udp 0.0.0.0:29801 --quic 0.0.0.0:29802
```

生产环境推荐在 TCP 控制入口前使用 Caddy：

```caddyfile
relay.example.com {
    reverse_proxy 127.0.0.1:29800
}
```

防火墙放行 TCP 443，以及 UDP 29801、29802。Caddy 负责 WSS 证书；UDP 与 QUIC 直接到原生中继，不经过普通 HTTP 反向代理。节点间需要允许各自发起的打洞探测。HTTP 域名若被只代理 HTTP 的 CDN 接管，UDP/QUIC 中继入口可能不可达，客户端会回退到 WSS。

默认原生中继客户端只需填写 `wss://relay.example.com`、虚拟网络名和密码。原生服务器若主动设置 `D2D_RELAY_TOKEN`，属于管理员选择的旧版私有准入模式，需要预先分发凭据；当前公网 Workers 使用下文的自动准入，不要求用户处理令牌。

`GET /health` 返回版本、在线连接数与运行时间，不返回网络能力标识、节点名单或密钥。默认每节点转发预算为 64 MiB/s，可通过服务器端的 `--peer-mib-per-second` 调整；局域网基准测试显式提高该预算以测量引擎能力。

可使用 [systemd 示例](../deploy/dots2dots-relay.service)。修改其中二进制路径和环境文件路径，再由服务器管理员安装服务。不要把令牌提交到 Git。

## Cloudflare Workers

```sh
cd workers/relay
npm ci
npm run check
npm test
npm run dry-run
npx wrangler login
npx wrangler secret put RELAY_TOKEN
npm run deploy
```

使用 Wrangler 实际返回的 Worker 域名：

```text
wss://实际Worker名称.实际账户.workers.dev
```

工程已配置 SQLite-backed Durable Object 迁移和网络绑定。每个网络能力标识对应一个 Room，负责会话、冲突检测、租约续期和加密帧转发。`RELAY_TOKEN` 只作为服务器端签名密钥；`AUTO_ADMISSION=true` 时，客户端首个握手自动取得有效期 120 秒、绑定域名/网络/节点/客户端 IP 的 HMAC 凭据，再自动重试握手。凭据不写入配置文件，也不需要用户复制。Worker 在创建 Room 前检查凭据；每个来源 IP 每分钟最多 30 次准入请求。此模式是受配额约束的公共中继，不是基于用户账号的私有访问控制；网络隔离和端到端加密仍由网络名与密码决定。

本地验证：`npm run dev`，然后将客户端指向 `ws://127.0.0.1:8787`。

2026-12-05 已通过用户授权的 Cloudflare MCP 部署并更新 `dots2dots-relay`，公网地址为 `wss://dots2dots-relay.hurryos.workers.dev`。健康检查返回 200，无凭据握手返回带短期凭据的 401（程序自动处理），错误凭据被拒绝。纯公网地址实测完成 20 次加密往返，40/40 个 1200 字节 IP 包逐字节相符。见 [部署记录](../reports/cloudflare-deployment.json) 与 [自动连接实测](../reports/cloudflare-auto-admission.json)。

当前部署启用 SQLite Durable Object `NetworkRoom`、每房间最多 128 个在线节点、每客户端 4 MiB/s 令牌桶。它只提供 WSS 协调和中继，UDP/QUIC 直连仍由两端客户端建立。网络房间位置与跨境路由会影响中继延迟；不是“用 Workers 就能降低延迟”的保证。

`dist/CONNECTION.txt` 提供普通公网地址与连接说明。旧的 `PRIVATE-CONNECTION.txt` 也已替换为无需 token 的说明。服务器签名密钥仍保存为 Cloudflare secret binding，不嵌入 App；部署到自己的账户时按本节 Wrangler 步骤设置服务器密钥即可。

Workers 的入站传输是 WebSocket/TCP，没有原生 UDP/QUIC 监听能力。它能协调客户端直连，并在打洞失败时转发端到端密文。默认每节点转发预算为 4 MiB/s，可修改 `wrangler.toml` 的 `BYTES_PER_SECOND`。Cloudflare 配额、CPU 限制、地域和费用仍适用；大流量优先使用 P2P 或原生中继。

## 地址策略

示例：虚拟网段 `10.77.0.0/24`，自动池 `10.77.0.100`–`10.77.0.240`，租期 3600 秒，静态节点使用 `10.77.0.10`。

所有节点都应填写相同的网段、池、租期和 DNS。每个静态节点的“本机 IP”可以不同。DNS 留空时使用现有系统设置。Linux 自定义 DNS 需要 systemd-resolved；Android 使用 VPN 网络的 DNS 配置。

系统只添加虚拟网段路由，不接管默认网关。已经在物理网络使用的子网应避开。两个节点之间的服务仍需允许虚拟接口上的相应应用端口；本程序不关闭系统防火墙。


## 0.1.5 命名房间与日志

公共 Worker 已更新为 0.1.5；所有客户端与自建原生中继一起升级。新房间根据网络名定位，首次新版加入登记密码派生摘要，三次错密锁定对应设备。旧版基于密码的房间 ID 不会自动迁移。Workers 在 Durable Object 保存密码摘要和锁定；原生中继当前在内存保存，重启会重置。没有自助改密/解锁面板。

调试版客户端自动上传连接元数据，房间成员可导出双方记录。Worker 每房间限量保留约8192条并按1小时清理；日志包含地址和设备信息，不包含应用包内容或连接凭据。`workers/relay/deployed/worker-0.1.5.js` 为实际部署文件，SHA256 与部署记录绑定。
