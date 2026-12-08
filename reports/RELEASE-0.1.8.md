# Dots2Dots 0.1.8

日期：2026-12-07（Asia/Shanghai）。Windows / Linux / Android 客户端、京东云自建原生中继与 Cloudflare Workers 中继同步更新至 `0.1.8`。

## 核心改动

1. **协商阶段可视化与防焦虑体验**：
   - 节点主机名右侧新增**实时协商状态徽章与旋转动画**，配合平滑动态阶段进度条清晰呈现打洞进展（`加密握手` → `阶段 1/3 直连探测` → `阶段 2/3 协同穿洞` → `阶段 3/3 阵列碰撞` → `确认直连线路`），即使当前暂走 `TCP 中继` 也能直观看到后台穿洞进度。
   - 当全阶段高强度打洞完成仍受双端严格对称 NAT 或运营商 UDP 策略阻断时，切换为醒目的暖黄标识 **`持续探测 · 大概率无法直连`**，明确告知当前由中继（或 P2P 跳板）稳定承载流量，同时后台继续低频探测。
2. **展开线路详情极简化**：
   - 节点展开面板移除所有未连接/探测中的临时候选与丢包率数字杂讯，仅保留**已成功连通的线路**（标记 `当前使用` 或 `备用已连通`）及其实际延迟。
3. **双端全链路打洞协商诊断导出（Schema v2）**：
   - 修复高频并发穿洞阶段 `probe_sent`/`probe_timeout` 冲刷本地环形日志缓冲区的问题，改为前序采样 + 按节点精确计数聚合。
   - 新增完整的 `net_env_discovered`、`port_mapping_unavailable`/`port_mapped`、`nat_report_ready`、`nat_profile_tx`/`nat_profile_rx`、`tcp_stun_summary`、`tcp_punch_sync_tx`/`rx`、`tcp_punch_wave_result`、`punch_birthday_expanded`、`peer_witness_rx` 与 `selection_tx` 追踪。
   - 点击“导出网络日志”时通过 `DebugCollect` 触发房间内**双方节点同步上报完整 `peer_negotiation_summary`**（包含双方物理网卡/网关/IPv6、NAT 映射与过滤画像、UPnP/PCP 状态、STUN 观测表、对称阵列与 Feistel 游标进度及健康路由表），单份导出文件即可完整复盘双端为何未能直连及优化方向，且严格过滤密码、令牌、私钥与应用载荷。
4. **裸 IP 中继地址智能识别与双中继部署**：
   - 客户端支持直接填写 `117.72.222.251:6969` 或 `ws://117.72.222.251:6969` 自动匹配原生 `ws://` 协议；域名地址仍默认使用 `wss://`。
   - 部署京东云原生双协议中继（`117.72.222.251:6969` TCP WebSocket + 原生 UDP 6969 同端口反射与中继），并同步更新 Cloudflare Workers 中继至 `0.1.8`。
