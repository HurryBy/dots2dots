# 参考项目与许可

调研时固定的源码版本：

| 项目 | 源码版本 | 调研重点 |
|---|---|---|
| [FastP2P](https://github.com/windows0041/fastp2p) | `61b434f668dfa12ae0c673fcf1f306a7a10dfe15` | NAT 映射/过滤区分，多传输、TCP/QUIC 与中继协作 |
| [wireguard-go](https://github.com/WireGuard/wireguard-go) | `b3bc704ef0ee21a36298601a9e1e5ff90377ac52` | Noise、发送计数器、重放窗口、密钥生命周期 |
| [EasyTier](https://github.com/EasyTier/EasyTier) | `4efa852c54018ccfb8a86a577827dabc821dd75a` | 节点发现、候选路径、多种隧道和平台适配边界 |

FastP2P 和 wireguard-go 的所查版本为 MIT；EasyTier 的所查版本为 LGPL-3.0。产品不导入这些项目的网络引擎，不直接复制其实现。参考仓库放在被忽略的 `.reference`，不会混入源代码或客户端交付包。基准测试会单独使用官方源码或二进制，并标记其版本。

## 0.1.2 打洞复核

| 上游源码位置 | 阅读到的机制 | 本项目对应与差距 |
|---|---|---|
| EasyTier `easytier-core/src/connectivity/hole_punch/udp/{client,common,task,server,socket_array}.rs` | 对端协调、NAT 类型组合、socket array、不同策略的任务调度 | 新增加密协同、双端有限多套接字探测；未实现其完整 NAT 组合和随机对称 NAT 策略 |
| EasyTier `easytier-core/src/connectivity/stun/{collector,client}.rs` | 多来源观测、映射及过滤特征收集 | 同数据套接字多提供方重试、按服务器记录；另用 RFC 5780 检测映射/过滤，无完整样本时保留未知 |
| FastP2P `src/client.c`、`src/stun.c` | 协调打洞、对端映射驱动的端口预测、有限探测与多套接字策略 | 修复预测依据，添加候选轮转、真实源端口学习；尚无多套接字生日策略 |
| FastP2P `src/tcp_nat.c` | TCP NAT 穿透专用逻辑 | 本项目仅双向拨打已知 TCP 候选，未实现 TCP simultaneous-open |
| wireguard-go `device/` | 密钥轮换、认证与重放管理 | 保留标准 Noise 与独立重放窗口；WireGuard 本身不是完整协调打洞服务 |

这份映射表示实际阅读与独立实现的范围，不能据此声称兼容上游线协议或具有相同打洞率。具体缺陷、修复和验证边界见 [打洞复核报告](../reports/NAT-DISCOVERY-REVIEW.md)。

标准与基础组件：

- [Noise Protocol Framework](https://noiseprotocol.org/noise.html)
- [RFC 5389：STUN](https://www.rfc-editor.org/rfc/rfc5389)
- [RFC 6479：重放窗口](https://www.rfc-editor.org/rfc/rfc6479)
- [RFC 9000：QUIC](https://www.rfc-editor.org/rfc/rfc9000)
- [RFC 9221：QUIC DATAGRAM](https://www.rfc-editor.org/rfc/rfc9221)
- [RFC 9287：QUIC fixed bit](https://www.rfc-editor.org/rfc/rfc9287)
- snow、Quinn、rustls、Argon2、tun-rs、Tauri、Vue 和 Element Plus。

程序使用这些独立开源库；“自研协议”不等于自行重写密码算法、操作系统驱动、QUIC 或 UI 框架。发行包附带第三方许可与 Wintun 的分发许可。
