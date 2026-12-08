# Dots2Dots 0.1.1

2026-12-05。Windows、Linux、Android 客户端、原生中继 CLI 及 Workers 部署源码一并更新。

## 只填公网中继地址

客户端中继地址填写：

```text
wss://dots2dots-relay.hurryos.workers.dev
```

无需 token、`#` 后缀或手动拼接 `/connect`。软件自动补全路径，申请短期连接凭据并完成握手；重连会重新申请。用户仍填写虚拟网络名和网络密码，同一网络的设备使用相同值。

长期签名密钥只在 Worker secret binding 中保存。自动准入凭据有效期 120 秒，绑定服务器域名、网络能力标识、节点标识和连接 IP，不落盘。Worker 的准入限流为每 IP 每分钟 30 次握手尝试，每网络最多 128 个节点，每客户端中继预算 4 MiB/s。自动准入开放公共中继使用，凭据是短期连接许可，不是用户账号认证；虚拟网络隔离与端到端数据保护仍使用网络名、密码和 Noise 会话。

已通过 Cloudflare MCP 更新实际公网服务。两个真实客户端仅提供普通公网地址，完成 20 次双向加密往返，40/40 个 1200 字节完整 IP 包逐字节一致、零丢失，RTT p50 283.54 ms。本轮是功能验证，不是吞吐上限或公网打洞率测量。原始记录：[cloudflare-auto-admission.json](cloudflare-auto-admission.json)。

## 实时上传／下载波形

网络节点区域新增流量面板：上传蓝色实线、下载绿色虚线，显示最近 60 秒的实际内部 IP 字节速率，每秒更新。纵轴自动调整，鼠标或触摸可查看某个采样点；断开或超过 2.5 秒没有新状态时写入零值，后台挂起的空白时间补零，历史最多保留 60 个采样。图表表示该虚拟网络流量，不表示设备的所有互联网流量，也不是自动测速。

数据来自 Rust `NodeSnapshot.tx_bps/rx_bps`，界面没有随机流量生成逻辑。已验证历史截断、缺失时间、非有限数值及断开状态；Android 15 模拟器和窄屏浏览器均已检查版式。本轮 Android 检查使用未连接的真实页面，尚未完成 Android VPN 数据流驱动曲线的端到端验证。

![Android 实际界面](figures/android-0.1.1-traffic.png)

## Android 崩溃修复与交付验证

修复 R8 删除 Jackson 反射枚举方法造成的启动崩溃，见 [具体原因和验证](ANDROID-STARTUP-FIX.md)。发布 APK 在原先崩溃的模拟器上连续五次冷启动通过；使用相同签名覆盖安装，没有清空用户数据。

本轮 24 项 Rust、17 项 Worker、5 项前端测试通过；Windows 真实 Wintun 3/3 往返通过；三平台构建完成。Linux 仍未运行验收，Android 已验证模拟器启动与页面，未做物理手机或 VPN 收发验收。0.1.0 性能对比报告继续保留为历史实测，不能当成 0.1.1 的重新测量。

交付入口：[START-HERE.md](../dist/START-HERE.md)。Windows/Linux 使用 0.1.1 文件，Android 使用 `Dots2Dots-0.1.1-android-arm64-test.apk`；不要继续安装旧的 0.1.0 APK。完整源代码、报告和复现脚本随新版源码包提供。
