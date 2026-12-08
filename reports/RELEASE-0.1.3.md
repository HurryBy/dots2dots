# Dots2Dots 0.1.3：Android WSS 根证书修复

日期：2026-12-05（Asia/Shanghai）。Android、Windows、Linux 同步重建，协议仍为 D2D/1。

## 原因与修复

Android 连接公网 WSS 中继时出现：

```text
IO error: no native root CA certificates found (errors: [])
```

此前 `tokio-tungstenite` 仅启用 `rustls-tls-native-roots`。Android 原生 Rust 证书加载路径并不等同于 Java/系统应用的证书访问方式，可能返回空证书列表，且没有 I/O 错误，所以出现 `errors: []`。WSS 握手在发送应用请求之前失败，普通重试无法补出根证书。

0.1.3 同时启用 `rustls-tls-native-roots` 和 `rustls-tls-webpki-roots`，将 Mozilla 公共信任根随客户端打包。系统库为空时仍有公共根可用；可读的系统根继续加入，保留桌面自建 CA 的支持。证书链、服务器域名、签名、有效期继续由 rustls 校验，没有改成忽略证书错误，也不需要用户安装证书或填写 token。

依赖锁定为 `webpki-roots 0.26.11`（兼容封装）及 `webpki-roots 1.0.11`（根列表）。内置根列表需要通过后续应用升级维护。已有网络重连机制继续用于真实的临时网络故障；这次消除的是“空根证书导致必然重试”的原因。

## 验证

使用两个独立的 CLI 子进程，将 `SSL_CERT_FILE` 指向空文件、`SSL_CERT_DIR` 指向空目录；不修改主机证书库。

| 检查 | 结果 |
|---|---|
| 0.1.2 + 空系统证书库 | 复现相同 `no native root CA certificates found (errors: [])` |
| 0.1.3 + 同样空证书库 | 使用普通公网地址完成 WSS、自动准入与上线，重连次数 0 |
| 未知签发 CA | 拒绝，未发送 HTTP 请求 |
| 受信 CA 签发但域名错误 | 拒绝，未发送 HTTP 请求 |
| 受信 CA 签发但证书过期 | 拒绝，未发送 HTTP 请求 |
| 测试进程信任的私有 CA + 正确域名/有效期 | TLS 成功，收到测试 HTTP 响应 |

原始结构化证据：[tls-roots-0.1.3.json](tls-roots-0.1.3.json)。复现脚本：[verify-tls-roots.py](../scripts/verify-tls-roots.py)，本地测试证书和私钥由脚本临时创建并清理，不写入源码或发行包。

这是 Windows 上使用与 Android 相同 Rust TLS 路径的回归，另检查了 Android 目标的两种根证书功能均启用。本次没有可用的 adb 设备，因此没有声称完成 Android 真机连接或 VPN 收发验收。Android release APK 已构建并验证 v2/v3 签名、16 KB ELF/APK 对齐和版本。前端 5 项测试及生产构建通过；此前 34 项 Rust/双 NAT 测试属于 0.1.2 历史记录，本轮未重复长时或性能测试。

## 安装

使用 [Android 0.1.3 APK](../dist/Dots2Dots-0.1.3-android-arm64-test.apk) 覆盖安装。沿用原测试签名，versionCode 为 1003，可从 0.1.2 升级并保留应用数据。名称、NAT 只读展示、流量图及有限选路功能继续保留。

中继继续只填 `wss://dots2dots-relay.hurryos.workers.dev`，网络名和密码不变，Worker 无需重部署。与 0.1.2 节点仍兼容。

[Windows 安装包](../dist/Dots2Dots_0.1.3_x64-setup.exe) · [Windows 便携包](../dist/Dots2Dots-0.1.3-windows-x64.zip) · [Linux DEB](../dist/dots2dots_0.1.3_amd64.deb) · [Linux 静态 CLI](../dist/Dots2Dots-0.1.3-linux-x86_64-static.tar.gz) · [源码](../dist/Dots2Dots-0.1.3-source.zip) · [校验值](../dist/SHA256SUMS.txt)
