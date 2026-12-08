# 构建与复现

## 工具链

本次构建使用 Rust 1.95、Node.js 24、Tauri 2、JDK 17。Rust 依赖由根目录 `Cargo.lock` 固定；前端和 Workers 各自具有 `package-lock.json`。不依赖 EasyTier/FastP2P/WireGuard 才能运行产品。

```sh
cargo test --release -p d2d-protocol -p d2d-core --lib
cargo build --release -p d2d-cli
cd apps/desktop
npm ci
npm test
npm run build
npm run tauri -- build
```

命令行二进制名为 `d2d`，图形二进制名为 `Dots2Dots`，避免 Windows 不区分大小写导致两者互相覆盖。

## Windows

需要 Visual Studio C++ Build Tools、Windows SDK、Rust MSVC 工具链与 WebView2。

```powershell
cargo build --release -p d2d-cli
cd apps/desktop
npm ci
npm run tauri -- build --bundles nsis
```

图形程序内含请求管理员权限的 manifest。TUN 验证需要在管理员终端执行：

```powershell
.\target\release\d2d.exe verify-tun --output reports/windows-tun.json
```

## Linux

推荐 Ubuntu 24.04 原生构建：

```sh
sudo apt-get install build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev libsoup-3.0-dev libxdo-dev libssl-dev patchelf pkexec
cargo build --release -p d2d-cli
cd apps/desktop
npm ci
npm run build
npm run tauri -- build --no-bundle
cd ../..
python3 scripts/package-linux.py --target target/release
```

图形二进制和 `d2d` 必须安装到同一个目录。图形程序用 `pkexec d2d tun-fd ...` 请求临时权限助手；助手校验 Unix 套接字目录权限和对端 UID，将配置好的 TUN 文件描述符通过 SCM_RIGHTS 交还，随后退出。不要用 root 运行 WebKit 图形界面。

本次 Windows 主机还通过 Zig 和经过校验的 Ubuntu 24.04 sysroot 交叉编译 Linux GUI。`scripts/linux-sysroot.py` 下载官方归档并检查 SHA256，`scripts/build-linux-cross.ps1` 执行交叉链接。这是构建验证，不代表已在 Linux 桌面实机执行。

静态中继可单独构建：

```sh
rustup target add x86_64-unknown-linux-musl
cargo zigbuild --release -p d2d-cli --target x86_64-unknown-linux-musl
```

## Android

使用 JDK 17（也可使用兼容的 JDK 21）、Android SDK 35 / Build Tools 35.0.0、NDK 27.2.12479018 和 Rust `aarch64-linux-android` 目标。工程固定 Gradle 8.11.1 / AGP 8.9.1 / Kotlin 2.2.10 / AndroidX Lifecycle 2.9.4，使本地 SDK 与 Tauri Android 库保持一致。

```sh
cd apps/desktop
npm ci
npm run build
npm run tauri -- android build --apk --target aarch64 --ci
```

先设置 `JAVA_HOME`、`ANDROID_HOME`、`NDK_HOME`。Android 工程已经初始化并包含本项目的 `VpnPlugin`、`DotsVpnService` 和 manifest，**不要再次执行 init 覆盖这些文件**。需要其他 ABI 时增加 `armv7` 或 `x86_64` 目标并重新构建。

Windows 也可使用 `scripts/build-android.ps1`。只有在 Java 报 `Unable to establish loopback connection` 且堆栈指向 Unix-domain pipe 时，才添加 `-UnixPipeWorkaround`；它让 Java 使用 TCP 回环管道。`-ProxyHost` / `-ProxyPort` 仅为构建依赖下载设置代理，不写入产品配置。本次主机使用了这项兼容处理。工程关闭 Kotlin 增量缓存，避免 Cargo 缓存与项目位于不同盘符时出现相对路径错误。

根目录 `.cargo/config.toml` 为 Android 原生库设置 16 KiB ELF 段对齐。交付 APK 同时经过 `zipalign -P 16` 校验，面向 Android 7.0 及以上的 arm64 设备；这项结构检查不代替真机测试。

Android 独立补丁版本在 `apps/desktop/src-tauri/tauri.android.conf.json` 指定，当前为 0.1.5（versionCode 1005），签名脚本从此处读取 APK 文件名。release 必须将 `getDefaultProguardFile("proguard-android-optimize.txt")` 与 Tauri、VPN 规则一同交给 R8。缺少 Android 默认规则会删除反射使用的枚举 `values()/valueOf()`，使 Jackson 在 Tauri 插件管理器初始化时崩溃。不要通过关闭整个 release 的混淆来掩盖该问题。

使用已签名的最终 APK 执行启动回归（需要已连接且明确指定的设备）：

```sh
python scripts/android-smoke.py --serial DEVICE_SERIAL --apk dist/Dots2Dots-0.1.5-android-arm64-test.apk --install --device-kind emulator --starts 5
```

真机测试改用 `--device-kind physical`。脚本覆盖安装而不清空数据，对五次冷启动逐次检查进程和前台 Activity，读取实际 WebView 界面验证主页面与版本，并检查后台返回、该时段的应用崩溃日志。结果保存到 `reports/android-startup.json`，绑定实际 APK SHA-256；这仍不代替 VPN 数据面测试。

本地测试签名可执行 `scripts/sign-android-test.ps1`，需要同样的 `JAVA_HOME` 和 `ANDROID_HOME`。密钥保存在被忽略的 `.tools`，不会放入交付包；不要把这个测试密钥当作生产发行密钥。

发行渠道需使用自己的签名密钥。交付包若标记为测试签名，则适用于侧载验证，不冒充应用商店签名。不能根据 APK 编译成功声称通过 Android 实机、后台保活或厂商电源管理验收。

打包前可在生成的 Android 工程运行 `./gradlew :app:exportRuntimeDependencies`，随后执行 `python scripts/collect-android-licenses.py` 和 `python scripts/collect-licenses.py`，收集实际运行依赖的许可文本。更新许可后重新打包，使 APK 与安装包携带最新内容。

## WSS 信任根回归

0.1.3 同时启用 tokio-tungstenite 的 `rustls-tls-native-roots` 与 `rustls-tls-webpki-roots`。不要移除后者：Android 原生证书读取可能得到空列表，即使系统浏览器能访问 HTTPS。webpki-roots 公共根随程序打包，仍执行标准证书校验。

`python scripts/verify-tls-roots.py` 使用 0.1.2/0.1.3 CLI 对比空系统根证书库，并检查未知 CA、错误域名、过期证书拒绝及私有可信 CA 接受。需 Python cryptography；通过 `--baseline` 指向解压后的 0.1.2 CLI。证书环境变量仅设置在测试子进程，测试证书自动清理。结果不是 Android 真机 VPN 验收。

## Workers

```sh
cd workers/relay
npm ci
npm run check
npm test
npm run dry-run
npm run dev
```

端到端测试需同时运行本地 Worker 和当前版本的 `d2d`：

```sh
d2d bench --relay ws://127.0.0.1:8787 --paths udp,quic,tcp,relay_tcp --output reports/workers-local.json
```

测量引擎吞吐时应通过本地 Wrangler 覆盖 `BYTES_PER_SECOND`，否则结果可能主要体现默认带宽配额。报告必须记录这一变更，不能把本地模拟器结果当作 Cloudflare 公网结果。

## 密钥轮换持续测试

普通测试跳过耗时项；显式执行下面命令，验证跨过 120 秒轮换边界后连续双向消息仍能送达：

```sh
cargo test --release -p d2d-core rekeys_without_losing_application_packets -- --ignored --nocapture
```

## 参考项目测量

EasyTier 源码级比较使用独立 Cargo 工作区，构建方法见 [共享夹具说明](../benchmarks/easytier-core/README.md)。它需要 protoc（本次使用 26.1）；`PROTOC_INCLUDE` 指向包含 `google/protobuf/descriptor.proto` 的目录。产品 Cargo 工作区不包含 EasyTier 依赖，也不分发比较工具二进制。

参考代码位于忽略目录 `.reference`。WireGuard 的测量程序通过 Go module replace 导入该目录中的官方源码；应检出 [参考版本](REFERENCES.md) 中的准确提交。

```sh
cd benchmarks/wireguard-go
go mod tidy
go build -o ../../wireguard-benchmark .
cd ../..
./wireguard-benchmark -seconds 3 -samples 200 -payload 1200 -output reports/wireguard-go.json
```

Windows RTT 使用 QPC，以免 Go 的较粗时间源将亚毫秒结果量化为 0。D2D 使用 Rust Instant，在 Windows 上也由 QPC 支撑。

`benchmarks/easytier.py` 与 `benchmarks/fastp2p.py` 使用官方下载的参考二进制，测量其 UDP 应用端口转发。FastP2P 同时使用上游本地 TLS 协调测试夹具。它们的测试接口与内存 TUN 不同，结果应分表展示，不以这些差异制造性能倍数。

EasyTier 的脚本包含纯本机 UDP 基线和 1 / 5 / 10 / 25 / 50 / 100 Mbps 负载阶梯。结果记录每档实际发送速率、接收唯一包数、有效吞吐和交付率。不要把不加限速的发送洪泛产生的排队丢包当作产品最大带宽。

FastP2P 的 Windows 参考程序会管理全局命名的防火墙规则，脚本因此要求显式 `--isolated-host`，应在专用测试机或虚拟机中使用。本次未获得有效的应用转发性能结果，报告保留失败状态，不以零吞吐替代未知结果。
