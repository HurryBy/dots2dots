# Android 0.1.1 启动崩溃修复

2026-12-05。用户反馈 0.1.0 安装后打开即崩溃。通过已连接的 MuMu Android 15 模拟器取得真实崩溃日志，并在同一环境复现。

## 根因

release 启用了 R8，却只加载项目和 Tauri 的规则，没有加载 Android 默认 `proguard-android-optimize.txt`。`PluginManager` 初始化 Jackson `ObjectMapper` 时，通过反射枚举 `SerializationFeature`；R8 已删除其 `values()`，因此抛出：

```text
java.lang.ExceptionInInitializerError
  at app.tauri.plugin.PluginManager.<clinit>
Caused by: java.lang.NoSuchMethodException: B0.H.values []
```

旧映射文件明确将 `com.fasterxml.jackson.databind.SerializationFeature` 映射到 `B0.H`，旧 usage.txt 列出了被裁剪的 `values()` 和 `valueOf()`。这不是网络连接失败，也不是协议加密异常。

## 修复

在 `apps/desktop/src-tauri/gen/android/app/build.gradle.kts` 的 release 规则中加入 Android 默认优化规则，继续保留 R8 优化与 Tauri/JNI/VPN 规则。新 seeds.txt 确认 `SerializationFeature.values()` 保留。应用更新为 0.1.1 / versionCode 1001，使用原测试签名，可以覆盖安装保留数据。页面版本号改为读取本机应用版本。

## 实际验证

- 签名后的 minified release APK 覆盖安装到原先崩溃的 Android 15 / API 35 MuMu 模拟器。
- 连续五次强制停止后冷启动，每次均有活动进程且主 Activity 在前台。
- WebView 主界面和 `v0.1.1` 均被实际读取；IP 配置窗口可打开、取消；实时流量图正常显示。
- 返回系统桌面后再打开，保持同一进程；验证期间无新的应用崩溃。
- v2/v3 签名、16 KB ELF 与 APK 对齐校验通过。

脚本：[android-smoke.py](../scripts/android-smoke.py)。机器可读证据：[android-startup.json](android-startup.json)，其中记录实际 APK SHA-256、五次启动结果及 Android/WebView 版本。模拟器为 x86_64，运行 arm64 APK 时使用其 ARM 兼容层；不等价于物理 ARM 手机验证。VPN 服务授权、隧道数据面和厂商后台策略尚未做本轮 Android 验收。

旧版 0.1.0 的编译和结构检查遗漏了运行时崩溃，本轮已把最终签名 APK 的启动验证纳入交付检查。
