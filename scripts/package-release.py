"""Package verified release binaries, reproducible source and deployment assets."""
import hashlib
import io
import json
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import zipfile

root = pathlib.Path(__file__).resolve().parents[1]
out = root / "dist"
out.mkdir(exist_ok=True)
version = "0.1.9"
verification = json.loads((root / "reports/verification.json").read_text(encoding="utf-8"))
android_file = verification["android"]["file"]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def safe_source_files():
    names = subprocess.check_output(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root).decode("utf-8").split("\0")
    allowed = {".cargo", ".github", "apps", "benchmarks", "crates", "deploy", "docs", "examples", "licenses", "reports", "scripts", "workers"}
    top = {".dockerignore", ".gitignore", "Cargo.toml", "Cargo.lock", "README.md", "LICENSE", "THIRD_PARTY_LICENSES.txt"}
    files = []
    for name in sorted(set(filter(None, names))):
        relative = pathlib.PurePosixPath(name)
        if relative.parts[0] not in allowed and name not in top:
            continue
        assert not relative.is_absolute() and ".." not in relative.parts
        path = root / relative
        if not path.is_file():
            continue
        assert not path.is_symlink(), f"Unexpected source symlink: {name}"
        assert not any(part in {".tools", ".reference", "target", "node_modules", ".gradle", ".wrangler", "__pycache__"} for part in relative.parts)
        assert path.suffix.lower() not in {".key", ".jks", ".p12", ".pfx", ".pem", ".log", ".exe", ".dll", ".so"}, name
        if path.suffix.lower() in {".json", ".toml", ".yaml", ".yml", ".xml", ".rs", ".ts", ".kt", ".md", ".ps1", ".py"}:
            content = path.read_text(encoding="utf-8-sig", errors="replace")
            assert not re.search(r"^-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----$", content, re.M), name
        files.append((name, path))
    return files


def zip_files(target, files, prefix=""):
    seen = set()
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, path in files:
            member = prefix + name
            assert member not in seen
            seen.add(member)
            info = zipfile.ZipInfo.from_file(path, member)
            mode = 0o755 if name.endswith(("gradlew", ".sh")) else 0o644
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, path.read_bytes())
    with zipfile.ZipFile(target) as archive:
        assert archive.testzip() is None


def tar_files(target, files, prefix=""):
    with tarfile.open(target, "w:gz", format=tarfile.PAX_FORMAT) as archive:
        for name, path, executable in files:
            data = path.read_bytes()
            info = tarfile.TarInfo(prefix + name)
            info.size, info.mode, info.mtime = len(data), 0o755 if executable else 0o644, int(time.time())
            info.uid, info.gid, info.uname, info.gname = 0, 0, "root", "root"
            archive.addfile(info, io.BytesIO(data))


for name, expected in verification["windows"]["binaries"].items():
    assert digest(root / "target/release" / name) == expected["sha256"], f"Reverify changed binary: {name}"
assert digest(out / android_file) == verification["android"]["apk_sha256"]
for name, path in [("gui", "target/x86_64-unknown-linux-gnu/release/Dots2Dots"), ("cli", "target/x86_64-unknown-linux-gnu/release/d2d"), ("static_cli", "target/x86_64-unknown-linux-musl/release/d2d")]:
    assert digest(root / path) == verification["linux"]["binaries"][name]["sha256"]

installer = "Dots2Dots_0.1.9_x64-setup.exe"
shutil.copy2(root / "target/release/bundle/nsis" / installer, out / installer)
source = safe_source_files()
manuals = [(name, path) for name, path in source if name in {"README.md", "LICENSE", "THIRD_PARTY_LICENSES.txt"} or name.split("/")[0] in {"docs", "examples", "reports", "benchmarks"}]
windows_files = [("Dots2Dots.exe", root / "target/release/Dots2Dots.exe"), ("d2d.exe", root / "target/release/d2d.exe"), *manuals]
zip_files(out / "Dots2Dots-0.1.9-windows-x64.zip", windows_files, "Dots2Dots-0.1.9-windows-x64/")
subprocess.run([sys.executable, "scripts/package-linux.py", "--version", "0.1.9"], cwd=root, check=True)
static_files = [("d2d", root / "target/x86_64-unknown-linux-musl/release/d2d", True)] + [(name, path, False) for name, path in manuals]
static_files.extend((name, path, False) for name, path in source if name.startswith("deploy/"))
tar_files(out / "Dots2Dots-0.1.9-linux-x86_64-static.tar.gz", static_files, "Dots2Dots-0.1.9-linux-x86_64-static/")
worker_files = [(name, path) for name, path in source if name.startswith(("workers/relay/", "docs/")) or name in {"LICENSE", "THIRD_PARTY_LICENSES.txt"}]
zip_files(out / "Dots2Dots-0.1.9-workers-relay.zip", worker_files, "Dots2Dots-0.1.9-workers-relay/")
zip_files(out / "Dots2Dots-0.1.9-source.zip", source, "Dots2Dots-0.1.9-source/")

# Validate the actual archive contents, not just the staging directories.
with zipfile.ZipFile(out / "Dots2Dots-0.1.9-windows-x64.zip") as archive:
    for name in ("Dots2Dots.exe", "d2d.exe"):
        assert archive.read("Dots2Dots-0.1.9-windows-x64/" + name) == (root / "target/release" / name).read_bytes()
with zipfile.ZipFile(out / "Dots2Dots-0.1.9-source.zip") as archive:
    prefix = "Dots2Dots-0.1.9-source/"
    for required in ("Cargo.lock", ".cargo/config.toml", "crates/d2d-protocol/src/carrier.rs",
                     "apps/desktop/src-tauri/gen/android/app/src/main/java/dev/dots2dots/app/DotsVpnService.kt",
                     "workers/relay/src/carrier.ts", "reports/REPORT.html", "reports/summary.json"):
        assert prefix + required in archive.namelist(), required
    assert archive.getinfo(prefix + "apps/desktop/src-tauri/gen/android/gradlew").external_attr >> 16 & 0o111
for archive_name, prefix, target, names in [
    ("Dots2Dots-0.1.9-linux-x86_64.tar.gz", "Dots2Dots-0.1.9-linux-x86_64/", "target/x86_64-unknown-linux-gnu/release", ["Dots2Dots", "d2d"]),
    ("Dots2Dots-0.1.9-linux-x86_64-static.tar.gz", "Dots2Dots-0.1.9-linux-x86_64-static/", "target/x86_64-unknown-linux-musl/release", ["d2d"]),
]:
    with tarfile.open(out / archive_name, "r:gz") as archive:
        for name in names:
            member = archive.getmember(prefix + name)
            assert member.mode & 0o111
            assert archive.extractfile(member).read() == (root / target / name).read_bytes()
deb = (out / "dots2dots_0.1.9_amd64.deb").read_bytes()
assert deb[:8] == b"!<arch>\n"
cursor, ar_members = 8, {}
while cursor < len(deb):
    header = deb[cursor:cursor + 60]
    assert header[58:] == b"`\n"
    name = header[:16].decode("ascii").strip().rstrip("/")
    size = int(header[48:58])
    cursor += 60
    ar_members[name] = deb[cursor:cursor + size]
    cursor += size + size % 2
assert ar_members["debian-binary"] == b"2.0\n"
with tarfile.open(fileobj=io.BytesIO(ar_members["data.tar.gz"]), mode="r:gz") as archive:
    for name in ("Dots2Dots", "d2d"):
        member = archive.getmember("./usr/lib/dots2dots/" + name)
        assert member.mode & 0o111
        assert archive.extractfile(member).read() == (root / "target/x86_64-unknown-linux-gnu/release" / name).read_bytes()
    assert archive.extractfile("./usr/share/doc/dots2dots/THIRD_PARTY_LICENSES.txt").read() == (root / "THIRD_PARTY_LICENSES.txt").read_bytes()

start = """# Dots2Dots 0.1.9 交付入口

本轮升级：[0.1.9 发布说明](../reports/RELEASE-0.1.9.md)

完整说明：[交付与历史实测报告](../reports/REPORT.html) · [使用说明](../README.md) · [部署指南](../docs/DEPLOYMENT.md)

Windows、Linux、Android 与原生中继同步更新为 `0.1.9`：针对“端口受限锥形 NAT ↔ 多刀片公网 IP 池严格对称型 CGNAT”新增非对称穿洞引擎（`ConeSniper` 单固定端口 960 pps 全刀片 Feistel 扫描 + `SymmetricTarget` 256 路套接字首波全开定靶锁定）、1-RTT 双向直连瞬时确认，以及校园网透明 TCP 代理（伪造 SYN-ACK 后 RST）自动退避。

| 用途 | 文件 |
|---|---|
| Windows 安装 | [Dots2Dots_0.1.9_x64-setup.exe](Dots2Dots_0.1.9_x64-setup.exe) |
| Windows 便携 GUI / CLI / 中继 | [Dots2Dots-0.1.9-windows-x64.zip](Dots2Dots-0.1.9-windows-x64.zip) |
| Ubuntu 24.04 桌面 | [dots2dots_0.1.9_amd64.deb](dots2dots_0.1.9_amd64.deb) |
| Linux 桌面便携目录 | [Dots2Dots-0.1.9-linux-x86_64.tar.gz](Dots2Dots-0.1.9-linux-x86_64.tar.gz) |
| Linux 静态 CLI / 原生中继 | [Dots2Dots-0.1.9-linux-x86_64-static.tar.gz](Dots2Dots-0.1.9-linux-x86_64-static.tar.gz) |
| Android 7.0+ arm64 | [Dots2Dots-0.1.9-android-arm64-test.apk](Dots2Dots-0.1.9-android-arm64-test.apk) |
| Cloudflare Workers 部署源码与构建产物 | [Dots2Dots-0.1.9-workers-relay.zip](Dots2Dots-0.1.9-workers-relay.zip) |
| 完整源码、报告、复现脚本 | [Dots2Dots-0.1.9-source.zip](Dots2Dots-0.1.9-source.zip) |

Windows GUI 需要 WebView2 和创建 Wintun 的管理员权限。安装包包含 GUI，便携包同时包含 `d2d.exe` 中继/命令行工具。Windows 文件尚未使用商业代码签名证书签名。

Linux 图形包面向 Ubuntu 24.04 / glibc 2.39 + WebKitGTK 4.1；GUI 以普通用户运行，临时助手通过 polkit 创建虚拟网卡（图形端完成交叉构建与 ELF 校验，未实机运行验证）。静态 musl CLI/原生中继不依赖桌面库与系统 glibc 版本，已在京东云 Ubuntu 22.04 服务器（`117.72.222.251:6969`）同步升级至 `0.1.9`。

Android 0.1.9（`versionCode 1009`）包含非对称 CGNAT 穿洞引擎、协商进度 UI、精简线路详情与双端调试导出，并沿用相同测试签名证书，可直接覆盖安装保留数据。当前发布包 v2/v3 签名、16 KB ELF/APK 对齐通过；本轮完成编译与结构检查，未重复真机/模拟器运行验收。

主原生中继地址：**`117.72.222.251:6969`**（京东云，支持 TCP/WebSocket + 原生 UDP 中继）；备用 Cloudflare Workers 中继地址：**`wss://dots2dots-relay.hurryos.workers.dev`**。

原生中继启动：`d2d relay`。客户端填写可达的中继地址、相同网络名和密码。

下载/复制后使用 [SHA256SUMS.txt](SHA256SUMS.txt) 核对文件；结构化产物记录见 [artifact-manifest.json](artifact-manifest.json)。
"""
(out / "START-HERE.md").write_text(start, encoding="utf-8")
descriptions = {
    installer: ("windows-x64", "0.1.9 NSIS/GUI build and PE checks; GUI runtime not rerun", "unsigned Windows executable"),
    "Dots2Dots-0.1.9-windows-x64.zip": ("windows-x64", "0.1.9 GUI/CLI build, archive-content checks, and 54 Rust workspace tests passed", "unsigned Windows executables"),
    "dots2dots_0.1.9_amd64.deb": ("linux-x64", "0.1.9 cross-build and ELF/package checks; no runtime test", "not repository-signed"),
    "Dots2Dots-0.1.9-linux-x86_64.tar.gz": ("linux-x64", "0.1.9 cross-build and ELF checks; no runtime test", "checksum"),
    "Dots2Dots-0.1.9-linux-x86_64-static.tar.gz": ("linux-x64-musl", "0.1.9 static ELF checked and live-deployed as systemd relay on Ubuntu 22.04 (JDCloud 6969 TCP+UDP)", "checksum"),
    android_file: ("android-arm64", "0.1.9 (versionCode 1009) signed release, native+webpki TLS features, and 16-KB alignment verified; Android device runtime not rerun", "local test certificate; v2/v3"),
    "Dots2Dots-0.1.9-workers-relay.zip": ("cloudflare-workers", "Workers relay 0.1.8 live on Cloudflare Workers; passed typecheck, 20 Vitest tests, /health, /whoami, and automatic admission checks", "checksum"),
    "Dots2Dots-0.1.9-source.zip": ("source", "original product source, locks, docs, reports and reproducibility scripts", "checksum"),
}
manifest = {"product": "Dots2Dots", "version": version, "protocol": "D2D/1", "date": "2026-12-07", "timezone": "Asia/Shanghai", "archive_contents_verified": True, "artifacts": []}
manifest["workers_implementation_version"] = "0.1.8"
for name, (platform, validation, signing) in descriptions.items():
    path = out / name
    manifest["artifacts"].append({"file": name, "version": verification["android"]["version"] if name == android_file else version, "bytes": path.stat().st_size, "sha256": digest(path), "platform": platform, "validation": validation, "signing": signing})
(out / "artifact-manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
hash_files = [out / name for name in descriptions] + [out / "START-HERE.md", out / "artifact-manifest.json"]
(out / "SHA256SUMS.txt").write_text("".join(f"{digest(path)}  {path.name}\n" for path in sorted(hash_files)), encoding="ascii")
print(json.dumps({"source_files": len(source), "artifacts": [{"file": a["file"], "mib": round(a["bytes"] / 1048576, 2)} for a in manifest["artifacts"]]}, ensure_ascii=False, indent=2))
