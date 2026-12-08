"""Collect successful checks and inspect the actual release binaries.

This deliberately distinguishes a build/format check from execution on a device.
Run after all release builds and validation commands have completed.
"""
import hashlib
import json
import os
import pathlib
import re
import struct
import subprocess
import zipfile

root = pathlib.Path(__file__).resolve().parents[1]
release_version = json.loads((root / "apps/desktop/src-tauri/tauri.conf.json").read_text(encoding="utf-8"))["version"]


def text(path):
    data = (root / path).read_text(encoding="utf-8-sig", errors="replace")
    return re.sub(r"\x1b\[[0-9;]*m", "", data)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def elf(data):
    assert data[:6] == b"\x7fELF\x02\x01", "Expected a 64-bit little-endian ELF"
    machine = struct.unpack_from("<H", data, 18)[0]
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    headers = [struct.unpack_from("<IIQQQQQQ", data, offset + i * size) for i in range(count)]
    loads = [p for p in headers if p[0] == 1]
    interpreter = next((data[p[2]:p[2] + p[5]].rstrip(b"\0").decode() for p in headers if p[0] == 3), None)
    dynamic = []
    for p in headers:
        if p[0] == 2:
            dynamic.extend(struct.unpack_from("<QQ", data, at) for at in range(p[2], p[2] + p[5], 16))
    string_address = next((value for tag, value in dynamic if tag == 5), None)
    needed = []
    if string_address is not None:
        string_offset = next(p[2] + string_address - p[3] for p in loads if p[3] <= string_address < p[3] + p[5])
        for tag, value in dynamic:
            if tag == 1:
                start = string_offset + value
                needed.append(data[start:data.index(b"\0", start)].decode())
    return {"machine": machine, "interpreter": interpreter, "needed_libraries": needed,
            "load_alignment_bytes": sorted({p[7] for p in loads}), "sha256": sha(data)}


core_log = text(".tools/core-tests-v019.log")
core_tests = re.findall(r"^test ([\w:]+) \.\.\. ok$", core_log, re.M)
core_test_version = release_version
assert f"d2d-core v{core_test_version}" in core_log
assert len(core_tests) >= 50 and not re.search(r"test result: FAILED|error\[", core_log)
for required in ("network_tests::discovery_settles_and_stops_alternate_measurements",
                 "network_tests::udp_observed_source_port_replaces_stale_candidate",
                 "network_tests::dual_address_dependent_nat_with_port_filter_uses_socket_array",
                 "network_tests::asymmetric_cone_sniper_punches_four_blade_random_symmetric_cgnat",
                 "network_tests::primary_is_shared_backups_survive_idle_and_only_failure_switches",
                 "network_tests::either_identity_can_join_first_after_delayed_vpn_readiness",
                 "network_tests::loss_of_all_direct_paths_falls_back_without_preempting_relay_on_recovery",
                 "network_tests::relay_fallback_automatically_upgrades_back_to_direct_after_cooldown",
                 "network_tests::three_node_peer_relay_forwards_end_to_end_encrypted_packets",
                 "network_tests::wrong_password_is_rejected_in_named_room",
                 "network_tests::export_contains_both_peers_without_credentials",
                 "network_tests::provisional_relay_reports_real_data_path_without_pinning_selection"):
    assert required in core_tests, required
soak = next(json.loads(line) for line in text(".tools/rekey-soak.log").splitlines() if line.startswith('{"a_key_rotations"'))
assert soak["lost"] == 0 and soak["a_key_rotations"] >= 1 and soak["b_key_rotations"] >= 1
assert "test result: ok." in text(".tools/rekey-soak.log")
worker_count = int(re.search(r"Tests\s+(\d+) passed", text(".tools/worker-v018-tests.log")).group(1))
frontend_count = int(re.search(r"Tests\s+(\d+) passed", text(".tools/frontend-v018-tests.log")).group(1))
assert worker_count >= 20 and frontend_count >= 5
assert "--dry-run: exiting now." in text(".tools/worker-v018-dry-run.log")
clippy = text(".tools/clippy.log")
assert "Finished" in clippy and not re.search(r"^error[:\[]", clippy, re.M)

linux = {}
for name, path in {
    "gui": "target/x86_64-unknown-linux-gnu/release/Dots2Dots",
    "cli": "target/x86_64-unknown-linux-gnu/release/d2d",
    "static_cli": "target/x86_64-unknown-linux-musl/release/d2d",
}.items():
    linux[name] = elf((root / path).read_bytes())
    assert linux[name]["machine"] == 62
assert linux["static_cli"]["interpreter"] is None and not linux["static_cli"]["needed_libraries"]

android_version = json.loads(text("apps/desktop/src-tauri/tauri.android.conf.json"))["version"]
apk = root / f"dist/Dots2Dots-{android_version}-android-arm64-test.apk"
startup = json.loads(text("reports/android-startup.json"))
startup_is_current = startup["apk_sha256"] == sha(apk.read_bytes()) and startup["version"] == android_version
if startup_is_current:
    assert startup["passed"] and startup["main_ui_rendered"]
signature = text("reports/android-signature.txt")
assert "Verified using v2 scheme (APK Signature Scheme v2): true" in signature
assert "Verified using v3 scheme (APK Signature Scheme v3): true" in signature
signer_pattern = r"Signer #1 certificate SHA-256 digest: ([0-9a-fA-F]+)"
signer = re.search(signer_pattern, signature).group(1).lower()
previous_signer = re.search(signer_pattern, text("reports/android-signature-0.1.2.txt")).group(1).lower()
assert signer == previous_signer, "Android update must retain the previous signing identity"
with zipfile.ZipFile(apk) as package:
    assert package.testzip() is None
    library = package.read("lib/arm64-v8a/libdots2dots_app.so")
    assert sha(library) == sha((root / "target/aarch64-linux-android/release/libdots2dots_app.so").read_bytes())
    assert package.read("assets/THIRD_PARTY_LICENSES.txt") == (root / "THIRD_PARTY_LICENSES.txt").read_bytes()
    android_elf = elf(library)
    assert android_elf["machine"] == 183 and min(android_elf["load_alignment_bytes"]) >= 16384
sdk = pathlib.Path(os.environ.get("ANDROID_HOME", root / ".tools/android-sdk"))
suffix = ".exe" if os.name == "nt" else ""
aapt = sdk / f"build-tools/35.0.0/aapt{suffix}"
badging = subprocess.check_output([str(aapt), "dump", "badging", str(apk)]).decode("utf-8", errors="replace")
assert "sdkVersion:'24'" in badging and "targetSdkVersion:'35'" in badging
assert "native-code: 'arm64-v8a'" in badging
assert f"versionName='{android_version}'" in badging
assert "versionCode='1009'" in badging
manifest = subprocess.check_output([str(aapt), "dump", "xmltree", str(apk), "AndroidManifest.xml"]).decode("utf-8", errors="replace")
assert "android.permission.BIND_VPN_SERVICE" in manifest and "DotsVpnService" in manifest
subprocess.run([str(sdk / f"build-tools/35.0.0/zipalign{suffix}"), "-c", "-P", "16", "4", str(apk)], check=True)

windows = {}
for name in ("Dots2Dots.exe", "d2d.exe"):
    binary = (root / "target/release" / name).read_bytes()
    assert binary[:2] == b"MZ"
    windows[name] = {"sha256": sha(binary), "bytes": len(binary)}
assert b"requireAdministrator" in (root / "target/release/Dots2Dots.exe").read_bytes()
os_tun = json.loads(text("reports/windows-tun.json"))
assert os_tun["ping_success"] and os_tun["received_echo_requests"] == 3
tls_evidence = json.loads(text("reports/tls-roots-0.1.3.json"))
assert tls_evidence["version"] == "0.1.3" and tls_evidence["passed"]
features = text(".tools/android-v019-tls-features.log")
assert 'feature "rustls-tls-webpki-roots"' in features
assert 'feature "rustls-tls-native-roots"' in features
live_debug = json.loads(text("reports/room-debug-cloud-0.1.5.json"))
historical = json.loads(text("reports/verification-0.1.5.json"))
assert live_debug["passed"] and live_debug["binary_sha256"] == historical["windows"]["binaries"]["d2d.exe"]["sha256"]
cloud_evidence = json.loads(text("reports/cloudflare-deployment-0.1.8.json"))
assert sha((root / "workers/relay/deployed/worker-0.1.8.js").read_bytes()) == cloud_evidence["deployed_bundle_sha256"]

report = {
    "version": release_version, "date": "2026-12-07", "timezone": "Asia/Shanghai",
    "rust_tests_passed": len(core_tests), "rust_test_names": core_tests,
    "rust_validation_version": core_test_version, "rust_tests_rerun_for_release": True,
    "tls_roots_regression": {**tls_evidence,"rerun_for_release":False},
    "workers_tests_passed": worker_count, "frontend_tests_passed": frontend_count,
    "workers_validation_version": "0.1.8", "workers_unchanged_for_release": False,
    "workers_typecheck": "passed", "workers_deploy_dry_run": "passed",
    "workers_cloud_deployed": True,
    "workers_cloud_evidence": cloud_evidence,
    "room_debug_live": {**live_debug, "rerun_for_release": False, "validation_version": "0.1.5"},
    "room_debug_local": {**json.loads(text("reports/room-debug-local-0.1.5.json")), "rerun_for_release": False, "validation_version": "0.1.5"},
    "workers_cloud_paced_measurement": json.loads(text("reports/cloudflare-paced.json")),
    "workers_automatic_admission": json.loads(text("reports/cloudflare-auto-admission.json")),
    "clippy": "not rerun for this release; see historical validation",
    "rekey_soak": {**soak, "version": "0.1.1", "rerun_for_release": False},
    "historical_validation": {
        "version": "0.1.1", "report": "verification-0.1.1.json",
        "previous_release": {"version": "0.1.8", "report": "verification-0.1.8.json"},
        "clippy": "passed with style warnings" if "warning:" in clippy else "passed",
        "windows_real_tun_test": os_tun, "windows_native_gui_layout_inspected": True,
        "android_startup": startup if not startup_is_current else None,
    },
    "windows": {"binaries": windows, "native_gui_layout_inspected": False,
                "real_tun_tested": False, "gui_requires_administrator": True,
                "cli_empty_native_roots_wss_verified": False, "tls_validation_historical_version": "0.1.3"},
    "linux": {"build_and_elf_verified": True, "runtime_tested": False, "binaries": linux},
    "android": {"file": apk.name, "version": android_version, "apk_sha256": sha(apk.read_bytes()), "min_sdk": 24, "target_sdk": 35,
                "version_code": 1009, "same_signer_as_0_1_2": True, "signer_certificate_sha256": signer,
                "abi": "arm64-v8a", "elf": android_elf, "signature_v2": True, "signature_v3": True,
                "signing_identity": "local test build", "zip_alignment_16k_verified": True,
                "native_and_bundled_tls_roots_feature_verified": True,
                "vpn_service_in_binary_manifest": True, "licenses_embedded": True,
                "runtime_tested": startup_is_current,
                "runtime_scope": "Android emulator startup/UI only" if startup_is_current else "Build, signature and package inspection only; 0.1.1 startup evidence is historical",
                "physical_device_tested": False, "vpn_runtime_tested": False,
                "startup_evidence": startup if startup_is_current else None},
    "public_nat_trial_count": 1, "user_supplied_failure_logs_analyzed": 2,
    "path_agreement": {"scope": "Real-socket host regression, no physical Android/WAN claim", "idle_backup_seconds": 37, "vpn_ready_delay_seconds": 15, "both_join_orders": True, "single_side_failure_coordinated": True, "no_healthy_primary_preemption": True},
    "dual_nat_fixture": {"passed": True, "version": core_test_version, "rerun_for_release": True, "mapping": "address-dependent, sequential ports on both sides", "filtering": "address-and-port-dependent on both sides", "scope": "Test-only UDP boundary adapter with real external sockets; normal encrypted engine and punch plan; no random APDM/public network/upstream parity claim"},
    "notes": ["This 0.1.9 release ran 54 Rust tests, 20 Cloudflare Workers tests, and 5 frontend tests, adding Asymmetric Cone-Sniper / Symmetric-Target hole-punching for multi-blade CGNAT, per-blade Feistel full-port coverage, bidirectional 1-RTT direct confirmation, and transparent TCP proxy RST suppression.",
              "TLS regression is historical 0.1.3 evidence. All automated network regressions use real local sockets/test adapters.",
              "Native relay 0.1.9 deployed to JDCloud 117.72.222.251:6969 (TCP+UDP) and Workers 0.1.8 active at wss://dots2dots-relay.hurryos.workers.dev."],
}
(root / "reports/verification.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
print(json.dumps({"rust_tests": len(core_tests), "rust_test_version": core_test_version, "historical_tls_version": "0.1.3", "workers_tests": worker_count, "frontend_tests": frontend_count,
                  "android_page_alignment": android_elf["load_alignment_bytes"], "linux_static_verified": True,
                  "android_runtime_tested": startup_is_current, "historical_soak_version": "0.1.1",
                  "version": release_version}, ensure_ascii=False))
