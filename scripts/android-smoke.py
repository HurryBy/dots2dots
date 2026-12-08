"""Cold-start the actual signed release APK on an explicitly selected Android device.

Does not uninstall, clear app data, or clear device logs. A failed process/foreground
check fails the run. Raw diagnostics stay in .tools; the report omits device serials.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import xml.etree.ElementTree as ET

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("--serial", required=True)
parser.add_argument("--apk", required=True)
parser.add_argument("--install", action="store_true")
parser.add_argument("--starts", type=int, default=5)
parser.add_argument("--settle-seconds", type=float, default=3)
parser.add_argument("--device-kind", choices=["emulator", "physical"], required=True)
parser.add_argument("--output", default="reports/android-startup.json")
args = parser.parse_args()
assert 1 <= args.starts <= 20 and 1 <= args.settle_seconds <= 30
sdk = Path(os.environ.get("ANDROID_HOME", root / ".tools/android-sdk"))
adb = sdk / ("platform-tools/adb.exe" if os.name == "nt" else "platform-tools/adb")
apk = (root / args.apk).resolve()
package = "dev.dots2dots.app"

def run(*cmd, check=True, binary=False):
    completed = subprocess.run([str(adb), "-s", args.serial, *cmd], capture_output=True, timeout=120)
    if check and completed.returncode:
        raise RuntimeError(completed.stderr.decode("utf-8",errors="replace"))
    return completed.stdout if binary else completed.stdout.decode("utf-8",errors="replace").strip()

started = run("shell", "date", r"+%m-%d\ %H:%M:%S.000")
if args.install:
    result = run("install", "-r", str(apk))
    assert "Success" in result, result
    print("Installed signed APK without clearing application data", flush=True)

package_info = run("shell", "dumpsys", "package", package)
version = re.search(r"versionName=([^\s]+)",package_info).group(1)
code = int(re.search(r"versionCode=(\d+)",package_info).group(1))
attempts=[]
for i in range(args.starts):
    run("shell", "am", "force-stop", package)
    launch=run("shell", "am", "start", "-W", "-n", package+"/.MainActivity")
    time.sleep(args.settle_seconds)
    pid=run("shell", "pidof", package,check=False)
    foreground=run("shell", "dumpsys", "activity", "activities")
    resumed=any(package in line and "ResumedActivity" in line for line in foreground.splitlines())
    attempts.append({"attempt":i+1,"process_alive":bool(pid),"activity_resumed":resumed,
                     "launch_status_ok":"Status: ok" in launch})
    print(f"Cold start {i+1}/{args.starts}: process={bool(pid)}, foreground={resumed}",flush=True)
    if not pid or not resumed:
        break

ui_file="/data/local/tmp/d2d-startup-window.xml"
rendered=displayed_version=False
# WebView's accessibility tree can arrive later than the first rendered frame.
for observation in range(5):
    run("shell","rm","-f",ui_file)
    # Some emulators crash the uiautomator helper on exit after writing valid
    # XML. Require a freshly created tree, and separately audit the app process.
    run("shell","uiautomator","dump",ui_file,check=False)
    xml=run("shell","cat",ui_file,check=False)
    try: texts=[n.get("text","") for n in ET.fromstring(xml).iter("node")]
    except ET.ParseError: texts=[]
    rendered=all(label in texts for label in ["连接，从这里开始。","中继服务器地址","连接网络"])
    displayed_version="v"+version in texts
    if rendered and displayed_version: break
    time.sleep(2)
before_background=run("shell","pidof",package,check=False)
run("shell","input","keyevent","KEYCODE_HOME")
run("shell","am","start","-W","-n",package+"/.MainActivity")
time.sleep(args.settle_seconds)
after_background=run("shell","pidof",package,check=False)
background_return=bool(before_background) and before_background==after_background
crashes=run("logcat", "-b", "crash", "-d", "-v", "threadtime", "-T", started)
(root/".tools/android-startup-crash-buffer.log").write_text(crashes,encoding="utf-8")
relevant_crash=package in crashes
report={"apk":apk.name,"apk_sha256":hashlib.sha256(apk.read_bytes()).hexdigest(),
        "version":version,"version_code":code,"device_kind":args.device_kind,
        "android_release":run("shell","getprop","ro.build.version.release"),
        "android_api":run("shell","getprop","ro.build.version.sdk"),
        "supported_abis":run("shell","getprop","ro.product.cpu.abilist"),
        "webview":next((line.strip() for line in run("shell","dumpsys","webviewupdate").splitlines() if "Current WebView package" in line),"unknown"),
        "cold_starts":attempts,"requested_cold_starts":args.starts,"settle_seconds":args.settle_seconds,
        "main_ui_rendered":rendered,"displayed_version_matches_package":displayed_version,
        "background_return_same_process":background_return,
        "new_application_crash":relevant_crash,
        "passed":len(attempts)==args.starts and all(all(a[k] for k in ("process_alive","activity_resumed","launch_status_ok")) for a in attempts) and not relevant_crash and rendered and displayed_version and background_return,
        "scope":"Signed minified release APK; process and resumed activity after each cold start. Does not prove VPN/data-plane or physical-device coverage."}
output=root/args.output;output.parent.mkdir(parents=True,exist_ok=True)
output.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf-8")
if not report["passed"]:raise SystemExit("Android release startup regression failed; see local crash buffer")
print("Android release startup regression passed",flush=True)
