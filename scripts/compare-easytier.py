"""Run the shared, source-pinned IP-plane harness sequentially; preserve raw trials."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser()
p.add_argument("--binary", default="target/comparison/release/d2d-easytier-compare.exe")
p.add_argument("--out", required=True)
p.add_argument("--rounds", type=int, default=3)
p.add_argument("--profile", choices=["saturation", "paced", "small"], default="saturation")
p.add_argument("--d2d-only", action="store_true")
a = p.parse_args()
binary = (root / a.binary).resolve()
out = root / a.out
out.mkdir(parents=True, exist_ok=True)
variants = [("d2d", "aes-gcm")]
if not a.d2d_only:
    variants += [("easytier", "aes-gcm"), ("easytier", "chacha20")]
cases = [(impl, cipher, transport) for transport in ("udp", "tcp") for impl, cipher in variants]
(out / "manifest.json").write_text(json.dumps({
    "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
    "rounds": a.rounds, "profile": a.profile,
    "source_revision": "4efa852c54018ccfb8a86a577827dabc821dd75a",
    "log_filter": "off", "timing": "sequential; rotate case order each round",
}, indent=2))
env = dict(os.environ, RUST_LOG="off")
for trial in range(a.rounds):
    order = cases[trial % len(cases):] + cases[:trial % len(cases)]
    for impl, cipher, transport in order:
        name = f"{trial+1}-{impl}-{cipher if impl=='easytier' else 'noise'}-{transport}"
        dest = out / f"{name}.json"
        if dest.exists():
            raise SystemExit(f"Refusing to overwrite {dest}")
        command = [str(binary), "--implementation", impl, "--easytier-cipher", cipher,
                   "--transport", transport, "--threads", "4", "--seconds", "5",
                   "--samples", "1000", "--concurrency", "32", "--drain-ms", "1000",
                   "--payload", "64" if a.profile == "small" else "1200",
                   "--offered-mbps", "500" if a.profile == "paced" else "0",
                   "--output", str(dest)]
        run = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=100)
        (root / ".tools" / f"comparison-{name}.log").write_text(run.stdout+run.stderr, encoding="utf-8")
        if run.returncode:
            raise SystemExit(f"{name} failed: {run.stderr[-1500:]}")
        print(run.stdout.strip(), flush=True)
