"""Aggregate all three final trials without selecting a favorable run."""
import json
import pathlib
import statistics

root = pathlib.Path(__file__).resolve().parents[1]
reports = root / "reports"
metrics = ("receive_goodput_mbps", "rtt_p50_ms", "rtt_p95_ms", "rtt_p99_ms", "delivery_pct")


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def aggregate(cases):
    assert len(cases) == 3
    for case in cases:
        assert case.get("status", "ok") == "ok", case
        assert case["rtt_samples"] == 200 and case["rtt_timeouts"] == 0, case
        assert 0 <= case["received_packets"] <= case["sent_packets"]
    result = {"trials": 3, "rtt_samples_total": sum(c["rtt_samples"] for c in cases),
              "rtt_timeouts_total": sum(c["rtt_timeouts"] for c in cases)}
    for metric in metrics:
        values = [c[metric] for c in cases]
        result[metric] = {"median": statistics.median(values), "min": min(values), "max": max(values), "runs": values}
    return result


def paths(prefix, directory="runs-final"):
    files = [reports / directory / f"{prefix}-{trial}.json" for trial in range(1, 4)]
    runs = [read(path) for path in files]
    names = [c["transport"] for c in runs[0]["comparisons"]]
    result = {"aggregation": "median of three independently executed trials; quantiles are per-trial quantiles, not a pooled quantile",
              "source_files": [str(path.relative_to(reports)).replace("\\", "/") for path in files],
              "comparisons": []}
    for name in names:
        cases = [next(c for c in run["comparisons"] if c["transport"] == name) for run in runs]
        result["comparisons"].append({"transport": name, **aggregate(cases)})
    return result


native = paths("d2d-native")
workers = paths("workers-local")
baseline = paths("workers-unbatched", "baseline")
wireguard = {"product": "wireguard-go", "revision": "b3bc704ef0ee21a36298601a9e1e5ff90377ac52",
             "aggregation": native["aggregation"],
             "source_files": [f"runs-final/wireguard-go-{trial}.json" for trial in range(1, 4)],
             **aggregate([read(reports / "runs-final" / f"wireguard-go-{trial}.json") for trial in range(1, 4)])}

fast_fixture = root / ".tools/fastp2p-smoke.json"
fast = read(fast_fixture if fast_fixture.exists() else reports / "fastp2p.json")
fast["notes"] = list(dict.fromkeys(fast["notes"] + [
    "No valid RTT/throughput measurement was obtained. Unavailable is not zero throughput and is not a public NAT failure statistic.",
    "The upstream Windows client manages globally named firewall rules. Further reference runs require an isolated host; the benchmark harness enforces this acknowledgement.",
]))
fast["measurement_status"] = "unavailable"

udp = next(c for c in native["comparisons"] if c["transport"] == "udp")
before = next(c for c in baseline["comparisons"] if c["transport"] == "relay_tcp")
after = next(c for c in workers["comparisons"] if c["transport"] == "relay_tcp")
summary = {
    "date": "2026-12-05", "timezone": "Asia/Shanghai", "environment": read(reports / "environment.json"),
    "method": {"repetitions": 3, "rtt_ipv4_bytes": 64, "rtt_warmups": 20, "rtt_samples_per_run": 200,
               "throughput_inner_ipv4_bytes": 1200, "send_seconds": 3, "drain_seconds": 0.35,
               "os_tun_included": False, "public_nat_trials": 0,
               "note": "D2D and WireGuard use different runtimes and channel implementations. EasyTier/FastP2P use a separate application-gateway fixture."},
    "d2d_native": native, "wireguard_go": wireguard, "workers_local": workers,
    "workers_unbatched_baseline": baseline, "easytier_application_gateway": read(reports / "easytier.json"),
    "fastp2p_application_gateway": fast,
    "scoped_ratios": {
        "d2d_udp_goodput_divided_by_wireguard_go": udp["receive_goodput_mbps"]["median"] / wireguard["receive_goodput_mbps"]["median"],
        "d2d_udp_rtt_p50_reduction_vs_wireguard_go_pct": (1 - udp["rtt_p50_ms"]["median"] / wireguard["rtt_p50_ms"]["median"]) * 100,
        "workers_batched_goodput_divided_by_unbatched": after["receive_goodput_mbps"]["median"] / before["receive_goodput_mbps"]["median"],
    },
    "limitations": [
        "Same shared Windows host with loopback sockets; no independent-machine, WAN, public NAT cohort or OS VPN throughput conclusion.",
        "Three short trials show run-to-run variation, not a confidence interval or a production stability guarantee.",
        "Loss under saturation is shown explicitly. 100% local delivery is not a hole-punching success rate.",
        "Local Workers emulator with quota raised to 1 GiB/s per client; not deployed Cloudflare edge measurements.",
        "EasyTier application-gateway results cannot be divided into the D2D memory-TUN results to claim a product speedup.",
    ],
}
for name, value in [("summary.json", summary), ("d2d-native.json", native), ("wireguard-go.json", wireguard),
                    ("workers-local.json", workers), ("fastp2p.json", fast)]:
    (reports / name).write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
for case in native["comparisons"]:
    print(case["transport"], "Mbps", round(case["receive_goodput_mbps"]["median"], 2),
          "p50 ms", round(case["rtt_p50_ms"]["median"], 4), "delivery %", round(case["delivery_pct"]["median"], 3))
print(json.dumps(summary["scoped_ratios"], indent=2))
