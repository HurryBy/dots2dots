"""Official EasyTier application-gateway benchmark with a paced load sweep.

Also measure the Python UDP fixture directly as a harness baseline. This includes
the port-forwarding IP stack and is NOT the D2D/WireGuard memory-TUN workload.
"""
import argparse
import json
import os
import pathlib
import secrets
import socket
import subprocess
import threading
import time


def available_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def percentile(values, quantile):
    values = sorted(values)
    return values[round((len(values) - 1) * quantile)] if values else None


def roundtrip(client, destination, payload, timeout=1.0):
    started = time.perf_counter_ns()
    deadline = time.monotonic() + timeout
    client.sendto(payload, destination)
    while time.monotonic() < deadline:
        client.settimeout(max(0.001, deadline - time.monotonic()))
        try:
            if client.recv(4096) == payload:
                return (time.perf_counter_ns() - started) / 1e6
        except (socket.timeout, ConnectionResetError):
            return None
    return None


def measure(args, transport, runtime):
    children, logs = [], []
    stop = threading.Event()
    delivered = {}
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    server.bind(("127.0.0.1", 0))
    server.settimeout(0.2)
    echo_port = server.getsockname()[1]

    def receive():
        while not stop.is_set():
            try:
                data, source = server.recvfrom(65535)
                if data.startswith(b"D2DE"):
                    server.sendto(data, source)
                elif data.startswith(b"D2DT") and len(data) >= 14:
                    trial = int.from_bytes(data[4:6], "big")
                    sequence = int.from_bytes(data[6:14], "big")
                    delivered.setdefault(trial, set()).add(sequence)
            except socket.timeout:
                pass
            except OSError:
                break

    receiver = threading.Thread(target=receive, daemon=True)
    receiver.start()
    case = {"underlay": transport, "status": "unavailable"}
    try:
        forward = echo_port
        if transport != "baseline":
            listener = available_port(socket.SOCK_DGRAM if transport in ("udp", "quic") else socket.SOCK_STREAM)
            forward = available_port(socket.SOCK_DGRAM)
            network = "d2d-benchmark-" + secrets.token_hex(8)
            common = [
                "--network-name", network, "--network-secret", "local-benchmark-only-password",
                "--no-tun=true", "--multi-thread=true", "--multi-thread-count", "4",
                "--bind-device=false", "--disable-upnp=true", "--disable-ipv6=true",
                "--disable-p2p=true", "--disable-udp-hole-punching=true", "--disable-tcp-hole-punching=true",
                "--disable-encryption=false", "--encryption-algorithm", "aes-gcm",
                "--private-mode=true", "--console-log-level", "error",
            ]
            commands = [
                common + ["--ipv4", "10.245.77.2", "--hostname", "benchmark-b",
                          "--instance-name", network + "-b", "--rpc-portal", f"127.0.0.1:{available_port()}",
                          "--listeners", f"{transport}://127.0.0.1:{listener}", "--stun-servers", "--stun-servers-v6"],
                common + ["--ipv4", "10.245.77.1", "--hostname", "benchmark-a",
                          "--instance-name", network + "-a", "--rpc-portal", f"127.0.0.1:{available_port()}",
                          "--no-listener", "--port-forward", f"udp://127.0.0.1:{forward}/10.245.77.2:{echo_port}",
                          "--peers", f"{transport}://127.0.0.1:{listener}", "--stun-servers", "--stun-servers-v6"],
            ]
            for index, command in enumerate(commands):
                log = (runtime / f"{transport}-{index}.log").open("wb")
                logs.append(log)
                children.append(subprocess.Popen(
                    [str(pathlib.Path(args.binary).resolve()), *command], cwd=runtime,
                    stdout=log, stderr=subprocess.STDOUT,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                ))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind(("127.0.0.1", 0))
            destination = ("127.0.0.1", forward)
            deadline = time.monotonic() + 25
            while True:
                if any(child.poll() is not None for child in children):
                    raise RuntimeError("EasyTier process exited; see private fixture logs")
                if roundtrip(client, destination, b"D2DE" + secrets.token_bytes(60), 0.3) is not None:
                    break
                if time.monotonic() > deadline:
                    raise RuntimeError("No forwarded packet arrived within 25 seconds")

            latencies, lost = [], 0
            for index in range(args.samples + 20):
                rtt = roundtrip(client, destination, b"D2DE" + index.to_bytes(8, "big") + bytes(52))
                if index >= 20:
                    if rtt is None:
                        lost += 1
                    else:
                        latencies.append(rtt)

            loads = []
            for trial, offered_mbps in enumerate(args.rates):
                pps = offered_mbps * 1e6 / (args.payload * 8)
                batch = max(1, min(32, int(pps / 1000)))
                sent = 0
                started = time.perf_counter()
                deadline = started + args.seconds
                while time.perf_counter() < deadline:
                    due = started + sent / pps
                    delay = min(due, deadline) - time.perf_counter()
                    if delay > 0:
                        time.sleep(delay)
                    if time.perf_counter() >= deadline:
                        break
                    for _ in range(batch):
                        packet = b"D2DT" + trial.to_bytes(2, "big") + sent.to_bytes(8, "big") + bytes(args.payload - 14)
                        client.sendto(packet, destination)
                        sent += 1
                send_duration = time.perf_counter() - started
                time.sleep(0.35)
                measurement_duration = time.perf_counter() - started
                received = len(delivered.get(trial, ()))
                loads.append({
                    "requested_load_mbps": offered_mbps,
                    "actual_send_mbps": sent * args.payload * 8 / send_duration / 1e6,
                    "sent_packets": sent, "received_unique_packets": received,
                    "throughput_seconds": send_duration, "measurement_seconds": measurement_duration,
                    "receive_goodput_mbps": received * args.payload * 8 / measurement_duration / 1e6,
                    "delivery_pct": 100 * received / sent if sent else 0,
                })
            healthy = [load for load in loads if load["delivery_pct"] >= 99]
            best = max(healthy, key=lambda load: load["receive_goodput_mbps"]) if healthy else None
            case.update(
                status="ok", rtt_samples=len(latencies), rtt_timeouts=lost,
                rtt_p50_ms=percentile(latencies, 0.5), rtt_p95_ms=percentile(latencies, 0.95),
                rtt_p99_ms=percentile(latencies, 0.99), offered_loads=loads,
                best_measured_load_with_at_least_99pct_delivery=best,
            )
    except Exception as error:
        case["detail"] = str(error)
    finally:
        stop.set()
        server.close()
        receiver.join(timeout=1)
        for child in children:
            if child.poll() is None:
                child.terminate()
        for child in children:
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        for log in logs:
            log.close()
    return case


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--output", default="reports/easytier.json")
    parser.add_argument("--seconds", type=int, default=3)
    parser.add_argument("--samples", type=int, default=200)
    parser.add_argument("--payload", type=int, default=1200)
    parser.add_argument("--paths", default="baseline,udp,tcp,quic")
    parser.add_argument("--rates", default="1,5,10,25,50,100")
    args = parser.parse_args()
    args.rates = [float(rate) for rate in args.rates.split(",")]
    if not (1 <= args.seconds <= 60 and 1 <= args.samples <= 10000 and 64 <= args.payload <= 1280):
        parser.error("Invalid measurement limits")
    if not args.rates or len(args.rates) > 100 or any(not (0 < rate <= 2000) for rate in args.rates):
        parser.error("Rates must be between 0 and 2000 Mbps")
    paths = args.paths.split(",")
    if any(path not in ("baseline", "udp", "tcp", "quic") for path in paths):
        parser.error("Unknown transport")
    root = pathlib.Path(__file__).resolve().parents[1]
    runtime = root / ".tools" / "easytier-bench"
    runtime.mkdir(parents=True, exist_ok=True)
    report = {
        "product": "EasyTier", "version": "2.6.4", "timestamp": int(time.time()),
        "topology": "two official processes, no OS TUN, UDP application forwarding through an encrypted peer connection",
        "payload_bytes": args.payload, "cases": [],
        "notes": [
            "Separate application-gateway workload: includes EasyTier port forwarding, its user-space IP stack and a Python UDP fixture. Not equivalent to the D2D/WireGuard memory-TUN workload.",
            "The baseline bypasses EasyTier and measures the same Python fixture over loopback UDP. It is a harness capacity check, not another VPN product.",
            "AES-GCM; four EasyTier runtime threads; loopback peers; UPnP, external STUN and automatic hole punching disabled for this local benchmark.",
            "RTT: 64-byte UDP application payload, 20 warmups. Goodput counts unique delivered UDP application bytes, includes a 350 ms drain, and excludes inner IP/UDP headers.",
            "Offered-load sweep avoids interpreting an unpaced queue-overflow test as protocol capacity. The best >=99% delivery result is the best sampled load, not a proven maximum or a NAT success rate.",
        ],
    }
    for path in paths:
        case = measure(args, path, runtime)
        report["cases"].append(case)
        print(json.dumps(case), flush=True)
    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
