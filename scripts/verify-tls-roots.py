"""Exercise the release CLI with an empty native certificate store.

The old binary must reproduce Android's exact error, the new binary must join
the public relay, and invalid certificates must remain rejected. Only child
processes receive SSL_CERT_FILE/SSL_CERT_DIR overrides. No system trust changes.
Requires Python cryptography for short-lived local certificate fixtures.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("--binary", default="target/release/d2d.exe")
parser.add_argument("--baseline", default=".tools/d2d-tls-baseline-0.1.2.exe")
parser.add_argument("--relay", default="wss://dots2dots-relay.hurryos.workers.dev")
parser.add_argument("--output", default="reports/tls-roots-0.1.3.json")
args = parser.parse_args()
binary = (root / args.binary).resolve()
baseline = (root / args.baseline).resolve()
tools = (root / ".tools").resolve()
tools.mkdir(exist_ok=True)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_cli(executable, relay, cert_file, cert_dir, seconds):
    env = os.environ.copy()
    env.update(SSL_CERT_FILE=str(cert_file), SSL_CERT_DIR=str(cert_dir),
               D2D_PASSWORD=uuid.uuid4().hex)
    result = subprocess.run([
        str(executable), "join", "--relay", relay, "--network", "tls-check-" + uuid.uuid4().hex,
        "--name", "TLS regression", "--no-tun", "--json", "--duration", str(seconds),
    ], cwd=root, env=env, capture_output=True, timeout=seconds + 20)
    snapshots = []
    for line in result.stdout.decode("utf-8", errors="replace").splitlines():
        if line.startswith('{"state":'):
            snapshots.append(json.loads(line))
    return result.returncode, snapshots


def errors(snapshots):
    return sorted({s["message"] for s in snapshots if s["state"] in ("error", "reconnecting")})


def cert_fixture(folder, name, ca_key, ca, *, hostname="localhost", expired=False):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
            .issuer_name(ca.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=2))
            .not_valid_after(now - timedelta(days=1) if expired else now + timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    cert_path, key_path = folder / f"{name}.crt", folder / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                         serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    return cert_path, key_path


def local_tls_check(cert_path, key_path, trust, empty_dir):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.2)
    stopped = threading.Event()
    accepted = []

    def serve():
        while not stopped.is_set():
            try:
                stream, _ = listener.accept()
            except (TimeoutError, OSError):
                continue
            try:
                stream.settimeout(2)
                with context.wrap_socket(stream, server_side=True) as tls:
                    request = tls.recv(16384)
                    if request.startswith(b"GET "):
                        accepted.append(True)
                        tls.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except (ssl.SSLError, OSError):
                stream.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        code, snapshots = run_cli(binary, f"wss://localhost:{listener.getsockname()[1]}", trust, empty_dir, 4)
        return {"exit_code": code, "tls_http_request_received": bool(accepted), "errors": errors(snapshots)}
    finally:
        stopped.set()
        listener.close()
        thread.join(timeout=3)


with tempfile.TemporaryDirectory(prefix="tls-roots-", dir=tools) as temporary:
    folder = Path(temporary).resolve()
    # TemporaryDirectory removes only this checked, generated workspace child.
    assert folder.is_relative_to(tools) and folder != tools
    empty_file = folder / "empty-ca.crt"
    empty_file.write_bytes(b"")
    empty_dir = folder / "empty-ca-dir"
    empty_dir.mkdir()
    old_code, old = run_cli(baseline, args.relay, empty_file, empty_dir, 6)
    old_errors = errors(old)
    assert any("no native root CA certificates found (errors: [])" in e for e in old_errors), old_errors
    print("Baseline reproduced: empty native root store", flush=True)
    new_code, new = run_cli(binary, args.relay, empty_file, empty_dir, 12)
    assert new_code == 0 and any(s["state"] == "online" for s in new), errors(new)
    assert not errors(new) and all(s["reconnects"] == 0 for s in new), errors(new)
    print("Updated CLI joined public WSS with an empty native root store", flush=True)

    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Ephemeral D2D TLS test CA")])
    ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(days=3)).not_valid_after(now + timedelta(days=3))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .sign(ca_key, hashes.SHA256()))
    ca_path = folder / "test-ca.crt"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    valid = cert_fixture(folder, "valid", ca_key, ca)
    wrong = cert_fixture(folder, "wrong-host", ca_key, ca, hostname="not-localhost.invalid")
    expired = cert_fixture(folder, "expired", ca_key, ca, expired=True)
    cases = {
        "unknown_issuer": local_tls_check(*valid, empty_file, empty_dir),
        "wrong_hostname": local_tls_check(*wrong, ca_path, empty_dir),
        "expired_certificate": local_tls_check(*expired, ca_path, empty_dir),
        "trusted_private_ca": local_tls_check(*valid, ca_path, empty_dir),
    }
    for name, markers in [("unknown_issuer", ("unknownissuer", "unknown issuer")),
                          ("wrong_hostname", ("notvalidforname", "not valid for name")),
                          ("expired_certificate", ("expired",))]:
        result = cases[name]
        assert not result["tls_http_request_received"] and any(marker in e.lower() for e in result["errors"] for marker in markers), (name, result)
    assert cases["trusted_private_ca"]["tls_http_request_received"]
    assert any("503" in e for e in cases["trusted_private_ca"]["errors"])
    print("Unknown CA, wrong hostname and expiry rejected; private trusted CA accepted", flush=True)

report = {
    "version": "0.1.3", "date": "2026-12-05", "timezone": "Asia/Shanghai",
    "cli_sha256": digest(binary), "baseline_sha256": digest(baseline),
    "baseline_reproduced": True, "baseline_errors": old_errors,
    "native_store_fixture": "Empty SSL_CERT_FILE plus empty SSL_CERT_DIR in CLI child processes only",
    "public_relay": args.relay, "public_wss_online": True,
    "automatic_admission": True, "private_token_supplied": False, "reconnects": 0,
    "certificate_checks": cases, "passed": True,
    "scope": "Windows release CLI with the same tokio-tungstenite TLS path as Android; exact empty-root failure reproduced and fixed. Not Android device/VPN data-plane validation.",
}
(root / args.output).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
print(f"Saved {args.output}", flush=True)
