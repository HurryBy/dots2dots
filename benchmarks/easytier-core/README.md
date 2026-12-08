# Same-harness EasyTier / D2D encrypted IP-plane comparison

The product does not depend on EasyTier. This separate measurement binary links
unmodified upstream `easytier-core` **2.7.1**, git revision
`4efa852c54018ccfb8a86a577827dabc821dd75a`. Its LGPL source is fetched by Cargo;
the benchmark executable is not bundled with the product distribution.

`host.rs` supplies normal Tokio UDP/TCP socket mechanics (4 MiB socket buffers,
TCP_NODELAY), numeric loopback DNS, and the upstream native packet egress API.
All framing, handshakes, queues, routes and AEAD implementations remain upstream.
Listeners and connectors use explicit loopback addresses; wildcard binds are
allowed for the upstream outgoing UDP socket. P2P discovery and STUN are disabled
for EasyTier. D2D uses its regular memory TUN interface and coordination server;
its background candidate probes remain enabled and their CPU cost is included.

Both implementations run two instances in one process with four Tokio workers,
same Rust release profile, packet generator, 32-send batches, receiver sequence
bitmap and clock. D2D's API waits for engine processing; EasyTier may reject an
injection immediately when its queue is full. Every rejection is reported.
Do not interpret saturation injection rejection as an Internet loss probability.
Equal offered-load measurements complement the unlimited injection runs.

Latency: 100 warmups, 1000 sequential 64-byte complete IPv4 echo packets.
Throughput: 1200-byte complete IPv4 packets, 5 seconds injection plus 1 second
drain; goodput counts unique received IPv4 bytes divided by the entire 6 seconds.
Small-packet profile uses 64 bytes. Loaded RTT probes run approximately every
10 ms while sending throughput traffic. `loaded_rtt_timeouts` includes immediate
send errors as well as receive timeouts; it is a **failed-probe count**, not a
measurement of Internet packet loss. Successful loaded RTT samples alone must
not conceal this count. Process CPU covers both engines and control tasks.

No compression. EasyTier uses its standard network-secret encryption mode, with
`ring-crypto` enabled, default AES-GCM and separately ChaCha20. D2D uses Noise
IKpsk2 / ChaCha20-Poly1305 with independent session keys. The UDP socket adapter
audits the encrypted flag on the first 64 EasyTier IP frames before timing.
TCP uses the same configured peer encryptor, but is not separately wire-sniffed.
This is not a claim that both systems have identical authentication semantics.

Build (install a standard protoc and provide its include directory first):

```powershell
$env:PROTOC = 'C:\path\protoc\bin\protoc.exe'
$env:PROTOC_INCLUDE = 'C:\path\protoc\include'
$env:CARGO_TARGET_DIR = "$PWD\target\comparison"
cargo build --release --locked --manifest-path benchmarks/easytier-core/Cargo.toml
python scripts/compare-easytier.py --out reports/easytier-core/new-run
python scripts/compare-easytier.py --out reports/easytier-core/new-paced --profile paced
python scripts/compare-easytier.py --out reports/easytier-core/new-small --profile small
```

`compare-easytier.py` rotates implementation order each round, runs sequentially,
records the binary hash and refuses to overwrite existing trials. Run after
compilation has finished, without another performance test running.

To reproduce the **pre-optimization product** with the same harness, unpack a
second disposable copy of the source archive, then run
`git apply --ignore-space-change benchmarks/easytier-core/revert-to-baseline.patch`
there before building the comparison executable. This inverse patch restores
the original product files; do not apply it to your working release directory.
`reports/easytier-core/source-hashes.json` records hashes with LF-normalized line
endings for both revisions. The patch has been checked against this release.

Cloud relay functional verification uses the same D2D engine, explicitly forced
to WSS, secret supplied in an environment variable (never a report field):

```powershell
$access = Get-Content .tools/cloudflare-relay-access.json -Raw | ConvertFrom-Json
$env:D2D_LIVE_RELAY = $access.relay_url + '#' + $access.relay_token
target/comparison/release/d2d-easytier-compare.exe --implementation d2d --relay-env D2D_LIVE_RELAY --warmups 3 --samples 20 --seconds 5 --drain-ms 5000 --offered-mbps 1 --output reports/cloudflare-paced.json
Remove-Item Env:D2D_LIVE_RELAY
```

Limits: same Windows host, loopback sockets, no physical NIC, OS TUN, cross-host
link, real NAT sample, Linux/Android performance or long-running stability
conclusion. The earlier 2.6.4 Python application gateway workload is archived
separately and is not used as this comparison's denominator.
