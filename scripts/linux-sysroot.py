"""Prepare a pinned Ubuntu 24.04 sysroot for cross-linking the Linux Tauri binary.

Packages are fetched from Ubuntu's official archive and checked against the
SHA256 in its Packages index. Nothing is installed into the host OS.
"""
from __future__ import annotations
import concurrent.futures, hashlib, io, json, lzma, os, pathlib, re, tarfile, urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
CACHE = ROOT / ".tools" / "ubuntu-debs"
SYSROOT = ROOT / ".tools" / "linux-sysroot"
CACHE.mkdir(parents=True, exist_ok=True)
SYSROOT.mkdir(parents=True, exist_ok=True)
BASE = "https://archive.ubuntu.com/ubuntu/"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"https": os.environ.get("HTTPS_PROXY", "http://127.0.0.1:7890")}))

def fetch(url: str, file: pathlib.Path):
    if file.exists() and file.stat().st_size:
        return
    for attempt in range(3):
        try:
            with opener.open(url, timeout=90) as response, file.open("wb") as stream:
                while chunk := response.read(1024 * 1024): stream.write(chunk)
            return
        except Exception:
            if file.exists(): file.unlink()
            if attempt == 2: raise

packages: dict[str, dict[str,str]] = {}
for component in ("main", "universe"):
    index = CACHE / f"noble-{component}-Packages.xz"
    fetch(f"{BASE}dists/noble/{component}/binary-amd64/Packages.xz", index)
    content = lzma.decompress(index.read_bytes()).decode()
    for paragraph in content.split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if line and not line.startswith(" ") and ": " in line:
                k, v = line.split(": ", 1); fields[k] = v
        if "Package" in fields: packages[fields["Package"]] = fields

seeds = ["libgtk-3-dev", "libwebkit2gtk-4.1-dev", "libsoup-3.0-dev", "libxdo-dev", "libc6-dev", "libstdc++-13-dev", "x11proto-dev", "shared-mime-info", "gobject-introspection"]
selected = {}
queue = list(seeds)
while queue:
    name = queue.pop()
    if name in selected: continue
    pkg = packages.get(name)
    if not pkg: print("No indexed package:", name, flush=True); continue
    selected[name] = pkg
    for group in (pkg.get("Depends", "") + "," + pkg.get("Pre-Depends", "")).split(","):
        alternatives = [re.split(r"[\s:(]", alt.strip())[0] for alt in group.split("|")]
        for alt in alternatives:
            if alt in packages and alt.startswith(("lib", "zlib", "gir1.2")):
                queue.append(alt); break

def download(item):
    name, pkg = item
    file = CACHE / pathlib.PurePosixPath(pkg["Filename"]).name
    fetch(BASE + pkg["Filename"], file)
    if hashlib.sha256(file.read_bytes()).hexdigest() != pkg["SHA256"]:
        raise RuntimeError(f"Checksum mismatch: {name}")
    print("Verified", name, flush=True)
    return file

links = []
def extract_deb(file: pathlib.Path):
    data = file.read_bytes()
    if data[:8] != b"!<arch>\n": raise ValueError("Invalid Debian archive")
    pos = 8
    while pos + 60 <= len(data):
        header = data[pos:pos+60]; name = header[:16].decode().strip().rstrip("/"); length = int(header[48:58]); pos += 60
        member = data[pos:pos+length]; pos += length + (length % 2)
        if not name.startswith("data.tar"): continue
        if name.endswith(".zst"):
            import zstandard
            member = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(member)).read()
        with tarfile.open(fileobj=io.BytesIO(member), mode="r:*") as archive:
            for entry in archive:
                relative = pathlib.PurePosixPath(entry.name)
                if relative.is_absolute() or ".." in relative.parts: raise ValueError("Unsafe archive path")
                dest = SYSROOT.joinpath(*relative.parts)
                if entry.isdir(): dest.mkdir(parents=True, exist_ok=True)
                elif entry.isfile():
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    if dest.is_symlink(): dest.unlink()
                    with archive.extractfile(entry) as src, dest.open("wb") as out: out.write(src.read())
                elif entry.issym() or entry.islnk(): links.append((dest, entry.linkname, entry.islnk()))

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    files = list(pool.map(download, selected.items()))
for file in files: extract_deb(file)
for dest, target, hard in links:
    if hard or target.startswith("/"): resolved = SYSROOT / target.lstrip("/")
    else: resolved = dest.parent / target
    resolved = pathlib.Path(os.path.abspath(resolved))
    if not resolved.is_relative_to(SYSROOT): raise ValueError("Unsafe symlink target")
    if dest.exists() or dest.is_symlink(): continue
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.symlink_to(os.path.relpath(resolved, dest.parent))
(ROOT / ".tools" / "linux-sysroot-manifest.json").write_text(json.dumps({k: {x:v[x] for x in ("Version","Filename","SHA256")} for k,v in selected.items()}, indent=2))
print(f"Sysroot ready: {len(files)} verified packages in {SYSROOT}", flush=True)
