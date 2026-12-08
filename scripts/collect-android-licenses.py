"""Collect notices for the resolved Android runtime, not the Gradle build tools."""
import hashlib
import io
import json
import os
import pathlib
import xml.etree.ElementTree as ET
import zipfile

root = pathlib.Path(__file__).resolve().parents[1]
export = root / "apps/desktop/src-tauri/gen/android/app/build/runtime-dependencies.json"
components = json.loads(export.read_text(encoding="utf-8"))
cache = pathlib.Path(os.environ.get("GRADLE_USER_HOME", pathlib.Path.home() / ".gradle")) / "caches/modules-2/files-2.1"
parts = ["Android runtime dependency notices\nVersions resolved for Dots2Dots 0.1.0.\n"]
inventory, seen = [], set()
namespace = {"m": "http://maven.apache.org/POM/4.0.0"}


def notices(archive, label):
    for name in archive.namelist():
        basename = pathlib.PurePosixPath(name).name.lower()
        if basename.startswith(("license", "licence", "notice", "copying")) or basename.endswith(("-license", "-notice")):
            data = archive.read(name)
            digest = hashlib.sha256(data).hexdigest()
            if len(data) <= 500000 and (label, digest) not in seen:
                seen.add((label, digest))
                parts.append(f"\n{label} / {name}\n{data.decode('utf-8', errors='replace')}\n")
        elif name == "classes.jar":
            with zipfile.ZipFile(io.BytesIO(archive.read(name))) as nested:
                notices(nested, label)


for component in components:
    group, artifact, version = component.split(":")
    directory = cache / group / artifact / version
    poms = sorted(directory.glob("*/*.pom"))
    if not poms:
        raise SystemExit(f"Missing POM for {component}; resolve the runtime dependencies first")
    pom = ET.parse(poms[0]).getroot()
    licenses = [{"name": item.findtext("m:name", "", namespace), "url": item.findtext("m:url", "", namespace)}
                for item in pom.findall("m:licenses/m:license", namespace)]
    project = pom.findtext("m:url", "", namespace)
    inventory.append({"component": component, "licenses": licenses, "project": project})
    parts.append("\n" + "=" * 72 + f"\n{component}\nProject: {project}\nDeclared license: " + json.dumps(licenses, ensure_ascii=False) + "\n")
    for file in sorted(directory.glob("*/*")):
        if file.suffix in (".jar", ".aar"):
            with zipfile.ZipFile(file) as archive:
                notices(archive, component)

# AndroidX, Kotlin, Material and Jackson publish the Apache-2.0 license through
# their POMs even when a minified AAR does not repeat the complete license text.
apache = next((p for p in (pathlib.Path.home() / ".cargo/registry/src").glob("*/anyhow-*/LICENSE-APACHE")), None)
if apache is None:
    raise SystemExit("Apache-2.0 license text is missing from the local Rust dependencies")
parts.append("\nApache License, Version 2.0 — full terms\n" + apache.read_text(encoding="utf-8"))
(root / "licenses").mkdir(exist_ok=True)
(root / "licenses/ANDROID-NOTICES.txt").write_text("\n".join(parts), encoding="utf-8")
(root / "reports/android-dependencies.json").write_text(json.dumps(inventory, ensure_ascii=False, indent=2), encoding="utf-8")
print(f"Collected {len(inventory)} Android runtime component declarations and {len(seen)} embedded notices")
