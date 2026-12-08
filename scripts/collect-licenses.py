"""Collect locally installed dependency license texts for binary redistribution."""
import hashlib, json, pathlib, subprocess
root=pathlib.Path(__file__).resolve().parents[1]
metadata=root/'.tools/cargo-metadata.json'
if not metadata.exists():
    metadata.parent.mkdir(exist_ok=True)
    result=subprocess.run(['cargo','metadata','--format-version','1'],cwd=root,capture_output=True,check=True)
    metadata.write_bytes(result.stdout)
packages=json.loads(metadata.read_text(encoding='utf-8-sig'))['packages']
parts=['Dots2Dots third-party notices\nGenerated from the exact local build dependencies.\nProduct license: MIT. Reference benchmark binaries are not redistributed.\n']
seen=set();inventory=[]
def add(name,license_name,path):
    if not path.is_file():return
    raw=path.read_bytes()
    if len(raw)>500000:return
    try:text=raw.decode('utf-8')
    except UnicodeDecodeError:text=raw.decode('utf-8',errors='replace')
    digest=hashlib.sha256(raw).hexdigest()
    inventory.append({'component':name,'license':license_name,'license_file':path.name,'sha256':digest})
    if (name,digest)in seen:return
    seen.add((name,digest));parts.append(f'\n\n{"="*72}\n{name}\nDeclared license: {license_name}\nFile: {path.name}\n{"="*72}\n{text}\n')
for package in packages:
    if package.get('source')is None:continue
    directory=pathlib.Path(package['manifest_path']).parent;name=f"{package['name']} {package['version']}";license_name=package.get('license')or'License file'
    found=False
    for path in directory.iterdir():
        if path.is_file()and path.name.lower().startswith(('license','licence','copying','notice')):add(name,license_name,path);found=True
    if package.get('license_file'):
        path=pathlib.Path(package['license_file']);add(name,license_name,path if path.is_absolute()else directory/path);found=True
    if package['name']=='tun-rs':
        add('Wintun 0.14.1 prebuilt binary','Wintun distribution license',directory/'vendor/wintun-0.14.1/LICENSE.txt')
    if not found:parts.append(f'\n{name}: {license_name}; repository: {package.get("repository", "unspecified")}\n')
modules=root/'apps/desktop/node_modules'
directories=[]
for path in modules.iterdir():
    if not path.is_dir()or path.name.startswith('.'):continue
    directories.extend(path.iterdir()if path.name.startswith('@')else[path])
for directory in directories:
    manifest=directory/'package.json'
    if not manifest.is_file():continue
    package=json.loads(manifest.read_text(encoding='utf-8'));name=f"npm {package.get('name',directory.name)} {package.get('version','')}";license_name=package.get('license','See package license')
    for path in directory.iterdir():
        if path.is_file()and path.name.lower().startswith(('license','licence','copying','notice')):add(name,license_name,path)
add('Android runtime libraries', 'See per-component declarations', root/'licenses/ANDROID-NOTICES.txt')
(root/'THIRD_PARTY_LICENSES.txt').write_text('\n'.join(parts),encoding='utf-8')
(root/'reports').mkdir(exist_ok=True)
(root/'reports/license-inventory.json').write_text(json.dumps(inventory,ensure_ascii=False,indent=2),encoding='utf-8')
print(f'Collected {len(inventory)} license files; {(root/"THIRD_PARTY_LICENSES.txt").stat().st_size} bytes')
