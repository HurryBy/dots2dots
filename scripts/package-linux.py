"""Build an ordinary .deb plus a portable Linux directory without host dpkg tools."""
import argparse, gzip, hashlib, io, json, pathlib, shutil, tarfile, time
p=argparse.ArgumentParser();p.add_argument('--target',default='target/x86_64-unknown-linux-gnu/release');p.add_argument('--version',default='0.1.9');args=p.parse_args()
root=pathlib.Path(__file__).resolve().parents[1];target=root/args.target;out=root/'dist';out.mkdir(exist_ok=True)
stage=out/f'Dots2Dots-{args.version}-linux-x86_64';stage.mkdir(exist_ok=True)
for name in ['Dots2Dots','d2d']:
    source=target/name
    if source.read_bytes()[:4]!=b'\x7fELF':raise SystemExit(f'Not an ELF executable: {source}')
    shutil.copy2(source,stage/name)
for file in ['README.md','LICENSE','THIRD_PARTY_LICENSES.txt']:
    if (root/file).exists():shutil.copy2(root/file,stage/file)
for directory in ['docs','examples','reports','benchmarks']:
    if (root/directory).exists():
        shutil.copytree(root/directory,stage/directory,dirs_exist_ok=True,ignore=shutil.ignore_patterns('__pycache__','*.exe'))
desktop='[Desktop Entry]\nType=Application\nName=Dots2Dots\nComment=Encrypted private network\nExec=/usr/lib/dots2dots/Dots2Dots\nIcon=dots2dots\nTerminal=false\nCategories=Network;\n'
def tar_bytes(entries):
    buffer=io.BytesIO()
    with tarfile.open(fileobj=buffer,mode='w:gz',format=tarfile.PAX_FORMAT)as archive:
        for name,data,mode in entries:
            info=tarfile.TarInfo(name);info.size=len(data);info.mode=mode;info.uid=0;info.gid=0;info.uname='root';info.gname='root';info.mtime=int(time.time());archive.addfile(info,io.BytesIO(data))
    return buffer.getvalue()
control=f'Package: dots2dots\nVersion: {args.version}\nArchitecture: amd64\nMaintainer: Dots2Dots contributors <dev@dots2dots.local>\nDepends: libc6 (>= 2.39), libgtk-3-0t64, libwebkit2gtk-4.1-0, libsoup-3.0-0, libxdo3, pkexec\nSection: net\nPriority: optional\nDescription: D2D/1 encrypted private network client and relay\n Tauri and Element Plus client with a Rust network engine.\n'
entries=[('./usr/lib/dots2dots/Dots2Dots',(target/'Dots2Dots').read_bytes(),0o755),('./usr/lib/dots2dots/d2d',(target/'d2d').read_bytes(),0o755),('./usr/bin/dots2dots',b'#!/bin/sh\nexec /usr/lib/dots2dots/Dots2Dots "$@"\n',0o755),('./usr/bin/d2d',b'#!/bin/sh\nexec /usr/lib/dots2dots/d2d "$@"\n',0o755),('./usr/share/applications/dots2dots.desktop',desktop.encode(),0o644),('./usr/share/icons/hicolor/128x128/apps/dots2dots.png',(root/'apps/desktop/src-tauri/icons/128x128.png').read_bytes(),0o644)]
for name in ['README.md','LICENSE','THIRD_PARTY_LICENSES.txt']:
    if(root/name).exists():entries.append(('./usr/share/doc/dots2dots/'+name,(root/name).read_bytes(),0o644))
for directory in ['docs','examples','reports']:
    for path in (root/directory).rglob('*'):
        if path.is_file():entries.append(('./usr/share/doc/dots2dots/'+path.relative_to(root).as_posix(),path.read_bytes(),0o644))
data=tar_bytes(entries);controls=tar_bytes([('./control',control.encode(),0o644)])
deb=out/f'dots2dots_{args.version}_amd64.deb'
with deb.open('wb')as f:
    f.write(b'!<arch>\n')
    for name,body in [('debian-binary',b'2.0\n'),('control.tar.gz',controls),('data.tar.gz',data)]:
        header=f'{name+"/":<16}{int(time.time()):<12}{0:<6}{0:<6}{"100644":<8}{len(body):<10}`\n'.encode('ascii')
        assert len(header)==60;f.write(header);f.write(body)
        if len(body)%2:f.write(b'\n')
archive=out/f'Dots2Dots-{args.version}-linux-x86_64.tar.gz'
with tarfile.open(archive,'w:gz')as tar:
    for path in stage.rglob('*'):
        if path.is_file():
            info=tar.gettarinfo(str(path),arcname=str(path.relative_to(out)).replace('\\','/'));info.mode=0o755 if path.name in ('Dots2Dots','d2d')else 0o644
            with path.open('rb')as f:tar.addfile(info,f)
print(json.dumps({'deb':str(deb),'archive':str(archive),'sha256':hashlib.sha256(deb.read_bytes()).hexdigest()},indent=2))
