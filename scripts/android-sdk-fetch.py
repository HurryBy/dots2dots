"""Download an official SDK package using sdkmanager's verified HTTPS catalog.

Useful on Windows networks where Java TLS downloads fail but HTTP proxies work.
Archives are verified against the catalog checksum before extraction.
"""
import hashlib, os, pathlib, shutil, subprocess, sys, xml.etree.ElementTree as ET, zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
SDK=ROOT/".tools"/"android-sdk"
cache=pathlib.Path(os.environ["USERPROFILE"])/".android"/"cache"
catalogs=list(cache.glob("sdkbin-*-repository2-3_xml"))
if not catalogs: raise SystemExit("Run sdkmanager --list first to populate the official catalog")
tree=ET.parse(catalogs[0])
def local(e):return e.tag.rsplit("}",1)[-1]
def child(e,name):return next((c for c in e if local(c)==name),None)
for package in sys.argv[1:]:
    found=next((e for e in tree.iter() if local(e)=="remotePackage" and e.get("path")==package),None)
    if found is None:raise SystemExit("Package absent from catalog: "+package)
    archives=child(found,"archives")
    archive=next(a for a in archives if child(a,"host-os") is None or child(a,"host-os").text=="windows")
    complete=child(archive,"complete");relative=child(complete,"url").text
    digest=child(complete,"checksum");algorithm=digest.get("type","sha1");expected=digest.text.lower()
    destination=ROOT/".tools"/relative
    urls=[f"https://dl.google.com/android/repository/{relative}",f"https://redirector.gvt1.com/edgedl/android/repository/{relative}",f"https://dl.google.cn/android/repository/{relative}"]
    valid=lambda:destination.exists() and hashlib.new(algorithm,destination.read_bytes()).hexdigest()==expected
    if not valid():
        for url in urls:
            print("Downloading",url,"expected",algorithm,expected,flush=True)
            result=subprocess.run(["curl.exe","--proxy","http://127.0.0.1:7890","--location","--fail","--retry","2","--retry-all-errors","--connect-timeout","10","--max-time","180","--output",str(destination),url])
            if result.returncode==0 and valid():break
        if not valid():raise SystemExit("Failed to obtain a verified archive: "+package)
    target=SDK.joinpath(*package.split(";"));target.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(destination) as z:
        for member in z.infolist():
            parts=pathlib.PurePosixPath(member.filename).parts[1:]
            if not parts:continue
            if ".." in parts:raise ValueError("unsafe SDK archive")
            dest=target.joinpath(*parts)
            if member.is_dir():dest.mkdir(parents=True,exist_ok=True)
            else:
                dest.parent.mkdir(parents=True,exist_ok=True)
                with z.open(member) as src,dest.open("wb") as out:shutil.copyfileobj(src,out)
    print("Verified and extracted",package,"into",target,flush=True)
