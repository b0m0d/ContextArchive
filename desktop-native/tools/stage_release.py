"""Build the offline Windows portable package from explicitly identified binaries.
No downloads, no PATH fallback, no installer impersonation, no overwrites.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[2]
def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def emit(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

def verified(path, expected):
    if not path.is_file() or not re.fullmatch(r"[0-9a-fA-F]{64}", expected) or sha(path) != expected.lower():
        raise RuntimeError(f"missing or unfrozen input: {path.name}")

def run(args, **opts):
    return subprocess.run(list(map(str, args)), capture_output=True, check=True, **opts)

def include_runtime(folder, sdk):
    objdump = sdk / "bin" / "objdump.exe"
    q = list(folder.glob("*.exe"))
    seen, imports = set(), {}
    while q:
        p = q.pop()
        if p.name.lower() in seen:
            continue
        seen.add(p.name.lower())
        listing = run([objdump, "-p", p]).stdout.decode("ascii", "replace")
        if "pei-x86-64" not in listing:
            raise RuntimeError(f"not a 64-bit PE image: {p.name}")
        names = sorted(set(re.findall(r"DLL Name:\s*(\S+)", listing)),key=str.lower)
        if not names:
            raise RuntimeError(f"no PE imports: {p.name}")
        imports[p.name] = names
        for n in names:
            if Path(n).name != n:
                raise ValueError(n)
            if n.lower().startswith(("api-ms-win-", "ext-ms-win-")):
                continue
            if (Path(os.environ["WINDIR"]) / "System32" / n).exists():
                continue
            source = sdk / "bin" / n
            if not source.is_file():
                raise RuntimeError(f"unresolved PE import: {p.name} -> {n}")
            dest = folder / n
            if not dest.exists():
                shutil.copy2(source, dest)
            q.append(dest)
    return imports

def notices(folder, sdk):
    notices = folder / "third-party"
    notices.mkdir()
    runtime = {"libgcc_s_seh-1.dll":"libgcc","libstdc++-6.dll":"libstdc++",
               "libwinpthread-1.dll":"libwinpthread","liblzma-5.dll":"xz","libzstd.dll":"zstd"}
    for dll in folder.glob("*.dll"):
        pkg = runtime.get(dll.name.lower())
        if not pkg:
            raise ValueError("runtime notice missing: "+dll.name)
        shutil.copytree(sdk / "share" / "licenses" / pkg, notices / pkg)
    # Cargo.lock is a superset: it also describes build-only and other-platform packages.
    # Copy upstream license files from local cached sources, never invent a license.
    lock = ROOT/"desktop-native"/"Cargo.lock"
    shutil.copy2(lock, notices/"Cargo.lock")
    registries=list((ROOT/"desktop-native"/".cargo-home"/"registry"/"src").glob("*"))
    locked_home=ROOT/"desktop-native"/".cargo-home"
    tree=run(["cargo","tree","--offline","--locked","--target","x86_64-pc-windows-gnu","--edges","normal","--prefix","none","--format","{p}"],
             cwd=ROOT/"desktop-native",env={**os.environ,"CARGO_HOME":str(locked_home)},timeout=45).stdout.decode("utf8","replace")
    active={name+"-"+ver for name,ver in re.findall(r"^(\S+) v(\S+)",tree,re.MULTILINE) if name!="ac-desktop-native"}
    if not active:raise RuntimeError("empty native Cargo dependency graph")
    # Only read cached upstream crate metadata and license texts. Never read credentials.
    if os.environ.get("CARGO_HOME"):
        external=Path(os.environ["CARGO_HOME"])
        if external.drive.casefold()!="h:" and external.is_absolute():
            registries+=list((external/"registry"/"src").glob("*"))
    index=[]
    archive=notices/"rust-upstream-notices.zip"
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,strict_timestamps=False) as z:
        for pkg in tomllib.loads(lock.read_text("utf-8"))["package"]:
            if "source" not in pkg:
                continue
            name=f"{pkg['name']}-{pkg['version']}"
            p=next((r/name for r in registries if (r/name/"Cargo.toml").is_file()), None)
            item={"package":name,"windows_normal_graph":name in active,"registry_checksum":pkg.get("checksum"),"license":None,"notice_files":[]}
            if p:
                meta=tomllib.loads((p/"Cargo.toml").read_text("utf-8"))["package"]
                item["license"]=meta.get("license")
                matches=[f for f in p.iterdir() if f.name.upper().startswith(("LICENSE","LICENCE","COPYING","NOTICE","COPYRIGHT"))]
                if meta.get("license-file"):
                    upstream=(p/meta["license-file"]).resolve()
                    if upstream.is_file() and upstream.is_relative_to(p.resolve()) and upstream not in matches:matches.append(upstream)
                for folder_or_file in matches:
                    for f in ([folder_or_file] if folder_or_file.is_file() else folder_or_file.rglob("*")):
                        if f.is_file() and f.resolve().is_relative_to(p.resolve()) and f.stat().st_size<3000000:
                            entry=name+"/"+f.relative_to(p).as_posix()
                            z.write(f,entry); item["notice_files"].append(entry)
            index.append(item)
    emit(notices/"rust-locked-inventory.json",index)
    actual=[x for x in index if x["windows_normal_graph"]]
    missing=sorted(active-{x["package"] for x in actual if x["license"] or x["notice_files"]})
    if missing:raise RuntimeError("unidentified target dependencies: "+", ".join(missing))
    return {"windows_normal_graph":len(active),"windows_with_upstream_text":sum(bool(x["notice_files"]) for x in actual),
            "locked":len(index),"locally_identified":sum(x["license"] is not None for x in index),
            "with_upstream_text":sum(bool(x["notice_files"]) for x in index)}

def exercise(folder, work, expected_version):
    exe=folder/"acompress.exe"
    env=dict(os.environ)
    env["PATH"]=str(Path(env["WINDIR"])/"System32")+";"+env["WINDIR"]
    invoke=lambda *args:run([exe,*args],cwd=work,env=env,timeout=120)
    ver=invoke("--version").stdout.decode().strip()
    if ver!="acompress "+expected_version:
        raise RuntimeError(f"unexpected CLI version: {ver}")
    source=work/"samples";source.mkdir()
    for name,data in {"表格.csv":b"id,value\n1,123\n2,124\n"*137,"empty":b"", "raw.bin":bytes(range(256))*8}.items():
        (source/name).write_bytes(data)
    arc=work/"test.acp"; target=work/"restored"
    invoke("c",source,"-o",arc,"--mature-backend","--archive-budget","auto","--threads","auto")
    invoke("t",arc)
    invoke("l",arc,"--json")
    invoke("d",arc,"-o",target,"--threads","2")
    original={p.name:sha(p) for p in source.iterdir()}
    rebuilt={p.name:sha(p) for p in target.rglob("*") if p.is_file()}
    if original!=rebuilt:
        raise RuntimeError("clean-PATH archive roundtrip mismatch")
    bad=work/"truncated.acp";bad.write_bytes(arc.read_bytes()[:13])
    attempt=subprocess.run([str(exe),"t",str(bad)],cwd=work,env=env,capture_output=True)
    if attempt.returncode==0:
        raise RuntimeError("truncated archive accepted")
    return {"cli_version":ver,"clean_PATH":True,"profile":"desktop-smart: --mature-backend --archive-budget auto --threads auto","archive_bytes":arc.stat().st_size,"member_sha256":original,"truncated_rejected":True}

