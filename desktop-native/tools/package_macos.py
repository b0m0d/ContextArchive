"""Native-only macOS V9 RC1 desktop candidate builder.

No dependency installation, public upload or signing identity discovery. Build on
an actual Mac of the requested architecture; --plan is a read-only source check
on any host. Static libzstd/liblzma avoid paths into the build machine's Homebrew.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import plistlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile

from verify_engine_sources import ROOT, MANIFEST, verify

DESKTOP = ROOT / "desktop-native"
ICON = DESKTOP / "assets/icon/AdaptiveCompress.icns"
BUNDLE_ID = "local.contextarchive.desktop"
ARCH_TARGET = {"arm64": "aarch64-apple-darwin", "x86_64": "x86_64-apple-darwin"}
VERSION = (ROOT / "VERSION").read_text("ascii").strip()
SYSTEM_PREFIXES = ("/usr/lib/", "/System/Library/")


def file_sha(p: Path) -> str:
    with p.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def emit(path: Path, value: dict | list) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def command(args, *, cwd=ROOT, env=None, capture=False, timeout=1800):
    args = [str(arg) for arg in args]
    print("+", " ".join(args), flush=True)
    return subprocess.run(args, cwd=cwd, env=env, check=True, timeout=timeout,
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.PIPE if capture else None)


def text(args, **kwargs) -> str:
    return command(args, capture=True, **kwargs).stdout.decode("utf-8", "replace").strip()


def log_command(args, log: Path, *, cwd=ROOT, env=None):
    args = list(map(str, args))
    print("+", " ".join(args), ">", log, flush=True)
    with log.open("xb") as stream:
        result = subprocess.run(args, cwd=cwd, env=env, stdout=stream, stderr=subprocess.STDOUT, timeout=1800)
    report = log.read_text("utf-8", errors="replace")
    print(report[-2500:], flush=True)
    result.check_returncode()
    return report


def icon_check(p: Path) -> dict:
    b = p.read_bytes()
    if len(b) < 8 or b[:4] != b"icns" or int.from_bytes(b[4:8], "big") != len(b):
        raise ValueError("invalid ICNS container")
    required = {b"icp4", b"icp5", b"icp6", b"ic07", b"ic08", b"ic09", b"ic10"}
    chunks = set()
    off = 8
    while off < len(b):
        size = int.from_bytes(b[off+4:off+8], "big")
        if size < 8 or off + size > len(b):
            raise ValueError("invalid ICNS chunk")
        chunks.add(b[off:off+4])
        off += size
    if not required.issubset(chunks):
        raise ValueError("incomplete ICNS resolutions")
    return {"sha256": file_sha(p), "slots": sorted(v.decode("ascii") for v in chunks)}


def info_plist(deployment: str) -> dict:
    # No CFBundleDocumentTypes: Finder drag/open-file handoff is not claimed
    # until a native app event handler is verified. Open archives inside the app.
    return {"CFBundleName": "Context Archive", "CFBundleDisplayName": "Context Archive",
            "CFBundleIdentifier": BUNDLE_ID, "CFBundleVersion": VERSION,
            "CFBundleShortVersionString": VERSION, "CFBundlePackageType": "APPL",
            "CFBundleExecutable": "ContextArchive", "CFBundleIconFile": "ContextArchive.icns",
            "LSMinimumSystemVersion": deployment, "LSApplicationCategoryType": "public.app-category.utilities",
            "NSHighResolutionCapable": True, "NSSupportsAutomaticGraphicsSwitching": True,
            "CFBundleDevelopmentRegion": "en"}


def toolchain(arch: str, deployment: str) -> dict:
    if sys.platform != "darwin":
        raise RuntimeError("native macOS host required; --plan can run anywhere")
    if platform.machine() != arch:
        raise RuntimeError(f"native {arch} Mac required, running {platform.machine()}")
    translated = subprocess.run(["/usr/sbin/sysctl", "-n", "sysctl.proc_translated"], capture_output=True)
    if translated.stdout.strip() == b"1":
        raise RuntimeError("Rosetta shell detected; use native terminal")
    system = text(["/usr/bin/sw_vers", "-productVersion"])
    if tuple(map(int, deployment.split("."))) > tuple(map(int, system.split(".")[:2])):
        raise RuntimeError("deployment target exceeds build host OS")
    for tool in ("brew", "cmake", "ninja", "cargo", "rustc", "ctest"):
        if not shutil.which(tool):
            raise RuntimeError(f"missing build dependency: {tool}")
    target = ARCH_TARGET[arch]
    rust = text(["rustc", "-vV"])
    if f"host: {target}" not in rust.splitlines():
        raise RuntimeError("Rust host architecture mismatches requested native architecture")
    prefixes = {name: Path(text(["brew", "--prefix", name])).resolve(strict=True) for name in ("zstd", "xz")}
    libs = {"zstd": prefixes["zstd"] / "lib/libzstd.a", "xz": prefixes["xz"] / "lib/liblzma.a"}
    headers = {"zstd": prefixes["zstd"] / "include/zstd.h", "xz": prefixes["xz"] / "include/lzma.h"}
    for name in prefixes:
        if not libs[name].is_file() or not headers[name].is_file():
            raise RuntimeError(f"missing static library/header from {name}")
        command(["/usr/bin/lipo", "-verify_arch", arch, libs[name]])
    return {"target":target, "system":system, "rust":rust,
            "clang":text(["/usr/bin/xcrun", "clang++", "--version"]),
            "cmake":text(["cmake", "--version"]), "prefixes":prefixes, "libs":libs,
            "brew_versions":{x:text(["brew", "list", "--versions", x]) for x in prefixes}}


def ensure_arch_and_links(binary: Path, arch: str) -> list[str]:
    actual = text(["/usr/bin/lipo", "-archs", binary]).split()
    if actual != [arch]:
        raise RuntimeError(f"non-native/fat binary at {binary.name}: {actual}")
    linked = []
    for line in text(["/usr/bin/otool", "-L", binary]).splitlines()[1:]:
        library = line.strip().split(" (compatibility version", 1)[0]
        if not library.startswith(SYSTEM_PREFIXES):
            raise RuntimeError(f"non-system dynamic dependency: {binary.name} -> {library}; use static dependency")
        linked.append(library)
    if not linked:
        raise RuntimeError(f"unrecognized Mach-O linkage: {binary.name}")
    return linked


def license_candidates(root: Path) -> list[Path]:
    prefix = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT")
    found = set()
    if root.is_dir():
        for p in root.iterdir():
            if p.name.upper().startswith(prefix):
                files = [p] if p.is_file() else p.rglob("*")
                for f in files:
                    if f.is_file() and f.resolve().is_relative_to(root.resolve()) and f.stat().st_size < 3_000_000:
                        found.add(f)
    return sorted(found)


def package_notices(out: Path, tc: dict, env: dict) -> dict:
    out.mkdir()
    runtime = {}
    for name, root in tc["prefixes"].items():
        dest = out / name
        dest.mkdir()
        found = set(license_candidates(root))
        for sub in (root / "share/doc", root / "share/licenses"):
            if sub.is_dir():
                for p in sub.iterdir():
                    if p.is_dir():
                        found.update(license_candidates(p))
                found.update(license_candidates(sub))
        if name == "zstd":
            found.add(ROOT / "third-party/Zstandard-LICENSE.txt")
        files = sorted(p for p in found if p.is_file())
        if not files:
            raise RuntimeError(f"missing upstream notice files for static {name}")
        for i, p in enumerate(files):
            shutil.copy2(p, dest / f"{i:02d}-{p.name}")
        runtime[name] = {"brew":tc["brew_versions"][name], "notice_files":len(files)}
    shutil.copy2(DESKTOP / "Cargo.lock", out / "Cargo.lock")
    active_output = text(["cargo", "tree", "--locked", "--target", tc["target"],
                          "--edges", "normal", "--prefix", "none", "--format", "{p}"], cwd=DESKTOP, env=env)
    active = {f"{a}-{b}" for a,b in re.findall(r"^(\S+) v(\S+)", active_output, re.M) if a != "ac-desktop-native"}
    if not active:
        raise RuntimeError("empty native Rust dependency graph")
    metadata = json.loads(text(["cargo", "metadata", "--locked", "--format-version", "1",
                                "--filter-platform", tc["target"]], cwd=DESKTOP, env=env))
    index = []
    identified = set()
    with zipfile.ZipFile(out / "rust-upstream-notices.zip", "x", compression=zipfile.ZIP_DEFLATED) as z:
        for package in metadata["packages"]:
            key = package["name"] + "-" + package["version"]
            if key not in active:
                continue
            root = Path(package["manifest_path"]).resolve(strict=True).parent
            files = license_candidates(root)
            if package.get("license_file"):
                path = (root / package["license_file"]).resolve()
                if not path.is_relative_to(root) or not path.is_file():
                    raise RuntimeError(f"missing declared license file: {key}")
                if path not in files:
                    files.append(path)
            entry = {"package":key, "license":package.get("license"), "files":[]}
            for p in files:
                name = key + "/" + p.relative_to(root).as_posix()
                z.write(p, name)
                entry["files"].append(name)
            if entry["license"] or entry["files"]:
                identified.add(key)
            index.append(entry)
    if identified != active:
        raise RuntimeError(f"unidentified native Rust licenses: {sorted(active-identified)}")
    emit(out / "rust-native-inventory.json", index)
    return {"static_runtime":runtime, "rust_dependencies":len(active),
            "rust_with_notice_text":sum(bool(x["files"]) for x in index)}


def test_ctest_receipt(junit: Path) -> dict:
    root = ET.parse(junit).getroot()
    cases = root.findall(".//testcase")
    bad = [c.get("name") for c in cases if c.get("status", "run") in ("notrun", "disabled", "fail") or
           any(c.find(k) is not None for k in ("failure", "error", "skipped"))]
    names = {c.get("name") for c in cases}
    required = {"ac_free_large_guard_cli", "ac_v9_rc1_acceptance", "cli_constraints", "ac_course_http_smoke"}
    if bad or len(cases) != 47 or not required <= names:
        raise RuntimeError(f"full RC1 CTest gate failed ({len(cases)} tests, bad={bad}, missing={required-names})")
    return {"passed":len(cases), "failed":0, "junit_sha256":file_sha(junit), "names":sorted(names)}


def clean_env() -> dict:
    return {"PATH":"/usr/bin:/bin:/usr/sbin:/sbin", "HOME":str(Path.home()), "LANG":"en_US.UTF-8",
            "TMPDIR":tempfile.gettempdir()}


def exercise_bundle(app: Path, work: Path, env: dict) -> dict:
    """Verify relocated bundle's actual binaries and five native V9 round trips."""
    work.mkdir()
    home = work / "home"; home.mkdir()
    env = {**env, "HOME":str(home)}
    cli = app / "Contents/MacOS/acompress"
    gui = app / "Contents/MacOS/ContextArchive"
    check = lambda *args: command([cli, *args], cwd=work, env=env, capture=True, timeout=180)
    cv = check("--version").stdout.decode().strip()
    gv = text([gui, "--version"], cwd=work, env=env)
    if cv != "acompress " + VERSION or gv != "ac-desktop-native " + VERSION:
        raise RuntimeError("unexpected native executable version")
    located = json.loads(text([gui, "--check-engine"], cwd=work, env=env))
    if Path(located["path"]).resolve()!=cli.resolve() or located["version"]!=cv:
        raise RuntimeError("relocated GUI did not resolve its own bundled engine")
    source = work / "samples"
    source.mkdir()
    for name,data in {"\u6837\u672c.csv": b"id,value\n1,123\n2,124\n"*137,
                      "archive notes.txt":b"native macOS unicode: \xe6\xb5\x8b\xe8\xaf\x95\n",
                      "empty": b"", "raw.bin":bytes(range(256))*8}.items():
        (source/name).write_bytes(data)
    original = {p.name:file_sha(p) for p in source.iterdir()}
    rows=[]
    for label, args in [("fast",["--mode","fast"]),("balanced",["--mode","balanced"]),
                       ("extreme",["--mode","extreme"]),("tolerance-opt-in",["--mode","balanced","--decode-tolerance-bp","100"]),
                       ("store",["-m","store"])]:
        arc=work/(label+".acp"); dst=work/(label+"-restored")
        check("compress",source,"-o",arc,"--threads","2",*args)
        info=json.loads(check("info",arc,"--json").stdout)
        if info.get("version")!=9:
            raise RuntimeError("unexpected archive writer version")
        result=json.loads(check("test",arc,"--json").stdout)
        if not (result.get("ok") and result.get("checksum")):
            raise RuntimeError("archive integrity verification failed")
        check("decompress",arc,"-o",dst,"--threads","2")
        rebuilt={p.name:file_sha(p) for p in dst.rglob("*") if p.is_file()}
        if rebuilt!=original:
            raise RuntimeError(f"{label} round trip mismatch")
        rows.append({"profile":label,"archive_bytes":arc.stat().st_size,"archive_sha256":file_sha(arc),"restored":len(rebuilt),"version":9})
    old=work/"preserve-on-memory-refusal.acp"; old.write_bytes(b"old archive sentinel")
    rejected=subprocess.run([cli,"compress",source,"-o",old,"--force","--memory","512M"], cwd=work, env=env, capture_output=True, timeout=30)
    if rejected.returncode==0 or old.read_bytes()!=b"old archive sentinel":
        raise RuntimeError("unsupported Mac OS hard memory cap was not rejected safely")
    return {"gui_version":gv,"engine_version":cv,"clean_system_PATH":env["PATH"],"bundled_engine_discovered":True,"rows":rows,
            "hard_memory_unsupported_rejected_preserved_destination":True,
            "finder_and_interactive_gui":"manual verification required; not asserted by command-line startup"}


def main() -> None:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=ARCH_TARGET, default=(platform.machine() if platform.machine() in ARCH_TARGET else None))
    parser.add_argument("--deployment-target", default="15.0", help="Build deployment setting, not a claim that older macOS releases were tested")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--plan", action="store_true", help="read-only plan and source/icon integrity, any host")
    parser.add_argument("--zip-only", action="store_true", help="only .app ZIP; explicit if DMG tooling is inaccessible")
    a=parser.parse_args()
    if not a.arch or not re.fullmatch(r"\d+\.\d+", a.deployment_target) or a.jobs not in range(1,9):
        parser.error("--arch arm64/x86_64, deployment major.minor, and --jobs 1..8 are required")
    pin=verify()
    icons=icon_check(ICON)
    if a.plan:
        print(json.dumps({"status":"plan-only; no native build executed", "requested_arch":a.arch,
                          "rust_target":ARCH_TARGET[a.arch], "source":pin,"icon":icons,"plist":info_plist(a.deployment_target),
                          "outputs":["Context Archive.app.zip"] + ([] if a.zip_only else ["ContextArchive.dmg"]),
                          "engine_relative_to_gui":"acompress", "signing":"ad-hoc locally if built; not Developer ID; not notarized"}, indent=2))
        return
    tc=toolchain(a.arch,a.deployment_target)
    env=dict(os.environ)
    env["MACOSX_DEPLOYMENT_TARGET"]=a.deployment_target
    env.pop("ACOMPRESS_BIN",None); env.pop("ACP_GUI_TEST_DAG",None)
    for key in list(env):
        if key.startswith("DYLD_"):
            env.pop(key)
    stamp=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    build=ROOT / "build" / f"desktop-macos-{a.arch}-{stamp}"
    build.mkdir(parents=True, exist_ok=False)
    env["CARGO_TARGET_DIR"]=str(build / "cargo")
    native=build / "engine"
    z=tc["prefixes"]["zstd"]; x=tc["prefixes"]["xz"]
    command(["cmake", "-S",ROOT,"-B",native,"-G","Ninja","-DCMAKE_BUILD_TYPE=Release",
             f"-DCMAKE_OSX_ARCHITECTURES={a.arch}",f"-DCMAKE_OSX_DEPLOYMENT_TARGET={a.deployment_target}",
             "-DCMAKE_CXX_COMPILER=/usr/bin/clang++","-DAC_WITH_ZSTD=ON","-DAC_XF_ENABLE_LZMA=ON","-DAC_STAGE10_EXPERIMENTAL=OFF",
             f"-DAC_ZSTD_INCLUDE={z/'include'}",f"-DAC_ZSTD_LIB={tc['libs']['zstd']}",
             f"-DLIBLZMA_INCLUDE_DIR={x/'include'}",f"-DLIBLZMA_LIBRARY={tc['libs']['xz']}",
             f"-DLIBLZMA_LIBRARY_RELEASE={tc['libs']['xz']}",f"-DPython3_EXECUTABLE={sys.executable}"],env=env)
    command(["cmake","--build",native,"--parallel",a.jobs],env=env)
    junit=build/"ctest-macos.xml"
    command(["ctest","--test-dir",native,"--output-on-failure","--parallel","1","--output-junit",junit],env=env)
    ctest=test_ctest_receipt(junit)
    engine=native/"acompress"
    acceptance=json.loads((native/"rc1-acceptance.json").read_text("utf-8"))
    if acceptance["engine_sha256"]!=file_sha(engine) or not (acceptance["passed"]==acceptance["total"]==15 and not acceptance["failed"]):
        raise RuntimeError("native RC1 acceptance receipt invalid")
    rust_unit_log=build/"cargo-unit.log"
    rust_unit=log_command(["cargo","test","--locked","--target",tc["target"],"--jobs",a.jobs,"--","--test-threads=1"],rust_unit_log,cwd=DESKTOP,env=env)
    totals=re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored",rust_unit)
    rust_unit_count=sum(int(x[0]) for x in totals)
    if rust_unit_count < 26 or any(int(x[1]) for x in totals):
        raise RuntimeError("Rust unit suite missing or failing")
    integration_env={**env,"ACP_GUI_TEST_ENGINE":str(engine),"ACP_GUI_TEST_ROOT":str(build/"rust-integration")}
    rust_io_log=build/"cargo-engine-integration.log"
    rust_io=log_command(["cargo","test","--locked","--target",tc["target"],"--jobs",a.jobs,"packaged_engine_roundtrip","--","--ignored","--test-threads=1"],rust_io_log,cwd=DESKTOP,env=integration_env)
    if not re.search(r"test result: ok\. 1 passed; 0 failed; 0 ignored",rust_io):
        raise RuntimeError("real engine integration did not execute exactly one test")
    command(["cargo","build","--release","--locked","--target",tc["target"],"--jobs",a.jobs],cwd=DESKTOP,env=env)
    gui=build/"cargo"/tc["target"]/"release/ac-desktop-native"
    binary_links={"engine":ensure_arch_and_links(engine,a.arch),"gui":ensure_arch_and_links(gui,a.arch)}
    if verify()!=pin:
        raise RuntimeError("frozen sources changed during build")
    release=ROOT/"release"; release.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".desktop-macos-",dir=release) as tmp:
        work=Path(tmp); stage=work/"image"; stage.mkdir(); app=stage/"Context Archive.app"
        mac=app/"Contents/MacOS"; res=app/"Contents/Resources"; mac.mkdir(parents=True); res.mkdir()
        shutil.copy2(gui,mac/"ContextArchive"); shutil.copy2(engine,mac/"acompress")
        for bin in mac.iterdir():bin.chmod(0o755)
        shutil.copy2(ICON,res/"ContextArchive.icns")
        (res/"README.txt").write_text("Context Archive\nOpen Context Archive.app. This candidate is not notarized.\n",encoding="utf-8")
        (app/"Contents/Info.plist").write_bytes(plistlib.dumps(info_plist(a.deployment_target)))
        command(["/usr/bin/plutil","-lint",app/"Contents/Info.plist"])
        notices=package_notices(res/"third-party",tc,env)
        # Static dependencies mean no rpaths or copied SDK dylibs. Ad-hoc sign
        # nested executable first, then the whole bundle; no identity or notarization.
        command(["/usr/bin/codesign","--force","--sign","-",mac/"acompress"])
        command(["/usr/bin/codesign","--force","--sign","-",app])
        command(["/usr/bin/codesign","--verify","--deep","--strict",app])
        binary_links={"engine":ensure_arch_and_links(mac/"acompress",a.arch),"gui":ensure_arch_and_links(mac/"ContextArchive",a.arch)}
        engine_sha=file_sha(mac/"acompress"); gui_sha=file_sha(mac/"ContextArchive")
        name=f"ContextArchive-{VERSION}-macOS-{a.arch}-V9-RC1-{engine_sha[:10]}-{gui_sha[:10]}"
        output=work/name; output.mkdir(); final=release/name
        
        if final.exists():raise FileExistsError(f"refusing to overwrite existing candidate {final}")
        zip_path=output/(name+".zip")
        command(["/usr/bin/ditto","-c","-k","--sequesterRsrc","--keepParent",app,zip_path])
        relocated=work/"extracted"; relocated.mkdir()
        command(["/usr/bin/ditto","-x","-k",zip_path,relocated])
        checked=relocated/app.name
        command(["/usr/bin/codesign","--verify","--deep","--strict",checked])
        for rel in ("Contents/MacOS/acompress","Contents/MacOS/ContextArchive","Contents/Info.plist","Contents/Resources/ContextArchive.icns","Contents/Resources/README.txt"):
            if file_sha(app/rel)!=file_sha(checked/rel):raise RuntimeError("relocated bundle hash mismatch: "+rel)
        smoke=exercise_bundle(checked,work/"clean-path-test",clean_env())
        dmg=None; dmg_test=False
        if not a.zip_only:
            (stage/"Applications").symlink_to("/Applications",target_is_directory=True)
            dmg=output/(name+".dmg")
            command(["/usr/bin/hdiutil","create","-volname","Context Archive","-format","UDZO","-srcfolder",stage,dmg])
            command(["/usr/bin/hdiutil","verify",dmg])
            mount=work/"mounted"; mount.mkdir()
            command(["/usr/bin/hdiutil","attach","-readonly","-nobrowse","-mountpoint",mount,dmg])
            try:
                mounted=mount/app.name
                command(["/usr/bin/codesign","--verify","--deep","--strict",mounted])
                if file_sha(mounted/"Contents/MacOS/acompress")!=engine_sha or file_sha(mounted/"Contents/MacOS/ContextArchive")!=gui_sha:
                    raise RuntimeError("DMG's actual executable hashes differ")
                if text([mounted/"Contents/MacOS/acompress","--version"],env=clean_env())!="acompress "+VERSION:
                    raise RuntimeError("DMG executable startup failed")
                dmg_test=True
            finally:
                # Only our explicitly mounted temporary volume is detached.
                command(["/usr/bin/hdiutil","detach",mount])
        evidence=output/"evidence"; evidence.mkdir()
        shutil.copy2(junit,evidence/junit.name)
        shutil.copy2(native/"rc1-acceptance.json",evidence/"rc1-acceptance.json")
        shutil.copy2(MANIFEST,evidence/MANIFEST.name)
        shutil.copy2(rust_unit_log,evidence/rust_unit_log.name)
        shutil.copy2(rust_io_log,evidence/rust_io_log.name)
        pin["native_engine_sha256_before_adhoc_signing"]=file_sha(engine)
        pin["native_engine_sha256"]=engine_sha
        receipt={"scope":"native local candidate; not Developer ID signed or notarized; no public release",
                 "version":VERSION,"arch":a.arch,"rust_target":tc["target"],"system":tc["system"],
                 "deployment_target":a.deployment_target,"toolchain":{k:tc[k] for k in ("rust","clang","cmake","brew_versions")},
                 "source_pin":pin,"engine_sha256":engine_sha,"gui_sha256":gui_sha,
                 "system_dynamic_dependencies":binary_links,"static_library_sha256":{k:file_sha(v) for k,v in tc["libs"].items()},
                 "icon":icons,"notices":notices,"ctest":ctest,"rc1_acceptance":acceptance["passed"],
                 "rust_tests":{"unit_passed":rust_unit_count,"real_engine_integration_passed":1,"unit_log_sha256":file_sha(rust_unit_log),"io_log_sha256":file_sha(rust_io_log)},"bundle_smoke":smoke,
                 "zip_sha256":file_sha(zip_path),"dmg_sha256":file_sha(dmg) if dmg else None,
                 "dmg_mount_and_executable_validation":dmg_test,"ad_hoc_codesign_verified":True,
                 "notarized":False,"interactive_ui":False}
        emit(output/"candidate-manifest.json",receipt)
        paths=[zip_path,output/"candidate-manifest.json"]+([dmg] if dmg else [])
        (output/"SHA256SUMS.txt").write_text("\n".join(f"{file_sha(p)}  {p.name}" for p in paths)+"\n",encoding="ascii")
        output.rename(final)
    print("Verified local macOS candidate:",final,flush=True)


if __name__ == "__main__":
    main()
