#!/usr/bin/env python3
"""Build/release on native Linux only. No downloads, publishing, or installed-file changes."""
from __future__ import annotations
import argparse, hashlib, json, os, platform, re, shutil, stat, struct, subprocess, sys, tarfile, tempfile, tomllib, zipfile
from pathlib import Path
from verify_engine_sources import verify

ROOT = Path(__file__).resolve().parents[2]
DESKTOP = ROOT / "desktop-native"
ARCHES = {"x86_64": (62, "amd64", "x86_64-unknown-linux-gnu"), "aarch64": (183, "arm64", "aarch64-unknown-linux-gnu")}


def checked(cmd, *, cwd=None, env=None, timeout=180):
    return subprocess.run([str(x) for x in cmd], cwd=cwd, env=env, timeout=timeout, check=True, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout


def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def write_json(p, content):
    p.write_text(json.dumps(content, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def verify_elf(p, machine):
    with p.open("rb") as f:
        h = f.read(64)
    if len(h) != 64 or h[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", h, 18)[0] != machine or struct.unpack_from("<H", h, 16)[0] not in (2, 3):
        raise ValueError(f"not the expected little-endian ELF64 executable: {p}")
    if not os.access(p, os.X_OK):
        raise ValueError(f"not executable: {p}")


def runtime_receipt(p):
    # Inputs are executables built locally from this checkout. Do not use ldd on untrusted binaries.
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
    text = checked(["ldd", p], env=env)
    if "not found" in text:
        raise RuntimeError(f"unresolved shared library: {p.name}\n{text}")
    return text.splitlines()


def sha_tree(root):
    return {f.relative_to(root).as_posix(): digest(f) for f in sorted(root.rglob("*")) if f.is_file()}


def exercise(engine, base, version):
    env = {"PATH": "/usr/bin:/bin", "HOME": str(base), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
    actual = checked([engine, "--version"], env=env, cwd=base).strip()
    if version not in actual:
        raise RuntimeError(f"unexpected CLI version {actual!r}")
    source = base / "samples"
    source.mkdir()
    for name, data in {"中文.csv": b"id,value\n1,123\n2,124\n" * 137, "empty": b"", "raw.bin": bytes(range(256)) * 8}.items():
        (source / name).write_bytes(data)
    expected = sha_tree(source)
    rows = []
    for label, extra in [("fast", ["--mode", "fast"]), ("balanced", ["--mode", "balanced"]), ("extreme", ["--mode", "extreme"]), ("tolerant", ["--decode-tolerance-bp", "100"]), ("store", ["-m", "store"])]:
        archive = base / (label + ".acp")
        dest = base / (label + "-restored")
        checked([engine, "compress", source, "-o", archive, "--routes", "unified", "--mature-backend", "--archive-budget", "auto", "--threads", "2", *extra], env=env, cwd=base)
        info = json.loads(checked([engine, "info", archive, "--json"], env=env, cwd=base))
        checked([engine, "test", archive], env=env, cwd=base)
        checked([engine, "decompress", archive, "-o", dest, "--threads", "2"], env=env, cwd=base)
        # Archive root name may be retained; compare exact relative names below it.
        rebuilt = sha_tree(dest / source.name) if (dest / source.name).is_dir() else sha_tree(dest)
        if info["version"] != 9 or info["files"] != len(expected) or rebuilt != expected:
            raise RuntimeError(f"V9 roundtrip mismatch: {label}")
        rows.append({"mode": label, "archive_bytes": archive.stat().st_size, "archive_sha256": digest(archive), "archive_version": 9, "file_sha256_equal": True})
    return {"cli_version": actual, "rows": rows, "clean_PATH": True}


def notices(dst, rust_target):
    out = dst / "third-party"; out.mkdir()
    lock = DESKTOP / "Cargo.lock"
    shutil.copy2(lock, out / "Cargo.lock")
    tree = checked(["cargo", "tree", "--offline", "--locked", "--target", rust_target, "--edges", "normal", "--prefix", "none", "--format", "{p}"], cwd=DESKTOP)
    active = {name + "-" + ver for name, ver in re.findall(r"^(\S+) v(\S+)", tree, re.MULTILINE) if name != "ac-desktop-native"}
    if not active:
        raise RuntimeError("empty Rust target dependency graph")
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    registries = list((cargo_home / "registry" / "src").glob("*"))
    index = []
    with zipfile.ZipFile(out / "rust-upstream-notices.zip", "x", compression=zipfile.ZIP_DEFLATED, strict_timestamps=False) as z:
        for pkg in tomllib.loads(lock.read_text("utf-8"))["package"]:
            name = f"{pkg['name']}-{pkg['version']}"
            if name not in active:
                continue
            p = next((r / name for r in registries if (r / name / "Cargo.toml").is_file()), None)
            if not p:
                raise RuntimeError(f"missing cached license metadata for {name}")
            meta = tomllib.loads((p / "Cargo.toml").read_text("utf-8"))["package"]
            candidates = [f for f in p.iterdir() if f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT"))]
            if meta.get("license-file"):
                candidates.append(p / meta["license-file"])
            names = []
            for f in sorted(set(x for q in candidates for x in ([q] if q.is_file() else q.rglob("*")) if x.is_file())):
                if not f.resolve().is_relative_to(p.resolve()) or f.stat().st_size > 3_000_000:
                    continue
                entry = name + "/" + f.relative_to(p).as_posix()
                z.write(f, entry); names.append(entry)
            if not meta.get("license") and not names:
                raise RuntimeError(f"unidentified license for {name}")
            index.append({"crate": name, "license": meta.get("license"), "notice_files": names, "registry_checksum": pkg.get("checksum")})
    if {i["crate"] for i in index} != active:
        raise RuntimeError("Rust target dependency inventory incomplete")
    write_json(out / "rust-locked-inventory.json", index)
    # Optional system library notices are supplied by the system package manager, not bundled libs.
    shutil.copy2(ROOT / "third-party" / "Zstandard-LICENSE.txt", out / "Zstandard-LICENSE.txt")
    return {"active_crates": len(active), "with_notice_files": sum(bool(x["notice_files"]) for x in index)}


def make_deb(portable, work, dest, version, deb_arch, runtime):
    """Build a deb using system-maintained shared library deps, never bundle glibc."""
    if not shutil.which("dpkg-deb") or not shutil.which("dpkg-shlibdeps"):
        raise RuntimeError("--deb requires dpkg-dev and dpkg-deb on a native Debian-family system")
    root = work / "deb-root"; root.mkdir()
    app = root / "usr/lib/context-archive"; app.parent.mkdir(parents=True)
    shutil.copytree(portable, app)
    b = root / "usr/bin"; b.mkdir(parents=True)
    (b / "context-archive").symlink_to("../lib/context-archive/ContextArchive")
    (b / "acompress").symlink_to("../lib/context-archive/acompress")
    desk = root / "usr/share/applications"; desk.mkdir(parents=True)
    shutil.copy2(portable / "context-archive.desktop", desk)
    mime = root / "usr/share/mime/packages"; mime.mkdir(parents=True)
    shutil.copy2(portable / "context-archive.xml", mime)
    iconbase = root / "usr/share/icons/hicolor"
    for png in (DESKTOP / "assets/icon/png").glob("*.png"):
        if png.stem in {"16", "24", "32", "48", "64", "96", "128", "256", "512"}:
            p = iconbase / f"{png.stem}x{png.stem}" / "apps"; p.mkdir(parents=True)
            shutil.copy2(png, p / "context-archive.png")
    scalable = iconbase / "scalable/apps"; scalable.mkdir(parents=True)
    shutil.copy2(portable / "context-archive.svg", scalable)
    # shlibdeps reads system package symbol records; fail closed on unresolved metadata.
    debian = work / "debian"; debian.mkdir()
    (debian / "control").write_text("Source: context-archive\nSection: utils\nPriority: optional\nMaintainer: Context Archive project\n\nPackage: context-archive\nArchitecture: any\nDescription: Context Archive desktop\n", encoding="ascii")
    deps_line = checked(["dpkg-shlibdeps", "-O", "-e" + str(app / "acompress"), "-e" + str(app / "ContextArchive")], cwd=work).strip()
    matches = re.findall(r"^shlibs:Depends=(.+)$", deps_line, re.MULTILINE)
    if len(matches) != 1:
        raise RuntimeError("no system dependency metadata for Debian package")
    # Some desktop integration libraries are opened at runtime instead of linked.
    deps = matches[0] + ", xdg-utils, libx11-6, libxkbcommon0, libwayland-client0, libegl1, libfontconfig1, libgtk-3-0t64 | libgtk-3-0, shared-mime-info, desktop-file-utils"
    ctl = root / "DEBIAN"; ctl.mkdir()
    (ctl / "control").write_text(f"Package: context-archive\nVersion: {version}~v9rc1\nSection: utils\nPriority: optional\nArchitecture: {deb_arch}\nMaintainer: Context Archive project\nDepends: {deps}\nDescription: Native desktop for Context Archive V9 lossless archives\n Provides a Slint GUI and colocated compression engine.\n", encoding="utf-8")
    checked(["dpkg-deb", "--root-owner-group", "--build", root, dest], timeout=240)
    unpack = work / "deb-extracted"; unpack.mkdir()
    checked(["dpkg-deb", "-x", dest, unpack]); restored = unpack / "usr/lib/context-archive"
    if sha_tree(restored) != sha_tree(portable):
        raise RuntimeError("deb payload mismatch")
    return {"dependencies": deps, "extracted_payload_sha256_equal": True, "control": checked(["dpkg-deb", "-f", dest])}


def package(args):
    source_pin = verify()
    machine, deb_arch, rust_target = ARCHES[platform.machine()]
    version = (ROOT / "VERSION").read_text("ascii").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("invalid version")
    cli, gui = args.engine.resolve(strict=True), args.gui.resolve(strict=True)
    for p in (cli, gui):
        if not p.is_relative_to(ROOT):
            raise ValueError("choose local repository build artifacts")
        verify_elf(p, machine)
    name = f"ContextArchive-{version}-Linux-{platform.machine()}-V9-RC1-{digest(cli)[:10]}-{digest(gui)[:10]}"
    root = args.output.resolve()
    if not root.is_relative_to(ROOT):
        raise ValueError("output must be inside checkout")
    root.mkdir(parents=True, exist_ok=True)
    dest = root / name
    if dest.exists():
        raise FileExistsError(dest)
    with tempfile.TemporaryDirectory(prefix=".linux-stage-", dir=root) as t:
        work = Path(t); stage = work / name; stage.mkdir(); portable = stage / name; portable.mkdir()
        shutil.copy2(cli, portable / "acompress"); shutil.copy2(gui, portable / "ContextArchive")
        shutil.copy2(DESKTOP / "assets/icon/AdaptiveCompress.svg", portable / "context-archive.svg")
        shutil.copy2(DESKTOP / "assets/icon/png/256.png", portable / "context-archive.png")
        shutil.copy2(DESKTOP / "packaging/linux/context-archive.desktop", portable)
        shutil.copy2(DESKTOP / "packaging/linux/context-archive.xml", portable)
        (portable / "README.txt").write_text("Context Archive\nLaunch ContextArchive beside acompress. Windows, macOS and Linux archives share the ACP format.\n", encoding="utf-8")
        deps = {p: runtime_receipt(portable / p) for p in ("acompress", "ContextArchive")}
        write_json(portable / "RUNTIME-LDD.json", deps)
        licensing = notices(portable, rust_target)
        write_json(portable / "MANIFEST.json", {"candidate": name, "files": sha_tree(portable), "build_host": platform.platform()})
        tar = stage / (name + ".tar.gz")
        with tarfile.open(tar, "x:gz") as tf:
            tf.add(portable, arcname=name)
        # Independently unpack only our newly staged archive and validate names/contents.
        unpack = work / "unpacked"; unpack.mkdir()
        with tarfile.open(tar, "r:gz") as tf:
            tf.extractall(unpack, filter="data")
        extracted = unpack / name
        if sha_tree(extracted) != sha_tree(portable):
            raise RuntimeError("tar payload mismatch")
        verify_elf(extracted / "acompress", machine); verify_elf(extracted / "ContextArchive", machine)
        scratch = work / "exercise"; scratch.mkdir()
        receipt = {"name": name, "arch": platform.machine(), "scope": "local Linux candidate; not published", "engine_sha256": digest(cli), "gui_sha256": digest(gui), "tar_sha256": digest(tar), "runtime_ldd": deps, "licenses": licensing, "cli_acceptance": exercise(extracted / "acompress", scratch, version), "gui_launch": "not exercised", "deb": None}
        probe_env = {"PATH": "/usr/bin:/bin", "HOME": str(scratch), "LANG": "C.UTF-8", "XDG_CONFIG_HOME": str(scratch / "config"), "XDG_STATE_HOME": str(scratch / "state")}
        probe = json.loads(checked([extracted / "ContextArchive", "--check-engine"], env=probe_env, cwd=scratch))
        if Path(probe["path"]).resolve() != (extracted / "acompress").resolve() or version not in probe["version"]:
            raise RuntimeError("desktop did not discover its colocated Linux engine")
        source_pin["native_engine_sha256"] = digest(cli)
        receipt["source_pin"] = source_pin
        receipt["desktop_engine_discovery"] = {"colocated": True, "version": probe["version"], "clean_PATH": True}
        # A native display startup receipt is optional but must never be inferred from a successful build.
        if args.gui_smoke:
            env = {**os.environ, "HOME": str(scratch), "XDG_CONFIG_HOME": str(scratch / "config"), "XDG_DATA_HOME": str(scratch / "data"), "XDG_STATE_HOME": str(scratch / "state")}
            if not (env.get("DISPLAY") or env.get("WAYLAND_DISPLAY")):
                raise RuntimeError("--gui-smoke requires a native display (or xvfb-run)")
            proc = subprocess.Popen([str(extracted / "ContextArchive")], cwd=scratch, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                proc.communicate(timeout=4)
                raise RuntimeError(f"desktop exited during launch smoke: {proc.returncode}")
            except subprocess.TimeoutExpired:
                proc.terminate(); proc.communicate(timeout=10)
                receipt["gui_launch"] = "survived four-second startup; no interactive GUI claim"
            finally:
                if proc.poll() is None:
                    proc.kill(); proc.communicate()
        if args.deb:
            deb = stage / f"context-archive_{version}~v9rc1_{deb_arch}.deb"
            receipt["deb"] = {**make_deb(portable, work, deb, version, deb_arch, deps), "sha256": digest(deb)}
        write_json(stage / "acceptance.json", receipt)
        sums = [f"{digest(p)}  {p.name}" for p in sorted(stage.iterdir()) if p.is_file()]
        (stage / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", "ascii")
        stage.rename(dest)
    print(dest)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--engine", type=Path, required=True); p.add_argument("--gui", type=Path, required=True)
    p.add_argument("--output", type=Path, default=ROOT / "release"); p.add_argument("--deb", action="store_true"); p.add_argument("--gui-smoke", action="store_true")
    args = p.parse_args()
    if sys.platform != "linux" or platform.machine() not in ARCHES:
        p.error("requires native x86_64 or aarch64 Linux")
    package(args)

if __name__ == "__main__":
    main()

