"""Content-addressed RC1 runtime-source gate for native desktop packaging.

The canonical hash normalizes CRLF to LF only, so ordinary Git checkout settings
cannot cause false failures on Windows/macOS/Linux. Raw hashes remain recorded
for comparison with the historical Windows RC1 freeze. No source is modified.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "desktop-native/assets/engine-rc1-source.json"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify(root: Path = ROOT, manifest: Path = MANIFEST) -> dict:
    root = root.resolve(strict=True)
    pin = json.loads(manifest.read_text("utf-8"))
    if pin["schema"] != 1:
        raise ValueError("unknown engine pin schema")
    expected = pin["files"]
    actual = {"VERSION", "CMakeLists.txt"}
    for sub in ("src", "include", "cli"):
        actual.update(p.relative_to(root).as_posix() for p in (root / "engine" / sub).rglob("*") if p.is_file())
    if actual != set(expected) or len(expected) != 145:
        raise RuntimeError(f"engine source inventory mismatch: missing={sorted(set(expected)-actual)} extra={sorted(actual-set(expected))}")
    changed = []
    exact = 0
    for rel in sorted(actual):
        p = root / rel
        if p.is_symlink() or not p.resolve().is_relative_to(root):
            raise ValueError(f"unexpected source link: {rel}")
        data = p.read_bytes()
        if sha256(data.replace(b"\r\n", b"\n")) != expected[rel]["canonical_lf_sha256"]:
            changed.append(rel)
        exact += sha256(data) == expected[rel]["windows_raw_sha256"]
    if changed:
        raise RuntimeError(f"frozen engine changed: {', '.join(changed)}")
    return {
        "manifest_sha256": sha256(manifest.read_bytes().replace(b"\r\n", b"\n")),
        "canonical_lf_matches": len(expected),
        "exact_windows_byte_matches": exact,
        "historical_windows_engine_sha256": pin["prior_windows_engine_sha256"],
        "native_engine_sha256": None,
        "scope": pin["scope"],
    }


if __name__ == "__main__":
    print(json.dumps(verify(), indent=2, ensure_ascii=False))
