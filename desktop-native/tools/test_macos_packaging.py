"""Host-independent packaging contract tests, not native Mac execution."""
import json
from pathlib import Path
import plistlib
import subprocess
import sys
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import package_macos as mac
import verify_engine_sources as freeze


class MacPackagingContract(unittest.TestCase):
    def test_actual_frozen_source_and_icon(self):
        receipt = freeze.verify()
        self.assertEqual(receipt["canonical_lf_matches"], 145)
        self.assertIsNone(receipt["native_engine_sha256"])
        self.assertEqual(len(mac.icon_check(mac.ICON)["slots"]), 11)

    def test_lf_checkout_and_source_drift(self):
        read = Path.read_bytes
        def lf_bytes(p):
            b = read(p)
            return b.replace(b"\r\n", b"\n") if p.is_relative_to(freeze.ROOT) else b
        with patch.object(Path, "read_bytes", lf_bytes):
            self.assertEqual(freeze.verify()["canonical_lf_matches"], 145)
        def changed(p):
            b = read(p)
            return b + b"999" if p == freeze.ROOT / "VERSION" else b
        with patch.object(Path, "read_bytes", changed):
            with self.assertRaisesRegex(RuntimeError, "frozen engine changed"):
                freeze.verify()

    def test_plist_roundtrip_no_unsupported_finder_handoff(self):
        plist = plistlib.loads(plistlib.dumps(mac.info_plist("15.0")))
        self.assertEqual(plist["CFBundleName"], "Context Archive")
        self.assertEqual(plist["CFBundleDisplayName"], "Context Archive")
        self.assertEqual(plist["CFBundleIdentifier"], "local.contextarchive.desktop")
        self.assertEqual(plist["CFBundleExecutable"], "ContextArchive")
        self.assertEqual(plist["CFBundleIconFile"], "ContextArchive.icns")
        self.assertEqual(plist["LSMinimumSystemVersion"], "15.0")
        self.assertNotIn("CFBundleDocumentTypes", plist)

    def test_plan_both_architectures_no_build(self):
        for arch, target in mac.ARCH_TARGET.items():
            with self.subTest(arch=arch):
                out = subprocess.check_output([sys.executable,"-B",mac.__file__,"--plan","--arch",arch],cwd=mac.ROOT)
                report = json.loads(out)
                self.assertIn("no native build executed", report["status"])
                self.assertEqual(report["rust_target"], target)
                self.assertEqual(report["engine_relative_to_gui"], "acompress")
                self.assertIn("ContextArchive.dmg", report["outputs"])

    def test_nonmac_build_guard(self):
        with patch.object(mac.sys, "platform", "linux"):
            with self.assertRaisesRegex(RuntimeError, "native macOS host required"):
                mac.toolchain("arm64", "15.0")

    def test_macho_arch_and_loadpath_gate(self):
        fake = Path("executable")
        good = "executable:\n /usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1.0.0)"
        with patch.object(mac,"text",side_effect=["arm64", good]):
            self.assertEqual(mac.ensure_arch_and_links(fake,"arm64"),["/usr/lib/libSystem.B.dylib"])
        with patch.object(mac,"text",return_value="arm64 x86_64"):
            with self.assertRaisesRegex(RuntimeError, "non-native/fat binary"):
                mac.ensure_arch_and_links(fake,"arm64")
        bad = "executable:\n /opt/homebrew/opt/xz/lib/liblzma.5.dylib (compatibility version 1.0.0)"
        with patch.object(mac,"text",side_effect=["arm64",bad]):
            with self.assertRaisesRegex(RuntimeError, "non-system dynamic dependency"):
                mac.ensure_arch_and_links(fake,"arm64")

    def test_ctest_no_hidden_missing_or_skipped_acceptance(self):
        names = ["ac_free_large_guard_cli","ac_v9_rc1_acceptance","cli_constraints","ac_course_http_smoke"]
        names += [f"synthetic-{i}" for i in range(43)]
        root = ET.Element("testsuite")
        for name in names:
            ET.SubElement(root,"testcase",name=name,status="run")
        tree=ET.ElementTree(root)
        with patch.object(mac.ET,"parse",return_value=tree),patch.object(mac,"file_sha",return_value="fixture"):
            self.assertEqual(mac.test_ctest_receipt(Path("not-a-real-log"))["passed"],47)
            ET.SubElement(root[0], "skipped")
            with self.assertRaisesRegex(RuntimeError,"full RC1 CTest gate failed"):
                mac.test_ctest_receipt(Path("not-a-real-log"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
