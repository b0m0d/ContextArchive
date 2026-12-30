"""Cross-platform course CLI smoke; invoke: python -B engine/tests/course_smoke.py EXE."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main(binary):
    def run(*args, good=True):
        argv = [str(binary), *map(str, args)]
        out = subprocess.run(argv, capture_output=True, timeout=90)
        if (out.returncode == 0) != good:
            raise AssertionError((argv, out.returncode, out.stdout, out.stderr))
        return out

    def tree(path):
        return {p.relative_to(path).as_posix(): None if p.is_dir() else p.read_bytes()
                for p in path.rglob("*")}

    def rows(path):
        data = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
        assert data
        seq = [r["seq"] for r in data]
        assert seq == sorted(set(seq))
        return data

    with tempfile.TemporaryDirectory(prefix="ac-course-smoke-") as tmp:
        root = Path(tmp)
        source = root / "input"
        (source / "empty").mkdir(parents=True)
        (source / "sub").mkdir()
        (source / "sub" / "\u4e2d\u6587.txt").write_bytes(b"abc-0123\n" * 200)
        (source / "same.txt").write_bytes(b"abc-0123\n" * 200)
        (source / "empty.bin").touch()
        expected = tree(source)
        for strategy in ("exhaustive", "greedy", "beam", "adaptive"):
            archive = root / (strategy + ".acp")
            dest = root / (strategy + "-out")
            trace = root / (strategy + ".jsonl")
            run("research-compress", source, "--course-search", strategy, "--course-partition",
                "--course-depth", 1, "--course-trace", trace, "-o", archive)
            run("test", archive)
            run("d", archive, "-o", dest)
            assert tree(dest / source.name) == expected, (strategy, ascii(sorted(tree(dest / source.name))), ascii(sorted(expected)))
            events = rows(trace)
            dp = [r for r in events if r["stage"] == "dp"]
            search = [r for r in events if r["stage"] == "search"]
            assert any(r["selected"] and 0 <= r["prev"] < r["j"] for r in dp), strategy
            assert search
            print(strategy, archive.stat().st_size, len(dp), len(search))
        before = archive.read_bytes()
        run("research-compress", source, "--course-search", "adaptive", "-o", archive, good=False)
        assert archive.read_bytes() == before
        selected = root / "selected"
        if sys.platform == "win32":
            run("d", archive, "--select", "input/same.txt", "--select", "input/empty.bin", "-o", selected)
            assert tree(selected / source.name) == {k: expected[k] for k in ("same.txt", "empty.bin")}
        else:
            # RC1 batch selection is explicitly Windows-local-NTFS only.
            # Refuse unsupported batch publication, then prove actual single
            # entry selection for both of the members checked on Windows.
            refused = run("d", archive, "--select", "input/same.txt", "--select", "input/empty.bin", "-o", selected, good=False)
            assert b"Windows" in refused.stderr and b"NTFS" in refused.stderr, refused.stderr
            assert not selected.exists(), "unsupported batch select created destination"
            for entry in ("same.txt", "empty.bin"):
                one = root / ("selected-" + entry)
                run("d", archive, "--entry", "input/" + entry, "-o", one)
                assert tree(one / source.name) == {entry: expected[entry]}
            print("Unix: batch selection refused; both single-entry extracts verified")

        cap = root / "bounded.acp"
        cap_trace = root / "bounded.jsonl"
        run("research-compress", source, "--course-search", "exhaustive", "--course-depth", 2,
            "--course-max-expansions", 0, "--course-max-probes", 0,
            "--course-trace", cap_trace, "-o", cap)
        events = [r for r in rows(cap_trace) if r["stage"] == "search"]
        assert all(r["metrics"]["expanded"] == r["metrics"]["probes"] == 0 for r in events)
        assert any(not r["complete"] and "budget" in r["reason"].lower() for r in events), events
        run("test", cap)
        cap_out = root / "bounded-out"
        run("d", cap, "-o", cap_out)
        assert tree(cap_out / source.name) == expected

        legacy = root / "legacy.acp"
        legacy_out = root / "legacy-out"
        run("c", source, "-o", legacy)
        run("test", legacy)
        run("d", legacy, "-o", legacy_out)
        assert tree(legacy_out / source.name) == expected

        # Layout policy v2: solid and DP are independent switches.
        def layout(name, *extra):
            archive = root / (name + ".acp")
            out = root / (name + "-out")
            proc = run("research-compress", source, "--course-search", "adaptive", "--threads", "1",
                       "--json", *extra, "-o", archive)
            report = json.loads(proc.stdout)
            run("test", archive)
            run("d", archive, "-o", out)
            assert tree(out / source.name) == expected, name
            return report

        plain = layout("layout-plain")
        v2_partition = layout("layout-v2-partition", "--course-layout-policy", "v2", "--course-partition")
        assert v2_partition["solid_files"] == 0 and v2_partition["solid_groups"] == 0, v2_partition
        assert v2_partition["archive_bytes"] == plain["archive_bytes"], (v2_partition, plain)
        legacy_partition = layout("layout-legacy-partition", "--course-partition")
        assert legacy_partition["solid_files"] == 2 and legacy_partition["archive_bytes"] < plain["archive_bytes"]
        v2_solid = layout("layout-v2-solid", "--course-layout-policy", "v2", "--solid", "64K")
        assert v2_solid["solid_files"] == 2 and v2_solid["archive_bytes"] == legacy_partition["archive_bytes"]
        v2_both = layout("layout-v2-both", "--course-layout-policy", "v2", "--solid", "64K", "--course-partition")
        assert v2_both["solid_files"] == 2 and v2_both["archive_bytes"] == v2_solid["archive_bytes"]
        # v3a layout DP: two identical small files = one change-point anchor but
        # no predicted saving, so the baseline (one group) must stand.
        assert v2_both.get("layout_v2_group_runs") == 1, v2_both
        assert v2_both.get("layout_v2_group_adopted") == 0, v2_both
        assert v2_both.get("layout_v2_anchors") == 1, v2_both
        assert v2_both.get("layout_v2_verify_rejected") == 0, v2_both
        assert v2_both.get("layout_v2_predicted_saving") == 0, v2_both
        # Part 3 evidence gate: the two identical small files are an exact
        # duplicate group (dedup on); they are solid-group members, so the
        # aligned pair is not near-duplicate evidence for similar.
        v2_joint = layout("layout-v2-joint", "--course-layout-policy", "v2", "--solid", "64K",
                          "--course-partition", "--course-joint-policy", "evidence")
        assert v2_joint.get("joint_policy") == "evidence", v2_joint
        assert v2_joint.get("joint_exact_dup_groups") == 1, v2_joint
        assert v2_joint.get("joint_exact_dup_files") == 2, v2_joint
        assert v2_joint.get("joint_aligned_pairs") == 0, v2_joint
        assert v2_joint.get("joint_enable_dedup") is True, v2_joint
        assert v2_joint.get("joint_enable_similar") is False, v2_joint
        assert v2_joint.get("joint_normal_files") == 0, v2_joint
        assert v2_joint.get("joint_minhash_pairs") == 0, v2_joint
        assert v2_joint.get("joint_minhash_groups") == 0, v2_joint
        assert v2_joint.get("dedup") is True, v2_joint
        assert v2_joint["archive_bytes"] <= v2_both["archive_bytes"], (v2_joint, v2_both)
        run("research-compress", source, "--course-search", "adaptive", "--course-joint-policy", "v9",
            "-o", root / "bad-joint.acp", good=False)
        run("research-compress", source, "--course-search", "adaptive", "--course-layout-policy", "v9",
            "-o", root / "bad-layout.acp", good=False)
        # One-switch quality bundle must equal the explicit four flags.
        v2_profile = layout("layout-v2-profile", "--course-profile", "quality")
        assert v2_profile["archive_bytes"] == v2_joint["archive_bytes"], (v2_profile, v2_joint)
        assert v2_profile.get("joint_policy") == "evidence", v2_profile
        assert v2_profile.get("joint_enable_dedup") is True, v2_profile
        assert v2_profile.get("layout_v2_group_runs") == v2_joint.get("layout_v2_group_runs"), v2_profile
        assert v2_profile.get("layout_v2_region_runs") == v2_joint.get("layout_v2_region_runs"), v2_profile
        run("research-compress", source, "--course-search", "adaptive", "--course-profile", "v9",
            "-o", root / "bad-profile.acp", good=False)
        print("layout v2: explicit solid, no implicit threshold, baseline partition, roundtrip: ok")
        print("selection, no overwrite, zero-work budget and legacy roundtrip: ok")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
