"""Self-contained checks for the opt-in JPEG scan and APNG sequence graphs."""
import base64
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib
from free_search_contract import traces,is_free,check_free,op_measured,graph_texts
from dynamic_graph_smoke import dags


exe = Path(sys.argv[1]).resolve()


def run(*args, check=True):
    result = subprocess.run(
        [str(exe), *map(str, args)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=180,
    )
    if check and result.returncode:
        raise RuntimeError((result.returncode, result.stderr[-500:], result.stdout[-300:]))
    return result


def png_chunk(kind, data):
    return (
        struct.pack(">I", len(data)) + kind + data
        + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    )


def make_apng(path, frames=120, width=40, height=40):
    width, height = width, height
    header = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    result = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", header)
    result += png_chunk(b"acTL", struct.pack(">II", frames, 0))
    sequence = 0
    for index in range(frames):
        rows = []
        bar_y = (index * 7) % height
        for y in range(height):
            row = bytearray(1 + width * 4)
            if abs(y - bar_y) < 3:
                for x in range(width):
                    row[1 + x * 4] = 255
                    row[1 + x * 4 + 3] = 255
            rows.append(bytes(row))
        compressed = zlib.compress(b"".join(rows), 9)
        control = struct.pack(">IIIIIHHBB", sequence, width, height, 0, 0, 1, 10, 0, 0)
        result += png_chunk(b"fcTL", control)
        sequence += 1
        if index == 0:
            result += png_chunk(b"IDAT", compressed)
        else:
            result += png_chunk(b"fdAT", struct.pack(">I", sequence) + compressed)
            sequence += 1
    result += png_chunk(b"IEND", b"")
    path.write_bytes(result)
    return result


def make_static_png(path):
    header = struct.pack(">IIBBBBB", 8, 8, 8, 2, 0, 0, 0)
    rows = b"".join(b"\0" + bytes((x * 31 + y * 17) & 255 for x in range(24)) for y in range(8))
    data = png_chunk(b"IHDR", header)
    data += png_chunk(b"IDAT", zlib.compress(rows, 9))
    data += png_chunk(b"IEND", b"")
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + data)


def make_jpeg(path, metadata=False, scan=24000):
    data = bytearray(b"\xff\xd8")

    def segment(marker, payload):
        data.extend(bytes([0xFF, marker]) + struct.pack(">H", len(payload) + 2) + payload)

    segment(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0")
    if metadata:
        segment(
            0xED,
            b"Photoshop 3.0\0" + b"8BIM\x04\x04\0\0\0\0\0\0\0\0"
            + bytes((i * 7 + i // 97) % 251 for i in range(8192)),
        )
    segment(0xDB, bytes([0]) + bytes([16] * 64))
    segment(0xC0, bytes([8, 0, 32, 0, 32, 1, 1, 0x11, 0]))
    segment(0xC4, bytes([0]) + bytes(range(16)) * 16)
    segment(0xDA, bytes([1, 1, 0, 0, 63, 0]))
    entropy = bytes((i * 73 + 19) % 253 for i in range(scan))
    data.extend(entropy[:100] + b"\xff\x00" + entropy[100:200] + b"\xff\xd0" + entropy[200:])
    data.extend(b"\xff\xd9")
    path.write_bytes(data)
    return bytes(data)


def graph_text(info):
    result = []
    for graph in info["graphs"]:
        chain = graph["chain"]
        if chain.startswith("dag.v1[spec="):
            chain = base64.b64decode(chain.split("spec=", 1)[1].rstrip("]")).decode()
        result.append(chain)
    return "\n".join(result)


def compress_and_restore(source, archive, restore):
    output = run(
        "c", source, "--mature-backend", "--archive-budget", "auto",
        "--threads", "1", "--json", "--route-trace",archive.with_suffix(".jsonl"), "-o", archive,
    ).stdout
    report = json.loads(output)
    restore.mkdir()
    run("d", archive, "-o", restore)
    assert (restore / source.name).read_bytes() == source.read_bytes()
    return report


def explicit_roundtrip(source, root, graph, name):
    archive = root / (name + ".acp")
    run("c", source, "--graph", graph, "--threads", "1", "-o", archive)
    restore = root / (name + "-restore")
    restore.mkdir()
    run("d", archive, "-o", restore)
    assert (restore / source.name).read_bytes() == source.read_bytes()
    return archive


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)

    # An actual APNG: both the syntactic stream and the deflate bytes are
    # coded independently; the non-APNG PNG path remains available.
    apng = root / "animated.png"
    raw_apng = make_apng(apng)
    archive = root / "apng.acp"
    report = compress_and_restore(apng, archive, root / "restore-apng")
    costs = report["component_costs"]
    t=traces(archive.with_suffix(".jsonl"))
    if is_free(t):
        selected=check_free(t,report,"APNG",graph_texts(json.loads(run("info",archive,"--json").stdout)),aggregate=False)
        assert any("apngseq1" in c for c in selected),selected
        assert archive.stat().st_size<=1309,("APNG historical size",archive.stat().st_size)
    else: assert costs["apngseq1_probe"][1] == 1 and costs["apngseq1"][2] == 1, costs
    assert "apngseq1" in graph_text(json.loads(run("info", archive, "--json").stdout))
    explicit_roundtrip(
        apng, root,
        "in:apngseq1:a0+a1|a0:store.v1:b0|a1:store.v1:b1|b0+b1:join:out",
        "apng-explicit",
    )

    static = root / "static.png"
    make_static_png(static)
    report = compress_and_restore(static, root / "static.acp", root / "restore-static")
    t=traces((root/"static.acp").with_suffix(".jsonl"))
    if is_free(t): assert all("apngseq1" not in c for c in check_free(t,report,"static",graph_texts(json.loads(run("info",root/"static.acp","--json").stdout)),aggregate=False))
    else: assert report["component_costs"].get("apngseq1", [0, 0, 0])[2] == 0, report["component_costs"]

    # A metadata-heavy JPEG selects scan/syntax separation; a plain one keeps
    # the direct CM incumbent because the transform is not free.
    meta = root / "metadata.jpg"
    make_jpeg(meta, metadata=True, scan=12000)
    archive = root / "meta.acp"
    report = compress_and_restore(meta, archive, root / "restore-meta")
    costs = report["component_costs"]
    t=traces(archive.with_suffix(".jsonl"))
    if is_free(t):
        selected=check_free(t,report,"JPEG metadata",graph_texts(json.loads(run("info",archive,"--json").stdout)),aggregate=False)
        assert any("jpegscan1" in c for c in selected) or op_measured(t,"jpegscan1"),selected
    else:
        assert costs["jpegscan1_probe"][1] == 1 and costs["jpegscan1"][2] == 1, costs
        assert "jpegscan1" in graph_text(json.loads(run("info", archive, "--json").stdout))
    explicit_roundtrip(
        meta, root,
        "in:jpegscan1:a0+a1|a0:store.v1:b0|a1:store.v1:b1|b0+b1:join:out",
        "jpeg-explicit",
    )
    plain = root / "photo.jpg"
    raw_plain = make_jpeg(plain, metadata=False)
    report = compress_and_restore(plain, root / "plain.acp", root / "restore-plain")
    t=traces((root/"plain.acp").with_suffix(".jsonl"))
    if is_free(t):
        check_free(t,report,"JPEG plain",graph_texts(json.loads(run("info",root/"plain.acp","--json").stdout)),aggregate=False)
        assert op_measured(t,"jpegscan1"),"plain JPEG split not measured"
    else: assert report["component_costs"]["jpegscan1_probe"][1] == 1, report["component_costs"]

    # Signature alone is insufficient: sealed/truncated candidates fall back
    # to ordinary coding and still restore every byte.
    broken = root / "broken.jpg"
    broken.write_bytes(raw_plain[:-12])
    report = compress_and_restore(broken, root / "broken.acp", root / "restore-broken")
    t=traces((root/"broken.acp").with_suffix(".jsonl"))
    if is_free(t): assert all("jpegscan1" not in c for c in check_free(t,report,"JPEG broken",graph_texts(json.loads(run("info",root/"broken.acp","--json").stdout)),aggregate=False))
    else: assert report["component_costs"].get("jpegscan1", [0, 0, 0])[2] == 0
    graph = "in:jpegscan1:a0+a1|a0:store.v1:b0|a1:store.v1:b1|b0+b1:join:out"
    refused = run("c", broken, "--graph", graph, "--threads", "1", "-o", root / "must-fail.acp", check=False)
    assert refused.returncode and not (root / "must-fail.acp").exists()

    corrupt_apng = root / "corrupt.png"
    damaged = bytearray(raw_apng)
    damaged[-25] ^= 1
    corrupt_apng.write_bytes(damaged)
    report = compress_and_restore(corrupt_apng, root / "corrupt.acp", root / "restore-corrupt")
    t=traces((root/"corrupt.acp").with_suffix(".jsonl"))
    if is_free(t): assert all("apngseq1" not in c for c in check_free(t,report,"APNG corrupt",graph_texts(json.loads(run("info",root/"corrupt.acp","--json").stdout)),aggregate=False))
    else: assert report["component_costs"].get("apngseq1", [0, 0, 0])[2] == 0

print("PASS APNG/JPEG auto selection, explicit graphs, malformed fallback, byte-exact restore")
