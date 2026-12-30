"""Integration checks for turbo, ordered parallel output and dictionary decoding."""
import json
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

exe = Path(sys.argv[1]).resolve()
model = Path(__file__).resolve().parents[2]/"intelligence/block-public.txt"
turbo = ["--block-model", model, "--model-turbo"]


def verify(root):
    src = root/"样本"
    src.mkdir()
    rng = random.Random(7452)
    files = {"空.txt":b"", "小.bin":b"abc", "entropy.dat":rng.randbytes(150000),
             "large.txt":b"abcdefg"*150000}
    shared = rng.randbytes(2048)
    for i in range(50):
        files[f"sample-{i}.txt"] = shared + b"".join(
            f"sample row {n:04d},parameter={i:02d},columns=zzzz\n".encode() for n in range(130))
    for name, data in files.items():
        (src/name).write_bytes(data)
    arc = root/"out.acp"

    def pack(*flags):
        cmd = [exe,"research-compress",src,"-o",arc,"--force","--json",*flags]
        report = json.loads(subprocess.check_output(cmd))
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            subprocess.run([exe,"d",arc,"-o",tmp,"--threads","4"], check=True, stdout=subprocess.DEVNULL)
            restored = {p.name:p.read_bytes() for p in (Path(tmp)/src.name).iterdir()}
            if files != restored:
                raise ValueError("different contents")
        return report

    if subprocess.run([exe,"research-compress",src,"-o",arc,"--model-turbo"],capture_output=True).returncode == 0:
        raise ValueError("missing model accepted")
    for flags in [[], ["--chunker","cdc","-C","16K"], ["--dedup"],
                  ["--solid","16K","--solid-group-size","32K"], ["--auto-dict","4K"]]:
        a = pack(*turbo,*flags)
        b = pack(*turbo,*flags,"--threads","4")
        for k in ("archive_bytes","chunks","files","graphs","model_blocks","model_fallbacks"):
            if a[k] != b[k]:
                raise ValueError((flags,k))
        if not a["model_blocks"] or not a["model_fallbacks"]:
            raise ValueError("turbo or baseline guard untested")
        if "--auto-dict" in flags and not a["dictionary_bytes"]:
            raise ValueError("dictionary was not selected")
        print(flags, a["model_blocks"],a["model_fallbacks"],a["dictionary_bytes"])
    second = model.with_name("block-extended.txt")
    for invalid in [["--second-model", second], [*turbo, "--second-model",second]]:
        if subprocess.run([exe,"research-compress",src,"-o",arc,"--force",*invalid], capture_output=True).returncode == 0:
            raise ValueError("invalid second model combination accepted")
    dual = ["--block-model",model,"--second-model",second]
    a = pack(*dual)
    b = pack(*dual,"--threads","4")
    if a["graphs"] != b["graphs"] or a["archive_bytes"] != b["archive_bytes"]:
        raise ValueError("dual model ordering")
    pack("--graph","zstd.v1(level=5)")
    data = bytearray(arc.read_bytes())
    offset = struct.unpack_from("<Q",data,80)[0]
    data[offset] ^= 1
    arc.write_bytes(data)
    if subprocess.run([exe,"test",arc],capture_output=True).returncode == 0:
        raise ValueError("damaged archive accepted")
    print("turbo integration passed")


with tempfile.TemporaryDirectory(dir=exe.parent) as tmp:
    verify(Path(tmp))
