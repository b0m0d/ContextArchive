"""Check pruning, model selection, exact global DP, MST and long-distance LSH."""
import itertools
import json
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

exe = Path(sys.argv[1]).resolve()
model = Path(__file__).resolve().parents[2]/"intelligence/block-public.txt"


def run(folder):
    archive = folder/"out.acp"
    def pack(inputs, *flags):
        rep = json.loads(subprocess.check_output(
            [exe, "research-compress", *inputs, "-o", archive, "--force", "--json", *flags]))
        with tempfile.TemporaryDirectory(dir=folder) as target:
            subprocess.run([exe, "d", archive, "-o", target], check=True, stdout=subprocess.DEVNULL)
            for src in inputs:
                if (Path(target)/src.name).read_bytes() != src.read_bytes():
                    raise ValueError("restore mismatch")
        return rep

    rng = random.Random(351)
    f = folder/"random.bin"
    f.write_bytes(rng.randbytes(32768))
    fixed = pack([f], "--beam", "2")
    adaptive = pack([f], "--adaptive-search")
    assert adaptive["pruned"] and adaptive["search_layers"] < fixed["search_layers"]
    print("beam layers", fixed["search_layers"], adaptive["search_layers"], flush=True)
    pack([f], "--block-model", model, "--model-memory", "65", "--model-speed", "10")
    # Cost oracle uses raw ACP data and chunk-table sizes, independent of the DP code.
    def cost():
        buf = archive.read_bytes()
        chunk_size, _, data_size = struct.unpack_from("<QQQ", buf, 72)
        return chunk_size-4+data_size
    inputs = [folder/f"{i}.bin" for i in range(6)]
    pattern = bytes(rng.randrange(65,91) for _ in range(2048))
    for i, path in enumerate(inputs):
        path.write_bytes([bytes(2048), pattern, pattern, pattern,
                          b"abcdefgh"*256, b"abcdefgh"*256][i])
    prices = {}
    for i in range(6):
        for j in range(i+1, min(i+3, 6)+1):
            f.write_bytes(b"".join(p.read_bytes() for p in inputs[i:j]))
            pack([f])
            prices[i,j] = cost()
    totals = []
    for cuts in itertools.product((False, True), repeat=5):
        ends = [0]+[i for i,b in enumerate(cuts,1) if b]+[6]
        parts = list(zip(ends, ends[1:]))
        if all(span in prices for span in parts):
            totals.append(sum(prices[span] for span in parts))
    solid = ["--solid","2K","--solid-group-size","6K"]
    pack(inputs,*solid)
    greedy = cost()
    dp = pack(inputs,*solid,"--solid-dp")
    print("solid", greedy, cost(), min(totals), dp["solid_spans"], flush=True)
    assert dp["solid_spans"] == len(prices) and cost() == min(totals) < greedy
    tree = pack(inputs,*solid,"--solid-dp","--mst","--dedup","--threads","2")
    assert tree["mst_edges"] == 5 and tree["solid_spans"] == 6
    # More than 32K literals force eviction. The reference is well outside
    # the recent 8-block fallback but within the live LSH index.
    count = 33000 if "--stress" in sys.argv else 1200
    raw = rng.randbytes(4096*count)
    ref = raw[512*4096:513*4096]
    f.write_bytes(raw+ref[:400]+b"inserted"+ref[408:]+raw[:4096])
    result = pack([f], "-m","store","--similar","-C","4K")
    print("LSH", {k: result[k] for k in ("chunks","delta_chunks","index_peak","lsh_candidates")})
    assert result["index_peak"] == min(32768, count)
    assert result["delta_chunks"] == (1 if count > 32768 else 2)
    assert result["lsh_candidates"] < count*12


with tempfile.TemporaryDirectory(dir=exe.parent) as temp:
    run(Path(temp))
