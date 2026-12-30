"""Complete-frame deflate search and bounded v2 compatibility through ACP CLI.

Synthetic ZIPs represent compressed structured members and literal media, not
a prescribed file suffix. Raw source bytes (including exact DEFLATE bitstream)
must be restored. A valid whole challenge—not a globally optimal answer—is
the acceptance target; automatic mode may reject a losing transform.
"""
import hashlib
import io
import json
import pathlib
import random
import struct
import subprocess
import sys
import tempfile
import zipfile


def zip_fixture(count, media=0, random_xml=False):
    out = io.BytesIO()
    rng = random.Random(8492)
    with zipfile.ZipFile(out, "w") as z:
        z.comment = b"preserve exact ZIP header and comment"
        for i in range(count):
            if random_xml:
                body = rng.randbytes(1000)
            else:
                body = b"<doc>" + b"".join(
                    b'<record id="%06d" key="%04d"><value>%s</value></record>' %
                    (j, (i * 29 + j * 31) % 9997, b"shared structure value " * 3)
                    for j in range(36 + (i % 12))
                ) + b"</doc>"
            z.writestr(f"items/{i:06}.xml", body, compress_type=zipfile.ZIP_DEFLATED)
        if media:
            z.writestr("literal/media.bin", rng.randbytes(media), compress_type=zipfile.ZIP_STORED)
    return out.getvalue()


def main():
    exe = pathlib.Path(sys.argv[1]).resolve()
    def call(tool, *args, timeout=90):
        return subprocess.run([str(tool), *map(str,args)], capture_output=True, timeout=timeout)
    def must(tool, *args):
        p=call(tool,*args)
        assert p.returncode==0,(args,p.stderr[-1000:],p.stdout[-1000:])
        return p.stdout
    def hash_bytes(data):
        return hashlib.sha256(data).hexdigest()
    with tempfile.TemporaryDirectory() as d:
        root=pathlib.Path(d)
        def pack(label, data, extra=(), trace=True):
            f=root/label
            f.mkdir()
            src=f/"unknown-format.bin"; src.write_bytes(data)
            arc=f/"a.acp"; tr=f/"trace.jsonl"
            flags=["--route-trace",tr] if trace else []
            info=json.loads(must(exe,"c",src,"-o",arc,"--threads","1","--decode-tolerance-bp","0",
                "--chunker","fixed","-C","32M",*flags,"--json",*extra))
            assert info["archive_version"]==9
            got=must(exe,"cat",arc,"--entry",src.name)
            assert hash_bytes(got)==hash_bytes(data),label
            records=[json.loads(x) for x in tr.read_text(encoding="utf8").splitlines()] if trace else []
            return arc,info,records
        # >8KiB, fully framed, original name intentionally not .pptx.
        for label,data,operator in (
            ("small",zip_fixture(24),"deflatetokens.v1"),
            ("many_members",zip_fixture(385),"deflatetokens.v2"),
        ):
            assert len(data)>8192
            flags=["--mature-backend","--routes","unified","--mode","balanced","--archive-budget","auto"]
            a,_,r=pack(label+"-auto",data,flags)
            b,_,_=pack(label+"-floor",data,[*flags,"--no-dynamic-graph"])
            rows=[c for x in r for c in x.get("candidates",[])]
            valid=[c for c in rows if operator in c["chain"] and c["disposition"] in ("whole_transform","selected_transform")]
            assert valid,(label,[(c["chain"],c["disposition"],c["reason"]) for c in rows if "deflate" in c["chain"]])
            assert any("source=complete_member_boundary" in c["reason"] for c in valid),label
            assert a.stat().st_size<=b.stat().st_size,(label,a.stat().st_size,b.stat().st_size)
            print(label,a.stat().st_size,b.stat().st_size,[(c["chain"],c["disposition"]) for c in valid])
        # The >8 MiB versioned wire candidate has a complete 9 MiB
        # literal member plus several bounded structured DEFLATE records.
        big=zip_fixture(16,9<<20)
        a,info,_=pack("extended",big,["--graph","deflatetokens.v2 -> zstd.v1(level=3)"],False)
        assert info["graphs"] and all("deflatetokens.v2" in x["chain"] for x in info["graphs"])
        # Truncation, forged range and high-entropy methods must not
        # masquerade as a complete useful frame. Retain bytes via default.
        full=zip_fixture(12); e=full.rfind(b"PK\x05\x06")
        damaged=bytearray(full);struct.pack_into("<I",damaged,e+16,0xffffffff)
        for name,bad in (("truncated",full[:-15]),("malformed",bytes(damaged)),("entropy",zip_fixture(18,0,True))):
            f=root/(name+"-forced"); f.mkdir(); src=f/"bad.pptx";src.write_bytes(bad)
            arc=f/"a.acp"
            p=call(exe,"c",src,"-o",arc,"--graph","deflatetokens.v2 -> store.v1",
                   "--chunker","fixed","-C","32M","--threads","1")
            assert p.returncode and not arc.exists(),(name,p.stdout[-300:],p.stderr[-300:])
            a,_,r=pack(name,bad,["--mature-backend","--routes","unified","--mode","balanced","--archive-budget","auto"])
            assert all("deflatetokens.v2" not in c["chain"] or c["disposition"]!="selected_transform"
                       for x in r for c in x.get("candidates",[])),name
        print("PASS: native complete-frame admission, measured cost, v1/v2 bounds, exact original bytes, malformed fallback")

if __name__=="__main__":
    main()
