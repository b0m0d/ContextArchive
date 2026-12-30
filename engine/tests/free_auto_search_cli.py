"""Normal unified object-search vs explicit no-transform ablation.
No graph template or specific codec is required to win. Both arms restore
the identical source, use V9, and charge complete serialized archive bytes.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import random
import sys
from unified_search_quality_cli import invoke,pack,traces,stop_fields

def main():
    exe=Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="ac-unified-floor-") as td:
        root=Path(td)
        for name,data in (("random",random.Random(123).randbytes(2048)),
                          ("counter",b"".join((i*i+9).to_bytes(4,"little") for i in range(2048)))):
            case=root/name;case.mkdir();src=case/"sample.bin";src.write_bytes(data)
            auto,_,_,arc=pack(exe,case,"auto",src,cat=(src.name,))
            off=case/"no-transform.acp";trace=case/"off.jsonl"
            flags=["--routes","unified","--archive-budget","auto","--mature-backend","--threads","4",
                   "--decode-tolerance-bp","0","--max-ms","175000"]
            report=json.loads(invoke(exe,"c",src,*flags,"--no-dynamic-graph","--json","--route-trace",trace,"-o",off)[0])
            assert report["archive_budget_decision"]=="unified-resource-search"
            assert report["archive_bytes"]==report["unified_selected_wire_bytes"]==off.stat().st_size
            assert auto["archive_bytes"]<=off.stat().st_size,(name,auto,report)
            rows=list(traces(trace));assert rows
            for row in rows:
                if row.get("decision","").startswith("dynamic_graph:"):
                    assert row["decision"]=="dynamic_graph:terminal_only",row
                    x=stop_fields(row)
                    assert x["candidate_space"]=="registered_actions_shared",row
                    assert not any(c["disposition"] in ("selected_transform","whole_transform") for c in row["candidates"]),row
            assert invoke(exe,"cat",off,"--entry",src.name)[0]==data
            rst=case/"direct-restore";invoke(exe,"d",off,"-o",rst)
            assert (rst/src.name).read_bytes()==data
            assert json.loads(invoke(exe,"test",off,"--json")[0])["checksum"]
            print(name,auto["archive_bytes"],off.stat().st_size)
if __name__=="__main__":main()
