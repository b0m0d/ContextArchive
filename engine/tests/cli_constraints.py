import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

exe = Path(sys.argv[1]).resolve()

def cli(*args):
    result = subprocess.run([exe, *args], capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.decode('utf8', 'replace'))
    return result.stdout


with tempfile.TemporaryDirectory(dir=exe.parent) as folder:
    root = Path(folder)
    src = root / 'mixed.bin'
    src.write_bytes(bytes(16384) + random.Random(33).randbytes(16384) + bytes(range(256)) * 64 + bytes(16384))
    graph = 'x+y:join:out|in:split:a+b|a:delta.v1(width=1)->rans.v1:x|b:lz77h.v1:y'
    for key, args in [
        ('dag', ['--graph', graph]),
        ('fixed-store', ['--graph', 'store.v1']),
        ('store-mode', ['-m', 'store']),
        ('dp', ['--dp', '4']),
        ('beam', ['--beam', '2']),
        ('joint', ['--beam', '1', '--dp', '2', '--threads', '2', '--dedup'])
    ]:
        archive = root / (key + '.acp')
        command = 'research-compress' if key in ('dp', 'beam', 'joint') else 'c'
        report = json.loads(cli(command, src, '-o', archive, '--json', *args))
        print(key, report['chunks'], report['archive_bytes'], [g['chain'][:80] for g in report['graphs']], flush=True)
        if command == 'c':
            assert report['archive_version'] == 9
            assert archive.read_bytes()[:8] == b'ACP9OBJ!' and int.from_bytes(archive.read_bytes()[8:12], 'little') == 9
        if key == 'dag':
            assert report['graphs'] and all(g['chain'].startswith('dag.v1') for g in report['graphs'])
        if key in ('fixed-store','store-mode'):
            assert report['graphs'] and all(g['chain']=='store.v1' for g in report['graphs'])

        if key == 'joint':
            assert report['chunks'] > 1
            assert len(report['graphs']) >= 2
        cli('t', archive)
        cli('d', archive, '-o', root / key)
        assert (root / key / src.name).read_bytes() == src.read_bytes()

    # Inapplicable fixed transforms, malformed parameters and conflicting
    # hard constraints must not silently succeed via automatic search.
    empty = root/'empty.bin'
    empty.write_bytes(b'')
    empty_arc = root/'empty.acp'
    info = json.loads(cli('c', empty, '--graph', 'store.v1', '-o', empty_arc, '--json'))
    assert info['archive_version']==9
    cli('d', empty_arc, '-o', root/'empty-restore')
    assert (root/'empty-restore'/empty.name).read_bytes()==b''
    for source, flags in [
        (src, ['--graph','deflatetokens.v1 -> store.v1']),
        (empty, ['--graph','no-such-codec.v1']),
        (empty, ['--graph','zstd.v1(level=999)']),
        (src, ['--graph',graph, '-m','store']),
        (src, ['--beam','2']),
        (src, ['--dp','2']),
    ]:
        target=root/'forced-failure.acp'
        target.write_bytes(b'old archive sentinel')
        q=subprocess.run([exe,'c',source,'-o',target,'--force',*flags], capture_output=True)
        assert q.returncode!=0 and target.read_bytes()==b'old archive sentinel', (flags,q.stdout,q.stderr)


with tempfile.TemporaryDirectory(dir=exe.parent) as tmp:
    root = Path(tmp)
    source = root / 'input.txt'
    source.write_bytes(b'abcdefg12345' * 100000)
    target = root / 'out.acp'
    target.write_bytes(b'old')

    def compress(*args):
        return subprocess.run([exe, 'c', source, '-o', target, '--force', *args], capture_output=True)
    cases = [
        ['--max-ms', '1', '-m', 'extreme'],
        ['--max-bytes', '100'],
        ['--max-ratio', '0.01'],
        ['--memory', '32M', '-C', '64M'],
        ['--max-ratio', 'nan']
    ]
    if sys.platform not in ('win32', 'linux'):
        cases = [case for case in cases if '--memory' not in case]
    for args in cases:
        # Fixed-size readers now cap allocation at the actual file length.
        # Force a real 64 MiB buffer request for the 32 MiB hard limit test.
        original_size = source.stat().st_size
        if '--memory' in args:
            with source.open('r+b') as f:
                f.truncate(64 << 20)
        try:
            result = compress(*args)
        finally:
            if '--memory' in args:
                with source.open('r+b') as f:
                    f.truncate(original_size)
        print(args, result.returncode, result.stderr.decode('utf8', 'replace')[:140])
        assert result.returncode != 0 and target.read_bytes() == b'old'
        assert not list(root.glob('.ac-stage-*'))
    memory = ['--memory', '256M'] if sys.platform in ('win32', 'linux') else []
    result = compress(*memory, '--max-ratio', '70', '--max-bytes', '1M', '--max-ms', '30000')
    print(result.returncode, result.stderr.decode('utf8', 'replace'))
    result.check_returncode()
    subprocess.run([exe, 'd', target, '-o', root / 'restore'], check=True)
    assert (root / 'restore' / source.name).read_bytes() == source.read_bytes()


with tempfile.TemporaryDirectory(dir=exe.parent) as tmp:
    root = Path(tmp)
    base = random.Random(17).randbytes(65536)
    variant = base[:18000] + bytes(100) + base[18100:]
    a, b, c = (root / name for name in ('a.bin', 'b.bin', 'c.bin'))
    a.write_bytes(base)
    b.write_bytes(variant)
    c.write_bytes(variant)
    archive = root / 'delta.acp'
    report = json.loads(cli('research-compress', a, b, c, '-o', archive, '--similar', '--dedup', '--json'))
    assert report['delta_chunks'] == 1 and report['dedup_chunks'] == 1
    assert archive.stat().st_size < 70000
    a.write_bytes(bytes(len(base)))
    updated = root / 'updated.acp'
    cli('research-compress', a, '--append', archive, '-o', updated)
    cli('t', updated)
    cli('d', updated, '-o', root / 'out', '--threads', '2')
    for source in (a, b, c):
        assert (root / 'out' / source.name).read_bytes() == source.read_bytes()
    sentinel = root / 'benchmark_fast.acp'
    sentinel.write_bytes(b'preserve')
    subprocess.run([exe, 'benchmark', a, '--json'], cwd=root, check=True, stdout=subprocess.DEVNULL)
    assert sentinel.read_bytes() == b'preserve'
    interleaved = bytearray(65536)
    interleaved[::2] = base[:32768]
    a.write_bytes(interleaved)
    report = json.loads(cli('research-compress', a, '--beam', '1', '-o', root / 'auto.acp', '--json'))
    assert any((g['chain'].startswith('dag.v1') for g in report['graphs']))
    cli('t', root / 'auto.acp')

    # V5 must preserve the original reference when its source file is replaced.
    a.write_bytes(base)
    shifted = base[:70] + b"insert" + base[70:51000] + base[51002:]
    b.write_bytes(shifted)
    c.write_bytes(shifted)
    model = Path(__file__).resolve().parents[2] / "intelligence/block-model.txt"
    patch = root / "patch.acp"
    report = json.loads(cli("research-compress", a, b, c, "--similar", "--dedup", "--block-model",
                            model, "--model-speed", "15", "-o", patch, "--json"))
    assert report["delta_chunks"] == 1 and report["dedup_chunks"] == 1
    assert int.from_bytes(patch.read_bytes()[4:6], "little") == 5
    a.write_bytes(bytes(len(base)))
    cli("research-compress", a, "--append", patch, "-o", root / "revised.acp")
    cli("d", root / "revised.acp", "-o", root / "revised")
    for source in (a, b, c):
        assert (root / "revised" / source.name).read_bytes() == source.read_bytes()
    bad = root / "bad.txt"
    bad.write_text("ACBLOCK1 45 10 3 1 45 0")
    original = patch.read_bytes()
    failure = subprocess.run([exe, "research-compress", a, "--block-model", bad, "-o", patch, "--force"],
                             capture_output=True)
    assert failure.returncode and patch.read_bytes() == original

# Thread arguments must not silently accept a numeric prefix.
with tempfile.TemporaryDirectory(dir=exe.parent) as work:
    work = Path(work)
    source = work / "threads.txt"
    source.write_bytes(b"thread parser round trip\n" * 32)
    arc = work / "threads.acp"
    cli('c', source, '-o', arc, '--threads', 'auto')
    cli('d', arc, '-o', work / 'out', '--threads', 'auto')
    assert (work / 'out' / source.name).read_bytes() == source.read_bytes()
    for thread_arg in ('0', '33', '-1', '2junk', 'auto2', ''):
        for args in (('c', source, '-o', work/'bad.acp'), ('d', arc, '-o', work/'bad')):
            proc = subprocess.run([exe, *args, '--threads', thread_arg], capture_output=True)
            assert proc.returncode != 0 and b'1..32' in proc.stderr, (args, thread_arg, proc.stderr)
