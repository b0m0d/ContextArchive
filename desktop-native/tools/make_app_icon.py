"""Derive native Context Archive icons from the genuine editable SVG master.

Source of truth: assets/icon/ContextArchive.svg (three genuine Bezier paths,
no embedded bitmaps and no background). The original user-selected transparent
PNG is kept immutable for design provenance/geometry checks. A small strict
SVG path subset renderer (M/L/Q/C/Z) produces supersampled native icons with
Pillow. No external SVG renderer or fonts are needed for the icon itself.

    python tools/make_app_icon.py          # Requires Pillow
    python tools/make_app_icon.py --check  # Verify assets (same Pillow version)
"""
from __future__ import annotations

import argparse
import hashlib
import math
import re
import xml.etree.ElementTree as ET
from io import BytesIO
from pathlib import Path
import struct
from PIL import Image, ImageDraw, ImageChops

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / 'assets' / 'icon'
MASTER = ASSETS / 'ContextArchive.svg'
ORIGINAL = ASSETS / 'Context-Archive-transparent.png'
ORIGINAL_SHA256 = '139abb74187d8d0571a84322bd97623c6372b33560d726cbef322296d96c4acf'
SIZES = (16, 24, 32, 48, 64, 96, 128, 256, 512, 1024)
ICO_SIZES = (16, 24, 32, 48, 64, 128, 256)
ICNS_SIZES = {
    b'icp4': 16, b'icp5': 32, b'icp6': 64,
    b'ic07': 128, b'ic08': 256, b'ic09': 512, b'ic10': 1024,
    b'ic11': 32, b'ic12': 64, b'ic13': 256, b'ic14': 512,
}


def original() -> Image.Image:
    data = ORIGINAL.read_bytes()
    assert hashlib.sha256(data).hexdigest() == ORIGINAL_SHA256, 'Selected source artwork changed'
    im = Image.open(BytesIO(data)).convert('RGBA')
    assert im.size == (1254, 1254) and im.getchannel('A').getextrema() == (0, 255)
    return im


def svg_paths(svg: ET.Element) -> list[ET.Element]:
    paths = []
    for item in svg:
        tag = item.tag.split('}')[-1]
        if tag in ('title', 'desc'):
            continue
        assert tag == 'path' and set(item.attrib) == {'fill', 'd'}, 'Only real paths are allowed'
        assert re.fullmatch(r'#[0-9a-fA-F]{6}', item.attrib['fill'])
        paths.append(item)
    assert len(paths) == 3, 'The brand is exactly three fill paths; no background or raster images'
    return paths


def path_points(d: str, scale: float) -> list[tuple[float, float]]:
    # Restricted, explicit absolute path commands only. Fail on every unexpected
    # token/shape rather than silently rasterizing a different image than the master.
    assert re.fullmatch(r'[MLQCZ0-9.\-\s]+', d)
    tokens = re.findall(r'[MLQCZ]|-?(?:\d+(?:\.\d*)?|\.\d+)', d)
    i = 0
    points = []
    closed = False
    current = None
    while i < len(tokens):
        cmd = tokens[i]
        i += 1
        if cmd == 'Z':
            assert i == len(tokens) and len(points) > 3
            closed = True
            break
        count = {'M': 2, 'L': 2, 'Q': 4, 'C': 6}[cmd]
        values = list(map(float, tokens[i:i+count]))
        assert len(values) == count
        i += count
        controls = list(zip(values[::2], values[1::2]))
        end = controls[-1]
        if cmd == 'M':
            assert not points and current is None
            points.append(end)
        elif cmd == 'L':
            assert current is not None
            points.append(end)
        else:
            assert current is not None
            hull = [current] + controls
            length = sum(math.dist(a, b) for a,b in zip(hull, hull[1:]))
            steps = max(16, min(256, math.ceil(length * scale / 2)))
            for n in range(1, steps + 1):
                t = n / steps
                u = 1 - t
                if cmd == 'Q':
                    p0,p1,p2 = hull
                    pt = tuple(u*u*p0[k] + 2*u*t*p1[k] + t*t*p2[k] for k in (0, 1))
                else:
                    p0,p1,p2,p3 = hull
                    pt = tuple(u*u*u*p0[k] + 3*u*u*t*p1[k] + 3*u*t*t*p2[k] + t*t*t*p3[k] for k in (0,1))
                points.append(pt)
        current = end
    assert closed
    return points


def raster(svg: ET.Element, size: int, viewbox: tuple[float,float,float,float] | None = None) -> Image.Image:
    vx, vy, vw, vh = viewbox or tuple(map(float, svg.attrib['viewBox'].split()))
    assert vw == vh and vw > 0
    scale = size * 4 / vw
    im = Image.new('RGBA', (size * 4, size * 4))
    draw = ImageDraw.Draw(im)
    for item in svg_paths(svg):
        points = [((x-vx)*scale, (y-vy)*scale) for x,y in path_points(item.attrib['d'], scale)]
        draw.polygon(points, fill=item.attrib['fill'])
    out = im.resize((size,size), Image.Resampling.LANCZOS)
    # Suppress only subvisual Lanczos ringing beyond the safe area in tiny icons.
    threshold = 12 if size <= 32 else 2
    out.putalpha(out.getchannel('A').point(lambda a: 0 if a <= threshold else a))
    return out


def encode(im: Image.Image, fmt: str, **kwargs) -> bytes:
    fp = BytesIO()
    im.save(fp, fmt, **kwargs)
    return fp.getvalue()


def reference_overlap(svg: ET.Element, ref: Image.Image) -> float:
    """Compare opaque geometry at the original 1254px coordinates, not resized art."""
    assert ref.width == ref.height
    a = ref.getchannel('A').point(lambda n: 255 if n > 128 else 0).convert('1')
    b = raster(svg, ref.width, (0,0,ref.width,ref.height)).getchannel('A').point(lambda n: 255 if n > 128 else 0).convert('1')
    # Palette is irrelevant to silhouette agreement; transparent space is not rewarded.
    intersection = ImageChops.logical_and(a,b).histogram()[255]
    union = ImageChops.logical_or(a,b).histogram()[255]
    assert union > 0
    return intersection / union


def output_files() -> dict[Path, bytes]:
    src = original()  # Check the immutable selected raster provenance.
    master = MASTER.read_bytes()
    svg = ET.fromstring(master)
    overlap = reference_overlap(svg, src)
    assert overlap >= 0.97, f'SVG silhouette no longer preserves the chosen mark: IoU={overlap:.4f}'
    images = {size: raster(svg, size) for size in SIZES}
    pngs = {size: encode(im, 'PNG', optimize=True) for size, im in images.items()}
    files = {ROOT / 'ui' / 'mark.png': pngs[256], ROOT / 'ui' / 'mark.svg': master,
             ASSETS / 'AdaptiveCompress.svg': master}
    files.update({ASSETS / 'png' / f'{size}.png': data for size, data in pngs.items()})
    files[ASSETS / 'AdaptiveCompress.ico'] = encode(
        images[256], 'ICO', sizes=[(size, size) for size in ICO_SIZES],
        append_images=[images[size] for size in ICO_SIZES if size != 256],
    )
    chunks = b''.join(code + struct.pack('>I', 8 + len(pngs[size])) + pngs[size]
                      for code, size in ICNS_SIZES.items())
    files[ASSETS / 'AdaptiveCompress.icns'] = b'icns' + struct.pack('>I', 8 + len(chunks)) + chunks
    # Brand preview on natural white and system gray; no backgrounds are written to the icon itself.
    preview = Image.new('RGB', (540, 280), '#f2f4f6')
    d = ImageDraw.Draw(preview)
    d.rectangle((12, 12, 256, 240), fill='#ffffff')
    d.rectangle((282, 12, 526, 240), fill='#353a40')
    for x in (12, 282):
        for sz, offset, y in ((128, 8, 24), (64, 148, 56), (32, 57, 166), (16, 158, 174)):
            preview.paste(images[sz], (x + offset, y), images[sz])
    d.text((12, 252), 'Context Archive - SVG path redraw', fill='#202428')
    files[ASSETS / 'preview.png'] = encode(preview, 'PNG', optimize=True)
    return files


def verify_formats(files: dict[Path, bytes]) -> None:
    for size in SIZES:
        im = Image.open(BytesIO(files[ASSETS / 'png' / f'{size}.png'])).convert('RGBA')
        assert im.size == (size, size)
        assert all(im.getpixel(p)[3] == 0 for p in ((0, 0), (0, size-1), (size-1, 0), (size-1, size-1)))
        assert im.getchannel('A').getextrema()[1] >= 240
        bbox = im.getchannel('A').getbbox()
        assert bbox and bbox[2] - bbox[0] >= round(size * .75)
    ico = Image.open(BytesIO(files[ASSETS / 'AdaptiveCompress.ico']))
    assert ico.ico.sizes() == {(n, n) for n in ICO_SIZES}
    for size in ICO_SIZES:
        frame = ico.ico.getimage((size, size)).convert('RGBA')
        png = Image.open(BytesIO(files[ASSETS / 'png' / f'{size}.png'])).convert('RGBA')
        assert frame.tobytes() == png.tobytes(), size
    icns = files[ASSETS / 'AdaptiveCompress.icns']
    assert icns[:4] == b'icns' and struct.unpack('>I', icns[4:8])[0] == len(icns)
    offset = 8
    seen = set()
    while offset < len(icns):
        code, length = struct.unpack('>4sI', icns[offset:offset + 8])
        assert code in ICNS_SIZES and code not in seen and length >= 8
        size = ICNS_SIZES[code]
        assert icns[offset + 8:offset + length] == files[ASSETS / 'png' / f'{size}.png']
        seen.add(code)
        offset += length
    assert offset == len(icns) and seen == set(ICNS_SIZES)
    assert Image.open(BytesIO(icns)).size == (1024, 1024)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    files = output_files()
    verify_formats(files)
    for path, data in files.items():
        if args.check:
            assert path.read_bytes() == data, f'Stale generated icon: {path}'
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    print(f'Verified {len(files)} selected-artwork assets; ICO {ICO_SIZES}; '
          f'ICNS {len(ICNS_SIZES)} slots; PNG {SIZES}; silhouette IoU {reference_overlap(ET.fromstring(MASTER.read_bytes()), original()):.6f}; SVG SHA256 {hashlib.sha256(MASTER.read_bytes()).hexdigest()}; original PNG SHA256 {ORIGINAL_SHA256}')


if __name__ == '__main__':
    main()