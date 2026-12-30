"""Create a deterministic local fixture for the native desktop QA scenario.

Usage:
    python tools/make_fixture.py

The fixture is written to <repo>/build/native-demo-fixture. Everything is
synthetic text plus a generated PNG, so it is safe to delete and recreate.
"""

from __future__ import annotations

import binascii
import random
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "build" / "native-demo-fixture"


def png_chunk(kind: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + kind
        + data
        + struct.pack(">I", binascii.crc32(kind + data) & 0xFFFFFFFF)
    )


def write_noise_png(path: Path, width: int = 480, height: int = 300) -> None:
    rng = random.Random(7)
    rows = []
    for y in range(height):
        # A small deterministic texture is enough to make the image non-trivial.
        rows.append(b"\x00" + bytes(rng.randrange(256) for _ in range(width * 3)))
    raw = b"".join(rows)
    png = b"\x89PNG\r\n\x1a\n"
    png += png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    png += png_chunk(b"IDAT", zlib.compress(raw, 6))
    png += png_chunk(b"IEND", b"")
    path.write_bytes(png)


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


def main() -> None:
    ROOT.mkdir(parents=True, exist_ok=True)
    write_text(
        ROOT / "项目说明.md",
        (
            "# AdaptiveCompress 原生桌面\n\n"
            "这是一份用于验证 Rust + Slint 原生界面的说明文档。\n\n"
            "- 三栏布局：目录树 / 文件列表 / 压缩清单\n"
            "- 拖放文件即可加入清单，不移动原始数据\n"
            "- 直接调用现有 C++ 压缩引擎\n"
            "- 无 WebView2、无 Python 服务\n\n"
        )
        * 90,
    )

    csv = "季度,收入,支出,结余,备注\n"
    for index in range(1, 301):
        year = (index + 3) // 4
        quarter = (index - 1) % 4 + 1
        csv += (
            f"{year}-Q{quarter},{120000 + index * 431},"
            f"{93000 + index * 287},"
            f"{(120000 + index * 431) - (93000 + index * 287)},季度经营数据汇总\n"
        )
    write_text(ROOT / "季度数据.csv", csv)

    write_text(ROOT / "整理笔记.txt", "整理笔记：目录、路径、归档清单与压缩设置。\n\n" * 180)
    write_text(
        ROOT / "参考资料" / "notes.txt",
        "参考资料备注：原始文件保持原位。\n\n" * 25,
    )
    write_text(
        ROOT / "项目文档" / "发布清单.md",
        "发布检查清单：\n- [ ] 添加文件到清单\n- [ ] 选择方案并压缩\n- [ ] 校验归档\n- [ ] 解压并验证\n\n" * 20,
    )
    write_noise_png(ROOT / "示例图片.png")
    print(f"fixture written to {ROOT}")


if __name__ == "__main__":
    main()
