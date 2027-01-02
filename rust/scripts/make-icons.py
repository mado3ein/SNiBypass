#!/usr/bin/env python3
"""Generate Tauri icons (icon.png 512x512 + icon.ico) from the design in
crates/snibypass-app/src-tauri/icons/icon.svg, using only the stdlib.

The snapshot push to GitHub carries UTF-8 text only, so binary icons are
generated at build time (CI and local builds) instead of being committed.
Run from the rust/ directory:  python scripts/make-icons.py
"""
import struct
import zlib
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "crates/snibypass-app/src-tauri/icons"

BG = (11, 18, 32, 255)        # #0b1220
CYAN = (34, 211, 238, 255)    # #22d3ee
AMBER = (251, 191, 36, 255)   # #fbbf24
GREEN = (52, 211, 153, 255)   # #34d399
CLEAR = (0, 0, 0, 0)


def in_rounded(x, y, x0, y0, x1, y1, r):
    if x < x0 or x >= x1 or y < y0 or y >= y1:
        return False
    cx = min(max(x, x0 + r), x1 - r - 1)
    cy = min(max(y, y0 + r), y1 - r - 1)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r or (x0 + r <= x < x1 - r) or (y0 + r <= y < y1 - r)


def render(size):
    """Draw the icon at `size`x`size`, coordinates scaled from the 512 SVG."""
    s = size / 512.0
    px = bytearray(size * size * 4)
    shapes = [  # (x0, y0, x1, y1, radius, colour) — decoy/real packet bars
        (96, 120, 316, 192, 18, AMBER),
        (196, 220, 416, 292, 18, CYAN),
        (96, 320, 246, 392, 18, GREEN),
    ]
    for y in range(size):
        for x in range(size):
            vx, vy = x / s, y / s
            colour = CLEAR
            if in_rounded(vx, vy, 16, 16, 496, 496, 96):
                colour = BG
                # cyan border ring
                if not in_rounded(vx, vy, 26, 26, 486, 486, 88):
                    colour = CYAN
                for x0, y0, x1, y1, r, c in shapes:
                    if in_rounded(vx, vy, x0, y0, x1, y1, r):
                        colour = c
                if (vx - 396) ** 2 + (vy - 356) ** 2 <= 34 * 34:
                    colour = GREEN
            i = (y * size + x) * 4
            px[i:i + 4] = bytes(colour)
    return bytes(px)


def png_bytes(size, rgba):
    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    raw = b"".join(b"\x00" + rgba[y * size * 4:(y + 1) * size * 4] for y in range(size))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9))
            + chunk(b"IEND", b""))


def ico_bytes(png256):
    # ICO with a single PNG-compressed 256x256 entry (Windows Vista+).
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", 0, 0, 0, 0, 1, 32, len(png256), len(header) + 16)
    return header + entry + png256


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "icon.png").write_bytes(png_bytes(512, render(512)))
    (OUT / "icon.ico").write_bytes(ico_bytes(png_bytes(256, render(256))))
    print(f"wrote {OUT}/icon.png and icon.ico")


if __name__ == "__main__":
    main()
