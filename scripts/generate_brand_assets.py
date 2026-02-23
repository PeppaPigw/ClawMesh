#!/usr/bin/env python3
from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path


def _clamp_u8(x: float) -> int:
    if x <= 0:
        return 0
    if x >= 255:
        return 255
    return int(x)


def _lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def _mix_rgb(bg: tuple[int, int, int], fg: tuple[int, int, int], alpha: float) -> tuple[int, int, int]:
    # alpha is 0..1 in linear-ish space; good enough for a simple banner.
    r = _lerp(bg[0], fg[0], alpha)
    g = _lerp(bg[1], fg[1], alpha)
    b = _lerp(bg[2], fg[2], alpha)
    return (_clamp_u8(r), _clamp_u8(g), _clamp_u8(b))


def _dist2_point_to_segment(
    px: float, py: float, ax: float, ay: float, bx: float, by: float
) -> float:
    abx = bx - ax
    aby = by - ay
    apx = px - ax
    apy = py - ay
    ab2 = abx * abx + aby * aby
    if ab2 <= 1e-9:
        return apx * apx + apy * apy
    t = (apx * abx + apy * aby) / ab2
    t = 0.0 if t < 0.0 else 1.0 if t > 1.0 else t
    cx = ax + abx * t
    cy = ay + aby * t
    dx = px - cx
    dy = py - cy
    return dx * dx + dy * dy


def _build_claw_segments(cx: float, cy: float, scale: float) -> list[tuple[float, float, float, float]]:
    # Approximate the SVG claw strokes with 3 polylines (in a 512x512 design space),
    # then scale+translate.
    def pt(x: float, y: float) -> tuple[float, float]:
        return (cx + (x - 256.0) * scale, cy + (y - 256.0) * scale)

    left = [pt(186, 362), pt(184, 286), pt(200, 224), pt(244, 162)]
    mid = [pt(256, 374), pt(258, 286), pt(284, 206), pt(326, 144)]
    right = [pt(330, 352), pt(350, 284), pt(380, 236), pt(414, 198)]

    segs: list[tuple[float, float, float, float]] = []
    for poly in (left, mid, right):
        for i in range(len(poly) - 1):
            (ax, ay) = poly[i]
            (bx, by) = poly[i + 1]
            segs.append((ax, ay, bx, by))
    return segs


def _write_png_to_bytes(buf: bytearray, width: int, height: int, pixel) -> None:
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        for x in range(width):
            r, g, b, a = pixel(x, y)
            raw.extend((r, g, b, a))

    comp = zlib.compress(bytes(raw), level=9)

    def chunk(typ: bytes, data: bytes) -> None:
        buf.extend(struct.pack(">I", len(data)))
        buf.extend(typ)
        buf.extend(data)
        crc = zlib.crc32(typ)
        crc = zlib.crc32(data, crc)
        buf.extend(struct.pack(">I", crc & 0xFFFFFFFF))

    buf.extend(b"\x89PNG\r\n\x1a\n")
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    chunk(b"IHDR", ihdr)
    chunk(b"IDAT", comp)
    chunk(b"IEND", b"")


def generate(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    banner_path = out_dir / "banner.png"
    og_path = out_dir / "og.png"

    # Banner (README header): 1200x300.
    banner_bytes = _make_image(width=1200, height=300)
    banner_path.write_bytes(banner_bytes)

    # Open Graph (social preview): 1200x630.
    og_bytes = _make_image(width=1200, height=630)
    og_path.write_bytes(og_bytes)

    print(f"Wrote {banner_path}")
    print(f"Wrote {og_path}")


def _make_image(width: int, height: int) -> bytes:
    bg0 = (0x0B, 0x0F, 0x14)
    bg1 = (0x0F, 0x17, 0x2A)
    green = (0x22, 0xC5, 0x5E)
    segs = _build_claw_segments(cx=width * 0.24, cy=height * 0.56, scale=height / 512.0 * 1.35)
    thickness = max(7.0, height * 0.022)
    t2 = thickness * thickness

    grid = max(56, min(112, width // 12))
    line_w = 1.35

    def pixel(x: int, y: int) -> tuple[int, int, int, int]:
        t = y / max(1, height - 1)
        base = (
            _clamp_u8(_lerp(bg0[0], bg1[0], t)),
            _clamp_u8(_lerp(bg0[1], bg1[1], t)),
            _clamp_u8(_lerp(bg0[2], bg1[2], t)),
        )

        # Subtle mesh grid.
        dx = min(x % grid, grid - (x % grid))
        dy = min(y % grid, grid - (y % grid))
        grid_alpha = 0.0
        if dx <= line_w or dy <= line_w:
            grid_alpha = 0.10
        if dx <= 0.2 or dy <= 0.2:
            grid_alpha = 0.18
        if grid_alpha:
            base = _mix_rgb(base, green, grid_alpha)

        # Claw strokes with a soft glow.
        min_d2 = 1e18
        for ax, ay, bx, by in segs:
            d2 = _dist2_point_to_segment(x + 0.5, y + 0.5, ax, ay, bx, by)
            if d2 < min_d2:
                min_d2 = d2
        if min_d2 <= t2 * 3.2:
            d = math.sqrt(min_d2)
            # core stroke
            if d <= thickness:
                alpha = 1.0
            else:
                # glow falloff
                alpha = max(0.0, 1.0 - (d - thickness) / (thickness * 2.2))
                alpha *= 0.55
            base = _mix_rgb(base, green, alpha)

        return (base[0], base[1], base[2], 255)

    buf = bytearray()
    _write_png_to_bytes(buf, width, height, pixel)
    return bytes(buf)


if __name__ == "__main__":
    repo_root = Path(__file__).resolve().parents[1]
    generate(repo_root / "assets")
