"""Finding the DuetOS mouse pointer in screen pictures, and saying what is wrong with it.

Used by tools/test/usb-tablet-smoke.sh. The sprites are read from
kernel/drivers/video/cursor.cpp, so a redrawn pointer needs no change here; the
two colours come from the theme and are taken from the picture.
Contract test: tools/test/test-pointer-pictures-contract.py
"""

from __future__ import annotations

import re
import struct
import zlib
from pathlib import Path

OUTLINE, FILL = 1, 2  # kPxOutline, kPxFill; the other kinds are blended with what is below
PANIC = re.compile(rb"\[panic-precis|CPU EXCEPTION|DOUBLE FAULT|wild-kernel-rip|PANIC|TRIPLE|kernel oops|KASSERT|DUETOS CRASH")


class Picture:
    def __init__(self, width: int, height: int, pixels: bytes) -> None:
        if width <= 0 or height <= 0 or len(pixels) != width * height * 3:
            raise ValueError(f"{len(pixels)} bytes are no {width}x{height} picture")
        self.width, self.height, self.pixels = width, height, pixels

    @classmethod
    def from_ppm(cls, data: bytes) -> Picture:
        header = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", data)
        if header is None:
            raise ValueError("not a binary PPM picture")
        return cls(int(header[1]), int(header[2]), data[header.end():])

    def at(self, x: int, y: int) -> bytes:
        start = (y * self.width + x) * 3
        return self.pixels[start:start + 3]

    def png(self) -> bytes:
        def chunk(tag: bytes, body: bytes) -> bytes:
            return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body))
        row = self.width * 3
        lines = b"".join(b"\0" + self.pixels[i:i + row] for i in range(0, len(self.pixels), row))
        return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", self.width, self.height, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(lines, 6)) + chunk(b"IEND", b""))


def sprites(source: Path) -> dict[str, list[list[int]]]:
    """Every built-in pointer shape of cursor.cpp: name -> rows of pixel kinds."""
    text = re.sub(r"//[^\n]*", "", source.read_text(encoding="utf-8"))
    found = {}
    for name, body in re.findall(r"\bk(\w+)Mask\[kCursorHeight\]\[kCursorWidth\]\s*=\s*\{(.*?)\};", text, re.S):
        found[name] = [[int(n) for n in row.split(",") if n.strip()] for row in re.findall(r"\{([^{}]*)\}", body)]
    if "Arrow" not in found or any(len({len(row) for row in rows}) != 1 for rows in found.values()):
        raise ValueError(f"no usable pointer shapes in {source}")
    return found


def is_at(picture: Picture, sprite: list[list[int]], x: int, y: int) -> bool:
    """Is this sprite drawn whole with its top-left corner at (x, y)?"""
    if x < 0 or y < 0 or x + len(sprite[0]) > picture.width or y + len(sprite) > picture.height:
        return False
    colours: dict[int, bytes] = {}
    for dy, row in enumerate(sprite):
        for dx, kind in enumerate(row):
            if kind in (OUTLINE, FILL) and colours.setdefault(kind, picture.at(x + dx, y + dy)) != picture.at(x + dx, y + dy):
                return False
    return colours.get(OUTLINE) != colours.get(FILL)


def pointer_near(picture: Picture, shapes: dict[str, list[list[int]]], x: int, y: int, reach: int) -> tuple[int, int] | None:
    """The pointer's top-left corner if it is within `reach` pixels of (x, y)."""
    places = [(x + dx, y + dy) for dy in range(-reach, reach + 1) for dx in range(-reach, reach + 1)]
    places.sort(key=lambda p: abs(p[0] - x) + abs(p[1] - y))
    return next((p for p in places for sprite in shapes.values() if is_at(picture, sprite, *p)), None)


def find_pointer(picture: Picture, shapes: dict[str, list[list[int]]]) -> tuple[int, int] | None:
    """The pointer's top-left corner anywhere in the picture (a second or two)."""
    for sprite in shapes.values():
        # Look for the row with the longest solid part first; the rest is checked where it fits.
        best = (0, 0, 0)
        for dy, row in enumerate(sprite):
            for run in re.finditer("[12]+", "".join(map(str, row))):
                if len(set(run[0])) == 2:
                    best = max(best, (len(run[0]), dy, run.start()))
        length, dy, dx = best
        if not length:
            continue
        kinds = sprite[dy][dx:dx + length]
        parts = [b"(...)"]
        other = kinds.index(next(k for k in kinds if k != kinds[0]))
        for i, kind in enumerate(kinds[1:], 1):
            parts.append(b"((?!\\1)...)" if i == other else b"\\1" if kind == kinds[0] else b"\\2")
        for hit in re.finditer(b"(?=" + b"".join(parts) + b")", picture.pixels, re.S):
            if hit.start() % 3 == 0:
                y, x = divmod(hit.start() // 3, picture.width)
                if is_at(picture, sprite, x - dx, y - dy):
                    return x - dx, y - dy
    return None


def verdict(want: tuple[int, int], first: tuple[int, int] | None, last: tuple[int, int] | None, *,
            panics: list[bytes], run_state: str, log_growth: int | None, seconds: float,
            late: float | None = None) -> str:
    """What the guest did. `first`: the pointer when it should have been at `want`; `last`: after it was sent away.
    `late`: the seconds after which it was at `want` after all."""
    if panics:
        return "the guest crashed: " + panics[0].decode("utf-8", "replace").strip()
    if run_state != "running":
        return f"the guest does not run, QEMU says {run_state!r}"
    if late is not None:
        return f"the pointer was there only after {late:.1f} s"
    if log_growth == 0:
        return f"the guest stands still: no byte in its log for {seconds:.0f} s"
    alive = "" if log_growth is None else f" (the guest runs: {log_growth} bytes of log in {seconds:.0f} s)"
    if first is None and last is None:
        return "there is no pointer on the screen" + alive
    if first is None:
        return f"the pointer was not on the screen; sent away it was drawn at {last}" + alive
    if first == last:
        near = max(abs(first[0] - want[0]), abs(first[1] - want[1])) <= 2
        return (f"the pointer never left {first}" if near else f"the pointer never came, it stayed at {first}") + alive
    return f"the pointer was at {first}, then at {last}" + alive


def panic_lines(log: bytes) -> list[bytes]:
    return [line for line in log.splitlines() if PANIC.search(line)]
