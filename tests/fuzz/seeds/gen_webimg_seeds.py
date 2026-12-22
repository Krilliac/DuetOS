#!/usr/bin/env python3
# Seeds for fuzz_webimg: every PNG colour type and depth (stored-block zlib,
# so the mutator can change scanline bytes and still repair the stream),
# Adam7, a two-frame APNG, baseline and progressive JPEG, ICO and BMP icons.
# All pictures are generated here or reuse the generated test fixtures of
# tests/host/web_image_pass2_fixtures.inc.

import os
import re
import struct
import zlib

from _seeds import be16, be32, le16, le32, out_dir, write

SIG = b"\x89PNG\r\n\x1a\n"
CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
ADAM7 = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))


def chunk(tag, data):
    return be32(len(data)) + tag + data + be32(zlib.crc32(tag + data) & 0xFFFFFFFF)


def stored(raw):
    return b"\x78\x01\x01" + struct.pack("<HH", len(raw), len(raw) ^ 0xFFFF) + raw + be32(zlib.adler32(raw))


def rows(w, h, color, depth):
    n = (w * CHANNELS[color] * depth + 7) // 8
    out = b""
    for y in range(h):
        out += bytes([y % 5]) + bytes((x * 37 + y * 11) & (0x03 if color == 3 and depth == 8 else 0xFF)
                                      for x in range(n))
    return out


def png(w, h, color, depth, interlace=False, trns=b"", compress=False):
    if interlace:
        raw = b""
        for x0, y0, dx, dy in ADAM7:
            pw, ph = (w - x0 + dx - 1) // dx, (h - y0 + dy - 1) // dy
            if pw > 0 and ph > 0:
                raw += rows(pw, ph, color, depth)
    else:
        raw = rows(w, h, color, depth)
    out = SIG + chunk(b"IHDR", be32(w) + be32(h) + bytes([depth, color, 0, 0, 1 if interlace else 0]))
    if color == 3:
        out += chunk(b"PLTE", bytes(range(3 * min(1 << depth, 16))))
    if trns:
        out += chunk(b"tRNS", trns)
    return out + chunk(b"IDAT", zlib.compress(raw, 9) if compress else stored(raw)) + chunk(b"IEND", b"")


def fctl(seq, w, h, x, y, dispose, blend):
    return chunk(b"fcTL", be32(seq) + be32(w) + be32(h) + be32(x) + be32(y) + be16(1) + be16(10)
                 + bytes([dispose, blend]))


def apng():
    ihdr = chunk(b"IHDR", be32(6) + be32(5) + bytes([8, 6, 0, 0, 0]))
    out = SIG + ihdr + chunk(b"acTL", be32(3) + be32(0)) + fctl(0, 6, 5, 0, 0, 1, 0)
    out += chunk(b"IDAT", stored(rows(6, 5, 6, 8)))
    out += fctl(1, 3, 2, 1, 1, 2, 1) + chunk(b"fdAT", be32(2) + stored(rows(3, 2, 6, 8)))
    out += fctl(3, 2, 2, 4, 3, 0, 1) + chunk(b"fdAT", be32(4) + stored(rows(2, 2, 6, 8)))
    return out + chunk(b"IEND", b"")


def dib(w, h, bpp, icon):
    row = (w * bpp // 8 + 3) & ~3
    body = le32(40) + le32(w) + le32(h * 2 if icon else h) + le16(1) + le16(bpp) + bytes(24)
    body += bytes((i * 7) & 0xFF for i in range(row * h))
    return body + (bytes(((w + 31) // 32) * 4 * h) if icon else b"")


def ico(w, h, payload, bpp=32):
    return (le16(0) + le16(1) + le16(1) + bytes([w, h, 0, 0]) + le16(1) + le16(bpp) + le32(len(payload)) + le32(22)
            + payload)


def jpeg_fixtures():
    inc = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "host",
                       "web_image_pass2_fixtures.inc")
    with open(inc, encoding="ascii") as f:
        text = f.read()
    for name, body in re.findall(r"kJ(\w+(?:Base|Prog))\[\] = \{(.*?)\};", text, re.S):
        yield name.lower(), bytes(int(x, 16) for x in re.findall(r"0x([0-9A-Fa-f]{2})", body))


def main():
    d = out_dir("webimg")
    for color, depth in ((0, 1), (0, 4), (0, 16), (2, 8), (3, 2), (3, 8), (4, 8), (6, 8), (6, 16)):
        write(d, "png-c%d-d%d" % (color, depth), png(7, 5, color, depth, trns=b"\x00\x80" if color == 3 else b""))
    write(d, "png-trns-gray", png(7, 5, 0, 8, trns=b"\x00\x25"))
    write(d, "png-adam7", png(9, 9, 2, 8, interlace=True))
    write(d, "png-deflate", png(16, 16, 6, 8, compress=True))
    write(d, "apng", apng())
    count = 0
    for name, data in jpeg_fixtures():
        write(d, "jpeg-" + name, data)
        count += 1
    if count == 0:
        raise SystemExit("no JPEG fixtures found")
    write(d, "ico-dib32", ico(8, 8, dib(8, 8, 32, True)))
    write(d, "ico-dib24", ico(8, 8, dib(8, 8, 24, True), 24))
    write(d, "ico-png", ico(7, 5, png(7, 5, 6, 8)))
    bmp = dib(6, 6, 24, False)
    write(d, "bmp24", b"BM" + le32(14 + len(bmp)) + le32(0) + le32(54) + bmp)


if __name__ == "__main__":
    main()
