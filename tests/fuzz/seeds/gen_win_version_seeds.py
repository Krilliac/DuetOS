#!/usr/bin/env python3
# DuetOS seed generator for fuzz_win_version: small PE32 and PE32+ files with
# a version resource, behind the two bytes that choose the buffer size.
#
# USAGE  python3 gen_win_version_seeds.py <out_dir>

import os
import struct

from _seeds import out_dir, write


def node(key, value=b"", text=False, children=()):
    pad = lambda b: b + bytes(-len(b) % 4)
    body = pad(bytes(6) + key.encode("utf-16-le") + b"\0\0") + value
    for child in children:
        body = pad(body) + child
    count = len(value) // 2 if text else len(value)
    return struct.pack("<HHH", len(body), count, int(text)) + body[6:]


def string(key, value):
    return node(key, value.encode("utf-16-le") + b"\0\0", text=True)


def version_block():
    fixed = struct.pack("<13I", 0xFEEF04BD, 0x10000, 0x70003, 0x20001, 0x70003, 0x20001, 0x3F, 0, 0x40004, 1, 0, 0, 0)
    table = node("040904B0", text=True, children=(string("CompanyName", "Acme"), string("ProductName", "Seven")))
    var = node("VarFileInfo", text=True, children=(node("Translation", struct.pack("<I", 0x04B00409)),))
    return node("VS_VERSION_INFO", fixed, children=(node("StringFileInfo", text=True, children=(table,)), var))


def pe(plus, behind=b""):
    block = version_block()
    block += bytes(-len(block) % 4) + behind
    rva, raw = 0x1000, 0x200

    def directory(ident, offset):
        return struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", ident, offset)

    rsrc = directory(16, 0x80000018) + directory(1, 0x80000030) + directory(0x409, 0x48)
    rsrc += struct.pack("<IIII", rva + 0x58, len(block), 0, 0) + block
    dirs = bytes(16) + struct.pack("<II", rva, len(rsrc)) + bytes(8 * 13)
    opt = struct.pack("<H", 0x20B if plus else 0x10B).ljust(108 if plus else 92, b"\0") + struct.pack("<I", 16) + dirs
    head = b"MZ".ljust(60, b"\0") + struct.pack("<I", 64) + b"PE\0\0"
    head += struct.pack("<HHIIIHH", 0x8664 if plus else 0x14C, 1, 0, 0, 0, len(opt), 2) + opt
    head += struct.pack("<8sIIII", b".rsrc", len(rsrc), rva, len(rsrc), raw) + bytes(16)
    return head.ljust(raw, b"\0") + rsrc


def main():
    out = out_dir("win_version")
    write(out, "pe32plus", b"\x01\x00" + pe(True))
    write(out, "pe32", b"\x01\x00" + pe(False))
    write(out, "short-buffer", b"\x00\x10" + pe(True))
    # The file spells the parser's own mark behind the block, and the buffer ends right after it.
    marked = pe(True, b"FE2X" + bytes(64))
    end = (len(version_block()) + 3) // 4 * 4 + 4
    write(out, "forged-mark", bytes((0, (end + 7) // 8)) + marked)
    print(f"seeded {out}: {len(os.listdir(out))} files")


if __name__ == "__main__":
    main()
