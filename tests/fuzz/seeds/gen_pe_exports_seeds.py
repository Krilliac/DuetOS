#!/usr/bin/env python3
# Seeds for fuzz_pe_exports: PE32+ images with an export directory
# (named exports, an ordinal-only entry, a forwarder string inside the
# directory range), plus mutants for NumberOfNames > NumberOfFunctions,
# arrays/RVAs past the image, and truncation.
# USAGE  python3 gen_pe_exports_seeds.py <out_dir>

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _seeds as S

SEC_RVA = 0x1000
SEC_RAW = 0x400
SEC_SIZE = 0x800
IMAGE_BASE = 0x0040_0000


def exports_pe(n_names=2, n_funcs=3, names_rva_off=0x80, funcs_rva=None, dir_size=0x300, dll="duetfuzz.dll"):
    sec = bytearray(SEC_SIZE)

    def rva(off):
        return SEC_RVA + off

    # Strings.
    sec[0x200:0x200 + len(dll) + 1] = dll.encode() + b"\0"
    sec[0x220:0x226] = b"Alpha\0"
    sec[0x230:0x235] = b"Beta\0"
    fwd = b"NTDLL.RtlExitUserProcess\0"
    sec[0x240:0x240 + len(fwd)] = fwd
    # EAT at 0x60: func0 in code (rva 0x1400), func1 forwarder (inside the
    # export dir range), func2 in code.
    eat = [rva(0x400), rva(0x240), rva(0x440)]
    for i in range(n_funcs):
        struct.pack_into("<I", sec, 0x60 + 4 * i, eat[i % 3])
    # ENT at 0x80 (name RVAs, sorted), EOT at 0xA0.
    ent = [rva(0x220), rva(0x230)]
    for i in range(n_names):
        struct.pack_into("<I", sec, 0x80 + 4 * i, ent[i % 2])
        struct.pack_into("<H", sec, 0xA0 + 2 * i, [0, 2][i % 2])
    # IMAGE_EXPORT_DIRECTORY at 0x00.
    struct.pack_into(
        "<IIHHIIIIIII", sec, 0, 0, 0, 0, 0, rva(0x200), 1, n_funcs, n_names,
        rva(0x60) if funcs_rva is None else funcs_rva, rva(names_rva_off), rva(0xA0))

    buf = bytearray(0x40)
    struct.pack_into("<H", buf, 0, 0x5A4D)
    struct.pack_into("<I", buf, 0x3C, 0x40)
    buf += struct.pack("<I", 0x00004550)
    buf += struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x2022)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x020B)
    struct.pack_into("<Q", opt, 24, IMAGE_BASE)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 512)
    struct.pack_into("<I", opt, 56, 0x2000)
    struct.pack_into("<I", opt, 60, SEC_RAW)
    struct.pack_into("<I", opt, 108, 16)
    struct.pack_into("<II", opt, 112, rva(0), dir_size)
    buf += opt
    sh = bytearray(40)
    sh[0:6] = b".edata"
    struct.pack_into("<IIII", sh, 8, SEC_SIZE, SEC_RVA, SEC_SIZE, SEC_RAW)
    struct.pack_into("<I", sh, 36, 0x40000040)
    buf += sh
    buf += bytearray(SEC_RAW - len(buf))
    buf += sec
    return bytes(buf)


def main():
    d = S.out_dir("pe_exports")
    base = exports_pe()
    seeds = {
        "named_2_funcs_3": base,
        "no_names": exports_pe(n_names=0),
        "names_gt_funcs": exports_pe(n_names=2, n_funcs=1),
        "many_names_overlap": exports_pe(n_names=16, n_funcs=16),
        "funcs_rva_past_image": exports_pe(funcs_rva=0x7FFF0000),
        "names_rva_past_image": exports_pe(names_rva_off=0x7000000),
        "dir_size_small": exports_pe(dir_size=0x20),
        "dir_size_whole_section": exports_pe(dir_size=SEC_SIZE),
        "trunc_half": base[:len(base) // 2],
        "trunc_in_arrays": base[:SEC_RAW + 0xA4],
    }
    for name, data in seeds.items():
        S.write(d, name, data)


if __name__ == "__main__":
    main()
