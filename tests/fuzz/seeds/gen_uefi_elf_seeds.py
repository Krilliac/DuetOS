#!/usr/bin/env python3
# Seeds for fuzz_uefi_elf: entry u64 + Elf64_Phdr[] (56 bytes each).
# Realistic 4-phdr kernel layout (tests/host/test_uefi_kaslr.cpp) plus the
# hostile variants that ComputeElfLoadSpan must reject.
# USAGE  python3 gen_uefi_elf_seeds.py <out_dir>

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _seeds as S

VBASE = 0xFFFFFFFF80000000
PT_LOAD, PT_NOTE = 1, 4
PF_X, PF_W, PF_R = 1, 2, 4
M64 = 0xFFFFFFFFFFFFFFFF


def phdr(t, flags, off, va, pa, fsz, msz, align=0x1000):
    return struct.pack("<IIQQQQQQ", t, flags, off & M64, va & M64, pa & M64, fsz & M64, msz & M64, align)


def good():
    return [
        phdr(PT_LOAD, PF_R | PF_W | PF_X, 0x1000, 0x100000, 0x100000, 0x4000, 0x108000),
        phdr(PT_LOAD, PF_R | PF_X, 0x5000, VBASE + 0x208000, 0x208000, 0x300000, 0x300000),
        phdr(PT_LOAD, PF_R | PF_W, 0x305000, VBASE + 0x508000, 0x508000, 0x80000, 0x400000),
        phdr(PT_NOTE, 0, 0, 0, 0x99999999, 0, 0x100),
    ]


def emit(d, label, entry, phs):
    S.write(d, label, S.le64(entry) + b"".join(phs))


def main():
    d = S.out_dir("uefi_elf")
    ent = VBASE + 0x208000
    emit(d, "good", ent, good())
    g = good()
    emit(d, "filesz_gt_memsz", ent, [phdr(PT_LOAD, 5, 0x1000, 0x100000, 0x100000, 0x4001, 0x4000)])
    emit(d, "paddr_wrap", ent, [g[0], phdr(PT_LOAD, 5, 0, VBASE, M64 - 0xFFF, 0, 0x2000)])
    emit(d, "vaddr_wrap", ent, [g[0], phdr(PT_LOAD, 5, 0, M64 - 0xFFF, 0x208000, 0, 0x2000)])
    emit(d, "offset_wrap", ent, [phdr(PT_LOAD, 5, M64 - 0xFF, 0x100000, 0x100000, 0x200, 0x4000)])
    emit(d, "over_ceiling", ent, [g[0], phdr(PT_LOAD, 5, 0, VBASE, 512 * 1024 * 1024 - 0x1000, 0, 0x2000)])
    emit(d, "wrong_min", ent, [g[1]])
    emit(d, "entry_in_rw", VBASE + 0x508000, g)
    emit(d, "entry_outside", VBASE + 0xA00000, g)
    emit(d, "zero_memsz", ent, [phdr(PT_LOAD, 5, 0, 0x100000, 0x100000, 0, 0)])


main()
