#!/usr/bin/env python3
# DuetOS PE fuzz seed generator.
#
# WHAT  Emits a handful of structurally-valid PE32+ images into an
#       output directory so libFuzzer's PE harness (fuzz_pe) starts
#       past the DOS/COFF prefix gate and actually exercises the
#       deep C++ directory walkers (ParseHeaders, PeReport's
#       import/reloc/TLS/load-config walks) instead of just the
#       "random bytes are not 'MZ'" rejection path.
#
# WHY   With no seed, ~all fuzz inputs die at BadDosMagic and the
#       interesting pe_loader.cpp code (the part with raw pointer
#       arithmetic over attacker offsets) is never reached. The
#       minimal PE mirrors the Rust crate's make_min_pe_image()
#       fixture; the real shipped windows-kill.exe (if present)
#       is the high-fidelity seed that has real imports/sections.
#
# USAGE  python3 gen_pe_seeds.py <out_dir>
#        (the Makefile's run-pe target calls this automatically)

import os
import struct
import sys

DOS_MAGIC = 0x5A4D
PE_SIG = 0x00004550
MACHINE_AMD64 = 0x8664
MACHINE_I386 = 0x014C
OPT_MAGIC_PE32PLUS = 0x020B
OPT_MAGIC_PE32 = 0x010B
PAGE_ALIGN = 0x1000


def min_pe(machine=MACHINE_AMD64, opt_magic=OPT_MAGIC_PE32PLUS, nsec=1):
    nt_base = 0x40
    opt_size = 112
    buf = bytearray(0x40)
    struct.pack_into("<H", buf, 0, DOS_MAGIC)
    struct.pack_into("<I", buf, 0x3C, nt_base)
    buf += struct.pack("<I", PE_SIG)
    # FileHeader: Machine, NumSections, TimeDateStamp, PtrToSym,
    # NumSyms, SizeOfOptionalHeader, Characteristics.
    buf += struct.pack("<H", machine)
    buf += struct.pack("<H", nsec)
    buf += struct.pack("<I", 0)
    buf += struct.pack("<I", 0)
    buf += struct.pack("<I", 0)
    buf += struct.pack("<H", opt_size)
    buf += struct.pack("<H", 0)
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, opt_magic)
    struct.pack_into("<I", opt, 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<Q", opt, 24, 0x0040_0000)  # ImageBase
    struct.pack_into("<I", opt, 32, PAGE_ALIGN)  # SectionAlignment
    struct.pack_into("<I", opt, 36, 512)  # FileAlignment
    struct.pack_into("<I", opt, 56, 0x1000)  # SizeOfImage
    struct.pack_into("<I", opt, 108, 0)  # NumberOfRvaAndSizes
    buf += opt
    buf += bytearray(40 * nsec)  # zero-extent section header(s)
    return bytes(buf)


# Section layout shared by the import / relocation / TLS seeds: headers
# in the first 0x400 bytes, one RW section at RVA 0x1000 (raw 0x400).
SEC_RVA = 0x1000
SEC_RAW = 0x400
SEC_SIZE = 0x1000
IMAGE_BASE = 0x0040_0000


def rich_pe(import_size=80, reloc=True, tls=True, delay=True, tail=0):
    """PE32+ with a 3-descriptor import table, a delay-import table, a
    DIR64 base-reloc block and a TLS directory (+ callback array).

    `tail` is the image's last byte. fuzz_pe phase B derives the relocation
    delta from it (0x10000 * (tail % 16)), so tail == 0 takes the
    zero-delta path and never reaches the relocation write path."""
    sec = bytearray(SEC_SIZE)
    sec[SEC_SIZE - 1] = tail

    def rva(off):
        return SEC_RVA + off

    def va(off):
        return IMAGE_BASE + rva(off)

    names = ["kernel32.dll", "api-ms-win-core-synch-l1-2-0.dll", "user32.dll"]
    for i, n in enumerate(names):
        off = 0x100 + 0x40 * i
        sec[off:off + len(n) + 1] = n.encode() + b"\0"
        # OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk
        struct.pack_into("<IIIII", sec, 20 * i, rva(0x400), 0, 0, rva(off), rva(0x440))
    # ILT/IAT entry -> hint/name "ExitProcess"
    struct.pack_into("<QQ", sec, 0x400, rva(0x500), 0)
    struct.pack_into("<QQ", sec, 0x440, rva(0x500), 0)
    sec[0x500:0x500 + 14] = b"\0\0ExitProcess\0"
    for i, n in enumerate(["advapi32.dll", "version.dll"]):
        off = 0x300 + 0x20 * i
        sec[off:off + len(n) + 1] = n.encode() + b"\0"
        # Attributes(RVA form), DllNameRVA, ModuleHandleRVA, IAT, INT, ...
        struct.pack_into("<IIIII", sec, 0x200 + 32 * i, 1, rva(off), rva(0x380), rva(0x440), rva(0x400))
    # One DIR64 block for page 0x1000: two fixups + a pad entry.
    struct.pack_into("<IIHHH", sec, 0x600, rva(0), 12, 0xA000 | 0x700, 0xA000 | 0x708, 0)
    struct.pack_into("<QQ", sec, 0x700, va(0x800), va(0x900))
    # TLS directory (PE32+): start, end, index, callbacks, zerofill, chars.
    struct.pack_into("<QQQQII", sec, 0x800, va(0x900), va(0x920), va(0x940), va(0x950), 0x10, 0)
    struct.pack_into("<QQ", sec, 0x950, va(0x100), 0)

    buf = bytearray(0x40)
    struct.pack_into("<H", buf, 0, DOS_MAGIC)
    struct.pack_into("<I", buf, 0x3C, 0x40)
    buf += struct.pack("<I", PE_SIG)
    buf += struct.pack("<HHIIIHH", MACHINE_AMD64, 1, 0, 0, 0, 240, 0x22)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, OPT_MAGIC_PE32PLUS)
    struct.pack_into("<I", opt, 16, rva(0x100))
    struct.pack_into("<Q", opt, 24, IMAGE_BASE)
    struct.pack_into("<I", opt, 32, PAGE_ALIGN)
    struct.pack_into("<I", opt, 36, 512)
    struct.pack_into("<I", opt, 56, 0x2000)
    struct.pack_into("<I", opt, 60, SEC_RAW)
    struct.pack_into("<I", opt, 108, 16)
    struct.pack_into("<II", opt, 112 + 1 * 8, rva(0), import_size)
    if reloc:
        struct.pack_into("<II", opt, 112 + 5 * 8, rva(0x600), 12)
    if tls:
        struct.pack_into("<II", opt, 112 + 9 * 8, rva(0x800), 40)
    if delay:
        struct.pack_into("<II", opt, 112 + 13 * 8, rva(0x200), 96)
    buf += opt
    sh = bytearray(40)
    sh[0:6] = b".rdata"
    struct.pack_into("<IIII", sh, 8, SEC_SIZE, SEC_RVA, SEC_SIZE, SEC_RAW)
    struct.pack_into("<I", sh, 36, 0xC0000040)
    buf += sh
    buf += bytearray(SEC_RAW - len(buf))
    buf += sec
    return bytes(buf)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "corpus/pe"
    os.makedirs(out, exist_ok=True)

    seeds = {
        "min_amd64.pe": min_pe(),
        "min_amd64_2sec.pe": min_pe(nsec=2),
        "min_i386.pe": min_pe(machine=MACHINE_I386, opt_magic=OPT_MAGIC_PE32),
        # Import / delay-import / DIR64 reloc / TLS walkers (phase A and B).
        "rich_imports_reloc_tls.pe": rich_pe(),
        # Non-zero trailing byte: a non-zero relocation delta, so the DIR64
        # fixups are actually written (ImageDirectWriteBytes / ReadLe).
        "rich_imports_reloc_tls_delta3.pe": rich_pe(tail=3),
        "rich_imports_reloc_tls_delta15.pe": rich_pe(tail=15),
        "rich_reloc_only_delta1.pe": rich_pe(import_size=0, tls=False, delay=False, tail=1),
        "rich_tls_only_delta2.pe": rich_pe(import_size=0, reloc=False, delay=False, tail=2),
        "rich_imports_only.pe": rich_pe(reloc=False, tls=False, delay=False),
        "rich_delay_only.pe": rich_pe(import_size=0, reloc=False, tls=False),
        # Import directory size claiming bytes past EOF: the walker must
        # stop at the size gate instead of reading the table.
        "rich_import_size_past_eof.pe": rich_pe(import_size=0x7FFFFFF0),
    }
    for name, data in seeds.items():
        with open(os.path.join(out, name), "wb") as fh:
            fh.write(data)

    # The shipped real PE is the richest seed (real imports,
    # sections, data directories). Symlink-free copy keeps the
    # corpus self-contained.
    real = os.path.join(
        os.path.dirname(__file__),
        "..", "..", "..",
        "userland", "apps", "windows_kill", "windows-kill.exe",
    )
    if os.path.isfile(real):
        with open(real, "rb") as src:
            with open(os.path.join(out, "windows-kill.exe"), "wb") as dst:
                dst.write(src.read())

    print(f"seeded {out}: {len(os.listdir(out))} files")


if __name__ == "__main__":
    main()
