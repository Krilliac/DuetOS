#!/usr/bin/env python3
# DuetOS AML bytecode fuzz seed generator.
#
# WHAT  Emits DSDT tables (36-byte ACPI header + hand-encoded AML
#       body) whose body exercises the deep arms of the namespace
#       walker (kernel/acpi/aml.cpp) from cycle 1: Scope, Device,
#       Method, Name with Word/Byte/Package data, OperationRegion +
#       Field, and the \_S5 sleep package the AmlReadS5 decoder
#       parses. fuzz_aml serves each file as the DSDT.
#
# WHY   AmlNamespaceBuild only walks bytes past the 36-byte header,
#       and the recursive TermList decoder needs a valid PkgLength +
#       NameString prefix to reach HandleContainer / HandleMethod /
#       IndexFieldList. A random mutator almost never lands a valid
#       opcode+PkgLength+NameSeg run, so without seeds the walker
#       bails at the first byte. These seeds put the mutator on the
#       container recursion and the field-list / package decoders —
#       where the PkgLength-underflow class (fixed via this harness)
#       lived.
#
# NOTE  The walker does NOT validate the ACPI header checksum, so the
#       header here is plausible but not checksummed — only the body
#       matters.
#
# USAGE  python3 gen_aml_seeds.py <out_dir>

import os
import struct
import sys


def header(total_len: int) -> bytearray:
    h = bytearray(36)
    h[0:4] = b"DSDT"
    struct.pack_into("<I", h, 4, total_len)
    h[8] = 2  # revision (2 => 64-bit integers)
    h[10:16] = b"DUETOS"
    h[16:24] = b"DUETDSDT"
    struct.pack_into("<I", h, 24, 1)
    h[28:32] = b"DUET"
    struct.pack_into("<I", h, 32, 1)
    return h


def nameseg(s: str) -> bytes:
    # 4-char NameSeg, '_'-padded, leading char A-Z or '_'.
    s = (s + "____")[:4]
    return s.encode("ascii")


def pkg(body: bytes) -> bytes:
    # PkgLength covers itself + body: one byte below 64, two below 4096.
    n = len(body) + 1
    if n < 0x40:
        return bytes([n]) + body
    n += 1
    assert n < 0x1000, "seed body too long for a 2-byte PkgLength"
    return bytes([0x40 | (n & 0x0F), n >> 4]) + body


def name_byte(seg: str, value: int) -> bytes:
    # NameOp NameSeg BytePrefix data
    return bytes([0x08]) + nameseg(seg) + bytes([0x0A, value & 0xFF])


def name_word(seg: str, value: int) -> bytes:
    # NameOp NameSeg WordPrefix data(2)
    return bytes([0x08]) + nameseg(seg) + bytes([0x0B]) + struct.pack("<H", value & 0xFFFF)


def method(seg: str, args: int, body: bytes = b"") -> bytes:
    # MethodOp PkgLength NameSeg MethodFlags TermList
    return bytes([0x14]) + pkg(nameseg(seg) + bytes([args & 0x07]) + body)


def scope(name: bytes, body: bytes) -> bytes:
    # ScopeOp PkgLength NameString TermList
    return bytes([0x10]) + pkg(name + body)


def device(seg: str, body: bytes = b"") -> bytes:
    # ExtOpPrefix DeviceOp PkgLength NameSeg TermList
    return bytes([0x5B, 0x82]) + pkg(nameseg(seg) + body)


def opregion(seg: str, space: int, offset: int, length: int) -> bytes:
    # ExtOpPrefix OpRegionOp NameSeg RegionSpace RegionOffset RegionLen
    return (bytes([0x5B, 0x80]) + nameseg(seg) + bytes([space & 0xFF, 0x0A, offset & 0xFF, 0x0A, length & 0xFF]))


def field(region: str, flags: int, units: bytes) -> bytes:
    # ExtOpPrefix FieldOp PkgLength NameSeg(region) FieldFlags FieldList
    return bytes([0x5B, 0x81]) + pkg(nameseg(region) + bytes([flags & 0xFF]) + units)


def s5_package() -> bytes:
    # Name(\_S5_, Package(){0,0,0,0}) — the soft-off sleep values.
    pkg_body = bytes([0x04, 0x00, 0x00, 0x00, 0x00])  # numelem + 4×ZeroOp
    return bytes([0x08, 0x5C]) + nameseg("_S5") + bytes([0x12]) + pkg(pkg_body)


def build(body: bytes) -> bytes:
    total = 36 + len(body)
    return bytes(header(total)) + body


def eval_tables() -> bytes:
    # A DSDT whose methods use what the interpreter implements, followed by an
    # SSDT that adds a method to the same scope (fuzz_aml splits the input at
    # the DSDT's length field).
    local0, local1, arg0 = b"\x60", b"\x61", b"\x68"
    one, zero = b"\x01", b"\x00"

    def block(op: int, body: bytes) -> bytes:
        return bytes([op]) + pkg(body)

    loop = (b"\x70" + zero + local0                                          # Store(0, Local0)
            + block(0xA2, b"\x95" + local0 + b"\x0a\x09"                     # While (LLess(Local0, 9))
                    + b"\x72" + local0 + one + local0                        # Add
                    + block(0xA0, b"\x93" + local0 + b"\x0a\x05" + b"\xa5")  # If (LEqual) Break
                    + block(0xA1, b"\x75" + local1))                         # Else Increment
            + b"\xa4" + local0)                                             # Return
    bst = b"\xa4\x12" + pkg(b"\x04" + b"\x0a\x01" + b"\x0b\x34\x12" + b"\x0c\x78\x56\x34\x12" + b"\xff")
    buf = (b"\x70\x11" + pkg(b"\x0a\x08" + b"DUETSEED") + local0               # Buffer(8)
           + b"\xa4\x87" + local0)                                           # SizeOf
    call = b"\xa4\x72" + nameseg("LOOP") + b"\x78" + arg0 + b"\x0a\x03" + local1 + local1 + local1
    ec = (opregion("ECOR", 0x03, 0x00, 0xFF) + field("ECOR", 0x01, nameseg("ECB0") + b"\x08" + nameseg("ECB1") + b"\x04")
          + method("_LID", 0, b"\x70\x0a\x05" + nameseg("ECB1") + b"\xa4" + nameseg("ECB0")))
    dev = device("EC0_", ec + method("LOOP", 0, loop) + method("_BST", 0, bst) + method("SIZE", 0, buf)
                 + method("CALL", 1, call)
                 + method("NTFY", 0, b"\x86\x5c\x2e" + nameseg("_SB") + nameseg("EC0_") + b"\x0a\x80"
                          + b"\x5b\x22\x0a\x01"))
    dsdt = build(scope(bytes([0x5C]) + nameseg("_SB"), dev + name_word("LINK", 0x55AA)))
    ssdt = bytearray(build(scope(bytes([0x5C]) + nameseg("_SB"), method("_PTS", 1, b"\xa4" + arg0))))
    ssdt[0:4] = b"SSDT"
    return dsdt + bytes(ssdt)


def main() -> None:
    out = sys.argv[1] if len(sys.argv) > 1 else "corpus/aml"
    os.makedirs(out, exist_ok=True)

    seeds = {}

    # Minimal: a single Name(WORD, 0x1234).
    seeds["name_word.bin"] = build(name_word("WORD", 0x1234))

    # Scope(\_SB_) { Method(TEST,0), Name(BYTE,0x42) }.
    sb = scope(bytes([0x5C]) + nameseg("_SB"), method("TEST", 0) + name_byte("BYTE", 0x42))
    seeds["scope_method.bin"] = build(sb)

    # _S5 sleep package — drives the AmlReadS5 decoder.
    seeds["s5.bin"] = build(s5_package())

    # OperationRegion + Field: NamedField unit indexing.
    reg = opregion("GPE0", 0x01, 0x00, 0x08)  # SystemIO, 8 bytes
    units = nameseg("BIT0") + bytes([0x01])   # one 1-bit NamedField
    fld = field("GPE0", 0x01, units)
    seeds["opregion_field.bin"] = build(reg + fld)

    # Rich: a device tree mixing every construct, nested one level.
    inner = (
        device("PCI0", name_byte("ADR_", 0x00) + method("_STA", 0))
        + opregion("DBG0", 0x00, 0x10, 0x04)
        + field("DBG0", 0x00, nameseg("DBGB") + bytes([0x20]))
    )
    rich = scope(bytes([0x5C]) + nameseg("_SB"), inner) + s5_package()
    seeds["rich_tree.bin"] = build(rich)

    seeds["eval.bin"] = eval_tables()

    # A method behind 20 names. fuzz_aml_eval runs 16 objects per input and
    # byte 9 (the checksum) picks them: 1 = from the 17th on.
    late = b"".join(name_byte(f"N{i:03d}", i) for i in range(20))
    late = bytearray(build(late + method("LATE", 0, b"\xa4\x72\x0a\x05\x0a\x03\x00")))
    late[9] = 1
    seeds["late_method.bin"] = bytes(late)

    # The table ends inside CondRefOf: the method body is the last thing in it.
    seeds["condref_end.bin"] = build(method("LAST", 0, b"\x5b\x12"))

    # Objects the evaluator is asked for: names and methods that need
    # themselves, and a computed region whose offset is its own field.
    def hid(body: bytes) -> bytes:
        return bytes([0x08]) + nameseg("_HID") + body

    def sb(body: bytes) -> bytes:
        return scope(bytes([0x5C]) + nameseg("_SB"), body)

    def path(dev: str) -> bytes:  # \\_SB_.<dev>._HID
        return bytes([0x5C, 0x2F, 0x03]) + nameseg("_SB") + nameseg(dev) + nameseg("_HID")

    seeds["hid_int.bin"] = build(sb(device("PCI0", hid(bytes([0x0C, 0x41, 0xD0, 0x0A, 0x03])))))
    seeds["hid_self.bin"] = build(sb(device("PCI0", hid(nameseg("_HID")))))
    seeds["hid_pair.bin"] = build(sb(device("DEVA", hid(path("DEVB"))) + device("DEVB", hid(path("DEVA")))))
    seeds["hid_package.bin"] = build(sb(device("PCI0", hid(bytes([0x12]) + pkg(bytes([0x02]) + nameseg("_HID") * 2)))))
    seeds["hid_method.bin"] = build(
        sb(device("PCI0", method("_HID", 0, bytes([0xA4, 0x72]) + nameseg("_HID") * 2 + bytes([0x00]))))
    )
    seeds["hid_while.bin"] = build(
        sb(device("PCI0", method("_HID", 0, bytes([0xA2]) + pkg(bytes([0x01, 0xA2]) + pkg(bytes([0x01, 0x75, 0x60]))))))
    )
    region = bytes([0x5B, 0x80]) + nameseg("REGN") + bytes([0x00]) + nameseg("FLDN") + bytes([0x0A, 0x04])
    seeds["crs_region.bin"] = build(
        sb(
            device("PCI0", method("_CRS", 0, bytes([0xA4]) + nameseg("FLDN")))
            + region
            + field("REGN", 0x01, nameseg("FLDN") + bytes([0x08]))
        )
    )

    for name, data in seeds.items():
        open(os.path.join(out, name), "wb").write(data)
    print(f"seeded {out}: {len(os.listdir(out))} files")


if __name__ == "__main__":
    main()
