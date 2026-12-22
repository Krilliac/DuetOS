#!/usr/bin/env python3
# Seeds for fuzz_fwtables: one valid table per parser (byte 0 = selector:
# 0 DMAR, 1 IVRS, 2 SMBIOS, 3 Multiboot2). Layouts: Intel VT-d spec 8.1,
# AMD IOMMU spec 5.2, DMTF DSP0134, Multiboot2 spec 3.6. All values made up.

import struct

from _seeds import le16, le32, le64, out_dir, write


def acpi(sig, body):
    t = bytearray(sig + le32(36 + len(body)) + b"\x01\x00" + b"DUETOS" + b"DUETSEED"
                  + le32(1) + b"DUET" + le32(1) + body)
    t[9] = (-sum(t)) & 0xFF
    return bytes(t)


def scope(kind, enum_id, bus, path):
    return bytes([kind, 6 + len(path), 0, 0, enum_id, bus]) + bytes(path)


def remap(kind, fixed, scopes):
    body = fixed + b"".join(scopes)
    return le16(kind) + le16(4 + len(body)) + body


def dmar():
    body = bytes([38, 1]) + bytes(10)
    body += remap(0, bytes([0, 0]) + le16(0) + le64(0xFED90000), [scope(1, 0, 0, [2, 0])])
    body += remap(0, bytes([1, 0]) + le16(0) + le64(0xFED91000),
                  [scope(3, 2, 0xF0, [31, 0]), scope(4, 0, 0, [31, 0, 1, 1])])
    body += remap(1, le16(0) + le16(0) + le64(0x7B800000) + le64(0x7FFFFFFF), [scope(1, 0, 0, [2, 0])])
    body += remap(4, bytes(3) + b"\x01" + b"\\_SB.I2C0\0", [])
    return acpi(b"DMAR", body)


def ivhd(kind, ext):
    entries = b"\x03\x08\x00\x00" + b"\x04\xff\xff\x00"
    fixed = le16(0x0002) + le16(0x40) + le64(0xFEB80000) + le16(0) + le16(0) + le32(0x80048F6E)
    if ext:
        fixed += le64(0x58F77EF22294ADE) + le64(0)
    return bytes([kind, 0xB0]) + le16(4 + len(fixed) + len(entries)) + fixed + entries


def ivrs():
    body = le32(0x00203040) + bytes(8)
    body += ivhd(0x10, False) + ivhd(0x11, True) + ivhd(0x40, True)
    body += bytes([0x22, 8]) + le16(32) + le16(8) + le16(0x18) + bytes(8) + le64(0x100000) + le64(0x2000)
    return acpi(b"IVRS", body)


def smbios_struct(kind, handle, formatted, strings):
    s = bytes([kind, 4 + len(formatted)]) + le16(handle) + formatted
    return s + (b"".join(x + b"\0" for x in strings) if strings else b"\0") + b"\0"


def smbios_table():
    return (smbios_struct(0, 0, bytes([1, 2]) + bytes(18), [b"Duet", b"1.0"])
            + smbios_struct(1, 1, bytes([1, 2, 3, 4]) + bytes(19), [b"Duet", b"Seed", b"v1", b"sn"])
            + smbios_struct(17, 2, bytes(36), [])
            + smbios_struct(127, 3, b"", []))


def smbios3_entry():
    e = bytearray(b"_SM3_\0\x18\x03\x04\x00\x01\x00" + le32(256) + le64(0xE0000))
    e[5] = (-sum(e)) & 0xFF
    return bytes(e) + bytes(8)


def smbios2_entry():
    e = bytearray(b"_SM_\0\x1f\x02\x08" + le16(64) + bytes(6) + b"_DMI_\0" + le16(256) + le32(0xE0000)
                  + le16(4) + b"\x28")
    e[21] = (-sum(e[16:31])) & 0xFF
    e[4] = (-sum(e)) & 0xFF
    return bytes(e) + bytes(1)


def mb2_tag(kind, body):
    t = le32(kind) + le32(8 + len(body)) + body
    return t + bytes(-len(t) % 8)


def multiboot2():
    mmap = le32(24) + le32(0)
    for base, length, kind in ((0, 0x9FC00, 1), (0x100000, 0x7FF00000, 1), (0xFEC00000, 0x1000, 2)):
        mmap += le64(base) + le64(length) + le32(kind) + le32(0)
    body = mb2_tag(1, b"autologin=1\0") + mb2_tag(6, mmap)
    body += mb2_tag(8, le64(0xE0000000) + le32(4096) + le32(1024) + le32(768) + bytes([32, 1, 0, 0]))
    body += mb2_tag(15, b"RSD PTR " + bytes(28)) + mb2_tag(0, b"")
    return struct.pack("<II", 8 + len(body), 0) + body


def main():
    d = out_dir("fwtables")
    write(d, "dmar", b"\x00" + dmar())
    write(d, "ivrs", b"\x01" + ivrs())
    write(d, "smbios-table", b"\x02" + smbios_table())
    write(d, "smbios3-entry", b"\x02" + smbios3_entry())
    write(d, "smbios2-entry", b"\x02" + smbios2_entry())
    write(d, "multiboot2", b"\x03" + multiboot2())


if __name__ == "__main__":
    main()
