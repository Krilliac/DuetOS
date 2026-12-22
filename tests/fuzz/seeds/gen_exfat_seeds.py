#!/usr/bin/env python3
# DuetOS exFAT fuzz seed generator.
#
# WHAT  Emits a structurally-valid exFAT boot sector + reachable
#       (empty) root directory so fuzz_exfat gets past the
#       duetos_exfat Rust boot-sector parse + geometry derive and
#       exercises the C++ root-dir read + the Rust dirent-set
#       decoder on mutated input.
#
# WHY   Random bytes never carry the "EXFAT   " OEM id + 0xAA55
#       sig + the sane shift fields, so without a seed the
#       geometry / dirent path is never reached.
#
# USAGE  python3 gen_exfat_seeds.py <out_dir>

import os
import struct
import sys

SS = 512
NSEC = 128                       # 64 KiB image
CLUSTER_HEAP_OFF = 64            # sectors
ROOT_CLUSTER = 2                 # first data cluster


def boot_sector():
    s = bytearray(SS)
    s[0:3] = b"\xeb\x76\x90"                       # jump boot
    s[3:11] = b"EXFAT   "                           # OEM id (required)
    struct.pack_into("<Q", s, 0x40, 0)              # partition_offset
    struct.pack_into("<Q", s, 0x48, NSEC)           # volume_length (sectors)
    struct.pack_into("<I", s, 0x50, 32)             # fat_offset (sectors)
    struct.pack_into("<I", s, 0x54, 16)             # fat_length
    struct.pack_into("<I", s, 0x58, CLUSTER_HEAP_OFF)  # cluster_heap_offset
    struct.pack_into("<I", s, 0x5C, 32)             # cluster_count
    struct.pack_into("<I", s, 0x60, ROOT_CLUSTER)   # root_dir_first_cluster
    struct.pack_into("<I", s, 0x64, 0xCAFEBABE)     # volume_serial (kDuetOsVolumeSerial so ExfatProbe walks root dir)
    s[0x6C] = 9                                      # bytes_per_sector_shift (512)
    s[0x6D] = 0                                      # sectors_per_cluster_shift (1)
    s[0x6E] = 1                                      # number_of_fats
    s[510] = 0x55
    s[511] = 0xAA
    return bytes(s)


def boot_checksum(sectors_0_to_10):
    # Microsoft exFAT spec sec. 3.4 / kernel/fs/exfat_rust/src/lib.rs:
    # 32-bit rotate-right-1 wrapping-add over sectors 0..=10, skipping
    # VolumeFlags (bytes 106, 107) and PercentInUse (byte 112) in sector 0.
    s = 0
    for sec_idx in range(11):
        sec = sectors_0_to_10[sec_idx * SS:(sec_idx + 1) * SS]
        for i, b in enumerate(sec):
            if sec_idx == 0 and i in (106, 107, 112):
                continue
            s = ((((s & 1) << 31) | (s >> 1)) + b) & 0xFFFFFFFF
    return s


def set_checksum(entries):
    # Microsoft exFAT spec sec. 6.3.3 / kernel/fs/exfat_rust/src/lib.rs:
    # 16-bit rotate-right-1 wrapping-add over the contiguous dirent set,
    # skipping primary SetChecksum bytes 2 and 3.
    s = 0
    for i, b in enumerate(entries):
        if i == 2 or i == 3:
            continue
        s = ((((s & 1) << 15) | (s >> 1)) + b) & 0xFFFF
    return s


def root_dirent_set():
    # FILE (0x85) + StreamExt (0xC0) + FileName (0xC1) — the
    # canonical 3-slot set, so the Rust dirent decoder's secondary
    # walk + name accumulation is exercised, not just the
    # empty-dir early-out.
    blk = bytearray(SS)
    file_e = bytearray(32)
    file_e[0] = 0x85           # EXFAT_DIRENT_FILE, in-use (bit7 set)
    file_e[1] = 2              # secondary_count: StreamExt + 1 FileName
    file_e[4] = 0x20           # attributes (archive)
    stream_e = bytearray(32)
    stream_e[0] = 0xC0         # EXFAT_DIRENT_STREAM_EXT
    stream_e[0x03] = 4         # name_length (UTF-16 units)
    struct.pack_into("<I", stream_e, 0x14, 0)   # first_cluster
    struct.pack_into("<Q", stream_e, 0x18, 0)   # size_bytes
    name_e = bytearray(32)
    name_e[0] = 0xC1           # EXFAT_DIRENT_FILE_NAME
    name_e[2:10] = "test".encode("utf-16-le")
    dirent_set = file_e + stream_e + name_e
    struct.pack_into("<H", dirent_set, 2, set_checksum(dirent_set))
    blk[0:96] = dirent_set
    # blk[96] stays 0x00 -> end of directory
    return bytes(blk)


def build(rich):
    img = bytearray(NSEC * SS)
    img[0:SS] = boot_sector()
    csum = boot_checksum(img[0:11 * SS])
    csum_bytes = struct.pack("<I", csum)
    img[11 * SS:12 * SS] = csum_bytes * (SS // 4)
    # Root dir lives at cluster_heap_offset + (root-2)*spc = sector
    # CLUSTER_HEAP_OFF. Empty (zero-filled) seed = EOD at byte 0;
    # the rich seed carries a real FILE/Stream/Name dirent set.
    if rich:
        off = CLUSTER_HEAP_OFF * SS
        img[off:off + SS] = root_dirent_set()
    return bytes(img)


def file_set(name, attr, cluster, size, contiguous=False, valid=None):
    units = name.encode("utf-16-le")
    names = [units[i:i + 30].ljust(30, b"\0") for i in range(0, len(units), 30)]
    file_e = bytearray(32)
    file_e[0], file_e[1], file_e[4] = 0x85, 1 + len(names), attr
    stream = bytearray(32)
    stream[0], stream[1], stream[3] = 0xC0, 1 | (2 if contiguous else 0), len(name)
    struct.pack_into("<Q", stream, 0x08, size if valid is None else valid)
    struct.pack_into("<I", stream, 0x14, cluster)
    struct.pack_into("<Q", stream, 0x18, size)
    entries = bytes(file_e) + bytes(stream) + b"".join(b"\xc1\0" + n for n in names)
    return entries[:2] + struct.pack("<H", set_checksum(entries)) + entries[4:]


def build_tree(owned):
    # Bitmap (cluster 3), up-case table (4), a FAT-chained file (5 -> 7), a
    # contiguous one (8, 9), a subdirectory (10) with a long-named file (11).
    img = bytearray(NSEC * SS)
    boot = bytearray(boot_sector())
    if not owned:
        struct.pack_into("<I", boot, 0x64, 0x12345678)
    img[0:SS] = boot
    img[11 * SS:12 * SS] = struct.pack("<I", boot_checksum(img[0:11 * SS])) * (SS // 4)
    fat = [0xFFFFFFF8, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 7, 0, 0xFFFFFFFF, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF]
    struct.pack_into("<12I", img, 32 * SS, *fat)
    # 'a'..'z' -> 'A'..'Z', everything else identity through 0xFFFF runs.
    up = struct.pack("<HH", 0xFFFF, 0x61) + "".join(map(chr, range(0x41, 0x5B))).encode("utf-16-le")
    up += struct.pack("<HH", 0xFFFF, 0xFF85)
    csum = 0
    for b in up:
        csum = ((((csum & 1) << 31) | (csum >> 1)) + b) & 0xFFFFFFFF
    bitmap_e = b"\x81" + bytes(19) + struct.pack("<IQ", 3, 4)
    upcase_e = b"\x82" + bytes(3) + struct.pack("<I", csum) + bytes(12) + struct.pack("<IQ", 4, len(up))
    root = bitmap_e + upcase_e + file_set("hello.txt", 0x20, 5, 700) + file_set("run.bin", 0x20, 8, 1000, True)
    root += file_set("sub", 0x10, 10, 512)
    sub = file_set("a name that needs two slots.txt", 0x20, 11, 40)

    def put(cluster, data):
        off = (CLUSTER_HEAP_OFF + cluster - 2) * SS
        img[off:off + len(data)] = data

    put(2, root)
    put(3, struct.pack("<I", 0b1111101111))
    put(4, up)
    put(5, b"duet" * 128)
    put(8, b"contiguous" * 100)
    put(10, sub)
    put(11, b"inner")
    return bytes(img)


# Operation scripts (fuzz_exfat.cpp RunScript): op, path selector, u16 length.
SCRIPTS = {
    "create": bytes([0, 0]) + b"\x20\x03" + bytes([1, 0]) + b"\x00\x02" + bytes([2, 0]) + b"\x10\x00",
    "tree": bytes([3, 1]) + b"\0\0" + bytes([0, 0x82]) + b"\x40\x00" + bytes([1, 3]) + b"\x00\x04",
    "grow": bytes([1, 5]) + b"\x00\x08" + bytes([2, 5]) + b"\0\0" + bytes([4, 4]) + b"\x40\0" + bytes([9]),
}


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "corpus/exfat"
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "empty.exfat"), "wb") as fh:
        fh.write(build(rich=False))
    with open(os.path.join(out, "withfile.exfat"), "wb") as fh:
        fh.write(build(rich=True))
    for label, owned in (("owned", True), ("foreign", False)):
        with open(os.path.join(out, "tree-%s.exfat" % label), "wb") as fh:
            fh.write(build_tree(owned))
    for label, script in SCRIPTS.items():
        with open(os.path.join(out, "script-%s.exfat" % label), "wb") as fh:
            fh.write(build_tree(True) + script)
    print(f"seeded {out}: {len(os.listdir(out))} files")


if __name__ == "__main__":
    main()
