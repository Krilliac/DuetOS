#!/usr/bin/env python3
# DuetOS FAT32 fuzz seed generator.
#
# WHAT  Emits a structurally-valid FAT32 volume image so fuzz_fat32
#       gets past the BPB sanity gate (0xAA55 sig, "FAT32" marker,
#       512-B sectors, non-zero geometry, root_cluster >= 2) and
#       actually exercises gpt.cpp's... err, fat32.cpp's FAT-chain
#       walk + root-directory snapshot loop on mutated input.
#
# WHY   Random bytes never form a valid BPB, so without a seed the
#       FAT/dir walker (the part with cluster-index arithmetic over
#       attacker offsets) is never reached.
#
# USAGE  python3 gen_fat32_seeds.py <out_dir>

import os
import struct
import sys

SS = 512
RESERVED = 32
NUM_FATS = 2
FAT_SECTORS = 1
ROOT_CLUSTER = 2
NSEC = 64                       # 32 KiB image
DATA_START = RESERVED + NUM_FATS * FAT_SECTORS  # 34
EOC = 0x0FFFFFFF


def boot_sector():
    s = bytearray(SS)
    s[0:3] = b"\xeb\x58\x90"                      # jmp + nop
    s[3:11] = b"DUETOS  "                          # OEM
    struct.pack_into("<H", s, 11, SS)              # bytes_per_sector
    s[13] = 1                                      # sectors_per_cluster
    struct.pack_into("<H", s, 14, RESERVED)        # reserved_sectors
    s[16] = NUM_FATS                               # num_fats
    struct.pack_into("<H", s, 17, 0)               # root entries (0 on FAT32)
    struct.pack_into("<H", s, 19, 0)               # total16 (0 -> use total32)
    s[21] = 0xF8                                   # media
    struct.pack_into("<I", s, 32, NSEC)            # total_sectors_32
    struct.pack_into("<I", s, 36, FAT_SECTORS)     # fat_size_32
    struct.pack_into("<I", s, 44, ROOT_CLUSTER)    # root_cluster
    s[82:90] = b"FAT32   "                          # fs type marker
    s[510] = 0x55
    s[511] = 0xAA
    return bytes(s)


def fat_sector():
    f = bytearray(SS)
    struct.pack_into("<I", f, 0, 0x0FFFFFF8)        # FAT[0] media
    struct.pack_into("<I", f, 4, EOC)               # FAT[1]
    struct.pack_into("<I", f, 8, EOC)               # FAT[2] = root, single cluster
    return bytes(f)


def root_dir_cluster():
    # One short 8.3 entry then an end-of-directory marker (0x00).
    c = bytearray(SS)
    c[0:11] = b"HELLO   TXT"
    c[11] = 0x20                                    # ATTR_ARCHIVE
    struct.pack_into("<H", c, 26, 0)                # first cluster lo
    struct.pack_into("<I", c, 28, 0)                # file size
    # c[32] stays 0x00 -> end of directory
    return bytes(c)


def build():
    img = bytearray(NSEC * SS)
    img[0:SS] = boot_sector()
    img[RESERVED * SS:(RESERVED + 1) * SS] = fat_sector()                  # FAT0 @ LBA 32
    img[(RESERVED + 1) * SS:(RESERVED + 2) * SS] = fat_sector()            # FAT1 @ LBA 33
    img[DATA_START * SS:(DATA_START + 1) * SS] = root_dir_cluster()        # cluster 2 @ LBA 34
    return bytes(img)


def dirent(name, attr, cluster, size):
    e = bytearray(32)
    e[0:11] = name
    e[11] = attr
    struct.pack_into("<H", e, 20, cluster >> 16)
    struct.pack_into("<H", e, 26, cluster & 0xFFFF)
    struct.pack_into("<I", e, 28, size)
    return bytes(e)


def lfn(long_name, short):
    # One 13-character long-name slot in front of its 8.3 record.
    csum = 0
    for b in short:
        csum = (((csum & 1) << 7) + (csum >> 1) + b) & 0xFF
    u = (long_name + "\0").ljust(13, "\uffff").encode("utf-16-le")
    return bytes([0x41]) + u[0:10] + bytes([0x0F, 0, csum]) + u[10:22] + b"\0\0" + u[22:26]


def build_rich(owned):
    # Root (clusters 2 -> 9) with a long name, a two-cluster file (3 -> 4), a
    # subdirectory (5) that holds a file (6). `owned` sets the DuetOS serial,
    # so the kernel mounts it writable and the operation script runs.
    img = bytearray(NSEC * SS)
    boot = bytearray(boot_sector())
    struct.pack_into("<I", boot, 67, 0xCAFEBABE if owned else 0x12345678)
    boot[71:82] = b"DUETOS     " if owned else b"STICK      "
    struct.pack_into("<H", boot, 48, 1)               # FSInfo sector
    img[0:SS] = boot
    info = bytearray(SS)
    info[0:4], info[484:488] = b"RRaA", b"rrAa"
    struct.pack_into("<II", info, 488, 20, 10)
    info[510:512] = b"\x55\xaa"
    img[SS:2 * SS] = info
    fat = bytearray(SS)
    for i, v in enumerate((0x0FFFFFF8, EOC, 9, 4, EOC, EOC, EOC, 0, 0, EOC)):
        struct.pack_into("<I", fat, i * 4, v)
    for f in range(NUM_FATS):
        img[(RESERVED + f) * SS:(RESERVED + f + 1) * SS] = fat
    root = (dirent(b"DUETOS     ", 0x08, 0, 0) + dirent(b"HELLO   TXT", 0x20, 3, 700)
            + lfn("Read me.data", b"README~1DAT") + dirent(b"README~1DAT", 0x20, 0, 0)
            + dirent(b"SUB        ", 0x10, 5, 0) + b"\xe5" + bytes(31))
    for i in range(16 - len(root) // 32 + 2):          # spill into cluster 9
        root += dirent(b"FILE%02d  BIN" % i, 0x20, 0, 0)
    sub = (dirent(b".          ", 0x10, 5, 0) + dirent(b"..         ", 0x10, 0, 0)
           + dirent(b"INNER   TXT", 0x20, 6, 5))

    def put(cluster, data):
        off = (DATA_START + cluster - 2) * SS
        img[off:off + len(data)] = data

    put(2, root[:SS])
    put(9, root[SS:])
    put(3, b"duet" * 128)
    put(4, b"os" * 94)
    put(5, sub)
    put(6, b"inner")
    return bytes(img)


# Operation scripts (fuzz_fat32.cpp RunScript): op, path selector, u16 length.
SCRIPTS = {
    "create": bytes([0, 0]) + b"\x20\x03" + bytes([1, 0]) + b"\x00\x02" + bytes([8, 0]) + b"\x10\x00\x64\x00",
    "tree": bytes([4, 1]) + b"\0\0" + bytes([0, 0x82]) + b"\x40\x00" + bytes([3, 3]) + b"\0\0",
    "rename": bytes([6, 3]) + b"\0\0" + bytes([1]) + bytes([7, 1]) + b"\0\0" + bytes([3]) + bytes([2, 3]) + b"\x10\0",
}


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "corpus/fat32"
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "valid.fat32"), "wb") as fh:
        fh.write(build())
    for label, owned in (("owned", True), ("foreign", False)):
        with open(os.path.join(out, "rich-%s.fat32" % label), "wb") as fh:
            fh.write(build_rich(owned))
    for label, script in SCRIPTS.items():
        with open(os.path.join(out, "script-%s.fat32" % label), "wb") as fh:
            fh.write(build_rich(True) + script)
    print(f"seeded {out}: {len(os.listdir(out))} files")


if __name__ == "__main__":
    main()
