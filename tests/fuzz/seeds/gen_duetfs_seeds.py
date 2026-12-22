#!/usr/bin/env python3
# Seeds for fuzz_duetfs: byte 0 picks the prepared volume (0..4) and, with its
# top three bits all set, leaves damaged checksums unrepaired; the rest is a
# script of records (see Script::Step in fuzz_duetfs.cpp).

import _seeds as s

VOLUMES = 5


def step(group, arg=0):
    return bytes([(arg << 3) | group])


def damage(where, at, word):
    return step(0) + bytes([where]) + at + word


def write(node, length, off=b"\x05\x00\x00", kind=0):
    return step(2) + bytes([node, length]) + off + bytes([kind])


def lookup(path, follow=0):
    return step(3, follow) + bytes([path])


def readdir(node, cap=31, start=0):
    return step(3, 4) + bytes([node, cap, start])


READ_ALL = (b"".join(lookup(p, p & 1) for p in range(16)) + b"".join(readdir(n) for n in (0, 1, 8)) +
            step(3, 3) + b"\x02\xff\x00\x00\x00" + step(3, 5) + b"\x04\x40" + step(3, 6) + b"\x02")
FSCK = step(7, 0)
REPAIR = step(7, 1)
SNAPSHOT = step(7, 2) + b"\x07"
RESTORE = step(7, 3)
READ_ONLY = step(7, 4)
REBOOT = step(7, 7)


def power_cut(writes):
    return step(7, 5) + bytes([writes])


def heap_dry(allocations):
    return step(7, 6) + bytes([allocations])


def names(op, *paths):
    return step(5, op) + bytes(paths)


CHURN = (names(0, 7) + names(1, 7) + names(5, 9, 2) + names(6, 2, 7) + names(7, 7, 3) + names(8, 3, 7) +
         names(3, 4) + names(3, 10) + names(3, 2) + names(9, 2) + b"\xa4\x01\x00\x40")
WRITES = (write(2, 200) + write(2, 0x90) + write(3, 0x8F, b"\x01\x03\x00") + write(2, 9, b"\x04\x01\x00") +
          write(3, 0xFF, b"\x03\x41\x00", 2) + step(6, 3) + b"\x02\x01\x02\x00" + step(6, 3) + b"\x03\x00\x00\x00")
XATTR = b"".join(step(6, 0) + bytes([2, op | (9 << 3)]) + b"user.test" + b"\x20" for op in (0, 1, 2, 3))

# One damaged field each: superblock, bitmap, node records, journal
# descriptor, snapshot slot, directory block.
DAMAGE = [
    damage(0, b"\x10", b"\x41"),
    damage(0, b"\x6c", b"\x02"),
    damage(1, b"\x04\x00", b"\x7f"),
    damage(2, b"\x02\x04", b"\x7f"),
    damage(2, b"\x02\x08", b"\x09"),
    damage(2, b"\x03\x64", b"\x5f"),
    damage(2, b"\x01\x0c", b"\x81"),
    damage(2, b"\x03\xa8", b"\x23"),
    damage(4, b"\x04", b"\x01"),
    damage(5, b"\x6c\x00", b"\x02"),
    damage(6, b"\x00\x04", b"\x1f"),
    damage(6, b"\x01\x10", b"\x3f"),
]


def main():
    out = s.out_dir("duetfs")
    for v in range(VOLUMES):
        head = bytes([v])
        s.write(out, "read-%d" % v, head + READ_ALL + FSCK)
        s.write(out, "churn-%d" % v, head + CHURN + FSCK + REPAIR)
        s.write(out, "write-%d" % v, head + WRITES + SNAPSHOT + WRITES + RESTORE + FSCK)
        s.write(out, "xattr-%d" % v, head + XATTR + FSCK)
        for cut in (0, 3, 9, 20):
            s.write(out, "cut-%d-%d" % (v, cut), head + CHURN[:4] + power_cut(cut) + CHURN + WRITES + REBOOT + FSCK)
        for n in (2, 12, 40):
            s.write(out, "heap-%d-%d" % (v, n), head + heap_dry(n) + WRITES[:21] + CHURN + REBOOT + FSCK)
    for i, d in enumerate(DAMAGE):
        for flags in (0x00, 0xE0):
            for v in (2, 3):
                s.write(out, "damage-%d-%02x-%d" % (i, flags, v),
                        bytes([flags | v]) + d + READ_ALL[:20] + FSCK + CHURN[:9] + REPAIR)
    s.write(out, "journal", b"\x02" + step(7, 9) + b"\x05\x16\x10\x00\x01" + READ_ONLY + READ_ALL + READ_ONLY + READ_ALL)


if __name__ == "__main__":
    main()
