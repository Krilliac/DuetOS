#!/usr/bin/env python3
# Shared helpers for the per-harness gen_<name>_seeds.py generators added
# by the L14 lane. The leading underscore keeps fuzz-all.sh's
# gen_<name>_seeds.py lookup from treating this file as a generator.
#
# Convention (same as gen_net_seeds.py): argv[1] is the output corpus
# directory; without it, corpus/<name> relative to tests/fuzz. Output is
# deterministic so reruns do not churn the corpus.

import os
import struct
import sys


def out_dir(name):
    return sys.argv[1] if len(sys.argv) > 1 else os.path.join("corpus", name)


def write(dirpath, label, data):
    os.makedirs(dirpath, exist_ok=True)
    final = os.path.join(dirpath, "seed-" + label)
    tmp = final + ".tmp"
    with open(tmp, "wb") as f:
        f.write(bytes(data))
    os.replace(tmp, final)


def le16(v):
    return struct.pack("<H", v & 0xFFFF)


def le32(v):
    return struct.pack("<I", v & 0xFFFFFFFF)


def le64(v):
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def be16(v):
    return struct.pack(">H", v & 0xFFFF)


def be32(v):
    return struct.pack(">I", v & 0xFFFFFFFF)


def mutants(data, offsets):
    """Yield (suffix, bytes): truncations at each offset and 0x00/0xFF/0x80
    byte-flip variants of the byte at each offset."""
    data = bytes(data)
    for off in offsets:
        if 0 <= off < len(data):
            yield ("trunc%d" % off, data[:off])
            for v in (0x00, 0xFF, 0x80):
                m = bytearray(data)
                m[off] = v
                yield ("flip%d_%02x" % (off, v), bytes(m))
