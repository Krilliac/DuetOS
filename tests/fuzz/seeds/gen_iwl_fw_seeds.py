#!/usr/bin/env python3
# Seeds for fuzz_iwl_fw: synthetic Intel iwlwifi TLV ucode images (88-byte
# header: zero word, "IWL\n" magic, 64-byte name, version, build, 8 ignored
# bytes; then type/length/4-aligned TLV records). Payloads are filler: no
# vendor firmware is embedded or redistributed.
# USAGE  python3 gen_iwl_fw_seeds.py <out_dir>

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _seeds as S

MAGIC = 0x0A4C5749
TLV_INST, TLV_DATA, TLV_INIT, TLV_INIT_DATA = 1, 2, 3, 4
TLV_FLAGS, TLV_PHY_SKU, TLV_SEC_RT, TLV_SECURE_SEC_RT = 18, 23, 19, 24
TLV_NUM_OF_CPU, TLV_FW_VERSION, TLV_HW_TYPE = 27, 36, 58


def header(zero=0, magic=MAGIC):
    name = b"duetos-fuzz-ucode".ljust(64, b"\0")
    return struct.pack("<II", zero, magic) + name + struct.pack("<II", 0x12345678, 0xABCD) + bytes(8)


def tlv(t, payload, declared_len=None):
    n = len(payload) if declared_len is None else declared_len
    return struct.pack("<II", t, n) + payload + bytes(-len(payload) % 4)


def main():
    d = S.out_dir("iwl_fw")
    u32 = lambda v: struct.pack("<I", v)
    full = header() + b"".join([
        tlv(TLV_INST, b"\xaa" * 32), tlv(TLV_DATA, b"\xbb" * 16),
        tlv(TLV_INIT, b"\xcc" * 8), tlv(TLV_INIT_DATA, b"\xdd" * 4),
        tlv(TLV_FLAGS, u32(0x5)), tlv(TLV_NUM_OF_CPU, u32(2)), tlv(TLV_FW_VERSION, u32(0x00010002)),
        tlv(TLV_PHY_SKU, u32(0x3)), tlv(TLV_HW_TYPE, u32(0x10)),
        tlv(TLV_SEC_RT, b"\xee" * 12), tlv(TLV_SECURE_SEC_RT, b"\xff" * 12),
        tlv(0x7F, b"unknown-record"),
    ])
    seeds = {
        "full": full,
        "header_only": header(),
        "one_inst": header() + tlv(TLV_INST, b"\x01" * 5),
        "unaligned_len": header() + tlv(TLV_DATA, b"\x02" * 7) + tlv(TLV_INIT, b"\x03" * 3),
        "len_past_eof": header() + struct.pack("<II", TLV_INST, 0x1000) + b"\x00" * 8,
        "len_overflow": header() + struct.pack("<II", TLV_INST, 0xFFFFFFFC) + b"\x00" * 8,
        "len_ffffffff": header() + struct.pack("<II", TLV_DATA, 0xFFFFFFFF),
        "short_flags_tlv": header() + tlv(TLV_FLAGS, b"\x01\x02"),
        "bad_magic": header(magic=0x4C575049) + tlv(TLV_INST, b"\x00" * 4),
        "nonzero_first_word": header(zero=1) + tlv(TLV_INST, b"\x00" * 4),
        "short_header": header()[:87],
        "trailing_partial_tlv": full + b"\x01\x00\x00",
    }
    for name, data in seeds.items():
        S.write(d, name, data)


if __name__ == "__main__":
    main()
