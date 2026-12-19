#!/usr/bin/env python3
# Seeds for fuzz_bcm_fw: synthetic Broadcom b43-style firmware record
# streams (8-byte header: type 'u' ucode / 'p' pcm / 'i' iv, version, two
# pad bytes, big-endian payload size). Payloads are filler: no vendor
# firmware is embedded.
# USAGE  python3 gen_bcm_fw_seeds.py <out_dir>

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _seeds as S

UCODE, PCM, IV = 0x75, 0x70, 0x69


def rec(t, payload, version=1, declared=None):
    n = len(payload) if declared is None else declared
    return bytes([t, version, 0, 0]) + struct.pack(">I", n) + payload


def main():
    d = S.out_dir("bcm_fw")
    three = rec(UCODE, b"\xaa" * 32) + rec(PCM, b"\xbb" * 16) + rec(IV, b"\xcc" * 8)
    seeds = {
        "three_records": three,
        "ucode_only": rec(UCODE, b"\x01" * 64),
        "empty_payload": rec(IV, b""),
        "ten_records_drop": b"".join(rec(UCODE, b"\x00" * 4) for _ in range(10)),
        "duplicate_types": rec(UCODE, b"\x01" * 4) + rec(UCODE, b"\x02" * 4) + rec(PCM, b"\x03" * 4),
        "size_past_eof": rec(UCODE, b"\x00" * 8, declared=0x1000),
        "size_ffffffff": rec(PCM, b"\x00" * 8, declared=0xFFFFFFFF),
        "second_bad_type": rec(UCODE, b"\x00" * 8) + rec(0x41, b"\x00" * 8),
        "bad_first_type": rec(0x41, b"\x00" * 8),
        "short_header": three[:7],
        "trailing_partial_header": three + b"\x75\x01\x00",
        "trailing_zeros": three + bytes(8),
    }
    for name, data in seeds.items():
        S.write(d, name, data)


if __name__ == "__main__":
    main()
