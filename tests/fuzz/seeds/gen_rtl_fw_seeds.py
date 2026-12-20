#!/usr/bin/env python3
# Seeds for fuzz_rtl_fw: synthetic Realtek 32-byte firmware headers
# (signature, category/function, version, date, RAM-code size, SVN index)
# followed by filler payload. No vendor firmware is embedded.
# USAGE  python3 gen_rtl_fw_seeds.py <out_dir>

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _seeds as S

SIGS = {
    "8192c": 0x88C0, "8192d": 0x92D0, "8723b": 0x5300, "8821": 0x8821, "8812": 0x8812,
    "8814": 0x8814, "8822b": 0x88B0, "8852a": 0x8852, "8723d": 0x53D0,
}


def image(sig, payload_size, ramcode=None, total=None):
    rc = payload_size if ramcode is None else ramcode
    hdr = struct.pack("<HBBHBBBBBBHH", sig, 1, 2, 0x4321, 0x12, 0x34, 5, 1, 0x12, 0x30, rc & 0xFFFF, 0)
    hdr += struct.pack("<I", 0xCAFEBABE) + bytes(12)
    assert len(hdr) == 32
    body = bytes((i & 0xFF) for i in range(payload_size))
    out = hdr + body
    return out if total is None else out[:total]


def main():
    d = S.out_dir("rtl_fw")
    seeds = {}
    for name, sig in SIGS.items():
        seeds["sig_" + name] = image(sig, 256)
    seeds["ramcode_kib_scaled"] = image(0x88B0, 8192, ramcode=8)
    seeds["size_mismatch"] = image(0x8852, 64, ramcode=60000)
    seeds["ramcode_zero"] = image(0x8821, 100, ramcode=0)
    seeds["tol_edge_4096"] = image(0x8821, 5000, ramcode=904)
    seeds["header_only"] = image(0x88C0, 0)
    seeds["unknown_sig"] = image(0x1234, 64)
    seeds["short_header"] = image(0x88C0, 0)[:31]
    seeds["truncated_payload"] = image(0x8814, 512, total=32 + 100)
    for name, data in seeds.items():
        S.write(d, name, data)


if __name__ == "__main__":
    main()
