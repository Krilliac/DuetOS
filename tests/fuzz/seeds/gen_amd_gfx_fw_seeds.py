#!/usr/bin/env python3
# DuetOS AMD GFX9+ microcode-image fuzz seed generator.
#
# WHAT  Emits synthetic AMD `gfx_firmware_header_v1_0` images
#       past the common-32-byte-header + 44-byte v1-gfx-header
#       gates. Two seeds for the v1 parser:
#         - v1_gfx.bin: full 44-byte gfx-v1 header + jump-table
#           that fits inside the payload (common-case shape
#           every real GFX9+ microcode image has).
#         - common_only.bin: 32-byte common header only (no v1
#           gfx fields) — exercises the side-band-image path
#           that some RLC variants follow.
#       plus one valid image per other format of amd_gfx_fw.cpp:
#       gfx v2, PSP table of contents v1 / v2, PSP firmware
#       header v1.3 / v2.0, DMCUB and SDMA v1 / v2 / v3.
#
# WHY   Without seeds the fuzzer wastes most of its budget on
#       bytes that bounce off the (size_bytes vs blob_size)
#       and (ucode_array_offset within blob) gates. Both seeds
#       satisfy the gates so the fuzzer immediately drives the
#       header self-consistency + ucode bound + jump-table
#       bound walkers.
#
# USAGE  python3 gen_amd_gfx_fw_seeds.py <out_dir>

import os
import struct
import sys


COMMON_HEADER_BYTES = 32
V1_GFX_HEADER_BYTES = 44


def make_image(header_size: int, payload: bytes, jt_offset_dwords: int = 0, jt_size_dwords: int = 0) -> bytes:
    ucode_size_bytes = len(payload)
    # Round payload up to 4 bytes if not already (parser requires
    # ucode_size_bytes to be a positive multiple of 4).
    assert ucode_size_bytes % 4 == 0
    ucode_array_offset = header_size
    size_bytes = header_size + ucode_size_bytes
    # Common-firmware-header (32 bytes).
    hdr = struct.pack(
        "<IIHHHHIIII",
        size_bytes,            # 0x00 size_bytes
        header_size,           # 0x04 header_size_bytes
        1, 0,                  # 0x08 header_version_major / minor
        9, 0,                  # 0x0C ip_version_major / minor (GFX9)
        0x01020304,            # 0x10 ucode_version
        ucode_size_bytes,      # 0x14 ucode_size_bytes
        ucode_array_offset,    # 0x18 ucode_array_offset
        0xDEADBEEF,            # 0x1C crc32 (declared, not verified)
    )
    if header_size >= V1_GFX_HEADER_BYTES:
        # v1 gfx-header tail (12 bytes): feature_version + jt_offset + jt_size
        hdr += struct.pack(
            "<III",
            0x00000001,        # 0x20 ucode_feature_version
            jt_offset_dwords,  # 0x24 jt_offset_dwords
            jt_size_dwords,    # 0x28 jt_size_dwords
        )
    assert len(hdr) == header_size, f"header size mismatch: {len(hdr)} != {header_size}"
    return hdr + payload


def versioned(major: int, minor: int, fields: list, payload: bytes, pad_to: int = 0) -> bytes:
    """Common header of version major.minor + u32 header fields + payload.

    A field written as a string names an offset: "end" is where the payload
    starts, "mid" its middle.
    """
    header_size = max(COMMON_HEADER_BYTES + 4 * len(fields), pad_to)
    where = {"end": header_size, "mid": header_size + len(payload) // 2}
    hdr = struct.pack("<IIHHHHIIII", header_size + len(payload), header_size, major, minor, 12, 0,
                      0x01020304, len(payload), header_size, 0)
    hdr += b"".join(struct.pack("<I", where.get(f, f)) for f in fields)
    return hdr.ljust(header_size, b"\x00") + payload


def psp_toc(version: int, entries: int) -> bytes:
    stride = 16 if version == 1 else 24
    data_at = 16 + entries * stride
    total = data_at + entries * 32
    out = struct.pack("<4sIII", b"$TOC", version, entries, total)
    for i in range(entries):
        out += struct.pack("<IIII", i + 1, 0x100 + i, data_at + i * 32, 32)
        if version == 2:
            out += struct.pack("<II", 1, i)
    return out + bytes(range(32)) * entries


def other_formats(payload: bytes) -> dict:
    half = len(payload) // 2
    desc = [0x10, 0, 32]  # version, offset in the payload, size
    return {
        "gfx_v2.bin": versioned(2, 0, [1, half, "end", half, "mid", 0x1000, 0], payload),
        "toc_v1.bin": psp_toc(1, 3),
        "toc_v2.bin": psp_toc(2, 2),
        "psp_v1_3.bin": versioned(1, 3, desc * 5, payload),
        "psp_v2.bin": versioned(2, 0, [2, 1, 0x10, 0, 32, 3, 0x11, 32, 64], payload),
        "dmcub.bin": versioned(1, 0, [half, half], payload),
        "sdma_v1.bin": versioned(1, 0, [1, 2, 4, 4], payload),
        "sdma_v2.bin": versioned(2, 0, [1, half, 4, 4, "mid", half, 4, 4], payload),
        "sdma_v3.bin": versioned(3, 0, [1, "end", half], payload),
    }


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "corpus/amd_gfx_fw"
    os.makedirs(out, exist_ok=True)

    # Full v1 gfx header with a 256-byte (64-dword) payload and a
    # jump-table at dwords 4..8 (well inside the payload).
    payload_dwords = 64
    payload = struct.pack("<I", 0xCAFEBABE) * payload_dwords
    open(os.path.join(out, "v1_gfx.bin"), "wb").write(
        make_image(V1_GFX_HEADER_BYTES, payload, jt_offset_dwords=4, jt_size_dwords=4))

    # 32-byte common header only — exercises the side-band-image path.
    open(os.path.join(out, "common_only.bin"), "wb").write(
        make_image(COMMON_HEADER_BYTES, payload))

    for name, image in other_formats(payload).items():
        open(os.path.join(out, name), "wb").write(image)

    print(f"seeded {out}: {len(os.listdir(out))} files")


if __name__ == "__main__":
    main()
