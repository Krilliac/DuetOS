#!/usr/bin/env python3
# DuetOS SDHCI v3/v4 Controller + ADMA2 + Block-Device Adapter fuzz seed generator.
#
# WHAT  Emits corpus seeds covering every mode (0..7) of `fuzz_sdhci.cpp`:
#       - Raw SDHCI MMIO register streams (absent 0xFFFFFFFF, valid v4 caps)
#       - Capabilities + CSD v1.0 (SDSC) and CSD v2.0 (SDHC/SDXC) response words
#       - 32-bit and 64-bit ADMA2 scatter-gather segments (>64 KiB split,
#         unaligned addresses, >4 GiB addresses, descriptor overflow)
#       - Synthetic SdhciBlockDevice mount + single/multi-sector read/write,
#         LBA overflow & out-of-range bounds, write-protect refusal, surprise
#         eject, bounce-buffer fallback, and hot-reattach recovery.
#
# USAGE  python3 gen_sdhci_seeds.py <out_dir>

import os
import struct
import sys


def make_csd_v2(c_size: int) -> bytes:
    """Pack SDHCI R2 CSD v2.0 response words (bits [127:8] shifted right by 8)."""
    # CSD_STRUCTURE=1 at CSD[127:126] -> pos [119:118] -> word3 bits [23:22]
    # C_SIZE at CSD[69:48] -> pos [61:40] -> word1[29:8]
    w0 = 0
    w1 = (c_size & 0x3FFFFF) << 8
    w2 = 0
    w3 = (1 << 22)
    return struct.pack("<IIII", w0, w1, w2, w3)


def make_csd_v1(c_size: int, c_size_mult: int, read_bl_len: int) -> bytes:
    """Pack SDHCI R2 CSD v1.0 response words."""
    # CSD_STRUCTURE=0, READ_BL_LEN at CSD[83:80] -> pos [75:72] -> word2[11:8]
    # C_SIZE at CSD[73:62] -> pos [65:54] -> word1[31:22] | word2[1:0]
    # C_SIZE_MULT at CSD[49:47] -> pos [41:39] -> word1[9:7]
    w0 = 0
    w1 = ((c_size_mult & 0x7) << 7) | ((c_size & 0x3FF) << 22)
    w2 = ((c_size >> 10) & 0x3) | ((read_bl_len & 0xF) << 8)
    w3 = 0
    return struct.pack("<IIII", w0, w1, w2, w3)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <out_dir>", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)

    cap0_v4 = (200 << 8) | (1 << 19) | (1 << 21) | (1 << 24) | (1 << 26) | (1 << 27)
    cap1_v4 = (1 << 0) | (1 << 1)
    ver_v420 = 5

    # Mode 0: raw register stream (host_ver, cap0, cap1, sw_reset=0, clk_stable, present_state, normal_int)
    raw_reg_valid = (
        struct.pack("<HII", ver_v420, cap0_v4, cap1_v4)
        + struct.pack("<BHIHH", 0, 0x0002, (1 << 16) | (1 << 17) | (1 << 19), 0x0001, 0x0000)
        + b"\x00\x00\x01\x00" * 16
    )
    raw_reg_absent = b"\xFF" * 32

    # Mode 1: Capabilities + CSD v2.0 + CSD v1.0
    caps_csd_v2 = struct.pack("<IIH", cap0_v4, cap1_v4, ver_v420) + make_csd_v2(15)
    caps_csd_v1 = struct.pack("<IIH", (100 << 8) | (1 << 19) | (1 << 24), 0, 2) + make_csd_v1(2047, 2, 9)

    # Mode 2: ADMA2 scatter-gather segments (12 bytes each: u64 phys, u32 len)
    adma_segs_valid = (
        struct.pack("<QI", 0x00100000, 65536)          # exact 64 KiB -> len=0
        + struct.pack("<QI", 0x00200000, 131072)       # 128 KiB -> splits into 2 descs
        + struct.pack("<QI", 0x0000000180000000, 4096) # >4 GiB (32-bit rejects, 64-bit accepts)
    )
    adma_segs_bad = (
        struct.pack("<QI", 0x00100003, 512)            # misaligned address
        + struct.pack("<QI", 0xFFFFF000, 65536)        # 32-bit address wrap
    )

    # Mode 4: Synthetic block device script (4B header + 12B ops)
    # Header: is_sdhc=1, v4_64bit=1, force_ro=0, enable_bounce=1, use_phys_ovr=0
    synth_ops_sdhc = bytes([0x0B, 0x00, 0x00, 0x00]) + (
        struct.pack("<BBHQ", 1, 0, 1, 0)                      # Write 1 sector at LBA 0
        + struct.pack("<BBHQ", 0, 0, 4, 0)                    # Read 4 sectors at LBA 0
        + struct.pack("<BBHQ", 2, 0, 0, 0)                    # Flush (CMD13)
        + struct.pack("<BBHQ", 3, 0, 2, 2)                    # BlockOps vtable read/write/flush
        + struct.pack("<BBHQ", 0, 0, 0, 0)                    # Count=0 -> InvalidArg
        + struct.pack("<BBHQ", 0, 0, 8, 0xFFFFFFFFFFFFFFFF)   # LBA overflow -> OutOfRange
        + struct.pack("<BBHQ", 4, 0, 0, 0)                    # Toggle WP -> Poll
        + struct.pack("<BBHQ", 1, 0, 1, 0)                    # Write while WP -> WriteProtected
        + struct.pack("<BBHQ", 5, 0, 0, 0)                    # Eject card -> Faulted
        + struct.pack("<BBHQ", 0, 0, 1, 0)                    # Read while ejected -> CardEjected
        + struct.pack("<BBHQ", 6, 0, 0, 0)                    # HotReattach -> Ok
    )

    # Mode 4 variant: SDSC 32-bit v3 with bounce buffer and unaligned offsets
    synth_ops_sdsc = bytes([0x08, 0x00, 0x00, 0x00]) + (
        struct.pack("<BBHQ", 1, 1, 2, 0)      # Unaligned write -> bounce fallback
        + struct.pack("<BBHQ", 0, 3, 2, 0)    # Unaligned read -> bounce fallback
        + struct.pack("<BBHQ", 7, 0, 0, 0)    # Inject data CRC error
        + struct.pack("<BBHQ", 0, 0, 1, 0)    # Read with data error
    )

    seeds = {
        "00_raw_reg_valid.bin": bytes([0]) + raw_reg_valid,
        "01_raw_reg_absent_ff.bin": bytes([0]) + raw_reg_absent,
        "02_caps_csd_v2_sdhc.bin": bytes([1]) + caps_csd_v2,
        "03_caps_csd_v1_sdsc.bin": bytes([1]) + caps_csd_v1,
        "04_adma2_split_and_64bit.bin": bytes([2]) + adma_segs_valid,
        "05_adma2_misaligned_wrap.bin": bytes([2]) + adma_segs_bad,
        "06_blk_raw_reg_stream.bin": bytes([3, 0]) + raw_reg_valid,
        "07_synth_sdhc_io_wp_eject.bin": bytes([4]) + synth_ops_sdhc,
        "08_synth_sdsc_bounce_err.bin": bytes([4]) + synth_ops_sdsc,
        "09_lifecycle_bounce_v4.bin": bytes([5, 0x03, 0x02]),
        "10_lifecycle_bounce_v3.bin": bytes([5, 0x00, 0x01]),
        "11_combined_sweep.bin": bytes([7]) + caps_csd_v2 + adma_segs_valid,
    }

    for name, payload in seeds.items():
        with open(os.path.join(out_dir, name), "wb") as fh:
            fh.write(payload)

    print(f"gen_sdhci_seeds: wrote {len(seeds)} seeds to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
