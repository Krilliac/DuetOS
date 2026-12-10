#!/usr/bin/env python3
# DuetOS USB4 / Thunderbolt DROM + Router Config + ConnMgr + PCIe NHI
# fuzz seed generator.
#
# WHAT  Emits corpus seeds covering every mode (0..7) of `fuzz_usb4.cpp`:
#       - Valid v2 DROM with CRC-8 + CRC-32, Lane 40G bonded + PCIe/DP/USB3
#         adapter entries + Vendor/Product generic strings + DP hint
#       - Truncated / duplicate-adapter / malformed DROM buffers
#       - Valid 10-dword Router Configuration Space + multi-depth route strings
#       - Usb4ConnMgr bytecode driving Host/Device routers, PCIe/DP/USB3 tunnels,
#         bandwidth overcommit, teardown, and hot-unplug subtree cleanup
#       - PCIe device records mixing USB4 NHI (0x0C/0x03/0x40), xHCI (0x30),
#         bridges, valid 256 KiB 64-bit BAR0, and undersized BARs
#       - NHI MMIO register dword streams and synthetic telemetry formatting.
#
# USAGE  python3 gen_usb4_seeds.py <out_dir>

import os
import struct
import sys
import zlib


def drom_crc8(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 0x80:
                crc = ((crc << 1) ^ 0x07) & 0xFF
            else:
                crc = (crc << 1) & 0xFF
    return crc


def build_drom(entries: bytes, version: int = 2, vendor_id: int = 0x8086, device_id: int = 0x9A1B) -> bytes:
    buf = bytearray(32 + len(entries))
    for i in range(16):
        buf[i] = 0x40 + i
    buf[16] = drom_crc8(bytes(buf[:16]))
    buf[17] = version
    struct.pack_into("<H", buf, 18, len(buf))
    struct.pack_into("<H", buf, 20, vendor_id)
    struct.pack_into("<H", buf, 22, device_id)
    struct.pack_into("<I", buf, 28, 0x3F)  # Gen2|Gen3|DualLane|PCIe|DP|USB3
    buf[32:] = entries
    crc32 = zlib.crc32(bytes(buf[:24]) + bytes(buf[28:])) & 0xFFFFFFFF
    struct.pack_into("<I", buf, 24, crc32)
    return bytes(buf)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <out_dir>", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)

    # Full valid v2 DROM entries:
    #   Adapter 1: Lane 40G bonded (len=4, hdr=1, type=1, caps=0x01|(3<<1))
    #   Adapter 5: PcieUp (type=3)
    #   Adapter 6: DpOut (type=5)
    #   Adapter 7: Usb3Up (type=7)
    #   Generic 0x81: VendorName "DuetOS"
    #   Generic 0x82: ProductName "USB4Dock"
    #   Generic 0x83: DP preferred adapter = 6
    valid_entries = (
        bytes([4, 1, 1, 0x07])
        + bytes([4, 5, 3, 0x00])
        + bytes([4, 6, 5, 0x00])
        + bytes([4, 7, 7, 0x00])
        + bytes([2 + 6, 0x81]) + b"DuetOS"
        + bytes([2 + 8, 0x82]) + b"USB4Dock"
        + bytes([3, 0x83, 6])
    )
    drom_valid = build_drom(valid_entries)
    drom_dup_adapter = build_drom(bytes([4, 1, 1, 0x07, 4, 1, 3, 0x00]))
    drom_truncated = drom_valid[:20]

    # Mode 1: Router Config Space (10 dwords) at depth 2 (route 0x0301)
    router_cs = struct.pack(
        "<10I",
        (0x2421 << 16) | 0x1B21,    # CS0: vendor/device
        (0x01 << 16) | (12 << 8) | 1,  # CS1: upstream=1, max_adapter=12, rev=1
        0x00000301,                 # CS2: route_lo = 0x0301
        (2 << 24) | 0x000000,       # CS3: depth=2, route_hi=0
        0x40,                       # CS4: USB4 v2.0
        0x01,                       # CS5: TMU enabled
        0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00,
    )

    # Mode 2: Usb4ConnMgr planner bytecode (12 bytes per op)
    connmgr_script = (
        struct.pack("<BBBBII", 0, 0, 0, 0, (0x9A1B << 16) | 0x8086, 0)       # AddHostRouter
        + struct.pack("<BBBBII", 2, 1, 1, 0x03, 0x00, 0)                     # Host adp 1: Lane 40G bonded
        + struct.pack("<BBBBII", 2, 5, 2, 0x00, 0x00, 0)                     # Host adp 5: PcieDown
        + struct.pack("<BBBBII", 2, 6, 4, 0x00, 0x00, 0)                     # Host adp 6: DpIn
        + struct.pack("<BBBBII", 2, 7, 6, 0x00, 0x00, 0)                     # Host adp 7: Usb3Down
        + struct.pack("<BBBBII", 1, 1, 2, 0x01, 0x01, (0x2421 << 16) | 0x1B21)  # AddDeviceRouter route=0x01
        + struct.pack("<BBBBII", 2, 5, 3, 0x00, 0x01, 0)                     # Dev adp 5: PcieUp
        + struct.pack("<BBBBII", 2, 6, 5, 0x00, 0x01, 0)                     # Dev adp 6: DpOut
        + struct.pack("<BBBBII", 2, 7, 7, 0x00, 0x01, 0)                     # Dev adp 7: Usb3Up
        + struct.pack("<BBBBII", 3, 5, 5, 0x00, 0x01, (8000 << 16) | 8000)   # CreateTunnel PCIe 16G/16G
        + struct.pack("<BBBBII", 3, 6, 6, 0x01, 0x01, (250 << 16) | 6000)    # CreateTunnel DP 12G/500M
        + struct.pack("<BBBBII", 3, 7, 7, 0x02, 0x01, (2000 << 16) | 2000)   # CreateTunnel USB3 4G/4G
        + struct.pack("<BBBBII", 6, 0, 0, 0x00, 0x01, 0)                     # FindRouter/FindPath
        + struct.pack("<BBBBII", 4, 0, 0, 0x00, 0x00, 0)                     # TeardownTunnel
        + struct.pack("<BBBBII", 5, 0, 0, 0x00, 0x01, 0)                     # HotUnplugRouter(0x01)
    )

    # Mode 3: PCI scan & BAR0 probe records (28 bytes each)
    pci_nhi_rec = struct.pack(
        "<BBBBIIIIII",
        0, 13, 2, 0,
        (0x9A1B << 16) | 0x8086,              # vendor/device
        (0x0C << 24) | (0x03 << 16) | (0x40 << 8) | 0x01,  # USB4 NHI
        0x00000000,                           # type-0 endpoint
        0x80000004, 0x00000001, 0xFFFC0004,   # 64-bit 256 KiB MMIO BAR0
    )
    pci_xhci_rec = struct.pack(
        "<BBBBIIIIII",
        0, 13, 0, 0,
        (0x9A13 << 16) | 0x8086,
        (0x0C << 24) | (0x03 << 16) | (0x30 << 8) | 0x01,  # xHCI (must reject)
        0x00000000,
        0x80000004, 0x00000000, 0xFFFF0004,
    )

    # Mode 4: Fuzzed NHI MMIO dword stream
    # Probe reads: host_cap_bits=16, fw_ready=(1<<31)
    # InitRings readback: tx_ctrl=(3<<30), rx_ctrl=(3<<30)
    # Doorbells & polls: healthy prod/cons & ring_ctrl & int_status
    nhi_mmio_stream = struct.pack(
        "<16I",
        16, 0x80000000,           # Probe: host_cap, fw_ready
        0xC0000000, 0xC0000000,   # InitRings: tx_ctrl, rx_ctrl
        0x00010001, 0x00010001,   # SubmitTx verify, PostRx verify
        0xC0000000, 0xC0000000,   # Poll: tx_ctrl, rx_ctrl
        0x00010001, 0x00010001,   # Poll: tx_prod_cons, rx_prod_cons
        0x00000003,               # Poll: int_status
        0x00020002, 0x00020002,
        0xC0000000, 0xC0000000,
        0xFFFFFFFF,               # Device absent trigger
    )

    # Mode 5: Synthetic NHI + ConnMgr + Telemetry formatter
    synth_tel_seed = bytes([16, 0x01, 4, 8, 16, 0]) + connmgr_script

    seeds = {
        "00_drom_valid_v2_full.bin": bytes([0]) + drom_valid,
        "01_drom_truncated.bin": bytes([0]) + drom_truncated,
        "02_drom_duplicate_adapter.bin": bytes([0]) + drom_dup_adapter,
        "03_router_cs_and_routes.bin": bytes([1]) + router_cs,
        "04_connmgr_tunnels_hotunplug.bin": bytes([2]) + connmgr_script,
        "05_pci_scan_nhi_vs_xhci.bin": bytes([3]) + pci_nhi_rec + pci_xhci_rec + struct.pack("<I", 0xFFFFFFFF),
        "06_nhi_fuzz_mmio_rings.bin": bytes([4]) + nhi_mmio_stream,
        "07_nhi_synth_telemetry.bin": bytes([5]) + synth_tel_seed,
        "08_drom_to_connmgr.bin": bytes([6]) + drom_valid,
        "09_combined_sweep.bin": bytes([7]) + drom_valid,
    }

    for name, payload in seeds.items():
        with open(os.path.join(out_dir, name), "wb") as fh:
            fh.write(payload)

    print(f"gen_usb4_seeds: wrote {len(seeds)} seeds to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
