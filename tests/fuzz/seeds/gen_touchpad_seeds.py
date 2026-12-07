#!/usr/bin/env python3
# DuetOS Precision Touchpad (HID Usage Page 0x0D / PTP) fuzz seed generator.
#
# WHAT  Emits valid corpus seeds covering all 7 modes of tests/fuzz/fuzz_touchpad.cpp:
#         Mode 0: Valid HID PTP report descriptors (2-finger bit-packed, 5-finger
#                 standard, and signed unaligned axes)
#         Mode 1: Length-prefixed PTP descriptor + bit-packed multi-frame reports
#         Mode 2: Raw bit-packed HID reports for the canonical 2-finger layout
#         Mode 3: 50-byte wire PTP reports (1F pointer, 2F scroll/pinch, 3F/4F swipe)
#         Mode 4: Synthesized TouchpadConfig + TouchpadFrame sequence
#         Mode 5: CompositorGestureConfig + TouchpadEvent stream (all event kinds)
#         Mode 6: TouchpadHidManager register + report ingest + unregister payload
#
# WHY   HID report descriptors and multi-frame multitouch sequences require coherent
#       TLV items and frame headers to reach the deep decoder, palm-rejection, and
#       gesture-translation paths from cycle 1.
#
# USAGE  python3 gen_touchpad_seeds.py [out_dir]

import os
import struct
import sys


def pack_bits_le(buf: bytearray, bit_offset: int, bit_size: int, value: int) -> None:
    for i in range(bit_size):
        abs_bit = bit_offset + i
        byte_idx = abs_bit >> 3
        bit_in_byte = abs_bit & 7
        if byte_idx < len(buf):
            if (value >> i) & 1:
                buf[byte_idx] |= (1 << bit_in_byte)
            else:
                buf[byte_idx] &= ~(1 << bit_in_byte)


def ptp_finger_collection_12bit() -> bytes:
    # 52 bits per finger: Tip(1) + Conf(1) + ID(6) + X(12) + Y(12) + W(10) + H(10)
    return bytes([
        0x09, 0x22,              # Usage (Finger)
        0xA1, 0x02,              # Collection (Logical)
        0x09, 0x42,              #   Usage (Tip Switch)
        0x09, 0x47,              #   Usage (Confidence)
        0x15, 0x00,              #   Logical Minimum (0)
        0x25, 0x01,              #   Logical Maximum (1)
        0x75, 0x01,              #   Report Size (1)
        0x95, 0x02,              #   Report Count (2)
        0x81, 0x02,              #   Input (Data, Var, Abs)
        0x09, 0x51,              #   Usage (Contact Identifier)
        0x25, 0x3F,              #   Logical Maximum (63)
        0x75, 0x06,              #   Report Size (6)
        0x95, 0x01,              #   Report Count (1)
        0x81, 0x02,              #   Input (Data, Var, Abs)
        0x05, 0x01,              #   Usage Page (Generic Desktop)
        0x09, 0x30,              #   Usage (X)
        0x26, 0x00, 0x08,        #   Logical Maximum (2048)
        0x75, 0x0C,              #   Report Size (12)
        0x95, 0x01,              #   Report Count (1)
        0x81, 0x02,              #   Input (Data, Var, Abs)
        0x09, 0x31,              #   Usage (Y)
        0x26, 0x00, 0x05,        #   Logical Maximum (1280)
        0x75, 0x0C,              #   Report Size (12)
        0x95, 0x01,              #   Report Count (1)
        0x81, 0x02,              #   Input (Data, Var, Abs)
        0x05, 0x0D,              #   Usage Page (Digitizers)
        0x09, 0x48,              #   Usage (Width)
        0x09, 0x49,              #   Usage (Height)
        0x26, 0xFF, 0x03,        #   Logical Maximum (1023)
        0x75, 0x0A,              #   Report Size (10)
        0x95, 0x02,              #   Report Count (2)
        0x81, 0x02,              #   Input (Data, Var, Abs)
        0xC0,                    # End Collection (Finger)
    ])


def canonical_2finger_descriptor() -> bytes:
    header = bytes([
        0x05, 0x0D,              # Usage Page (Digitizers)
        0x09, 0x05,              # Usage (Touch Pad)
        0xA1, 0x01,              # Collection (Application)
        0x85, 0x04,              #   Report ID (4)
    ])
    finger = ptp_finger_collection_12bit()
    trailer = bytes([
        0x09, 0x56,              #   Usage (Scan Time)
        0x15, 0x00,              #   Logical Minimum (0)
        0x27, 0xFF, 0xFF, 0x00, 0x00,
        0x75, 0x10,              #   Report Size (16)
        0x95, 0x01,              #   Report Count (1)
        0x81, 0x02,              #   Input (Data, Var, Abs)
        0x09, 0x54,              #   Usage (Contact Count)
        0x25, 0x05,              #   Logical Maximum (5)
        0x75, 0x04,              #   Report Size (4)
        0x95, 0x01,              #   Report Count (1)
        0x81, 0x02,              #   Input (Data, Var, Abs)
        0x05, 0x09,              #   Usage Page (Button)
        0x09, 0x01,              #   Usage (Button 1)
        0x25, 0x01,              #   Logical Maximum (1)
        0x75, 0x01,              #   Report Size (1)
        0x95, 0x01,              #   Report Count (1)
        0x81, 0x02,              #   Input (Data, Var, Abs)
        0x75, 0x03,              #   Report Size (3)
        0x95, 0x01,              #   Report Count (1)
        0x81, 0x03,              #   Input (Const, Var, Abs)
        0x85, 0x02,              #   Report ID (2) - Feature
        0x05, 0x0D,              #   Usage Page (Digitizers)
        0x09, 0x55,              #   Usage (Contact Count Maximum)
        0x25, 0x05,              #   Logical Maximum (5)
        0x75, 0x08,              #   Report Size (8)
        0x95, 0x01,              #   Report Count (1)
        0xB1, 0x02,              #   Feature (Data, Var, Abs)
        0xC0,                    # End Collection
    ])
    return header + finger + finger + trailer


def standard_5finger_descriptor() -> bytes:
    header = bytes([
        0x05, 0x0D, 0x09, 0x05, 0xA1, 0x01, 0x85, 0x01,
    ])
    finger_16b = bytes([
        0x05, 0x0D, 0x09, 0x22, 0xA1, 0x02,
        0x09, 0x42, 0x09, 0x47,
        0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x02, 0x81, 0x02,
        0x09, 0x51, 0x25, 0x3F, 0x75, 0x06, 0x95, 0x01, 0x81, 0x02,
        0x05, 0x01, 0x09, 0x30,
        0x15, 0x00, 0x26, 0x00, 0x10, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
        0x09, 0x31, 0x26, 0x00, 0x0A, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
        0x05, 0x0D, 0x09, 0x48, 0x09, 0x49,
        0x26, 0x00, 0x0A, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02,
        0xC0,
    ])
    trailer = bytes([
        0x05, 0x0D, 0x09, 0x56, 0x15, 0x00, 0x27, 0xFF, 0xFF, 0x00, 0x00,
        0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
        0x09, 0x54, 0x25, 0x05, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
        0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01,
        0x75, 0x01, 0x95, 0x03, 0x81, 0x02,
        0x75, 0x05, 0x95, 0x01, 0x81, 0x03,
        0xC0,
    ])
    return header + (finger_16b * 5) + trailer


def signed_unaligned_descriptor() -> bytes:
    # Single-finger descriptor without Report ID, with 3-bit leading padding and
    # signed 11-bit X/Y (-500..500).
    return bytes([
        0x05, 0x0D, 0x09, 0x05, 0xA1, 0x01,
        0x75, 0x03, 0x95, 0x01, 0x81, 0x03,  # 3-bit constant padding
        0x09, 0x22, 0xA1, 0x02,
        0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
        0x05, 0x01, 0x09, 0x30, 0x09, 0x31,
        0x16, 0x0C, 0xFE,  # Logical Minimum (-500)
        0x26, 0xF4, 0x01,  # Logical Maximum (+500)
        0x75, 0x0B, 0x95, 0x02, 0x81, 0x02,  # 11-bit X, 11-bit Y
        0xC0,
        0x05, 0x0D, 0x09, 0x54, 0x15, 0x00, 0x25, 0x01, 0x75, 0x04, 0x95, 0x01, 0x81, 0x02,
        0x75, 0x02, 0x95, 0x01, 0x81, 0x03,  # 2-bit trailing pad -> 32 bits total
        0xC0,
    ])


def encode_canonical_report(contacts, scan_time: int, button: bool) -> bytes:
    out = bytearray(17)
    out[0] = 0x04  # Report ID
    payload = bytearray(16)
    for idx, (cid, tip, conf, x, y, w, h) in enumerate(contacts[:2]):
        base = idx * 52
        pack_bits_le(payload, base + 0, 1, 1 if tip else 0)
        pack_bits_le(payload, base + 1, 1, 1 if conf else 0)
        pack_bits_le(payload, base + 2, 6, cid & 0x3F)
        pack_bits_le(payload, base + 8, 12, x & 0xFFF)
        pack_bits_le(payload, base + 20, 12, y & 0xFFF)
        pack_bits_le(payload, base + 32, 10, w & 0x3FF)
        pack_bits_le(payload, base + 42, 10, h & 0x3FF)
    pack_bits_le(payload, 104, 16, scan_time & 0xFFFF)
    pack_bits_le(payload, 120, 4, len(contacts) & 0xF)
    pack_bits_le(payload, 124, 1, 1 if button else 0)
    out[1:] = payload
    return bytes(out)


def encode_wire_ptp_report(contacts, scan_time: int, button: bool, report_id: int = 1) -> bytes:
    buf = bytearray(50)
    buf[0] = report_id & 0xFF
    for idx, (cid, tip, conf, x, y, w, h) in enumerate(contacts[:5]):
        off = 1 + idx * 9
        flags = ((cid & 0x3F) << 2) | (1 if tip else 0) | (2 if conf else 0)
        buf[off] = flags
        struct.pack_into("<hhhh", buf, off + 1, x, y, w, h)
    struct.pack_into("<H", buf, 46, scan_time & 0xFFFF)
    buf[48] = len(contacts) & 0xFF
    buf[49] = 1 if button else 0
    return bytes(buf)


def build_canonical_report_stream() -> bytes:
    frames = [
        # 1F pointer move
        encode_canonical_report([(1, True, True, 900, 600, 40, 40)], 100, False),
        encode_canonical_report([(1, True, True, 912, 608, 40, 40)], 200, False),
        encode_canonical_report([], 300, False),
        # 2F scroll
        encode_canonical_report([(1, True, True, 800, 500, 40, 40), (2, True, True, 1100, 500, 40, 40)], 400, False),
        encode_canonical_report([(1, True, True, 800, 540, 40, 40), (2, True, True, 1100, 540, 40, 40)], 500, False),
        encode_canonical_report([], 600, False),
        # 2F pinch zoom
        encode_canonical_report([(1, True, True, 900, 600, 40, 40), (2, True, True, 1100, 600, 40, 40)], 700, False),
        encode_canonical_report([(1, True, True, 840, 600, 40, 40), (2, True, True, 1160, 600, 40, 40)], 800, False),
        encode_canonical_report([], 900, False),
    ]
    return b"".join(frames)


def build_wire_ptp_stream() -> bytes:
    frames = [
        # 1F move + tap
        encode_wire_ptp_report([(1, True, True, 2000, 1200, 80, 80)], 100, False),
        encode_wire_ptp_report([(1, True, True, 2015, 1190, 80, 80)], 200, False),
        encode_wire_ptp_report([], 300, False),
        # 3F swipe right
        encode_wire_ptp_report(
            [(1, True, True, 1600, 1200, 80, 80), (2, True, True, 2000, 1200, 80, 80), (3, True, True, 2400, 1200, 80, 80)],
            400,
            False,
        ),
        encode_wire_ptp_report(
            [(1, True, True, 1950, 1200, 80, 80), (2, True, True, 2350, 1200, 80, 80), (3, True, True, 2750, 1200, 80, 80)],
            550,
            False,
        ),
        encode_wire_ptp_report([], 650, False),
    ]
    return b"".join(frames)


def build_mode4_frames_seed() -> bytes:
    cfg = struct.pack("<hhhhHHBBBB", 4096, 2560, 256, 96, 10000, 200, 24, 36, 240, 240)
    f0 = struct.pack("<BHB", 1, 100, 0) + struct.pack("<Bhhhh", (1 << 2) | 3, 2000, 1200, 80, 80)
    f1 = struct.pack("<BHB", 1, 200, 0) + struct.pack("<Bhhhh", (1 << 2) | 3, 2020, 1210, 80, 80)
    f2 = struct.pack("<BHB", 0, 250, 0)
    return bytes([4]) + cfg + f0 + f1 + f2


def build_mode5_events_seed() -> bytes:
    gcfg = struct.pack("<HBBhh", 192, 0, 0, 8, 25)
    events = [
        struct.pack("<BBBBiii", 1, 1, 0, 0, 16, -12, 0),    # PointerMove
        struct.pack("<BBBBiii", 2, 1, 0, 0, 0, 0, 0),       # TapClick(1)
        struct.pack("<BBBBiii", 2, 2, 0, 0, 0, 0, 0),       # TapClick(2)
        struct.pack("<BBBBiii", 3, 2, 0, 0, 4, 12, 0),      # Scroll2F
        struct.pack("<BBBBiii", 3, 2, 0, 0, 8, 20, 0),      # Scroll2F
        struct.pack("<BBBBiii", 4, 2, 0, 0, 0, 0, 40),      # PinchZoom(+)
        struct.pack("<BBBBiii", 4, 2, 0, 0, 0, 0, -50),     # PinchZoom(-)
        struct.pack("<BBBBiii", 5, 3, 1, 0, 0, 0, 0),       # Swipe3F Left
        struct.pack("<BBBBiii", 5, 3, 2, 0, 0, 0, 0),       # Swipe3F Right
        struct.pack("<BBBBiii", 5, 3, 3, 0, 0, 0, 0),       # Swipe3F Up
        struct.pack("<BBBBiii", 5, 3, 4, 0, 0, 0, 0),       # Swipe3F Down
        struct.pack("<BBBBiii", 6, 4, 1, 0, 0, 0, 0),       # Swipe4F Left
        struct.pack("<BBBBiii", 6, 4, 2, 0, 0, 0, 0),       # Swipe4F Right
        struct.pack("<BBBBiii", 6, 4, 3, 0, 0, 0, 0),       # Swipe4F Up
        struct.pack("<BBBBiii", 6, 4, 4, 0, 0, 0, 0),       # Swipe4F Down
    ]
    return bytes([5]) + gcfg + b"".join(events)


def main() -> None:
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "corpus/touchpad"
    os.makedirs(out_dir, exist_ok=True)

    desc2 = canonical_2finger_descriptor()
    desc5 = standard_5finger_descriptor()
    desc_signed = signed_unaligned_descriptor()
    canon_reports = build_canonical_report_stream()

    seeds = {
        "mode0_ptp_desc_2finger.bin": bytes([0]) + desc2,
        "mode0_ptp_desc_5finger.bin": bytes([0]) + desc5,
        "mode0_ptp_desc_signed_unaligned.bin": bytes([0]) + desc_signed,
        "mode1_desc_and_reports.bin": bytes([1]) + struct.pack("<H", len(desc2)) + desc2 + canon_reports,
        "mode2_canonical_hid_reports.bin": bytes([2]) + canon_reports,
        "mode3_wire_ptp_reports.bin": bytes([3]) + build_wire_ptp_stream(),
        "mode4_frames_and_cfg.bin": build_mode4_frames_seed(),
        "mode5_gesture_events.bin": build_mode5_events_seed(),
        "mode6_manager_lifecycle.bin": bytes([6]) + struct.pack("<H", len(desc2)) + desc2 + canon_reports,
    }

    for name, payload in seeds.items():
        if len(payload) > 4096:
            raise ValueError(f"seed {name} exceeds 4096-byte harness cap ({len(payload)} bytes)")
        with open(os.path.join(out_dir, name), "wb") as fp:
            fp.write(payload)

    print(f"seeded {out_dir}: {len(seeds)} files")


if __name__ == "__main__":
    main()
