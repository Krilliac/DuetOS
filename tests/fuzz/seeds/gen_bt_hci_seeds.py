#!/usr/bin/env python3
# DuetOS Bluetooth HCI + HID fuzz seed generator.
#
# WHAT  Emits protocol-valid Bluetooth H4 HCI event packets (including
#       Command Complete, Command Status, Disconnection Complete, LE
#       Meta Advertising Report, Read_Local_Version, Read_BD_ADDR) and
#       ACL / L2CAP / ATT / HIDP keyboard frames (both single-packet
#       and fragmented START+CONT streams) matching `fuzz_bt_hci.cpp`'s
#       one-byte selector layout.
#
# WHY   HCI events nest H4 type (0x04) -> event code -> param_len ->
#       opcode/subevent bodies, while Bluetooth HID wraps HCI ACL ->
#       L2CAP (LE ATT or Classic PSM/CID) -> ATT/HIDP -> 8-byte boot
#       keyboard report. Seeding all 16 selector modes gets libFuzzer
#       past header length checks on cycle 1.
#
# USAGE  python3 gen_bt_hci_seeds.py <out_dir>

import os
import struct
import sys


def hci_event(ev_code: int, params: bytes) -> bytes:
    # Transport-stripped HCI event (byte 0 = event_code, byte 1 = plen; no H4 0x04 prefix).
    return bytes([ev_code, len(params)]) + params


def acl_frame(handle: int, pb: int, bc: int, l2cap_cid: int, sdu: bytes,
              l2cap_total_len: int | None = None,
              include_l2cap_hdr: bool = True) -> bytes:
    hdr_val = (handle & 0x0FFF) | ((pb & 0x03) << 12) | ((bc & 0x03) << 14)
    if include_l2cap_hdr:
        tot = len(sdu) if l2cap_total_len is None else l2cap_total_len
        payload = struct.pack("<HH", tot, l2cap_cid) + sdu
    else:
        payload = sdu
    return struct.pack("<HH", hdr_val, len(payload)) + payload


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <out_dir>", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)

    # Canonical transport-stripped HCI events (event code + len + payload; no H4 0x04 prefix).
    cmd_complete_ok = hci_event(
        0x0E,
        struct.pack("<BHB", 1, 0x0C03, 0x00),  # Reset complete, status=0
    )
    read_local_ver = hci_event(
        0x0E,
        struct.pack("<BHBBHBHH", 1, 0x1001, 0x00, 12, 0x0001, 0x0002, 12, 0x0003),
    )
    read_bd_addr = hci_event(
        0x0E,
        struct.pack("<BHB", 1, 0x1009, 0x00) + bytes([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]),
    )
    cmd_status = hci_event(
        0x0F,
        struct.pack("<BBH", 0x00, 1, 0x0405),
    )
    disconn_complete = hci_event(
        0x05,
        struct.pack("<BHB", 0x00, 0x0040, 0x13),
    )
    le_meta_adv = hci_event(
        0x3E,
        bytes([
            0x02,        # LE Advertising Report
            0x01,        # Num reports
            0x00,        # Event type ADV_IND
            0x00,        # Addr type public
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x05,        # Data length
            0x02, 0x01, 0x06, 0x02, 0x0A,
            0xC8,        # RSSI (-56 dBm)
        ]),
    )

    # Canonical ATT notification + indication with 8-byte boot keyboard report ('a' pressed).
    kbd_report_a = bytes([0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00])
    kbd_report_up = bytes([0x00] * 8)
    att_notify_a = bytes([0x1B, 0x2A, 0x00]) + kbd_report_a
    att_indicate_up = bytes([0x1D, 0x2A, 0x00]) + kbd_report_up
    # Classic HIDP DATA | INPUT (0xA1), Report ID 0x01, 8-byte boot report.
    hidp_input_a = bytes([0xA1, 0x01]) + kbd_report_a
    # ATT opcode followed by arbitrary payload too.
    l2cap_att_notify = struct.pack("<HH", len(att_notify_a), 0x0004) + att_notify_a

    # Multi-packet ACL stream: first fragment START (PB=0b10), second CONT (PB=0b01).
    full_l2cap = struct.pack("<HH", len(att_notify_a), 0x0004) + att_notify_a
    frag1 = struct.pack("<HH", 0x0040 | (0x02 << 12), 6) + full_l2cap[:6]
    frag2 = struct.pack("<HH", 0x0040 | (0x01 << 12), len(full_l2cap) - 6) + full_l2cap[6:]
    stream_two_frags = bytes([len(frag1)]) + frag1 + bytes([len(frag2)]) + frag2
    stream_press_release = (
        bytes([len(acl_frame(0x0040, 2, 0, 0x0004, att_notify_a))])
        + acl_frame(0x0040, 2, 0, 0x0004, att_notify_a)
        + bytes([len(acl_frame(0x0040, 2, 0, 0x0004, att_indicate_up))])
        + acl_frame(0x0040, 2, 0, 0x0004, att_indicate_up)
    )

    seeds = {
        "00_cpp_hci_cmd_complete.bin": bytes([0]) + cmd_complete_ok,
        "01_rust_hci_event_adv.bin": bytes([1]) + le_meta_adv,
        "02_rust_cmd_complete.bin": bytes([2]) + cmd_complete_ok,
        "03_rust_cmd_status.bin": bytes([3]) + cmd_status,
        "04_rust_disconn.bin": bytes([4]) + disconn_complete,
        "06_rust_local_ver.bin": bytes([6]) + read_local_ver[5:],
        "07_rust_bd_addr.bin": bytes([7]) + read_bd_addr[5:],
        "08_acl_le_notify.bin": bytes([8]) + acl_frame(0x0040, 2, 0, 0x0004, att_notify_a),
        "09_l2cap_att.bin": bytes([9]) + l2cap_att_notify,
        "10_le_att_report.bin": bytes([10, 0x2A, 0x00]) + att_notify_a,
        "11_classic_hidp.bin": bytes([11]) + hidp_input_a,
        "12_deliver_le_indicate.bin": bytes([12]) + acl_frame(0x0040, 2, 0, 0x0004, att_indicate_up),
        "12_deliver_classic_hidp.bin": bytes([12]) + acl_frame(0x0050, 2, 0, 0x0045, hidp_input_a),
        "13_deliver_fragmented_acl.bin": bytes([13]) + stream_two_frags,
        "13_deliver_press_release.bin": bytes([13]) + stream_press_release,
        "14_dyn_register_acl.bin": bytes([14, 0x43, 0x00, 0x31, 0x00]) + acl_frame(0x0043, 2, 0, 0x0004, att_notify_a),
        "15_combined_ver.bin": bytes([15]) + read_local_ver,
    }

    for name, payload in seeds.items():
        with open(os.path.join(out_dir, name), "wb") as fh:
            fh.write(payload)

    print(f"gen_bt_hci_seeds: wrote {len(seeds)} seeds to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
