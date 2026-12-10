#!/usr/bin/env python3
# DuetOS RDP wire protocol + server FSM fuzz seed generator.
#
# WHAT  Emits valid wire PDUs and framebuffer tiles for every selector mode
#       (0..7) consumed by `tests/fuzz/fuzz_rdp.cpp`:
#         mode 0: TPKT + X.224 Connection Request / Confirm (with & without RDP Neg)
#         mode 1: MCS Connect-Initial / Connect-Response
#         mode 2: MCS AttachUser / ChannelJoin Request & Confirm
#         mode 3: BGRA32 & RGB565 raw and RLE framebuffer tiles (plus overrun edge)
#         mode 4: Direct ApplyRdpTileToFramebuffer descriptor + pixel payload
#         mode 5: Fast-Path keyboard scancode & pointer (move/button/wheel) input PDUs
#         mode 6: Length-prefixed full RdpServerSession handshake + Fast-Path stream
#         mode 7: Combined sweep / locked-session stream
#
# USAGE python3 gen_rdp_seeds.py <out_dir>

import os
import struct
import sys


def tpkt(payload: bytes) -> bytes:
    total = 4 + len(payload)
    return struct.pack(">BBH", 0x03, 0x00, total) + payload


def x224_conn(tpdu_type: int, dst_ref: int, src_ref: int,
              neg_type: int | None = None, protocols: int = 0) -> bytes:
    var = b""
    if neg_type is not None:
        var = struct.pack("<BBHI", neg_type, 0x00, 8, protocols)
    li = 6 + len(var)
    body = struct.pack(">BBHHB", li, tpdu_type, dst_ref, src_ref, 0x00) + var
    return tpkt(body)


def x224_data(payload: bytes) -> bytes:
    return tpkt(bytes([0x02, 0xF0, 0x80]) + payload)


def mcs_connect(is_response: bool, width: int, height: int, bpp: int,
                channels: list[int], result: int = 0) -> bytes:
    body = struct.pack(
        "<BBHHHHHI",
        result if is_response else 0,
        len(channels),
        width,
        height,
        bpp,
        8,
        2,
        65535,
    )
    for ch in channels:
        body += struct.pack("<H", ch)
    tag2 = 0x66 if is_response else 0x65
    ber = bytes([0x7F, tag2, len(body)]) + body
    return x224_data(ber)


def mcs_attach_user_req() -> bytes:
    return x224_data(bytes([0x28]))


def mcs_attach_user_cfm(initiator: int, result: int = 0) -> bytes:
    return x224_data(struct.pack(">BBH", 0x2E, result, initiator))


def mcs_channel_join_req(initiator: int, channel_id: int) -> bytes:
    return x224_data(struct.pack(">BHH", 0x38, initiator, channel_id))


def mcs_channel_join_cfm(initiator: int, channel_id: int, joined_id: int,
                         result: int = 0) -> bytes:
    return x224_data(struct.pack(">BBHHH", 0x3E, result, initiator, channel_id, joined_id))


def rdp_tile(x: int, y: int, w: int, h: int, encoding: int, payload: bytes) -> bytes:
    hdr = struct.pack("<HHHHBBHI", x, y, w, h, encoding, 0, 0, len(payload))
    return hdr + payload


def fastpath_input(events: list[bytes], force_two_byte_len: bool = False) -> bytes:
    ev_blob = b"".join(events)
    hdr0 = (len(events) & 0x0F) << 2
    if not force_two_byte_len and (2 + len(ev_blob) <= 127):
        total = 2 + len(ev_blob)
        return bytes([hdr0, total]) + ev_blob
    total = 3 + len(ev_blob)
    return bytes([hdr0, 0x80 | ((total >> 8) & 0x7F), total & 0xFF]) + ev_blob


def fp_key(scancode: int, kbd_flags: int = 0) -> bytes:
    return bytes([kbd_flags & 0x07, scancode & 0xFF])


def fp_ptr(ptr_flags: int, x: int, y: int, wheel_delta: int = 0) -> bytes:
    wire_flags = ptr_flags & ~0x01FF
    if ptr_flags & 0x0200:
        wire_flags |= (wheel_delta & 0x01FF)
    return bytes([0x20]) + struct.pack("<HHH", wire_flags, x, y)


def frame_stream(pdus: list[bytes]) -> bytes:
    out = bytearray()
    for pdu in pdus:
        out += struct.pack("<H", len(pdu))
        out += pdu
    return bytes(out)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <out_dir>", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)

    x224_req_ssl = x224_conn(0xE0, 0x0000, 0x1234, neg_type=0x01, protocols=0x00000003)
    x224_cfm_bare = x224_conn(0xD0, 0x1234, 0x5244)
    mcs_req = mcs_connect(False, 64, 64, 32, [1003, 1004])
    mcs_rsp = mcs_connect(True, 64, 64, 32, [1003, 1004])
    attach_req = mcs_attach_user_req()
    attach_cfm = mcs_attach_user_cfm(1007)
    join_1003 = mcs_channel_join_req(1007, 1003)
    join_1004 = mcs_channel_join_req(1007, 1004)
    join_cfm = mcs_channel_join_cfm(1007, 1003, 1003)

    # 4x4 BGRA32 RLE tile: 12 repeated pixels + 4 literal pixels.
    px_repeat = bytes([0x10, 0x20, 0x30, 0xFF])
    px_lits = b"".join(bytes([i, 0x55, 0xAA, 0xFF]) for i in range(4))
    rle_bgra_payload = bytes([0x80 | 11]) + px_repeat + bytes([3]) + px_lits
    tile_rle_bgra = rdp_tile(8, 16, 4, 4, 0x12, rle_bgra_payload)

    # 4x4 BGRA32 raw tile.
    tile_raw_bgra = rdp_tile(0, 0, 4, 4, 0x02, px_repeat * 16)

    # 4x4 RGB565 RLE tile: 16 repeated pixels.
    tile_rle_565 = rdp_tile(0, 0, 4, 4, 0x11, bytes([0x80 | 15, 0x1F, 0xF8]))

    # Hostile RLE overrun (128 pixels into 16-pixel tile) to seed bounds rejection.
    tile_rle_overrun = rdp_tile(0, 0, 4, 4, 0x12, bytes([0xFF]) + px_repeat)

    # Direct ApplyRdpTileToFramebuffer seed (mode 4):
    # fuzz_rdp.cpp unpacks bytes [0..13] as:
    #   x(le16), y(le16), w(le16), h(le16), enc(u8), fb_w(u8), fb_h(u8), stride(le16), pad(u8)
    apply_direct = struct.pack("<HHHHBBBHB", 4, 4, 4, 4, 0x02, 64, 64, 256, 0) + (px_repeat * 16)

    # Fast-Path input PDUs: keyboard press/release + pointer move/click/wheel.
    fp_multi = fastpath_input([
        fp_key(0x1E, 0x00),
        fp_key(0x4D, 0x03),
        fp_ptr(0x0800, 32, 48),
        fp_ptr(0x9000, 32, 48),
        fp_ptr(0x0200, 32, 48, -120),
    ])
    fp_twobyte = fastpath_input([fp_key(0x1C, 0x00)], force_two_byte_len=True)

    # Mode 6 full handshake + Active Fast-Path input + mid-session lock sentinel + blocked input.
    full_server_stream = frame_stream([
        x224_req_ssl,
        mcs_req,
        attach_req,
        join_1003,
        join_1004,
        fp_multi,
        b"",        # control sentinel -> LockActiveSession
        fp_multi,   # blocked while locked
    ])

    seeds = {
        "00_x224_conn_req_ssl.bin": bytes([0]) + x224_req_ssl,
        "00_x224_conn_cfm_bare.bin": bytes([0]) + x224_cfm_bare,
        "01_mcs_connect_initial.bin": bytes([1]) + mcs_req,
        "01_mcs_connect_response.bin": bytes([1]) + mcs_rsp,
        "02_mcs_attach_req.bin": bytes([2]) + attach_req,
        "02_mcs_attach_cfm.bin": bytes([2]) + attach_cfm,
        "02_mcs_join_req.bin": bytes([2]) + join_1003,
        "02_mcs_join_cfm.bin": bytes([2]) + join_cfm,
        "03_tile_rle_bgra32.bin": bytes([3]) + tile_rle_bgra,
        "03_tile_raw_bgra32.bin": bytes([3]) + tile_raw_bgra,
        "03_tile_rle_rgb565.bin": bytes([3]) + tile_rle_565,
        "03_tile_rle_overrun.bin": bytes([3]) + tile_rle_overrun,
        "04_apply_tile_direct.bin": bytes([4]) + apply_direct,
        "05_fastpath_multi.bin": bytes([5]) + fp_multi,
        "05_fastpath_2byte_len.bin": bytes([5]) + fp_twobyte,
        "06_server_handshake_and_input.bin": bytes([6]) + full_server_stream,
        "07_combined_locked_stream.bin": bytes([7]) + full_server_stream,
    }

    for name, payload in seeds.items():
        with open(os.path.join(out_dir, name), "wb") as fh:
            fh.write(payload)

    print(f"gen_rdp_seeds: wrote {len(seeds)} seeds to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
