#!/usr/bin/env python3
# Seeds for tests/fuzz/fuzz_bt_host.cpp (Bluetooth protocols above HCI).
#
# Input: [protocol][options] then records [op][u8 length][payload], or with
# op bit 7 a u16 LE length. Op bit 6 lets the harness fill in the value a
# peer computes from our side (SDP transaction id, frame check sequences,
# legacy confirm). The op tables are in the harness.

from _seeds import be16, be32, le16, out_dir, write

L2CAP, ERTM, SDP, RFCOMM, GATT, SMP, A2DP, MANAGERS, HID = range(9)
FIX = 0x40


def rec(op, payload=b""):
    payload = bytes(payload)
    if len(payload) > 255:
        return bytes([op | 0x80]) + le16(len(payload)) + payload
    return bytes([op, len(payload)]) + payload


def sig(code, ident, body):
    return bytes([code, ident]) + le16(len(body)) + bytes(body)


def seq(body):
    return b"\x36" + be16(len(body)) + body


def uint16(v):
    return b"\x09" + be16(v)


def main():
    d = out_dir("bt_host")

    def put(name, proto, opt, *records):
        write(d, name, bytes([proto, opt]) + b"".join(records))

    # --- L2CAP: our outgoing connect answered, the peer's own connect ---
    cfg = le16(0x40) + le16(0) + b"\x01\x02" + le16(672)
    put("l2cap-connect", L2CAP, 0, rec(1, sig(3, 1, le16(0x50) + le16(0x40) + le16(0) + le16(0))), rec(1, sig(4, 2, cfg)),
        rec(1, sig(5, 2, le16(0x40) + le16(0) + le16(0))), rec(3, b"hello"), rec(4, b"reply"),
        rec(1, sig(6, 3, le16(0x40) + le16(0x50))))
    put("l2cap-inbound", L2CAP, 0, rec(1, sig(2, 1, le16(1) + le16(0x60))),
        rec(1, sig(4, 2, le16(0x41) + le16(0) + b"\x04\x09\x03\x08\x03" + le16(100) + le16(200) + le16(256) + b"\x05\x01\x01")),
        rec(1, sig(10, 3, le16(2))), rec(1, sig(10, 4, le16(3))), rec(1, sig(8, 5, b"ping")))
    put("l2cap-le-credit", L2CAP, 3, rec(2, sig(0x14, 1, le16(0x80) + le16(0x41) + le16(512) + le16(64) + le16(4))),
        rec(3, le16(5) + b"hello"), rec(2, sig(0x16, 2, le16(0x41) + le16(9))), rec(4, bytes(100)), rec(6, [3]))
    put("l2cap-raw", L2CAP, 0, rec(0, le16(3) + le16(4) + b"\x0a\x01\x00"), rec(7), rec(7, b"x"))

    # --- ERTM: I-frames, segmented SDU, S-frames, RFC option ---
    for name, opt in (("ertm", 0x07), ("ertm-fcs", 0x0F), ("ertm-srej", 0x1F)):
        put(name, ERTM, opt, rec(FIX, le16(0x0000) + b"whole sdu"), rec(FIX, le16(0x4002) + le16(8) + b"part"),
            rec(FIX, le16(0x8004) + b"rest"), rec(4, bytes(300)), rec(FIX, le16(0x0101)), rec(FIX, le16(0x0105)),
            rec(FIX, le16(0x000C) + b"gap"), rec(5), rec(6), rec(6 | 8), rec(FIX, le16(0x0111)))
    put("ertm-rfc", ERTM, 0, rec(7, b"\x04\x09\x03\x08\x03" + le16(100) + le16(200) + le16(256)))

    # --- SDP: one-shot and continued responses to the HID query ---
    desc = bytes.fromhex("05010906a101050719e029e71500250175019508810295017508810195067508"
                         "150025650507190029658100c0")
    hid = seq(seq(b"\x08\x22" + b"\x25" + bytes([len(desc)]) + desc))
    lists = seq(seq(uint16(0x0206) + hid))

    def rsp(chunk, cont=b""):
        body = be16(len(chunk)) + chunk + bytes([len(cont)]) + cont
        return b"\x07\x00\x00" + be16(len(body)) + body

    put("sdp-one", SDP, 0, rec(FIX, rsp(lists)))
    put("sdp-cont", SDP, 0, rec(FIX, rsp(lists[:20], b"\x01\x02")), rec(FIX, rsp(lists[20:])), rec(6))
    put("sdp-error", SDP, 0, rec(FIX, b"\x01\x00\x00\x00\x02\x00\x03"), rec(6 | FIX, rsp(b"\x35\x00")))
    put("sdp-element", SDP, 0, rec(7, lists), rec(7, hid), rec(7, b"\x35\x05" + uint16(0x0206) + b"\x08\x01"),
        rec(7, b"\x37" + be32(2) + b"\x28\x01"))

    # --- RFCOMM: open the mux, PN / MSC on DLCI 0, data with credits ---
    def uih(addr, body, credits=None):
        ctl = b"\xef" if credits is None else b"\xff"
        c = b"" if credits is None else bytes([credits])
        return bytes([addr]) + ctl + bytes([len(body) * 2 + 1]) + c + bytes(body)

    pn = b"\x83\x11" + bytes([2, 0xF0, 7, 0]) + le16(127) + bytes([0, 7])
    pn_rsp = b"\x81\x11" + bytes([2, 0xE0, 7, 0]) + le16(127) + bytes([0, 7])
    msc = b"\xe3\x05\x0b\x8d"
    for role in (0, 1):
        # Address octets carry the C/R bit of the sending side.
        c = 0x01 if role else 0x03
        r = 0x03 if role else 0x01
        put("rfcomm-role%d" % role, RFCOMM, 2 | role, rec(FIX, [c, 0x3F, 1]), rec(FIX, [r, 0x73, 1]), rec(4, [2 << 2]),
            rec(FIX, uih(c, pn)), rec(FIX, uih(c, pn_rsp)), rec(FIX, [(2 << 2) | c, 0x3F, 1]),
            rec(FIX, [(2 << 2) | r, 0x73, 1]), rec(FIX, uih(c, msc)), rec(FIX, uih((2 << 2) | c, b"AT\r", 5)),
            rec(6, [2 << 2]), rec(5 | 8, [2 << 2, 1, 2, 3]), rec(FIX, uih((2 << 2) | c, b"x")), rec(FIX, uih(c, b"\x93\x05\x0b\x15")),
            rec(FIX, uih(c, b"\x53\x03\x0b")), rec(FIX, uih(c, b"\x23\x05ab")), rec(FIX, [(2 << 2) | c, 0x53, 1]),
            rec(7, [2 << 2]), rec(FIX, [c, 0x53, 1]))

    # --- GATT client discovery answers, then server requests ---
    put("gatt-client", GATT, 0, rec(0, b"\x03" + le16(185)), rec(0, b"\x11\x06" + le16(1) + le16(20) + le16(0x1812)),
        rec(0, b"\x01\x10" + le16(21) + b"\x0a"),
        rec(0, b"\x09\x07" + le16(2) + b"\x02" + le16(3) + le16(0x2A4B) + le16(4) + b"\x12" + le16(5) + le16(0x2A4D)),
        rec(0, b"\x01\x08" + le16(6) + b"\x0a"), rec(0, b"\x05\x01" + le16(6) + le16(0x2902) + le16(7) + le16(0x2908)),
        rec(0, b"\x0b" + desc[:22]), rec(0, b"\x0d" + desc[22:]), rec(0, b"\x0b\x01\x01"), rec(0, b"\x13"), rec(0, b"\x13"),
        rec(0, b"\x1b" + le16(5) + bytes([0, 0, 4, 0, 0, 0, 0, 0])), rec(0, b"\x1d" + le16(5) + b"\x01"), rec(7), rec(3, b"v"))
    put("gatt-server", GATT, 1, rec(2, b"\x02" + le16(100)), rec(2, b"\x10" + le16(1) + le16(0xFFFF) + le16(0x2800)),
        rec(2, b"\x08" + le16(1) + le16(0xFFFF) + le16(0x2803)), rec(2, b"\x04" + le16(1) + le16(0xFFFF)),
        rec(2, b"\x0a" + le16(3)), rec(2, b"\x0c" + le16(3) + le16(5)), rec(2, b"\x12" + le16(3) + b"new"),
        rec(2, b"\x12" + le16(4) + le16(1)), rec(2, b"\x52" + le16(3) + b"cmd"), rec(2, b"\x06" + bytes(6)))

    # --- SMP: Secure Connections with a valid P-256 point, legacy ---
    gx = bytes.fromhex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")[::-1]
    gy = bytes.fromhex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")[::-1]
    keys = [rec(0, b"\x06" + bytes(16)), rec(0, b"\x07" + le16(1) + bytes(8)), rec(0, b"\x08" + b"\x11" * 16),
            rec(0, b"\x09\x00" + bytes([1, 2, 3, 4, 5, 6])), rec(0, b"\x0a" + bytes(16))]
    check = rec(FIX, b"\x0d" + bytes(16))
    # Our IO capability (options >> 1) against the peer's: every method.
    for ours, theirs in ((1, 1), (1, 3), (0, 2), (2, 0), (2, 2), (4, 4), (3, 3)):
        put("smp-sc-%d-%d" % (ours, theirs), SMP, ours << 1, rec(0, [2, theirs, 0, 0x0D, 16, 0, 7]), rec(6), rec(0, b"\x0c" + gx + gy),
            rec(7), rec(4, [20]), rec(6), check, *keys[2:])
        put("smp-legacy-%d-%d" % (ours, theirs), SMP, 1 | ours << 1, rec(0, [2, theirs, 0, 5, 16, 0, 7]), rec(7), rec(6),
            rec(FIX, b"\x03" + bytes(16)), rec(FIX, b"\x04" + bytes(16)), *keys)
    # Just Works waits for the user before the key exchange; Secure
    # Connections derives the LTK, so the peer distributes none.
    pair = [rec(0, [2, 3, 0, 9, 16, 0, 7]), rec(6), rec(0, b"\x0c" + gx + gy), rec(4, [1]), check, *keys[2:]]
    legacy = [rec(0, [2, 3, 0, 1, 7, 0, 7]), rec(6), rec(FIX, b"\x03" + bytes(16)), rec(FIX, b"\x04" + bytes(16)), *keys]
    for allow in (0, 8):
        put("smp-repair-%d" % allow, SMP, 2, *pair, rec(6 | 0x10 | allow), *legacy)
        put("smp-upgrade-%d" % allow, SMP, 2, *legacy, rec(6 | 0x10 | allow), *pair)
    put("smp-sc-badconfirm", SMP, 2, rec(0, [2, 1, 0, 0x0D, 16, 0, 3]), rec(0, b"\x0c" + gx + gy), rec(0, b"\x03" + bytes(16)),
        rec(0, b"\x04" + bytes(16)))
    put("smp-fail", SMP, 0, rec(0, b"\x05\x03"), rec(0, b"\x0b\x01"), rec(5, [6]))

    # --- A2DP: AVDTP signalling to Streaming, then SBC media ---
    sbc_caps = b"\x01\x00\x07\x06\x00\x00\x21\x15\x02\x35"
    sigs = [b"\x00\x01", b"\x10\x02\x04", b"\x20\x0c\x04", b"\x30\x03\x04\x04" + sbc_caps, b"\x40\x04\x04", b"\x50\x06\x04", b"\x80\x07\x04"]
    # 16 kHz, 16 blocks, mono, 8 subbands, bitpool 16: 40 bytes with its CRC-8.
    crc = 0x0F
    for byte in (0x31, 0x10, 0, 0, 0, 0):
        crc ^= byte
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1D) & 0xFF if crc & 0x80 else crc << 1
    sbc = bytes([0x9C, 0x31, 0x10, crc]) + bytes(36)
    rtp = b"\x80\x60\x00\x01" + be32(0) + be32(1)
    stream = [rec(0, s) for s in sigs]
    put("a2dp-stream", A2DP, 0, *stream, rec(2 | FIX, rtp + b"\x02" + sbc * 2), rec(3 | 8, rtp + b"\xc1" + sbc[:20]),
        rec(2, b"\x80\x60\x00\x02" + rtp[4:] + b"\xa1" + sbc[20:]), rec(0, b"\x60\x09\x04"), rec(0, b"\x70\x08\x04"), rec(7))
    put("a2dp-fragments", A2DP, 0, *stream, rec(2, rtp + b"\xc2" + sbc[:20]),
        rec(2, b"\x80\x60\x00\x02" + rtp[4:] + b"\xa1" + sbc[20:]), rec(3), rec(2, rtp + b"\x02" + sbc * 2), rec(3))
    aac = b"\x01\x00\x07\x08\x00\x02\x80\x10\x04\x80\x00\x00"
    put("a2dp-aac", A2DP, 1, rec(0, b"\x30\x03\x04\x04" + aac), rec(0, sigs[5]), rec(0, sigs[6]), rec(2, rtp + b"\x02" + sbc * 2))
    put("a2dp-caps", A2DP, 1, rec(5, sbc_caps), rec(5, [4, 0]), rec(6, b"\x04\x04" + sbc_caps), rec(4, rtp + b"\x01" + sbc),
        rec(4, sbc), rec(5, b"\x07\x08\x00\x02\x80\x01\x8c\x84\xe2\x00"), rec(0, b"\x00\x0d\x04\x01\x00"))

    # --- HCI events for the LE manager and SSP ---
    le = [1, 2, 3, 4, 5, 6]
    adv = [2, 1, 0, 0] + le + [14, 2, 1, 6, 3, 3, 0x12, 0x18, 6, 9] + list(b"mouse") + [0xC8]
    conn = [1, 0] + list(le16(0x41)) + [0, 0] + le + list(le16(24) + le16(0) + le16(400)) + [0]
    put("le-connect", MANAGERS, 0, rec(FIX, [0x3E, 0] + adv), rec(5), rec(FIX, [0x3E, 0] + conn),
        rec(FIX, [0x08, 0, 0] + list(le16(0x41)) + [1]), rec(FIX, [0x05, 0, 0] + list(le16(0x41)) + [0x13]),
        rec(4, adv[11:25]))
    put("ssp-pair", MANAGERS, 0, rec(7), rec(FIX, [0x17, 0] + le), rec(FIX, [0x31, 0] + le), rec(FIX, [0x32, 0] + le + [1, 0, 3]),
        rec(FIX, [0x33, 0] + le + [0x40, 0xE2, 1, 0]), rec(6), rec(FIX, [0x36, 0, 0] + le),
        rec(FIX, [0x18, 0] + le + [0x22] * 16 + [5]), rec(FIX, [0x06, 0, 0] + list(le16(0x40))),
        rec(FIX, [0x08, 0, 0] + list(le16(0x40)) + [1]), rec(FIX, [0x0E, 0, 1, 8, 0x14, 0] + list(le16(0x40)) + [16]))
    put("ssp-passkey", MANAGERS, 1, rec(FIX, [0x34, 0] + le), rec(6), rec(FIX, [0x3B, 0] + le + [1, 0, 0, 0]),
        rec(FIX, [0x35, 0] + le), rec(FIX, [0x16, 0] + le))

    # --- HID report descriptors: keyboard, mouse with IDs, gamepad ---
    mouse = bytes.fromhex("05010902a10185010901a1000509190129051500250195057501810295017503"
                          "8101050109300931160180 26ff7f751095028106 0938158125 7f7508950181 06c0c0".replace(" ", ""))
    pad = bytes.fromhex("05010905a101850209300931093209351500 26ff00 7508950481020939150025073500463b01 6514 7504 9501 8142"
                        "0509190129101500250165007501 9510 8102 c0".replace(" ", ""))
    put("hid-keyboard", HID, 0, rec(0, desc), rec(0, [2, 0, 4, 5, 6, 7, 8, 9]), rec(0, [0, 0, 1, 1, 1, 1, 1, 1]))
    put("hid-mouse", HID, 0, rec(0, mouse), rec(0, [1, 5, 0, 0xFB, 0xFF, 1]), rec(FIX, [1, 1, 5, 0, 0xFB, 0xFF, 1]))
    put("hid-pad", HID, 0, rec(0, pad), rec(0, [128, 128, 128, 128, 8, 1, 0]), rec(0, b"\xa1\x01\x02"), rec(0, b"\x4b\x01\x40\x00"))
    put("hid-both", HID, 0, rec(0, desc.replace(b"\xa1\x01", b"\xa1\x01\x85\x03", 1) + mouse + pad), rec(1, [1, 2, 3, 4, 5, 6]),
        rec(2, bytes(20)))


if __name__ == "__main__":
    main()
