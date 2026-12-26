#!/usr/bin/env python3
# Seeds for tests/fuzz/fuzz_wlan.cpp (802.11 station state machines).
#
# Input: [start state] then records [op][u16 LE length][payload]; the op
# table is at the top of the harness. One conversation per frame type a
# station accepts, for each state that accepts it.

from _seeds import le16, out_dir, write

STA = bytes([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
AP = bytes([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE])
IDLE, PSK, PMF, SAE_COMMIT, SAE_CONFIRM, SAE_ASSOC, SAE_M1, CONNECTED = range(8)

BEACON, MGMT, EAPOL, HANDSHAKE, CLOCK, CONNECT, DATA, ELEMENTS = range(8)
OWN = 0x08       # MGMT: harness writes the real addresses
PROTECTED = 0x10  # MGMT: the driver verified the frame
M3 = 0x08        # HANDSHAKE: message 3
AP_IES = 0x10    # HANDSHAKE: prepend the AP's RSN element
BAD_MIC = 0x20
GCMP = 0x08      # DATA
RAW = 0x10       # DATA: not encrypted
GROUP = 0x20     # DATA: broadcast under the last group key
FORGED = 0x30    # DATA: under that key, but to the station's own address
SAME_PN, MAX_PN, AGAIN = 0x40, 0x80, 0xC0  # DATA: packet number, whole frame
GROUP_KEY = 7 | 0x08


def rec(op, payload=b""):
    return bytes([op]) + le16(len(payload)) + bytes(payload)


def ie(eid, body):
    return bytes([eid, len(body)]) + bytes(body)


def mgmt(subtype, body, protected=False):
    fc = bytes([subtype << 4, 0x40 if protected else 0])
    return fc + le16(0) + STA + AP + AP + le16(0) + bytes(body)


def rsn(akms, caps=0, pmkids=b"", group_mgmt=b""):
    v = le16(1) + b"\x00\x0f\xac\x04" + le16(1) + b"\x00\x0f\xac\x04"
    v += le16(len(akms)) + b"".join(b"\x00\x0f\xac" + bytes([a]) for a in akms)
    v += le16(caps)
    if pmkids or group_mgmt:
        v += le16(len(pmkids) // 16) + pmkids + group_mgmt
    return ie(48, v)


def beacon(ssid, extra=b"", subtype=8, caps=0x0411):
    body = bytes(8) + le16(100) + le16(caps) + ie(0, ssid) + ie(1, [0x82, 0x84, 0x8B, 0x96]) + ie(3, [6]) + extra
    return mgmt(subtype, body)


def kde(kind, body):
    return ie(0xDD, b"\x00\x0f\xac" + bytes([kind]) + bytes(body))


def main():
    d = out_dir("wlan")

    def put(name, state, *records):
        write(d, name, bytes([state]) + b"".join(records))

    ht = ie(45, bytes(26)) + ie(61, bytes(22)) + ie(191, bytes(12)) + ie(192, bytes(5))
    he = ie(255, b"\x23" + bytes(21)) + ie(255, b"\x24" + bytes(6)) + ie(255, b"\x6c" + bytes(13))
    wpa1 = ie(221, b"\x00\x50\xf2\x01" + le16(1) + b"\x00\x50\xf2\x02" + le16(1) + b"\x00\x50\xf2\x02" + le16(1) +
              b"\x00\x50\xf2\x02")
    put("scan-open", IDLE, rec(BEACON, beacon(b"net", caps=1)), rec(CONNECT))
    put("scan-psk", IDLE, rec(BEACON, beacon(b"net", rsn([2]) + ht)), rec(CONNECT, b"p"), rec(CLOCK, le16(9000)))
    put("scan-ax", IDLE, rec(BEACON, beacon(b"net6", rsn([2, 8], 0x80) + ie(244, [0x20]) + ht + he, subtype=5)),
        rec(CONNECT, b"p"))
    put("scan-wpa1", IDLE, rec(BEACON, beacon(b"old", wpa1)), rec(CONNECT, b"p"))
    put("scan-hidden", IDLE, rec(BEACON, beacon(bytes(8), ie(7, b"DE \x01\x0d\x14") + ie(5, [0, 1, 0, 0]))))

    # Management frames after association.
    csa = ie(37, [1, 11, 3])
    sa_query = [8, 0, 0x34, 0x12]
    actions = {
        "deauth": mgmt(12, le16(7)),
        "disassoc": mgmt(10, le16(8)),
        "action-csa": mgmt(13, bytes([0, 4]) + csa),
        "action-saq": mgmt(13, sa_query),
        "action-saq-rsp": mgmt(13, [8, 1, 0x34, 0x12]),
        "action-addba": mgmt(13, [3, 0, 1, 2, 0x10, 0, 0, 0x10, 0]),
        "assoc-rsp": mgmt(1, le16(0x411) + le16(0) + le16(0xC001) + ie(1, [0x82])),
        "assoc-comeback": mgmt(1, le16(0x411) + le16(30) + le16(1) + ie(56, [3, 0x10, 0, 0, 0])),
        "auth-open": mgmt(11, le16(0) + le16(2) + le16(0)),
    }
    for name, frame in actions.items():
        put("psk-" + name, PSK, rec(MGMT | OWN, frame), rec(CLOCK, le16(500)))
        put("conn-" + name, CONNECTED, rec(MGMT | OWN, frame), rec(CLOCK, le16(300)),
            rec(MGMT | OWN | PROTECTED, frame), rec(CLOCK, le16(2000)))

    # SAE: commit (group 19), anti-clogging request, confirm, rejection.
    scalar = bytes(31) + b"\x05"
    gx = bytes.fromhex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
    gy = bytes.fromhex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
    commit = le16(3) + le16(1) + le16(0) + le16(19) + scalar + gx + gy
    put("sae-commit", SAE_COMMIT, rec(MGMT | OWN, mgmt(11, commit)))
    put("sae-token", SAE_COMMIT, rec(MGMT | OWN, mgmt(11, le16(3) + le16(1) + le16(76) + le16(19) + bytes(range(32)))),
        rec(CLOCK, le16(1000)))
    put("sae-group", SAE_COMMIT, rec(MGMT | OWN, mgmt(11, le16(3) + le16(1) + le16(77) + le16(19))))
    put("sae-confirm", SAE_CONFIRM, rec(MGMT | OWN, mgmt(11, le16(3) + le16(2) + le16(0) + le16(1) + bytes(32))))
    put("sae-comeback", SAE_ASSOC, rec(MGMT | OWN, actions["assoc-comeback"]), rec(CLOCK, le16(3000)),
        rec(MGMT | OWN, actions["assoc-comeback"]), rec(CLOCK, le16(3000)), rec(MGMT | OWN, actions["assoc-rsp"]))
    put("sae-assoc", SAE_ASSOC, rec(MGMT | OWN, actions["assoc-rsp"]), rec(HANDSHAKE))

    # Four-way handshake and rekeying.
    gtk = kde(1, bytes([1, 0]) + bytes(range(16)))
    igtk = kde(9, le16(4) + bytes(6) + bytes(range(16)))
    pmkid = kde(4, bytes(16))
    for name, state in (("psk", PSK), ("pmf", PMF), ("sae", SAE_M1)):
        put(name + "-4way", state, rec(HANDSHAKE, pmkid), rec(HANDSHAKE | M3 | AP_IES, gtk),
            rec(HANDSHAKE | M3 | AP_IES, gtk))
        put(name + "-4way-igtk", state, rec(HANDSHAKE), rec(HANDSHAKE | M3 | AP_IES, gtk + igtk + kde(3, AP) + b"\xdd\x00"))
        put(name + "-4way-badmic", state, rec(HANDSHAKE), rec(HANDSHAKE | M3 | AP_IES | BAD_MIC, gtk))
    put("conn-reinstall", CONNECTED, rec(HANDSHAKE | M3 | AP_IES, gtk), rec(HANDSHAKE, pmkid))
    key = b"\x02" + b"\x00\x8a" + b"\x00\x10" + bytes(7) + b"\x01" + bytes(range(32)) + bytes(16 + 8 + 8 + 16) + b"\x00\x00"
    put("raw-eapol", PSK, rec(EAPOL, b"\x02\x03" + len(key).to_bytes(2, "big") + key), rec(EAPOL, b"\x02\x00\x00\x00"))

    # Data frames: LLC/SNAP + IPv4 / ARP / EAPOL, and an A-MSDU shape.
    llc = b"\xaa\xaa\x03\x00\x00\x00"
    ip = bytes([0x45, 0, 0, 20]) + bytes(16)
    put("data-ccmp", CONNECTED, rec(DATA, llc + b"\x08\x00" + ip), rec(DATA, llc + b"\x08\x06" + bytes(28)))
    put("data-gcmp", CONNECTED, rec(DATA | GCMP, llc + b"\x88\x8e" + b"\x02\x03\x00\x00"))
    arp = llc + b"\x08\x06" + bytes(28)
    for name, cipher in (("ccmp", 0), ("gcmp", GCMP)):
        put("data-replay-" + name, CONNECTED, rec(DATA | cipher, arp), rec(DATA | cipher | AGAIN), rec(DATA | cipher | SAME_PN, arp),
            rec(DATA | cipher, llc + b"\x08\x00" + ip), rec(DATA | cipher | MAX_PN, arp), rec(DATA | cipher | AGAIN), rec(DATA | cipher, arp))

        def key(ident, byte, rsc=0):
            return rec(GROUP_KEY, bytes([ident, cipher >> 3]) + rsc.to_bytes(8, "little") + bytes([byte]))

        # Rekey, the same key again with an older RSC, then under another ID.
        put("data-group-" + name, CONNECTED, key(1, 0xE0, 7), rec(DATA | GROUP | SAME_PN, arp), rec(DATA | GROUP, arp), rec(DATA | AGAIN),
            rec(DATA | GROUP | FORGED, arp), key(1, 0xE0), rec(DATA | GROUP, arp), rec(DATA | AGAIN), key(1, 0xE0), rec(DATA | AGAIN),
            key(2, 0xE0), rec(DATA | AGAIN), rec(DATA | GROUP | SAME_PN, arp), rec(DATA | GROUP, arp), key(1, 0xE1),
            rec(DATA | GROUP, arp), key(0, 0xE2), key(3, 0xE3, 1 << 47), rec(DATA | GROUP | MAX_PN, arp), rec(DATA | AGAIN))
    # The largest MSDU that fits, one more, and the shortest.
    for name, cipher in (("ccmp", 0), ("gcmp", GCMP)):
        put("data-sizes-" + name, CONNECTED, *[rec(DATA | cipher, body) for body in
            (llc + bytes(1594 - 6), llc + bytes(1595 - 6), llc + b"\x08\x00", llc + b"\x08", b"")])
    raw = b"\x08\x42\x00\x00" + STA + AP + AP + le16(0)
    put("data-raw", CONNECTED, rec(DATA | RAW, raw + le16(1) + b"\x00\x20" + bytes(4) + bytes(40)),
        rec(DATA | RAW, b"\x88" + raw[1:] + b"\x80\x00" + bytes(60)))

    put("elements", IDLE, rec(ELEMENTS, rsn([8], 0xC0, bytes(16), b"\x00\x0f\xac\x06")), rec(ELEMENTS, pmkid + gtk),
        rec(ELEMENTS, mgmt(11, commit)), rec(ELEMENTS, commit[6:]), rec(ELEMENTS, le16(1) + bytes(32)))


if __name__ == "__main__":
    main()
