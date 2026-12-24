#!/usr/bin/env python3
# Seeds for tests/fuzz/fuzz_net_flow.cpp (conversations with the network
# stack). Input: [options] then records [op][u8 length][payload], or with op
# bit 7 a u16 LE length; the op table is at the top of the harness.

from _seeds import be16, be32, le16, out_dir, write

RAW, UDP, TCP, IP4, IP6, CLOCK, APP = range(7)
FIX = 0x40
DHCP, DNS, NTP, MDNS = (s << 4 for s in range(4))
(CONNECT, CONNECT6, SEND, RECV, CLOSE, ABORT, OPTS, ACCEPT, DHCP_START, DNS_START, NTP_START, PING, READ) = range(13)
DUP = 0x10  # TCP selector: acknowledge what was acknowledged last again
FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = (1 << i for i in range(8))


def rec(op, payload=b""):
    payload = bytes(payload)
    if len(payload) > 255:
        return bytes([op | 0x80]) + le16(len(payload)) + payload
    return bytes([op, len(payload)]) + payload


def app(action, arg=0):
    return rec(APP, [action, arg])


def seg(sel, flags, data=b"", opts=b"", dseq=0, dack=0, win=8192):
    opts = bytes(opts) + b"\x01" * (-len(opts) % 4)
    return rec(TCP | FIX, bytes([sel, flags]) + le16(dseq) + le16(dack) + le16(win) + bytes([len(opts)]) + opts + bytes(data))


def clock(ticks):
    return rec(CLOCK, le16(ticks))


def opt(code, body):
    return bytes([code, len(body)]) + bytes(body)


def ip6(nh, body, ext=b"", sub=0):
    return rec(IP6 | FIX | (sub << 4), bytes([nh, len(ext)]) + ext + bytes(body))


def main():
    d = out_dir("net_flow")

    def put(name, *records, options=0):
        write(d, name, bytes([options]) + b"".join(records))

    ip = bytes([10, 0, 2, 40])
    server = opt(54, [10, 0, 2, 2])
    lease = opt(1, [255, 255, 255, 0]) + opt(3, [10, 0, 2, 2]) + opt(6, [10, 0, 2, 3, 8, 8, 8, 8]) + opt(51, be32(3600))
    offer = ip + opt(53, [2]) + server + lease + b"\xff"
    ack = ip + opt(53, [5]) + server + lease + b"\xff"
    put("dhcp", app(DHCP_START), rec(UDP | DHCP | FIX, offer), rec(UDP | DHCP | FIX, ack), app(READ), app(CONNECT))
    put("dhcp-nak", app(DHCP_START), rec(UDP | DHCP | FIX, offer), rec(UDP | DHCP | FIX, ip + opt(53, [6]) + server), app(READ))
    put("dhcp-long", app(DHCP_START), rec(UDP | DHCP | FIX, ip + bytes(40) + opt(12, b"h" * 200) + opt(53, [2]) + server))

    a = b"\xc0\x0c" + be16(1) + be16(1) + be32(60) + be16(4) + bytes([93, 184, 216, 34])
    cname = b"\xc0\x0c" + be16(5) + be16(1) + be32(60) + be16(6) + b"\x03www\xc0\x0c"
    www = b"\xc0\x26" + a[2:]
    put("dns-a", app(DNS_START), rec(UDP | DNS | FIX, b"\x01" + a), app(READ))
    put("dns-cname", app(DNS_START, 1), rec(UDP | DNS | FIX, b"\x02" + cname + www), rec(UDP | DNS | FIX, b"\x02" + cname + a), app(READ))
    put("dns-raw", app(DNS_START), rec(UDP | MDNS | FIX, b"\0\0\x81\x83" + be16(1) + bytes(6) + b"\x04host\0" + be16(1) * 2))
    put("dns-loop", app(DNS_START), rec(UDP | DNS | FIX, b"\x03" + b"\xc0\x16" + a[2:] + b"\xff\xff"))

    ntp = bytes([0x24, 2, 6, 0xEC]) + bytes(36) + be32(0xEB000000) + be32(1)
    put("ntp", app(NTP_START), rec(UDP | NTP | FIX, ntp), app(READ))
    put("ping", app(PING, 5), rec(IP4 | FIX, b"\x01\0\0\0" + bytes([0, 0, 0, 0, 0, 0x77, 0, 5]) + b"\xa5" * 32), app(READ))

    # --- TCP ---
    synopt = opt(2, be16(1460 + 4))[:1] + b"\x04" + be16(1460) + b"\x04\x02" + b"\x08\x0a" + be32(1000) + be32(0) + b"\x01\x03\x03\x07"
    ts = b"\x01\x01\x08\x0a" + be32(1001) + be32(1000)
    get = b"GET / HTTP/1.1\r\n\r\n"
    for name, new, connect in (("4", 0x08, CONNECT), ("6", 0x0C, CONNECT6)):
        put("tcp%s-passive" % name, seg(new, SYN, opts=synopt), seg(0, ACK, opts=ts), app(ACCEPT), seg(0, ACK | PSH, get, ts),
            app(RECV), app(SEND, 8), seg(0, ACK, opts=ts), seg(0, ACK | FIN, opts=ts), app(CLOSE), seg(0, ACK, opts=ts), clock(500), app(READ))
        put("tcp%s-active" % name, app(connect), seg(0, SYN | ACK, opts=synopt), app(SEND, 200), seg(0, ACK, opts=ts),
            seg(0, ACK | PSH, get, ts), app(RECV), app(CLOSE), seg(0, ACK, opts=ts), seg(0, ACK | FIN, opts=ts), clock(9000))
        put("tcp%s-plain" % name, app(connect), seg(0, SYN | ACK), app(OPTS, 0xC0), app(SEND, 1), clock(300), clock(600), clock(1200),
            seg(0, ACK), clock(65000), clock(65000), seg(0, RST | ACK))
        put("tcp%s-reorder" % name, seg(new, SYN, opts=synopt), seg(0, ACK), app(ACCEPT), seg(0, ACK, b"C" * 20, dseq=40),
            seg(0, ACK, b"B" * 20, dseq=20), seg(0, ACK, b"D" * 20, dseq=55), seg(0, ACK, b"A" * 20), app(RECV), seg(0, ACK, b"x" * 9, dseq=-4))
        # A hole reported three times, more blocks, a partial ACK inside the
        # recovery, the rest. ACK numbers and blocks count from the last ACK.
        def sack(*edges):
            return b"\x01\x01\x05" + bytes([2 + 4 * len(edges)]) + b"".join(be32(e) for e in edges)

        def dup(dack=0, *edges):
            return seg(DUP, ACK, dack=dack, opts=sack(*edges) if edges else b"")

        plain = opt(2, be16(1464))[:1] + b"\x04" + be16(1460) + b"\x04\x02"
        for tag, synack in (("", plain), ("-ts", synopt)):
            mss = (1460 if name == "4" else 1440) - (12 if tag else 0)  # what a full segment of the stack carries
            up = (app(connect), seg(0, SYN | ACK, opts=synack, win=60000), app(SEND, 255), app(SEND, 255))
            put("tcp%s-sack%s" % (name, tag), *up, *[dup(0, mss, 4 * mss)] * 3, dup(0, 2 * mss, 3 * mss, 5 * mss, 6 * mss),
                dup(mss, 3 * mss, 4 * mss), app(SEND, 90), dup(), clock(20), seg(0, ACK), clock(300), app(ABORT))
            put("tcp%s-sack-rto%s" % (name, tag), *up, *[dup(0, mss, 2 * mss, 3 * mss, 4 * mss)] * 3, clock(2000), dup(0, mss, 2 * mss),
                dup(2 * mss), clock(4000), seg(0, ACK), app(CLOSE), seg(0, ACK))
        put("tcp%s-newreno" % name, app(connect), seg(0, SYN | ACK, win=60000), app(SEND, 255), app(SEND, 255), *[dup()] * 5, seg(0, ACK))
        put("tcp%s-window" % name, app(connect), seg(0, SYN | ACK, win=0), app(SEND, 100), clock(300), clock(700), seg(0, ACK, win=1),
            clock(300), seg(0, ACK | ECE, win=4000), seg(0, ACK | CWR, b"x"), clock(20))
        put("tcp%s-rst" % name, seg(new, SYN), seg(0, ACK), seg(0, RST, dseq=1), seg(0, SYN), seg(0, RST), seg(new, SYN | ECE | CWR),
            seg(1, ACK | URG | FIN, b"u"), app(ACCEPT), app(CLOSE), seg(1, ACK), clock(65000))
    # An ACK for something never sent: in the handshake, then on the live connection.
    put("tcp-bad-ack", seg(8, SYN), seg(0, ACK, dack=9), seg(0, ACK), app(ACCEPT), seg(0, ACK, b"x", dack=9), seg(0, ACK | PSH, b"y"), app(RECV))
    put("tcp-backlog", *[seg((i << 4) | 8, SYN) for i in range(8)], *[seg(i, ACK) for i in range(4)], app(ACCEPT), app(ACCEPT), clock(2000))

    # --- IPv6 / ICMPv6 / IPv4 framing ---
    prefix = b"\x03\x04\x40\xc0" + be32(3600) + be32(1800) + bytes(4) + bytes([0x20, 1, 0x0D, 0xB8] + [0] * 12)
    ra = bytes([134, 0, 0, 0, 64, 0]) + be16(1800) + bytes(8) + b"\x01\x01" + bytes([2, 2, 2, 2, 2, 2]) + b"\x05\x01\0\0" + be32(1400) + prefix
    rdnss = b"\x19\x03\0\0" + be32(600) + bytes([0x20, 1, 0x0D, 0xB8] + [0] * 11 + [1])
    put("ra", ip6(58, ra + rdnss, sub=1), clock(100), ip6(58, ra), app(CONNECT6))
    ll = bytes([0xFE, 0x80, 0, 0, 0, 0, 0, 0, 2, 0xAA, 0xBB, 0xFF, 0xFE, 0xCC, 0xDD, 0xEE])
    peer = bytes([0xFE, 0x80] + [0] * 13 + [2])
    put("nd", ip6(58, bytes([135, 0, 0, 0, 0, 0, 0, 0]) + ll + b"\x01\x01" + bytes([0x52, 0x55, 10, 0, 2, 2])),
        ip6(58, bytes([136, 0, 0, 0, 0x60, 0, 0, 0]) + peer + b"\x02\x01" + bytes([0x52, 0x55, 10, 0, 2, 2])), app(CONNECT6))
    put("echo6", ip6(58, bytes([128, 0, 0, 0, 0, 1, 0, 1]) + b"data"), ip6(0, bytes([128, 0, 0, 0, 0, 1, 0, 1]), bytes([58, 0, 5, 2, 0, 0, 1, 0])),
        ip6(60, bytes([128, 0, 0, 0, 0, 1, 0, 1]), bytes([58, 0, 1, 4, 0, 0, 0, 0])), ip6(44, bytes([128, 0, 0, 0]), bytes([58, 0, 0, 1, 0, 0, 0, 1])),
        ip6(58, bytes([2, 0, 0, 0]) + be32(1280) + bytes(48)))
    put("ip4", rec(IP4 | FIX, b"\x01\0\0\0" + bytes([8, 0, 0, 0, 0, 1, 0, 1]) + b"abcd"), rec(IP4 | FIX, b"\x01\0\0\x04\x94\x04\0\0" + bytes([8, 0, 0, 0, 0, 1, 0, 2])),
        rec(IP4 | FIX, b"\x11\x20\0\0" + bytes(8)), rec(IP4 | FIX, b"\x11\0\0\0" + be16(1) + be16(9) + be16(12) + bytes(2) + b"udp!"),
        rec(IP4 | FIX, b"\x01\0\0\0" + bytes([3, 3, 0, 0, 0, 0, 0, 0]) + bytes(28)))
    put("arp-silent", app(CONNECT), app(DNS_START), app(PING), options=1)


if __name__ == "__main__":
    main()
