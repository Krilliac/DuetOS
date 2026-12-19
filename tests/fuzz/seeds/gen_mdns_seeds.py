#!/usr/bin/env python3
# Seeds for fuzz_mdns: raw mDNS packets (queries for the responder's
# duetos.local host and _http._tcp.local service, a response, and the
# compression-pointer edge cases the decoder must bound).
# USAGE  python3 gen_mdns_seeds.py <out_dir>

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _seeds as S


def name(n):
    out = b""
    for lab in n.split("."):
        out += bytes([len(lab)]) + lab.encode()
    return out + b"\x00"


def hdr(qd=0, an=0, ns=0, ar=0, flags=0):
    return S.be16(0) + S.be16(flags) + S.be16(qd) + S.be16(an) + S.be16(ns) + S.be16(ar)


def query(n, qtype, qclass=1):
    return hdr(qd=1) + name(n) + S.be16(qtype) + S.be16(qclass)


def main():
    d = S.out_dir("mdns")
    S.write(d, "q_a", query("duetos.local", 1))
    S.write(d, "q_aaaa", query("duetos.local", 28))
    S.write(d, "q_any", query("duetos.local", 255))
    S.write(d, "q_ptr", query("_http._tcp.local", 12))
    S.write(d, "q_ptr_qu", query("_http._tcp.local", 12, 0x8001))
    S.write(d, "q_srv", query("DuetOS._http._tcp.local", 33))
    S.write(d, "q_txt", query("DuetOS._http._tcp.local", 16))
    # Response with one A record using a compression pointer to the question.
    ans = (hdr(qd=1, an=1, flags=0x8400) + name("duetos.local") + S.be16(1) + S.be16(1) +
           b"\xc0\x0c" + S.be16(1) + S.be16(0x8001) + S.be32(120) + S.be16(4) + bytes([192, 168, 1, 42]))
    S.write(d, "resp_a", ans)
    # Self-loop pointer (kCyclicPkt from net_adv_selftest.cpp).
    S.write(d, "cyclic", bytes([0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1]))
    # Two-hop pointer chain: name at 12 -> 20 -> real name at 28.
    two = hdr(qd=1) + b"\xc0\x14" + S.be16(1) + S.be16(1)
    two += b"\xc0\x1c" + b"\x00\x00\x00\x00" + name("duetos.local")
    S.write(d, "two_hop", two)
    # Pointer chains: each pointer jumps to the next 2-byte slot, the last one
    # to a real name. chain16 is exactly kMdnsMaxCompressionJumps (accepted);
    # chain17 is one past it, so the decoder must refuse it before it records
    # a 17th entry in its 16-entry visited_pos / visited_target arrays. Without
    # chain17 nothing in the corpus reaches the code past the jump cap.
    for n in (16, 17):
        chain = hdr(qd=1)
        for i in range(n):
            chain += bytes([0xC0, 12 + 2 * (i + 1)])
        chain += name("duetos.local") + S.be16(1) + S.be16(1)
        S.write(d, "chain%d" % n, chain)
    S.write(d, "lone_header", hdr())
    for suffix, m in S.mutants(query("duetos.local", 1), [4, 12, 13, 20]):
        S.write(d, "q_a_" + suffix, m)


main()
