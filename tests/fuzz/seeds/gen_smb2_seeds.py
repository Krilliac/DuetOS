#!/usr/bin/env python3
# Seeds for fuzz_smb2: byte 0 selects the entry point (mode = b % 10, see
# fuzz_smb2.cpp). Modes 1-8 take one SMB2 response PDU, a directory
# listing or an NTLMSSP CHALLENGE. Mode 9 is a transport drive: byte 1
# flags (bit0 signing, bits1-2 request: 0 negotiate, 1 session setup,
# 2 query directory, 3 read; bit3 the harness signs the stream; bits4-5 dialect), byte 2 signing alg, bytes
# 3-6 slice schedule, then the NetBIOS-framed server byte stream.
# USAGE  python3 gen_smb2_seeds.py <out_dir>

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _seeds as S

SERVER_TO_REDIR, ASYNC = 0x1, 0x2
NEGOTIATE, SESSION_SETUP, CREATE, READ, QUERY_DIR, QUERY_INFO, OPLOCK_BREAK = 0, 1, 5, 8, 14, 16, 18
TREE_CONNECT = 3


def hdr(cmd, msg_id=0, status=0, flags=SERVER_TO_REDIR, ident=0, session=0):
    # ident = ProcessId|TreeId (sync) or AsyncId (async) at offset 32.
    return (b"\xfeSMB" + struct.pack("<HHIHHIIQQQ", 64, 0, status, cmd, 1, flags, 0, msg_id, ident, session)
            + b"\x00" * 16)


def pad8(b):
    return b + b"\x00" * (-len(b) % 8)


def neg_ctx(ctype, data):
    return struct.pack("<HHI", ctype, len(data), 0) + data


def negotiate(dialect, ctxs=()):
    blob = b"\x60\x0c\x06\x06\x2b\x06\x01\x05\x05\x02\xa0\x02\x30\x00"
    sec_off = 64 + 64
    ctx_off = (sec_off + len(blob) + 7) & ~7 if ctxs else 0
    body = struct.pack("<HHHH16sIIIIQQHHI", 65, 1, dialect, len(ctxs), b"DUETOS-FUZZ-GUID", 0,
                       0x100000, 0x100000, 0x100000, 0, 0, sec_off, len(blob), ctx_off)
    pkt = hdr(NEGOTIATE) + body + blob
    for i, c in enumerate(ctxs):
        if i == 0:
            pkt = pad8(pkt)
        pkt += pad8(c) if i + 1 < len(ctxs) else c
    return pkt


def ntlm_challenge():
    tn = "DUET".encode("utf-16-le")
    av = b""
    for av_id, val in ((2, "DUET".encode("utf-16-le")), (1, "SRV".encode("utf-16-le")), (7, b"\x01" * 8)):
        av += struct.pack("<HH", av_id, len(val)) + val
    av += struct.pack("<HH", 0, 0)
    flags = 0x00000001 | 0x00000200 | 0x00800000 | 0x02000000 | 0x00080000
    return (b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", len(tn), len(tn), 56)
            + struct.pack("<I", flags) + bytes(range(1, 9)) + b"\x00" * 8
            + struct.pack("<HHI", len(av), len(av), 56 + len(tn)) + bytes([10, 0]) + struct.pack("<H", 19041)
            + b"\x00\x00\x00\x0f" + tn + av)


def der_len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xFF])


def der(tag, body):
    return bytes([tag]) + der_len(len(body)) + body


def spnego_resp(token):
    # NegTokenResp: [1] SEQUENCE { negState accept-incomplete, responseToken }
    seq = der(0x30, der(0xA0, der(0x0A, b"\x01")) + der(0xA2, der(0x04, token)))
    return der(0xA1, seq)


def dir_entry(name, last):
    n = name.encode("utf-16-le")
    fixed = struct.pack("<II4QQQIIIBB24sHQ", 0, 0, 1, 2, 3, 4, 512, 4096, 0x20, len(n), 0, 0, 0,
                        b"\x00" * 24, 0, 7)
    e = fixed + n
    if not last:
        e = pad8(e)
        e = struct.pack("<I", len(e)) + e[4:]
    return e


def netbios(pkt):
    return b"\x00" + struct.pack(">I", len(pkt))[1:] + pkt


def stream(flags, alg, body):
    return bytes([9, flags, alg, 255, 255, 255, 255]) + body


def main():
    d = S.out_dir("smb2")
    seeds = {}
    n210 = negotiate(0x0210)
    n311 = negotiate(0x0311, (
        neg_ctx(1, struct.pack("<HHH", 1, 32, 1) + bytes(range(32))),
        neg_ctx(2, struct.pack("<HH", 1, 1)),
        neg_ctx(8, struct.pack("<HH", 1, 1))))
    chal = ntlm_challenge()
    seeds["m1_neg_210"] = bytes([1]) + n210
    seeds["m1_neg_311"] = bytes([1]) + n311
    seeds["m8_ntlm_challenge"] = bytes([8]) + chal
    seeds["m8_spnego_challenge"] = bytes([8]) + spnego_resp(chal)
    ss = (hdr(SESSION_SETUP, 1, 0xC0000016, session=0x1122) + struct.pack("<HHHH", 9, 0, 72, len(chal)) + chal)
    seeds["m2_session_setup"] = bytes([2]) + ss
    ctx = struct.pack("<IHHHHI", 0, 16, 4, 0, 24, 8) + b"MxAc" + b"\x00" * 4 + struct.pack("<II", 0, 0x1F01FF)
    create = (hdr(CREATE, 3, session=0x1122, ident=1 << 32)
              + struct.pack("<HBBI4QQQII16sII", 89, 0, 0, 1, 0, 0, 0, 0, 4096, 10, 0x20, 0,
                            b"F" * 16, 152, len(ctx)) + ctx)
    seeds["m3_create"] = bytes([3]) + create
    payload = b"hello from smb2"
    rd = hdr(READ, 4, session=0x1122) + struct.pack("<HBBIII", 17, 80, 0, len(payload), 0, 0) + payload
    seeds["m4_read"] = bytes([4]) + rd
    listing = dir_entry(".", False) + dir_entry("..", False) + dir_entry("readme.txt", True)
    qd = hdr(QUERY_DIR, 5, session=0x1122) + struct.pack("<HHI", 9, 72, len(listing)) + listing
    seeds["m5_query_dir"] = bytes([5]) + qd
    seeds["m7_dir_raw"] = bytes([7]) + listing
    info = struct.pack("<QQIBBH", 4096, 10, 1, 0, 0, 0)
    qi = hdr(QUERY_INFO, 6, session=0x1122) + struct.pack("<HHI", 9, 72, len(info)) + info
    seeds["m6_query_info"] = bytes([6]) + qi
    seeds["m0_header"] = bytes([0]) + n210[:64]
    interim = hdr(NEGOTIATE, 0, 0x00000103, SERVER_TO_REDIR | ASYNC, ident=0x77) + struct.pack("<HBBI", 9, 0, 0, 0) + b"\x00"
    final = bytearray(n210)
    struct.pack_into("<I", final, 16, SERVER_TO_REDIR | ASYNC)
    struct.pack_into("<Q", final, 32, 0x77)
    seeds["m9_neg"] = stream(0, 0, netbios(n210))
    seeds["m9_neg_311"] = stream(0x30, 0, netbios(n311))
    seeds["m9_interim"] = stream(0, 0, netbios(interim) + netbios(bytes(final)))
    brk = hdr(OPLOCK_BREAK, 0xFFFFFFFFFFFFFFFF) + struct.pack("<HBBI16s", 24, 1, 0, 0, b"F" * 16)
    seeds["m9_oplock_break"] = stream(0, 0, netbios(brk) + netbios(n210))
    seeds["m9_transform"] = stream(0, 0, netbios(b"\xfdSMB" + b"\x00" * 48))
    seeds["m9_session"] = stream(2, 0, netbios(ss))
    seeds["m9_querydir"] = stream(4, 0, netbios(qd))
    seeds["m9_querydir_signed_cmac"] = stream(0x35, 2, netbios(qd))
    seeds["m9_read"] = stream(6, 0, netbios(rd))
    seeds["m9_read_signed_hmac"] = stream(0x07, 1, netbios(rd))
    # Rightly signed: the client accepts them and parses what is behind the gate.
    qd4 = hdr(QUERY_DIR, 4, session=0x1122334455667788, ident=1 << 32) + qd[64:]
    rd4 = hdr(READ, 4, session=0x1122334455667788, ident=1 << 32) + rd[64:]
    end = hdr(QUERY_DIR, 5, 0x80000006, session=0x1122334455667788, ident=1 << 32) + struct.pack("<HBBI", 9, 0, 0, 0) + b"\x00"
    for tag, alg in (("hmac", 1), ("cmac", 2)):
        seeds["m9_querydir_accepted_" + tag] = stream(0x3D, alg, netbios(qd4) + netbios(end))
        seeds["m9_read_accepted_" + tag] = stream(0x0F, alg, netbios(rd4))
    for name, blob in seeds.items():
        S.write(d, name, blob)
        # truncated variant of each framed seed: length gates
        S.write(d, name + "-trunc", blob[:max(1, len(blob) - 9)])


if __name__ == "__main__":
    main()
