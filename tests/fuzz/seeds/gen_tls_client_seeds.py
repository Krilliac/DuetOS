#!/usr/bin/env python3
# Seeds for tests/fuzz/fuzz_tls_client.cpp: complete connections, so that the
# fuzzer starts behind the handshake: TLS 1.3 (full, retry, resumption, client
# certificate request, staple), TLS 1.2 (ECDHE-ECDSA, ECDHE-RSA with both
# groups, RSA key exchange) and the QUIC CRYPTO form.
# The harness seals, answers with the right Finished and decides whether a
# signature is right; the messages here only need to have the right shape.

import base64
import os

from _seeds import be16, be32, le16, out_dir, write
from gen_tls_seeds import EMBEDDED_CERT_B64
from gen_x509_verify_seeds import FIXTURES, arrays

SESSION_ID = bytes(0x70 + i for i in range(32))
RANDOM = bytes(0xC0 + i for i in range(32))
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
X25519_BASE = bytes([9]) + bytes(31)
P256_BASE = bytes.fromhex("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                          "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
EC_LEAF = arrays(FIXTURES)["k_ec_leaf"]
EC_CA = arrays(FIXTURES)["k_ec_ca"]
RSA_LEAF = base64.b64decode(EMBEDDED_CERT_B64)
ECDSA_SIG = bytes([0x30, 8, 2, 2, 0x11, 0x22, 2, 2, 0x33, 0x44])

NO_SIG, NO_TRUST, CHECKER, REVOKED, QUIC, CLIENT_CERT = 1, 2, 4, 8, 16, 32
RAW, PLAIN, SEALED, INNER, CCS, END, RECORD = range(7)
SPLIT, FINISH = 8, 16


def step(kind, data=b""):
    return bytes([kind]) if kind & 7 in (CCS, END) else bytes([kind]) + le16(len(data)) + data


def be24(n):
    return n.to_bytes(3, "big")


def hs(kind, body=b""):
    return bytes([kind]) + be24(len(body)) + body


def ext(kind, body=b""):
    return be16(kind) + be16(len(body)) + body


def server_hello(*exts, random=RANDOM, sid=SESSION_ID, cipher=0x1301):
    block = b"".join(exts)
    return hs(2, b"\x03\x03" + random + bytes([len(sid)]) + sid + be16(cipher) + b"\0" + be16(len(block)) + block)


V13 = ext(0x2B, be16(0x0304))
SHARE = ext(0x33, be16(0x1D) + be16(32) + X25519_BASE)
SHARE_P256 = ext(0x33, be16(0x17) + be16(65) + P256_BASE)
HELLO = step(PLAIN, server_hello(V13, SHARE))


def encrypted_extensions(*exts):
    block = b"".join(exts)
    return hs(8, be16(len(block)) + block)


def certificate(*entries):
    """TLS 1.3 form: (der, extensions) pairs."""
    body = b"".join(be24(len(d)) + d + be16(len(x)) + x for d, x in entries)
    return hs(11, b"\0" + be24(len(body)) + body)


def certificate12(*ders):
    body = b"".join(be24(len(d)) + d for d in ders)
    return hs(11, be24(len(body)) + body)


def cert_verify(alg, sig):
    return hs(15, be16(alg) + be16(len(sig)) + sig)


def ticket(name, *exts):
    block = b"".join(exts)
    return hs(4, be32(7200) + be32(0x01020304) + b"\x02\x00\x01" + be16(len(name)) + name + be16(len(block)) + block)


KEY_UPDATE = hs(24, b"\x01")
CLOSE = step(INNER, b"\x15\x01\x00")
DATA = step(INNER, b"\x17HTTP/1.1 200 OK\r\n\r\nhello")
STAPLE = b"\x01" + be24(12) + bytes([0x30, 10]) + bytes(10)
CERT_REQUEST = hs(13, b"\x01\x07" + be16(10) + ext(0x0D, be16(4) + be16(0x0403) + be16(0x0804)))
EC_FLIGHT = certificate((EC_LEAF, b""), (EC_CA, b"")) + cert_verify(0x0403, ECDSA_SIG)
RSA_FLIGHT = certificate((RSA_LEAF, b"")) + cert_verify(0x0804, bytes([0x42]) * 256)
RESUMED = step(PLAIN, server_hello(V13, SHARE, ext(0x29, be16(0)))) + step(SEALED | FINISH, encrypted_extensions())


def full13(flight, hello=HELLO, ee=encrypted_extensions()):
    return hello + step(CCS) + step(SEALED | FINISH, ee + flight)


def flight12(cipher, cert, *middle, exts=()):
    return step(PLAIN, server_hello(ext(0xFF01, b"\0"), *exts, sid=b"", cipher=cipher) + certificate12(cert)
                + b"".join(middle) + hs(14))


def key_exchange(group, point, alg, sig):
    return hs(12, b"\x03" + be16(group) + bytes([len(point)]) + point + be16(alg) + be16(len(sig)) + sig)


ECDSA_KX = key_exchange(0x1D, X25519_BASE, 0x0403, ECDSA_SIG)
RSA_KX = key_exchange(0x17, P256_BASE, 0x0804, bytes([0x42]) * 256)
ECDSA12 = flight12(0xC02B, EC_LEAF, ECDSA_KX) + step(CCS)
RSA12 = flight12(0xC02F, RSA_LEAF, RSA_KX) + step(CCS)


def main():
    out = out_dir("tls_client")
    seeds = {
        "13-ecdsa": (0, full13(EC_FLIGHT) + DATA + CLOSE),
        "13-rsa": (0x40, full13(RSA_FLIGHT) + DATA + CLOSE),
        "13-one-record-each": (0, HELLO + b"".join(step(SEALED | SPLIT, m) for m in (
            encrypted_extensions(ext(0, b"")), certificate((EC_LEAF, b"")), cert_verify(0x0403, ECDSA_SIG)))
            + step(SEALED | FINISH) + DATA + CLOSE),
        "13-split-hello": (0, full13(EC_FLIGHT, step(PLAIN | SPLIT, server_hello(V13, SHARE))) + CLOSE),
        "13-retry-cookie": (0, step(PLAIN, server_hello(V13, ext(0x2C, be16(5) + b"cooky"), random=HRR_RANDOM))
                            + full13(EC_FLIGHT) + CLOSE),
        "13-retry-p256": (0, step(PLAIN, server_hello(V13, ext(0x33, be16(0x17)), random=HRR_RANDOM))
                          + full13(EC_FLIGHT, step(PLAIN, server_hello(V13, SHARE_P256))) + CLOSE),
        "13-key-update": (0x80, full13(EC_FLIGHT) + step(SEALED, KEY_UPDATE) + DATA + step(SEALED | SPLIT, KEY_UPDATE)
                          + DATA + CLOSE),
        "13-ticket-resume": (0, full13(EC_FLIGHT) + step(SEALED, ticket(b"ticket-one")) + DATA + step(END)
                             + RESUMED + step(SEALED | SPLIT, ticket(b"ticket-two", ext(0x2A, be32(0x4000))))
                             + DATA + CLOSE + RESUMED + CLOSE),
        "13-big-ticket": (0, full13(EC_FLIGHT) + step(SEALED | SPLIT, ticket(bytes(1400))) + DATA + CLOSE),
        "13-client-cert": (0, full13(CERT_REQUEST + EC_FLIGHT) + CLOSE),
        "13-staple": (CHECKER, full13(certificate((EC_LEAF, ext(5, STAPLE))) + cert_verify(0x0403, ECDSA_SIG)) + CLOSE),
        "13-revoked": (CHECKER | REVOKED, full13(EC_FLIGHT)),
        "13-bad-signature": (NO_SIG, full13(EC_FLIGHT)),
        "13-untrusted": (NO_TRUST, full13(EC_FLIGHT)),
        "13-alert": (0, HELLO + step(INNER, b"\x15\x02\x28")),
        "12-ecdsa": (0, ECDSA12 + DATA + step(INNER, b"\x17") + CLOSE),
        "12-ecdsa-split": (0x80, step(PLAIN | SPLIT, flight12(0xC02B, EC_LEAF, ECDSA_KX)[3:]) + step(CCS) + DATA
                           + CLOSE),
        "12-rsa-p256": (0, RSA12 + DATA + CLOSE),
        "12-rsa-kx": (0, flight12(0x009C, RSA_LEAF) + step(CCS) + DATA + step(INNER, b"\x15\x02\x28")),
        # Complete flights: only the refusal keeps these connections down.
        "12-ecdsa-bad-signature": (NO_SIG, ECDSA12 + DATA),
        "12-rsa-bad-signature": (NO_SIG, RSA12 + DATA),
        "12-untrusted": (NO_TRUST, ECDSA12 + DATA),
        "12-revoked": (CHECKER | REVOKED, ECDSA12 + DATA),
        "12-staple": (CHECKER, flight12(0xC02B, EC_LEAF, hs(22, STAPLE), ECDSA_KX, exts=(ext(5),)) + step(CCS) + CLOSE),
        "12-downgrade": (0, step(PLAIN, server_hello(random=RANDOM[:24] + b"DOWNGRD\x01", sid=b"", cipher=0xC02B))),
        "raw-alert": (0, step(RAW, b"\x15\x03\x03\x00\x02\x02\x46")),
        "raw-record": (0, step(RECORD, b"\x16" + server_hello(V13, SHARE))),
    }

    quic_ee = encrypted_extensions(ext(0x10, be16(4) + b"\x03doq"), ext(0x39, bytes([4, 4, 0x80, 1, 0, 0])))
    hello = step(0, server_hello(V13, SHARE, sid=b""))
    after = step(2, ticket(b"quic", ext(0x2A, be32(0xFFFFFFFF))))
    seeds.update({
        "quic": (QUIC, hello + step(1, quic_ee + EC_FLIGHT) + b"\x03" + after),
        "quic-bad-signature": (QUIC | NO_SIG, hello + step(1, quic_ee + EC_FLIGHT) + b"\x03"),
        "quic-untrusted": (QUIC | NO_TRUST, hello + step(1, quic_ee + EC_FLIGHT) + b"\x03"),
        "quic-split": (QUIC, hello + step(1, quic_ee[:9]) + step(1, quic_ee[9:] + EC_FLIGHT[:200])
                       + step(1, EC_FLIGHT[200:]) + b"\x03" + after[:3] + after[3:]),
        "quic-client-cert": (QUIC | CLIENT_CERT, hello + step(1, quic_ee + CERT_REQUEST + EC_FLIGHT) + b"\x03"),
        "quic-retry": (QUIC, step(0, server_hello(V13, ext(0x2C, be16(5) + b"cooky"), random=HRR_RANDOM, sid=b""))
                       + hello + step(1, quic_ee + EC_FLIGHT) + b"\x03"),
        "quic-key-update": (QUIC, hello + step(1, quic_ee + EC_FLIGHT) + b"\x03" + step(2, KEY_UPDATE)),
    })
    for label, (options, steps) in seeds.items():
        write(out, label, bytes([options]) + steps)
    print("wrote %d seeds to %s" % (len(seeds), out))


if __name__ == "__main__":
    main()
