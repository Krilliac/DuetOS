#!/usr/bin/env python3
# Seeds for tests/fuzz/fuzz_x509_verify.cpp: the certificates, OCSP responses
# and the CRL of tests/host/tls_revocation_fixtures.h plus the extension
# vectors of the kernel self-test, each framed for the mode that parses it.
# The harness decides whether a signature is right, so certificates the
# fixtures lack (name constraints, every SAN type) are built here unsigned.
# Input: [mode][options][u16 LE length of A][A][B].

import os
import re

from _seeds import le16, out_dir, write

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "..", "..", "host", "tls_revocation_fixtures.h")
NET = os.path.join(HERE, "..", "..", "..", "kernel", "net")
LEAF, CHAIN, OCSP, CRL, STAPLE, REQUEST = range(6)
# Which signatures are wrong: A's own, a certificate's inside A, B's and the fixtures'.
WRONG_A, WRONG_INSIDE, WRONG_OUTSIDE = 0x80, 0x40, 0x20


def arrays(path):
    with open(path, encoding="utf-8") as f:
        text = re.sub(r"//[^\n]*", "", f.read())
    found = re.findall(r"constexpr (?:unsigned char|u8) (k\w+)\[\w*\] = \{([^{}]*)\}", text)
    return {name: bytes(int(x, 0) for x in body.replace("\n", " ").split(",") if x.strip()) for name, body in found}


def der(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    size = bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF])
    return bytes([tag]) + size + body


def children(blob):
    """The DER elements inside the outermost element of blob, whole."""
    def head(at):
        n, at = blob[at + 1], at + 2
        if n & 0x80:
            k = n & 0x7F
            n, at = int.from_bytes(blob[at:at + k], "big"), at + k
        return at, at + n
    at, end = head(0)
    out = []
    while at < end:
        stop = head(at)[1]
        out.append(blob[at:stop])
        at = stop
    return out


def name(cn, org=None):
    rdn = der(0x31, der(0x30, b"\x06\x03\x55\x04\x03", der(0x0C, cn)))
    if org:
        rdn = der(0x31, der(0x30, b"\x06\x03\x55\x04\x0a", der(0x0C, org))) + rdn
    return der(0x30, rdn)


def ext(arc, value, critical=False):
    return der(0x30, bytes([6, 3, 0x55, 0x1D, arc]), b"\x01\x01\xff" if critical else b"", der(4, value))


def certificate(like, issuer, subject, *exts):
    """`like` (a v3 EC certificate) with other names and extensions."""
    tbs, alg, sig = children(like)
    f = children(tbs)
    # version, serial, algorithm, issuer, validity, subject, key, extensions
    return der(0x30, der(0x30, *f[:3], issuer, f[4], subject, f[6], der(0xA3, der(0x30, *exts))), alg, sig)


CA_EXTS = (ext(0x13, der(0x30, b"\x01\x01\xff"), True), ext(0x0F, b"\x03\x02\x01\x06", True))
ORG = name(b"example", b"Duet")
SAN = {
    "dns": der(0x82, b"www.example.test"),
    "wildcard": der(0x82, b"*.example.test"),
    "ip4": der(0x87, bytes([10, 0, 0, 1])),
    "ip6": der(0x87, bytes.fromhex("20010db8000000000000000000000001")),
    "mail": der(0x81, b"a@example.test"),
    "uri": der(0x86, b"https://www.example.test/x"),
    "dir": der(0xA4, ORG),
    "rid": der(0x88, b"\x2a\x03\x04"),
}
SUBTREES = {
    "dns": der(0x82, b"example.test"),
    "ip4": der(0x87, bytes([10, 0, 0, 0, 255, 0, 0, 0])),
    "ip6": der(0x87, bytes.fromhex("20010db8" + "00" * 12 + "ffffffff" + "00" * 12)),
    "mail": der(0x81, b"example.test"),
    "uri": der(0x86, b".example.test"),
    "dir": der(0xA4, name(b"example", b"Duet")),
}
HOST = {"ip4": 1, "ip6": 2}


def main():
    d = out_dir("x509_verify")

    def put(name, mode, opt, a, b=b""):
        write(d, name, bytes([mode, opt]) + le16(len(a)) + a + b)

    fx = arrays(FIXTURES)
    if "k_ec_leaf" not in fx or "k_resp_good_ca" not in fx or "k_ec_ca_crl" not in fx:
        raise SystemExit("gen_x509_verify_seeds: fixture names changed in " + FIXTURES)
    for label, blob in fx.items():
        short = label[2:]
        if label.startswith("k_resp_"):
            put("ocsp-" + short, OCSP, 0, blob)
            put("staple-" + short, STAPLE, 0, blob)
        elif label.endswith("_crl"):
            put("crl-" + short, CRL, 0, blob)
        elif label.endswith(("_leaf", "_ca", "_resp")):
            put("cert-" + short, LEAF, 8, blob)
            put("chain-" + short, CHAIN, 8, blob, fx["k_rsa_ca"])
            put("req-" + short, REQUEST, 0, blob)
    put("ocsp-nonce-required", OCSP, 1, fx["k_resp_nonce"])
    # One wrong signature each, everything before it right.
    put("ocsp-unsigned", OCSP, WRONG_A, fx["k_resp_good_ca"])
    put("staple-unsigned", STAPLE, WRONG_A, fx["k_resp_good_ca"])
    put("crl-unsigned", CRL, WRONG_A, fx["k_ec_ca_crl"])
    put("ocsp-delegated-unsigned", OCSP, WRONG_A, fx["k_resp_delegated"])
    put("ocsp-delegate-unsigned", OCSP, WRONG_INSIDE, fx["k_resp_delegated"])
    put("ocsp-leaf-unsigned", OCSP, WRONG_OUTSIDE, fx["k_resp_good_ca"])
    put("crl-leaf-unsigned", CRL, WRONG_OUTSIDE, fx["k_ec_ca_crl"])
    for name_, blob in arrays(os.path.join(NET, "x509_wave3_vectors.h")).items():
        put("wave3-" + name_, CHAIN, 8, blob, fx["k_ec_ca"])

    like = fx["k_ec_leaf"]
    root = children(children(fx["k_ec_ca"])[0])[5]
    inter = name(b"inter")
    plain = certificate(like, root, inter, *CA_EXTS)
    for tag, san in SAN.items():
        # Host-named entries match on their own; the others ride along.
        sans = san if tag in ("dns", "wildcard", "ip4", "ip6") else SAN["dns"] + san
        leaf = certificate(like, inter, ORG, ext(0x11, der(0x30, sans)))
        opt = 8 | HOST.get(tag, 4)
        put("san-" + tag, CHAIN, opt, leaf, plain)
        if tag == "dns":
            put("chain-leaf-unsigned", CHAIN, opt | WRONG_A, leaf, plain)
            put("chain-inter-unsigned", CHAIN, opt | WRONG_OUTSIDE, leaf, plain)
        put("direct-" + tag, LEAF, opt, certificate(like, root, ORG, ext(0x11, der(0x30, sans))))
        if tag in SUBTREES or tag == "wildcard":
            tree = der(0x30, SUBTREES.get(tag, SUBTREES["dns"]))
            for kind, field in (("permitted", 0xA0), ("excluded", 0xA1)):
                nc = ext(0x1E, der(0x30, der(field, tree)), True)
                put("nc-%s-%s" % (kind, tag), CHAIN, opt, leaf, certificate(like, root, inter, *CA_EXTS, nc))


if __name__ == "__main__":
    main()
