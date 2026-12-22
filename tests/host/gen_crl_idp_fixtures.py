#!/usr/bin/env python3
"""Generate tests/host/crl_idp_fixtures.h: a test CA, leaves and CRLs with every issuingDistributionPoint shape.

The DER is written by hand because most of these CRLs are deliberately odd and OpenSSL's CLI refuses to make them.
Signing uses the openssl CLI with P-256 keys that exist only in a temporary directory and are thrown away.

  python3 tests/host/gen_crl_idp_fixtures.py > tests/host/crl_idp_fixtures.h
"""

import os
import subprocess
import sys
import tempfile


def tlv(tag, *parts):
    body = b"".join(parts)
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def seq(*parts):
    return tlv(0x30, *parts)


def integer(value):
    return tlv(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def oid(text):
    arcs = [int(a) for a in text.split(".")]
    out = bytes([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        while arc := arc >> 7:
            chunk.insert(0, 0x80 | (arc & 0x7F))
        out += bytes(chunk)
    return tlv(0x06, out)


def ext(ident, value, critical=False):
    return seq(oid(ident), tlv(0x01, b"\xff") if critical else b"", tlv(0x04, value))


def name(cn):
    return seq(tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0C, cn.encode()))))


def time(text):
    return tlv(0x17, text.encode())


ECDSA_SHA256 = seq(oid("1.2.840.10045.4.3.2"))
CRLDP, IDP, DELTA, CRL_NUMBER = "2.5.29.31", "2.5.29.28", "2.5.29.27", "2.5.29.20"
NOT_BEFORE, NOT_AFTER = time("260101000000Z"), time("360101000000Z")


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE, check=True).stdout


def sign(tbs, key):
    signature = openssl("dgst", "-sha256", "-sign", key, data=tbs)
    return seq(tbs, ECDSA_SHA256, tlv(0x03, b"\0", signature))


def cert(serial, subject, key_of_subject, exts, issuer, key):
    spki = openssl("pkey", "-in", key_of_subject, "-pubout", "-outform", "DER")
    return sign(
        seq(tlv(0xA0, integer(2)), integer(serial), ECDSA_SHA256, name(issuer), seq(NOT_BEFORE, NOT_AFTER),
            name(subject), spki, tlv(0xA3, seq(*exts))),
        key,
    )


def uri(text):
    return tlv(0x86, text.encode())


def full_name(*uris):
    """DistributionPointName fullName, wrapped in the distributionPoint [0] field."""
    return tlv(0xA0, tlv(0xA0, *[uri(u) for u in uris]))


U7, U8 = "http://crl.part.test/7.crl", "http://crl.part.test/8.crl"
USER, CA, REASONS, INDIRECT, ATTR = (tlv(0x81, b"\xff"), tlv(0x82, b"\xff"), tlv(0x83, b"\x01\x02"),
                                     tlv(0x84, b"\xff"), tlv(0x85, b"\xff"))


def main():
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        ca, leaf_key = os.path.join(tmp, "ca.pem"), os.path.join(tmp, "leaf.pem")
        for path in (ca, leaf_key):
            openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", path)
        ca_exts = [ext("2.5.29.19", seq(tlv(0x01, b"\xff")), True), ext("2.5.29.15", tlv(0x03, b"\x01\x86"), True)]
        out["ca"] = cert(1, "part_ca", ca, ca_exts, "part_ca", ca)

        def leaf(serial, *points):
            exts = [ext("2.5.29.17", seq(tlv(0x82, b"revoke.test")))]
            if points:
                exts.append(ext(CRLDP, seq(*[seq(p) for p in points])))
            return cert(serial, "leaf", leaf_key, exts, "part_ca", ca)

        out["leaf_good"] = leaf(0x1001, full_name(U7))
        out["leaf_revoked"] = leaf(0x1002, full_name(U7))
        out["leaf_two_points"] = leaf(0x1003, full_name("http://other.part.test/1.crl"), full_name(U7))
        # The only point that names 7.crl covers just some reasons, so it does not vouch for the whole CRL.
        out["leaf_reasons"] = leaf(0x1004, full_name(U8), full_name(U7) + tlv(0x81, b"\x01\x02"))
        out["leaf_no_point"] = leaf(0x1005)
        out["subordinate_ca"] = cert(0x1006, "sub", leaf_key, ca_exts + [ext(CRLDP, seq(seq(full_name(U7))))],
                                     "part_ca", ca)

        def crl(*exts, until=NOT_AFTER):
            revoked = seq(seq(integer(0x1002), time("260601000000Z"), seq(ext("2.5.29.21", tlv(0x0A, b"\x01")))))
            return sign(seq(integer(1), ECDSA_SHA256, name("part_ca"), NOT_BEFORE, until, revoked,
                            tlv(0xA0, seq(ext(CRL_NUMBER, integer(7)), *exts))), ca)

        def idp(*fields, critical=True, **kw):
            return crl(ext(IDP, seq(*fields), critical), **kw)

        out["crl_7_user"] = idp(full_name(U7), USER)  # what Google Trust Services and Let's Encrypt publish
        out["crl_7"] = idp(full_name(U7))
        out["crl_two_names"] = idp(full_name("http://mirror.part.test/7.crl", U7), USER)
        out["crl_user"] = idp(USER)
        out["crl_8_user"] = idp(full_name(U8), USER)
        out["crl_7_case"] = idp(full_name("http://crl.part.test/7.CRL"), USER)
        out["crl_7_longer"] = idp(full_name(U7 + "x"), USER)
        out["crl_relative"] = idp(tlv(0xA0, tlv(0xA1, seq(oid("2.5.4.3"), tlv(0x0C, b"7")))))
        out["crl_ca_only"] = idp(full_name(U7), CA)
        out["crl_attr_only"] = idp(full_name(U7), ATTR)
        out["crl_reasons"] = idp(full_name(U7), REASONS)
        out["crl_indirect"] = idp(full_name(U7), INDIRECT)
        out["crl_empty_idp"] = idp()
        out["crl_false_flag"] = idp(full_name(U7), tlv(0x81, b"\0"))
        out["crl_flag_order"] = idp(USER, full_name(U7))
        out["crl_flag_twice"] = idp(full_name(U7), USER, USER)
        out["crl_unknown_field"] = idp(full_name(U7), tlv(0x86, b"\xff"))
        out["crl_trailing"] = crl(ext(IDP, seq(full_name(U7), USER) + b"\0", True))
        out["crl_8_soft"] = idp(full_name(U8), USER, critical=False)
        out["crl_delta_soft"] = crl(ext(DELTA, integer(3)))
        out["crl_delta"] = crl(ext(IDP, seq(full_name(U7), USER), True), ext(DELTA, integer(3), True))
        out["crl_unknown_critical"] = crl(ext(IDP, seq(full_name(U7), USER), True), ext("1.2.3.4", b"\x05\x00", True))
        out["crl_stale"] = idp(full_name(U7), USER, until=time("260201000000Z"))

    print("#pragma once\n\n// GENERATED by tests/host/gen_crl_idp_fixtures.py -- do not edit.\n")
    print("namespace crl_idp_fixtures\n{\n\n// clang-format off")
    for key, der in out.items():
        print(f"inline constexpr unsigned char k_{key}[] = {{")
        for i in range(0, len(der), 16):
            print("    " + " ".join(f"0x{b:02x}," for b in der[i : i + 16]))
        print("};\n")
    print("// clang-format on\n\n} // namespace crl_idp_fixtures")


if __name__ == "__main__":
    sys.stdout.reconfigure(newline="\n")
    main()
