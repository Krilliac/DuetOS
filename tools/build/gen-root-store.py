#!/usr/bin/env python3
"""
gen-root-store.py -- generate the DuetOS TLS trust-anchor table from the
Mozilla NSS root store (certdata.txt, the CCADB-derived source of truth for
the Mozilla root program).

WHAT IT EMITS
    kernel/net/x509_root_store_generated.h: one `constexpr u8` DER array per
    root whose CKA_TRUST_SERVER_AUTH is CKT_NSS_TRUSTED_DELEGATOR (i.e. the
    root is a trust anchor for TLS server authentication), plus a table
    `kGeneratedRoots[]` of `GeneratedRoot` rows:

        der, der_len          the certificate DER (CKA_VALUE), byte for byte
        name                  CKA_LABEL (ASCII; non-ASCII bytes escaped)
        sha256                SHA-256 over the DER (pin; the kernel self-test
                              re-hashes and compares)
        trust_bits            kTrustServerAuth | kTrustEmail | kTrustCodeSign
                              (CKT_NSS_TRUSTED_DELEGATOR per purpose)
        server_distrust_after Unix seconds of CKA_NSS_SERVER_DISTRUST_AFTER,
                              0 when the attribute is CK_FALSE. Leaves whose
                              notBefore is later than this must not chain to
                              the root (Mozilla "distrust after" semantics).

    Trust objects are joined to certificate objects by SHA-1(DER) ==
    CKA_CERT_SHA1_HASH, not by label, so a relabelled or duplicated label
    can never attach the wrong trust bits to a root.

INPUT
    certdata.txt from
      https://hg.mozilla.org/projects/nss/raw-file/tip/lib/ckfw/builtins/certdata.txt
    Fetch it into an empty directory and pass the path; the script never
    downloads anything itself (keeps the generator offline/reproducible).

USAGE
    curl -sSL -o /tmp/nss/certdata.txt \
        https://hg.mozilla.org/projects/nss/raw-file/tip/lib/ckfw/builtins/certdata.txt
    python3 -I tools/build/gen-root-store.py /tmp/nss/certdata.txt \
        -o kernel/net/x509_root_store_generated.h

    The output is deterministic for a given input (sorted by label, then
    SHA-256); the header records the SHA-256 of the input file so a reviewer
    can confirm which certdata.txt revision produced it.

EXCLUSIONS
    --exclude-sha256 HEX (repeatable) drops a root by DER fingerprint. Use it
    only for an anchor the kernel verifier provably cannot parse (the boot
    self-test fails closed on an unparseable embedded root); record why in
    the commit. None are excluded by default.
"""

import argparse
import datetime
import hashlib
import re
import sys

TRUST_SERVER_AUTH = 1 << 0
TRUST_EMAIL = 1 << 1
TRUST_CODE_SIGN = 1 << 2

_OCTAL_RE = re.compile(r"\\([0-7]{3})")


def _parse_objects(text):
    """Yield dicts of attribute -> (type, value) for each certdata object."""
    lines = text.splitlines()
    obj = None
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i].strip()
        i += 1
        if line.startswith("#") or not line:
            continue
        if line.startswith("BEGINDATA"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 2:
            raise ValueError("unparseable certdata line %d: %r" % (i, line))
        attr, typ = parts[0], parts[1]
        if attr == "CKA_CLASS":
            if obj is not None:
                yield obj
            obj = {}
        if obj is None:
            # Attributes before the first CKA_CLASS (none in practice) are
            # a format violation: refuse rather than guess.
            raise ValueError("attribute outside an object at line %d" % i)
        if typ == "MULTILINE_OCTAL":
            buf = bytearray()
            while True:
                if i >= n:
                    raise ValueError("unterminated MULTILINE_OCTAL for %s" % attr)
                raw = lines[i].strip()
                i += 1
                if raw == "END":
                    break
                matched = _OCTAL_RE.findall(raw)
                if "".join("\\" + m for m in matched) != raw:
                    raise ValueError("bad octal line %d: %r" % (i, raw))
                buf.extend(int(m, 8) for m in matched)
            obj[attr] = (typ, bytes(buf))
        else:
            value = parts[2] if len(parts) > 2 else ""
            obj[attr] = (typ, value)
    if obj is not None:
        yield obj


def _utf8_label(value):
    m = re.fullmatch(r'"(.*)"', value)
    if m is None:
        raise ValueError("bad CKA_LABEL %r" % value)
    return m.group(1)


def _parse_utctime(raw):
    """Parse an X.690 UTCTime / GeneralizedTime string (Z form) to Unix secs."""
    s = raw.decode("ascii")
    if re.fullmatch(r"\d{12}Z", s):
        yy = int(s[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        rest = s[2:12]
    elif re.fullmatch(r"\d{14}Z", s):
        year = int(s[0:4])
        rest = s[4:14]
    else:
        raise ValueError("unsupported distrust-after time %r" % s)
    dt = datetime.datetime(
        year,
        int(rest[0:2]),
        int(rest[2:4]),
        int(rest[4:6]),
        int(rest[6:8]),
        int(rest[8:10]),
        tzinfo=datetime.timezone.utc,
    )
    return int(dt.timestamp())


def _c_string(label):
    out = []
    for ch in label:
        o = ord(ch)
        if ch in ('"', "\\"):
            out.append("\\" + ch)
        elif 0x20 <= o < 0x7F:
            out.append(ch)
        else:
            for b in ch.encode("utf-8"):
                out.append("\\%03o" % b)
    return '"' + "".join(out) + '"'


def collect(text, exclude):
    certs = {}
    trusts = {}
    for obj in _parse_objects(text):
        cls = obj.get("CKA_CLASS", ("", ""))[1]
        if cls == "CKO_CERTIFICATE":
            if obj.get("CKA_CERTIFICATE_TYPE", ("", ""))[1] != "CKC_X_509":
                continue
            der = obj["CKA_VALUE"][1]
            label = _utf8_label(obj["CKA_LABEL"][1])
            distrust = 0
            da = obj.get("CKA_NSS_SERVER_DISTRUST_AFTER")
            if da is not None and da[0] == "MULTILINE_OCTAL":
                distrust = _parse_utctime(da[1])
            elif da is not None and da != ("CK_BBOOL", "CK_FALSE"):
                raise ValueError("unexpected CKA_NSS_SERVER_DISTRUST_AFTER %r for %s" % (da, label))
            sha1 = hashlib.sha1(der).digest()
            if sha1 in certs:
                raise ValueError("duplicate certificate DER for %s" % label)
            certs[sha1] = {"der": der, "label": label, "distrust": distrust}
        elif cls == "CKO_NSS_TRUST":
            sha1 = obj["CKA_CERT_SHA1_HASH"][1]
            if len(sha1) != 20:
                raise ValueError("bad CKA_CERT_SHA1_HASH length")
            bits = 0
            if obj.get("CKA_TRUST_SERVER_AUTH", ("", ""))[1] == "CKT_NSS_TRUSTED_DELEGATOR":
                bits |= TRUST_SERVER_AUTH
            if obj.get("CKA_TRUST_EMAIL_PROTECTION", ("", ""))[1] == "CKT_NSS_TRUSTED_DELEGATOR":
                bits |= TRUST_EMAIL
            if obj.get("CKA_TRUST_CODE_SIGNING", ("", ""))[1] == "CKT_NSS_TRUSTED_DELEGATOR":
                bits |= TRUST_CODE_SIGN
            if sha1 in trusts:
                raise ValueError("duplicate trust object")
            trusts[sha1] = bits

    roots = []
    for sha1, bits in trusts.items():
        if not bits & TRUST_SERVER_AUTH:
            continue
        cert = certs.get(sha1)
        if cert is None:
            raise ValueError("server-auth trust object without matching certificate")
        sha256 = hashlib.sha256(cert["der"]).hexdigest()
        if sha256 in exclude:
            continue
        roots.append(
            {
                "der": cert["der"],
                "label": cert["label"],
                "sha256": sha256,
                "bits": bits,
                "distrust": cert["distrust"],
            }
        )
    roots.sort(key=lambda r: (r["label"], r["sha256"]))
    return roots


def emit(roots, src_sha256, out):
    w = out.write
    w("#pragma once\n\n")
    w("// GENERATED FILE -- DO NOT EDIT BY HAND.\n")
    w("// Generator: tools/build/gen-root-store.py\n")
    w("// Source:    Mozilla NSS lib/ckfw/builtins/certdata.txt\n")
    w("// Source SHA-256: %s\n" % src_sha256)
    w("// Selection: CKA_TRUST_SERVER_AUTH == CKT_NSS_TRUSTED_DELEGATOR (%d roots).\n" % len(roots))
    w("//\n")
    w("// Included ONLY by kernel/net/x509_verify.cpp (internal linkage arrays).\n")
    w("// Regenerate with the command in the generator's docstring.\n\n")
    w('#include "util/types.h"\n\n')
    w("namespace duetos::net::x509::rootstore\n{\n\n")
    w("inline constexpr u8 kTrustServerAuth = 1u << 0;\n")
    w("inline constexpr u8 kTrustEmail = 1u << 1;\n")
    w("inline constexpr u8 kTrustCodeSign = 1u << 2;\n\n")
    w("struct GeneratedRoot\n{\n")
    w("    const u8* der;\n")
    w("    u32 der_len;\n")
    w("    const char* name;\n")
    w("    u8 sha256[32];\n")
    w("    u8 trust_bits;\n")
    w("    u64 server_distrust_after; // Unix seconds; 0 = no distrust-after date\n")
    w("};\n\n")
    w("// clang-format off\n")
    for idx, r in enumerate(roots):
        w("// %s\n" % r["label"].encode("ascii", "backslashreplace").decode("ascii"))
        w("// SHA-256 %s\n" % r["sha256"])
        w("inline constexpr u8 kRoot%03d[] = {\n" % idx)
        der = r["der"]
        for off in range(0, len(der), 16):
            chunk = der[off : off + 16]
            w("    " + ", ".join("0x%02x" % b for b in chunk) + ",\n")
        w("};\n")
    w("\ninline constexpr GeneratedRoot kGeneratedRoots[] = {\n")
    for idx, r in enumerate(roots):
        digest = bytes.fromhex(r["sha256"])
        w(
            "    {kRoot%03d, %du, %s,\n     {%s},\n     0x%02xu, %du},\n"
            % (
                idx,
                len(r["der"]),
                _c_string(r["label"]),
                ", ".join("0x%02x" % b for b in digest),
                r["bits"],
                r["distrust"],
            )
        )
    w("};\n")
    w("// clang-format on\n\n")
    w("inline constexpr u32 kGeneratedRootCount = %du;\n\n" % len(roots))
    w("} // namespace duetos::net::x509::rootstore\n")


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("certdata", help="path to NSS certdata.txt")
    ap.add_argument("-o", "--output", required=True, help="output header path")
    ap.add_argument("--exclude-sha256", action="append", default=[], help="drop a root by DER SHA-256 (hex)")
    args = ap.parse_args(argv)

    with open(args.certdata, "rb") as f:
        raw = f.read()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        print("certdata.txt is not UTF-8: %s" % exc, file=sys.stderr)
        return 1
    exclude = {e.lower().replace(":", "") for e in args.exclude_sha256}
    roots = collect(text, exclude)
    if not roots:
        print("no server-auth roots found -- refusing to emit an empty store", file=sys.stderr)
        return 1
    with open(args.output, "w", encoding="ascii", newline="\n") as out:
        emit(roots, hashlib.sha256(raw).hexdigest(), out)
    print("wrote %d roots to %s" % (len(roots), args.output))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
