#!/usr/bin/env python3
"""DuetOS signed privileged-origin policy builder (design decision DP-22).

Builds the signed privileged-origin policy and signs it with the EXISTING
firmware-package signing path: the policy is a DUETFWPK envelope (family 0,
short_name "duetos-priv-origins") whose payload is the origin table, and the
FWSG RSA-PKCS1-v1.5 trailer is produced by tools/build/fw-sign.py's sign()
with the same key handling and key ids.

Where the policy goes: INTO THE KERNEL IMAGE, never onto a disk. Configure the
kernel with -DDUETOS_PRIV_ORIGIN_POLICY=/abs/path/privorig.pol and the build
embeds the file in the kernel's read-only .rodata
(kernel/web/priv_origin_policy_load.cpp). The kernel reads no policy from any
file system; a build without the option has no privileged origins.

Which key: exactly one root per build may sign a policy
(kernel/web/priv_origin_policy_trust.h):
  - Debug kernels (DUETOS_BUILD_FLAVOR=1) accept only the in-tree DEV key
    (pubkey id 1, tools/build/fw-signing-keys/dev-fw-signing-private.pem). Its
    private half is public, so a Debug image must never be deployed.
  - Release kernels accept only the production root supplied with
    -DDUETOS_FW_TRUST_ROOT_HEADER=/abs/prod_root.h (a header defining
    duetos::core::kFwProductionTrustRoot; public key only). Sign with the
    matching private key and --pubkey-id <its id>. Without that header a
    release kernel has no privileged-origin root and refuses every policy,
    including dev-signed ones.

Payload (little-endian), wire format spec: wiki/kernel/Privileged-Origin.md
    0   8  magic "DUETPOL1"
    8   2  format_version (=1)
    10  2  origin_count (1..4)
    12  4  policy_version (>=1, monotonic; kernel floor kPolicyMinVersion)
    16 16  reserved (0)
    32  N  origin_count x 232-byte entries:
           0  64  host (lowercase, NUL-padded)
           64 32  path prefix ("/..." NUL-padded)
           96  2  port
           98  2  caps (bit0 fs.read, 1 fs.write, 2 proc.spawn, 3 kernel.read, 4 net)
           100 1  pin_count (1..4)
           101 3  reserved (0)
           104 128 four 32-byte SHA-256 SPKI pins (unused slots zero)

Usage:
    priv-origin-sign.py --version 3 --out privorig.pol \\
        --origin "claude.ai:443/code caps=fs.read,fs.write,net pin=<64 hex> pin-cert=leaf.pem"
    cmake --preset x86_64-debug -DDUETOS_PRIV_ORIGIN_POLICY=$PWD/privorig.pol

    --origin may repeat (max 4). caps=all grants every binding class. Two
    origins on the same host+port must not have overlapping path prefixes
    (equal, or one a segment-boundary prefix of the other); the kernel refuses
    such a policy so a URL can never match two entries.
    pin=<hex> is a SHA-256 over the server leaf SubjectPublicKeyInfo DER;
    pin-cert=<pem> derives it from a PEM certificate.

Test-fixture mode (kernel self-test + host tests):
    priv-origin-sign.py --emit-test-fixture > kernel/web/priv_origin_policy_test_vectors.h
"""

import argparse
import hashlib
import importlib.util
import re
import struct
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("duetos_fw_sign", _HERE / "fw-sign.py")
fw_sign = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fw_sign)

PAYLOAD_MAGIC = b"DUETPOL1"
FORMAT_VERSION = 1
HEADER_BYTES = 32
ENTRY_BYTES = 232
MAX_ORIGINS = 4
MAX_PINS = 4
TYPE_TAG = b"duetos-priv-origins"
FILE_MAX_BYTES = 4096

CAP_BITS = {"fs.read": 1 << 0, "fs.write": 1 << 1, "proc.spawn": 1 << 2, "kernel.read": 1 << 3, "net": 1 << 4}
CAP_ALL = 0x1F

_HOST_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")
_PREFIX_SEG_RE = re.compile(r"^[A-Za-z0-9._~-]+$")


def _validate_host(host: str) -> None:
    if not host or len(host) > 64:
        raise ValueError(f"host {host!r}: length must be 1..64")
    for label in host.split("."):
        if not _HOST_LABEL_RE.match(label):
            raise ValueError(f"host {host!r}: lowercase [a-z0-9-] labels only")


def _validate_prefix(prefix: str) -> None:
    if not prefix.startswith("/") or len(prefix) > 32:
        raise ValueError(f"prefix {prefix!r}: must start with '/' and be <= 32 chars")
    if prefix == "/":
        return
    if prefix.endswith("/"):
        raise ValueError(f"prefix {prefix!r}: no trailing '/'")
    for seg in prefix[1:].split("/"):
        if seg in ("", ".", "..") or not _PREFIX_SEG_RE.match(seg):
            raise ValueError(f"prefix {prefix!r}: bad segment {seg!r}")


def _pin_is_placeholder(pin: bytes) -> bool:
    return pin in (bytes(32), b"\xff" * 32, b"\xa5" * 32)


def spki_pin_from_cert(pem_path: str) -> bytes:
    cert = x509.load_pem_x509_certificate(Path(pem_path).read_bytes())
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).digest()


def parse_origin_spec(spec: str) -> dict:
    """'host[:port]/prefix caps=a,b pin=<hex> pin-cert=<pem>' -> entry dict."""
    parts = spec.split()
    if not parts:
        raise ValueError("empty --origin")
    m = re.match(r"^([^:/]+)(?::(\d+))?(/.*)$", parts[0])
    if not m:
        raise ValueError(f"origin {parts[0]!r}: expected host[:port]/prefix")
    entry = {"host": m.group(1), "port": int(m.group(2) or 443), "prefix": m.group(3), "caps": 0, "pins": []}
    for opt in parts[1:]:
        key, _, val = opt.partition("=")
        if key == "caps":
            for name in val.split(","):
                if name == "all":
                    entry["caps"] |= CAP_ALL
                elif name in CAP_BITS:
                    entry["caps"] |= CAP_BITS[name]
                else:
                    raise ValueError(f"unknown cap {name!r} (known: {', '.join(CAP_BITS)}, all)")
        elif key == "pin":
            entry["pins"].append(bytes.fromhex(val.replace(":", "")))
        elif key == "pin-cert":
            entry["pins"].append(spki_pin_from_cert(val))
        else:
            raise ValueError(f"unknown origin option {key!r}")
    return entry


def prefixes_overlap(a: str, b: str) -> bool:
    """Mirror of PrefixesOverlap in kernel/web/priv_origin_policy.cpp."""
    if a == b:
        return True
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return long_.startswith(short) and (short == "/" or long_[len(short)] == "/")


def _raw_payload(version: int, entries: list) -> bytes:
    """Payload bytes with no validation (test fixtures that must be malformed)."""
    out = bytearray(HEADER_BYTES)
    out[0:8] = PAYLOAD_MAGIC
    struct.pack_into("<HHI", out, 8, FORMAT_VERSION, len(entries), version)
    for e in entries:
        ent = bytearray(ENTRY_BYTES)
        host = e["host"].encode("ascii")
        prefix = e["prefix"].encode("ascii")
        ent[0 : len(host)] = host
        ent[64 : 64 + len(prefix)] = prefix
        struct.pack_into("<HH", ent, 96, e["port"], e["caps"])
        ent[100] = len(e["pins"])
        for i, pin in enumerate(e["pins"]):
            ent[104 + 32 * i : 136 + 32 * i] = pin
        out += ent
    return bytes(out)


def build_payload(version: int, entries: list) -> bytes:
    if not 1 <= len(entries) <= MAX_ORIGINS:
        raise ValueError(f"need 1..{MAX_ORIGINS} origins")
    if version < 1 or version > 0xFFFFFFFF:
        raise ValueError("policy version must be 1..2^32-1")
    out = bytearray(HEADER_BYTES)
    out[0:8] = PAYLOAD_MAGIC
    struct.pack_into("<HHI", out, 8, FORMAT_VERSION, len(entries), version)
    seen = set()
    for e in entries:
        _validate_host(e["host"])
        _validate_prefix(e["prefix"])
        if not 1 <= e["port"] <= 0xFFFF:
            raise ValueError(f"port {e['port']}: must be 1..65535")
        if e["caps"] == 0 or e["caps"] & ~CAP_ALL:
            raise ValueError(f"{e['host']}: caps must be a non-empty subset of {CAP_ALL:#x}")
        if not 1 <= len(e["pins"]) <= MAX_PINS:
            raise ValueError(f"{e['host']}: need 1..{MAX_PINS} SPKI pins")
        for host, port, prefix in seen:
            if host == e["host"] and port == e["port"] and prefixes_overlap(prefix, e["prefix"]):
                raise ValueError(f"origin {e['host']}:{e['port']}{e['prefix']} overlaps {prefix} "
                                 "(duplicate or nested prefix on the same host+port)")
        seen.add((e["host"], e["port"], e["prefix"]))
        ent = bytearray(ENTRY_BYTES)
        host = e["host"].encode("ascii")
        prefix = e["prefix"].encode("ascii")
        ent[0 : len(host)] = host
        ent[64 : 64 + len(prefix)] = prefix
        struct.pack_into("<HH", ent, 96, e["port"], e["caps"])
        ent[100] = len(e["pins"])
        for i, pin in enumerate(e["pins"]):
            if len(pin) != 32 or _pin_is_placeholder(pin):
                raise ValueError(f"{e['host']}: pin {i} must be a 32-byte non-placeholder SHA-256")
            ent[104 + 32 * i : 136 + 32 * i] = pin
        out += ent
    return bytes(out)


def build_envelope(payload: bytes, short_name: bytes = TYPE_TAG, family: int = 0) -> bytes:
    """Unsigned DUETFWPK v1 envelope (layout of kernel/loader/firmware_package.cpp)."""
    hdr = bytearray(fw_sign.FW_PACKAGE_HEADER_BYTES)
    hdr[0:8] = fw_sign.FW_PACKAGE_MAGIC
    struct.pack_into("<HHH", hdr, 8, 1, fw_sign.FW_PACKAGE_HEADER_BYTES, family)
    hdr[14] = 0  # source_kind Unknown
    struct.pack_into("<IIII", hdr, 16, 0, fw_sign.FW_PACKAGE_HEADER_BYTES, len(payload), 0)
    hdr[32:64] = hashlib.sha256(payload).digest()
    hdr[64 : 64 + len(short_name)] = short_name
    return bytes(hdr) + payload


def sign_policy(payload: bytes, priv_key, pubkey_id: int, **env) -> bytes:
    signed = fw_sign.sign(build_envelope(payload, **env), priv_key, pubkey_id)
    if len(signed) > FILE_MAX_BYTES:
        raise ValueError(f"signed policy is {len(signed)} bytes; kernel ceiling is {FILE_MAX_BYTES}")
    return signed


# ---- test fixture -----------------------------------------------------------

FIXTURE_VERSION = 7
# Key id of the throwaway "production" root the host tests compile in through
# DUETOS_FW_TRUST_ROOT_HEADER (tests/host/priv_origin_prod_root_dp22b.h).
PROD_TEST_PUBKEY_ID = 0x7E57


def _fixture_pin(i: int) -> bytes:
    return hashlib.sha256(f"duetos-dp22-fixture-pin-{i}".encode()).digest()


def _fixture_entries(host0: str = "claude.ai") -> list:
    return [
        {"host": host0, "port": 443, "prefix": "/code", "caps": CAP_ALL, "pins": [_fixture_pin(0), _fixture_pin(1)]},
        {"host": "tools.duetos.test", "port": 8443, "prefix": "/console", "caps": CAP_BITS["fs.read"],
         "pins": [_fixture_pin(2)]},
    ]


def _overlap_entries() -> list:
    """claude.ai:443 "/code" (all) and "/code/admin" (fs.read): nested prefixes."""
    return [
        {"host": "claude.ai", "port": 443, "prefix": "/code", "caps": CAP_ALL, "pins": [_fixture_pin(0)]},
        {"host": "claude.ai", "port": 443, "prefix": "/code/admin", "caps": CAP_BITS["fs.read"],
         "pins": [_fixture_pin(1)]},
    ]


def _c_array(name: str, data: bytes) -> list:
    lines = [f"inline constexpr u32 {name}Bytes = {len(data)};", f"inline constexpr u8 {name}[] = {{"]
    for i in range(0, len(data), 16):
        row = ", ".join(f"0x{b:02X}" for b in data[i : i + 16])
        lines.append(f"    {row}{',' if i + 16 < len(data) else ''}")
    lines.append("};")
    return lines


def build_test_fixture(priv_key, pubkey_id: int) -> str:
    payload = build_payload(FIXTURE_VERSION, _fixture_entries())
    valid = sign_policy(payload, priv_key, pubkey_id)
    # Same payload signed by a key the kernel does not trust (ephemeral,
    # never written anywhere), claiming the dev key id.
    rogue = rsa.generate_private_key(public_exponent=65537, key_size=priv_key.key_size)
    wrong_key = sign_policy(payload, rogue, pubkey_id)
    unsigned = build_envelope(payload)
    # A correctly signed policy whose table is malformed (uppercase host):
    # proves validation still runs after the signature verifies. Built
    # without build_payload's host check.
    bad = bytearray(payload)
    bad[HEADER_BYTES : HEADER_BYTES + 9] = b"Claude.AI"
    bad_entry = sign_policy(bytes(bad), priv_key, pubkey_id)
    # A correctly signed envelope with a firmware type tag, not a policy.
    wrong_type = sign_policy(payload, priv_key, pubkey_id, short_name=b"ath9k-htc-custom", family=3)
    # A correctly signed policy with two overlapping prefixes on one origin.
    overlap = sign_policy(_raw_payload(FIXTURE_VERSION, _overlap_entries()), priv_key, pubkey_id)
    # The valid payload signed by a throwaway "production" key (private half
    # discarded); its public modulus is emitted so a host test can compile it
    # in as kFwProductionTrustRoot and prove the release path end to end.
    prod_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    prod = sign_policy(payload, prod_key, PROD_TEST_PUBKEY_ID)
    prod_modulus = prod_key.public_key().public_numbers().n.to_bytes(256, "big")

    out = [
        "// AUTO-GENERATED by tools/build/priv-origin-sign.py --emit-test-fixture",
        "// DO NOT EDIT BY HAND. Re-run with the dev firmware keypair to regenerate.",
        "//",
        "// Signed privileged-origin policy fixtures (DP-22) for PrivOriginPolicySelfTest",
        "// and tests/host/test_priv_origin_policy_dp22.cpp. Signed with",
        "// tools/build/fw-signing-keys/dev-fw-signing-private.pem (pubkey id 1),",
        "// verifiable with kFwTrustRoots in kernel/loader/firmware_package_trust.h.",
        "// kPolicyFixtureWrongKey is signed by a throwaway key generated per run.",
        "// kPolicyFixtureProd is signed by another throwaway key (id kPolicyFixtureProdPubkeyId,",
        "// public modulus kPolicyFixtureProdModulus, e=65537) for the release-flavour host tests.",
        "//",
        f"// Valid policy: version {FIXTURE_VERSION};",
        "//   [0] https://claude.ai/code             caps=all     pins={Pin0, Pin1}",
        "//   [1] https://tools.duetos.test:8443/console caps=fs.read pins={Pin2}",
        "",
        "#pragma once",
        "",
        '#include "util/types.h"',
        "",
        "namespace duetos::web::priv::testvec",
        "{",
        "// Generated byte tables keep the generator's 16-per-row layout.",
        "// clang-format off",
        f"inline constexpr u32 kPolicyFixtureVersion = {FIXTURE_VERSION};",
        f"inline constexpr u16 kPolicyFixtureProdPubkeyId = 0x{PROD_TEST_PUBKEY_ID:04X};",
        "",
    ]
    for i in range(3):
        out += _c_array(f"kPolicyFixturePin{i}", _fixture_pin(i))
    for name, blob in (("kPolicyFixtureValid", valid), ("kPolicyFixtureWrongKey", wrong_key),
                       ("kPolicyFixtureUnsigned", unsigned), ("kPolicyFixtureBadEntry", bad_entry),
                       ("kPolicyFixtureWrongType", wrong_type), ("kPolicyFixtureOverlap", overlap),
                       ("kPolicyFixtureProd", prod), ("kPolicyFixtureProdModulus", prod_modulus)):
        out.append("")
        out += _c_array(name, blob)
    out += ["// clang-format on", "", "} // namespace duetos::web::priv::testvec", ""]
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--origin", action="append", default=[], help="origin spec (repeat, max 4)")
    ap.add_argument("--version", type=int, help="monotonic policy version (>= 1)")
    ap.add_argument("--out", help="output policy file (embed with -DDUETOS_PRIV_ORIGIN_POLICY=<path>)")
    ap.add_argument("--key", default=str(_HERE / "fw-signing-keys" / "dev-fw-signing-private.pem"),
                    help="RSA private key (PEM, PKCS#8); default: the DEV firmware key")
    ap.add_argument("--pubkey-id", type=int, default=1,
                    help="firmware trust-root key id (1=dev: accepted by Debug kernels only)")
    ap.add_argument("--emit-test-fixture", action="store_true",
                    help="emit kernel/web/priv_origin_policy_test_vectors.h on stdout")
    args = ap.parse_args()

    priv_key = serialization.load_pem_private_key(Path(args.key).read_bytes(), password=None)

    if args.emit_test_fixture:
        sys.stdout.write(build_test_fixture(priv_key, args.pubkey_id))
        return 0

    if not args.origin or args.version is None or not args.out:
        ap.error("--origin, --version and --out are required unless --emit-test-fixture is set")
    try:
        entries = [parse_origin_spec(s) for s in args.origin]
        signed = sign_policy(build_payload(args.version, entries), priv_key, args.pubkey_id)
    except ValueError as exc:
        ap.error(str(exc))
    Path(args.out).write_bytes(signed)
    print(f"policy v{args.version}: {len(entries)} origin(s), {len(signed)} bytes -> {args.out}")
    if args.pubkey_id == 1:
        print("note: signed with the DEV key id 1 - only Debug kernels accept it; a release kernel refuses it")
    return 0


if __name__ == "__main__":
    sys.exit(main())
