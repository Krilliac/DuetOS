#!/usr/bin/env python3
"""Contract: the package-index trust path carries no symmetric demo key in release builds.

Source checks (L19 C7):
  - GlobalPkgInstallFromSignedIndex takes key_id/sig, never an HMAC key.
  - The demo HMAC key (kDemoKey) and its self-signing path sit only inside
    `#if defined(DUETOS_LAB_BUILD) && DUETOS_LAB_BUILD`; the #else arm answers LabOnly.
  - pkg_index_sig.cpp verifies through CopyReleaseKeys(TrustDomain::Package) and Ed25519Verify
    before ParseAuthenticatedPkgIndexBody.
  - shell_pkg_rdp.cpp prints the lab-only message for LabOnly.
Optional: with --elf PATH, the release ELF must not contain the demo key bytes "DUETPKG22SEEDKEY".
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
errors = 0


def fail(msg):
    global errors
    errors += 1
    print("FAIL:", msg)


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace")


store = read("kernel/fs/pkg_vfs_store.cpp")
hdr = read("kernel/fs/pkg_vfs_store.h")
sig = read("kernel/fs/pkg_index_sig.cpp")
shell = read("kernel/shell/shell_pkg_rdp.cpp")

if re.search(r"GlobalPkgInstallFromSignedIndex\([^)]*hmac_key", hdr + store):
    fail("GlobalPkgInstallFromSignedIndex still takes an HMAC key")
if "ParseEd25519SignedPkgIndex(index_data, index_len, key_id, sig" not in store:
    fail("GlobalPkgInstallFromSignedIndex does not verify through ParseEd25519SignedPkgIndex")

stack = []
for line in store.splitlines():
    s = line.strip()
    if s.startswith("#if"):
        stack.append(bool(re.search(r"DUETOS_LAB_BUILD", s)) and not s.startswith("#ifndef") and "!" not in s.split("DUETOS_LAB_BUILD")[0])
    elif s.startswith("#else") or s.startswith("#elif"):
        if stack:
            stack[-1] = False
    elif s.startswith("#endif"):
        if stack:
            stack.pop()
    if re.search(r"\bkDemoKey\s*\[", s) and not any(stack):
        fail("kDemoKey defined outside the DUETOS_LAB_BUILD arm")
if "return PkgMgrStatus::LabOnly;" not in store:
    fail("release GlobalPkgDemoSeed does not return LabOnly")

if "CopyReleaseKeys(security::TrustDomain::Package" not in sig:
    fail("pkg_index_sig.cpp does not use the Package-domain release keys")
if sig.find("Ed25519Verify") < 0 or sig.find("Ed25519Verify") > sig.find("ParseAuthenticatedPkgIndexBody"):
    fail("signature must be verified before the index body is parsed")
if "unavailable (release build; lab builds only)" not in shell:
    fail("shell pkg demo-seed lacks the release 'unavailable' message")

if "--elf" in sys.argv:
    elf = pathlib.Path(sys.argv[sys.argv.index("--elf") + 1])
    if not elf.is_file():
        fail(f"--elf {elf} missing (refusing to pass vacuously)")
    elif b"DUETPKG22SEEDKEY" in elf.read_bytes():
        fail("release ELF contains the demo key bytes")

print("PASS" if errors == 0 else f"{errors} failure(s)")
sys.exit(1 if errors else 0)
