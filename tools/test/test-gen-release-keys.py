#!/usr/bin/env python3
"""Contract: release trust keys are build-provisioned per domain; test vectors and bad lines refused."""
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
GEN = ROOT / "cmake" / "gen-release-keys.cmake"
TEST1 = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
TEST3 = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
GOOD = "11" * 32
fails = []


def gen(lines, lab=False):
    with tempfile.TemporaryDirectory() as td:
        out = pathlib.Path(td) / "keys.inc"
        args = ["cmake", f"-DDUETOS_RELEASE_KEYS_OUT={out}"]
        if lines is not None:
            kf = pathlib.Path(td) / "keys.txt"
            kf.write_text("\n".join(lines) + "\n")
            args.append(f"-DDUETOS_RELEASE_KEYS_FILE={kf}")
        if lab:
            args += ["-DDUETOS_LAB_BUILD=ON", f"-DDUETOS_DEV_KEYS_FILE={ROOT / 'tools/release/dev-release-keys.txt'}"]
        r = subprocess.run(args + ["-P", str(GEN)], capture_output=True, text=True)
        return r.returncode, (out.read_text() if out.exists() else ""), r.stdout + r.stderr


def check(cond, msg):
    if not cond:
        fails.append(msg)


rc, inc, _ = gen(None)
check(rc == 0 and "TrustDomain::" not in inc, "no key file must give zero keys in both domains")
rc, inc, _ = gen(["# release", f"update 0102030405060708 {GOOD}", f"package\t0a0b0c0d0e0f1011\t{'22' * 32}"])
rows = [l for l in inc.splitlines() if "TrustDomain::" in l]
upd = [l for l in rows if "SystemUpdate" in l]
pkg = [l for l in rows if "Package" in l]
check(rc == 0 and len(upd) == 1 and len(pkg) == 1, "one key per domain")
check(upd and "0x01,0x02,0x03" in upd[0] and "0x11,0x11" in upd[0] and "0x22" not in upd[0],
      "update key in update table only")
check(pkg and "0x0a,0x0b" in pkg[0] and "0x22,0x22" in pkg[0] and "0x11,0x11" not in pkg[0],
      "package key in package table only (tab-separated)")
for pub in (TEST1, TEST3):
    rc, _, log = gen([f"update 0102030405060708 {pub}"])
    check(rc != 0 and "test-vector" in log, f"RFC 8032 key {pub[:8]} must be refused")
check(gen(["update 0102 " + GOOD])[0] != 0, "short key id must be refused")
check(gen(["update zz02030405060708 " + GOOD])[0] != 0, "non-hex must be refused")
check(gen(["firmware 0102030405060708 " + GOOD])[0] != 0, "unknown domain must be refused")
check(gen([f"update 0102030405060708 {GOOD}", f"update 0102030405060708 {'33' * 32}"])[0] != 0, "duplicate id refused")
check(gen([f"update {i:016x} {GOOD}" for i in range(9)])[0] != 0, "more than 8 keys per domain refused")
# The DEV key is compiled in only for lab builds.
rc, inc, _ = gen(None, lab=False)
check(rc == 0 and "TrustDomain::" not in inc, "release build must not carry the DEV key")
rc, inc, _ = gen(None, lab=True)
check(rc == 0 and inc.count("TrustDomain::SystemUpdate") == 1 and inc.count("TrustDomain::Package") == 1,
      "lab build carries the DEV key once per domain")
# The public DEV key must be refused in a non-lab build however it is supplied (L19 fix cycle 1).
DEV_PUB = "4bfcc169da3aee4f1a4a3fb84daadb04456908d68ddaeee531ce646dcbc6fa1c"
rc, _, log = gen([f"update 0102030405060708 {DEV_PUB}"], lab=False)
check(rc != 0 and "DEV key" in log, "DEV public key passed through DUETOS_RELEASE_KEYS_FILE must be refused in a non-lab build")
rc, _, log = gen([f"package 0102030405060708 {DEV_PUB}"], lab=False)
check(rc != 0 and "DEV key" in log, "DEV public key in the package domain must be refused in a non-lab build")
rc, _, _ = gen([f"update 0102030405060708 {DEV_PUB}"], lab=True)
check(rc == 0, "a lab build may carry the DEV public key")
check("gen-release-keys.cmake" in (ROOT / "kernel/CMakeLists.txt").read_text(), "kernel CMake must run the generator")
dev = (ROOT / "tools/release/dev-release-keys.txt").read_text()
check("NOT a secret" in dev and "never into a release build" in dev, "DEV key file must be clearly marked")
for f in fails:
    print("FAIL:", f)
print("PASS" if not fails else f"{len(fails)} failure(s)")
sys.exit(1 if fails else 0)
