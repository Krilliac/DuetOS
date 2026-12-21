#!/usr/bin/env python3
"""Contract: Argon2id parameters in headers/sources match OD #7 and wiki docs."""
import argparse
import pathlib
import re
import sys


def parse_const(text, name):
    m = re.search(rf"\b{re.escape(name)}\s*=\s*(\d+)u?\b", text)
    if not m:
        raise ValueError(f"missing constexpr {name}")
    return int(m.group(1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=str(pathlib.Path(__file__).resolve().parents[2]))
    root = pathlib.Path(ap.parse_args().repo_root)
    fails = []

    argon_h = (root / "kernel/security/argon2id.h").read_text(encoding="utf-8", errors="replace")
    pw_cpp = (root / "kernel/security/password_hash.cpp").read_text(encoding="utf-8", errors="replace")
    seal_h = (root / "kernel/security/seal_key.h").read_text(encoding="utf-8", errors="replace")

    max_mem = parse_const(argon_h, "kArgon2idMaxMemKib")
    prod_mem = parse_const(pw_cpp, "kArgon2idMemKibProd")
    emu_mem = parse_const(pw_cpp, "kArgon2idMemKibEmu")
    prod_t = parse_const(pw_cpp, "kArgon2idTimeCostProd")
    emu_t = parse_const(pw_cpp, "kArgon2idTimeCostEmu")
    seal_mem = parse_const(seal_h, "kPassKdfMemoryKib")
    seal_floor = parse_const(seal_h, "kPassKdfFloorMemoryKib") if "kPassKdfFloorMemoryKib" in seal_h else -1

    # OD #7: 64 MiB default, 16 MiB floor under hypervisor / low RAM, never lower.
    if max_mem < 65536:
        fails.append(f"argon2id.h: kArgon2idMaxMemKib={max_mem}, expected >= 65536 (64 MiB)")
    if prod_mem != 65536 or prod_t != 3:
        fails.append(f"password_hash.cpp: prod profile is {prod_mem} KiB / t={prod_t}, expected 65536 KiB / t=3")
    if emu_mem < 16384 or emu_t < 2:
        fails.append(f"password_hash.cpp: floor profile is {emu_mem} KiB / t={emu_t}, expected >= 16384 KiB / t=2")
    if seal_mem != 65536:
        fails.append(f"seal_key.h: kPassKdfMemoryKib={seal_mem}, expected 65536 (64 MiB)")
    if seal_floor < 16384:
        fails.append(f"seal_key.h: kPassKdfFloorMemoryKib={seal_floor}, expected >= 16384 (16 MiB)")

    if "16 KiB" in argon_h:
        fails.append("argon2id.h: stale '16 KiB' emulator comment survives")

    rbac = (root / "wiki/security/RBAC-and-Elevation.md").read_text(encoding="utf-8", errors="replace")
    if "64 MiB" not in rbac or "16 MiB" not in rbac:
        fails.append("RBAC-and-Elevation.md: must document both 64 MiB default and 16 MiB floor")

    pers = (root / "wiki/security/Persistence.md").read_text(encoding="utf-8", errors="replace")
    if re.search(r"\b4[ _]MiB\b", pers):
        fails.append("Persistence.md: stale 4 MiB emulator text survives")
    if re.search(r"\b64 KiB\b", pers):
        fails.append("Persistence.md: stale 64 KiB cheap profile text survives")
    if "64 MiB" not in pers or "16 MiB" not in pers:
        fails.append("Persistence.md: must document 64 MiB default and 16 MiB floor")

    seal_doc = (root / "wiki/security/Sealing.md").read_text(encoding="utf-8", errors="replace")
    if "1024 KiB, t=8" in seal_doc or "runs Argon2id at 1 MiB" in seal_doc:
        fails.append("Sealing.md: stale 1 MiB / 1024 KiB passphrase KDF text survives")

    for f in fails:
        print("FAIL:", f)
    if fails:
        return 1
    print("[kdf-doc-params] PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
