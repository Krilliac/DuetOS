#!/usr/bin/env python3
"""Contract test: DRSH v3 SPAKE2+ version, KDF cost, legacy v2 off by default (OD #8)."""
import pathlib
import re
import sys


def parse_u32(text, name):
    m = re.search(rf"\b{re.escape(name)}\s*=\s*(0x[0-9a-fA-F]+|\d+)u?\b", text)
    if not m:
        raise ValueError(f"missing constant {name}")
    return int(m.group(1), 0)


def main():
    root = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[2]
    fails = []

    drsh_h = (root / "kernel/net/drsh/drsh.h").read_text(encoding="utf-8", errors="replace")
    drsh_auth = (root / "kernel/net/drsh/drsh_auth.cpp").read_text(encoding="utf-8", errors="replace")
    drsh_srv = (root / "kernel/net/drsh/drsh_server.cpp").read_text(encoding="utf-8", errors="replace")
    drsh_wire = (root / "tools/security/drsh_wire.py").read_text(encoding="utf-8", errors="replace")

    ver = parse_u32(drsh_h, "kDrshVersion")
    iters = parse_u32(drsh_h, "kDrshPbkdfIters")
    py_ver = parse_u32(drsh_wire, "DRSH_VERSION")
    py_iters = parse_u32(drsh_wire, "DRSH_PBKDF_ITERS")

    if ver < 0x0003:
        fails.append(f"drsh.h: kDrshVersion={hex(ver)}, expected >= 0x0003")
    if py_ver != ver:
        fails.append(f"drsh_wire.py: DRSH_VERSION={hex(py_ver)} != kDrshVersion={hex(ver)}")
    if iters < 100000:
        fails.append(f"drsh.h: kDrshPbkdfIters={iters}, expected >= 100000")
    if py_iters != iters:
        fails.append(f"drsh_wire.py: DRSH_PBKDF_ITERS={py_iters} != kDrshPbkdfIters={iters}")
    if "No big-int crypto" in drsh_h:
        fails.append("drsh.h: stale 'No big-int crypto' comment survives")
    if "crypto/spake2plus.h" not in drsh_auth:
        fails.append("drsh_auth.cpp: must include crypto/spake2plus.h")
    if "allow_legacy_v2 = false" not in (root / "kernel/net/drsh/drsh_internal.h").read_text(encoding="utf-8", errors="replace"):
        fails.append("drsh_internal.h: ServerHandshake legacy v2 fallback must default to false")
    if "g.allow_legacy_v2 = false" not in drsh_srv:
        fails.append("drsh_server.cpp: DrshInit must set allow_legacy_v2 = false")
    if "Spake2pDeriveVerifier" not in drsh_srv:
        fails.append("drsh_server.cpp: DrshSetPassword must derive SPAKE2+ verifier")
    if "RandomIsSeeded" not in drsh_auth:
        fails.append("drsh_auth.cpp: ServerHandshake must fail closed when !RandomIsSeeded()")
    if "SPAKE2+" not in drsh_wire and "spake2p_" not in drsh_wire:
        fails.append("drsh_wire.py: must implement SPAKE2+ v3 client handshake")

    for f in fails:
        print("FAIL:", f)
    if fails:
        return 1
    print("[drsh-spake2p-contract] PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
