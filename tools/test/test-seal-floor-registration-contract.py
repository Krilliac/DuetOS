#!/usr/bin/env python3
"""Contract (L19 fix cycle 1): the update anti-rollback floor store is registered on EVERY boot path.

Before, SealUpdateFloorRegister ran only at the end of the unlocked path of SealBootAttach, and
returned early without a TPM or when the MAC subkey could not be derived: every other path left
no store registered, so ReadDurableFloor answered Ok with floor 0 and `update apply` trusted the
attacker-writable ESP record even when the TPM NV counter proved a durable floor exists.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
fails = []


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace")


boot = read("kernel/security/seal_boot.cpp")
floor = read("kernel/security/seal_update_floor.cpp")

m = re.search(r"void SealBootAttach\(\)\n\{\n(.*?)\n\}\n", boot, re.S)
if not m:
    fails.append("seal_boot.cpp: SealBootAttach missing")
else:
    b = m.group(1)
    # The registration must be a scope guard declared before the first early return, not a call at
    # the end of the unlocked path (the bug: every earlier return left no store registered).
    guard = re.search(r"~FloorRegistrar\(\)\s*\{\s*SealUpdateFloorRegister\(\);\s*\}\s*\}\s*const\s+floor_registrar", b)
    first_return = b.find("return;")
    if not guard or guard.start() > first_return:
        fails.append("SealBootAttach must register the floor from a scope guard declared before its first return")
    if b.count("SealUpdateFloorRegister()") != 1:
        fails.append("SealBootAttach must reference SealUpdateFloorRegister exactly once (the guard)")

m = re.search(r"void SealUpdateFloorRegister\(\)\n\{(.*?)\n\}\n", floor, re.S)
body = m.group(1) if m else ""
if not m:
    fails.append("seal_update_floor.cpp: SealUpdateFloorRegister missing")
else:
    if re.search(r"\breturn\s*;", body):
        fails.append("SealUpdateFloorRegister must not return before registering the store")
    if "SealBootDeriveSubkey" in body:
        fails.append("SealUpdateFloorRegister must not gate registration on the MAC key (lazy, fail closed)")
    if "UpdaterSetEpochFloorStore(&kStore)" not in body:
        fails.append("SealUpdateFloorRegister must always register kStore")
    if "g_counterless" not in body:
        fails.append("SealUpdateFloorRegister must select the no-TPM (counterless) variant")
if "ops.counterless = g_counterless" not in floor:
    fails.append("seal_update_floor.cpp: MakeOps must pass the counterless flag")
if "Without a TPM" not in read("wiki/filesystem/Boot-Slots.md"):
    fails.append("Boot-Slots.md: no-TPM floor behaviour must be documented")
for f in fails:
    print("FAIL:", f)
print("PASS" if not fails else f"{len(fails)} failure(s)")
sys.exit(1 if fails else 0)
