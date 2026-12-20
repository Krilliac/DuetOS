#!/usr/bin/env python3
"""Contract: `update floor-reset confirm` never seeds the durable floor from the ESP record alone.

The ESP slot record is attacker-editable. The seed must be
max(compiled-in image epoch, ESP epoch, operator value), and the proposed floor is printed before
the write. Usage: tools/test/test-floor-reset-image-epoch-contract.py   (exit 0 = pass)
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
fails = []


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace")


def check(cond, msg):
    if not cond:
        fails.append(msg)


sh = read("kernel/shell/shell_bootslot.cpp")
i = sh.find('StrEq(sub, "floor-reset")')
j = sh.find('StrEq(sub, "selftest")')
blk = sh[i:j] if 0 <= i < j else ""
check(blk != "", "shell_bootslot.cpp: floor-reset branch not found")
check("ResetFloorSeed(" in blk and "kImageEpoch" in blk, "floor-reset must seed from ResetFloorSeed(kImageEpoch, ...)")
check(re.search(r"u64 floor = bs::CurrentState\(\)\.installed_epoch;", blk) is None,
      "floor-reset must not seed from the ESP record alone")
k = blk.find("proposed floor")
w = blk.find("SealUpdateFloorReset(")
check(0 <= k < w, "floor-reset must print the proposed floor before SealUpdateFloorReset")

bc = read("kernel/util/build_config.h")
check(re.search(r"inline constexpr u64 kImageEpoch\b", bc) is not None, "build_config.h: kImageEpoch missing")
check("DUETOS_IMAGE_EPOCH" in read("CMakeLists.txt"), "CMakeLists.txt: DUETOS_IMAGE_EPOCH option missing")
check("DUETOS_IMAGE_EPOCH=${DUETOS_IMAGE_EPOCH}" in read("kernel/CMakeLists.txt"),
      "kernel/CMakeLists.txt: kernel targets must get DUETOS_IMAGE_EPOCH")

for f in fails:
    print(f"FAIL: {f}")
print("PASS" if not fails else f"{len(fails)} failure(s)")
sys.exit(1 if fails else 0)
