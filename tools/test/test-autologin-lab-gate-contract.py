#!/usr/bin/env python3
"""Contract: autologin=1 (and every lab convenience) is honoured only by lab kernels.

A kernel configured with DUETOS_LAB_BUILD=OFF (every non-Debug build by default,
including the shipped x86_64-release tree) must keep the login gate up even when
the boot line carries autologin=1. Removable media must be login-gated by default.

Usage: tools/test/test-autologin-lab-gate-contract.py   (exit 0 = pass)
"""
import json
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


bc = read("kernel/util/build_config.h")
check(re.search(r"#ifdef DUETOS_LAB_BUILD\s*\n\s*inline constexpr bool kLabBuild = \(DUETOS_LAB_BUILD != 0\);"
                r"\s*\n#else\s*\n\s*inline constexpr bool kLabBuild = false;", bc),
      "build_config.h: kLabBuild must come from DUETOS_LAB_BUILD and default to false")

bb = read("kernel/core/boot_bringup.cpp")
check(re.search(r'const bool autologin_requested\s*=\s*CmdlineMatches\(cmdline,\s*"autologin",\s*"1"\);', bb),
      "boot_bringup.cpp: autologin_requested must read the cmdline token")
check(re.search(r"const bool autologin\s*=\s*autologin_requested\s*&&\s*::duetos::core::kLabBuild\s*;", bb),
      "boot_bringup.cpp: autologin must be gated on ::duetos::core::kLabBuild")
check(re.search(r"if \(autologin_requested && !autologin\)\s*\{\s*KLOG_WARN\(", bb),
      "boot_bringup.cpp: a refused autologin=1 must emit a KLOG_WARN")
check("const bool autologin = CmdlineMatches(" not in bb, "boot_bringup.cpp: ungated autologin read still present")
check("GAP: honoured in every build flavour" not in bb, "boot_bringup.cpp: stale GAP marker still present")
check('SerialWrite("[boot] login gate up\\n");' in bb, "boot_bringup.cpp: login-gate sentinel missing")

readers = set()
for p in (ROOT / "kernel").rglob("*.cpp"):
    text = p.read_text(encoding="utf-8", errors="replace")
    if re.search(r'(CmdlineMatches|CmdlineValue|StrStr|strstr)\w*\([^;]*"autologin', text):
        readers.add(p.relative_to(ROOT).as_posix())
check(readers == {"kernel/core/boot_bringup.cpp"},
      f"autologin cmdline token must be read only in boot_bringup.cpp, found: {sorted(readers)}")

top = read("CMakeLists.txt")
check(re.search(r"option\(DUETOS_LAB_BUILD\b", top), "CMakeLists.txt: option DUETOS_LAB_BUILD missing")
check("set(_duetos_lab_default OFF)" in top, "CMakeLists.txt: non-Debug default must be OFF")
check("DUETOS_LAB_BUILD=$<BOOL:${DUETOS_LAB_BUILD}>" in read("kernel/CMakeLists.txt"),
      "kernel/CMakeLists.txt: kernel targets must get DUETOS_LAB_BUILD")

presets = json.loads(read("CMakePresets.json"))
lab = [p for p in presets.get("configurePresets", []) if p.get("name") == "x86_64-release-lab"]
check(len(lab) == 1 and str(lab[0].get("cacheVariables", {}).get("DUETOS_LAB_BUILD", "")).upper() == "ON"
      and "x86_64-release-lab" in lab[0].get("binaryDir", ""),
      "CMakePresets.json: x86_64-release-lab must set DUETOS_LAB_BUILD=ON in its own binaryDir")

rs = read("tools/qemu/run.sh")
check("DUETOS_LAB_BUILD:BOOL=" in rs and "DUETOS_ALLOW_NONLAB_AUTOLOGIN" in rs, "run.sh: lab preflight missing")

rm = read("tools/image/build-removable-media.sh")
m = re.search(r'^\s*interactive\)\n\s*PRIMARY_ARGS="([^"]*)"', rm, re.M)
check(m is not None and "autologin=1" not in m.group(1).split(),
      "build-removable-media.sh: interactive media must be login-gated by default")
m = re.search(r'^SAFE_ARGS="([^"]*)"', rm, re.M)
check(m is not None and "autologin=1" not in m.group(1).split(),
      "build-removable-media.sh: safe-mode entry must be login-gated by default")
check(re.search(r"^\s*--autologin\)", rm, re.M) is not None, "build-removable-media.sh: --autologin opt-in missing")

for f in fails:
    print(f"FAIL: {f}")
print("PASS" if not fails else f"{len(fails)} failure(s)")
sys.exit(1 if fails else 0)
