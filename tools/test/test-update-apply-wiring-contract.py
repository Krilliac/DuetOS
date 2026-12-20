#!/usr/bin/env python3
"""Contract: `update apply` is wired, admin-gated, and uses only the release-key policy."""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
fails = []
sh = (ROOT / "kernel/shell/shell_bootslot.cpp").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
up = (ROOT / "kernel/fs/updater.h").read_text(encoding="utf-8", errors="replace")

m = re.search(r'StrEq\(sub, "apply"\)\)\s*\{(.*?)\n    \}\n', sh, re.S)
body = m.group(1) if m else ""
if not m:
    fails.append("CmdUpdate: no `apply` subcommand")
else:
    a = body.find('RequireAdmin("UPDATE")')
    b = body.find("UpdaterApplyBundleFromReleaseKeys")
    if a < 0 or b < 0 or a > b:
        fails.append("CmdUpdate apply: RequireAdmin(\"UPDATE\") must precede UpdaterApplyBundleFromReleaseKeys")
    if "UpdaterApplyBundleWithKeyTable" in body or "UpdaterApplyBundle(" in body:
        fails.append("CmdUpdate apply: must not bypass the release-key policy")
if "apply <esp-path>" not in sh:
    fails.append("CmdUpdate: usage string must list apply")
if "GAP: no production caller" in up:
    fails.append("updater.h: stale 'no production caller' GAP still present")
for f in fails:
    print("FAIL:", f)
print("PASS" if not fails else f"{len(fails)} failure(s)")
sys.exit(1 if fails else 0)
