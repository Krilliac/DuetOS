#!/usr/bin/env bash
# check-pe-compat-disk-row.sh - source contract for volume-sourced autospawns
# (kernel/proc/ring3_smoke.cpp PE-compat disk rows, kernel/core/main.cpp
# /fat/LINUX.ELF).
#
# WHY: such an image is read off ANY attached FAT32 volume. Running it on a
# normal boot, or with CapSetTrusted(), was pre-login code execution for
# anyone holding a USB stick (opus-sec-authz:2). Pinned here:
#   1. PeCompatDiskTask never passes CapSetTrusted()/RamfsTrustedRoot().
#   2. PeCompatDiskTask spawns with CapSetUserLaunch().
#   3. The battery loop decides enablement via PeCompatRowEnabled
#      (proc/pe_compat_gate.h: disk rows need smoke=ring3 + emulator).
#   4. /fat/LINUX.ELF is gated on smoke=linux + emulator, never trusted.
# Usage: tools/test/check-pe-compat-disk-row.sh [repo-root]
set -euo pipefail
root="${1:-$(git -C "$(dirname "$0")" rev-parse --show-toplevel)}"
src="$root/kernel/proc/ring3_smoke.cpp"
main="$root/kernel/core/main.cpp"
fail=0

body=$(awk '/^void PeCompatDiskTask\(void\* arg\)/{f=1} f{print} f&&/^}/{exit}' "$src")
if [[ -z "$body" ]]; then
    echo "FAIL: PeCompatDiskTask not found in $src"; exit 1
fi
if grep -nE 'CapSetTrusted\(|RamfsTrustedRoot\(' <<<"$body"; then
    echo "FAIL: PeCompatDiskTask grants trusted authority to a volume-sourced image"; fail=1
fi
if ! grep -q 'CapSetUserLaunch()' <<<"$body"; then
    echo "FAIL: PeCompatDiskTask does not spawn with CapSetUserLaunch()"; fail=1
fi
if ! grep -q 'PeCompatRowEnabled(entry.gate, disk_sourced' "$src"; then
    echo "FAIL: battery loop does not gate rows through PeCompatRowEnabled"; fail=1
fi
if ! grep -q 'return ctx.emulator && ctx.explicit_ring3_profile;' "$root/kernel/proc/pe_compat_gate.h" 2>/dev/null; then
    echo "FAIL: pe_compat_gate.h disk-row policy missing or changed"; fail=1
fi
if grep -q 'LINUX.ELF' "$main"; then
    if ! grep -q 'SmokeProfileGet() == duetos::test::SmokeProfile::Linux && duetos::arch::IsEmulator()' "$main"; then
        echo "FAIL: /fat/LINUX.ELF autospawn is not gated on smoke=linux + emulator"; fail=1
    fi
fi
linux_block=$(awk '/LookupPath\(fat_vol, "LINUX\.ELF"/{f=1} f{print} f&&/SpawnElfLinux/{exit}' "$main")
if [[ -z "$linux_block" ]]; then
    echo "FAIL: /fat/LINUX.ELF spawn block not found in $main"; fail=1
elif grep -nE 'CapSetTrusted\(|RamfsTrustedRoot\(' <<<"$linux_block"; then
    echo "FAIL: /fat/LINUX.ELF spawned with trusted authority"; fail=1
fi
[[ $fail -eq 0 ]] && echo "PASS: volume-sourced autospawns gated and least-privilege"
exit $fail
