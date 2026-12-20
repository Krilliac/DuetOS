#!/usr/bin/env bash
# tools/test/test-aarch64-asm-wired.sh
#
# Structural contract: every top-level kernel/arch/aarch64/*.S is linked
# into duetos-kernel-aarch64, i.e. listed in DUETOS_AARCH64_HW_SOURCES in
# kernel/arch/aarch64/CMakeLists.txt. The x86_64 build's
# duetos-aarch64-asm-verify target only assembles these files, so a dead,
# unlinked .S stays green there; this check closes that hole. It also pins
# the removal of the superseded 2026-05 starter symbols
# (AArch64SyscallDispatch, AArch64EnterUserMode).
#
# Limits: checks listing, not use (a linked-but-uncalled routine passes);
# the symbol grep covers kernel/ only.
#
# Usage: tools/test/test-aarch64-asm-wired.sh [repo-root]
# Exit:  0 PASS, 1 FAIL.
set -euo pipefail

ROOT="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
DIR="$ROOT/kernel/arch/aarch64"
CML="$DIR/CMakeLists.txt"

if [[ ! -f "$CML" ]]; then
    echo "FAIL: $CML not found"
    exit 1
fi

# Body of set(DUETOS_AARCH64_HW_SOURCES ... ), one trimmed entry per line,
# CMake '#' comments stripped.
hw_list=$(awk '
    /^set\(DUETOS_AARCH64_HW_SOURCES/ { inside = 1; next }
    inside && /^\)/                    { exit }
    inside {
        sub(/#.*/, "")
        gsub(/^[ \t\r]+|[ \t\r]+$/, "")
        if ($0 != "") print
    }' "$CML")

if [[ -z "$hw_list" ]]; then
    echo "FAIL: could not parse DUETOS_AARCH64_HW_SOURCES from $CML"
    exit 1
fi

fail=0
shopt -s nullglob
for src in "$DIR"/*.S; do
    name=$(basename "$src")
    if ! grep -qxF "$name" <<<"$hw_list"; then
        echo "FAIL: kernel/arch/aarch64/$name is not in DUETOS_AARCH64_HW_SOURCES (dead asm: wire it in or delete it)"
        fail=1
    fi
done

if grep -rnE 'AArch64SyscallDispatch|AArch64EnterUserMode' "$ROOT/kernel"; then
    echo "FAIL: reference to a removed aarch64 starter symbol (real path: hw/traps.cpp, hw/user_entry.S)"
    fail=1
fi

if [[ $fail -eq 0 ]]; then
    echo "[aarch64-asm-wired] PASS (every top-level aarch64 .S is linked)"
fi
exit $fail
