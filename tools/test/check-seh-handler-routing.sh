#!/usr/bin/env bash
# check-seh-handler-routing.sh — __C_specific_handler lives once (ntdll) and
# every CRT host DLL reaches it through a PE forwarder; any kernel thunk
# fallback row must be the bounded ContinueSearch pin (never 0 / miss-logger).
# Why: a constant personality return either loops on the fault (0) or skips
# every __except/__finally (1), so the real walker must always win the bind.
# See wiki/reference/Design-Decisions.md "One __C_specific_handler (SEH)".
# Usage: tools/test/check-seh-handler-routing.sh [repo_root] [build_dir]
set -euo pipefail
root="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
build="${2:-}"
fail=0
table="$root/kernel/subsystems/win32/thunks_table.inc"
rows=$(grep -cE '"__C_specific_handler"[[:space:]]*,[[:space:]]*kOff' "$table" || true)
if grep -nE '"__C_specific_handler"[[:space:]]*,[[:space:]]*kOff' "$table" | grep -vE 'kOffPinReturn1[[:space:]]*\}'; then
    echo "FAIL: a __C_specific_handler fallback row is not the bounded kOffPinReturn1"
    fail=1
fi
# Every CRT host DLL forwards the personality routine to ntdll. The DLLs
# are linked by tools/build/build-<dll>-dll.sh with lld-link /export:.
for dll in vcruntime140 msvcrt ucrtbase; do
    script="$root/tools/build/build-${dll}-dll.sh"
    if [ ! -f "$script" ]; then
        echo "FAIL: missing $script"
        fail=1
        continue
    fi
    if ! grep -qE '^[[:space:]]*/export:__C_specific_handler=ntdll\.__C_specific_handler([[:space:]]|$)' "$script"; then
        echo "FAIL: $dll does not forward __C_specific_handler to ntdll"
        fail=1
    fi
done
if ! grep -qE '__declspec\(dllexport\)[[:space:]]+long[[:space:]]+__C_specific_handler\(' \
    "$root/userland/libs/ntdll/ntdll_dispatch.c"; then
    echo "FAIL: ntdll no longer defines __C_specific_handler"
    fail=1
fi
# No CRT host may carry its own walker copy.
for dll in vcruntime140 msvcrt ucrtbase; do
    if grep -rqE '^[^/*]*\b(long|int|EXCEPTION_DISPOSITION)[[:space:]]+__C_specific_handler[[:space:]]*\(' \
        "$root/userland/libs/$dll" 2>/dev/null; then
        echo "FAIL: userland/libs/$dll defines its own __C_specific_handler"
        fail=1
    fi
done
# Optional: a built tree's ucrtbase.dll must carry the forwarder.
if [ -n "$build" ] && command -v llvm-readobj >/dev/null 2>&1; then
    dllpath=$(find "$build" -name ucrtbase.dll -path '*ucrtbase/*' 2>/dev/null | head -1)
    # A string, not a pipe: with pipefail, grep -q leaves early and llvm-readobj's SIGPIPE would look like "missing".
    if [ -n "$dllpath" ] && ! grep -q 'ntdll.__C_specific_handler' <<<"$(llvm-readobj --coff-exports "$dllpath")"; then
        echo "FAIL: built ucrtbase.dll has no ntdll forwarder for __C_specific_handler"
        fail=1
    fi
fi
[ "$fail" -eq 0 ] || exit 1
echo "[seh-handler-routing] PASS (fallback rows=$rows)"
