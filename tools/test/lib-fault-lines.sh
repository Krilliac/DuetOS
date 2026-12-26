# shellcheck shell=bash
# Finds crash lines in a DuetOS serial log. Sourced, not run.
#
#   . tools/test/lib-fault-lines.sh
#   hard_fault_lines boot.log      # prints every crash line, nothing if healthy
#
# Used by boot-log-analyze.sh, duetos-baremetal-recon.sh, uefi-smoke.sh and
# guard-exploit-selftest-smoke.sh, so that they agree on what a crash is. Only the
# complete lines in known-selftest-lines.txt are let through. Skipping by a word
# ("expected", "selftest") hid real panics such as "Acquire unexpectedly failed".

FAULT_LINE_PAT='KERNEL PANIC|\[PANIC\]|\[panic\]|PANIC:|PANIC!|DOUBLE FAULT|TRIPLE|triple fault|DUETOS CRASH|KASSERT failed|kernel oops|task-kill|#GP at|#PF at|#UD at|unhandled exception|recursive-panic|\[recursive-fault\]|canary corrupted|\[panic-precis\]|\[panic-summary\]|\*\* CPU EXCEPTION \*\*|#UD Invalid opcode|#GP General protection|#PF Page fault'
FAULT_KNOWN_LINES="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/known-selftest-lines.txt"

if [ ! -r "$FAULT_KNOWN_LINES" ]; then
    echo "error: $FAULT_KNOWN_LINES is missing" >&2
    exit 2
fi

hard_fault_lines() {
    # The stamp is removed after the match, so a line cannot hide behind it.
    LC_ALL=C grep -aE "$FAULT_LINE_PAT" "$1" |
        LC_ALL=C sed -E $'s/\x1b\\[[0-9;]*[A-Za-z]//g; s/\r//g; s/^[[:space:]]*(\\[t=[0-9.]+ms\\])?[[:space:]]*//; s/[[:space:]]+$//' |
        LC_ALL=C grep -avxFf <(grep -vE '^(#|[[:space:]]*$)' "$FAULT_KNOWN_LINES" | tr -d '\r')
    return 0
}
