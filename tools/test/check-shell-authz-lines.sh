#!/usr/bin/env bash
# check-shell-authz-lines.sh - source contract for the shell commands that act
# on, or read, the session's own account (opus-sec-authz:5):
#   1. CmdUsers is admin-line-only (ShellLineIsAdmin) before it lists accounts.
#   2. CmdPasswd self-service requires ShellLineOwnsSession and never passes
#      the console-global AuthCurrentUserName() straight to AuthChangePassword.
#   3. `roles me` reads the session user only for a line that owns the session.
#   4. GUARD mode / exception edits use RequireAdmin (opus-sec-authz:4).
# Usage: tools/test/check-shell-authz-lines.sh [repo-root]
set -euo pipefail
root="${1:-$(git -C "$(dirname "$0")" rev-parse --show-toplevel)}"
src="$root/kernel/shell/shell_security.cpp"
fail=0
fn() { awk -v pat="^void $1\\\\(" '$0 ~ pat {f=1} f{print} f&&/^}/{exit}' "$src"; }

users=$(fn CmdUsers)
[[ -n "$users" ]] || { echo "FAIL: CmdUsers not found"; exit 1; }
first_gate=$(grep -n 'ShellLineIsAdmin()' <<<"$users" | head -1 | cut -d: -f1 || true)
first_list=$(grep -n 'AuthAccountAt' <<<"$users" | head -1 | cut -d: -f1 || true)
if [[ -z "$first_gate" || -z "$first_list" || "$first_gate" -gt "$first_list" ]]; then
    echo "FAIL: CmdUsers does not gate on ShellLineIsAdmin() before listing accounts"; fail=1
fi

passwd=$(fn CmdPasswd)
[[ -n "$passwd" ]] || { echo "FAIL: CmdPasswd not found"; exit 1; }
if ! grep -q 'ShellLineOwnsSession' <<<"$passwd"; then
    echo "FAIL: CmdPasswd self-service does not require the line to own the session"; fail=1
fi
if grep -qE 'AuthChangePassword\(me,' <<<"$passwd"; then
    echo "FAIL: CmdPasswd passes the console-global session name to AuthChangePassword"; fail=1
fi

roles=$(fn CmdRoles)
[[ -n "$roles" ]] || { echo "FAIL: CmdRoles not found"; exit 1; }
if ! grep -q 'ShellLineOwnsSession' <<<"$roles"; then
    echo "FAIL: roles me does not require the line to own the session"; fail=1
fi
# opus-sec-authz:4: guard posture edits are admin-only. A developer-role lease
# holds kCapDebug, so RequireCap(kCapDebug) must not gate mode or exceptions.
if grep -qE 'RequireCap\(duetos::core::kCapDebug, "GUARD ' "$src"; then
    echo "FAIL: GUARD mode/exception edits are gated on kCapDebug, not RequireAdmin"; fail=1
fi
for g in "GUARD MODE" "GUARD EXCEPT ADD" "GUARD EXCEPT DEL"; do
    if ! grep -q "RequireAdmin(\"$g\")" "$src"; then
        echo "FAIL: $g is not gated by RequireAdmin"; fail=1
    fi
done

[[ $fail -eq 0 ]] && echo "PASS: shell account commands are line-ownership gated"
exit $fail
