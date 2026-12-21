#!/usr/bin/env bash
#
# lockdep-gate-test.sh -- contract test for the lockdep CI gate.
#
# Feeds synthetic serial logs to tools/test/lockdep-pairs.sh (with a
# fixture allowlist) and checks the exit-code contract, then checks the
# wiring points the gate depends on: every smoke runner and the triage
# analyzer invoke it, and kernel/sync/lockdep.cpp emits the inversion
# and kind-cross records through the single-write helper with the exact
# text parsed.
# Host-only, no QEMU. Usage: tools/test/lockdep-gate-test.sh

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
GATE="${SCRIPT_DIR}/lockdep-pairs.sh"
fail=0

if [ ! -f "${GATE}" ]; then
    echo "FAIL: ${GATE} missing"
    exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
printf '# fixture\nselftest-A selftest-B\nkind-cross selftest-sleep-D selftest-spin-C\n' > "${tmp}/allow.txt"
export DUETOS_LOCKDEP_ALLOWLIST="${tmp}/allow.txt"

expect_rc()
{
    local want="$1" name="$2"
    shift 2
    local rc=0
    bash "${GATE}" "$@" > /dev/null 2>&1 || rc=$?
    if [ "${rc}" -ne "${want}" ]; then
        echo "FAIL ${name}: rc=${rc} want=${want}"
        fail=1
    else
        echo "ok   ${name}"
    fi
}

inv_line()
{
    printf '[W] lockdep : inversion detected newly-acquired=%s vs already-held=%s\n' "$1" "$2"
}

printf 'boot : metrics bringup-complete\n' > "${tmp}/clean.log"
expect_rc 0 no-inversions --check "${tmp}/clean.log"

{ inv_line selftest-A selftest-B; inv_line selftest-A selftest-B; } > "${tmp}/selftest.log"
expect_rc 0 selftest-pair-allowlisted --check "${tmp}/selftest.log"
expect_rc 0 require-present --check "${tmp}/selftest.log" --require "selftest-A selftest-B"
expect_rc 1 require-absent-detector-silent --check "${tmp}/clean.log" --require "selftest-A selftest-B"

printf '[W] lockdep : inversion detected newly-acquired=selftest-A vs already-held=selftest-B\r\n' > "${tmp}/crlf.log"
expect_rc 0 crlf-selftest-allowlisted --check "${tmp}/crlf.log" --require "selftest-A selftest-B"

{ cat "${tmp}/selftest.log"; inv_line named-kobjects kobject; } > "${tmp}/real.log"
expect_rc 1 new-real-pair-fails --check "${tmp}/real.log"

{ cat "${tmp}/selftest.log"; printf '[W] lockdep : inversion detected newly-acq[t=1.0ms] x\n'; } > "${tmp}/torn.log"
expect_rc 1 torn-line-fails-closed --check "${tmp}/torn.log"

inv_line '?' '?' > "${tmp}/unnamed.log"
expect_rc 1 unregistered-class-fails --check "${tmp}/unnamed.log"

printf '[W] lockdep : kind-cross violation acquiring sleep-class=selftest-sleep-D while holding spin-class=selftest-spin-C\n' > "${tmp}/kind-ok.log"
expect_rc 0 kind-cross-selftest-allowlisted --check "${tmp}/kind-ok.log"

printf '[W] lockdep : kind-cross violation acquiring sleep-class=selftest-sleep-D-extra while holding spin-class=selftest-spin-C\n' > "${tmp}/kind-prefix.log"
expect_rc 1 kind-cross-prefix-not-allowlisted --check "${tmp}/kind-prefix.log"

printf '[W] lockdep : kind-cross violation acquiring sleep-class=selftest-sleep-D while holding spin-class=handle-table\n' > "${tmp}/kind-wrong-spin.log"
expect_rc 1 kind-cross-wrong-spin-not-allowlisted --check "${tmp}/kind-wrong-spin.log"

printf '[W] lockdep : kind-cross violation acquiring sleep-class=proc-dll-load while holding spin-class=handle-table\n' > "${tmp}/kind.log"
expect_rc 1 kind-cross-fails --check "${tmp}/kind.log"

printf '[W] lockdep : class id collision old=job new=cgroup\n' > "${tmp}/coll.log"
expect_rc 1 class-collision-fails --check "${tmp}/coll.log"

expect_rc 2 usage-error --frobnicate "${tmp}/clean.log"

printf 'a b\n? selftest-A\n' > "${tmp}/bad-allow.txt"
rc=0
DUETOS_LOCKDEP_ALLOWLIST="${tmp}/bad-allow.txt" bash "${GATE}" --check "${tmp}/clean.log" > /dev/null 2>&1 || rc=$?
if [ "${rc}" -ne 2 ]; then
    echo "FAIL allowlist-rejects-unnamed-class: rc=${rc} want=2"
    fail=1
else
    echo "ok   allowlist-rejects-unnamed-class"
fi

want="$(printf 'named-kobjects kobject\nselftest-A selftest-B')"
got="$(bash "${GATE}" --list "${tmp}/real.log")"
if [ "${got}" != "${want}" ]; then
    echo "FAIL list-distinct-sorted: got '${got}'"
    fail=1
else
    echo "ok   list-distinct-sorted"
fi

# The real allowlist must parse (no '?', file present).
rc=0
DUETOS_LOCKDEP_ALLOWLIST="${SCRIPT_DIR}/lockdep-allowlist.txt" bash "${GATE}" --check "${tmp}/clean.log" > /dev/null 2>&1 || rc=$?
if [ "${rc}" -ne 0 ]; then
    echo "FAIL real-allowlist-parses: rc=${rc}"
    fail=1
else
    echo "ok   real-allowlist-parses"
fi

for f in profile-boot-smoke.sh ctest-boot-smoke.sh boot-log-analyze.sh; do
    if ! grep -qF 'lockdep-pairs.sh" --check' "${SCRIPT_DIR}/${f}"; then
        echo "FAIL ${f}-wiring: ${f} does not run the lockdep gate"
        fail=1
    else
        echo "ok   ${f}-wiring"
    fi
done

# A --require pair named by the smoke runner must be an allowlisted pair.
req="$(grep -oE -- '--require "[^"]+"' "${SCRIPT_DIR}/profile-boot-smoke.sh" | head -1 | sed -E 's/--require "([^"]+)"/\1/')"
if [ -n "${req}" ] && ! grep -qxF "${req}" "${SCRIPT_DIR}/lockdep-allowlist.txt"; then
    echo "FAIL require-pair-in-allowlist: '${req}' not in lockdep-allowlist.txt"
    fail=1
fi

for frag in 'kInversionPrefix[] = "[W] lockdep : inversion detected newly-acquired="' \
            'kInversionMid[] = " vs already-held="' \
            'WriteLockdepLine(kInversionPrefix,' \
            'WriteLockdepLine("[W] lockdep : kind-cross violation acquiring sleep-class=",' \
            'WriteLockdepLine("[W] lockdep : class id collision old=",'; do
    if ! grep -qF "${frag}" "${REPO_ROOT}/kernel/sync/lockdep.cpp"; then
        echo "FAIL kernel-format: lockdep.cpp lacks ${frag} (gate parser / single-write out of sync)"
        fail=1
    fi
done

[ "${fail}" -eq 0 ] && echo "lockdep-gate-test: PASS"
exit "${fail}"
