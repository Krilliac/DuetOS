#!/usr/bin/env bash
#
# lockdep-pairs.sh -- the DuetOS lock-order CI gate and pair extractor.
#
# Lockdep is advisory in-kernel: it prints single-write serial records and
# keeps booting so one run collects every pair. This script turns those
# records into a pass/fail verdict against tools/test/lockdep-allowlist.txt.
# Records (kernel/sync/lockdep.cpp WriteLockdepLine, one SerialWrite each):
#   [W] lockdep : inversion detected newly-acquired=<id> vs already-held=<held>
#   [W] lockdep : kind-cross violation acquiring sleep-class=<id> while holding spin-class=<held>
#   [W] lockdep : class id collision old=<name> new=<name>
#
# Usage:
#   lockdep-pairs.sh --list  <log>                      distinct "<newly> <held>" pairs, sorted
#   lockdep-pairs.sh --check <log> [--require "<newly> <held>"]
# --check fails (exit 1) on: a pair not in the allowlist; a malformed
# (torn/truncated) inversion line; a kind-cross line not allowlisted; any
# class-id collision; and, with --require, the required pair being absent
# (proof the detector ran on builds whose self-test provokes it).
# Env: DUETOS_LOCKDEP_ALLOWLIST  allowlist path (default: next to this script)
# Exit: 0 clean, 1 gate failure, 2 usage / missing input / bad allowlist.
# Consumers: profile-boot-smoke.sh, ctest-boot-smoke.sh, boot-log-analyze.sh,
# boot-determinism-sweep.sh, fat32-concurrent.sh, lockdep-gate-test.sh.

set -u
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ALLOWLIST="${DUETOS_LOCKDEP_ALLOWLIST:-${SCRIPT_DIR}/lockdep-allowlist.txt}"
INV_MARKER='lockdep : inversion detected'
KIND_MARKER='lockdep : kind-cross violation'
COLLISION_MARKER='lockdep : class id collision'

usage()
{
    echo "usage: $0 --list <log> | --check <log> [--require '<newly> <held>']" >&2
    exit 2
}

[ "$#" -ge 2 ] || usage
MODE="$1"
LOG="$2"
shift 2
REQUIRE=""
case "${MODE}" in
    --list)
        [ "$#" -eq 0 ] || usage
        ;;
    --check)
        if [ "$#" -eq 2 ] && [ "$1" = "--require" ]; then
            REQUIRE="$2"
        elif [ "$#" -ne 0 ]; then
            usage
        fi
        ;;
    *)
        usage
        ;;
esac
if [ ! -f "${LOG}" ]; then
    echo "lockdep-pairs: log not found: ${LOG}" >&2
    exit 2
fi

# Every well-formed inversion pair, in order of appearance.
raw_pairs()
{
    grep -a "${INV_MARKER}" "${LOG}" | tr -d '\r' \
        | sed -nE 's/.*lockdep : inversion detected newly-acquired=([^ ]+) vs already-held=([^ ]+)[[:space:]]*$/\1 \2/p'
}

if [ "${MODE}" = "--list" ]; then
    raw_pairs | sort -u
    exit 0
fi

if [ ! -f "${ALLOWLIST}" ]; then
    echo "lockdep-pairs: allowlist not found: ${ALLOWLIST}" >&2
    exit 2
fi
entries="$(grep -vE '^[[:space:]]*(#|$)' "${ALLOWLIST}")"
allowed_pairs="$(printf '%s\n' "${entries}" | grep -v '^kind-cross ' | awk 'NF >= 2 {print $1" "$2}' | sort -u)"
# Kind-cross entries: `kind-cross <sleep> <spin>` (exact pair) or `kind-cross <class>` (exact token).
allowed_kind_lines="$(printf '%s\n' "${entries}" | grep '^kind-cross ' || true)"
allowed_kind="$(printf '%s\n' "${allowed_kind_lines}" | awk 'NF == 2 {print $2} NF >= 3 {print $2" "$3}' | sort -u)"
# '?' is LockdepClassName() for an unregistered class: allowlisting it
# would wave through every inversion between unnamed locks.
if printf '%s\n%s\n' "${allowed_pairs}" "${allowed_kind}" | grep -qE '(^| )\?( |$)'; then
    echo "lockdep-pairs: allowlist must not name the unregistered class '?'" >&2
    exit 2
fi

total=$(grep -ac "${INV_MARKER}" "${LOG}"; true)
parsed=$(raw_pairs | wc -l | tr -d ' ')
distinct="$(raw_pairs | sort -u)"
unexpected=""
if [ -n "${distinct}" ]; then
    unexpected="$(comm -23 <(printf '%s\n' "${distinct}") <(printf '%s\n' "${allowed_pairs}"))"
fi
n_distinct=$(printf '%s' "${distinct}" | grep -c .; true)
n_unexpected=$(printf '%s' "${unexpected}" | grep -c .; true)

line_matches_kind_entry()
{
    local line="$1"
    local entry="$2"
    awk -v ln="${line}" -v ent="${entry}" 'BEGIN {
        ne = split(ent, e, /[[:space:]]+/)
        if (ne == 2 && match(ln, /acquiring sleep-class=[^[:space:]]+ while holding spin-class=[^[:space:]]+/)) {
            seg = substr(ln, RSTART, RLENGTH)
            sub(/^acquiring sleep-class=/, "", seg)
            sub(/ while holding spin-class=/, " ", seg)
            if (seg == e[1] " " e[2]) exit 0
            exit 1
        }
        if (ne == 1) {
            n = split(ln, parts, /[[:space:]=]+/)
            for (i = 1; i <= n; ++i) {
                if (parts[i] == e[1]) exit 0
            }
        }
        exit 1
    }'
}

kind_bad=""
while IFS= read -r line; do
    ok=0
    while IFS= read -r entry; do
        [ -z "${entry}" ] && continue
        if line_matches_kind_entry "${line}" "${entry}"; then
            ok=1
            break
        fi
    done <<< "${allowed_kind}"
    if [ "${ok}" -eq 0 ]; then
        kind_bad="${kind_bad}  ${line}"$'\n'
    fi
done < <(grep -a "${KIND_MARKER}" "${LOG}" | tr -d '\r')
collisions="$(grep -a "${COLLISION_MARKER}" "${LOG}" | tr -d '\r')"

echo "[lockdep-gate] inversion-lines=${total} parsed=${parsed} distinct-pairs=${n_distinct} unexpected=${n_unexpected}"

rc=0
if [ "${parsed}" -ne "${total}" ]; then
    echo "[lockdep-gate] $((total - parsed)) malformed inversion line(s) (torn/truncated) -- failing closed" >&2
    rc=1
fi
if [ "${n_unexpected}" -gt 0 ]; then
    echo "[lockdep-gate] lock-order inversion(s) not in ${ALLOWLIST}:" >&2
    printf '%s\n' "${unexpected}" | awk '{print "  newly-acquired="$1" already-held="$2}' >&2
    echo "[lockdep-gate] the first-occurrence backtrace follows the pair in ${LOG}" >&2
    echo "[lockdep-gate] fix the acquire order (kernel/sync/lockdep.h hierarchy); never allowlist a real kernel pair" >&2
    rc=1
fi
if [ -n "${kind_bad}" ]; then
    echo "[lockdep-gate] kind-cross violation(s) (sleep-class lock taken under a spin class):" >&2
    printf '%s' "${kind_bad}" >&2
    rc=1
fi
if [ -n "${collisions}" ]; then
    echo "[lockdep-gate] lock class id collision(s) (two LockClass constants share an id):" >&2
    printf '%s\n' "${collisions}" >&2
    rc=1
fi
if [ -n "${REQUIRE}" ] && ! printf '%s\n' "${distinct}" | grep -qxF "${REQUIRE}"; then
    echo "[lockdep-gate] required pair '${REQUIRE}' absent: the lockdep self-test did not fire (detector silent?)" >&2
    rc=1
fi
exit "${rc}"
