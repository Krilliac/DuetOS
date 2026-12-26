#!/usr/bin/env bash
#
# fuzz-campaign.sh - give a chosen set of libFuzzer harnesses real time and
# say for each one whether it is still learning anything.
#
# WHY: fuzz-all.sh is the CI gate (every harness, a short budget, one exit
# code). It does not answer "does this harness reach its parser?". This one
# keeps the corpus between runs in a folder of your choice, runs the named
# harnesses side by side at the lowest priority, and prints per harness:
# executions, coverage at the start and at the end, slowest unit, peak memory
# and every artifact. START covers the whole kept corpus, seeds included: for
# the seeds alone point FUZZ_CORPUS_DIR at an empty folder. `cov` mode builds
# the harness again with source coverage and lists the functions of the kernel
# sources that the corpus never enters, which is how a harness that stops at a
# checksum or a magic value shows itself.
#
# USAGE: tools/test/fuzz-campaign.sh run <seconds> <name>...
#        tools/test/fuzz-campaign.sh cov <name>...
#        tools/test/fuzz-campaign.sh min <name>...     # shrink the corpus
#        (<name> without the fuzz_ prefix, e.g. net tls smb2)
# ENV:   FUZZ_CORPUS_DIR  where corpora live     (default tests/fuzz/corpus)
#        FUZZ_JOBS        harnesses in parallel  (default 6)
#        FUZZ_EXTRA       extra libFuzzer flags  (default none)
#
# Exit: 0 clean; 1 a harness died, had no corpus to replay or merge, or (run) has
#       an artifact in .campaign/art (delete it once it is dealt with); 2 build or
#       usage error. `min` changes nothing when an input crashes the harness.

set -u -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}/tests/fuzz" || exit 2
CORPUS_ROOT="${FUZZ_CORPUS_DIR:-${PWD}/corpus}"
JOBS="${FUZZ_JOBS:-6}"
WORK="${CORPUS_ROOT}/.campaign"
unset DEBUGINFOD_URLS

mode="${1:-}"
case "${mode}" in
    run) [ $# -ge 3 ] || { echo "usage: $0 run <seconds> <name>..." >&2; exit 2; }; seconds="$2"; shift 2 ;;
    cov | min) [ $# -ge 2 ] || { echo "usage: $0 ${mode} <name>..." >&2; exit 2; }; shift ;;
    *) echo "usage: $0 run <seconds> <name>... | cov <name>... | min <name>..." >&2; exit 2 ;;
esac
mkdir -p "${WORK}/art" "${WORK}/log"

# The same length limits as the CI gate: one table, read from its script.
eval "$(sed -n '/^maxlen_for() {/,/^}/p' "${SCRIPT_DIR}/fuzz-all.sh")"
[ "$(maxlen_for fuzz_net)" = 2048 ] || { echo "fuzz-campaign: maxlen_for not found in fuzz-all.sh" >&2; exit 2; }

throttle() {
    while [ "$(jobs -rp | wc -l)" -ge "${JOBS}" ]; do wait -n; done
}

rc=0
failed() {
    echo "fuzz-campaign: $1" >&2
    rc=1
}
# libFuzzer is content with an empty folder, and then nothing was replayed.
has_corpus() {
    [ -n "$(find "${CORPUS_ROOT}/$1" -type f -print -quit 2>/dev/null)" ] && return 0
    failed "$1: no corpus in ${CORPUS_ROOT}/$1"
    return 1
}

if [ "${mode}" = cov ]; then
    # address: the Makefile compiles the Rust crates with it, so the link needs its runtime.
    flags="-std=c++23 -g -O1 -DDUETOS_HOST_TEST -fsanitize=fuzzer,address -fprofile-instr-generate -fcoverage-mapping"
    targets=()
    for n in "$@"; do targets+=("build-cov/fuzz_${n}"); done
    if ! make -k -j"${JOBS}" BIN=build-cov CXXFLAGS="${flags} -I host_shim -I ../../kernel" \
        CXXFLAGS_NO_SHIM="${flags} -I ../../kernel" "${targets[@]}" >"${WORK}/log/build-cov.log" 2>&1; then
        grep -E 'error|Error|undefined' "${WORK}/log/build-cov.log" | head -20 >&2
        exit 2
    fi
    profdata="$(command -v llvm-profdata || command -v llvm-profdata-18)" || exit 2
    llvmcov="$(command -v llvm-cov || command -v llvm-cov-18)" || exit 2
    for n in "$@"; do
        has_corpus "${n}" || continue
        rm -f "${WORK}/${n}.profraw" "${WORK}/${n}.profdata"
        mkdir -p "${WORK}/art/${n}"
        if ! LLVM_PROFILE_FILE="${WORK}/${n}.profraw" "build-cov/fuzz_${n}" -runs=0 \
            -max_len="$(maxlen_for "fuzz_${n}")" -artifact_prefix="${WORK}/art/${n}/" "${CORPUS_ROOT}/${n}" \
            >"${WORK}/log/${n}.cov" 2>&1; then
            failed "${n}: replay failed, see ${WORK}/log/${n}.cov"
            continue
        fi
        if ! "${profdata}" merge -sparse "${WORK}/${n}.profraw" -o "${WORK}/${n}.profdata"; then
            failed "${n}: no usable profile"
            continue
        fi
        echo "== ${n}: lines reached per kernel source"
        "${llvmcov}" export -summary-only "build-cov/fuzz_${n}" -instr-profile="${WORK}/${n}.profdata" |
            python3 -c '
import json, sys
for f in json.load(sys.stdin)["data"][0]["files"]:
    if "/kernel/" in f["filename"] and f["filename"].endswith((".cpp", "_wire.h")):
        l = f["summary"]["lines"]
        print("  %5.1f%%  %5d of %5d  %s" % (l["percent"], l["covered"], l["count"], f["filename"].split("/kernel/")[1]))' ||
            failed "${n}: llvm-cov failed"
        "${llvmcov}" export "build-cov/fuzz_${n}" -instr-profile="${WORK}/${n}.profdata" |
            python3 -c '
import json, subprocess, sys
dead = [(f["filenames"][0].split("/kernel/")[1], f["name"].split(":")[-1])
        for f in json.load(sys.stdin)["data"][0]["functions"]
        if f["count"] == 0 and "/kernel/" in f["filenames"][0]]
names = subprocess.run(["c++filt", "-p"], input="\n".join(d[1] for d in dead), text=True, capture_output=True).stdout.split("\n")
by = {}
for (src, _), name in zip(dead, names):
    by.setdefault(src, []).append(name.split("::")[-1])
for src in sorted(by):
    print("  never entered in", src + ":", " ".join(sorted(by[src])))' ||
            failed "${n}: llvm-cov failed"
    done
    exit "${rc}"
fi

targets=()
for n in "$@"; do targets+=("build/fuzz_${n}"); done
if ! make -k -j"${JOBS}" "${targets[@]}" >"${WORK}/log/build.log" 2>&1; then
    grep -E 'error|Error|undefined' "${WORK}/log/build.log" | head -20 >&2
    exit 2
fi

if [ "${mode}" = min ]; then
    for n in "$@"; do
        has_corpus "${n}" || continue
        corpus="${CORPUS_ROOT:?}/${n}" merged="${WORK:?}/min-${n}" old="${WORK:?}/old-${n}" log="${WORK}/log/${n}.min"
        if [ -e "${old}" ]; then
            failed "${n}: ${old} is the corpus of a min that was cut off; put it back or delete it"
            continue
        fi
        rm -rf "${merged}"
        mkdir -p "${merged}" "${WORK}/art/${n}"
        # The merge survives an input that kills the harness: it starts again
        # without that input and exits 0. Only "1 attempt" means that every
        # input was read, so anything else keeps the corpus, crasher included.
        if ! "build/fuzz_${n}" -merge=1 -max_len="$(maxlen_for "fuzz_${n}")" -artifact_prefix="${WORK}/art/${n}/" \
            "${merged}" "${corpus}" >"${log}" 2>&1 ||
            ! grep -qF 'successful in 1 attempt(s)' "${log}" ||
            [ -z "$(find "${merged}" -type f -print -quit)" ]; then
            failed "${n}: merge failed or an input crashed, corpus left as it is, see ${log} and ${WORK}/art/${n}"
            continue
        fi
        counts="$(find "${corpus}" -type f | wc -l) -> $(find "${merged}" -type f | wc -l) files"
        if ! mv "${corpus}" "${old}" || ! mv "${merged}" "${corpus}"; then
            [ -e "${corpus}" ] || mv "${old}" "${corpus}"
            failed "${n}: the merged corpus could not be moved into place; the old one is ${corpus}, or ${old} if that exists"
            continue
        fi
        rm -rf "${old}"
        echo "${n}: ${counts}"
    done
    exit "${rc}"
fi

run_one() {
    local n="$1" log="${WORK}/log/$1.run"
    mkdir -p "${CORPUS_ROOT}/${n}" "${WORK}/art/${n}"
    if [ -f "seeds/gen_${n}_seeds.py" ] && ! python3 "seeds/gen_${n}_seeds.py" "${CORPUS_ROOT}/${n}" >"${log}" 2>&1; then
        echo 3 >"${log}.rc"
        return
    fi
    # shellcheck disable=SC2086  # FUZZ_EXTRA is a flag list
    nice -n 19 "build/fuzz_${n}" -max_total_time="${seconds}" -max_len="$(maxlen_for "fuzz_${n}")" \
        -timeout=5 -rss_limit_mb=2048 -print_final_stats=1 -artifact_prefix="${WORK}/art/${n}/" ${FUZZ_EXTRA:-} \
        "${CORPUS_ROOT}/${n}" >"${log}" 2>&1
    echo "$?" >"${log}.rc"
}

for n in "$@"; do
    rm -f "${WORK}/log/${n}.run.rc"
    run_one "${n}" &
    throttle
done
wait

printf '%-12s %-4s %12s %8s %16s %16s %7s %6s %s\n' HARNESS RC EXECS EXEC/S 'START cov/ft' 'END cov/ft' SLOW_S RSS_MB ARTIFACTS
for n in "$@"; do
    log="${WORK}/log/${n}.run"
    r="$(cat "${log}.rc" 2>/dev/null || echo none)"
    [ "${r}" = 0 ] || rc=1
    cov() { grep -E "$1" "${log}" | grep -oE 'cov: [0-9]+ ft: [0-9]+' | "$2" -1 | awk '{print $2 "/" $4}'; }
    stat() { sed -nE "s/^stat::$1: +//p" "${log}" | tail -1; }
    arts="$(find "${WORK}/art/${n}" -type f -printf '%f ' 2>/dev/null)"
    [ -z "${arts}" ] || rc=1
    printf '%-12s %-4s %12s %8s %16s %16s %7s %6s %s\n' "${n}" "${r}" "$(stat number_of_executed_units)" \
        "$(stat average_exec_per_sec)" "$(cov INITED tail)" "$(cov 'cov: ' tail)" "$(stat slowest_unit_time_sec)" \
        "$(stat peak_rss_mb)" "${arts}"
done
exit "${rc}"
