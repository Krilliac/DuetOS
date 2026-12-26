#!/usr/bin/env bash
#
# fuzz-all.sh — build every libFuzzer harness in tests/fuzz and run
# them all at once against DuetOS, then aggregate the results.
#
# WHY: the fuzz harnesses were grown one subsystem at a time (PE,
# ELF, GPT, FAT32, exFAT, NTFS, ext4, net, wireless). The point of
# building them up was to eventually throw EVERYTHING at the OS in
# one shot — a single command that exercises every untrusted-input
# parser in parallel and tells you, with one exit code, whether any
# of them fell over. That is this script. It doubles as a CI gate:
# non-zero exit iff any harness produced a crash / timeout / OOM /
# leak artifact or exited non-zero, so it can sit in a workflow
# unmodified.
#
# Seeded corpora: harnesses with a seeds/gen_<name>_seeds.py get
# their corpus pre-seeded (so the fuzzer starts past the format
# gate); the rest start from whatever corpus/ already holds.
#
# USAGE: tools/test/fuzz-all.sh
# ENV:   FUZZ_SECONDS  per-harness wall budget       (default 60)
#        FUZZ_JOBS     max harnesses in parallel     (default nproc)
#        FUZZ_DIR      tests/fuzz location           (default repo tests/fuzz)
#        FUZZ_REPORT_LINES  sanitizer-report lines printed per failing
#                      harness                       (default 150)
#
# Quick triage one-liners (artifacts are per-harness under
# build/art/<name>/ so a crash names its own harness):
#   ls tests/fuzz/build/art/*/crash-* tests/fuzz/corpus/*/crash-* 2>/dev/null
#   tests/fuzz/build/fuzz_<name> tests/fuzz/build/art/<name>/crash-*  # replay
# A failing harness also gets its full log copied to
# build/art/<name>/fuzz.log and its sanitizer report printed to stderr.

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
FUZZ_DIR="${FUZZ_DIR:-${REPO_ROOT}/tests/fuzz}"
FUZZ_SECONDS="${FUZZ_SECONDS:-60}"
FUZZ_JOBS="${FUZZ_JOBS:-$(nproc 2>/dev/null || echo 4)}"
FUZZ_REPORT_LINES="${FUZZ_REPORT_LINES:-150}"

cd "${FUZZ_DIR}" || { echo "fuzz-all: no ${FUZZ_DIR}" >&2; exit 2; }

# llvm-symbolizer (spawned by libFuzzer for every NEW_FUNC line and
# for crash reports) queries debuginfod when DEBUGINFOD_URLS is set,
# as Ubuntu login shells do. The lookup stalls the fuzz loop outside
# any input (seconds to unbounded), so -timeout and -max_total_time
# never fire and the harness wedges. Symbolization of our own
# binaries needs no network: drop it for every harness below.
unset DEBUGINFOD_URLS

# Logs and exit codes of this run only: with fixed names a second run at the
# same time overwrote the exit code of a failed harness. Kept when a harness
# fails, removed otherwise.
RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fuzz-all.XXXXXX")" || exit 2

echo "== fuzz-all: building every harness =="
if ! make all >"${RUN_DIR}/build.log" 2>&1; then
    echo "fuzz-all: build FAILED — see ${RUN_DIR}/build.log" >&2
    tail -20 "${RUN_DIR}/build.log" >&2
    exit 2
fi

mapfile -t HARNESSES < <(find build -maxdepth 1 -type f -name 'fuzz_*' -perm -u+x -printf '%f\n' | sort)
if [ "${#HARNESSES[@]}" -eq 0 ]; then
    echo "fuzz-all: no harness binaries in build/" >&2
    exit 2
fi

echo "== fuzz-all: ${#HARNESSES[@]} harnesses, ${FUZZ_SECONDS}s each, ${FUZZ_JOBS} in parallel =="

# Per-harness corpus + libFuzzer flags. Disk/exec-image parsers
# carry large valid seeds so they need a bigger max_len; the
# wireless/eapol parsers are small.
maxlen_for() {
    case "$1" in
        fuzz_ext4)  echo 1048576 ;;
        fuzz_msi)   echo 65536   ;;
        fuzz_pe)    echo 131072  ;;
        fuzz_gpt|fuzz_fat32|fuzz_exfat|fuzz_ntfs) echo 262144 ;;
        fuzz_aml|fuzz_aml_eval) echo 262144 ;;
        fuzz_net)   echo 2048    ;;
        fuzz_acpi|fuzz_nfs) echo 65536 ;;
        fuzz_ipp|fuzz_rdp)  echo 8192  ;;
        fuzz_kpatch)        echo 32768 ;;
        fuzz_http)          echo 16384 ;;
        fuzz_smb2)          echo 65544 ;;
        fuzz_drsh_wire)     echo 64    ;; # 28-byte resize params + 5-byte payload
        fuzz_pe_exports)    echo 131072 ;;
        fuzz_iwl_fw|fuzz_rtl_fw|fuzz_bcm_fw) echo 262144 ;;
        fuzz_vmm|fuzz_sdhci|fuzz_usb4) echo 8192 ;;
        fuzz_webimg)        echo 16384 ;;
        *)          echo 4096    ;;
    esac
}

run_one() {
    local h="$1" name="${1#fuzz_}"
    local corpus="corpus/${name}" gen="seeds/gen_${name}_seeds.py"
    mkdir -p "${corpus}" "build/art/${name}"
    # Fail closed: a present generator that throws, or leaves the corpus
    # empty, would otherwise drop this harness to unseeded fuzzing while
    # the gate stays green. Record a non-zero status and skip the run.
    if [ -f "${gen}" ]; then
        if ! python3 "${gen}" "${corpus}" >"${RUN_DIR}/${name}.log" 2>&1; then
            echo "fuzz-all: seed generator failed: ${gen}" >>"${RUN_DIR}/${name}.log"
            echo 3 >"${RUN_DIR}/${name}.rc"
            return 0
        fi
        if [ -z "$(find "${corpus}" -maxdepth 1 -type f -size +0c -print -quit)" ]; then
            echo "fuzz-all: seed generator left an empty corpus: ${gen}" >>"${RUN_DIR}/${name}.log"
            echo 3 >"${RUN_DIR}/${name}.rc"
            return 0
        fi
    fi
    # -timeout=20 turns a hung input into a recorded artifact
    # instead of a wedged job. -artifact_prefix scopes the
    # crash/timeout/oom/leak file to this harness's own dir —
    # without it every harness shares build/ as CWD, so ONE
    # crash (or a stale leftover) makes the results scan flag
    # all 24 FAIL and you can't tell which harness fell over.
    ( cd build && "./${h}" \
        -max_total_time="${FUZZ_SECONDS}" \
        -max_len="$(maxlen_for "${h}")" \
        -timeout=20 \
        -artifact_prefix="art/${name}/" \
        "../${corpus}" >"${RUN_DIR}/${name}.log" 2>&1 )
    # Keep the exit status: a harness that dies without writing an
    # artifact (UBSan abort under -fno-sanitize-recover, a startup
    # failure, a signal libFuzzer could not catch) must still fail.
    echo "$?" >"${RUN_DIR}/${name}.rc"
}

# Throttle to FUZZ_JOBS concurrent harnesses.
pids=()
for h in "${HARNESSES[@]}"; do
    run_one "${h}" &
    pids+=($!)
    while [ "$(jobs -rp | wc -l)" -ge "${FUZZ_JOBS}" ]; do wait -n; done
done
wait

echo
echo "== fuzz-all: results =="
fail=0
failed=()
printf '%-14s %-8s %s\n' "HARNESS" "VERDICT" "DETAIL"
for h in "${HARNESSES[@]}"; do
    name="${h#fuzz_}"
    art=$(find "build/art/${name}" "corpus/${name}" -maxdepth 1 -type f \
        \( -name 'crash-*' -o -name 'timeout-*' -o -name 'oom-*' -o -name 'leak-*' \) \
        2>/dev/null | head -1)
    if [ -n "${art}" ]; then
        printf '%-14s %-8s %s\n' "${name}" "FAIL" "artifact: ${art}"
        fail=1
        failed+=("${name}")
    elif ! rc=$(cat "${RUN_DIR}/${name}.rc" 2>/dev/null) || [ -z "${rc}" ]; then
        # run_one writes the .rc last; none means the harness (or its
        # subshell) was killed before it could, which is not a pass.
        printf '%-14s %-8s %s\n' "${name}" "FAIL" "no exit status"
        fail=1
        failed+=("${name}")
    elif [ "${rc}" != "0" ]; then
        printf '%-14s %-8s %s\n' "${name}" "FAIL" "exit ${rc}, no artifact"
        fail=1
        failed+=("${name}")
    else
        stats=$(grep -hoE 'cov: [0-9]+ ft: [0-9]+' "${RUN_DIR}/${name}.log" 2>/dev/null | tail -1)
        printf '%-14s %-8s %s\n' "${name}" "ok" "${stats:-ran}"
    fi
done

echo
if [ "${fail}" -ne 0 ]; then
    # Make a red gate debuggable without a rerun: print each failing
    # harness's sanitizer report (from the first error banner on,
    # capped) and keep the full log next to its artifact so CI's
    # upload of build/art/** carries the stack trace with the input.
    for name in "${failed[@]}"; do
        log="${RUN_DIR}/${name}.log"
        echo "== fuzz-all: ${name} sanitizer log (${log}) ==" >&2
        if [ ! -f "${log}" ]; then
            echo "(no log)" >&2
            continue
        fi
        mkdir -p "build/art/${name}"
        cp -f "${log}" "build/art/${name}/fuzz.log" 2>/dev/null
        first=$(grep -nE '^==[0-9]+==(ERROR|WARNING)|runtime error:|ERROR: libFuzzer|deadly signal' "${log}" |
            head -1 | cut -d: -f1)
        if [ -n "${first}" ]; then
            tail -n "+${first}" "${log}" | head -n "${FUZZ_REPORT_LINES}" >&2
        else
            tail -n "${FUZZ_REPORT_LINES}" "${log}" >&2
        fi
        echo >&2
    done
    echo "fuzz-all: FAIL — at least one harness produced a crash artifact or exited non-zero." >&2
    echo "Replay: tests/fuzz/build/fuzz_<name> tests/fuzz/build/art/<name>/<artifact>" >&2
    exit 1
fi
rm -rf "${RUN_DIR}"
echo "fuzz-all: PASS — every harness survived ${FUZZ_SECONDS}s clean."
exit 0
