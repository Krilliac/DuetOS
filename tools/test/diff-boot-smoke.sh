#!/usr/bin/env bash
# tools/test/diff-boot-smoke.sh
#
# Differential-boot harness. Boots one DuetOS smoke profile under
# several emulator configurations (cpu model, accelerator, firmware)
# and diffs the canonical sentinel stream across configs.
#
# The premise: any given bug profile of an emulator paper-overs
# (e.g. TCG's lax handling of an undefined flag, KVM's host-only
# feature exposure, OVMF's specific memory-map shape) is one config.
# If a kernel passes one config but fails another, the divergence
# IS the bug — even if no row hit a forbidden sentinel.
#
# Default matrix (four rows, ~4-6x the wall-clock of profile-boot-
# smoke for one profile under TCG — Bochs is slower than TCG):
#
#   row A : qemu, accel=tcg, cpu=qemu64, firmware=uefi    — baseline
#   row B : qemu, accel=tcg, cpu=max,    firmware=uefi    — wide CPUID
#   row C : qemu, accel=tcg, cpu=qemu64, firmware=seabios — legacy boot
#   row D : bochs, cpu=core2_penryn_t9600, firmware=seabios
#           — stricter x86 semantics (segment limits, undefined-flag
#             propagation, IF/RF/NT, TLB shootdown ordering). The
#             Bochs default ROM (BIOS-bochs-latest) triple-faults
#             during the legacy-BIOS power-on sequence on Bochs 2.7
#             and 2.8; bochs-run.sh defaults the ROM to SeaBIOS
#             instead. SeaBIOS gives Bochs no ACPI tables, so the
#             kernel panics there ("no ACPI RSDP tag"): the row is
#             advisory and runs for DUETOS_BOCHS_TIMEOUT (90 s).
#
# Accelerator is pinned to `tcg` on every QEMU row: KVM hands the
# guest host silicon and would erase the cross-config signal we're
# after.
#
# Exit codes:
#   0 — every row passed AND every row produced the same canonical
#       sentinel set.
#   1 — one or more rows failed (real regression).
#   2 — rows passed individually but their sentinel sets diverged
#       (config-dependent behaviour — also a bug, but distinct
#       from a single-row crash).
#   3 — environment skip (QEMU not installed, ISO not built, etc.).
#
# Usage: diff-boot-smoke.sh <profile> <cmake-binary-dir>
#   profile: any value profile-boot-smoke.sh accepts
#            (bringup | ring3 | pe-hello | pe-winapi | pe-threads | pe-winkill | linux)

set -eo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <profile> <cmake-binary-dir>" >&2
    exit 3
fi

PROFILE="$1"
# Canonicalise BIN_DIR to an absolute path. Per-row dirs are
# referenced by symlinks (kernel/, duetos.iso) inside the row dir;
# a relative BIN_DIR makes the symlink target relative to the
# symlink's own location instead of cwd, which silently breaks
# the row's kernel-ELF lookup later.
BIN_DIR="$(cd "$2" && pwd)"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# DUETOS_DIFF_PROFILE_SCRIPT / DUETOS_DIFF_BOCHS_SCRIPT replace the row
# runners; tools/test/test-diff-boot-smoke-rc.py drives the rc contract
# below with stub runners instead of real emulators.
PROFILE_SCRIPT="${DUETOS_DIFF_PROFILE_SCRIPT:-${REPO_ROOT}/tools/test/profile-boot-smoke.sh}"
BOCHS_SCRIPT="${DUETOS_DIFF_BOCHS_SCRIPT:-${REPO_ROOT}/tools/test/bochs-smoke.sh}"

if [[ ! -x "${PROFILE_SCRIPT}" ]]; then
    echo "SKIP: ${PROFILE_SCRIPT} not found" >&2
    exit 3
fi
if ! command -v qemu-system-x86_64 > /dev/null 2>&1; then
    echo "SKIP: qemu-system-x86_64 not installed" >&2
    echo "      install via CLAUDE.md's live-test runtime tooling line" >&2
    exit 3
fi
if [[ ! -f "${BIN_DIR}/duetos.iso" ]]; then
    echo "SKIP: ${BIN_DIR}/duetos.iso not built" >&2
    exit 3
fi

# Matrix rows: "tag|engine|accel|cpu|legacy|advisory". Pipe-
# delimited because spaces in tag values would split badly under
# set -e.
#   engine   = qemu (uses profile-boot-smoke.sh) | bochs (uses
#              bochs-smoke.sh; accel/legacy ignored).
#   legacy   = 1 selects SeaBIOS (DUETOS_LEGACY=1); 0 leaves the
#              UEFI default in place. QEMU-only.
#   advisory = 1 means a failure on this row logs but doesn't fail
#              the overall matrix — used for rows that are still
#              shaking down (the Bochs row; see row D above).
#              Default 0 = treated as a hard requirement.
# Adding a row is one line — keep this list tight; every QEMU row
# adds ~one TCG boot's worth of wall-clock, every Bochs row adds
# significantly more.
ROWS=(
    "A-qemu-tcg-qemu64-uefi|qemu|tcg|qemu64|0|0"
    "B-qemu-tcg-max-uefi|qemu|tcg|max|0|0"
    "C-qemu-tcg-qemu64-seabios|qemu|tcg|qemu64|1|0"
    "D-bochs-core2-seabios|bochs|tcg|core2_penryn_t9600|1|1"
)

# Canonical-sentinel filter. Keeps only structured kernel output —
# the lines the smoke harness asserts on — and normalises away
# noise that's expected to differ between rows even on a healthy
# boot (addresses, timestamps, per-CPU markers, ASLR-randomised
# bases). What's left after filtering is the comparable "shape"
# of the boot.
#
# Patterns intentionally narrow: anything not on this list is
# considered noise. If you add a new structural sentinel to the
# kernel, add a matching pattern here.
#
# Config-dependent values that are normalised on purpose (each one differs
# between healthy rows, so keeping it would make the matrix diverge on every
# run; a REAL divergence is a changed/missing/extra sentinel, not these):
#   * `[boot] DuetOS kernel reached long mode.` exists only on the legacy
#     (SeaBIOS, Multiboot2) entry path, so the line is dropped.
#   * `phase=<name> complete t=<n> dur=<n>(ms|cyc(pre-clock))` carries wall or
#     TSC time, and the unit flips with whether the clock is up yet.
#   * `heap_used/heap_free/frames_free` in the metrics lines depend on the
#     firmware memory map and boot-time allocations.
#   * `stack canary randomized (source=...)` follows CPUID (rdseed on
#     -cpu max, tsc-mixed on qemu64).
#   * COM1 is shared by every CPU, and a sentinel written as several
#     SerialWrite calls without a SerialLineGuard can be interleaved with
#     another writer. untangle_serial (below) undoes the two shapes that
#     interleave produces before the line filter runs; the
#     `[smoke] sched stats at entry:` and `[smoke] entered SleepAndExit`
#     lines (counts already 0xX-normalised) are reduced to their prefix.
#     Both used to be torn by two unguarded writers splicing into each
#     other, which cannot be undone; they are SerialLineGuard scopes now
#     (kernel/test/smoke_profile.cpp, pinned by
#     test-serial-sentinel-line-atomicity-contract.py), and the prefix
#     reduction stays as a belt-and-braces normalisation.
CANON_TAGS='smoke|boot|panic|panic-summary|health|bringup-tail|string-selftest|hexdump-selftest|fs/vfs|hello-pe|hello-winapi|vcruntime140|strings|heap|advapi|perf-counter|heap-resize|calc|files|clock|block|ring3|linux-smoke|linux-elf'
# Lines of user programs that count without a tag, by how they begin.
CANON_TEXTS='Hello from ring 3!|DuetOS v0|Windows Kill|exit rc|pe spawn|queued task'

# Repair serial interleave so a sentinel is judged on its own text, not on
# where another CPU's output happened to land (flake family
# FL-diff-boot-smoke-trunc: CI runs 50566708067, 50561772347, 50575391554).
#   1. A klog line is emitted atomically, `[t=...ms]` through its newline.
#      When it lands inside a sentinel, the sentinel's remainder continues
#      on the next physical line:
#        [block] registered name=[t=76281.421ms] [D] arch/timer : tick ...
#        raid_st0 handle=0x4 gen=0x1 ...
#      The klog line is split out and the sentinel is rejoined with the
#      next line, unless that line starts a new stamp, sentinel or program
#      line of CANON_TEXTS (the fragment then stands alone).
#      A boot marker (`[boot] >>> Name`) is one write too, newline included,
#      and gets the same treatment whatever stands in front of it:
#        [guard] [boot] >>> SmokeProfileSleepAndExit
#        ALLOW kind=pe ...
#      So does a spawn line (ELF, Linux ELF or PE), which is one guarded write:
#        [duet-pkg] writing [ring3] elf spawn name="/bin/netd_probe" ...
#        /tmp/duet-pkg-selftest.toml.132.part
#   2. A guarded sentinel can start while an unguarded writer is mid-line,
#      gluing that writer's fragment in front of it:
#        0xffffffff8954c810[smoke] sleeping ticks=0x64
#      The line is split before a sentinel tag that follows a non-blank
#      character. Tags after a blank (`  [hexdump-selftest] ...`,
#      `dbg : [smoke] ...`) and anything on a klog line are left alone.
#   3. A shell prompt (`duet$ ` of the user shell, `$ ` of the kernel shell)
#      has no newline, so whatever is written next stands behind it:
#        duet$ Hello from ring 3!
#      The prompt becomes a line of its own, and what follows is judged as
#      the line it is, or as the rest of a sentinel that waits for one.
# Nothing is dropped: fragments become their own lines and fall to the
# line filter like any other non-sentinel text, so a sentinel that was
# never printed (or printed differently) still diverges.
untangle_serial() {
    CANON_TAGS="${CANON_TAGS}" CANON_TEXTS="${CANON_TEXTS}" LC_ALL=C awk '
        BEGIN {
            tag = "\\[(" ENVIRON["CANON_TAGS"] ")\\]"
            text = "(" ENVIRON["CANON_TEXTS"] ")"
            stamp = "\\[t[=~][0-9]+(\\.[0-9]+)?ms\\]"
            whole = stamp "|\\[boot\\] (>>>|<<<) |\\[ring3\\] ((linux )?elf|pe) spawn name="
            prompt = "^(duet)?\\$ "
            carry = ""
        }
        function emit(s) {
            if (s ~ ("^" stamp)) { print s; return }
            while (match(s, "[^ \t]" tag)) {
                print substr(s, 1, RSTART)
                s = substr(s, RSTART + 1)
            }
            print s
        }
        {
            line = $0
            while (match(line, prompt)) {
                print substr(line, 1, RLENGTH)
                line = substr(line, RLENGTH + 1)
            }
            # Only prompts stood here. A real serial log ends its lines in CR LF.
            if (line ~ /^\r?$/ && $0 !~ /^\r?$/) next
            if (carry != "" && line ~ ("^(" stamp "|" tag "|" text ")")) {
                emit(carry)
                carry = ""
            }
            buf = carry line
            carry = ""
            if (match(buf, whole) && RSTART > 1) {
                carry = substr(buf, 1, RSTART - 1)
                emit(substr(buf, RSTART))
                next
            }
            emit(buf)
        }
        END { if (carry != "") emit(carry) }
    '
}

filter_canonical() {
    local src="$1"
    local dst="$2"
    untangle_serial < "${src}" \
      | grep -aE "^\[(${CANON_TAGS})\]|boot : metrics|^(${CANON_TEXTS})|PANIC|DUETOS CRASH|triple fault|UNRESOLVED" \
      | grep -av '^\[boot\] DuetOS kernel reached long mode\.' \
      | sed -E \
          -e 's/0x[0-9a-fA-F]+/0xX/g' \
          -e 's/\[t=[0-9]+\.[0-9]+ms\]/[t=Tms]/g' \
          -e 's/\[t~[0-9]+ms\]/[t=Tms]/g' \
          -e 's/\[[0-9]+\.[0-9]+\]/[T]/g' \
          -e 's/\[CPU[0-9]+\]/[CPU]/g' \
          -e 's/(pid|tid|rip|rsp|rbp|cr2)=[0-9a-fA-FxX]+/\1=N/g' \
          -e 's/(ctx_switches|ctx_sw)=[0-9]+/\1=N/g' \
          -e 's/serial=[0-9a-fA-F]+/serial=N/g' \
          -e 's/mac=([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}/mac=M/g' \
          -e 's/ t=[0-9]+/ t=T/g' \
          -e 's/dur=[0-9]+(cyc\(pre-clock\)|ms)?/dur=D/g' \
          -e 's/(heap_used|heap_free|frames_free)=[0-9]+/\1=N/g' \
          -e 's/(stack canary randomized \(source=)[A-Za-z0-9_-]+/\1S/' \
          -e 's/^(\[smoke\] (sched stats at entry:|entered SleepAndExit)).*$/\1/' \
      | LC_ALL=C sort -u > "${dst}"
}

# Run one row. Returns exit status of the underlying smoke runner;
# writes the raw serial log + the filtered canonical stream to the
# per-row dir for later inspection regardless of pass/fail.
run_row() {
    local tag="$1" engine="$2" accel="$3" cpu="$4" legacy="$5"
    local row_dir="${BIN_DIR}/diff-${PROFILE}-${tag}"
    rm -rf "${row_dir}"
    mkdir -p "${row_dir}"

    echo "[diff] row=${tag} engine=${engine} accel=${accel} cpu=${cpu} legacy=${legacy}" >&2

    # Per-row scratch BIN_DIR mirrors the canonical iso + kernel ELF
    # via symlinks; both runners write their serial log into this
    # directory, so each row gets a clean output slot.
    ln -sf "${BIN_DIR}/duetos.iso" "${row_dir}/duetos.iso"
    mkdir -p "${row_dir}/kernel"
    if [[ -f "${BIN_DIR}/kernel/duetos-kernel.elf" ]]; then
        ln -sf "${BIN_DIR}/kernel/duetos-kernel.elf" \
               "${row_dir}/kernel/duetos-kernel.elf"
    fi

    local rc=0
    set +e
    case "${engine}" in
        qemu)
            local legacy_env=""
            if [[ "${legacy}" == "1" ]]; then
                legacy_env="DUETOS_LEGACY=1"
            fi
            # eval so a row with legacy_env="" doesn't pass an empty
            # arg to env. profile-boot-smoke.sh inherits DUETOS_PRESET
            # / DUETOS_TIMEOUT from our environment if set; we don't
            # override either here.
            eval ${legacy_env} \
                 DUETOS_ACCEL="${accel}" \
                 DUETOS_CPU="${cpu}" \
                 "${PROFILE_SCRIPT}" "${PROFILE}" "${row_dir}" \
                 > "${row_dir}/runner.log" 2>&1
            rc=$?
            ;;
        bochs)
            # Its own limit: the row cannot finish yet (see row D at the
            # top; the time is up before that panic), so it must
            # not spend the matrix's DUETOS_TIMEOUT.
            DUETOS_TIMEOUT="${DUETOS_BOCHS_TIMEOUT:-90}" \
            DUETOS_BOCHS_CPU="${cpu}" \
                "${BOCHS_SCRIPT}" "${PROFILE}" "${row_dir}" \
                > "${row_dir}/runner.log" 2>&1
            rc=$?
            ;;
        *)
            echo "error: unknown engine '${engine}' for row ${tag}" >&2
            rc=99
            ;;
    esac
    # Intentionally do NOT re-enable `set -e` here. The caller wraps
    # this call in its own `set +e`/`set -e` pair, and a `set -e`
    # right before `return "${rc}"` causes the shell to abort the
    # whole script when the underlying runner returned non-zero —
    # including the rc=2 "environment skip" path that the matrix
    # summary block (line ~240) is explicitly designed to surface as
    # a top-level SKIP. Leaving `set +e` active through the post-
    # processing block means a `cp` / `filter_canonical` failure is
    # silently ignored too; that's an acceptable trade for honest
    # rc propagation, and the canonical.txt content is checked again
    # by the diff step downstream.

    # Pick up whichever serial log the runner produced. QEMU rows
    # write smoke-<profile>.log; Bochs rows write bochs-<profile>.log.
    local serial_src=""
    if [[ -f "${row_dir}/smoke-${PROFILE}.log" ]]; then
        serial_src="${row_dir}/smoke-${PROFILE}.log"
    elif [[ -f "${row_dir}/bochs-${PROFILE}.log" ]]; then
        serial_src="${row_dir}/bochs-${PROFILE}.log"
    fi
    if [[ -n "${serial_src}" ]]; then
        cp "${serial_src}" "${row_dir}/serial.log"
        filter_canonical "${row_dir}/serial.log" "${row_dir}/canonical.txt"
    else
        : > "${row_dir}/serial.log"
        : > "${row_dir}/canonical.txt"
    fi

    echo "${rc}" > "${row_dir}/rc"
    return "${rc}"
}

# ---- run every row ------------------------------------------------
ROW_TAGS=()
ROW_RCS=()
ROW_DIRS=()
ROW_ADVISORY=()
any_fail=0
for spec in "${ROWS[@]}"; do
    IFS='|' read -r tag engine accel cpu legacy advisory <<< "${spec}"
    set +e
    run_row "${tag}" "${engine}" "${accel}" "${cpu}" "${legacy}"
    rc=$?
    set -e
    ROW_TAGS+=("${tag}")
    ROW_RCS+=("${rc}")
    ROW_DIRS+=("${BIN_DIR}/diff-${PROFILE}-${tag}")
    ROW_ADVISORY+=("${advisory}")
    if [[ "${rc}" -ne 0 && "${rc}" -ne 2 && "${advisory}" != "1" ]]; then
        # rc=2 from a runner = environment skip; surface as a
        # top-level skip rather than a regression. Advisory rows
        # log their failure but don't gate the matrix.
        any_fail=1
    fi
done

# ---- summarise ----------------------------------------------------
echo
echo "=== diff-boot-smoke: profile=${PROFILE} matrix summary ==="
for i in "${!ROW_TAGS[@]}"; do
    flag=""
    if [[ "${ROW_ADVISORY[$i]}" == "1" ]]; then
        flag=" [advisory]"
    fi
    printf '  row=%-24s rc=%s canon=%d lines%s\n' \
        "${ROW_TAGS[$i]}" "${ROW_RCS[$i]}" \
        "$(wc -l < "${ROW_DIRS[$i]}/canonical.txt" 2>/dev/null || echo 0)" \
        "${flag}"
done

# Any row reporting environment skip on its own (rc=2 from
# profile-boot-smoke) is treated as a harness skip overall — we
# can't compare what we couldn't run.
# Advisory rows (Bochs) never decide the verdict, so their skip does not
# turn the whole matrix into a skip either.
for i in "${!ROW_RCS[@]}"; do
    if [[ "${ROW_RCS[$i]}" == "2" && "${ROW_ADVISORY[$i]}" != "1" ]]; then
        echo "SKIP: at least one gating row reported environment skip"
        exit 3
    fi
done

if [[ "${any_fail}" -ne 0 ]]; then
    echo "FAIL: one or more rows failed; per-row runner.log + serial.log"
    echo "      preserved under ${BIN_DIR}/diff-${PROFILE}-*/"
    for i in "${!ROW_TAGS[@]}"; do
        if [[ "${ROW_RCS[$i]}" -ne 0 ]]; then
            echo "  --- failing row ${ROW_TAGS[$i]} (last 40 lines of runner.log) ---"
            tail -40 "${ROW_DIRS[$i]}/runner.log" || true
        fi
    done
    exit 1
fi

# All non-advisory rows passed individually. Now diff their
# canonical streams. Pairwise diff against the first non-advisory
# row — if any pair differs, the matrix diverges. Advisory rows are
# excluded from the diff: they're informative ("how does Bochs
# compare?") but their incomplete sentinel set would falsely flag
# the entire matrix as divergent.
BASE_IDX=-1
for i in "${!ROW_TAGS[@]}"; do
    if [[ "${ROW_ADVISORY[$i]}" != "1" && "${ROW_RCS[$i]}" == "0" ]]; then
        BASE_IDX="${i}"
        break
    fi
done
if [[ "${BASE_IDX}" -lt 0 ]]; then
    echo "OK: no non-advisory rows passed; nothing to diff."
    exit 0
fi
BASE_CANON="${ROW_DIRS[${BASE_IDX}]}/canonical.txt"
diverged=0
for i in "${!ROW_TAGS[@]}"; do
    if [[ "${i}" == "${BASE_IDX}" ]]; then continue; fi
    if [[ "${ROW_ADVISORY[$i]}" == "1" ]]; then continue; fi
    if ! diff -q "${BASE_CANON}" "${ROW_DIRS[$i]}/canonical.txt" > /dev/null; then
        diverged=1
        echo "=== DIVERGE: row[${BASE_IDX}]=${ROW_TAGS[${BASE_IDX}]} vs row[${i}]=${ROW_TAGS[$i]} ==="
        diff -u "${BASE_CANON}" "${ROW_DIRS[$i]}/canonical.txt" | head -80 || true
    fi
done

if [[ "${diverged}" -ne 0 ]]; then
    echo "FAIL: rows passed individually but their canonical sentinel sets"
    echo "      diverge. A config-dependent code path is producing different"
    echo "      observable behaviour — investigate before treating any single"
    echo "      row as authoritative."
    exit 2
fi

echo "OK: profile=${PROFILE} matrix converged across ${#ROW_TAGS[@]} configs."
exit 0
