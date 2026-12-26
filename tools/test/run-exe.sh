#!/usr/bin/env bash
#
# run-exe.sh — stage an arbitrary Windows .exe onto DuetOS's FAT32 disk
#              image and run it headlessly under QEMU, then report whether
#              the kernel's PE loader picked it up, loaded it, resolved its
#              imports, and ran it to exit.
#
# WHAT:
#   1. Resolves the guest FAT32 path (DOS 8.3 short name or relative subdir
#      path such as `bin/Release_x64/ShaderTool.exe`).
#   2. Exports DUETOS_STAGE_FILES="$GUEST=$hostexe" (plus DUETOS_STAGE_EXTRA
#      and pass-through DUETOS_STAGE_DIRS) so tools/qemu/make-gpt-image.py
#      injects the files and directory trees into the FAT32 volume when
#      run.sh regenerates nvme0.img on each boot.
#   3. Exports DUETOS_EXTRA_CMDLINE="peexec=$GUEST" so the kernel's boot path
#      reads <GUEST> off FAT32 vol 0 after mount and SpawnPeFile()s it.
#   4. Boots via tools/qemu/run.sh, capturing COM1 serial to a log.
#   5. Greps the serial log and prints a concise load/run report.
#
# WHY:
#   Until now the only PE on the image was a fixed seed. This harness lets a
#   developer drop ANY freestanding host .exe onto the image and watch the
#   kernel's [peexec]/[pe-load]/[dll-load] path execute it, with one command.
#
# USAGE:
#   tools/test/run-exe.sh [--dry-run] <host-exe-path> [SFN|GUEST_PATH]
#     --dry-run        print resolved DUETOS_STAGE_FILES / DUETOS_STAGE_DIRS /
#                      DUETOS_EXTRA_CMDLINE and exit 0 without booting QEMU.
#     <host-exe-path>  path to the .exe on the dev host (read by make-gpt-image)
#     [SFN|GUEST_PATH] optional guest FAT32 path: either an 8.3 root name
#                      (e.g. HELLO.EXE) or a relative subdir path (e.g.
#                      bin/Release_x64/ShaderTool.exe). Defaults to basename
#                      upper-cased + truncated to 8.3 at the volume root.
#
# ENV:
#   DUETOS_IMAGE_MB  disk image size in MiB (default 16; FAT size scales
#                    dynamically above 32 MiB up to 512+ MiB).
#   DUETOS_STAGE_EXTRA
#                    ';'-separated 'guest_path=/host/path' companion files
#                    (supports nested subpaths with '/').
#   DUETOS_STAGE_DIRS
#                    ';'-separated 'guest_prefix=/host/dir' host directory
#                    trees recursively staged onto FAT32 (empty prefix, '.',
#                    or '/' stages into the volume root). Passed through to
#                    make-gpt-image.py; if it already maps <host-exe-path>
#                    to <GUEST_PATH>, the exe is not duplicated in
#                    DUETOS_STAGE_FILES.
#   DUETOS_LOGDIR    where to write the serial log (default /tmp). Set this
#                    to a persistent path on hosts where /tmp is volatile
#                    (WSL wipes it once the instance goes idle).
#   DUETOS_TIMEOUT   seconds to let QEMU run before TERM (default 45).
#   DUETOS_PRESET    build preset (passed through to run.sh; default its own).
#   DUETOS_GUARD_ALLOW
#                    optional SHA-256 hex digest(s) (comma- or whitespace-
#                    separated) emitted as `guard-allow=<sha256>` on the
#                    kernel cmdline so unattended runs can consent to a
#                    known binary (e.g. UnityPlayer.dll) without weakening
#                    Image Guard's default-deny gate.
#   DUETOS_EXTRA_CMDLINE
#                    preserved and appended after `peexec=<GUEST_PATH>` (and
#                    any `guard-allow=...` tokens).
#   Any other run.sh env var is honoured (DUETOS_SMP, DUETOS_ACCEL, ...).
#
# OUTPUT:
#   Serial log at /tmp/run-exe-<TAG>.log (path printed at the end; '/' in a
#   subdir guest path is sanitized to '_' in <TAG>).
#
# QUICK ANALYSIS (after a run):
#   grep -nE '^\[peexec\]|\[pe-load\]|\[dll-load\]' /tmp/run-exe-<TAG>.log
#   grep -nE 'unresolved|missing|thunk' /tmp/run-exe-<TAG>.log

set -euo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
readonly RUN_SH="${REPO_ROOT}/tools/qemu/run.sh"

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
    DRY_RUN=1
    shift
fi

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "usage: $0 [--dry-run] <host-exe-path> [SFN|GUEST_PATH]" >&2
    exit 2
fi

HOST_EXE="$1"
if [[ ! -f "${HOST_EXE}" ]]; then
    echo "error: host exe not found: ${HOST_EXE}" >&2
    exit 2
fi
# make-gpt-image.py opens the path verbatim; give it an absolute one so the
# cwd at QEMU-launch time can't matter.
HOST_EXE="$(cd "$(dirname "${HOST_EXE}")" && pwd)/$(basename "${HOST_EXE}")"

# Derive the SFN. Explicit arg wins; otherwise upper-case the basename and
# truncate base->8, ext->3 (e.g. /x/help.exe -> HELP.EXE; longname.dll ->
# LONGNAME.DLL stays as-is at 8, weirdverylong.exe -> WEIRDVER.EXE).
derive_sfn() {
    local base ext name
    name="$(basename "$1")"
    name="$(printf '%s' "${name}" | tr '[:lower:]' '[:upper:]')"
    if [[ "${name}" == *.* ]]; then
        ext="${name##*.}"
        base="${name%.*}"
    else
        base="${name}"
        ext=""
    fi
    base="${base:0:8}"
    ext="${ext:0:3}"
    if [[ -n "${ext}" ]]; then
        printf '%s.%s' "${base}" "${ext}"
    else
        printf '%s' "${base}"
    fi
}

if [[ $# -eq 2 ]]; then
    RAW_GUEST="${2//\\//}"
    while [[ "${RAW_GUEST}" == /* ]]; do
        RAW_GUEST="${RAW_GUEST#/}"
    done
    if [[ -z "${RAW_GUEST}" || "${RAW_GUEST}" == */ || "${RAW_GUEST}" == "." || "${RAW_GUEST}" == ".." || "${RAW_GUEST}" =~ (^|/)\.\.(/|$) ]]; then
        echo "error: invalid guest exe path: $2" >&2
        exit 2
    fi
    if [[ "${RAW_GUEST}" == */* ]]; then
        # Subdirectory path: preserve case so VFAT LFN entries and companion
        # DUETOS_STAGE_EXTRA / DUETOS_STAGE_DIRS paths stay consistent.
        SFN="${RAW_GUEST}"
    else
        SFN="$(printf '%s' "${RAW_GUEST}" | tr '[:lower:]' '[:upper:]')"
    fi
else
    SFN="$(derive_sfn "${HOST_EXE}")"
fi

if [[ "${SFN}" =~ [[:space:]] ]]; then
    echo "[run-exe] warning: guest path contains whitespace; kernel peexec= splits on spaces: ${SFN}" >&2
fi

# Serial logs default to /tmp, but on a Windows-hosted WSL dev box /tmp is
# wiped whenever the WSL instance goes idle between `wsl.exe` invocations —
# so a log written by one command is gone by the time the next one greps it,
# which reads as "the run produced nothing". Point DUETOS_LOGDIR at a
# persistent directory (e.g. ~/duet-logs) to keep logs across invocations.
LOGDIR="${DUETOS_LOGDIR:-/tmp}"
mkdir -p "${LOGDIR}"
LOG_TAG="${SFN//\//_}"
LOG="${LOGDIR}/run-exe-${LOG_TAG}.log"

# run.sh regenerates nvme0.img via make-gpt-image.py each boot, so exporting
# DUETOS_STAGE_FILES / DUETOS_STAGE_DIRS is all the staging that's needed.
#
# DUETOS_STAGE_EXTRA stages COMPANION files (root or nested subpaths with '/').
# DUETOS_STAGE_DIRS stages whole host directory trees recursively onto FAT32
# (';'-separated 'guest_prefix=/host/dir'; empty prefix, '.', or '/' stages
# into the volume root). Real applications ship their own DLLs and content
# trees, and the loader resolves side-by-side imports against the .exe's own
# directory:
#
#   DUETOS_IMAGE_MB=128 \
#   DUETOS_STAGE_EXTRA="bin/Release_x64/SDL2.dll=/path/bin/Release_x64/SDL2.dll" \
#   DUETOS_STAGE_DIRS="content=/path/content" \
#   DUETOS_GUARD_ALLOW="<64-hex-sha256>" \
#     tools/test/run-exe.sh /path/bin/Release_x64/ShaderTool.exe bin/Release_x64/ShaderTool.exe
#
# Remember to raise DUETOS_IMAGE_MB: the default image is 16 MiB total,
# which one engine DLL will not fit inside.
STAGE_EXE_SEPARATELY=1
if [[ -n "${DUETOS_STAGE_DIRS:-}" ]]; then
    export DUETOS_STAGE_DIRS
    # If DUETOS_STAGE_DIRS already maps this exact host .exe to the same
    # guest path, skip adding a duplicate entry to DUETOS_STAGE_FILES.
    if python3 - "${HOST_EXE}" "${SFN}" "${DUETOS_STAGE_DIRS}" <<'PY'
import os, sys
host_exe, guest_path, dirs_spec = sys.argv[1], sys.argv[2], sys.argv[3]
norm_guest = guest_path.replace("\\", "/").strip("/").casefold()
real_exe = os.path.realpath(host_exe)
for seg in dirs_spec.split(";"):
    seg = seg.strip()
    if not seg or "=" not in seg:
        continue
    prefix, _, host_dir = seg.partition("=")
    prefix = prefix.strip().replace("\\", "/")
    host_dir = host_dir.strip()
    if not host_dir or not os.path.isdir(host_dir):
        continue
    prefix_norm = "" if prefix in ("", ".", "./", "/") else prefix.strip("/")
    try:
        rel = os.path.relpath(real_exe, os.path.realpath(host_dir))
    except ValueError:
        continue
    if rel in (".", "..") or rel.startswith(".." + os.sep):
        continue
    rel_posix = rel.replace("\\", "/")
    cand = f"{prefix_norm}/{rel_posix}" if prefix_norm else rel_posix
    if cand.casefold() == norm_guest:
        sys.exit(0)
sys.exit(1)
PY
    then
        STAGE_EXE_SEPARATELY=0
    fi
fi

if [[ "${STAGE_EXE_SEPARATELY}" -eq 1 ]]; then
    export DUETOS_STAGE_FILES="${SFN}=${HOST_EXE}"
    if [[ -n "${DUETOS_STAGE_EXTRA:-}" ]]; then
        export DUETOS_STAGE_FILES="${DUETOS_STAGE_FILES};${DUETOS_STAGE_EXTRA}"
    fi
else
    export DUETOS_STAGE_FILES="${DUETOS_STAGE_EXTRA:-}"
fi

CALLER_EXTRA_CMDLINE="${DUETOS_EXTRA_CMDLINE:-}"
CMDLINE_TOKENS=("peexec=${SFN}")
if [[ -n "${DUETOS_GUARD_ALLOW:-}" ]]; then
    for _ga_tok in ${DUETOS_GUARD_ALLOW}; do
        _ga_tok="${_ga_tok#guard-allow=}"
        if [[ -n "${_ga_tok}" ]]; then
            CMDLINE_TOKENS+=("guard-allow=${_ga_tok}")
        fi
    done
fi
# The report below lists the per-DLL and per-import lines, which a normal boot
# leaves out.
CMDLINE_TOKENS+=("launch-trace=1")
if [[ -n "${CALLER_EXTRA_CMDLINE}" ]]; then
    CMDLINE_TOKENS+=("${CALLER_EXTRA_CMDLINE}")
fi
export DUETOS_EXTRA_CMDLINE="${CMDLINE_TOKENS[*]}"
export DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-45}"

echo "[run-exe] host exe : ${HOST_EXE}"
echo "[run-exe] SFN      : ${SFN}"
echo "[run-exe] cmdline  : ${DUETOS_EXTRA_CMDLINE}"
if [[ -n "${DUETOS_STAGE_EXTRA:-}" ]]; then
    echo "[run-exe] companions: ${DUETOS_STAGE_EXTRA}"
fi
if [[ -n "${DUETOS_STAGE_DIRS:-}" ]]; then
    echo "[run-exe] stage dirs: ${DUETOS_STAGE_DIRS}"
fi
if [[ -n "${DUETOS_GUARD_ALLOW:-}" ]]; then
    echo "[run-exe] guard-allow: ${DUETOS_GUARD_ALLOW}"
fi
echo "[run-exe] log      : ${LOG}"

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[run-exe] dry-run stage: ${DUETOS_STAGE_FILES}"
    if [[ -n "${DUETOS_STAGE_DIRS:-}" ]]; then
        echo "[run-exe] dry-run dirs : ${DUETOS_STAGE_DIRS}"
    fi
    exit 0
fi

echo "[run-exe] booting (timeout ${DUETOS_TIMEOUT:-45}s)..."

# Capture both COM1 (stdout) and run.sh's own diagnostics (stderr). `timeout`
# inside run.sh returns non-zero on TERM; don't let that abort the report.
set +e
bash "${RUN_SH}" >"${LOG}" 2>&1
RC=$?
set -e

echo
echo "==================== run-exe report (${SFN}) ===================="
echo "[qemu exit] rc=${RC}"
echo

# --- Kernel peexec handler result ----------------------------------------
echo "--- [peexec] handler ---"
if grep -nE '^\[peexec\]' "${LOG}"; then :; else
    echo "  (no [peexec] lines — kernel handler may not be built, or cmdline"
    echo "   not honoured. Staging still round-tripped if make-gpt-image ran.)"
fi
echo

# --- PE load + DLL import resolution -------------------------------------
echo "--- [pe-load] / [dll-load] ---"
grep -nE '^\[pe-load\]|^\[dll-load\]' "${LOG}" || echo "  (none)"
echo

# --- Import / thunk problems ---------------------------------------------
echo "--- imports / unresolved / missing / thunk ---"
grep -niE 'unresolved|missing|thunk|import' "${LOG}" || echo "  (none)"
echo

# --- Faults ---------------------------------------------------------------
echo "--- faults (PANIC / TRIPLE / #GP / #PF / task-kill) ---"
grep -nE '\[panic-precis|CPU EXCEPTION|DOUBLE FAULT|wild-kernel-rip|PANIC|TRIPLE|#GP|#PF|task-kill|kernel oops' "${LOG}" || echo "  (none)"
echo

# --- Verdict --------------------------------------------------------------
echo "--- verdict ---"
loaded="no"; ran="no"; exitcode="?"
if grep -qiE 'spawn|pid|loaded' <(grep -E '^\[peexec\]|^\[pe-load\]' "${LOG}"); then
    loaded="likely"
fi
if grep -qiE 'exit|exited|returned' "${LOG}"; then
    ran="likely"
    exitcode="$(grep -m1 -niE 'exit|exited|returned' "${LOG}" || true)"
fi
echo "  PE loaded?  ${loaded}"
echo "  PE ran/exited?  ${ran}"
[[ "${exitcode}" != "?" ]] && echo "  exit signal: ${exitcode}"
echo
echo "  full serial log: ${LOG}"
echo "================================================================="
