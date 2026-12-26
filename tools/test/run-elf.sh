#!/usr/bin/env bash
#
# run-elf.sh — stage an arbitrary Linux x86_64 ELF binary (static or dynamic
#              PIE with PT_INTERP + shared-library dependencies) onto DuetOS's
#              FAT32 disk image and run it headlessly under QEMU via
#              `elfexec=<GUEST_PATH>` (and optional `elfexec_args=...`).
#
# WHAT:
#   1. Resolves the guest FAT32 path (defaults to `bin/<basename>`).
#   2. For dynamically linked ELFs (PT_INTERP present, unless `--no-ldd`),
#      inspects `ldd` + ELF `PT_INTERP`, resolves host symlinks via realpath,
#      and stages the interpreter and every required shared library at its
#      exact guest path (e.g. `lib64/ld-linux-x86-64.so.2`,
#      `lib/x86_64-linux-gnu/libc.so.6`) via DUETOS_STAGE_FILES.
#   3. Auto-sizes DUETOS_IMAGE_MB when not explicitly provided so large dynamic
#      binaries + glibc + companion libraries fit cleanly on FAT32.
#   4. Exports DUETOS_EXTRA_CMDLINE="elfexec=$GUEST [elfexec_args=...]" and
#      boots via tools/qemu/run.sh, capturing COM1 serial to a log.
#   5. Greps the serial log and prints a concise load/run report.
#
# USAGE:
#   tools/test/run-elf.sh [--dry-run] [--no-ldd] [--args "ARG STR"] \
#       [--guest GUEST_PATH] <host-elf-path> [GUEST_PATH] [-- elf_arg1 ...]
#
# ENV:
#   DUETOS_ELF_ARGS      optional extra argument string for the ELF
#   DUETOS_IMAGE_MB      disk image size in MiB (auto-sized if unset)
#   DUETOS_STAGE_EXTRA   ';'-separated 'guest_path=/host/path' companion files
#   DUETOS_STAGE_DIRS    ';'-separated 'guest_prefix=/host/dir' directory trees
#   DUETOS_LOGDIR        serial log directory (default /tmp)
#   DUETOS_TIMEOUT       QEMU timeout in seconds (default 45)
#   DUETOS_PRESET        build preset passed through to run.sh
#   DUETOS_GUARD_ALLOW   optional SHA-256 hex digest(s) for guard-allow=...
#   DUETOS_EXTRA_CMDLINE preserved and appended after elfexec=...

set -euo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
readonly RUN_SH="${REPO_ROOT}/tools/qemu/run.sh"

DRY_RUN=0
NO_LDD=0
EXPLICIT_GUEST=""
ARGS_STRING="${DUETOS_ELF_ARGS:-}"
POSITIONAL=()
EXTRA_ELF_ARGS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --no-ldd)
            NO_LDD=1
            shift
            ;;
        --args)
            if [[ $# -lt 2 ]]; then
                echo "error: --args requires a value" >&2
                exit 2
            fi
            if [[ -n "${ARGS_STRING}" ]]; then
                ARGS_STRING="${ARGS_STRING} $2"
            else
                ARGS_STRING="$2"
            fi
            shift 2
            ;;
        --guest)
            if [[ $# -lt 2 ]]; then
                echo "error: --guest requires a value" >&2
                exit 2
            fi
            EXPLICIT_GUEST="$2"
            shift 2
            ;;
        --)
            shift
            while [[ $# -gt 0 ]]; do
                EXTRA_ELF_ARGS+=("$1")
                shift
            done
            ;;
        -h|--help)
            sed -n '2,32p' "$0"
            exit 0
            ;;
        -*)
            echo "error: unknown option: $1" >&2
            exit 2
            ;;
        *)
            POSITIONAL+=("$1")
            shift
            ;;
    esac
done

if [[ ${#POSITIONAL[@]} -lt 1 || ${#POSITIONAL[@]} -gt 2 ]]; then
    echo "usage: $0 [--dry-run] [--no-ldd] [--args STR] [--guest PATH] <host-elf> [GUEST_PATH] [-- args...]" >&2
    exit 2
fi

HOST_ELF_RAW="${POSITIONAL[0]}"
if [[ ! -f "${HOST_ELF_RAW}" ]]; then
    echo "error: host elf not found: ${HOST_ELF_RAW}" >&2
    exit 2
fi

HOST_ELF="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "${HOST_ELF_RAW}")"

if [[ -n "${EXPLICIT_GUEST}" ]]; then
    RAW_GUEST="${EXPLICIT_GUEST}"
elif [[ ${#POSITIONAL[@]} -eq 2 ]]; then
    RAW_GUEST="${POSITIONAL[1]}"
else
    RAW_GUEST="bin/$(basename "${HOST_ELF_RAW}")"
fi

RAW_GUEST="${RAW_GUEST//\\//}"
while [[ "${RAW_GUEST}" == /* ]]; do
    RAW_GUEST="${RAW_GUEST#/}"
done
if [[ -z "${RAW_GUEST}" || "${RAW_GUEST}" == */ || "${RAW_GUEST}" == "." || "${RAW_GUEST}" == ".." || "${RAW_GUEST}" =~ (^|/)\.\.(/|$) ]]; then
    echo "error: invalid guest elf path: ${RAW_GUEST}" >&2
    exit 2
fi
GUEST_PATH="${RAW_GUEST}"

if [[ "${GUEST_PATH}" =~ [[:space:]] ]]; then
    echo "[run-elf] warning: guest path contains whitespace; kernel elfexec= splits on spaces: ${GUEST_PATH}" >&2
fi

LOGDIR="${DUETOS_LOGDIR:-/tmp}"
mkdir -p "${LOGDIR}"
LOG_TAG="${GUEST_PATH//\//_}"
LOG="${LOGDIR}/run-elf-${LOG_TAG}.log"

# Build the combined staging list (ELF + auto-discovered PT_INTERP / shared
# libraries + DUETOS_STAGE_EXTRA), deduplicated by guest path, and compute
# total bytes so DUETOS_IMAGE_MB can auto-scale when unset.
STAGE_INFO="$(python3 - "${HOST_ELF}" "${GUEST_PATH}" "${NO_LDD}" "${DUETOS_STAGE_EXTRA:-}" "${DUETOS_STAGE_DIRS:-}" <<'PY'
import os
import re
import struct
import subprocess
import sys

host_elf, guest_path, no_ldd_s, stage_extra, stage_dirs = sys.argv[1:6]
no_ldd = (no_ldd_s == "1")


def read_pt_interp(path: str) -> str:
    try:
        with open(path, "rb") as f:
            hdr = f.read(64)
            if len(hdr) < 64 or hdr[:4] != b"\x7fELF" or hdr[4] != 2:
                return ""
            e_phoff = struct.unpack_from("<Q", hdr, 32)[0]
            e_phentsize = struct.unpack_from("<H", hdr, 54)[0]
            e_phnum = struct.unpack_from("<H", hdr, 56)[0]
            if e_phentsize < 56 or e_phnum > 64:
                return ""
            for i in range(e_phnum):
                f.seek(e_phoff + i * e_phentsize)
                ph = f.read(56)
                if len(ph) < 56:
                    break
                p_type, _p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz = struct.unpack_from("<IIQQQQ", ph, 0)
                if p_type == 3 and 0 < p_filesz < 256:
                    f.seek(p_offset)
                    raw = f.read(p_filesz)
                    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
    except OSError:
        pass
    return ""


def covered_by_stage_dirs(real_file: str, gpath: str, dirs_spec: str) -> bool:
    if not dirs_spec:
        return False
    norm_guest = gpath.replace("\\", "/").strip("/").casefold()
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
            rel = os.path.relpath(real_file, os.path.realpath(host_dir))
        except ValueError:
            continue
        if rel in (".", "..") or rel.startswith(".." + os.sep):
            continue
        cand = f"{prefix_norm}/{rel.replace(os.sep, '/')}" if prefix_norm else rel.replace(os.sep, "/")
        if cand.casefold() == norm_guest:
            return True
    return False


staged: list[tuple[str, str]] = []
seen: set[str] = set()
total_bytes = 0


def add_stage(gpath: str, hpath: str) -> None:
    global total_bytes
    g = gpath.replace("\\", "/").lstrip("/")
    if not g:
        return
    key = g.casefold()
    if key in seen:
        return
    real = os.path.realpath(hpath)
    if not os.path.isfile(real):
        return
    seen.add(key)
    staged.append((g, real))
    try:
        total_bytes += os.path.getsize(real)
    except OSError:
        pass


if not covered_by_stage_dirs(host_elf, guest_path, stage_dirs):
    add_stage(guest_path, host_elf)

interp = read_pt_interp(host_elf)
lib_count = 0
if interp and not no_ldd:
    if os.path.exists(interp):
        add_stage(interp, interp)
        lib_count += 1
    try:
        proc = subprocess.run(["ldd", host_elf], capture_output=True, text=True, check=False)
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line or "linux-vdso" in line or "not found" in line:
                continue
            m = re.search(r"=>\s*(\S+)", line)
            candidate = m.group(1) if m else line.split()[0]
            if candidate.startswith("/") and os.path.exists(candidate):
                before = len(staged)
                add_stage(candidate, candidate)
                if len(staged) > before:
                    lib_count += 1
    except OSError:
        pass

if stage_extra:
    for seg in stage_extra.split(";"):
        seg = seg.strip()
        if not seg or "=" not in seg:
            continue
        g, _, h = seg.partition("=")
        add_stage(g.strip(), h.strip())

stage_str = ";".join(f"{g}={h}" for g, h in staged)
print(f"STAGE={stage_str}")
print(f"INTERP={interp}")
print(f"LIBS={lib_count}")
print(f"BYTES={total_bytes}")
PY
)"

STAGE_FILES_RESOLVED=""
ELF_INTERP=""
ELF_LIBS=0
ELF_STAGE_BYTES=0
while IFS= read -r line; do
    case "${line}" in
        STAGE=*) STAGE_FILES_RESOLVED="${line#STAGE=}" ;;
        INTERP=*) ELF_INTERP="${line#INTERP=}" ;;
        LIBS=*) ELF_LIBS="${line#LIBS=}" ;;
        BYTES=*) ELF_STAGE_BYTES="${line#BYTES=}" ;;
    esac
done <<< "${STAGE_INFO}"

export DUETOS_STAGE_FILES="${STAGE_FILES_RESOLVED}"
if [[ -n "${DUETOS_STAGE_DIRS:-}" ]]; then
    export DUETOS_STAGE_DIRS
fi

# Auto-size DUETOS_IMAGE_MB if caller did not explicitly set it.
if [[ -z "${DUETOS_IMAGE_MB:-}" ]]; then
    NEED_MB=$(( (ELF_STAGE_BYTES / 1048576) + 24 ))
    if [[ ${NEED_MB} -lt 32 ]]; then
        NEED_MB=32
    fi
    export DUETOS_IMAGE_MB="${NEED_MB}"
fi

# Combine --args / DUETOS_ELF_ARGS + trailing `-- ...` args and percent-encode
# for the kernel cmdline `elfexec_args=...` token (no embedded whitespace).
ENCODED_ARGS="$(python3 - "${ARGS_STRING}" "${EXTRA_ELF_ARGS[@]}" <<'PY'
import sys
import urllib.parse

base = sys.argv[1].strip()
extra = sys.argv[2:]
parts = []
if base:
    parts.append(base)
for tok in extra:
    if any(ch in tok for ch in (' ', '\t', '"', "'", '\\')):
        escaped = tok.replace('\\', '\\\\').replace('"', '\\"')
        parts.append(f'"{escaped}"')
    else:
        parts.append(tok)
joined = " ".join(parts)
if not joined:
    print("")
else:
    print(urllib.parse.quote(joined, safe="/._-:=,+"))
PY
)"

CALLER_EXTRA_CMDLINE="${DUETOS_EXTRA_CMDLINE:-}"
CMDLINE_TOKENS=("elfexec=${GUEST_PATH}")
if [[ -n "${ENCODED_ARGS}" ]]; then
    CMDLINE_TOKENS+=("elfexec_args=${ENCODED_ARGS}")
fi
if [[ -n "${DUETOS_GUARD_ALLOW:-}" ]]; then
    for _ga_tok in ${DUETOS_GUARD_ALLOW}; do
        _ga_tok="${_ga_tok#guard-allow=}"
        if [[ -n "${_ga_tok}" ]]; then
            CMDLINE_TOKENS+=("guard-allow=${_ga_tok}")
        fi
    done
fi
if [[ -n "${CALLER_EXTRA_CMDLINE}" ]]; then
    CMDLINE_TOKENS+=("${CALLER_EXTRA_CMDLINE}")
fi
export DUETOS_EXTRA_CMDLINE="${CMDLINE_TOKENS[*]}"
export DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-45}"

echo "[run-elf] host elf : ${HOST_ELF}"
echo "[run-elf] guest    : ${GUEST_PATH}"
echo "[run-elf] interp   : ${ELF_INTERP:-static}"
echo "[run-elf] libs     : ${ELF_LIBS} (${ELF_STAGE_BYTES} bytes, image ${DUETOS_IMAGE_MB} MiB)"
echo "[run-elf] cmdline  : ${DUETOS_EXTRA_CMDLINE}"
if [[ -n "${DUETOS_STAGE_DIRS:-}" ]]; then
    echo "[run-elf] stage dirs: ${DUETOS_STAGE_DIRS}"
fi
echo "[run-elf] log      : ${LOG}"

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[run-elf] dry-run stage: ${DUETOS_STAGE_FILES}"
    if [[ -n "${DUETOS_STAGE_DIRS:-}" ]]; then
        echo "[run-elf] dry-run dirs : ${DUETOS_STAGE_DIRS}"
    fi
    exit 0
fi

echo "[run-elf] booting (timeout ${DUETOS_TIMEOUT:-45}s)..."

set +e
bash "${RUN_SH}" >"${LOG}" 2>&1
RC=$?
set -e

echo
echo "==================== run-elf report (${GUEST_PATH}) ===================="
echo "[qemu exit] rc=${RC}"
echo

echo "--- [elfexec] handler ---"
if grep -nE '^\[elfexec\]' "${LOG}"; then :; else
    echo "  (no [elfexec] lines — kernel handler may not be built or cmdline not honoured.)"
fi
echo

echo "--- [elf-load] / [ring3] ---"
grep -nE '^\[elf-load\]|^\[ring3\]' "${LOG}" | head -n 40 || echo "  (none)"
echo

echo "--- faults (PANIC / TRIPLE / #GP / #PF / task-kill) ---"
grep -nE '\[panic-precis|CPU EXCEPTION|DOUBLE FAULT|wild-kernel-rip|PANIC|TRIPLE|#GP|#PF|task-kill|kernel oops' "${LOG}" | head -n 40 || echo "  (none)"
echo

echo "--- verdict ---"
loaded="no"; ran="no"; exitline=""
if grep -qiE 'spawn pid=0x[1-9a-f]' <(grep -E '^\[elfexec\]' "${LOG}"); then
    loaded="yes"
fi
if grep -qiE 'exit|exited' "${LOG}"; then
    ran="likely"
    exitline="$(grep -niE 'exit_group|exited' "${LOG}" | tail -n 5)"
fi
echo "  ELF loaded?  ${loaded}"
echo "  ELF ran?     ${ran}"
if [[ -n "${exitline}" ]]; then
    echo "${exitline}"
fi
echo
echo "  full serial log: ${LOG}"
echo "================================================================="
