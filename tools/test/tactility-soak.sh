#!/usr/bin/env bash
#
# tactility-soak.sh - chrome-tactility runtime soak (Phase 5 Task 24
# of the chrome-tactility plan).
#
# WHAT IT MEASURES
#   Boots the kernel in GUI desktop mode (with GRUB `gfxmode=1024x768x32`
#   and `gfxpayload=keep` so Multiboot2 tag 8 reaches `FramebufferInit`
#   and `[blend-selftest]` executes rather than SKIPping as it does on
#   minimal `DUETOS_SMOKE_PROFILE` sidecars), holds for $SECONDS_RUN
#   seconds, then verifies:
#     - any optional `[render_stats]` dirty-pixel lines (extracted to TSV)
#     - probe fires for blend-range-oob / shadow-atlas-invalid /
#       tactility-theme-mismatch (any fire = FAIL)
#     - all four required Pass A self-test sentinels individually:
#       `[blend-selftest] PASS`, `[shadow-selftest] PASS`,
#       `[theme-selftest] tactility-matrix PASS`, and
#       `[tactility-selftest] PASS`
#
# USAGE
#   tools/test/tactility-soak.sh [theme] [seconds]
#     theme    -- one of: classic slate10 amber duet duetlight
#                 duetblue duetviolet duetgreen duetclassic
#                 highcontrast duetaero duetaerolight
#                 (default: duet)
#     seconds  -- soak duration in seconds (default: 60)
#
# ENV
#   DUETOS_LOG_DIR       -- log output dir (default: build)
#   DUETOS_TIMEOUT       -- override boot timeout (passed to run.sh)
#   DUETOS_EXTRA_CMDLINE -- optional kernel cmdline override (wins over theme)
#
# EXIT 0 = no probe fires, all 4 PASS sentinels present.
#      1 = one or more probes fired or sentinels missing.
#      2 = boot tooling missing (qemu / run.sh).

set -euo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

THEME="${1:-duet}"
SECONDS_RUN="${2:-60}"

case "${THEME}" in
    classic|slate10|amber|duet|duetlight|duetblue|duetviolet|duetgreen|duetclassic|highcontrast|duetaero|duetaerolight)
        ;;
    *)
        echo "ERROR: unknown theme '${THEME}'" >&2
        exit 1
        ;;
esac

LOG_DIR="${DUETOS_LOG_DIR:-${REPO_ROOT}/build}"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/tactility-soak-${THEME}.log"
TSV="$LOG_DIR/tactility-soak-${THEME}.tsv"

if [[ ! -x "${REPO_ROOT}/tools/qemu/run.sh" ]]
then
    echo "ERROR: ${REPO_ROOT}/tools/qemu/run.sh missing or not executable" >&2
    exit 2
fi

# The canonical ISO's default entry is the login-gated Duet desktop, so
# this soak always boots a tools/qemu/run.sh sidecar ISO, which carries
# `boot=desktop autologin=1` plus GRUB `gfxmode=1024x768x32` /
# `gfxpayload=keep`. Duet is the kernel's default theme
# (`ThemeId::Duet` in kernel/drivers/video/theme.cpp), so `theme=duet`
# needs no extra argument (DUETOS_AUTOLOGIN=1); any other theme passes
# `DUETOS_EXTRA_CMDLINE="theme=${THEME}"`.
EXTRA_CMDLINE="${DUETOS_EXTRA_CMDLINE:-}"
if [[ -z "${EXTRA_CMDLINE}" && "${THEME}" != "duet" ]]
then
    EXTRA_CMDLINE="theme=${THEME}"
fi

echo "[soak] theme=${THEME} seconds=${SECONDS_RUN} extra_cmdline='${EXTRA_CMDLINE}' log=${LOG}"

DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-${SECONDS_RUN}}" \
DUETOS_EXTRA_CMDLINE="${EXTRA_CMDLINE}" \
DUETOS_AUTOLOGIN=1 \
    "${REPO_ROOT}/tools/qemu/run.sh" \
    > "$LOG" 2>&1 || true

# Extract render_stats lines into a per-phase TSV (one column per
# phase=foo total=N entry) so a downstream chart or threshold tool
# can grep instead of re-parsing the boot log.
awk '
    /\[render_stats\]/ {
        sub(/.*\[render_stats\] /, "");
        print
    }
' "$LOG" > "$TSV"

# Summary — verify every Pass A sentinel individually rather than
# summing PASS lines (`[theme-selftest]` emits 3 PASS lines on its own,
# which would mask a skipped `[blend-selftest]` or missing umbrella).
total_dirty=$(grep -aoE 'total=[0-9]+' "$LOG" | tail -1 | cut -d= -f2 || echo "unknown")
probe_fires=$(grep -acE 'blend-range-oob|shadow-atlas-invalid|tactility-theme-mismatch' "$LOG" || true)
blend_pass=$(grep -acE '\[blend-selftest\] PASS' "$LOG" || true)
blend_skip=$(grep -acE '\[blend-selftest\] SKIP' "$LOG" || true)
shadow_pass=$(grep -acE '\[shadow-selftest\] PASS' "$LOG" || true)
theme_matrix_pass=$(grep -acE '\[theme-selftest\] tactility-matrix PASS' "$LOG" || true)
umbrella_pass=$(grep -acE '\[tactility-selftest\] PASS' "$LOG" || true)
pass_sentinels=0
[[ "${blend_pass}" -ge 1 ]] && pass_sentinels=$((pass_sentinels + 1))
[[ "${shadow_pass}" -ge 1 ]] && pass_sentinels=$((pass_sentinels + 1))
[[ "${theme_matrix_pass}" -ge 1 ]] && pass_sentinels=$((pass_sentinels + 1))
[[ "${umbrella_pass}" -ge 1 ]] && pass_sentinels=$((pass_sentinels + 1))

echo "[soak] summary:"
echo "  total dirty px     : ${total_dirty}"
echo "  probe fires        : ${probe_fires}"
echo "  blend-selftest     : pass=${blend_pass} skip=${blend_skip}"
echo "  shadow-selftest    : pass=${shadow_pass}"
echo "  theme-matrix       : pass=${theme_matrix_pass}"
echo "  tactility umbrella : pass=${umbrella_pass}"
echo "  required sentinels : ${pass_sentinels}/4"

# Fail loud on any probe fire (a probe firing in soak means a
# chrome-tactility regression that the boot self-tests didn't catch).
if [[ "${probe_fires}" -gt 0 ]]
then
    echo "[soak] FAIL: tactility probe fired - inspect ${LOG}" >&2
    exit 1
fi

# Require all four Pass A sentinels individually.
if [[ "${blend_pass}" -lt 1 ]]
then
    if [[ "${blend_skip}" -ge 1 ]]
    then
        echo "[soak] FAIL: [blend-selftest] SKIPped (no Multiboot2 framebuffer tag — verify GRUB gfxmode/gfxpayload=keep)" >&2
    else
        echo "[soak] FAIL: missing [blend-selftest] PASS sentinel in ${LOG}" >&2
    fi
    exit 1
fi
if [[ "${shadow_pass}" -lt 1 || "${theme_matrix_pass}" -lt 1 || "${umbrella_pass}" -lt 1 ]]
then
    echo "[soak] FAIL: missing required Pass A sentinel(s) (${pass_sentinels}/4) - inspect ${LOG}" >&2
    exit 1
fi

echo "[soak] OK"
