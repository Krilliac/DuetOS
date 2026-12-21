#!/usr/bin/env bash
#
# Boot DuetOS straight into the self-driving GUI fuzz harness.
#
# Stages a sidecar ISO whose single GRUB entry auto-boots the
# Classic desktop with `autologin=1 gui-fuzz=<secs>` so the
# in-kernel runner (kernel/security/gui_fuzz.cpp) pumps a seeded
# torrent of keyboard + mouse events through the live window
# manager / widget / menu / hotkey dispatch, then TestExits.
#
# Usage:
#   tools/qemu/gui-fuzz.sh [secs] [seed]
#     secs : fuzz run window in seconds (default 25)
#     seed : xorshift seed, hex or dec (default kernel constant);
#            re-pass the seed printed by a crashing run to repro.
#
# Env:
#   DUETOS_PRESET    build preset (default x86_64-debug)
#   DUETOS_BUILD_DIR explicit build dir override (default build/<preset>)
#   DUETOS_TIMEOUT   outer wallclock cap (default secs + 60)
#   DUETOS_THEME     desktop theme (default duet)
#
# Serial transcript -> ${BUILD_DIR}/gui-fuzz.log
# Exit 0 iff `[gui-fuzz] complete` appears, `[gui-fuzz] FAIL` does NOT
# appear, AND the boot-log regression scan finds no panic / oops /
# triple-fault; non-zero otherwise. Doubles as a CI gate.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
readonly SCRIPT_DIR REPO_ROOT

SECS="${1:-25}"
SEED="${2:-}"
THEME="${DUETOS_THEME:-duet}"

LC_ALL=C
if [[ "${SECS}" == *$'\n'* || "${SECS}" == *$'\r'* || ! "${SECS}" =~ ^[0-9]+$ || "10#${SECS}" -lt 1 ]]; then
    echo "error: secs must be a positive integer." >&2
    exit 2
fi
if [[ -n "${SEED}" ]]; then
    if [[ "${SEED}" == *$'\n'* || "${SEED}" == *$'\r'* || ! "${SEED}" =~ ^(0[xX][0-9a-fA-F]+|[0-9]+)$ ]]; then
        echo "error: seed must be a decimal or 0x-prefixed hex integer." >&2
        exit 2
    fi
fi
if [[ -z "${THEME}" || "${THEME}" == *$'\n'* || "${THEME}" == *$'\r'* || ! "${THEME}" =~ ^[a-zA-Z0-9_-]+$ ]]; then
    echo "error: DUETOS_THEME must match ^[a-zA-Z0-9_-]+$." >&2
    exit 2
fi
if [[ -n "${DUETOS_TIMEOUT:-}" ]]; then
    if [[ "${DUETOS_TIMEOUT}" == *$'\n'* || "${DUETOS_TIMEOUT}" == *$'\r'* \
          || ! "${DUETOS_TIMEOUT}" =~ ^[0-9]+$ || "10#${DUETOS_TIMEOUT}" -lt 1 ]]; then
        echo "error: DUETOS_TIMEOUT must be a positive integer." >&2
        exit 2
    fi
fi

PRESET="${DUETOS_PRESET:-x86_64-debug}"
BUILD_DIR="${DUETOS_BUILD_DIR:-${REPO_ROOT}/build/${PRESET}}"
ISO_OUT="${BUILD_DIR}/duetos-gui-fuzz.iso"
ISO_STAGE="${BUILD_DIR}/duetos-gui-fuzz-stage"
SERIAL_LOG="${BUILD_DIR}/gui-fuzz.log"

if [[ ! -f "${BUILD_DIR}/duetos.iso" ]]; then
    echo "error: canonical ISO not built at ${BUILD_DIR}/duetos.iso" >&2
    echo "       cmake --build ${BUILD_DIR}" >&2
    exit 1
fi
if ! command -v grub-mkrescue >/dev/null 2>&1; then
    echo "error: grub-mkrescue missing — install qemu-system-x86 grub-* xorriso mtools ovmf" >&2
    exit 1
fi

SEED_ARG=""
if [[ -n "${SEED}" ]]; then
    SEED_ARG=" gui-fuzz-seed=${SEED}"
fi

rm -rf "${ISO_STAGE}" "${ISO_OUT}" "${SERIAL_LOG}"
mkdir -p "${ISO_STAGE}/boot/grub"
cp "${BUILD_DIR}/kernel/iso-stage/boot/duetos-kernel.elf" \
   "${ISO_STAGE}/boot/duetos-kernel.elf"
cat > "${ISO_STAGE}/boot/grub/grub.cfg" <<EOF
# Mirror boot/grub/grub.cfg + desktop-qmp-session.sh video setup so GRUB
# hands off a Multiboot2 framebuffer tag to the kernel before GUI fuzzing.
if loadfont unicode ; then
    insmod gfxterm
    if [ "\${feature_all_video_module}" = "y" ] ; then
        insmod all_video
    else
        insmod vbe
        insmod vga
        insmod efi_gop
        insmod efi_uga
    fi
    set gfxmode=1024x768x32
    set gfxpayload=keep
    terminal_output gfxterm
fi
set timeout=0
set default=0
menuentry "DuetOS — GUI fuzz" {
    multiboot2 /boot/duetos-kernel.elf boot=desktop theme=${THEME} autologin=1 gui-fuzz=${SECS}${SEED_ARG}
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
EOF
grub-mkrescue --compress=xz -o "${ISO_OUT}" "${ISO_STAGE}" >/dev/null 2>&1

TIMEOUT_DEFAULT=$((SECS + 60))
export DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-${TIMEOUT_DEFAULT}}"
export DUETOS_SMOKE_ISO="${ISO_OUT}"
export DUETOS_PRESET="${PRESET}"

echo "[gui-fuzz] secs=${SECS} seed=${SEED:-<default>} theme=${THEME}"
echo "[gui-fuzz] iso=${ISO_OUT}"
echo "[gui-fuzz] timeout=${DUETOS_TIMEOUT}s  serial -> ${SERIAL_LOG}"

QEMU_RC=0
set +o pipefail
"${SCRIPT_DIR}/run.sh" 2>&1 | tee "${SERIAL_LOG}"
QEMU_RC="${PIPESTATUS[0]}"
set -o pipefail

rc=0
if grep -q "\[gui-fuzz\] FAIL" "${SERIAL_LOG}"; then
    echo "[gui-fuzz] FAIL — explicit runner failure reported in serial log (qemu_rc=${QEMU_RC})" >&2
    grep -n "\[gui-fuzz\] FAIL" "${SERIAL_LOG}" | head -10 >&2
    rc=1
fi
# Not line-anchored: concurrent COM1 writers can prefix the
# sentinel on its physical line. It is emitted exactly once, so
# an unanchored match is unambiguous.
if ! grep -q "\[gui-fuzz\] complete" "${SERIAL_LOG}"; then
    echo "[gui-fuzz] FAIL — '[gui-fuzz] complete' sentinel not seen (qemu_rc=${QEMU_RC})" >&2
    rc=1
fi
# Unambiguous kernel-fault sentinels only. NOT a bare "#GP" — the
# boot path legitimately logs "arch/thermal : ... would #GP,
# skipping" on a non-Intel vendor, which is informational, not a
# fault. Real faults surface as PANIC / TRIPLE / oops / a lockdep
# or mutex-ownership violation, OR (post panic-dump-bound fix,
# 2026-05-22) as `[panic-summary]` + `** CPU EXCEPTION **` with
# the trap-class message (`#UD Invalid opcode` etc). Pre-fix the
# panic dump short-circuited into a recursive guard-page hit
# before the panic-summary line streamed; with the dump now
# bounded at the kstack-arena slot top, the full banner is
# what we have to grep for.
CRASH_RE='PANIC|TRIPLE FAULT|TRIPLE-FAULT|kernel oops|task-kill|MUTEX-NONOWNER|SELF-DEADLOCK|release out-of-order|popped task was not Ready|no runnable task available|\[panic-summary\]|\*\* CPU EXCEPTION \*\*|#UD Invalid opcode|#GP General protection|#PF Page fault|\[panic\] CPU halted|recursive-panic'
if grep -anE "${CRASH_RE}" "${SERIAL_LOG}" >/dev/null; then
    echo "[gui-fuzz] FAIL — crash signature in serial log:" >&2
    grep -anE "${CRASH_RE}" "${SERIAL_LOG}" | head -20 >&2
    rc=1
fi
if [[ ${rc} -eq 0 ]]; then
    echo "[gui-fuzz] OK — runner completed, no crash signature"
fi
exit ${rc}
