#!/usr/bin/env bash
# tools/test/qemu-hda-audible-smoke.sh - prove the DuetOS Intel HDA driver
# produces AUDIBLE output, not just DMA traffic.
#
# Boots the kernel under QEMU with an Intel HDA controller and a codec whose
# audio backend is QEMU's `wav` audiodev, so everything the codec plays is
# written to a WAV file on the host:
#
#     -device intel-hda -device hda-duplex,audiodev=snd0
#     -audiodev wav,id=snd0,path=<out.wav>,out.frequency=48000,out.channels=2,out.format=s16
#
# The Multiboot2 cmdline carries `hda.tone=<hz> hda.tone_ms=<ms>`, which makes
# drivers/audio (MaybePlayBootTone -> hda::HdaPlayTestTone) open a playback
# stream through the HDA PCM layer right after controller bring-up: codec
# graph walk -> route search -> verb plan (converter format, amp unmute,
# pin control, EAPD, stream tag) -> BDL with IOC -> RUN, then feed a sine for
# the requested time. The serial log must report `[hda-tone] PASS`, and
# tools/test/hda-wav-analyze.py must find the tone in the WAV: dominant
# frequency within HDA_TOL_PCT of HDA_TONE_HZ, at least HDA_MIN_TONE_SEC of
# tone windows, tone RMS above HDA_MIN_RMS_DBFS.
#
# Run from the repo root:
#     bash tools/test/qemu-hda-audible-smoke.sh
#
# Env vars:
#   DUETOS_PRESET     kernel preset (default x86_64-debug)
#   DUETOS_BUILD_DIR  build dir holding kernel/duetos-kernel.elf
#                     (default build/${DUETOS_PRESET})
#   DUETOS_TIMEOUT    wall-clock cap for the boot in seconds (default 240)
#   HDA_CODEC         QEMU codec device: hda-duplex (default) | hda-output | hda-micro
#   HDA_TONE_HZ       tone frequency (default 1000)
#   HDA_TONE_MS       tone length in ms (default 1000)
#   HDA_TOL_PCT       frequency tolerance in percent (default 2)
#   HDA_MIN_RMS_DBFS  RMS floor for the tone windows (default -30)
#   HDA_MIN_TONE_SEC  minimum seconds of tone in the WAV (default 0.8)
#   OUT_DIR           where the log + WAV + ISO stage go (default ${BUILD_DIR}/hda-audible-smoke)
#
# Exit: 0 PASS, 1 FAIL, 2 environment problem (missing build/tools).

set -euo pipefail

PRESET="${DUETOS_PRESET:-x86_64-debug}"
TIMEOUT_SECS="${DUETOS_TIMEOUT:-240}"
CODEC="${HDA_CODEC:-hda-duplex}"
TONE_HZ="${HDA_TONE_HZ:-1000}"
TONE_MS="${HDA_TONE_MS:-1000}"
TOL_PCT="${HDA_TOL_PCT:-2}"
MIN_RMS="${HDA_MIN_RMS_DBFS:--30}"
MIN_TONE_SEC="${HDA_MIN_TONE_SEC:-0.8}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
source "${SCRIPT_DIR}/guest-log.sh"
BUILD_DIR="${DUETOS_BUILD_DIR:-${REPO_ROOT}/build/${PRESET}}"
KERNEL_ELF="${BUILD_DIR}/kernel/duetos-kernel.elf"
OUT_DIR="${OUT_DIR:-${BUILD_DIR}/hda-audible-smoke}"
STAGE="${OUT_DIR}/iso-stage"
ISO="${OUT_DIR}/duetos-hda-audible.iso"
LOG="${OUT_DIR}/serial.log"
WAV="${OUT_DIR}/hda-out.wav"
QEMU_ERR="${OUT_DIR}/qemu.stderr"

die_env() {
    echo "qemu-hda-audible-smoke: $*" >&2
    exit 2
}

case "${CODEC}" in
    hda-duplex | hda-output | hda-micro) ;;
    *) die_env "unknown HDA_CODEC='${CODEC}' (hda-duplex|hda-output|hda-micro)" ;;
esac
[[ -f "${KERNEL_ELF}" ]] || die_env "no kernel ELF at ${KERNEL_ELF} - build preset ${PRESET} first"
command -v qemu-system-x86_64 >/dev/null 2>&1 || die_env "qemu-system-x86_64 not installed"
command -v grub-mkrescue >/dev/null 2>&1 || die_env "grub-mkrescue not installed (needed to pass hda.tone=)"
command -v python3 >/dev/null 2>&1 || die_env "python3 not installed"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS_TEMPLATE="${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
[[ -f "${OVMF_CODE}" && -f "${OVMF_VARS_TEMPLATE}" ]] || die_env "OVMF missing (apt-get install ovmf)"

mkdir -p "${OUT_DIR}"
rm -rf "${STAGE}"
rm -f "${WAV}" "${LOG}" "${QEMU_ERR}" "${ISO}"
mkdir -p "${STAGE}/boot/grub"
cp "${KERNEL_ELF}" "${STAGE}/boot/duetos-kernel.elf"
CMDLINE="boot=tty hda.tone=${TONE_HZ} hda.tone_ms=${TONE_MS}"
if [[ -n "${DUETOS_EXTRA_CMDLINE:-}" ]]; then
    CMDLINE="${CMDLINE} ${DUETOS_EXTRA_CMDLINE}"
fi
cat > "${STAGE}/boot/grub/grub.cfg" <<EOF
set timeout=0
set default=0
menuentry "DuetOS - HDA audible smoke" {
    multiboot2 /boot/duetos-kernel.elf ${CMDLINE}
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
EOF
grub-mkrescue -o "${ISO}" "${STAGE}" >/dev/null 2>&1 || die_env "grub-mkrescue failed"
OVMF_VARS_COPY="${OUT_DIR}/ovmf-vars.fd"
cp "${OVMF_VARS_TEMPLATE}" "${OVMF_VARS_COPY}"

ACCEL="tcg"
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    ACCEL="kvm"
fi

echo "qemu-hda-audible-smoke: codec=${CODEC} tone=${TONE_HZ}Hz/${TONE_MS}ms accel=${ACCEL} out=${OUT_DIR}"
qemu-system-x86_64 \
    -machine "q35,accel=${ACCEL}" \
    -cpu max \
    -smp 2 \
    -m 1G \
    -display none \
    -serial "file:${LOG}" \
    -no-reboot \
    -audiodev "wav,id=snd0,path=${WAV},out.frequency=48000,out.channels=2,out.format=s16" \
    -device intel-hda \
    -device "${CODEC},audiodev=snd0" \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
    -drive "if=pflash,format=raw,file=${OVMF_VARS_COPY}" \
    -drive "file=${ISO},index=2,media=cdrom,readonly=on,format=raw" \
    -boot d \
    2> "${QEMU_ERR}" &
QEMU_PID=$!

stop_qemu() {
    if kill -0 "${QEMU_PID}" 2>/dev/null; then
        # SIGTERM lets QEMU run its audio teardown, which finalises the WAV
        # header (the analyser copes with an unfinalised one regardless).
        kill -TERM "${QEMU_PID}" 2>/dev/null || true
        for _ in $(seq 1 50); do
            kill -0 "${QEMU_PID}" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "${QEMU_PID}" 2>/dev/null || true
    fi
    wait "${QEMU_PID}" 2>/dev/null || true
}
trap stop_qemu EXIT

RESULT=""
deadline=$((SECONDS + TIMEOUT_SECS))
while ((SECONDS < deadline)); do
    if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
        break
    fi
    if [[ -f "${LOG}" ]]; then
        # -o from the tag on: a fragment glued in front of the verdict on the
        # shared COM1 must not hide it, and RESULT must still start with the tag.
        RESULT="$(finished_lines "${LOG}" | grep -aoE '\[hda-tone\] (PASS|FAIL).*' | tail -1 || true)"
        if [[ -n "${RESULT}" ]]; then
            break
        fi
    fi
    sleep 1
done
# Let the audio timer flush the tail of the stream into the WAV.
sleep 2
stop_qemu
trap - EXIT

echo "--- kernel HDA log ---"
grep -aE '^\[hda|^\[hda-graph|^\[hda-pcm|^\[hda-tone|drivers/audio' "${LOG}" | head -80 || true
echo "----------------------"

if [[ -z "${RESULT}" ]]; then
    echo "qemu-hda-audible-smoke: FAIL - no [hda-tone] verdict within ${TIMEOUT_SECS}s" >&2
    tail -30 "${LOG}" >&2 || true
    tail -10 "${QEMU_ERR}" >&2 || true
    exit 1
fi
if [[ "${RESULT}" != "[hda-tone] PASS"* ]]; then
    echo "qemu-hda-audible-smoke: FAIL - kernel reported: ${RESULT}" >&2
    exit 1
fi
if [[ ! -s "${WAV}" ]]; then
    echo "qemu-hda-audible-smoke: FAIL - QEMU wrote no WAV at ${WAV}" >&2
    tail -10 "${QEMU_ERR}" >&2 || true
    exit 1
fi

set +e
python3 "${SCRIPT_DIR}/hda-wav-analyze.py" "${WAV}" \
    --freq "${TONE_HZ}" --tol-pct "${TOL_PCT}" \
    --min-rms-dbfs "${MIN_RMS}" --min-tone-sec "${MIN_TONE_SEC}"
ANALYZE_RC=$?
set -e
if [[ "${ANALYZE_RC}" -ne 0 ]]; then
    echo "qemu-hda-audible-smoke: FAIL - WAV analysis rc=${ANALYZE_RC} (${WAV})" >&2
    exit 1
fi
echo "qemu-hda-audible-smoke: PASS - ${RESULT}"
exit 0
