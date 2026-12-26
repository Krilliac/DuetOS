#!/usr/bin/env bash
# tools/test/idle-wakes-smoke.sh -- prove the driver tasks sleep when the machine is idle.
#
# Boots the kernel with one of every interrupt-capable device whose driver has
# a ring-draining task, waits for the desktop to settle, then reads the
# heartbeat's per-task wake-up counts:
#
#     [I] kheartbeat : task_wakes_top   wakes="tcp-timer=100 serial-input=250 ..."
#
# Each task in IDLE_TASKS must stay at or under IDLE_MAX wakes per 5 s beat in
# the worst of the last IDLE_BEATS beats. The line lists only the busiest tasks
# (kTopTasks in kernel/diag/wake_rate.h), so a task that is not on it is judged
# by the smallest count that is: absent means "at most that many". A boot without the line, or without the
# device's own attach marker, is a failure, never a pass. Only finished lines
# count (tools/test/guest-log.sh): QEMU is stopped as soon as the last beat is
# there, and a beat that is still being written lacks tasks.
#
# Run from repo root:
#     bash tools/test/idle-wakes-smoke.sh
#
# Env vars:
#   DUETOS_PRESET   kernel preset (default x86_64-debug)
#   DUETOS_TIMEOUT  wall-clock cap in seconds (default 300)
#   IDLE_TASKS      tasks to check (default: every converted poller)
#   IDLE_MAX        most wakes allowed per 5 s beat (default 15)
#   IDLE_BEATS      beats sampled at the end of the run (default 4)
#   IDLE_EXTRA_ARGS extra kernel command line
#   LOG             serial log path (default build/<preset>/idle-wakes-smoke.log)
#   OVMF_CODE       firmware image (default /usr/share/OVMF/OVMF_CODE_4M.fd)
#   OVMF_VARS       its variable store, copied per run (default /usr/share/OVMF/OVMF_VARS_4M.fd)
#
# Exit: 0 pass, 1 fail, 2 missing prerequisite.

set -euo pipefail

PRESET="${DUETOS_PRESET:-x86_64-debug}"
TIMEOUT_SECS="${DUETOS_TIMEOUT:-300}"
TASKS="${IDLE_TASKS:-xhci-hid-poll virtio-input-evt-poll virtio-net-rx-poll virtio-console-rx serial-input klog-drain tcp-timer e1000-rx-poll}"
MAX="${IDLE_MAX:-15}"
BEATS="${IDLE_BEATS:-4}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
BUILD_DIR="${REPO_ROOT}/build/${PRESET}"
LOG="${LOG:-${BUILD_DIR}/idle-wakes-smoke.log}"
KERNEL_ELF="${BUILD_DIR}/kernel/duetos-kernel.elf"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
# shellcheck source=tools/test/guest-log.sh
source "${SCRIPT_DIR}/guest-log.sh"

for tool in qemu-system-x86_64 grub-mkrescue timeout python3; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "idle-wakes: missing ${tool}" >&2
        exit 2
    fi
done
for file in "${KERNEL_ELF}" "${OVMF_CODE}" "${OVMF_VARS}"; do
    if [[ ! -f "${file}" ]]; then
        echo "idle-wakes: missing ${file}" >&2
        exit 2
    fi
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/idle-wakes.XXXXXX")"
QEMU_PID=""
cleanup() {
    [[ -z "${QEMU_PID}" ]] || kill "${QEMU_PID}" 2>/dev/null || true
    rm -rf "${WORK}"
}
trap cleanup EXIT
cp "${OVMF_VARS}" "${WORK}/vars.fd"
mkdir -p "${WORK}/iso/boot/grub"
cp "${KERNEL_ELF}" "${WORK}/iso/boot/duetos-kernel.elf"
cat > "${WORK}/iso/boot/grub/grub.cfg" <<EOF
insmod all_video
set gfxmode=1024x768x32
set gfxpayload=keep
set timeout=0
set default=0
menuentry "DuetOS -- idle wake-up smoke" {
    multiboot2 /boot/duetos-kernel.elf boot=desktop autologin=1 ${IDLE_EXTRA_ARGS:-}
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
EOF
grub-mkrescue --compress=xz -o "${WORK}/idle.iso" "${WORK}/iso" >/dev/null 2>&1 || {
    echo "idle-wakes: grub-mkrescue failed" >&2
    exit 2
}

# klog-drain exists only with a FAT32 volume to write to.
python3 "${REPO_ROOT}/tools/qemu/make-gpt-image.py" "${WORK}/nvme0.img" >/dev/null

mkdir -p "$(dirname -- "${LOG}")"
: > "${LOG}"
: > "${WORK}/vcon"
timeout "${TIMEOUT_SECS}" qemu-system-x86_64 \
    -machine q35,accel=kvm:tcg -cpu max -smp 4 -m 1024M \
    -display none -monitor none -no-reboot \
    -serial "file:${LOG}" \
    -device qemu-xhci,id=xhci -device usb-kbd,bus=xhci.0 -device usb-mouse,bus=xhci.0 \
    -device virtio-keyboard-pci,disable-legacy=on \
    -netdev user,id=net0 -device e1000e,netdev=net0 \
    -netdev user,id=net1 -device virtio-net-pci,netdev=net1,disable-legacy=on \
    -device virtio-serial-pci,disable-legacy=on \
    -chardev "file,id=vc0,path=${WORK}/vcon" -device virtconsole,chardev=vc0 \
    -drive "file=${WORK}/nvme0.img,if=none,id=nvme0,format=raw,cache=unsafe" \
    -device nvme,serial=cafebabe,drive=nvme0 \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
    -drive "if=pflash,format=raw,file=${WORK}/vars.fd" \
    -drive "file=${WORK}/idle.iso,index=2,media=cdrom,readonly=on,format=raw" \
    -boot d &
QEMU_PID=$!

# The first beats still see boot work finishing; they are not judged.
SETTLE_BEATS=6
deadline=$((SECONDS + TIMEOUT_SECS))
while kill -0 "${QEMU_PID}" 2>/dev/null && ((SECONDS < deadline)); do
    n=$(finished_lines "${LOG}" | grep -a -c "task_wakes_top" || true)
    if ((n >= SETTLE_BEATS + BEATS)); then
        break
    fi
    sleep 1
done
kill "${QEMU_PID}" 2>/dev/null || true
wait "${QEMU_PID}" 2>/dev/null || true
QEMU_PID=""

# The guest was stopped in the middle of whatever it wrote last.
finished_lines "${LOG}" > "${WORK}/finished.log"
TASKS="${TASKS}" MAX="${MAX}" BEATS="${BEATS}" SETTLE="${SETTLE_BEATS}" python3 - "${WORK}/finished.log" <<'PY'
import os, re, sys

text = open(sys.argv[1], errors="replace").read()
tasks, limit = os.environ["TASKS"].split(), int(os.environ["MAX"])
beats, settle = int(os.environ["BEATS"]), int(os.environ["SETTLE"])
# A task counts only if it exists and its device bound its interrupt.
ATTACHED = {
    "xhci-hid-poll": r"\[xhci\] MSI-X bound",
    "virtio-input-evt-poll": r"drivers/virtio/input.*MSI-X bound",
    "virtio-net-rx-poll": r"drivers/virtio/net.*MSI-X bound",
    "virtio-console-rx": r"drivers/virtio/console.*MSI-X bound",
    "e1000-rx-poll": r"\[e1000\] online .*mode=msix",
    "serial-input": r'created task .*name="serial-input"',
    "klog-drain": r'created task .*name="klog-drain"',
    "tcp-timer": r'created task .*name="tcp-timer"',
}
# The console mirror has real work even at idle: it carries the log lines the
# heartbeat itself writes, in 20 ms batches. A poller would be at 250.
LIMITS = {"virtio-console-rx": max(limit, 40)}
rows = [dict((k, int(v)) for k, v in re.findall(r"([\w.-]+)=(\d+)", line.split("wakes", 2)[-1]))
        for line in re.findall(r"task_wakes_top.*", text)]
if len(rows) < settle + beats:
    print(f"idle-wakes: FAIL -- only {len(rows)} heartbeat wake lines, need {settle + beats}")
    sys.exit(1)
rows = rows[-beats:]
print("idle-wakes: last beats:")
for r in rows:
    print("   ", " ".join(f"{k}={v}" for k, v in r.items()))
bad = 0
for t in tasks:
    marker = ATTACHED.get(t)
    if marker and not re.search(marker, text):
        print(f"idle-wakes: FAIL {t}: it did not come up as expected (no /{marker}/)")
        bad += 1
        continue
    # The worst beat counts. The line lists only the busiest tasks, so in a
    # beat that leaves this one out it woke at most as often as the last listed.
    worst = max(r.get(t, min(r.values(), default=0)) for r in rows)
    listed = all(t in r for r in rows)
    cap = LIMITS.get(t, limit)
    ok = worst <= cap
    bad += not ok
    print(f"idle-wakes: {'ok  ' if ok else 'FAIL'} {t}: {'' if listed else 'at most '}{worst} wakes per 5 s (limit {cap})")
lost = re.findall(r".*interrupt lost.*", text)
for line in lost:
    print("idle-wakes: FAIL a driver lost an interrupt:", line.strip())
bad += len(lost) != 0
print(f"idle-wakes: {'PASS' if bad == 0 else 'FAIL'} ({len(tasks)} tasks checked)")
sys.exit(1 if bad else 0)
PY
