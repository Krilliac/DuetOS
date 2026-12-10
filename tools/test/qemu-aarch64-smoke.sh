#!/usr/bin/env bash
#
# Build the DuetOS aarch64 kernel (QEMU `virt` bring-up tier) and boot it
# under qemu-system-aarch64, then grep the serial log for the bring-up
# markers printed by kernel/arch/aarch64/hw/main.cpp.
#
# Boot command (the canonical one for this tier):
#   qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 4 -m 512M -nographic \
#       -kernel build/<preset>/kernel/duetos-kernel-aarch64.img
# plus a virtio-blk disk (created here, known sector-0 pattern) and a
# virtio-net device with a fixed MAC.
#
# The kernel runs its self-tests (PMM, heap, spinlock, scheduler, SMP,
# EL0, virtio) and powers the VM off through PSCI SYSTEM_OFF, so QEMU
# normally exits on its own well inside the timeout.
#
# Requires (one-time):
#   sudo apt-get install -y clang lld llvm cmake ninja-build qemu-system-arm
# (Ubuntu's qemu-system-arm package provides /usr/bin/qemu-system-aarch64.)
#
# Usage:
#   tools/test/qemu-aarch64-smoke.sh                       # aarch64-debug
#   DUETOS_PRESET=aarch64-release tools/test/qemu-aarch64-smoke.sh
#   DUETOS_SKIP_BUILD=1 tools/test/qemu-aarch64-smoke.sh   # boot existing image
#   DUETOS_MACHINE=virt,gic-version=3 tools/test/qemu-aarch64-smoke.sh
#   DUETOS_MACHINE=virt,virtualization=on tools/test/qemu-aarch64-smoke.sh  # EL2 entry
#   DUETOS_TIMEOUT=60 tools/test/qemu-aarch64-smoke.sh
#   DUETOS_SMP=2 tools/test/qemu-aarch64-smoke.sh        # CPU count (default 4)
#
# Exit code:
#   0  every marker observed, no panic
#   1  build failed, QEMU failed, or a marker is missing / a panic was logged
#   2  prerequisite missing (toolchain, qemu-system-aarch64, memory headroom)

set -euo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

PRESET="${DUETOS_PRESET:-aarch64-debug}"
BUILD_DIR="${REPO_ROOT}/build/${PRESET}"
IMAGE="${BUILD_DIR}/kernel/duetos-kernel-aarch64.img"
TIMEOUT_SECS="${DUETOS_TIMEOUT:-30}"
MACHINE="${DUETOS_MACHINE:-virt}"
CPU="${DUETOS_CPU:-cortex-a72}"
SMP="${DUETOS_SMP:-4}"
NET_MAC="52:54:00:d0:e7:05" # virtio-net MAC the kernel must read back
# Device SPIs are routed to the last CPU: the virtio-blk IRQ must land there.
IRQ_CPU_MASK="$(printf '0x%016x' $((1 << (SMP - 1))))"
VM_MEM_MB=512
# Headroom on top of the guest RAM for QEMU itself (TCG translation cache,
# device models). One small VM only.
HEADROOM_MB=$((VM_MEM_MB + 512))

LOG_DIR="${BUILD_DIR}/smoke"
LOG="${LOG_DIR}/qemu-aarch64-serial.log"

# Markers (keep in sync with kernel/arch/aarch64/hw/main.cpp).
NEEDLES=(
    "DuetOS aarch64 kernel - QEMU virt bring-up tier"
    "[boot] entered at EL"
    "[aarch64-core-selftest] PASS"
    "[aarch64-platform-selftest] PASS"
    "[neutral] arch-neutral crypto/util on aarch64: SHA-256(abc) and CRC-32 check value OK"
    "[dtb] memory size: "
    "[mmu] final 4K-granule tables live"
    "[pmm] handed out pages: "
    "[dma] dcache line="
    "[trap] vector table self-check PASS"
    "[pmm] selftest: sparse layout 3 ranges -> 2 regions"
    "[pmm] selftest PASS: live frees of kernel/DTB/bitmap frames -> reserved"
    "[mmu] direct-map alias of kernel text/rodata is RO+XN"
    "[spinlock] selftest PASS: 0 ticks during a 30 ms IRQ-masked hold"
    "[heap] selftest PASS: 512 allocs over 8 size classes"
    "[timer] timer ticks: "
    "[sched] "
    " preemptions, "
    "[smp] ${SMP} CPUs online"
    "[smp] spinlock contention PASS: ${SMP} CPUs"
    " switches on ${SMP} CPU(s)"
    "[kstack] selftest PASS: guard page below thread 'overflow'"
    "[sched] balance PASS: 8 CPU-bound threads created on CPU 0 ran on "
    "[heap] per-class locks PASS: ${SMP} CPUs x "
    ") routed to CPU $((SMP - 1)) via GICD_"
    "(taken on CPU mask ${IRQ_CPU_MASK})"
    "[el0] user program printed \"hello from EL0 via SVC write\" and exited 0"
    ") killed on DATA_ABORT_LOWER reading FAR=0xffffff8000000000; kernel survived"
    "[el0] address spaces torn down"
    "[fpsimd] lazy FP PASS: 2 EL0 processes on CPU "
    "[el0] ELF /init ran: \"init: argc=2 argv[1]=hello motd=51B mmap=8K brk=+8292 sleep="
    "ms wx=denied fails=0\" exit_group(0)"
    "[el0] ASID rollover PASS: generation 1 -> 2 after "
    "[virtio] slot "
    "[virtio-blk] sector 0 read OK: \"DUETOS-AARCH64-VIRTIO-BLK-SECTOR0\" sig=0x00000000000055aa"
    "[virtio-net] MAC ${NET_MAC}"
    "[virtio-blk] IRQ-driven multi-sector PASS: wrote LBA 8-15 (4096 B, status 0), read back identical"
    "[virtio-net] ARP reply: 10.0.2.2 is-at 52:55:0a:00:02:02"
    "[pci] 00:00.0 1b36:0008 class "
    " virtio-pci rng (1af4:1044): caps common@BAR"
    "virtio-pci device(s) up alongside 2 virtio-mmio device(s) - both transports live"
    "DUETOS-AARCH64-SMOKE: PASS"
)

die_prereq() {
    echo "qemu-aarch64-smoke: PREREQ: $*" >&2
    exit 2
}

for tool in cmake ninja clang ld.lld; do
    command -v "${tool}" >/dev/null 2>&1 || die_prereq "${tool} not found (sudo apt-get install -y clang lld llvm cmake ninja-build)"
done
command -v qemu-system-aarch64 >/dev/null 2>&1 ||
    die_prereq "qemu-system-aarch64 not found (sudo apt-get install -y qemu-system-arm)"

if [ -r /proc/meminfo ]; then
    avail_kb="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)"
    avail_mb=$((avail_kb / 1024))
    if [ "${avail_mb}" -lt "${HEADROOM_MB}" ]; then
        die_prereq "only ${avail_mb} MiB available; need ${HEADROOM_MB} MiB for one ${VM_MEM_MB} MiB VM"
    fi
    echo "qemu-aarch64-smoke: memory headroom ok (${avail_mb} MiB available, need ${HEADROOM_MB})"
fi

if [ "${DUETOS_SKIP_BUILD:-0}" != "1" ]; then
    echo "qemu-aarch64-smoke: configure + build preset ${PRESET}"
    (cd "${REPO_ROOT}" && cmake --preset "${PRESET}" >/dev/null && cmake --build --preset "${PRESET}") || {
        echo "qemu-aarch64-smoke: FAIL: build failed" >&2
        exit 1
    }
fi
[ -s "${IMAGE}" ] || {
    echo "qemu-aarch64-smoke: FAIL: image missing: ${IMAGE}" >&2
    exit 1
}

mkdir -p "${LOG_DIR}"
: > "${LOG}"

# virtio-blk backing file: 64 KiB of zeros, sector 0 = the magic string the
# kernel checks (hw/virtio.cpp) plus the 0x55 0xAA signature at 510.
DISK="${LOG_DIR}/virtio-blk-test.img"
dd if=/dev/zero of="${DISK}" bs=512 count=128 status=none
printf 'DUETOS-AARCH64-VIRTIO-BLK-SECTOR0' | dd of="${DISK}" conv=notrunc status=none
printf '\125\252' | dd of="${DISK}" bs=1 seek=510 conv=notrunc status=none
VIRTIO_ARGS=(
    -drive "if=none,file=${DISK},format=raw,id=duetos-blk0"
    -device virtio-blk-device,drive=duetos-blk0
    -netdev user,id=duetos-net0
    -device "virtio-net-device,netdev=duetos-net0,mac=${NET_MAC}"
    # PCIe (ECAM host bridge) transport next to the virtio-mmio ones.
    -device virtio-rng-pci,disable-legacy=on
)
# QEMU's virtio-mmio defaults to the legacy (version 1) register layout;
# DUETOS_VIRTIO_MODERN=1 switches the transports to version 2.
if [ "${DUETOS_VIRTIO_MODERN:-0}" = "1" ]; then
    VIRTIO_ARGS+=(-global virtio-mmio.force-legacy=false)
fi

echo "qemu-aarch64-smoke: booting ${IMAGE} (machine=${MACHINE} cpu=${CPU} smp=${SMP} mem=${VM_MEM_MB}M timeout=${TIMEOUT_SECS}s)"
set +e
timeout --foreground -k 5 "${TIMEOUT_SECS}" \
    qemu-system-aarch64 -M "${MACHINE}" -cpu "${CPU}" -smp "${SMP}" -m "${VM_MEM_MB}M" -nographic \
    "${VIRTIO_ARGS[@]}" -kernel "${IMAGE}" < /dev/null > "${LOG}" 2>&1
qemu_rc=$?
set -e
# 124 = timeout fired: the kernel never reached SYSTEM_OFF. Still grep, so
# the report says how far it got, but the run fails below.
echo "qemu-aarch64-smoke: qemu exit code ${qemu_rc}; serial log: ${LOG} ($(wc -l < "${LOG}") lines)"

missing=0
for needle in "${NEEDLES[@]}"; do
    if grep -qF -- "${needle}" "${LOG}"; then
        echo "  ok      ${needle}"
    else
        echo "  MISSING ${needle}"
        missing=$((missing + 1))
    fi
done
# The kernel wrote LBA 8-15 through virtio-blk: the host file must hold it
# (first bytes of the pattern in hw/virtio.cpp ProbeBlk).
disk_lba8="$(od -An -tx1 -j 4096 -N 4 "${DISK}" | tr -d ' \n')"
if [ "${disk_lba8}" = "f8ff060d" ]; then
    echo "  ok      virtio-blk write reached the disk image (LBA 8 = ${disk_lba8})"
else
    echo "  MISSING virtio-blk write in the disk image (LBA 8 = ${disk_lba8}, want f8ff060d)"
    missing=$((missing + 1))
fi
panics="$(grep -cF -- "[panic]" "${LOG}" || true)"
ticks_lines="$(grep -cF -- "[timer] timer ticks: " "${LOG}" || true)"
echo "qemu-aarch64-smoke: markers missing=${missing}/${#NEEDLES[@]} panic-lines=${panics} tick-lines=${ticks_lines}"

if [ "${missing}" -ne 0 ] || [ "${panics}" -ne 0 ] || [ "${qemu_rc}" -ne 0 ]; then
    echo "qemu-aarch64-smoke: FAIL (last 40 serial lines follow)" >&2
    tail -n 40 "${LOG}" >&2
    exit 1
fi

# Second, short boot: bootargs duetos.panic_test make a thread on CPU 2
# panic; the panic path must stop the other CPUs with the stop SGI and
# power off through PSCI (no smoke PASS line, no hang).
PANIC_LOG="${LOG_DIR}/qemu-aarch64-serial-panic.log"
PANIC_CPU=$((SMP > 2 ? 2 : SMP - 1))
PANIC_NEEDLES=(
    "[dtb] pcie: "
    "bootargs: \"duetos.panic_test\""
    "[panic-test] duetos.panic_test: panicking on CPU ${PANIC_CPU} with $((SMP - 1)) other CPU(s) online"
    "[panic] panic-test: deliberate panic (duetos.panic_test)"
    "[panic] CPU ${PANIC_CPU} stopping the other CPUs: SGI 2 sent to $((SMP - 1)) CPU(s), $((SMP - 1)) stopped"
    "[panic] aarch64: all ${SMP} CPU(s) halted"
    "[panic] PSCI SYSTEM_OFF"
)
echo "qemu-aarch64-smoke: panic run (bootargs duetos.panic_test)"
set +e
timeout --foreground -k 5 "${TIMEOUT_SECS}" \
    qemu-system-aarch64 -M "${MACHINE}" -cpu "${CPU}" -smp "${SMP}" -m "${VM_MEM_MB}M" -nographic \
    -kernel "${IMAGE}" -append "duetos.panic_test" < /dev/null > "${PANIC_LOG}" 2>&1
panic_rc=$?
set -e
panic_missing=0
for needle in "${PANIC_NEEDLES[@]}"; do
    if grep -qF -- "${needle}" "${PANIC_LOG}"; then
        echo "  ok      ${needle}"
    else
        echo "  MISSING ${needle}"
        panic_missing=$((panic_missing + 1))
    fi
done
panic_pass_lines="$(grep -cF -- "DUETOS-AARCH64-SMOKE: PASS" "${PANIC_LOG}" || true)"
echo "qemu-aarch64-smoke: panic run qemu exit code ${panic_rc}; markers missing=${panic_missing}/${#PANIC_NEEDLES[@]} smoke-PASS-lines=${panic_pass_lines}"
if [ "${panic_missing}" -ne 0 ] || [ "${panic_pass_lines}" -ne 0 ] || [ "${panic_rc}" -ne 0 ]; then
    echo "qemu-aarch64-smoke: FAIL (panic run; last 20 serial lines follow)" >&2
    tail -n 20 "${PANIC_LOG}" >&2
    exit 1
fi
echo "qemu-aarch64-smoke: PASS"
exit 0
