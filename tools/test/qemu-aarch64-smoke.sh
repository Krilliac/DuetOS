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
# Verdict lines (one per boot, then an overall one):
#   qemu-aarch64-smoke: main run PASS|FAIL: <reasons>
#   qemu-aarch64-smoke: panic run PASS|FAIL: <reasons>
#   qemu-aarch64-smoke: PASS (main run + panic run, ...)   <- only on success
#
# Exit code:
#   0  both boots passed: every marker observed, no panic / FAIL line in the
#      main run; every panic-path marker and no success line in the panic run
#   1  build failed, QEMU failed or timed out, a marker is missing, or a
#      panic / FAIL line was logged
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
# virtio-net SPI is routed to CPU (SMP - 2) when SMP > 2, else CPU 0.
NET_IRQ_CPU=$((SMP > 2 ? SMP - 2 : 0))
NET_IRQ_MASK="$(printf '0x%016x' $((1 << NET_IRQ_CPU)))"
# The virtio-pci rng queue interrupt is routed to CPU 1 (CPU 0 if alone).
PCI_IRQ_CPU=$((SMP > 1 ? 1 : 0))
PCI_IRQ_MASK="$(printf '0x%016x' $((1 << PCI_IRQ_CPU)))"
# QEMU `virt` omits `enable-method = "psci"` from /cpus/cpu@0 at -smp 1, so
# smp.cpp stays uniprocessor and logs that line instead of "[smp] N CPUs online".
if [ "${SMP}" -eq 1 ]; then
    SMP_ONLINE_LINE="[smp] no PSCI enable-method for every CPU; staying uniprocessor"
else
    SMP_ONLINE_LINE="[smp] ${SMP} CPUs online"
fi
# QEMU virt has a GICv2m MSI frame with GICv2 and an ITS with GICv3, so the
# rng interrupt is MSI-X either way: an SPI through GICv2m, or an LPI the
# kernel maps through the ITS (MAPD/MAPTI/INV/SYNC) on GICv3. The rng
# function sits at 00:01.0, so its requester ID / DeviceID is 8.
# GICv3: IRQ masking through ICC_PMR_EL1 and a real pseudo-NMI; GICv2: DAIF.
NMI_EXPECTED=$((SMP > 1 ? 2 : 1))
NMI_CPU=$((SMP > 1 ? 1 : 0))
case "${MACHINE}" in
*gic-version=3*) NMI_LINE="[nmi] pseudo-NMI PASS: SGI 3 at priority 0x0000000000000020 handled ${NMI_EXPECTED}/${NMI_EXPECTED} time(s) on CPU ${NMI_CPU} inside an IrqSpinLock section (ICC_PMR_EL1=0x0000000000000080, PSTATE.I clear; handler saw PMR=0x0000000000000080); timer ticks during the 30 ms hold: 0, after it: " ;;
*) NMI_LINE="[nmi] GICv2: no priority masking; IRQs are masked with PSTATE.I (DAIF fallback), the NMI-class SGIs 2/3 run at the normal priority" ;;
esac
case "${MACHINE}" in
*gic-version=3*) PCI_IRQ_PATH="via MSI-X vector 0 (table of 2) -> GICv3 ITS DeviceID 8 EventID 0 -> LPI 8192 (MAPD+MAPTI+INV+SYNC, collection ${PCI_IRQ_CPU})" ;;
*) PCI_IRQ_PATH="via MSI-X vector 0 (table of 2) -> GICv2m SPI 80 (edge, frame of 64 SPIs)" ;;
esac
VM_MEM_MB=512
# Headroom on top of the guest RAM for QEMU itself (TCG translation cache,
# device models). One small VM only.
HEADROOM_MB=$((VM_MEM_MB + 512))

LOG_DIR="${BUILD_DIR}/smoke"
LOG="${LOG_DIR}/qemu-aarch64-serial.log"

# Markers (diagnostic boot order matching kernel/arch/aarch64/hw/main.cpp;
# each grep below searches the full serial log).
NEEDLES=(
    "DuetOS aarch64 kernel - QEMU virt bring-up tier"
    "[boot] entered at EL"
    "[aarch64-core-selftest] PASS"
    "[aarch64-platform-selftest] PASS"
    "[neutral] arch-neutral crypto/util on aarch64: SHA-256(abc) and CRC-32 check value OK"
    "[dtb] memory size: "
    "[mmu] final 4K-granule tables live"
    "[pmm] selftest: sparse layout 3 ranges -> 2 regions"
    "[pmm] selftest PASS: live frees of kernel/DTB/bitmap frames -> reserved"
    "[pmm] handed out pages: "
    "[dma] dcache line="
    "[trap] tpidrro_el0 clear after EL1 sync PASS"
    "[trap] vector table self-check PASS"
    "[mmu] direct-map alias of kernel text/rodata is RO+XN"
    "[spinlock] selftest PASS: 0 ticks during a 30 ms IRQ-masked hold"
    "[heap] selftest PASS: 512 allocs over 8 size classes"
    "[timer] timer ticks: "
    "${SMP_ONLINE_LINE}"
    "[sched] "
    " preemptions, "
    " switches on ${SMP} CPU(s)"
    "wakeups; Wake() ended a 1000-tick sleep in "
    "a pending wake cut a 1000-tick sleep to "
    "a stale wake left a 20-tick deadline sleep at "
    "[kstack] selftest PASS: guard page below thread 'overflow'"
    "[smp] spinlock contention PASS: ${SMP} CPUs"
    "[sched] balance PASS: 8 CPU-bound threads created on CPU 0 ran on "
    "[heap] per-class locks PASS: ${SMP} CPUs x "
    "[el0] user program printed \"hello from EL0 via SVC write\" and exited 0"
    ") killed on DATA_ABORT_LOWER reading FAR=0xffffff8000000000; kernel survived"
    "[el0] address spaces torn down"
    "[fpsimd] lazy FP PASS: 2 EL0 processes on CPU "
    "[el0] ELF /init ran: \"init: argc=2 argv[1]=hello motd=51B mmap=8K brk=+8292 sleep="
    "ms wx=denied fails=0\" exit_group(0)"
    "[el0] ASID rollover PASS: generation 1 -> 2 after "
    "] proctest threads: 5 EL0 threads, shared atomic counter "
    " = sum of per-thread counts, getcpu mask 0x"
    ", thread_join codes 100-103 ok"
    "] child: exec'd /bin/child argv[1]=3 argv[2]=via-exec pid="
    ", wrote X1; through the inherited fd"
    "] proctest fork/exec/wait: exec'd child status 42, exit_group child status 7 (its spinning thread stopped), killed child status 9, wait4 without children -ECHILD, fork copy isolated"
    "] proctest fds: /tmp/log = \"P1;P2;C1;X1;P3;\" (dup, fork and execve share one offset) fails=0"
    "[el0] multithreaded PASS: /bin/proctest pid "
    " ran 5 EL0 threads (4 via thread_create, each with its own kernel stack + trap frame) on "
    " online), "
    "[el0] fork/exec/wait PASS: 3 fork(s) (eager page-table copy), 1 execve of an embedded ELF, 4 process(es) reaped (3 by wait4)"
    "[el0] process teardown PASS: frames "
    "] proctest exec-race: 24/24 forked children execve'd /bin/child while 2 sibling threads exited, status 43"
    "[el0] exec vs exiting sibling PASS: 24 execve(s) right after 48 sibling thread exit(s), 0 exit(s) published with the old root still in TTBR0; execve waited for "
    ", frames/kernel stacks/open files back to baseline"
    "${NMI_LINE}"
)
case "${MACHINE}" in
*gic-version=3*)
    NEEDLES+=(
        "[its] GICv3 ITS up: device table "
        " redistributor(s) (8 KiB config table, 64 KiB-aligned pending tables); MAPC+SYNC collections 0-$((SMP - 1)) -> CPUs by "
    )
    ;;
esac
NEEDLES+=(
    "[virtio] slot "
    ") routed to CPU $((SMP - 1)) via GICD_"
    "[virtio-blk] sector 0 read OK: \"DUETOS-AARCH64-VIRTIO-BLK-SECTOR0\" sig=0x00000000000055aa"
    "(taken on CPU mask ${IRQ_CPU_MASK})"
    "[virtio-blk] IRQ-driven multi-sector PASS: wrote LBA 8-15 (4096 B, status 0), read back identical"
    "[virtio-blk] queue depth 8 PASS: 8 x 4 KiB writes (LBA 16-79) in flight together on one notify, then 8 reads in flight; data identical"
    "[virtio-net] MAC ${NET_MAC}"
    "[virtio-net] ARP reply: 10.0.2.2 is-at 52:55:0a:00:02:02"
    "[virtio-net] DHCP ACK: leased 10.0.2.15 from server 10.0.2.2 (mask 255.255.255.0, router 10.0.2.2, dns 10.0.2.3"
    "IPv4 header checksum verified, UDP checksum verified"
    "[virtio-net] ICMP echo reply from 10.0.2.2: 32-byte payload intact"
    "[virtio-net] IRQ-driven traffic PASS: "
    "IRQs on CPU mask ${NET_IRQ_MASK}, 0 timeouts"
    "[pci] 00:00.0 1b36:0008 class "
    " virtio-pci rng (1af4:1044): caps common@BAR"
    "[virtio-pci] rng virtqueue PASS: 2 x 64-byte entropy requests completed by interrupt ${PCI_IRQ_PATH}, routed to CPU ${PCI_IRQ_CPU}; 2 IRQs on CPU mask ${PCI_IRQ_MASK}, buffers differ"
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
# The kernel wrote through virtio-blk: the host file must hold the data.
# LBA 8-15: the multi-sector pattern (hw/virtio.cpp ProbeBlk); LBA 16-79:
# the queue-depth batch (QdPattern: byte i of LBA n = n*131 + i*13 + 0x5A),
# first and last sector of the batch.
disk_checks=0
check_disk() { # <lba> <want: first 4 bytes, hex> <what>
    local got
    got="$(od -An -tx1 -j $(($1 * 512)) -N 4 "${DISK}" | tr -d ' \n')"
    disk_checks=$((disk_checks + 1))
    if [ "${got}" = "$2" ]; then
        echo "  ok      $3 reached the disk image (LBA $1 = ${got})"
    else
        echo "  MISSING $3 in the disk image (LBA $1 = ${got}, want $2)"
        missing=$((missing + 1))
    fi
}
check_disk 8 f8ff060d "virtio-blk write"
check_disk 16 8a97a4b1 "virtio-blk queue-depth write (first request)"
check_disk 79 c7d4e1ee "virtio-blk queue-depth write (last request)"
panics="$(grep -cF -- "[panic]" "${LOG}" || true)"
# Every kernel self-test prints "... FAIL ..." (upper case) on failure; no
# passing line contains that word, so any occurrence fails the run.
fail_lines="$(grep -cF -- "FAIL" "${LOG}" || true)"
ticks_lines="$(grep -cF -- "[timer] timer ticks: " "${LOG}" || true)"
main_total=$((${#NEEDLES[@]} + disk_checks))
main_why=""
[ "${missing}" -eq 0 ] || main_why="${main_why} ${missing} marker(s) missing;"
[ "${panics}" -eq 0 ] || main_why="${main_why} ${panics} [panic] line(s);"
[ "${fail_lines}" -eq 0 ] || main_why="${main_why} ${fail_lines} FAIL line(s);"
[ "${ticks_lines}" -ne 0 ] || main_why="${main_why} no timer tick lines;"
[ "${qemu_rc}" -eq 0 ] || main_why="${main_why} qemu exit code ${qemu_rc} (124 = timeout, kernel never powered off);"
if [ -n "${main_why}" ]; then
    echo "qemu-aarch64-smoke: main run FAIL:${main_why} ($((main_total - missing))/${main_total} markers present)" >&2
    if [ "${missing}" -ne 0 ] || [ "${fail_lines}" -ne 0 ]; then
        set +e
        first_fail="$(grep -m 1 -F -- "FAIL" "${LOG}")"
        grep_rc=$?
        set -e
        if [ "${grep_rc}" -eq 0 ] && [ -n "${first_fail}" ]; then
            echo "qemu-aarch64-smoke: first FAIL line: ${first_fail}" >&2
        elif [ "${grep_rc}" -gt 1 ]; then
            echo "qemu-aarch64-smoke: warning: grep failed while scanning ${LOG} (rc=${grep_rc})" >&2
        fi
    fi
    echo "qemu-aarch64-smoke: last 40 serial lines follow" >&2
    tail -n 40 "${LOG}" >&2
    exit 1
fi
echo "qemu-aarch64-smoke: main run PASS: ${main_total}/${main_total} markers present, 0 [panic] lines, 0 FAIL lines, ${ticks_lines} tick lines, qemu exit code 0"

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
# The panic run must NOT reach the end-of-boot verdict: the success line
# appearing here would mean the panic was not taken.
panic_pass_lines="$(grep -cF -- "DUETOS-AARCH64-SMOKE: PASS" "${PANIC_LOG}" || true)"
panic_fail_lines="$(grep -cF -- "FAIL" "${PANIC_LOG}" || true)"
panic_total=${#PANIC_NEEDLES[@]}
panic_why=""
[ "${panic_missing}" -eq 0 ] || panic_why="${panic_why} ${panic_missing} panic-path marker(s) missing;"
[ "${panic_pass_lines}" -eq 0 ] || panic_why="${panic_why} the success line DUETOS-AARCH64-SMOKE: PASS was printed (the panic did not stop the boot);"
[ "${panic_fail_lines}" -eq 0 ] || panic_why="${panic_why} ${panic_fail_lines} FAIL line(s);"
[ "${panic_rc}" -eq 0 ] || panic_why="${panic_why} qemu exit code ${panic_rc} (124 = timeout, the panic path did not power off);"
if [ -n "${panic_why}" ]; then
    echo "qemu-aarch64-smoke: panic run FAIL:${panic_why} ($((panic_total - panic_missing))/${panic_total} panic-path markers present)" >&2
    echo "qemu-aarch64-smoke: last 20 serial lines follow" >&2
    tail -n 20 "${PANIC_LOG}" >&2
    exit 1
fi
echo "qemu-aarch64-smoke: panic run PASS: ${panic_total}/${panic_total} panic-path markers present, success line absent as required, qemu exit code 0"
echo "qemu-aarch64-smoke: PASS (main run + panic run, machine=${MACHINE} preset=${PRESET})"
exit 0
