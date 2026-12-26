#!/usr/bin/env bash
# tools/test/profile-boot-smoke.sh
#
# Profile-aware qemu-smoke runner. Boots one DuetOS smoke profile,
# captures its serial output, asserts the per-profile signature
# list, and reports pass / regression / flake / skip via the same
# exit-code contract as ctest-boot-smoke.sh:
#
#   0 — full pass, every expected signature found, none forbidden.
#   1 — real regression: one or more expected signatures missing,
#       or a forbidden signature (PANIC / DUETOS CRASH / triple
#       fault / retired-import resolution failure) appeared. Crashes are NEVER
#       retried — a kernel that crashed once on a clean boot path
#       has a real bug, even if the next attempt happens to land
#       all the signatures.
#   2 — environment skip: QEMU not installed.
#
# Kernel profiles mirror kernel/test/smoke_profile.h (the kernel is the
# source of truth). `hw-passthrough` is the one host-only alias: it
# boots kernel profile `bringup` with DUETOS_VFIO devices passed through:
#
#   bringup     — kernel boots through bringup-complete, sentinel,
#                 exit. Smallest profile; verifies driver init and
#                 self-tests.
#   ring3       — spawn ring3-smoke-A/B/sandbox; "Hello from ring 3!"
#                 and SYS_WRITE-cap-deny lines.
#   pe-hello    — spawn ring3-hello-pe (freestanding PE).
#   pe-winapi   — spawn ring3-hello-winapi (comprehensive Win32 PE).
#                 Carries the [vcruntime140] / [strings] / [heap] /
#                 [advapi] / [perf-counter] / [calc] / [files] /
#                 [clock] / [block] signatures.
#   pe-threads  — spawn thread_stress + thread2_smoke + thread3_smoke +
#                 syscall_stress; verify real-DLL thread imports, TID-native
#                 context isolation, and exit-code contracts.
#   pe-winkill  — spawn ring3-winkill (real-world MSVC PE).
#                 "pe spawn name=ring3-winkill" + "Windows Kill ".
#   linux       — spawn the seven Linux ABI smokes.
#   browser     — spawn the WinInet and raw-WinSock browser PEs.
#   cancellation-smp — race five cancellation/lifetime boundaries.
#   domain-fault - fault inside the extable-bound selftest.inject region
#                 and require the heartbeat to dump + restart the domain
#                 (kernel built with -DDUETOS_INJECT_DOMAIN_FAULT=ON; point
#                 run.sh at that build with DUETOS_BUILD_DIR).
#   hw-passthrough — Route A (QEMU + VFIO): host-only alias over kernel
#                 profile `bringup` with DUETOS_VFIO devices passed through;
#                 asserts each device's PCI enumeration line (+ DUETOS_HW_EXPECT)
#                 and writes smoke-hw-passthrough.devices. SKIPs (2) without
#                 a configured, preflight-clean device. Host setup:
#                 wiki/tooling/Hardware-Passthrough.md.
#
# Usage: profile-boot-smoke.sh <profile> <cmake-binary-dir>

set -eo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <profile> <cmake-binary-dir>" >&2
    echo "   profile = bringup | ring3 | pe-hello | pe-winapi | pe-threads | pe-winkill | linux | browser | cancellation-smp | domain-fault | hw-passthrough" >&2
    exit 2
fi

PROFILE="$1"
BIN_DIR="$2"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN_SCRIPT="${REPO_ROOT}/tools/qemu/run.sh"
VERDICT_SCRIPT="${REPO_ROOT}/tools/test/verify-boot-verdict.py"

# The machine verdict compares the guest's exact SMP sentinel with a caller-
# supplied contract.  Keep the default aligned with run.sh, but make 2-vCPU
# and 4-vCPU CI legs explicit through DUETOS_EXPECTED_CPUS.  Do not infer the
# expected value from guest output: that would let an AP fallback authorize
# itself.
EXPECTED_CPUS="${DUETOS_EXPECTED_CPUS:-4}"
if ! [[ "${EXPECTED_CPUS}" =~ ^([1-9]|[12][0-9]|3[0-2])$ ]]; then
    echo "FAIL: invalid DUETOS_EXPECTED_CPUS='${EXPECTED_CPUS}' (expected 1..32)" >&2
    exit 1
fi

if [[ -n "${DUETOS_SMP:-}" ]]; then
    QEMU_SMP="${DUETOS_SMP}"
elif [[ "${EXPECTED_CPUS}" == "4" ]]; then
    QEMU_SMP="4,sockets=1,cores=2,threads=2"
else
    QEMU_SMP="${EXPECTED_CPUS},sockets=1,cores=${EXPECTED_CPUS},threads=1"
fi

if [[ ! -x "${RUN_SCRIPT}" ]]; then
    echo "SKIP: ${RUN_SCRIPT} not found"
    exit 2
fi

# hw-passthrough (Route A, wiki/tooling/Hardware-Passthrough.md): the kernel
# runs its `bringup` profile under QEMU with the host PCI device(s) named in
# DUETOS_VFIO passed through via vfio-pci (run.sh reads the same variable).
# There is no kernel-side hw-passthrough profile: boot health is the gate, and
# the host side asserts each passed-through device's PCI enumeration line.
KERNEL_PROFILE="${PROFILE}"
HW_PASSTHROUGH_BDFS=()
HW_PASSTHROUGH_VIDS=()
HW_PASSTHROUGH_DIDS=()
HW_PASSTHROUGH_CLASSES=()
HW_PASSTHROUGH_EXPECT=()
# vendor:device IDs the emulated q35 topology in tools/qemu/run.sh always
# exposes (q35 built-ins + every PCI -device model in QEMU_ARGS). A passthrough
# device with one of these IDs would satisfy its marker even if passthrough
# failed. tools/test/test-qemu-run-vfio-contract.py keeps this in sync with run.sh.
HW_PASSTHROUGH_EMULATED_IDS=" 8086:29c0 8086:2918 8086:2922 8086:2930 1234:1111 1b36:0010 1b36:000d 8086:10d3 1af4:1044 1af4:1045 1af4:1042 8086:2668 "
if [[ "${PROFILE}" == "hw-passthrough" ]]; then
    KERNEL_PROFILE="bringup"
    # shellcheck source=../qemu/vfio-args.sh
    source "${REPO_ROOT}/tools/qemu/vfio-args.sh"
    if ! duetos_vfio_collect; then
        echo "FAIL: malformed DUETOS_VFIO='${DUETOS_VFIO:-}'" >&2
        exit 1
    fi
    if [[ ${#DUETOS_VFIO_BDFS[@]} -eq 0 ]]; then
        echo "SKIP: hw-passthrough requires DUETOS_VFIO=<BDF>[,<BDF>...] (a spare host device bound to vfio-pci)" >&2
        exit 2
    fi
    vfio_root="${DUETOS_VFIO_HOST_ROOT:-}"
    vfio_root="${vfio_root%/}"
    vfio_sysfs="${vfio_root}/sys"
    for vfio_bdf in "${DUETOS_VFIO_BDFS[@]}"; do
        # A misconfigured host is an environment skip, not a kernel regression.
        if ! vfio_reason="$(duetos_vfio_preflight "${vfio_bdf}")"; then
            echo "SKIP: ${vfio_bdf}: ${vfio_reason}" >&2
            exit 2
        fi
        if [[ ! -r "${vfio_sysfs}/bus/pci/devices/${vfio_bdf}/vendor" || \
              ! -r "${vfio_sysfs}/bus/pci/devices/${vfio_bdf}/device" ]]; then
            echo "FAIL: ${vfio_bdf}: missing sysfs vendor/device file" >&2
            exit 1
        fi
        vfio_vid="$(< "${vfio_sysfs}/bus/pci/devices/${vfio_bdf}/vendor")"
        vfio_did="$(< "${vfio_sysfs}/bus/pci/devices/${vfio_bdf}/device")"
        vfio_cls="$(< "${vfio_sysfs}/bus/pci/devices/${vfio_bdf}/class")"
        vfio_vid="${vfio_vid//[[:space:]]/}"
        vfio_did="${vfio_did//[[:space:]]/}"
        vfio_cls="${vfio_cls//[[:space:]]/}"
        vfio_vid="${vfio_vid#0x}"
        vfio_vid="${vfio_vid#0X}"
        vfio_did="${vfio_did#0x}"
        vfio_did="${vfio_did#0X}"
        vfio_vid="${vfio_vid,,}"
        vfio_did="${vfio_did,,}"
        if [[ ! "${vfio_vid}" =~ ^[0-9a-f]{4}$ || ! "${vfio_did}" =~ ^[0-9a-f]{4}$ ]]; then
            echo "FAIL: ${vfio_bdf}: unexpected sysfs vendor='${vfio_vid}' device='${vfio_did}'" >&2
            exit 1
        fi
        vfio_id="${vfio_vid}:${vfio_did}"
        if [[ "${HW_PASSTHROUGH_EMULATED_IDS}" == *" ${vfio_id} "* ]]; then
            echo "FAIL: ${vfio_bdf} (${vfio_id}) has the same vendor:device as an emulated QEMU model; the guest-enumeration marker cannot prove passthrough. Use a different card." >&2
            exit 1
        fi
        HW_PASSTHROUGH_BDFS+=("${vfio_bdf}")
        HW_PASSTHROUGH_VIDS+=("${vfio_vid}")
        HW_PASSTHROUGH_DIDS+=("${vfio_did}")
        HW_PASSTHROUGH_CLASSES+=("${vfio_cls,,}")
        echo "smoke: hw-passthrough device ${vfio_bdf} -> ${vfio_id} (${vfio_cls,,})"
    done
    # Operator-supplied real-device markers, e.g. a driver's ready line.
    if [[ -n "${DUETOS_HW_EXPECT:-}" ]]; then
        IFS=';' read -r -a hw_expect_extra <<< "${DUETOS_HW_EXPECT}"
        for hw_marker in "${hw_expect_extra[@]}"; do
            if [[ -n "${hw_marker}" ]]; then
                HW_PASSTHROUGH_EXPECT+=("${hw_marker}")
            fi
        done
    fi
fi
if ! command -v qemu-system-x86_64 > /dev/null 2>&1; then
    echo "SKIP: qemu-system-x86_64 not installed" >&2
    exit 2
fi
if [[ ! -f "${VERDICT_SCRIPT}" ]]; then
    echo "FAIL: strict boot-verdict verifier missing: ${VERDICT_SCRIPT}" >&2
    exit 1
fi
PYTHON_BIN=""
for candidate in python3 python; do
    if command -v "${candidate}" > /dev/null 2>&1 && "${candidate}" -c 'import sys' > /dev/null 2>&1; then
        PYTHON_BIN="$(command -v "${candidate}")"
        break
    fi
done
if [[ -z "${PYTHON_BIN}" ]]; then
    echo "SKIP: python3/python not installed (required by strict boot-verdict verifier)" >&2
    exit 2
fi

SERIAL_LOG="${BIN_DIR}/smoke-${PROFILE}.log"
rm -f "${SERIAL_LOG}"

# Concurrent smoke runs must not share run.sh's default COM2 gdb port
# (1234): run.sh's probe-then-bind has a long window (ISO regeneration)
# in which two runs both see 1234 free. Unless the caller pinned
# DUETOS_GDB_PORT, pre-pick a free ephemeral port and pass it as
# DUETOS_GDB_PORT_HINT, a preference rather than a pin: if something takes
# it during the ISO build, run.sh falls back to another free port instead
# of exiting 2 as it would for a pinned port (DP-24).
# DUETOS_GDB_TRANSPORT != tcp needs no port.
if [[ -z "${DUETOS_GDB_PORT:-}" && "${DUETOS_GDB_TRANSPORT:-tcp}" == "tcp" ]]; then
    SMOKE_GDB_PORT="$(bash "${REPO_ROOT}/tools/test/gdb-port-pick.sh" "${DUETOS_GDB_BIND:-127.0.0.1}" 2> /dev/null || true)"
    if [[ -n "${SMOKE_GDB_PORT}" ]]; then
        export DUETOS_GDB_PORT_HINT="${SMOKE_GDB_PORT}"
    fi
fi

# Boot via run.sh with the smoke-profile env var. The script
# regenerates a per-profile ISO with `smoke=<profile>` baked into
# the grub cmdline + adds the isa-debug-exit device. QEMU exits
# cleanly when the kernel reaches the [smoke] complete sentinel
# and writes 0x10 to port 0xf4 (exit status 0x21 = 33). The
# boot-observability slice also exits with hierarchical codes on
# hang / phase-init-fail / panic. On a true hang (no isa-debug-exit
# write at all), run.sh's `timeout --preserve-status` wrapper
# SIGTERMs QEMU. Capture the exit code instead of discarding it.
# domain-fault only: boot the image in BIN_DIR. run.sh otherwise picks
# build/${DUETOS_PRESET:-x86_64-debug}, so the flagged build in its own dir
# would silently boot the unflagged default image. Other profiles keep
# run.sh's own default (diff-boot-smoke passes a scratch BIN_DIR that holds
# only iso/ELF links and must not become run.sh's staging dir). An explicit
# DUETOS_BUILD_DIR from the caller always wins.
if [[ "${PROFILE}" == "domain-fault" && -z "${DUETOS_BUILD_DIR:-}" ]]; then
    DUETOS_BUILD_DIR="$(cd "${BIN_DIR}" && pwd)"
    export DUETOS_BUILD_DIR
fi
QEMU_RC=0
DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-480}" \
DUETOS_SMP="${QEMU_SMP}" \
DUETOS_SMOKE_PROFILE="${KERNEL_PROFILE}" \
    "${RUN_SCRIPT}" > "${SERIAL_LOG}" 2>&1 || QEMU_RC=$?

# Decode the run.sh exit status against the kernel's hierarchical
# scheme (kernel/diag/boot_observe.h). QEMU exits (b<<1)|1 for an
# isa-debug-exit byte b; so b = (rc-1)>>1. Top nibble = class, low
# nibble = core::Phase ordinal. Only the four kernel-emitted classes
# are structured — anything else (e.g. SIGTERM-on-timeout → 143) is
# left to the serial-log evidence below, never force-decoded.
PHASE_NAMES=(earlycon physmem paging heap idt apic time percpubsp sched smp drivers vfs userland)
EXIT_CLASS=""   # pass | hung | phase-init-fail | panic | "" (unstructured)
EXIT_PHASE=""
if (( QEMU_RC >= 1 && QEMU_RC <= 255 && QEMU_RC % 2 == 1 )); then
    b=$(((QEMU_RC - 1) / 2))
    cls=$((b & 0xF0))
    ord=$((b & 0x0F))
    if (( ord >= 0 && ord < ${#PHASE_NAMES[@]} )); then
        EXIT_PHASE="${PHASE_NAMES[$ord]}"
    fi
    case "${cls}" in
        16)  # 0x10 is the phase-independent pass byte.
             if [[ "${b}" == "16" ]]; then
                 EXIT_CLASS="pass"
                 EXIT_PHASE=""
             fi
             ;;
        32)  EXIT_CLASS="hung" ;;                            # 0x20
        64)  EXIT_CLASS="phase-init-fail" ;;                 # 0x40
        112) EXIT_CLASS="panic" ;;                           # 0x70
    esac
fi
EXIT_RECORD="smoke: qemu_rc=${QEMU_RC} exit_class=${EXIT_CLASS:-<unstructured>} exit_phase=${EXIT_PHASE:-n/a}"
# Append the host-produced record only after run.sh has fully closed the guest
# serial capture.  This ordering is part of the strict verifier contract.  A
# truncated final guest line remains concatenated with this record and fails
# closed as malformed rather than being silently repaired here.
printf '%s\n' "${EXIT_RECORD}" >> "${SERIAL_LOG}"
printf '%s\n' "${EXIT_RECORD}"

# Lock-order gate. Lockdep only WARNs in-kernel (advisory); without this a
# new inversion / kind-cross / class-id collision boots green. Runs for
# every profile and is never retried (like a crash). When a build emits
# +selftests and reached bringup-complete, the deliberate self-test pair
# must also be present: proof the detector ran.
LOCKDEP_GATE_ARGS=()
# On, off or unknown, from the flavor banner. Unknown is never read as off: the
# run fails below, and until then every requirement that self-tests bring stays
# on.
# shellcheck source=tools/test/boot-flavor.sh
source "${REPO_ROOT}/tools/test/boot-flavor.sh"
read_boot_flavor "${SERIAL_LOG}"
if [[ "${SELFTESTS}" == on ]] && grep -aqF 'boot : metrics bringup-complete' "${SERIAL_LOG}"; then
    LOCKDEP_GATE_ARGS=(--require "selftest-A selftest-B")
fi
if ! bash "${REPO_ROOT}/tools/test/lockdep-pairs.sh" --check "${SERIAL_LOG}" ${LOCKDEP_GATE_ARGS[@]+"${LOCKDEP_GATE_ARGS[@]}"}; then
    echo "FAIL: lockdep gate (non-allowlisted inversion / kind-cross / class collision) profile=${PROFILE} log=${SERIAL_LOG}" >&2
    exit 1
fi

# ----------------------------------------------------------------------
# Per-profile signature lists. The kernel-built ring3 trio prints
# "Hello from ring 3!" and a SYS_WRITE-deny line; the freestanding
# PE prints "[hello-pe] ..."; the comprehensive PE prints the heap /
# string / clock / etc. battery; the real-world PE prints "Windows
# Kill " from std::cout; the Linux smokes print [linux-smoke] /
# [linux-elf] / etc. Each list captures EXACTLY what the kernel
# emits on a clean run for that profile.
# ----------------------------------------------------------------------

# Common signatures for every profile — bringup-complete + the
# [smoke] complete sentinel + a couple of always-emitted boot
# self-tests. The forbidden list is also shared.
common_expected=(
    "boot : metrics bringup-complete"
    "package staged and runtime open; activation disabled, compatibility manager retained"
    "[smoke] profile=${KERNEL_PROFILE} complete"
    "[string-selftest] PASS"
    "[hexdump-selftest] PASS"
    "[fs/vfs] self-test OK"
    "[fs/fat32] format-self-test OK (probe + owned + oversized append + stage-first replacement recovery)"
)
forbidden=(
    "PANIC"
    "DUETOS CRASH"
    "triple fault"
    "[health] ESCALATE:"
    "RETIRED import requires exact real DLL export"
    "RETIRED import uses unrecognized API-set provider"
    "UNRESOLVED kernel-provider ordinal import"
    "FAIL retired kernel32 export unavailable"
    "CurrentCpu LAPIC-resolved a non-kernel GSBASE"
    "[klog-persist] pending queue full"
    "[klog-persist] pending queue contention"
    "lockdep : class id collision"
    # Any kernel selftest failure, from any subsystem. The kernel has
    # ~370 "[<tag>] FAIL" sites across 105 selftests and none of them
    # could fail a boot before this entry: expected[] names only a
    # handful of PASS lines, so every other selftest could fail
    # silently. Fixed-string match is safe because nothing in kernel/
    # or userland/ emits "] FAILED" / "] FAILURE" to collide with.
    "] FAIL"
    "self-test FAILED"
    "[synfs] creat FAIL"
    "[synfs] flock FAIL"
    "VFORK-FAIL"
    "MEMBAR-FAIL"
    # The mass-overwrite guard ended a program (RecordFsChange). Nothing in
    # a boot destroys files at that rate, so a trip is a false alarm.
    "[fsguard] pid="
)

# `scenario` = the per-profile scenario output (NOT covered by the
# structured [boot-report], which reports boot health only). `expected`
# = common + scenario, used unchanged by the legacy fallback path when
# a kernel predates the [boot-report] block.
case "${PROFILE}" in
    bringup)
        # Nothing user-facing past bringup; boot health IS the test.
        scenario=()
        ;;
    ring3)
        scenario=(
            "DuetOS v0 (ramfs-seeded)"
            "Hello from ring 3!"
            'queued task name="ring3-smoke-A"'
            'queued task name="ring3-smoke-B"'
            'queued task name="ring3-smoke-sandbox"'
            "[pe32] Module names PASS"
            "[pe32] Registry create/set/query/delete PASS"
            "[pe32] Environment set/get/strings/delete PASS"
            "[pe32] COM class registry PASS"
            "[pe32] WoW64 parity PASS"
            "[pe32_seh] imports-capture PASS"
            "[pe32_seh] raw-raise-continue PASS"
            "[pe32_seh] rtl-unwind PASS"
            "[pe32_seh] seh3-scope-unwind PASS"
            "[pe32_seh] seh4-cookies PASS"
            "[pe32_seh] hw-pf-de PASS"
            "[pe32_seh] RESULT PASS"
            "[ring3-pe32-seh] PASS"
            # C++ exceptions in a 32-bit program. Failure lines read
            # "<case>: FAIL", so the PASS lines are named.
            "[pe32_cxxeh] int-catch: PASS"
            "[pe32_cxxeh] same-function: PASS"
            "[pe32_cxxeh] class-ref-catch: PASS"
            "[pe32_cxxeh] catch-all: PASS"
            "[pe32_cxxeh] base-class: PASS"
            "[pe32_cxxeh] virtual-base: PASS"
            "[pe32_cxxeh] pointer-catch: PASS"
            "[pe32_cxxeh] destructor-order: PASS"
            "[pe32_cxxeh] rethrow: PASS"
            "[pe32_cxxeh] throw-from-catch: PASS"
            "[pe32_cxxeh] rethrow-inside-catch: PASS"
            "[pe32_cxxeh] deep-unwind: PASS"
            "[pe32_cxxeh] registers: PASS"
            "[pe32_cxxeh] aligned-frame: PASS"
            "[pe32_cxxeh] queries: PASS"
            "[pe32_cxxeh] order omnab+BANMh5kK67H-8O"
            "[pe32_cxxeh] RESULT PASS"
            "[ring3-pe32-cxxeh] PASS"
            "[ring3-answers-smoke] PASS"
            # PAGE_GUARD / PAGE_NOACCESS (T5-01, L09 C5). guard_smoke's
            # failure lines read "<case>: FAIL", which the forbidden
            # "] FAIL" pattern does not match, so the PASS lines are named.
            "[mm/as] no-access leaf self-test OK"
            # Direct2D targets and mapped pages share one frame budget.
            "[mm/as] kernel page charge self-test OK"
            "[guard_smoke] guard-exception-delivered: PASS"
            "[guard_smoke] guard-one-shot: PASS"
            "[guard_smoke] read-guard-delivered: PASS"
            "[guard_smoke] read-guard-one-shot: PASS"
            "[guard_smoke] noaccess-read-av: PASS"
            "[guard_smoke] noaccess-query-committed: PASS"
            "[guard_smoke] recommit-noaccess-av: PASS"
            "[guard_smoke] recommit-guard-read: PASS"
            "[guard_smoke] recommit-guard-one-shot: PASS"
            "[guard_smoke] RESULT PASS"
            # Win32 DPI awareness shared by user32 and shcore (L09 C6).
            "[dpi_smoke] unaware-at-start: PASS"
            "[dpi_smoke] set-shared-across-dlls: PASS"
            "[dpi_smoke] set-once: PASS"
            "[ring3-dpi-smoke] PASS"
            # A thread ends with an OpenGL context current and another takes it,
            # in the 64-bit and the 32-bit opengl32.dll.
            "[gl_thread_smoke] ended-thread-loses-it = PASS"
            "[ring3-gl-thread-smoke] PASS"
            "[pe32_gl_thread] ended-thread-loses-it = PASS"
            "[ring3-pe32-gl-thread] PASS"
            # A DLL beside the program, whose own import of a built-in DLL is
            # not answered by a file of that name in the folder.
            "[ring3-sxs] PASS"
            # Run-time loading of DLLs a launch leaves out, from user-launch
            # caps: a plugin's own import, a built-in by name and by API set.
            "[sxs_plugin] plugin reaches oleaut32: PASS"
            "[sxs_plugin] no handle to an unloading DLL: PASS"
            "[sxs_plugin] reloaded plugin reaches oleaut32: PASS"
            "[sxs_plugin] more DLL files in turn than cache slots: PASS"
            "[ring3-sxs-plugin] PASS"
        )
        ;;
    pe-hello)
        scenario=(
            "[hello-pe] Hello from a PE executable!"
            'pe spawn name="ring3-hello-pe"'
            # Exception handling. The forbidden "] FAIL" pattern does
            # NOT cover these — their failure lines read
            # "] RESULT FAIL" / "] <case>: FAIL" — so without naming
            # the PASS lines here the whole EH engine could regress
            # on a green boot.
            "[seh_pe] RESULT PASS"
            "[seh_try] except-null-write: PASS"
            "[seh_try] except-div-zero: PASS"
            "[seh_try] finally-on-unwind: PASS"
            "[seh_try] raise-exception: PASS"
            "[seh_try] RESULT PASS"
            # Same fixture, __C_specific_handler bound through the
            # ucrtbase.dll forwarder (L09 C3).
            "[seh_try_ucrt] except-null-write: PASS"
            "[seh_try_ucrt] RESULT PASS"
            "[cxxeh] int-catch: PASS"
            "[cxxeh] class-ref-catch: PASS"
            "[cxxeh] destructor-unwind: PASS"
            "[cxxeh] catch-all: PASS"
            "[cxxeh] nested-rethrow: PASS"
            "[cxxeh] cross-function-rethrow: PASS"
            "[cxxeh] throw-from-catch: PASS"
            "[cxxeh] rethrow-caught-in-catch: PASS"
            "[cxxeh] exception-object-dtor: PASS"
            "[cxxeh] rethrow-object-dtor-once: PASS"
            "[cxxeh] throw-from-catch-object-order: PASS"
            "[cxxeh] pointer-base-adjust: PASS"
            "[cxxeh] RESULT PASS"
            # PE loader directories 9 (TLS) and 13 (delay-load). Same
            # reasoning as the EH block above, and verified the hard
            # way: with ResolveDelayImports stubbed out, delayload_pe
            # printed RESULT FAIL and BOTH this script and
            # boot-log-analyze.sh still exited 0. Naming the PASS
            # lines is the only thing that turns these fixtures into
            # a gate.
            "[tls_pe] tls-callback-before-entry: PASS"
            "[tls_pe] static-tls-template-copied: PASS"
            "[tls_pe] per-thread-tls-template: PASS"
            "[tls_pe] dll-thread-attach: PASS"
            "[tls_pe] per-thread-tls-independence: PASS"
            "[tls_pe] RESULT PASS"
            "[delayload_pe] delay-iat-bound-outside-image: PASS"
            "[delayload_pe] delay-call-returns-real-values: PASS"
            "[delayload_pe] helper-not-invoked: PASS"
            "[delayload_pe] RESULT PASS"
            # sync_smoke (spawned in the PeHello block of ring3_smoke.cpp). Its
            # failure line "[sync_smoke] RESULT FAIL" does not match the "] FAIL"
            # forbidden pattern, so the PASS line must be named here.
            "[sync_smoke] RESULT PASS"
            # pipe_smoke and proc3_smoke, spawned next to it: the battery skips
            # them under QEMU.
            "[ring3-pipe-smoke] PASS"
            # A 32-bit child that exits with a waveOut stream open (QEMU has a
            # sound device, so the line for a machine without one is no pass).
            "[proc3_smoke] 32-bit exit with sound open = PASS"
            "[ring3-proc3-smoke] PASS"
        )
        ;;
    pe-winapi)
        scenario=(
            'pe spawn name="ring3-hello-winapi"'
            "[hello-winapi] printed via kernel32.WriteFile!"
            "[vcruntime140] memset+memcpy+memmove OK"
            "[strings] strcmp+strlen+strchr OK"
            "[winfmt] MulDiv+wsprintfA OK"
            "[winfmt2] GetDateFormat picture OK"
            "[heap] HeapAlloc + GetProcessHeap OK"
            "[heap] malloc+free+malloc round-trip OK"
            "[heap] calloc zero-fill OK"
            "[advapi] advapi32 + event/wait/time/proc OK"
            "[perf-counter] perf counter + tick count OK"
            "[interlocked] InterlockedInc/Dec/XAdd/Xchg/CmpXchg OK"
            "[tls] real TLS (Alloc/Set/Get/Free) OK"
            "[heap-resize] HeapSize + HeapReAlloc + realloc OK"
            "[reg-fattr] Reg + FileAttributes OK"
            "[fattr-duetfs] READONLY set + readback + clear OK"
            "[setmode-args] SYS_FILE_SET_MODE argument checks OK"
            "[wtimer-apc] PASS"
            "[nt-vm] NtProtectVirtualMemory + NtFreeVirtualMemory OK"
            "[calculator-selftest] PASS"
            "[files] self-test OK"
            "[clock] self-test OK"
            "[block] self-test OK"
            'pe spawn name="ring3-tls-smoke"'
            "[ring3-tls-smoke] PASS"
            'pe spawn name="ring3-iocp-overlapped-smoke"'
            "[ring3-iocp-overlapped-smoke] PASS"
            'pe spawn name="ring3-thunk-alias-smoke"'
            "[thunk_alias_smoke] kernel32.dll pseudo-handle PASS"
            "[thunk_alias_smoke] kernelbase.dll pseudo-handle PASS"
            "[thunk_alias_smoke] api-ms-win-core-processthreads-l1-1-0.dll IDs PASS"
            "[thunk_alias_smoke] api-ms-win-core-errorhandling-l1-1-0.dll thread-local last-error PASS"
            "[thunk_alias_smoke] kernelbase/API-set TLS round-trip PASS"
            "[thunk_alias_smoke] TLS generation/concurrent allocation PASS"
            "[thunk_alias_smoke] kernelbase.dll InterlockedExchangeAdd PASS"
            "[thunk_alias_smoke] api-ms-win-core-interlocked-l1-1-0.dll bitwise atomics PASS"
            "[thunk_alias_smoke] api-ms-win-core-interlocked-l1-1-0.dll increment/decrement PASS"
            "[thunk_alias_smoke] kernelbase.dll exchange/compare-exchange PASS"
            "[thunk_alias_smoke] contended core interlocked operations PASS"
            "[thunk_alias_smoke] api-ms-win-core-profile-l1-1-0.dll QPC/QPF PASS"
            "[thunk_alias_smoke] kernelbase.dll GetTickCount PASS"
            "[thunk_alias_smoke] api-ms-win-core-sysinfo-l1-1-0.dll GetTickCount64 PASS"
            "[ring3-thunk-alias-smoke] PASS"
            # msvcp140.dll runtime (C threads layer, std::_X* throwers caught in the PE,
            # exception_ptr, _Lockit, std::cout). The cout text is the emitted output itself; each
            # number is one atomic serial write (a whole-line match would be split by
            # other tasks' log lines), so a regressed formatter fails here; the forbidden "] FAIL" pattern does not
            # match ": FAIL", hence every PASS line is named.
            'pe spawn name="ring3-msvcp-pe"'
            "[msvcp] mutex-lock: PASS"
            "[msvcp] mutex-threads: PASS"
            "[msvcp] cond-handshake: PASS"
            "[msvcp] at-thread-exit: PASS"
            "[msvcp] cond-timeout: PASS"
            "[msvcp] mtx-timedlock: PASS"
            "[msvcp] thrd-sleep: PASS"
            "[msvcp] lockit: PASS"
            "[msvcp] x-out-of-range: PASS"
            "[msvcp] x-length-error: PASS"
            "[msvcp] x-invalid-arg: PASS"
            "[msvcp] x-runtime-error: PASS"
            "[msvcp] x-overflow-error: PASS"
            "[msvcp] x-bad-alloc: PASS"
            "[msvcp] x-bad-function: PASS"
            "[msvcp] x-catch-all: PASS"
            "[msvcp] x-catch-by-value: PASS"
            "[msvcp] x-unwind-dtor: PASS"
            "[msvcp] x-regex-error: PASS"
            "[msvcp] throw-errors: PASS"
            "[msvcp] system-error-cats: PASS"
            "[msvcp] istream-numbers: PASS"
            "[msvcp] eptr-roundtrip: PASS"
            "[msvcp] eptr-extra: PASS"
            "[msvcp] cout-text: hello from std::cout"
            "[msvcp] cout-text: PASS"
            "-2718281"
            "3141592"
            "3000000013"
            "-5000000017"
            "18446744073709551611"
            "27182.8125"
            "[msvcp] cout-numbers: PASS"
            "[msvcp] RESULT PASS"
            "exit rc   val=0xbeef"
            "via-dll kernel32.dll!GetCurrentProcess"
            "via-dll kernel32.dll!GetCurrentThread"
            "via-dll kernel32.dll!GetCurrentProcessId"
            "via-dll kernel32.dll!GetCurrentThreadId"
            "via-dll kernel32.dll!GetLastError"
            "via-dll kernel32.dll!SetLastError"
            "via-dll kernel32.dll!TlsAlloc"
            "via-dll kernel32.dll!TlsFree"
            "via-dll kernel32.dll!TlsGetValue"
            "via-dll kernel32.dll!TlsSetValue"
            "via-dll kernel32.dll!InterlockedExchangeAdd"
            "via-dll kernel32.dll!InterlockedIncrement"
            "via-dll kernel32.dll!InterlockedDecrement"
            "via-dll kernel32.dll!InterlockedExchange"
            "via-dll kernel32.dll!InterlockedCompareExchange"
            "via-dll kernelbase.dll!InterlockedExchange"
            "via-dll kernelbase.dll!InterlockedCompareExchange"
            "via-dll kernelbase.dll!TlsGetValue"
            "via-dll kernelbase.dll!TlsSetValue"
            "via-dll kernel32.dll!QueryPerformanceCounter"
            "via-dll kernel32.dll!QueryPerformanceFrequency"
            "via-dll kernel32.dll!GetTickCount"
            "via-dll kernel32.dll!GetTickCount64"
            "via-dll kernelbase.dll!GetCurrentThread"
            "via-dll api-ms-win-core-processthreads-l1-1-0.dll!GetCurrentProcessId"
            "via-dll api-ms-win-core-processthreads-l1-1-0.dll!GetCurrentThreadId"
            "via-dll api-ms-win-core-errorhandling-l1-1-0.dll!GetLastError"
            "via-dll api-ms-win-core-errorhandling-l1-1-0.dll!SetLastError"
            "via-retired-provider kernelbase.dll!InterlockedExchangeAdd -> kernel32.dll"
            "via-retired-provider api-ms-win-core-interlocked-l1-1-0.dll!InterlockedAnd -> kernel32.dll"
            "via-retired-provider api-ms-win-core-interlocked-l1-1-0.dll!InterlockedOr -> kernel32.dll"
            "via-retired-provider api-ms-win-core-interlocked-l1-1-0.dll!InterlockedXor -> kernel32.dll"
            "via-retired-provider api-ms-win-core-interlocked-l1-1-0.dll!InterlockedIncrement -> kernel32.dll"
            "via-retired-provider api-ms-win-core-interlocked-l1-1-0.dll!InterlockedDecrement -> kernel32.dll"
            "via-retired-provider api-ms-win-core-processthreads-l1-1-0.dll!TlsAlloc -> kernel32.dll"
            "via-retired-provider api-ms-win-core-processthreads-l1-1-0.dll!TlsFree -> kernel32.dll"
            "via-retired-provider kernelbase.dll!GetTickCount -> kernel32.dll"
            "via-retired-provider api-ms-win-core-profile-l1-1-0.dll!QueryPerformanceCounter -> kernel32.dll"
            "via-retired-provider api-ms-win-core-profile-l1-1-0.dll!QueryPerformanceFrequency -> kernel32.dll"
            "via-retired-provider api-ms-win-core-sysinfo-l1-1-0.dll!GetTickCount64 -> kernel32.dll"
        )
        ;;
    pe-threads)
        scenario=(
            'pe spawn name="ring3-thread-stress"'
            "[thread-stress] main: PASS"
            'pe spawn name="ring3-thread2-smoke"'
            "[thread2_smoke] GetExitCodeThread     = PASS (0x42)"
            "[ring3-thread2-smoke] PASS"
            'pe spawn name="ring3-thread3-smoke"'
            "[thread3_smoke] local context round-trip= PASS"
            "[thread3_smoke] foreign close/reuse      = PASS"
            "[thread3_smoke] exited context quiescent= PASS"
            "[thread3_smoke] thread id is the thread's own = PASS"
            "[thread3_smoke] suspended thread does not run = PASS"
            "[thread3_smoke] ResumeThread starts it = PASS"
            "[ring3-thread3-smoke] PASS"
            'pe spawn name="ring3-asyn-smoke"'
            "[asyn_smoke] 100 timers in turn = PASS"
            "[asyn_smoke] queue timer calls back = PASS"
            "[asyn_smoke] periodic until deleted = PASS"
            "[asyn_smoke] registered wait calls back = PASS"
            "[asyn_smoke] registered wait times out = PASS"
            "[ring3-asyn-smoke] PASS"
            'pe spawn name="ring3-wait-smoke"'
            "[wait_smoke] infinite-wait-uses-no-cpu = PASS"
            "[ring3-wait-smoke] PASS"
            'pe spawn name="ring3-pe32-wait"'
            "[pe32_wait] any-second-handle = PASS"
            "[pe32_wait] startup-exports = PASS"
            "[pe32_wait] pipe-short-read = PASS"
            "[pe32_wait] thread id is the thread's own = PASS"
            "[pe32_wait] suspended thread does not run = PASS"
            "[pe32_wait] ResumeThread starts it = PASS"
            "[ring3-pe32-wait] PASS"
            'pe spawn name="ring3-pipe-smoke"'
            "[pipe_smoke] ReadFile(partial)  = PASS"
            "[pipe_smoke] GetFileType(pipe)  = PASS"
            "[ring3-pipe-smoke] PASS"
            'pe spawn name="ring3-fs-smoke"'
            "[fs_smoke] RemoveDirectoryA = PASS"
            "[fs_smoke] RemoveDirectoryA(rooted) = PASS"
            "[fs_smoke] CopyFileA = PASS"
            "[fs_smoke] mapped write-back = PASS"
            "[ring3-fs-smoke] PASS"
            'pe spawn name="ring3-syscall-stress"'
            "[syscall-stress] main: FreeLibraryAndExitThread(childB)"
            "[syscall-stress] main: PASS"
            "exit rc   val=0xabcde"
            "exit rc   val=0xcafe"
            "via-dll kernel32.dll!CreateThread"
            "via-dll kernel32.dll!ExitThread"
            "via-dll kernel32.dll!FreeLibraryAndExitThread"
            "via-dll kernel32.dll!GetExitCodeThread"
            "via-dll kernel32.dll!InterlockedAnd"
            "via-dll kernel32.dll!InterlockedOr"
            "via-dll kernel32.dll!InterlockedXor"
        )
        ;;
    pe-winkill)
        scenario=(
            'pe spawn name="ring3-winkill"'
            "Windows Kill "
            "[dll-load] runtime-map PASS"
            "[module_smoke] runtime-dll-iat PASS"
        )
        ;;
    linux)
        scenario=(
            # The LinuxSmoke task's sys_write writes a recognizable
            # banner; the exact line depends on the smoke impls, so we
            # look for the marker always logged from SpawnRing3Linux*.
            'linux'
            # exit_group ends every CLONE_THREAD sibling: synfull's forked
            # child spins a user-mode thread then exit_groups; wait4 only
            # returns once the kernel reaped all of the child's tasks.
            "[full] exit_group-threads: PASS"
            "[full] sigchld-after-reap: PASS"
            "[l11-sigmask-smoke] PASS"
            "[l11-rt-smoke] PASS"
            "[l11-cgroup-cpu-smoke] PASS"
            "[l11-cgroup-mem-smoke] PASS"
            "[l11-cgroup-io-smoke] PASS"
            "[l11-truncate-sigbus-smoke] PASS"
            "[synproc] shared-memory PASS"
            "[synproc] shared-futex PASS"
            "[synproc] memfd-protect PASS"
            "[synproc] big-munmap PASS"
            "[synproc] brk-shrink PASS"
            "[synproc] siglongjmp PASS"
            "[synproc] fork-in-handler PASS"
            "[synproc] sigchld-ignore PASS"
            "[synproc] recv-flags PASS"
            "[synproc] recv-signal PASS"
            "[synproc] wait-signal PASS"
            "[synproc] sibling-signal PASS"
            "[synproc] scm-rights-cycle PASS"
            "[synproc] clear-tid PASS"
            # Tier 7 differentiator: bidirectional Linux ELF64 <-> Windows PE64
            # communication over a single DuetOS kernel pipe (KPipe) with clean
            # EOF propagation and zero leaked handles/tasks.
            "[pe-elf-interop] linux-to-win32: PASS"
            "[pe-elf-interop] win32-to-linux: PASS"
            "[pe-elf-interop] RESULT PASS"
            "[synfs] creat PASS"
            "[synfs] flock PASS"
            "VFORK-OK"
            "MEMBAR-OK"
        )
        ;;
    browser)
        # Each PE passes only when its fetch returned HTTP data or failed
        # with a network error code (no egress on CI); the "outcome=" tail
        # names which, so a bare legacy "PASS" no longer satisfies it.
        scenario=(
            'pe spawn name="ring3-browser-pe"'
            "[ring3-browser-pe] PASS outcome="
            'pe spawn name="ring3-mini-browser"'
            "[ring3-mini-browser] PASS outcome="
        )
        ;;
    cancellation-smp)
        scenario=(
            "[cancel-smp] case=publication-barrier PASS"
            "[cancel-smp] case=kmutex-wake PASS"
            "[cancel-smp] case=iocp-timeout PASS"
            "[cancel-smp] case=message-port-close PASS"
            "[cancel-smp] case=stdin-kill PASS"
            "[cancel-smp] PASS cpus=${EXPECTED_CPUS} cases=5"
        )
        ;;
    domain-fault)
        # Fault containment: the kernel #GP was fixed up through the
        # domain-tagged extable row (PANIC is forbidden), the heartbeat
        # dumped the domain and ran its teardown then init. An injector
        # FAIL line is caught by the forbidden "] FAIL".
        # Each signature is one serial write (a multi-call line can be
        # split by another CPU's output); the PASS line itself checks the
        # in-frame fixup, teardown-before-init and the Running state.
        scenario=(
            "[extable] recovered kernel trap vec="
            "=== DUETOS DOMAIN DUMP BEGIN ==="
            "[inject-domain] PASS (fixup + dump + heartbeat restart)"
        )
        # Accepted on purpose: the fault-react RestartDomain report for the
        # injected fault logs one Error-level "[E] selftest.inject :
        # internal-invariant" line. "[health] ESCALATE:" stays forbidden
        # (common list). A failed or throttled selftest.inject restart
        # leaves the domain Stopped with restart_count unchanged, so the
        # PASS line never prints; the generic "teardown failed" / "init
        # failed" / "THROTTLED" lines are not forbidden here because the
        # boot fault-domain self-tests (selftest.throttle) print them on
        # purpose.
        ;;
    hw-passthrough)
        # Kernel bringup has no scenario lines. Operator-supplied real-device
        # markers (DUETOS_HW_EXPECT) run here, and each passed-through device's
        # PCI enumeration line is asserted explicitly below.
        scenario=("${HW_PASSTHROUGH_EXPECT[@]}")
        ;;
    *)
        echo "error: unknown profile '${PROFILE}'" >&2
        echo "  valid: bringup ring3 pe-hello pe-winapi pe-threads pe-winkill linux browser cancellation-smp domain-fault hw-passthrough" >&2
        exit 2
        ;;
esac
# dp21 KPTI rows: DUETOS_EXTRA_CMDLINE="kpti=on" must really turn KPTI on,
# and every profile that runs ring-3 code must pass the KPTI boot self-test
# (bringup runs none). A self-test FAIL is forbidden on every row.
if [[ " ${DUETOS_EXTRA_CMDLINE:-} " == *" kpti=on "* ]]; then
    scenario+=("[kpti] active:")
    if [[ "${KERNEL_PROFILE}" != "bringup" ]]; then
        scenario+=("[kpti-selftest] PASS")
    fi
fi
forbidden+=("[kpti-selftest] FAIL")

# run.sh always attaches a disk made by make-scratch-disk.sh, so the virtio-blk
# self-test must have run its write lanes. Without the disk's marker it only
# reads and still says PASS. The end of its PASS line is one serial write, so
# this part cannot be torn. If it is missing, look at the
# [virtio-blk-selftest] line and at sector 0 of <build>/vblk-scratch.img.
if [[ "${KERNEL_PROFILE}" == "bringup" && "${SELFTESTS}" != off ]]; then
    scenario+=(" requests, read-write)")
fi

# The PE32 fixtures need i686-w64-mingw32-gcc. A kernel built without one
# says "[pe-compat-smoke] not built: <label>" at boot, and only then is that
# fixture's output skipped, out loud. CI installs the compiler and never skips,
# so a CI kernel that lost a fixture fails on the missing lines.
if [[ "${PROFILE}" == "ring3" && -z "${CI:-}" && -z "${GITHUB_ACTIONS:-}" ]]; then
    kept=()
    for sig in "${scenario[@]}"; do
        case "${sig}" in
            "[pe32] "*) fixture="ring3-pe32-smoke" ;;
            "[pe32_seh] "* | "[ring3-pe32-seh] "*) fixture="ring3-pe32-seh" ;;
            *) fixture="" ;;
        esac
        if [[ -n "${fixture}" ]] && grep -aqF -- "[pe-compat-smoke] not built: ${fixture}" "${SERIAL_LOG}"; then
            echo "SKIP (fixture ${fixture} not built: no i686-w64-mingw32-gcc): ${sig}"
            continue
        fi
        kept+=("${sig}")
    done
    scenario=("${kept[@]}")
fi
expected=("${common_expected[@]}" "${scenario[@]}")

# Boot-banner sniff — selftest pass-marker signatures
# (string/hexdump/fs-vfs) only appear when the build was compiled
# with DUETOS_BOOT_SELFTESTS=ON. Auto-skip them when the banner
# doesn't show `+selftests` so this driver runs uniformly across
# debug, release, and every flavor preset.
banner="${FLAVOR_BANNER}"
selftests_on=1
if [[ "${SELFTESTS}" == off ]]; then
    selftests_on=0
fi
echo "smoke: profile=${PROFILE} banner=${banner:-<missing or torn>}"
echo "smoke: selftests=${SELFTESTS}"

selftest_sigs=(
    "[string-selftest] PASS"
    "[hexdump-selftest] PASS"
    "[fs/vfs] self-test OK"
    "[fs/fat32] format-self-test OK (probe + owned + oversized append + stage-first replacement recovery)"
    "[fs/route-ntfs-selftest] PASS"
    "[fs/route-setmode-selftest] PASS"
    "[ntfs-selftest] PASS"
    "[sched-pi-selftest] PASS"
    "[sched-rt-order-selftest] PASS"
    "[net/tls-selftest] PASS"
    "[tls-socket-selftest] PASS"
)

# ----------------------------------------------------------------------
# Decision. The bounded machine verifier is mandatory: it requires one exact
# SMP=N/N sentinel, boot-report pass, profile completion, and the decoded
# qemu_rc=33/pass record in that order.  Scenario greps remain as the second
# layer because the boot report intentionally covers boot health, not each
# profile's workload-specific output.
# ----------------------------------------------------------------------
fail=0
missing=()
if [[ "${SELFTESTS}" == unknown ]]; then
    missing+=("a whole '[boot] DuetOS build flavor:' line (without it nothing says whether the self-tests were built in)")
    grep -aF '[boot] DuetOS build flavor:' "${SERIAL_LOG}" | head -3 || true
    fail=1
fi

VERDICT_OUTPUT=""
if ! VERDICT_OUTPUT=$("${PYTHON_BIN}" "${VERDICT_SCRIPT}" "${SERIAL_LOG}" \
    --expected-cpus "${EXPECTED_CPUS}" \
    --completion-sentinel "[smoke] profile=${KERNEL_PROFILE} complete" \
    --expected-exit-class pass); then
    echo "STRICT BOOT VERDICT: ${VERDICT_OUTPUT}"
    fail=1
else
    echo "STRICT BOOT VERDICT: ${VERDICT_OUTPUT}"
fi

# Forbidden backstop (PANIC / crash / triple fault / health escalate).
for sig in "${forbidden[@]}"; do
    if grep -aF -- "$sig" "${SERIAL_LOG}" > /dev/null; then
        echo "FORBIDDEN (present): $sig"
        grep -aF -- "$sig" "${SERIAL_LOG}" | head -3
        fail=1
    fi
done

# Structured-failure evidence. The kernel ALWAYS emits a
# [boot] phase=... STUCK/FAIL (or a panic) serial line *before* it
# TestExits, so the serial line is authoritative and the decoded
# QEMU exit code is only corroborating detail. This matters because a
# SIGTERM-on-timeout exit (143) coincidentally lands in the
# phase-init-fail rc range — decoding rc in isolation would mislabel
# a plain hang. So: trust the serial line; enrich with the rc decode.
# Unanchored: the phase line is several SerialWrite calls and another
# writer's fragment can land in front of it; a torn FAIL must still fail.
struct_line=$(grep -aoE '\[boot\] phase=.* (STUCK|FAIL) .*' "${SERIAL_LOG}" | tail -2 || true)
if [[ -n "${struct_line}" ]]; then
    echo "BOOT PHASE FAILURE (qemu_rc=${QEMU_RC}, decoded=${EXIT_CLASS:-?} phase=${EXIT_PHASE:-?}):"
    echo "${struct_line}"
    fail=1
fi

if grep -aqF '[boot-report] begin' "${SERIAL_LOG}"; then
    echo "smoke: gate=strict-machine+scenario ([boot-report] present)"
    if ! grep -aF '[boot-report] result=pass' "${SERIAL_LOG}" > /dev/null; then
        missing+=("[boot-report] result=pass")
        fail=1
    fi
    if ! grep -aF "[smoke] profile=${KERNEL_PROFILE} complete" "${SERIAL_LOG}" > /dev/null; then
        missing+=("[smoke] profile=${KERNEL_PROFILE} complete")
        fail=1
    fi
    # The [boot-report] covers boot health only; per-profile scenario
    # output is still asserted explicitly.
    for sig in "${scenario[@]}"; do
        if ! grep -aF -- "$sig" "${SERIAL_LOG}" > /dev/null; then
            missing+=("$sig")
            fail=1
        fi
    done
else
    # Diagnostic coverage only.  The mandatory verifier above has already
    # failed this run for missing structured evidence; these greps name any
    # additional legacy signatures that are absent.
    echo "smoke: gate=strict-machine-failed (no [boot-report]; diagnostic full signature list)"
    for sig in "${expected[@]}"; do
        # Skip selftest-only signatures when this build had selftests off.
        if [[ ${selftests_on} -eq 0 ]]; then
            is_selftest_sig=0
            for ss in "${selftest_sigs[@]}"; do
                if [[ "$sig" == "$ss" ]]; then is_selftest_sig=1; break; fi
            done
            if [[ ${is_selftest_sig} -eq 1 ]]; then
                continue
            fi
        fi
        if ! grep -aF -- "$sig" "${SERIAL_LOG}" > /dev/null; then
            missing+=("$sig")
            fail=1
        fi
    done
fi

if [[ "${PROFILE}" == "hw-passthrough" ]]; then
    HW_DEVICES_FILE="${BIN_DIR}/smoke-hw-passthrough.devices"
    : > "${HW_DEVICES_FILE}"
    for idx in "${!HW_PASSTHROUGH_BDFS[@]}"; do
        dev_bdf="${HW_PASSTHROUGH_BDFS[$idx]}"
        dev_vid="${HW_PASSTHROUGH_VIDS[$idx]}"
        dev_did="${HW_PASSTHROUGH_DIDS[$idx]}"
        dev_cls="${HW_PASSTHROUGH_CLASSES[$idx]}"
        # Matches kernel/drivers/pci/pci.cpp:1535-1540 (arch::SerialWriteHex
        # prints 16 lowercase hex digits with 0x prefix; PciVendorName sits in
        # parentheses between vid= and did= and may contain nested parentheses
        # like "Red Hat (qemu)" but never "=").
        dev_re="vid=0x000000000000${dev_vid}\\([^=]{1,40}\\) did=0x000000000000${dev_did}([^0-9a-f]|\$)"
        printf 'bdf=%s id=%s:%s class=%s\n' "${dev_bdf}" "${dev_vid}" "${dev_did}" "${dev_cls}" >> "${HW_DEVICES_FILE}"
        dev_matches="$(grep -aE "${dev_re}" "${SERIAL_LOG}" || true)"
        if [[ -n "${dev_matches}" ]]; then
            printf '%s\n' "${dev_matches}" >> "${HW_DEVICES_FILE}"
        else
            missing+=("pci vid=0x000000000000${dev_vid} did=0x000000000000${dev_did} (${dev_bdf})")
            fail=1
        fi
    done
fi

if [[ $fail -ne 0 ]]; then
    for m in "${missing[@]}"; do
        echo "MISSING: $m"
    done
    echo "=== last 200 lines of serial log (${SERIAL_LOG}) ==="
    tail -200 "${SERIAL_LOG}" || true
    echo "=== smoke marker grep: any [smoke] / [boot] >>>/<<< / [bringup-tail] / [panic] / [panic-summary] lines ==="
    grep -aE '^\[smoke\]|^\[boot\] >>>|^\[boot\] <<<|^\[bringup-tail\]|^\[panic\]|^\[panic-summary\]|DUETOS CRASH' "${SERIAL_LOG}" || true
    # Crash-dump header fields (subsystem / message / value / vector
    # / rip / cr2 / reason). These lines are 2-space-indented inside
    # the `=== DUETOS CRASH DUMP ===` bracket, so the marker grep
    # above misses them. When a verbose post-panic dump (wifi-diag
    # ring, log ring, peer-CPU snapshots, etc.) crowds out the
    # `tail -200` window, these extracted fields stay readable in
    # CI even when the rest of the dump has scrolled off-screen.
    echo "=== crash dump header fields ==="
    grep -aE '^  (subsystem|message  |value    |vector    |vector_name|rip       |cs        |rsp       |cr2       |reason    |rip      |rsp      |rbp      |task     |pid       )[ ]*: ' "${SERIAL_LOG}" | head -25 || true
    # Crash-analysis banner the kernel emits when the faulting RIP
    # is recognisably wild — the banner spells out the likely root
    # cause + next-step checklist (see kernel/util/symbols.cpp).
    grep -aE '^  \[!\] crash analysis|^      hint   :|^      cause\? :|^      next   :' "${SERIAL_LOG}" || true
    echo "=== expected signature presence map ==="
    for sig in "${expected[@]}"; do
        if grep -aF -- "$sig" "${SERIAL_LOG}" > /dev/null; then
            printf '  PRESENT : %s\n' "$sig"
        else
            printf '  MISSING : %s\n' "$sig"
        fi
    done
    echo "=== relevant ring3 / PE / Linux output (probe payload check) ==="
    grep -aE '^\[hello-pe\]|^\[hello-winapi\]|^\[vcruntime140\]|^\[strings\]|^\[heap\]|^\[advapi\]|^\[perf-counter\]|^\[heap-resize\]|^\[calc\]|^\[files\]|^\[clock\]|^\[block\]|^Hello from ring 3|^DuetOS v0|^Windows Kill|^\[ring3\] pe spawn|exit rc' "${SERIAL_LOG}" | head -40 || true

    # Any forbidden signature OR missing expected signature is a
    # regression. We don't distinguish "crashed-before-sentinel" as
    # a flake any more — if the kernel crashed during a clean boot
    # path, that's a real bug, and retrying past it just hides the
    # signal. The exit-3 retry tier was removed deliberately;
    # callers (CI workflows) should treat this as a single-attempt
    # gate.
    exit 1
fi

echo "OK: profile=${PROFILE} — boot-report result=pass, sentinel + scenario signatures present."
exit 0
