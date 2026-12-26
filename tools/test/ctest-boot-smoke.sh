#!/usr/bin/env bash
# tools/test/ctest-boot-smoke.sh
#
# ctest driver for the DuetOS boot smoke test. Boots the debug
# kernel in QEMU, captures its serial output, and asserts:
#
#   * every "expected" signature line appears (ring3 smoke probes
#     printed what they're supposed to);
#   * no "forbidden" signature appears (no panic, no triple fault,
#     no UNRESOLVED import).
#
# Exit codes:
#    0 — full pass, every expected signature found, none forbidden.
#    1 — real regression: one or more expected signatures missing,
#        an UNRESOLVED outside the allowed list, or a forbidden
#        signature (PANIC / DUETOS CRASH / triple fault) appeared.
#        Crashes are NEVER retried — a kernel that crashed once on
#        a clean boot path has a real bug, even if the next attempt
#        happens to land all the signatures.
#    2 — local environment skip: a prerequisite is unavailable or a
#        bounded emulator run cannot complete. Required release CI sets
#        DUETOS_BOOT_SMOKE_REQUIRED=1, which converts every such condition
#        to exit 1 so a skip can never authorize publication.
#
# The signature list mirrors .github/workflows/build.yml's
# qemu-smoke job so local `ctest` and CI stay in lockstep.
#
# Usage: ctest-boot-smoke.sh <cmake-binary-dir>
#   invoked from the add_test(...) in CMakeLists.txt.

set -eo pipefail

REQUIRED_GATE=0
case "${DUETOS_BOOT_SMOKE_REQUIRED:-0}" in
    1|true|TRUE|yes|YES)
        REQUIRED_GATE=1
        ;;
    0|false|FALSE|no|NO|"")
        ;;
    *)
        echo "FAIL: invalid DUETOS_BOOT_SMOKE_REQUIRED='${DUETOS_BOOT_SMOKE_REQUIRED}' (expected 0 or 1)" >&2
        exit 1
        ;;
esac

skip_or_fail()
{
    local reason="$1"
    if [[ ${REQUIRED_GATE} -eq 1 ]]; then
        echo "FAIL: ${reason}" >&2
        echo "      Required GRUB+Multiboot2 release smoke gates may not skip." >&2
        exit 1
    fi
    echo "SKIP: ${reason}"
    exit 2
}

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <cmake-binary-dir>" >&2
    exit 1
fi

BIN_DIR="$1"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN_SCRIPT="${REPO_ROOT}/tools/qemu/run.sh"
# shellcheck source=tools/test/pe-compat-gate.sh
source "${REPO_ROOT}/tools/test/pe-compat-gate.sh"

if [[ ! -x "${RUN_SCRIPT}" ]]; then
    skip_or_fail "${RUN_SCRIPT} not found"
fi
if ! command -v qemu-system-x86_64 > /dev/null 2>&1; then
    echo "      Install via CLAUDE.md's live-test runtime tooling line:"
    echo "      sudo apt-get install -y qemu-system-x86 grub-common grub-pc-bin xorriso mtools ovmf"
    skip_or_fail "qemu-system-x86_64 not installed"
fi
# duetos.iso is built only when grub-mkrescue + xorriso are present
# at configure time. Without them, the iso target is disabled and
# a kernel-boot test would have nothing to feed QEMU. Report SKIP
# rather than FAIL — same shape as the qemu-not-installed branch
# above. The cmake configure line that emits "duetos-iso target
# disabled" is the matching message on the build side.
if [[ ! -f "${BIN_DIR}/duetos.iso" ]]; then
    echo "      The iso target is disabled when grub-mkrescue / xorriso are"
    echo "      missing at configure time. Install via CLAUDE.md's live-test"
    echo "      runtime tooling line:"
    echo "      sudo apt-get install -y grub-common grub-pc-bin xorriso mtools"
    skip_or_fail "${BIN_DIR}/duetos.iso not built"
fi
# run.sh defaults DUETOS_PRESET=x86_64-debug. ctest may have invoked
# us with a different preset's binary dir (the cmake --preset value
# is the basename of BIN_DIR). Pin DUETOS_PRESET so run.sh's
# BUILD_DIR matches the directory the iso lives in.
export DUETOS_PRESET="$(basename "${BIN_DIR}")"

# The smoke cmdline carries autologin=1, which only lab kernels honour
# (util/build_config.h kLabBuild). A shipped tree would stall at the login gate.
if [[ -f "${BIN_DIR}/CMakeCache.txt" ]] &&
   grep -qE '^DUETOS_LAB_BUILD:BOOL=(OFF|0|FALSE|NO)$' "${BIN_DIR}/CMakeCache.txt"; then
    skip_or_fail "${BIN_DIR} built without DUETOS_LAB_BUILD; the autologin boot smoke needs a lab kernel"
fi

# Many of the expected signatures below are emitted at
# `LogLevel::Info` (e.g. `[I] drivers/gpu : discovered GPUs`).
# Release builds run with `DUETOS_KLOG_DEFAULT=Warn` so those
# lines are runtime-filtered and the smoke verifier sees
# MISSING for every one of them — even though the kernel is
# fine. The .github/workflows CI only runs this test on the
# debug build (matching that policy); locally, a `ctest` from
# a release `build/` directory would fail spuriously. Skip
# in that case rather than fail, so a developer who configured
# `cmake --preset x86_64-release` and runs `ctest` doesn't get
# a red signal for a known log-level mismatch.
case "${DUETOS_PRESET}" in
    *release*|*lto*)
        echo "      (CI runs this test on the debug build — see"
        echo "      .github/workflows/build.yml qemu-smoke job.)"
        skip_or_fail "boot-smoke expects Info-level signatures; ${DUETOS_PRESET} runs at Warn"
        ;;
esac

SERIAL_LOG="${BIN_DIR}/ctest-smoke-serial.log"
rm -f "${SERIAL_LOG}"

# Build a per-test ISO with `pe-smokes=1` baked into the GRUB
# cmdline. Without it, the kernel's `interactive_emu_boot` gate
# (emulator + boot=desktop + !pe-smokes) silently skips
# hello_pe / hello_winapi / winkill / native-app spawns to keep
# the interactive `tools/qemu/run.sh` path fast on TCG. The boot-
# smoke test, by contrast, EXISTS to verify those spawns — so we
# explicitly opt back in. Mirrors run.sh's DUETOS_SMOKE_PROFILE
# ISO sidecar pattern so the canonical grub.cfg / iso stay
# untouched.
SMOKE_ISO_STAGE="${BIN_DIR}/ctest-boot-smoke-iso-stage"
SMOKE_ISO="${BIN_DIR}/ctest-boot-smoke.iso"
GRUB_LOG="${BIN_DIR}/ctest-boot-smoke-grub.log"
KERNEL_ELF="${BIN_DIR}/kernel/iso-stage/boot/duetos-kernel.elf"
if [[ ! -f "${KERNEL_ELF}" && -f "${BIN_DIR}/kernel/duetos-kernel.elf" ]]; then
    KERNEL_ELF="${BIN_DIR}/kernel/duetos-kernel.elf"
fi
if [[ ! -f "${KERNEL_ELF}" ]]; then
    skip_or_fail "kernel ELF not found under ${BIN_DIR}/kernel"
fi
if ! command -v grub-mkrescue > /dev/null 2>&1; then
    skip_or_fail "grub-mkrescue not installed"
fi
if ! command -v xorriso > /dev/null 2>&1; then
    skip_or_fail "xorriso not installed"
fi
rm -rf "${SMOKE_ISO_STAGE}"
rm -f "${SMOKE_ISO}" "${GRUB_LOG}"
mkdir -p "${SMOKE_ISO_STAGE}/boot/grub"
cp "${KERNEL_ELF}" "${SMOKE_ISO_STAGE}/boot/duetos-kernel.elf"
cat > "${SMOKE_ISO_STAGE}/boot/grub/grub.cfg" <<EOF
set timeout=0
set default=0
menuentry "DuetOS — boot smoke (pe-smokes opt-in)" {
    multiboot2 /boot/duetos-kernel.elf boot=desktop autologin=1 pe-smokes=1
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
EOF
if ! grub-mkrescue --compress=xz -o "${SMOKE_ISO}" "${SMOKE_ISO_STAGE}" > "${GRUB_LOG}" 2>&1; then
    echo "FAIL: grub-mkrescue could not build the required Multiboot2 smoke ISO" >&2
    tail -40 "${GRUB_LOG}" >&2 || true
    exit 1
fi
if [[ ! -s "${SMOKE_ISO}" ]]; then
    echo "FAIL: grub-mkrescue returned success without producing ${SMOKE_ISO}" >&2
    exit 1
fi

# Boot. `|| true` so a non-zero exit from QEMU (e.g. timeout —
# the kernel has no orderly shutdown path and run.sh will time
# out after DUETOS_TIMEOUT seconds) doesn't mask our own
# assertions. run.sh exits 124 on timeout.
# Inner timeout: one budget sized for the slowest path.
#
# This used to branch on /dev/kvm — 150 s when present, 600 s when not — on
# the assumption that "/dev/kvm exists" implies "KVM makes this fast". That
# assumption does not hold. Under WSL2 nested virt, /dev/kvm is present and
# QEMU accepts -accel kvm, but the guest runs at roughly TCG speed: booting
# this ISO for 40 s produced 197 KB of serial under KVM versus 183 KB under
# TCG on the same host, about 8% apart rather than the expected 5-10×. Such a
# host took the 150 s "fast" budget for a run that needs the 600 s one, so the
# smoke timed out every time — including on a pristine main, which is what
# proved it was the harness and not the kernel.
#
# Use the slow-path budget unconditionally.
#
# This budget is a FIXED observation window, not an upper bound. The
# comprehensive boot (boot=desktop pe-smokes=1, no DUETOS_SMOKE_PROFILE) has
# no completion sentinel and never calls TestExit: once the desktop is up the
# kernel keeps running, so QEMU always lives until the inner timeout (only a
# panic exits earlier). On a real KVM host every expected signature is present
# about 30 s in (Node1, x86_64-debug KASAN+UBSAN, 2026-12-15: last one at
# t=30.5 s); the remaining time is a soak that still catches a late forbidden
# signature (health ESCALATE, a delayed task kill). The grading below runs
# after QEMU exits, so reaching the timeout is the NORMAL end of a passing run:
# it only becomes an environment SKIP when a signature is still missing.
#
# DUETOS_TIMEOUT still overrides, which is how CI pins its own value.
DEFAULT_INNER_TIMEOUT=600
# DUETOS_SMOKE_ISO is consumed by run.sh as an override of the
# canonical ISO_IMAGE; this lets us swap in the pe-smokes=1
# sidecar without forking the run-launch helper.
run_rc=0
DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-${DEFAULT_INNER_TIMEOUT}}" \
DUETOS_SMOKE_ISO="${SMOKE_ISO}" \
    "${RUN_SCRIPT}" > "${SERIAL_LOG}" 2>&1 || run_rc=$?
# run.sh exits 124 when its inner `timeout` kills QEMU. On a
# TCG-only host (no /dev/kvm — unprivileged sandboxes) the JIT
# can be slow enough that even the 600 s budget expires mid-boot
# while the kernel is still healthily making progress. That is an
# environmental limit, not a regression; the exit-2 tier below
# (honoured by CMake's SKIP_RETURN_CODE) distinguishes it from a
# real crash, which always leaves a forbidden signature.
timed_out=0
if [[ ${run_rc} -eq 124 ]] || grep -aqE 'terminating on signal 15.*\(timeout\)' "${SERIAL_LOG}"; then
    timed_out=1
fi
if [[ ${timed_out} -eq 1 ]]; then
    echo "smoke: observation window closed at the ${DUETOS_TIMEOUT:-${DEFAULT_INNER_TIMEOUT}} s budget (expected: this boot has no completion sentinel)"
fi

# Lock-order gate (shared with profile-boot-smoke.sh). An inversion /
# kind-cross / class collision on a clean boot path is a real bug:
# exit 1, never retried.
LOCKDEP_GATE_ARGS=()
# shellcheck source=tools/test/boot-flavor.sh
source "${REPO_ROOT}/tools/test/boot-flavor.sh"
read_boot_flavor "${SERIAL_LOG}"
if [[ "${SELFTESTS}" == on ]] && grep -aqF 'boot : metrics bringup-complete' "${SERIAL_LOG}"; then
    LOCKDEP_GATE_ARGS=(--require "selftest-A selftest-B")
fi
if ! bash "${REPO_ROOT}/tools/test/lockdep-pairs.sh" --check "${SERIAL_LOG}" ${LOCKDEP_GATE_ARGS[@]+"${LOCKDEP_GATE_ARGS[@]}"}; then
    echo "FAIL: lockdep gate (non-allowlisted inversion / kind-cross / class collision) log=${SERIAL_LOG}" >&2
    exit 1
fi

# Expected signatures — every ring3 smoke probe prints its own
# line. See kernel/proc/ring3_smoke.cpp.
expected=(
    "package staged and runtime open; activation disabled, compatibility manager retained"
    "[hello-pe] Hello from a PE executable!"
    "[hello-winapi] printed via kernel32.WriteFile!"
    "[vcruntime140] memset+memcpy+memmove OK"
    "[strings] strcmp+strlen+strchr OK"
    "[heap] HeapAlloc + GetProcessHeap OK"
    "[heap] malloc+free+malloc round-trip OK"
    "[heap] calloc zero-fill OK"
    "[advapi] advapi32 + event/wait/time/proc OK"
    "[perf-counter] perf counter + tick count OK"
    "[heap-resize] HeapSize + HeapReAlloc + realloc OK"
    "[reg-fattr] Reg + FileAttributes OK"
    # SetFileAttributes(READONLY) must succeed and read back on DuetFS: the
    # hello_winapi line is the kernel32 -> SYS_FILE_SET_MODE success path, the
    # kernel line is the routing self-test (Ok + readback, read-only mapping
    # Denied). Neither has a fallback that passes without a store.
    "[fattr-duetfs] READONLY set + readback + clear OK"
    "[setmode-args] SYS_FILE_SET_MODE argument checks OK"
    "[fs/route-setmode-selftest] PASS"
    "[wtimer-apc] PASS"
    "[calculator-selftest] PASS"
    "[files] self-test OK"
    "[clock] self-test OK"
    "[block] self-test OK"
    "[settings] self-test OK"
    "[notify-selftest] PASS"
    "[magnifier] self-test OK"
    "[timezone] self-test OK"
    # klog's value formatter emits compact hex (`0xbeef`) rather
    # than zero-padded — the decimal `(48879)` that follows makes
    # the prefix unique to hello_winapi's sentinel exit code.
    "exit rc   val=0xbeef"
    # winkill (real-world MSVC windows-kill.exe) runs to a clean
    # ring-3 spawn. Combined with the winkill kill-reason check
    # after the forbidden loop, this asserts the PE both spawned AND
    # was not force-killed later.
    'pe spawn name="ring3-winkill"'
    # windows-kill.exe's very first std::cout output routes
    # through our MSVCP140 sputn stub into SYS_WRITE(fd=1) and
    # the text hits the serial console verbatim. This is the
    # first real Windows PE output on DuetOS — regressing it
    # would mean the iostream stubs or the proc-env pipeline
    # got broken.
    "Windows Kill "
    # CPU probe: every machine must produce a vendor + feature
    # list. QEMU TCG identifies as AuthenticAMD or GenuineIntel.
    "[cpu] vendor=\""
    "[cpu] features:"
    # RTC readable at boot. Wall-clock is non-zero on any live
    # machine; regression would mean CMOS access broke.
    "[rtc] wall clock"
    # GPU discovery: the drivers/gpu layer walks the PCI cache,
    # classifies display controllers by vendor, and maps BAR 0.
    # QEMU's Bochs VGA always appears here — a missing line means
    # GpuInit didn't run or the PCI device table regressed.
    'drivers/gpu : discovered GPUs'
    # Vendor probe for Bochs: confirms the per-device probe
    # dispatch runs.
    '[gpu-probe] vid=0x0000000000001234 did=0x0000000000001111 family=qemu-bochs-vga'
    # Network discovery: QEMU q35 ships with an e1000e NIC.
    '[net-probe] vid=0x0000000000008086 did=0x00000000000010d3 family=e1000e-82574'
    # Real MMIO read — the MAC must be populated (QEMU's default
    # is 52:54:00:12:34:56) and the link must come up. Regression
    # here means BAR 0 isn't decoded or RAL/RAH moved.
    'link=up'
    # USB + audio shells always run, even on QEMU q35 which
    # exposes neither (both log "none found" warnings).
    'drivers/usb : discovered host controllers'
    'drivers/audio : discovered audio controllers'
    # Runtime invariant checker baseline + at least one heartbeat
    # sample. In CI we occasionally observe advisory-only disk
    # integrity findings (`health_last_scan_issues = 1`) from test
    # fixture writes, but those must NOT escalate into guard/blockguard
    # deny mode. We therefore assert the heartbeat key exists and keep
    # ESCALATE as forbidden below.
    '[health] baseline cr0='
    '[I] kheartbeat : health_last_scan_issues'
    # Vulkan ICD image-backed paint leg (D3D11→Vulkan back-buffer
    # path): a tape-recorded clear + v0 triangle draw against a
    # non-scanout host-visible image, pixel + counter asserted in
    # kernel. This is the QEMU-visible proof of the kernel half of
    # the D3D11 Vulkan backend — the d3d11_smoke PE that drives the
    # same path from ring 3 (its "backend=vulkan PASS" / "vk pixel
    # readback" / "vk counter deltas" lines) sits behind
    # ring3_smoke.cpp's !emulator gate and only runs on bare metal,
    # so those lines must NOT be listed here.
    '[vk-selftest] PASS (image-backed clear+draw)'
    # Boot-time pure-helper self-tests. Each panics on first failure,
    # so seeing the trailing PASS / OK line proves every assertion in
    # that block fired clean.
    '[string-selftest] PASS'
    '[hexdump-selftest] PASS'
    '[process-selftest] PASS'
    '[broker-bind-selftest] PASS'
    '[login-scrub-selftest] PASS'
    '[login-channel-selftest] PASS'
    '[browser-logout-selftest] PASS'
    '[fs/vfs] self-test OK (lookup + jail + .. + path_max + VfsResolve)'
    # Disk-installer layout self-test (pure math, no I/O). A
    # regression here means the partition planner drifted.
    '[fs/installer] self-test OK'
    # Portable native ELF apps spawned by main.cpp next to the
    # usershell. Each is a sentinel that regression-traps the
    # native-app pipeline (build → embed → spawn → libc syscall
    # → exit). See `wiki/tooling/Native-Apps.md`.
    '[hello-native] portable native ELF spawned'
    '[nat-calc] all eval cases passed'
    '[nat-sysinfo] report complete'
    '[duet-pkg-selftest] PASS (sha256 vectors + streaming parity + pin verify + tamper reject + file verify + local install)'
    # netd and netd_probe intentionally create their first stream sockets
    # back-to-back. Requiring the positive round-trip verdict makes this a
    # runtime regression gate for transactional socket-slot allocation;
    # merely forbidding FAIL would let a silently unstarted probe pass.
    '[netd-probe] PASS (banner + echo round-trip)'
    '[netd-probe] PASS (nonblocking-accept)'
    # pty_probe drives /bin/usershell.elf through a native pseudo-terminal
    # pair (SYS_FILE_OPEN of /dev/ptmx, SYS_PTY_IOCTL, stdio inheritance,
    # hangup on exit). The positive verdict is required: without it the
    # route a terminal emulator depends on could stop working unnoticed.
    '[pty-probe] PASS (open+ioctl+spawn-stdio+shell+grandchild+hangup)'
    # PE-compat smoke battery completion sentinel. ring3_smoke.cpp
    # emits this once every surface-coverage PE has been spawned —
    # its absence means the battery's queueing path regressed
    # (an early panic, an early return, a guard that fired).
    '[pe-compat-smoke] battery complete'
    # Aggregator summary. REQUIRED (and failed=N graded below): without it a row
    # that hangs without a verdict holds back the summary and every 'fail name='
    # line until after QEMU is killed, and the gate would pass on silence.
    '[pe-compat-smoke] passed='
)

# Forbidden signatures — anything indicating an unhandled
# kernel failure or a loader regression. Simple fixed-string
# matches, except UNRESOLVED which has expected hits from the
# intentional windows-kill.exe diagnostic (the loader reports
# what it can't resolve and bails; that's the point of that
# probe). We whitelist those.
forbidden=(
    "PANIC"
    "DUETOS CRASH"
    "triple fault"
    "CurrentCpu LAPIC-resolved a non-kernel GSBASE"
    "[klog-persist] pending queue full"
    "[klog-persist] pending queue contention"
    # Runtime health checker must stay clean on a normal boot.
    # Any ESCALATE line means a CR-bit / IDT / GDT / .text /
    # canary / stack-overflow finding fired — treat as a
    # regression worth investigating.
    '[health] ESCALATE:'
    # Any kernel selftest failure, from any subsystem.
    #
    # The kernel has ~370 "[<tag>] FAIL" sites across 105 distinct
    # selftests, and until this entry existed NOT ONE of them could
    # fail a boot. expected[] only requires a handful of specific
    # PASS lines, so every other selftest could print FAIL and the
    # smoke still exited 0 — the failure was only visible to a human
    # reading the serial log. A test that cannot fail CI is not a
    # test.
    #
    # Matching is grep -aF (fixed string), so this is a substring
    # test. That is safe here specifically because no string in
    # kernel/ or userland/ matches "] FAIL" followed by another
    # letter — i.e. there is no "] FAILED" / "] FAILURE" to collide
    # with. Re-check that if a new diagnostic adds one. The PE-compat smokes
    # (userland/apps/smoke_common.h) keep that invariant: a failing row
    # prints "[ring3-<name>] FAIL" (SmokeFinish) or "[ring3-<name>] FAIL
    # <reason>" (SmokeAbort), never "FAILED".
    '] FAIL'
    # PE-compat battery row that reported FAIL or never printed a verdict:
    # the aggregator prints "[pe-compat-smoke] fail name=<label> why=...",
    # lowercase "fail", which the '] FAIL' entry above does not match.
    '[pe-compat-smoke] fail name='
)
# Allowed UNRESOLVED sources: windows-kill.exe imports a pile
# of dbghelp / advapi32 / vcruntime functions we don't stub
# yet. The FIRST one reached bails the resolver. Keep this
# list narrow — any new allowed UNRESOLVED is a conscious gap.
allowed_unresolved=(
    # All of these are gaps documented in the knowledge
    # entry. Keep this list narrow — any NEW unresolved is
    # a conscious gap we're choosing not to close yet.
    "MSVCP140.dll!"           # C++ std runtime — partial coverage
    "dbghelp.dll!"            # Sym* family — most stubbed, keep for any latent
    "ADVAPI32.dll!"           # the trio is covered but PEs vary in case
    "VCRUNTIME140.dll!"       # SEH intrinsics stubbed; case-variant fallback
    "api-ms-win-crt-convert"  # stubbed; fallback for case variants
)

# Boot-banner sniff — read the build flavor + active knobs from
# the first line the kernel emits. Used below to auto-skip
# expected signatures that only appear when their corresponding
# build knob is on. Lets the same smoke driver run uniformly
# against debug, release, and every flavor preset.
banner="${FLAVOR_BANNER}"
selftests_on=1
if [[ "${SELFTESTS}" == off ]]; then
    selftests_on=0
fi
echo "smoke: detected banner: ${banner:-<missing or torn>}"
echo "smoke: selftests=${SELFTESTS}"

# A missing banner means we never captured the kernel's serial stream at
# all. Grading signatures against that log reports EVERY expected
# signature as MISSING, which reads like a catastrophic regression when
# the kernel in fact booted perfectly — a false alarm that costs an
# investigation every time it happens. Fail as an environment error
# (exit 2) instead, and name the usual cause.
#
# That cause is `DUETOS_SERIAL_FILE`: this driver captures run.sh's
# STDOUT into ${SERIAL_LOG} (see the redirect above), but run.sh honours
# DUETOS_SERIAL_FILE by writing COM1 to that file instead of stdout. Set
# it and ${SERIAL_LOG} receives only run.sh's own status lines. Anyone
# wanting the serial stream at a custom path should read ${SERIAL_LOG}
# after the run rather than redirect the kernel away from the harness.
if [[ -z "${banner}" ]] && ! grep -aqF '[boot]' "${SERIAL_LOG}"; then
    echo "SMOKE ENVIRONMENT ERROR: no kernel boot output captured in ${SERIAL_LOG}" >&2
    echo "  size=$(wc -c < "${SERIAL_LOG}" 2>/dev/null || echo 0) bytes; no '[boot]' line found." >&2
    if [[ -n "${DUETOS_SERIAL_FILE:-}" ]]; then
        echo "  CAUSE: DUETOS_SERIAL_FILE=${DUETOS_SERIAL_FILE} redirected COM1 away from this driver." >&2
        echo "  FIX: unset DUETOS_SERIAL_FILE and read ${SERIAL_LOG} instead." >&2
    else
        echo "  Check that QEMU started at all (see the tail below)." >&2
    fi
    tail -20 "${SERIAL_LOG}" >&2 || true
    skip_or_fail "no kernel boot output captured in ${SERIAL_LOG}"
fi

# Signatures emitted only when DUETOS_BOOT_SELFTESTS is on
# (boot self-tests gated on `kBootSelfTests`). Always present
# in debug; absent in plain release / release-asserts / release-lto.
# Auto-skipped when the banner doesn't show `+selftests`.
selftest_sigs=(
    "[vk-selftest] PASS (image-backed clear+draw)"
    "[calculator-selftest] PASS"
    "[files] self-test OK"
    "[clock] self-test OK"
    "[block] self-test OK"
    "[settings] self-test OK"
    "[notify-selftest] PASS"
    "[magnifier] self-test OK"
    "[timezone] self-test OK"
    "[string-selftest] PASS"
    "[hexdump-selftest] PASS"
    "[process-selftest] PASS"
    "[login-scrub-selftest] PASS"
    "[login-channel-selftest] PASS"
    "[browser-logout-selftest] PASS"
    "[fs/vfs] self-test OK (32 cases"
)

fail=0
if [[ "${SELFTESTS}" == unknown ]]; then
    echo "MISSING: a whole '[boot] DuetOS build flavor:' line (without it nothing says whether the self-tests were built in)"
    grep -aF '[boot] DuetOS build flavor:' "${SERIAL_LOG}" | head -3 || true
    fail=1
fi
for sig in "${expected[@]}"; do
    # Skip selftest signatures when this build had selftests off.
    if [[ ${selftests_on} -eq 0 ]]; then
        is_selftest_sig=0
        for ss in "${selftest_sigs[@]}"; do
            if [[ "$sig" == "$ss" ]]; then is_selftest_sig=1; break; fi
        done
        if [[ ${is_selftest_sig} -eq 1 ]]; then
            continue
        fi
    fi
    if ! grep -aF "$sig" "${SERIAL_LOG}" > /dev/null; then
        echo "MISSING: $sig"
        fail=1
    fi
done
forbidden_hit=0
for sig in "${forbidden[@]}"; do
    if grep -aF "$sig" "${SERIAL_LOG}" > /dev/null; then
        echo "FORBIDDEN (present): $sig"
        grep -aF "$sig" "${SERIAL_LOG}" | head -3
        fail=1
        forbidden_hit=1
    fi
done
# Regression guard: winkill (real-world MSVC windows-kill.exe) runs
# start-to-finish as a ring-3 process and exits through ExitProcess. Any
# scheduler-initiated kill of it (tick budget, sandbox-denial threshold,
# user fault, ...) or a loader reject (`[ring3] pe reject ... reason=`)
# signals a regression in the Win32 subsystem / PE loader.
#
# This is NOT a fixed-string forbidden entry, because the scheduler logs
# EVERY ring-3 exit, a clean one included, as
#   [sched] finalizing task cancellation id=.. name="ring3-winkill" reason=ExplicitExit
# (kernel/sched/sched.cpp FinalizeCurrentCancellation; since ecb52d3e
# routed exits through the cooperative-cancellation path). The old
# forbidden substring `name="ring3-winkill" reason=` predates that and
# matched the clean exit on every boot. ExplicitExit is the single
# normal-exit KillReason (kernel/sched/sched.h); every other reason,
# including any added later, is a kill. Keep this regex in sync with
# tools/test/test-boot-smoke-winkill-guard-contract.py.
WINKILL_KILL_RE='name="ring3-winkill" reason=([^[:space:]]*)'
WINKILL_CLEAN_REASON='ExplicitExit'
while IFS= read -r line; do
    if [[ "$line" =~ ${WINKILL_KILL_RE} ]] && [[ "${BASH_REMATCH[1]}" != "${WINKILL_CLEAN_REASON}" ]]; then
        echo "FORBIDDEN (present): ring3-winkill ended abnormally (reason=${BASH_REMATCH[1]})"
        echo "$line"
        fail=1
        forbidden_hit=1
    fi
done < <(grep -aF 'name="ring3-winkill" reason=' "${SERIAL_LOG}" || true)

# PE-compat battery summary: failed>0 is a regression (the per-row 'fail name='
# lines are forbidden above, but the count is graded independently so a row
# whose fail line was lost still fails the gate). A MISSING summary is already
# reported by expected[] and, on timeout, takes the SKIP tier.
pe_compat_verdict="$(pe_compat_summary_verdict "${SERIAL_LOG}")"
if [[ "${pe_compat_verdict}" == failed=* ]]; then
    echo "FORBIDDEN (present): [pe-compat-smoke] summary reports ${pe_compat_verdict}"
    grep -aE '\[pe-compat-smoke\] passed=' "${SERIAL_LOG}" | tail -1
    fail=1
    forbidden_hit=1
fi

# UNRESOLVED: count any NOT in the allowed list. A single
# unexpected UNRESOLVED fails the test.
while IFS= read -r line; do
    allowed=0
    for a in "${allowed_unresolved[@]}"; do
        if [[ "$line" == *"$a"* ]]; then allowed=1; break; fi
    done
    if [[ $allowed -eq 0 ]]; then
        echo "UNEXPECTED UNRESOLVED: $line"
        fail=1
    fi
done < <(grep -aF UNRESOLVED "${SERIAL_LOG}" || true)

if [[ $fail -ne 0 ]]; then
    echo "=== last 60 lines of serial log ==="
    tail -60 "${SERIAL_LOG}" || true

    # Environmental tier (exit 2 → CMake SKIP_RETURN_CODE): the
    # run hit the inner timeout, the kernel had started (banner
    # present, so it is not a never-booted prerequisite failure),
    # and NO forbidden signature appeared. That is a healthy boot
    # that the TCG JIT was simply too slow to drive to completion
    # within the wall budget — not a regression. A real crash
    # always leaves a forbidden signature (PANIC / triple fault /
    # DUETOS CRASH / health ESCALATE), which keeps forbidden_hit
    # set and forces the exit-1 regression path below.
    if [[ ${timed_out} -eq 1 && ${forbidden_hit} -eq 0 && -n "${banner}" ]]; then
        echo "      Kernel booted healthily (banner seen) but the software"
        echo "      emulator could not reach every signature within the"
        echo "      ${DUETOS_TIMEOUT:-${DEFAULT_INNER_TIMEOUT}} s budget. This is an environmental limit"
        echo "      (no /dev/kvm), not a regression. Run on a KVM-capable"
        echo "      host for the full gate."
        skip_or_fail "boot-smoke timed out before every required signature"
    fi

    # Any forbidden signature OR missing expected signature is a
    # regression. The previous "kernel-reached-smoke-scope-then-
    # crashed = flake" exit-3 tier was removed deliberately — a
    # crash on a clean boot path is a real bug, and retrying past
    # it just hides the signal. Callers (CI workflows) should
    # treat this as a single-attempt gate.
    exit 1
fi

echo "OK: all ${#expected[@]} boot signatures present, no forbidden signatures."
exit 0
