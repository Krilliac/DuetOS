#!/usr/bin/env bash
# check-pe-compat-disk-row.sh - source contract for volume-sourced autospawns
# (kernel/proc/ring3_smoke.cpp PE-compat disk rows, kernel/core/main.cpp
# /fat/LINUX.ELF).
#
# WHY: such an image is read off ANY attached FAT32 volume. Running it on a
# normal boot, or with CapSetTrusted(), was pre-login code execution for
# anyone holding a USB stick (opus-sec-authz:2). Pinned here:
#   1. PeCompatDiskTask never passes CapSetTrusted()/RamfsTrustedRoot().
#   2. PeCompatDiskTask spawns with CapSetUserLaunch().
#   3. The battery loop decides enablement via PeCompatRowEnabled
#      (proc/pe_compat_gate.h: disk rows need smoke=ring3 + emulator).
#   4. /fat/LINUX.ELF is gated on smoke=linux + emulator, never trusted.
#   5. The peexec= / elfexec= boot runners arm only through
#      BootExecRunnerEnabled (core/boot_exec_gate.h: Debug-flavour kernel
#      built with DUETOS_BOOT_RUNNERS, emulator, no smoke=; the call site
#      passes core::kIsDebugBuild and core::kBootRunners, so a Release kernel
#      in a VM never runs them, and every image release.yml publishes is
#      configured with -DDUETOS_BOOT_RUNNERS=OFF, as is the build-debug-publish
#      job whose artifact build.yml publish-rolling publishes as latest-debug) and
#      spawn with CapSetUserLaunch() (caps and ceiling), never CapSetTrusted();
#      peexec in RamfsSandboxRoot() (elfexec keeps the boot namespace for
#      PT_INTERP / dlopen on /disk/0, without kCapFsWrite).
# Usage: tools/test/check-pe-compat-disk-row.sh [repo-root]
set -euo pipefail
root="${1:-$(git -C "$(dirname "$0")" rev-parse --show-toplevel)}"
src="$root/kernel/proc/ring3_smoke.cpp"
main="$root/kernel/core/main.cpp"
fail=0

body=$(awk '/^void PeCompatDiskTask\(void\* arg\)/{f=1} f{print} f&&/^}/{exit}' "$src")
if [[ -z "$body" ]]; then
    echo "FAIL: PeCompatDiskTask not found in $src"; exit 1
fi
if grep -nE 'CapSetTrusted\(|RamfsTrustedRoot\(' <<<"$body"; then
    echo "FAIL: PeCompatDiskTask grants trusted authority to a volume-sourced image"; fail=1
fi
if ! grep -q 'CapSetUserLaunch()' <<<"$body"; then
    echo "FAIL: PeCompatDiskTask does not spawn with CapSetUserLaunch()"; fail=1
fi
if ! grep -q 'PeCompatRowEnabled(entry.gate, disk_sourced' "$src"; then
    echo "FAIL: battery loop does not gate rows through PeCompatRowEnabled"; fail=1
fi
if ! grep -q 'return ctx.emulator && ctx.explicit_ring3_profile;' "$root/kernel/proc/pe_compat_gate.h" 2>/dev/null; then
    echo "FAIL: pe_compat_gate.h disk-row policy missing or changed"; fail=1
fi
if grep -q 'LINUX.ELF' "$main"; then
    if ! grep -q 'SmokeProfileGet() == duetos::test::SmokeProfile::Linux && duetos::arch::IsEmulator()' "$main"; then
        echo "FAIL: /fat/LINUX.ELF autospawn is not gated on smoke=linux + emulator"; fail=1
    fi
fi
linux_block=$(awk '/LookupPath\(fat_vol, "LINUX\.ELF"/{f=1} f{print} f&&/SpawnElfLinux/{exit}' "$main")
if [[ -z "$linux_block" ]]; then
    echo "FAIL: /fat/LINUX.ELF spawn block not found in $main"; fail=1
elif grep -nE 'CapSetTrusted\(|RamfsTrustedRoot\(' <<<"$linux_block"; then
    echo "FAIL: /fat/LINUX.ELF spawned with trusted authority"; fail=1
fi

# 5. peexec= / elfexec= boot runners (kernel/core/boot_bringup.cpp): armed only
#    through BootExecRunnerEnabled (core/boot_exec_gate.h: Debug kernel built
#    with the runners + emulator + no smoke= profile), and the spawn gets the user-launch profile
#    (see 5. above). IsEmulator() is true in any VM, so the build flavour is the
#    part that keeps Release kernels from honouring the runners.
boot="$root/kernel/core/boot_bringup.cpp"
if ! grep -q 'return ctx.debug_build && ctx.runners_built && ctx.emulator && ctx.profile_none;' \
    "$root/kernel/core/boot_exec_gate.h" 2>/dev/null; then
    echo "FAIL: boot_exec_gate.h runner policy missing or changed"; fail=1
fi
if ! grep -q 'const bool boot_exec_allowed = duetos::core::BootExecRunnerEnabled(boot_exec_ctx);' "$boot"; then
    echo "FAIL: boot runners are not gated through BootExecRunnerEnabled"; fail=1
fi
if ! grep -qE '^[[:space:]]*\.debug_build = duetos::core::kIsDebugBuild,' "$boot"; then
    echo "FAIL: boot runner gate does not take core::kIsDebugBuild (Release kernels in a VM would arm them)"; fail=1
fi
if ! grep -qE '^[[:space:]]*\.runners_built = duetos::core::kBootRunners,' "$boot"; then
    echo "FAIL: boot runner gate does not take core::kBootRunners (published debug images would arm them)"; fail=1
fi
# Published images: every cmake configure in release.yml turns the runners off
# (a debug ISO installed in a VM must not honour peexec= / elfexec=).
rel="$root/.github/workflows/release.yml"
if [[ -f $rel ]]; then
    configures=$(grep -E '^[[:space:]]*cmake --preset ' "$rel" || true)
    if [[ -z $configures ]]; then
        echo "FAIL: no cmake --preset configure found in $rel"; fail=1
    elif grep -v -- '-DDUETOS_BOOT_RUNNERS=OFF' <<<"$configures"; then
        echo "FAIL: release.yml configures an image without -DDUETOS_BOOT_RUNNERS=OFF"; fail=1
    fi
fi
# Rolling channel: build.yml publish-rolling must publish the debug image from
# a job that configures with the runners off, never the CI duetos-kernel-debug
# artifact (build-debug keeps them on for tool-smokes).
bld="$root/.github/workflows/build.yml"
if [[ -f $bld ]]; then
    pub=$(awk '/^  publish-rolling:/{f=1; print; next} f&&/^  [A-Za-z0-9_-]+:/{exit} f{print}' "$bld")
    pubjob=$(awk '/^  build-debug-publish:/{f=1; print; next} f&&/^  [A-Za-z0-9_-]+:/{exit} f{print}' "$bld")
    if [[ -z $pub ]]; then
        echo "FAIL: publish-rolling job not found in $bld"; fail=1
    elif [[ -z $pubjob ]]; then
        echo "FAIL: build-debug-publish job not found in $bld"; fail=1
    else
        if ! grep -qE '^[[:space:]]*name: duetos-kernel-debug-publish[[:space:]]*$' <<<"$pub" \
            || grep -qE '^[[:space:]]*name: duetos-kernel-debug[[:space:]]*$' <<<"$pub"; then
            echo "FAIL: publish-rolling does not take its debug image from the runner-free build-debug-publish artifact"; fail=1
        fi
        if ! grep -qE '^[[:space:]]*needs:.*[[:space:],]build-debug-publish[],]' <<<"$pub"; then
            echo "FAIL: publish-rolling does not need build-debug-publish"; fail=1
        fi
        pcfg=$(grep -E '^[[:space:]]*run: cmake --preset ' <<<"$pubjob" || true)
        if [[ -z $pcfg ]]; then
            echo "FAIL: no cmake --preset configure in build-debug-publish"; fail=1
        elif grep -v -- '-DDUETOS_BOOT_RUNNERS=OFF' <<<"$pcfg"; then
            echo "FAIL: build-debug-publish configures an image without -DDUETOS_BOOT_RUNNERS=OFF"; fail=1
        fi
        if grep -qE 'cmake (--preset|-S)' <<<"$pub"; then
            echo "FAIL: publish-rolling configures a build itself; the runner-off build belongs in build-debug-publish"; fail=1
        fi
    fi
fi
if ! grep -qE '^option\(DUETOS_BOOT_RUNNERS$' "$root/CMakeLists.txt" \
    || ! grep -q 'add_compile_definitions(DUETOS_BOOT_RUNNERS=1)' "$root/CMakeLists.txt"; then
    echo "FAIL: CMakeLists.txt DUETOS_BOOT_RUNNERS option missing"; fail=1
fi
for key in peexec elfexec; do
    var=hit; [[ $key == elfexec ]] && var=ehit
    if ! grep -q "if (${var} != nullptr && !boot_exec_allowed)" "$boot"; then
        echo "FAIL: ${key}= is armed without the boot_exec_allowed gate"; fail=1
    fi
done
for task in PeexecDeferredTask ElfexecDeferredTask; do
    tbody=$(awk -v sig="^void ${task}\\\\(void\\\\*\\\\)" '$0 ~ sig{f=1} f{print} f&&/^}/{exit}' "$boot")
    if [[ -z "$tbody" ]]; then
        echo "FAIL: ${task} not found in $boot"; fail=1; continue
    fi
    # The spawn statement, from the cap-set line through the Spawn* call's ';'.
    spawn=$(awk '/CapSet spawn_caps = /{f=1} f{print} f&&/Spawn(PeFromFat32|ElfLinux)\(/{g=1} g&&/;[[:space:]]*$/{exit}' <<<"$tbody")
    if [[ -z "$spawn" ]]; then
        echo "FAIL: ${task} spawn statement not found"; fail=1
    elif grep -nE 'CapSetTrusted\(' <<<"$spawn"; then
        echo "FAIL: ${task} spawns a volume image with trusted capabilities"; fail=1
    elif ! grep -q 'spawn_caps = duetos::core::CapSetUserLaunch();' <<<"$spawn"; then
        echo "FAIL: ${task} does not spawn with CapSetUserLaunch() (caps and ceiling)"; fail=1
    elif [[ $task == PeexecDeferredTask ]] && { grep -q 'RamfsTrustedRoot(' <<<"$spawn" || ! grep -q 'RamfsSandboxRoot()' <<<"$spawn"; }; then
        # A PE resolves side-by-side DLLs from its origin volume, so it needs no
        # boot namespace.
        echo "FAIL: PeexecDeferredTask does not spawn in RamfsSandboxRoot()"; fail=1
    elif [[ $task == ElfexecDeferredTask ]] && { ! grep -q 'RamfsTrustedRoot()' <<<"$spawn" \
        || ! grep -q 'GAP: the namespace stays the boot one' <<<"$tbody"; }; then
        # The ONE allowed RamfsTrustedRoot(): elfexec keeps the boot namespace
        # because PT_INTERP + dlopen() read /disk/0, which the sandbox root does
        # not graft. It must carry the GAP marker at the spawn (Roadmap:
        # "elfexec= boot runner - confined namespace for dynamic ELFs"); when
        # that lands, require RamfsSandboxRoot() here as for peexec.
        echo "FAIL: ElfexecDeferredTask namespace changed without updating the GAP contract"; fail=1
    fi
done
[[ $fail -eq 0 ]] && echo "PASS: volume-sourced autospawns gated and least-privilege"
exit $fail
