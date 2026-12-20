#pragma once

#include "util/types.h"

/*
 * DuetOS - gate for the `peexec=` / `elfexec=` boot runners
 * (kernel/core/boot_bringup.cpp PeexecDeferredTask / ElfexecDeferredTask).
 *
 * Split out as a pure function so the hosted tests can pin it
 * (tests/host/test_boot_exec_gate.cpp; source contract in
 * tools/test/check-pe-compat-disk-row.sh).
 *
 * The runners read the image named on the kernel command line off whatever
 * FAT32 volume holds it (removable media included) and spawn it before anyone
 * logs in. Those bytes are unauthenticated, so the runners follow the rule for
 * every volume-sourced autospawn (proc/pe_compat_gate.h, opus-sec-authz:2):
 *   - they exist only in Debug-flavour kernels (core::kIsDebugBuild, from
 *     CMAKE_BUILD_TYPE): every harness boots x86_64-debug (tools/qemu/run.sh's
 *     default preset, CI's tool-smokes job). A Release kernel never runs them,
 *     in a VM or not. "Emulator" is not a harness marker: arch::IsEmulator()
 *     is true whenever CPUID reports any hypervisor, i.e. in every VM a
 *     release kernel may be deployed in, and a cmdline marker would be no
 *     better (whoever writes peexec= on the cmdline can write the marker too);
 *   - and only when the build compiled them in (core::kBootRunners, CMake
 *     option DUETOS_BOOT_RUNNERS: ON by default for Debug builds, OFF for the
 *     debug ISOs .github/workflows/release.yml publishes). A published debug
 *     image is for debugging, not deployment, but whoever installs one in a VM
 *     still gets no runner;
 *   - they run only under an emulator, never on bare metal;
 *   - they run only on the boot their harnesses use: the full desktop boot
 *     with no smoke= profile (SmokeProfile::None). Every caller
 *     (tools/test/run-exe.sh, run-elf.sh, linux-dyn-smoke.sh, pe-corpus-run.sh,
 *     winver-screendump.sh) boots QEMU that way; any other profile ends the
 *     boot on its own timer, so a runner would be cut off there anyway;
 *   - the image never gets trusted capabilities: CapSetUserLaunch() as caps
 *     and grant ceiling, never CapSetTrusted(). peexec also gets the sandbox
 *     root, like the PEEXEC shell command; elfexec keeps the boot namespace
 *     because a dynamic ELF's loader and libraries live on /disk/0 (see the
 *     comment at its spawn).
 *
 * Context: pure, no state; callable from any context.
 */

namespace duetos::core
{

struct BootExecRunContext
{
    bool debug_build;   // core::kIsDebugBuild (compile-time: folds the runners out of Release)
    bool runners_built; // core::kBootRunners (DUETOS_BOOT_RUNNERS; OFF in published images)
    bool emulator;      // arch::IsEmulator(): any CPUID hypervisor bit, so true in every VM
    bool profile_none;  // test::SmokeProfileGet() == test::SmokeProfile::None
};

constexpr bool BootExecRunnerEnabled(const BootExecRunContext& ctx)
{
    return ctx.debug_build && ctx.runners_built && ctx.emulator && ctx.profile_none;
}

} // namespace duetos::core
