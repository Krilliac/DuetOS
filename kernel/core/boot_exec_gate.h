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
    bool emulator;     // arch::IsEmulator()
    bool profile_none; // test::SmokeProfileGet() == test::SmokeProfile::None
};

constexpr bool BootExecRunnerEnabled(const BootExecRunContext& ctx)
{
    return ctx.emulator && ctx.profile_none;
}

} // namespace duetos::core
