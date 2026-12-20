// Hosted test: gate of the peexec= / elfexec= boot runners
// (kernel/core/boot_exec_gate.h, used by kernel/core/boot_bringup.cpp).
// The runners spawn an image read off a volume before login, so they run only
// in a Debug-flavour kernel built with them (DUETOS_BOOT_RUNNERS, OFF in the
// debug ISOs release.yml publishes), under an emulator, on the no-smoke=
// desktop boot. arch::IsEmulator() is true in any VM, so the build is what
// keeps a Release kernel, or a published debug image, deployed in a VM from
// honouring peexec= / elfexec=.
// The source contract that the runners actually route through this gate (with
// core::kIsDebugBuild and core::kBootRunners), spawn least-privilege, and that
// release.yml builds its images with the runners off is
// tools/test/check-pe-compat-disk-row.sh (ctest pe_compat_disk_row_contract).
#include "core/boot_exec_gate.h"

#include <cstdio>

using duetos::core::BootExecRunContext;
using duetos::core::BootExecRunnerEnabled;

namespace
{
// Fields: {debug_build, runners_built, emulator, profile_none}.
// A Release kernel never runs a volume image: not in a VM, not on any profile,
// not even when built with the runner option on.
static_assert(!BootExecRunnerEnabled(BootExecRunContext{false, true, true, true}));
static_assert(!BootExecRunnerEnabled(BootExecRunContext{false, true, true, false}));
static_assert(!BootExecRunnerEnabled(BootExecRunContext{false, true, false, true}));
// A published debug image (runners compiled out) never runs one, in a VM or not.
static_assert(!BootExecRunnerEnabled(BootExecRunContext{true, false, true, true}));
static_assert(!BootExecRunnerEnabled(BootExecRunContext{true, false, false, true}));
// A bare-metal boot (any profile) never runs one either.
static_assert(!BootExecRunnerEnabled(BootExecRunContext{true, true, false, true}));
static_assert(!BootExecRunnerEnabled(BootExecRunContext{true, true, false, false}));
// A harness Debug kernel under an emulator runs it only on the desktop boot (no smoke=).
static_assert(BootExecRunnerEnabled(BootExecRunContext{true, true, true, true}));
static_assert(!BootExecRunnerEnabled(BootExecRunContext{true, true, true, false}));
} // namespace

int main()
{
    int failures = 0;
    int checks = 0;
    const bool values[] = {false, true};
    for (const bool debug_build : values)
    {
        for (const bool runners_built : values)
        {
            for (const bool emulator : values)
            {
                for (const bool profile_none : values)
                {
                    const bool want = debug_build && runners_built && emulator && profile_none;
                    ++checks;
                    if (BootExecRunnerEnabled(BootExecRunContext{debug_build, runners_built, emulator, profile_none}) !=
                        want)
                    {
                        std::printf("FAIL: boot runner debug=%d built=%d emu=%d none=%d\n", debug_build, runners_built,
                                    emulator, profile_none);
                        ++failures;
                    }
                }
            }
        }
    }
    if (failures == 0)
        std::printf("test_boot_exec_gate: PASS (%d checks)\n", checks);
    return failures == 0 ? 0 : 1;
}
