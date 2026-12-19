// Hosted test: gate of the peexec= / elfexec= boot runners
// (kernel/core/boot_exec_gate.h, used by kernel/core/boot_bringup.cpp).
// The runners spawn an image read off a volume before login, so they run only
// in a Debug-flavour kernel, under an emulator, on the no-smoke= desktop boot.
// arch::IsEmulator() is true in any VM, so the build flavour is what keeps a
// Release kernel deployed in a VM from honouring peexec= / elfexec=.
// The source contract that the runners actually route through this gate (with
// core::kIsDebugBuild) and spawn least-privilege is
// tools/test/check-pe-compat-disk-row.sh (ctest pe_compat_disk_row_contract).
#include "core/boot_exec_gate.h"

#include <cstdio>

using duetos::core::BootExecRunContext;
using duetos::core::BootExecRunnerEnabled;

namespace
{
// A Release kernel never runs a volume image: not in a VM, not on any profile.
static_assert(!BootExecRunnerEnabled(BootExecRunContext{false, true, true}));
static_assert(!BootExecRunnerEnabled(BootExecRunContext{false, true, false}));
static_assert(!BootExecRunnerEnabled(BootExecRunContext{false, false, true}));
// A bare-metal boot (any profile) never runs one either.
static_assert(!BootExecRunnerEnabled(BootExecRunContext{true, false, true}));
static_assert(!BootExecRunnerEnabled(BootExecRunContext{true, false, false}));
// A Debug kernel under an emulator runs it only on the harnesses' desktop boot (no smoke=).
static_assert(BootExecRunnerEnabled(BootExecRunContext{true, true, true}));
static_assert(!BootExecRunnerEnabled(BootExecRunContext{true, true, false}));
} // namespace

int main()
{
    int failures = 0;
    int checks = 0;
    const bool values[] = {false, true};
    for (const bool debug_build : values)
    {
        for (const bool emulator : values)
        {
            for (const bool profile_none : values)
            {
                const bool want = debug_build && emulator && profile_none;
                ++checks;
                if (BootExecRunnerEnabled(BootExecRunContext{debug_build, emulator, profile_none}) != want)
                {
                    std::printf("FAIL: boot runner debug=%d emu=%d none=%d\n", debug_build, emulator, profile_none);
                    ++failures;
                }
            }
        }
    }
    if (failures == 0)
        std::printf("test_boot_exec_gate: PASS (%d checks)\n", checks);
    return failures == 0 ? 0 : 1;
}
