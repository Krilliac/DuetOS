// Hosted test: gate of the peexec= / elfexec= boot runners
// (kernel/core/boot_exec_gate.h, used by kernel/core/boot_bringup.cpp).
// The runners spawn an image read off a volume before login, so they run only
// under an emulator on the no-smoke= desktop boot, never on bare metal.
// The source contract that the runners actually route through this gate and
// spawn least-privilege is tools/test/check-pe-compat-disk-row.sh
// (ctest pe_compat_disk_row_contract).
#include "core/boot_exec_gate.h"

#include <cstdio>

using duetos::core::BootExecRunContext;
using duetos::core::BootExecRunnerEnabled;

namespace
{
// The reported hole: a bare-metal boot (any profile) never runs a volume image.
static_assert(!BootExecRunnerEnabled(BootExecRunContext{false, true}));
static_assert(!BootExecRunnerEnabled(BootExecRunContext{false, false}));
// Under an emulator only the harnesses' desktop boot (no smoke=) runs it.
static_assert(BootExecRunnerEnabled(BootExecRunContext{true, true}));
static_assert(!BootExecRunnerEnabled(BootExecRunContext{true, false}));
} // namespace

int main()
{
    int failures = 0;
    int checks = 0;
    const bool values[] = {false, true};
    for (const bool emulator : values)
    {
        for (const bool profile_none : values)
        {
            const bool want = emulator && profile_none;
            ++checks;
            if (BootExecRunnerEnabled(BootExecRunContext{emulator, profile_none}) != want)
            {
                std::printf("FAIL: boot runner emu=%d none=%d\n", emulator, profile_none);
                ++failures;
            }
        }
    }
    if (failures == 0)
        std::printf("test_boot_exec_gate: PASS (%d checks)\n", checks);
    return failures == 0 ? 0 : 1;
}
