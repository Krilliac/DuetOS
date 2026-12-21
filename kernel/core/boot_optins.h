#pragma once

#include "util/types.h"

/*
 * DuetOS - what a boot does beyond bringing the machine up.
 *
 * Probe programs, demo listeners and test traffic exist to prove the
 * kernel works. They belong to test builds (core::kBootSelfTests) or to
 * an explicit cmdline opt-in, never to a user's boot. The decisions are
 * pure functions so tests/host/test_boot_optins.cpp can pin them.
 *
 * Context: pure, no state; callable from any context.
 */

namespace duetos::core
{

/// Manifest services (kernel/core/service.cpp) that exist only to test
/// the system: the probe programs and the demo echo daemon they talk to.
inline constexpr const char* kTestBootServices[] = {"hello_native", "nat_calc",   "nat_sysinfo", "duet-pkg",
                                                    "netd",         "netd_probe", "pty_probe"};

/// NUL-terminated string equality usable in a constant expression.
constexpr bool BootNameEquals(const char* a, const char* b)
{
    while (*a != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == *b;
}

/// Whether ServiceManagerStartAll may start the autostart service `name`.
/// `svc start <name>` is not gated by this.
constexpr bool BootServiceAutostartEnabled(const char* name, bool boot_selftests)
{
    if (boot_selftests)
        return true;
    for (const char* test_service : kTestBootServices)
    {
        if (BootNameEquals(name, test_service))
            return false;
    }
    return true;
}

} // namespace duetos::core
