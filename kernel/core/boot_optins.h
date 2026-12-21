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

/// Whether the mock Wi-Fi access point ("DuetOS-ISP") is registered.
/// `mockisp_flag` is `mockisp=1` on the cmdline.
constexpr bool BootMockIspEnabled(bool boot_selftests, bool mockisp_flag)
{
    return boot_selftests || mockisp_flag;
}

/// Whether the live network probe (DNS lookup, pings, HTTP GET to public
/// hosts) runs. `netsmoke_force` is `netsmoke=force` on the cmdline.
constexpr bool BootNetSmokeEnabled(bool boot_selftests, bool emulator, bool netsmoke_force)
{
    // An emulator often has no route and the probe then burns ~15 s of
    // timeouts, so even a test build needs the flag there.
    return netsmoke_force || (boot_selftests && !emulator);
}

/// Whether NIC bring-up broadcasts a marker frame to prove TX works.
constexpr bool BootNicTestFrameEnabled(bool boot_selftests)
{
    return boot_selftests;
}

/// Whether the timer IRQ prints its raw `[tick-irq]` liveness line at tick
/// `ticks` of a `tick_hz` clock: every 5 s with the serial trace on; without
/// it at 5 s (iommu-smoke.sh waits for that one) and then every 60 s.
constexpr bool BootTickHeartbeatDue(u64 ticks, u64 tick_hz, bool serial_trace)
{
    const u64 fast = 5 * tick_hz;
    if (serial_trace || ticks == fast)
        return ticks % fast == 0;
    return ticks % (60 * tick_hz) == 0;
}

/// Spellings `loglevel=` accepts on the boot command line, in LogLevel
/// order (trace first).
inline constexpr const char* kBootLogLevelShort[] = {"t", "d", "i", "w", "e"};
inline constexpr const char* kBootLogLevelLong[] = {"trace", "debug", "info", "warn", "error"};

} // namespace duetos::core
