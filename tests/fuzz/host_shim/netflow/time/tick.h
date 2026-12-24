#pragma once

// Clock for fuzz_net_flow: the harness moves it, so the TCP timers and the
// ARP wait run as they do on the machine. The shared shim has no clock.

#include "util/types.h"

extern duetos::u64 g_fuzz_tick;

namespace duetos::time
{
inline constexpr u64 kTickHz = 100;
// This machine never sleeps (time/timekeeper.h).
inline u64 BoottimeOffsetNs()
{
    return 0;
}
inline u64 TickCount()
{
    return g_fuzz_tick;
}
} // namespace duetos::time
