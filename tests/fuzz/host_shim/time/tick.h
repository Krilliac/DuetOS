#pragma once

#include "util/types.h"

namespace duetos::time
{
// Time spent in S3 (time/timekeeper.h). TickCount() stands still meanwhile.
inline u64 g_host_sleep_ns = 0;
inline u64 BoottimeOffsetNs()
{
    return g_host_sleep_ns;
}
inline constexpr u64 kTickHz = 100;
// A host test that needs time to pass defines DUETOS_HOST_TICKS_EXTERNAL and
// supplies TickCount.
#if defined(DUETOS_HOST_TICKS_EXTERNAL)
u64 TickCount();
#else
// Frozen at 0 unless a test sets a step: then every read advances the clock,
// so a deadline loop under test terminates without a real timer.
inline u64 g_host_ticks = 0;
inline u64 g_host_tick_step = 0;
inline u64 TickCount()
{
    // The frozen clock is only read: threads under test share it.
    if (g_host_tick_step != 0)
        g_host_ticks += g_host_tick_step;
    return g_host_ticks;
}
#endif
} // namespace duetos::time
