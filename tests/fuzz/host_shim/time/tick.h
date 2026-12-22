#pragma once

#include "util/types.h"

#include <atomic>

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
// so a deadline loop under test terminates without a real timer. Atomic, since
// tests read the clock from several threads; relaxed in TickCount, so that the
// clock does not order the threads and hide a race in the code under test.
inline std::atomic<u64> g_host_ticks{0};
inline std::atomic<u64> g_host_tick_step{0};
inline u64 TickCount()
{
    const u64 step = g_host_tick_step.load(std::memory_order_relaxed);
    if (step == 0)
        return g_host_ticks.load(std::memory_order_relaxed);
    return g_host_ticks.fetch_add(step, std::memory_order_relaxed) + step;
}
#endif
} // namespace duetos::time
