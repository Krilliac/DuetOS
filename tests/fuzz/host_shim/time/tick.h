#pragma once

#include "util/types.h"

#include <atomic>

namespace duetos::time
{
inline constexpr u64 kTickHz = 100;
// A host test that needs time to pass defines DUETOS_HOST_TICKS_EXTERNAL and
// supplies TickCount.
#if defined(DUETOS_HOST_TICKS_EXTERNAL)
u64 TickCount();
#else
// Frozen at 0 unless a test sets a step: then every read advances the clock,
// so a deadline loop under test terminates without a real timer.
// Atomic: threads of a test read the clock at the same time.
inline std::atomic<u64> g_host_ticks{0};
inline u64 g_host_tick_step = 0;
inline u64 TickCount()
{
    return g_host_ticks.fetch_add(g_host_tick_step, std::memory_order_relaxed) + g_host_tick_step;
}
#endif
} // namespace duetos::time
