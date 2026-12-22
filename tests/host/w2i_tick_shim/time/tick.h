#pragma once

// Controllable tick source for test_tcp_w2i_close_mss_accept only. Shadows
// tests/fuzz/host_shim/time/tick.h (whose TickCount() is a constant 0, so no
// TCP timer deadline can ever expire) via an earlier include directory on
// that one target. Every TU of the target sees this header, so the clock is
// consistent across tcp.cpp / tcp_segment.cpp / tcp_timer.cpp / stack.cpp.
// Single-threaded test: plain variable, no synchronization.

#include "util/types.h"

namespace duetos::time
{
inline constexpr u64 kTickHz = 100;
inline u64 g_w2i_test_ticks = 0;

inline u64 TickCount()
{
    return g_w2i_test_ticks;
}

// Time spent in S3 (time/timekeeper.h): this test never sleeps.
inline u64 BoottimeOffsetNs()
{
    return 0;
}
} // namespace duetos::time
