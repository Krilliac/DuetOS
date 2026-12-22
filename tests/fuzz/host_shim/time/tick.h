#pragma once

#include "util/types.h"

namespace duetos::time
{
// Stands still unless a test moves it.
inline u64 g_shim_ticks = 0;

inline u64 TickCount()
{
    return g_shim_ticks;
}
} // namespace duetos::time
