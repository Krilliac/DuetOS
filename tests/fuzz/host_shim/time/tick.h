#pragma once

#include "util/types.h"

namespace duetos::time
{
// A host test that needs time to pass defines DUETOS_HOST_TICKS_EXTERNAL and
// supplies TickCount.
#if defined(DUETOS_HOST_TICKS_EXTERNAL)
u64 TickCount();
#else
inline u64 TickCount()
{
    return 0;
}
#endif
} // namespace duetos::time
