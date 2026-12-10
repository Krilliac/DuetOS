#pragma once

/*
 * DuetOS — typed allocation over the DOM's web::Arena, for CSS and layout.
 *
 * Uses `Arena::AllocZeroed(size, align)` directly so arbitrarily large style
 * maps and display lists (bounded only by the caller's arena capacity) can be
 * allocated without a fixed scratch-buffer cap or wasted alignment slack.
 * `ArenaArray<T>` checks `sizeof(T) * n` in 64-bit arithmetic to prevent
 * wraparound under hostile counts.
 */

#include "util/types.h"
#include "web/dom.h"

namespace duetos::web
{

using duetos::u32;
using duetos::u64;

/// Carve one value-initialised T from `arena`. Returns nullptr on OOM.
template <typename T> T* ArenaNew(Arena& arena)
{
    void* mem = arena.AllocZeroed(static_cast<u32>(sizeof(T)), static_cast<u32>(alignof(T)));
    if (mem == nullptr)
    {
        return nullptr;
    }
    T* obj = static_cast<T*>(mem);
    *obj = T{};
    return obj;
}

/// Carve a zero-initialised array of `n` Ts from `arena`. Returns nullptr on
/// zero count, size overflow, or OOM.
template <typename T> T* ArenaArray(Arena& arena, u32 n)
{
    if (n == 0)
    {
        return nullptr;
    }
    const u64 totalBytes = static_cast<u64>(sizeof(T)) * static_cast<u64>(n);
    if (totalBytes > 0xFFFFFFFFull)
    {
        return nullptr;
    }
    void* mem = arena.AllocZeroed(static_cast<u32>(totalBytes), static_cast<u32>(alignof(T)));
    return static_cast<T*>(mem);
}

} // namespace duetos::web
