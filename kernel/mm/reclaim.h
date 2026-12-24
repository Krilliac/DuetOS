#pragma once

#include "util/types.h"

/*
 * DuetOS - memory reclaim.
 *
 * WHAT
 *   A list of "shrinkers": caches that can give memory back. They are asked in
 *   registration order, round after round, until the caller has what it needs or
 *   nothing is left to give. After each one, empty kernel heap memory returns to
 *   the frame allocator.
 *   What counts is what the caller can use, not what a cache says it freed: a
 *   DLL copy goes back to the kernel heap, which may keep the frames.
 *
 * WHEN
 *   - The `kreclaim` thread checks once a second, four times a second when free
 *     memory is under the high watermark. Below the low watermark it reclaims
 *     until the high watermark is reached or nothing is left to give.
 *   - AllocateUserFrame (user commit, mmap, page-cache fill) reclaims before it
 *     reports that no frame is left, through ReclaimForUserFrame.
 *   - Page tables, DLL loads and program loads reclaim before they give up.
 *
 * RULES FOR A SHRINKER
 *   - scan() frees only what can be rebuilt: never dirty data, never memory
 *     somebody still uses.
 *   - scan() may run while the caller holds any sleeping lock, so it must not
 *     wait for a lock that is held while allocating memory. The page cache lock
 *     is never held across AllocateUserFrame; the compositor lock may be, so
 *     that shrinker only tries it.
 *   - scan() must not allocate.
 *
 * Context: a task that may sleep and holds no spinlock. ReclaimRun does nothing
 * anywhere else (it checks). No lock of its own: the list only grows at boot.
 */

namespace duetos::mm
{

struct ReclaimRequest
{
    u64 bytes;     // stop after this much
    bool low_only; // only memory below 1 GiB helps (heap, page tables, stacks)
};

struct Shrinker
{
    const char* name;
    u64 (*count)();                       // bytes scan() could free now; 0 skips it
    u64 (*scan)(const ReclaimRequest& r); // returns the bytes it freed
};

/// Add a shrinker. Boot only, before ReclaimStart; order is priority.
void ReclaimRegister(const Shrinker& shrinker);

/// Hook AllocateUserFrame up and start the watermark thread. Call once.
void ReclaimStart();

/// Free about `request.bytes` from the registered caches, wherever the memory
/// goes. Returns the bytes freed; 0 when nothing could be given back or the
/// context forbids it.
u64 ReclaimRun(const ReclaimRequest& request);

/// Below the low watermark, reclaim until the high one. No-op otherwise.
/// Returns false when memory is short and nothing more could be freed.
bool ReclaimToHighWatermark();

/// How long the watermark thread sleeps after ReclaimToHighWatermark returned
/// `useful`: 250 ms while free memory is under the high watermark, 1 s above it
/// (an idle machine), 10 s when nothing is left to give back.
u64 ReclaimNextLookTicks(bool useful);

/// Call before allocating a low frame in a task that may sleep: reclaims when
/// low memory is used up.
void ReclaimIfNoLowFrame();

/// KMalloc that reclaims, and tries again after each cache that gave something
/// back, before it returns nullptr.
void* KMallocReclaim(u64 bytes);

/// Bytes all reclaim runs together have freed since boot.
u64 ReclaimFreedBytes();

/// Stop ReclaimToHighWatermark (the thread and the memory-pressure rule) from
/// doing anything, so that only a failing allocation reclaims. For the boot probe.
void ReclaimSetBackgroundPaused(bool paused);

} // namespace duetos::mm
