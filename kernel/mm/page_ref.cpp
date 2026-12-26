/*
 * DuetOS — per-physical-frame sharer counts: implementation.
 *
 * See page_ref.h for the contract. Hot-path notes:
 *   - PageRefRelease on a never-shared frame is one acquire load of the
 *     chunk pointer, one acquire load of the slot, then FreeFrame.
 *   - Shares/releases are CAS loops on a 4-byte slot. Adjacent frames share
 *     a cache line (16 slots per line); fork of a large contiguous mapping
 *     therefore touches each line once per 16 pages.
 */

#include "mm/page_ref.h"

#include "core/panic.h"
#include "mm/high_map.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "util/string.h"

namespace duetos::mm
{

namespace
{

// Counts live in chunks of 128 MiB of physical memory, allocated when the first
// frame in that range is shared. Heap use follows the RAM that is shared, not
// the highest address.
constexpr u64 kChunkFramesLog2 = 15;
constexpr u64 kChunkFrames = 1ULL << kChunkFramesLog2;
constexpr u64 kTrackedFrames = kHighMapEndPhys >> kPageSizeLog2;

// Each entry is published once with release ordering and never freed. nullptr
// means "no frame in this range has ever been shared".
constinit u32* g_chunks[kTrackedFrames >> kChunkFramesLog2] = {};

bool FrameIndex(PhysAddr frame, u64* out)
{
    if ((frame & (kPageSize - 1)) != 0 || frame == kNullFrame)
    {
        return false;
    }
    const u64 index = frame >> kPageSizeLog2;
    if (index >= kTrackedFrames)
    {
        return false;
    }
    *out = index;
    return true;
}

// The count of frame `index`, or nullptr when its chunk does not exist.
u32* SlotOrNull(u64 index)
{
    u32* chunk = __atomic_load_n(&g_chunks[index >> kChunkFramesLog2], __ATOMIC_ACQUIRE);
    return (chunk != nullptr) ? &chunk[index & (kChunkFrames - 1)] : nullptr;
}

u32* EnsureSlot(u64 index)
{
    if (u32* slot = SlotOrNull(index); slot != nullptr)
    {
        return slot;
    }
    constexpr u64 kBytes = kChunkFrames * sizeof(u32);
    auto* fresh = static_cast<u32*>(KMalloc(kBytes));
    if (fresh == nullptr)
    {
        return nullptr;
    }
    memset(fresh, 0, kBytes);
    u32* expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_chunks[index >> kChunkFramesLog2], &expected, fresh, /*weak=*/false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
    {
        // Another CPU published first; its chunk is authoritative.
        KFree(fresh);
    }
    return SlotOrNull(index);
}

} // namespace

bool PageRefShare(PhysAddr frame)
{
    u64 index = 0;
    if (!FrameIndex(frame, &index))
    {
        return false;
    }
    u32* slot = EnsureSlot(index);
    if (slot == nullptr)
    {
        return false;
    }
    u32 current = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    for (;;)
    {
        u32 next = 0;
        if (!page_ref_detail::ShareStep(current, &next))
        {
            return false;
        }
        if (__atomic_compare_exchange_n(slot, &current, next, /*weak=*/false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        {
            return true;
        }
    }
}

void PageRefRelease(PhysAddr frame)
{
    if (frame == kNullFrame)
    {
        return;
    }
    u64 index = 0;
    u32* slot = FrameIndex(frame, &index) ? SlotOrNull(index) : nullptr;
    if (slot == nullptr)
    {
        FreeFrame(frame);
        return;
    }
    u32 current = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    for (;;)
    {
        u32 next = 0;
        if (page_ref_detail::ReleaseStep(current, &next))
        {
            // Sole remaining owner. Nobody else can add a reference: only an
            // owner may share, and we are the last one.
            FreeFrame(frame);
            return;
        }
        if (__atomic_compare_exchange_n(slot, &current, next, /*weak=*/false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        {
            return;
        }
    }
}

u32 PageRefSharers(PhysAddr frame)
{
    u64 index = 0;
    u32* slot = FrameIndex(frame, &index) ? SlotOrNull(index) : nullptr;
    if (slot == nullptr)
    {
        return 0;
    }
    return __atomic_load_n(slot, __ATOMIC_ACQUIRE);
}

bool PageRefTableAvailable()
{
    for (u32* const& chunk : g_chunks)
    {
        if (__atomic_load_n(&chunk, __ATOMIC_ACQUIRE) != nullptr)
        {
            return true;
        }
    }
    return false;
}

} // namespace duetos::mm
