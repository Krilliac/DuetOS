/*
 * DuetOS — per-physical-frame sharer counts: implementation.
 *
 * See page_ref.h for the contract. Hot-path notes:
 *   - PageRefRelease on a never-shared frame is one acquire load of the
 *     table pointer, one acquire load of the slot, then FreeFrame.
 *   - Shares/releases are CAS loops on a 4-byte slot. Adjacent frames share
 *     a cache line (16 slots per line); fork of a large contiguous mapping
 *     therefore touches each line once per 16 pages.
 */

#include "mm/page_ref.h"

#include "core/panic.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "util/string.h"

namespace duetos::mm
{

namespace
{

constexpr u64 kTrackedFrames = kDirectMapBytes >> kPageSizeLog2;

// Published once with release ordering; never freed (the table outlives
// every address space). nullptr means "no frame has ever been shared".
constinit u32* g_sharers = nullptr;

u32* TableOrNull()
{
    return __atomic_load_n(&g_sharers, __ATOMIC_ACQUIRE);
}

u32* EnsureTable()
{
    u32* table = TableOrNull();
    if (table != nullptr)
    {
        return table;
    }
    const u64 bytes = kTrackedFrames * sizeof(u32);
    auto* fresh = static_cast<u32*>(KMalloc(bytes));
    if (fresh == nullptr)
    {
        return nullptr;
    }
    memset(fresh, 0, bytes);
    u32* expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_sharers, &expected, fresh, /*weak=*/false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
    {
        // Another CPU published first; its table is authoritative.
        KFree(fresh);
        return expected;
    }
    return fresh;
}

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

} // namespace

bool PageRefShare(PhysAddr frame)
{
    u64 index = 0;
    if (!FrameIndex(frame, &index))
    {
        return false;
    }
    u32* table = EnsureTable();
    if (table == nullptr)
    {
        return false;
    }
    u32 current = __atomic_load_n(&table[index], __ATOMIC_ACQUIRE);
    for (;;)
    {
        u32 next = 0;
        if (!page_ref_detail::ShareStep(current, &next))
        {
            return false;
        }
        if (__atomic_compare_exchange_n(&table[index], &current, next, /*weak=*/false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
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
    u32* table = TableOrNull();
    if (table == nullptr || !FrameIndex(frame, &index))
    {
        FreeFrame(frame);
        return;
    }
    u32 current = __atomic_load_n(&table[index], __ATOMIC_ACQUIRE);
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
        if (__atomic_compare_exchange_n(&table[index], &current, next, /*weak=*/false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
        {
            return;
        }
    }
}

u32 PageRefSharers(PhysAddr frame)
{
    u64 index = 0;
    u32* table = TableOrNull();
    if (table == nullptr || !FrameIndex(frame, &index))
    {
        return 0;
    }
    return __atomic_load_n(&table[index], __ATOMIC_ACQUIRE);
}

bool PageRefTableAvailable()
{
    return TableOrNull() != nullptr;
}

} // namespace duetos::mm
