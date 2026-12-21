/*
 * DuetOS — DMA-coherent buffer allocation (v0).
 *
 * See `dma.h` for the public contract and the design rationale
 * (cached direct-map alias on x86_64; cache-maintenance hooks are
 * compiler barriers because PCIe snoops the CPU's caches).
 */

#include "mm/dma.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/zone.h"

#if defined(DUETOS_HOST_TEST)
#include <mutex>
#include <thread>
#else
#include "sync/spinlock.h"
#endif

#if defined(__aarch64__)
#include "arch/aarch64/cache.h"
#endif

namespace duetos::mm
{

namespace
{

// ---- Per-device registry (DP-20) -----------------------------------------
//
// Slot lifecycle under g_dma_registry_lock: free -> in_use (attach) ->
// free (detach OK) | quarantined (detach failed; never reused).
// Range-entry lifecycle: free -> pending (map in flight, invisible) ->
// live (visible to DmaRangeIsMapped) -> unmapping (invisible) -> free |
// stuck (unmap failed; invisible to readers but kept so a later free of the
// same range is refused). Every visible change happens inside the device's
// sequence-count window so lock-free readers retry instead of tearing.

enum : u8
{
    kRangeFree = 0,
    kRangePending = 1,
    kRangeLive = 2,
    kRangeUnmapping = 3,
    kRangeStuck = 4,
};

constinit DmaDevice g_dma_devices[kDmaMaxDevices]{};
// Per-slot concurrency metadata guarded by g_dma_registry_lock (gm:s27:00):
//   - g_dma_slot_in_flight[i]: active DmaMapRange / DmaUnmapRange calls whose
//     IOMMU backend call is running outside g_dma_registry_lock.
//   - g_dma_slot_gen[i]: monotonic slot generation incremented on every attach
//     allocation and detach release so a stale holder never mutates a reused
//     slot.
constinit u32 g_dma_slot_in_flight[kDmaMaxDevices]{};
constinit u64 g_dma_slot_gen[kDmaMaxDevices]{};
constinit const DmaIommuOps* g_dma_iommu_ops = nullptr;

inline u32 SlotIndex(const DmaDevice& dev)
{
    return static_cast<u32>(&dev - g_dma_devices);
}

void WaitYield()
{
#if defined(DUETOS_HOST_TEST)
    std::this_thread::yield();
#elif defined(__x86_64__)
    asm volatile("pause" ::: "memory");
#elif defined(__aarch64__)
    asm volatile("yield" ::: "memory");
#else
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
#endif
}

#if defined(DUETOS_HOST_TEST)
std::mutex g_dma_registry_lock;
#define DMA_REGISTRY_GUARD() std::lock_guard<std::mutex> dma_guard_(g_dma_registry_lock)
#else
constinit sync::SpinLock g_dma_registry_lock{};
#define DMA_REGISTRY_GUARD() sync::SpinLockGuard dma_guard_(g_dma_registry_lock)
#endif

const DmaIommuOps* LoadOps()
{
    return __atomic_load_n(&g_dma_iommu_ops, __ATOMIC_ACQUIRE);
}

u16 EncodeBdf(u8 bus, u8 dev, u8 func)
{
    return static_cast<u16>((static_cast<u16>(bus) << 8u) | (static_cast<u16>(dev & 0x1Fu) << 3u) |
                            static_cast<u16>(func & 0x7u));
}

// Round [phys, phys+bytes) out to whole pages. False on zero length or overflow.
bool PageSpan(PhysAddr phys, u64 bytes, u64* start, u64* end)
{
    if (bytes == 0 || phys > (~0ULL - bytes))
        return false;
    const u64 raw_end = phys + bytes;
    if (raw_end > (~0ULL - (kPageSize - 1)))
        return false;
    *start = phys & ~(kPageSize - 1);
    *end = (raw_end + kPageSize - 1) & ~(kPageSize - 1);
    return true;
}

// Writer half of the per-device sequence count. Caller holds the registry lock.
void SeqWriteBegin(DmaDevice& d)
{
    __atomic_store_n(&d.seq, d.seq + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
}

void SeqWriteEnd(DmaDevice& d)
{
    __atomic_store_n(&d.seq, d.seq + 1u, __ATOMIC_RELEASE);
}

void SetEntry(DmaRangeEntry& e, u64 start, u64 end, u8 state)
{
    __atomic_store_n(&e.start, start, __ATOMIC_RELAXED);
    __atomic_store_n(&e.end, end, __ATOMIC_RELAXED);
    __atomic_store_n(&e.state, state, __ATOMIC_RELAXED);
}

// Readers: is `cur` inside a live entry? Returns that entry's end or 0.
u64 LiveEntryCovering(const DmaDevice& d, u64 cur)
{
    for (u32 i = 0; i < kDmaDeviceMaxRanges; ++i)
    {
        const DmaRangeEntry& e = d.ranges[i];
        if (__atomic_load_n(&e.state, __ATOMIC_RELAXED) != kRangeLive)
            continue;
        const u64 s = __atomic_load_n(&e.start, __ATOMIC_RELAXED);
        const u64 en = __atomic_load_n(&e.end, __ATOMIC_RELAXED);
        if (cur >= s && cur < en)
            return en;
    }
    return 0;
}

// DmaRangeIsMapped retry bound. ~4M pause-spins is tens of milliseconds:
// far longer than any registry-lock hold (and than a host-test writer's
// preemption), short enough not to stall a panic dump noticeably.
constexpr u32 kSeqReadMaxAttempts = 1u << 22;

void CpuRelax()
{
#if defined(__x86_64__)
    asm volatile("pause" ::: "memory");
#elif defined(__aarch64__)
    asm volatile("yield" ::: "memory");
#else
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
#endif
}

// Integer compare: relational comparison of a pointer that may not point into
// g_dma_devices is unspecified in C++, the uptr compare is well defined.
bool SlotOwnedBy(const DmaDevice& d)
{
    const uptr p = reinterpret_cast<uptr>(&d);
    const uptr base = reinterpret_cast<uptr>(&g_dma_devices[0]);
    return p >= base && p < base + sizeof(g_dma_devices) && ((p - base) % sizeof(DmaDevice)) == 0;
}

// Per-zone physical-address ceiling. Shares `kZoneDmaCeiling` /
// `kZoneDma32Ceiling` from `mm/zone.h` with `mm::AllocateZoneFrame` so
// DMA-coherent allocations honour the exact same window. Runtime
// enforcement lives in `AllocateZoneFrame`'s `KASSERT_WITH_VALUE`
// (`zone.cpp`) and `AllocDmaCoherent`'s ceiling check below.
PhysAddr ZoneMaxPhys(Zone z)
{
    switch (z)
    {
    case Zone::Dma:
        return kZoneDmaCeiling;
    case Zone::Dma32:
        return kZoneDma32Ceiling;
    case Zone::Normal:
        return 0; // no ceiling
    case Zone::Mmio:
    default:
        return 0; // unused — Mmio rejected before this is consulted
    }
}

u64 PagesForBytes(u64 bytes)
{
    return (bytes + kPageSize - 1) >> kPageSizeLog2;
}

void ZeroBuffer(void* virt, u64 bytes)
{
    auto* p = static_cast<u8*>(virt);
    for (u64 i = 0; i < bytes; ++i)
        p[i] = 0;
}

} // namespace

::duetos::core::Result<DmaBuffer> AllocDmaCoherent(u64 bytes, Zone zone)
{
    if (bytes == 0)
    {
        KLOG_WARN("mm/dma", "AllocDmaCoherent: zero-byte request rejected");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if (static_cast<u32>(zone) >= static_cast<u32>(Zone::Count))
    {
        KLOG_WARN_V("mm/dma", "AllocDmaCoherent: invalid zone enumerator", static_cast<u64>(zone));
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if (zone == Zone::Mmio)
    {
        // Mmio has no backing pool by design (matches AllocateZoneFrame).
        KLOG_TRACE("mm/dma", "AllocDmaCoherent: Mmio zone has no backing pool");
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    const u64 pages = PagesForBytes(bytes);
    const u64 rounded = pages << kPageSizeLog2;
    const PhysAddr max_phys = ZoneMaxPhys(zone);

    auto phys_r = AllocateContiguousFramesInRange(pages, max_phys);
    if (!phys_r)
    {
        KLOG_WARN_S("mm/dma", "AllocDmaCoherent: no in-range contiguous run", "zone", ZoneName(zone));
        return ::duetos::core::Err{phys_r.error()};
    }
    const PhysAddr phys = phys_r.value();

    // Sanity-pin the zone ceiling. The frame allocator already
    // promised this when max_phys was non-zero, but the assertion
    // costs nothing and would catch a regression in the search loop
    // before a device DMAs to memory it can't address.
    if (max_phys != 0 && (phys + rounded) > max_phys)
    {
        core::PanicWithValue("mm/dma", "AllocDmaCoherent: run violates zone ceiling", phys + rounded);
    }

    void* virt = PhysToVirt(phys);
    ZeroBuffer(virt, rounded);

    KLOG_TRACE_V("mm/dma", "AllocDmaCoherent: granted phys", phys);
    return DmaBuffer{phys, virt, rounded, zone, nullptr};
}

void FreeDmaCoherent(const DmaBuffer& buf)
{
    if (buf.phys == kNullFrame || buf.bytes == 0)
        return;
    if (buf.owner != nullptr)
    {
        // Unmap (and wait for the IOTLB flush) before the frames can be
        // handed to anyone else. NotFound means no domain of this device maps
        // the range any more (detached cleanly, never mapped, or a failed map
        // whose rollback succeeded): safe. Busy (another thread is mid-unmap)
        // and every IOMMU error mean the device may still reach it: leak.
        auto r = DmaUnmapRange(*buf.owner, buf.phys, buf.bytes);
        if (!r.has_value() && r.error() != ::duetos::core::ErrorCode::NotFound)
        {
            KLOG_WARN_V("mm/dma",
                        "FreeDmaCoherent: unmap failed; frames leaked so the device cannot reach reused memory",
                        buf.phys);
            return;
        }
    }
    const u64 pages = PagesForBytes(buf.bytes);
    FreeContiguousFrames(buf.phys, pages);
    KLOG_TRACE_V("mm/dma", "FreeDmaCoherent: returned phys", buf.phys);
}

void DmaSetIommuOps(const DmaIommuOps* ops)
{
    __atomic_store_n(&g_dma_iommu_ops, ops, __ATOMIC_RELEASE);
}

::duetos::core::Result<DmaDevice*> DmaDeviceAttach(u16 segment, u8 bus, u8 dev, u8 func, const char* tag,
                                                   bool* created_out)
{
    if (created_out != nullptr)
        *created_out = false;
    if (dev >= 32u || func >= 8u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u16 bdf = EncodeBdf(bus, dev, func);
    const DmaIommuOps* ops = LoadOps();

    DmaDevice* slot = nullptr;
    {
        DMA_REGISTRY_GUARD();
        DmaDevice* free_slot = nullptr;
        for (u32 i = 0; i < kDmaMaxDevices; ++i)
        {
            DmaDevice& d = g_dma_devices[i];
            if (d.in_use && d.segment == segment && d.bdf == bdf)
            {
                if (d.quarantined)
                    return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
                // A detach in flight releases this slot when it finishes; handing
                // it out now would let the caller's maps land in whatever device
                // claims the slot next.
                if (d.attaching || d.detaching)
                    return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
                return &d; // idempotent: driver restart re-attaches the same slot
            }
            if (!d.in_use && free_slot == nullptr)
                free_slot = &d;
        }
        if (free_slot == nullptr)
        {
            KLOG_WARN_V("mm/dma", "DmaDeviceAttach: registry full; driver must not bind", bdf);
            return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
        }
        // Claim the slot now (not yet isolated) so a concurrent attach of the
        // same BDF returns it instead of taking a second slot.
        // Identity fields are read lock-free by DmaDeviceNoteFault: store them
        // atomically and publish in_use last.
        __atomic_store_n(&free_slot->isolated, false, __ATOMIC_RELAXED);
        free_slot->quarantined = false;
        free_slot->detaching = false;
        free_slot->attaching = (ops != nullptr);
        __atomic_store_n(&free_slot->segment, segment, __ATOMIC_RELAXED);
        __atomic_store_n(&free_slot->bdf, bdf, __ATOMIC_RELAXED);
        __atomic_store_n(&free_slot->tag, tag, __ATOMIC_RELAXED);
        free_slot->domain_id = 0;
        __atomic_store_n(&free_slot->fault_count, 0ULL, __ATOMIC_RELAXED);
        for (u32 r = 0; r < kDmaDeviceMaxRanges; ++r)
            SetEntry(free_slot->ranges[r], 0, 0, kRangeFree);
        const u32 slot_i = SlotIndex(*free_slot);
        ++g_dma_slot_gen[slot_i];
        g_dma_slot_in_flight[slot_i] = 0u;
        __atomic_store_n(&free_slot->in_use, true, __ATOMIC_RELEASE);
        slot = free_slot;
    }

    if (ops == nullptr)
    {
        if (created_out != nullptr)
            *created_out = true;
        return slot; // no isolating IOMMU: bookkeeping only
    }

    auto dom = ops->attach(segment, bus, dev, func, tag);
    if (!dom.has_value())
    {
        DMA_REGISTRY_GUARD();
        slot->attaching = false;
        __atomic_store_n(&slot->in_use, false, __ATOMIC_RELEASE);
        return ::duetos::core::Err{dom.error()};
    }
    {
        DMA_REGISTRY_GUARD();
        slot->attaching = false;
        slot->domain_id = dom.value();
        // Publish isolation last: from here on DmaRangeIsMapped consults the
        // range table instead of answering "reachable".
        __atomic_store_n(&slot->isolated, true, __ATOMIC_RELEASE);
    }
    if (created_out != nullptr)
        *created_out = true;
    return slot;
}

void DmaDeviceDetach(DmaDevice* dev)
{
    if (dev == nullptr || !SlotOwnedBy(*dev))
        return;
    const u32 dev_idx = SlotIndex(*dev);
    const DmaIommuOps* ops = LoadOps();

    // Snapshot and hide every live range; mark them unmapping. Setting
    // `detaching = true` rejects any new DmaMapRange / DmaDeviceAttach and
    // causes any already in-flight DmaMapRange to roll back on lock re-entry
    // (gm:s27:00).
    u64 starts[kDmaDeviceMaxRanges];
    u64 ends[kDmaDeviceMaxRanges];
    u32 idx[kDmaDeviceMaxRanges];
    u32 n = 0;
    bool isolated = false;
    u16 domain = 0;
    {
        DMA_REGISTRY_GUARD();
        if (!dev->in_use || dev->quarantined || dev->attaching || dev->detaching)
            return;
        // Held until the slot is released or quarantined below: attach of this
        // BDF answers Busy and new maps are refused meanwhile.
        dev->detaching = true;
        isolated = dev->isolated;
        domain = dev->domain_id;
        SeqWriteBegin(*dev);
        for (u32 i = 0; i < kDmaDeviceMaxRanges; ++i)
        {
            DmaRangeEntry& e = dev->ranges[i];
            if (e.state != kRangeLive)
                continue;
            starts[n] = e.start;
            ends[n] = e.end;
            idx[n] = i;
            ++n;
            __atomic_store_n(&e.state, kRangeUnmapping, __ATOMIC_RELAXED);
        }
        SeqWriteEnd(*dev);
    }

    // Wait for every pre-existing in-flight DmaMapRange / DmaUnmapRange on
    // this slot to complete its backend call and update its range entry BEFORE
    // calling ops->detach(domain) or releasing/reusing the slot (gm:s27:00).
    for (;;)
    {
        {
            DMA_REGISTRY_GUARD();
            if (g_dma_slot_in_flight[dev_idx] == 0u)
                break;
        }
        WaitYield();
    }

    // Isolated with no ops table: nothing can tear the domain down, so treat
    // it as a failed teardown (quarantine) rather than free into it.
    bool failed = isolated && ops == nullptr;
    if (isolated && ops != nullptr)
    {
        for (u32 k = 0; k < n; ++k)
        {
            auto r = ops->unmap(domain, starts[k], ends[k] - starts[k]);
            DMA_REGISTRY_GUARD();
            if (r.has_value())
            {
                SetEntry(dev->ranges[idx[k]], 0, 0, kRangeFree);
            }
            else
            {
                __atomic_store_n(&dev->ranges[idx[k]].state, kRangeStuck, __ATOMIC_RELAXED);
                failed = true;
            }
        }
        // Check if any in-flight map rollback or unmap left a range stuck
        // while we drained: if so, the device may still reach that memory, so
        // quarantine rather than destroying/reusing the domain.
        if (!failed)
        {
            DMA_REGISTRY_GUARD();
            for (u32 i = 0; i < kDmaDeviceMaxRanges; ++i)
            {
                if (dev->ranges[i].state != kRangeFree)
                {
                    failed = true;
                    break;
                }
            }
        }
        if (!failed)
        {
            auto r = ops->detach(domain);
            failed = !r.has_value();
        }
    }

    DMA_REGISTRY_GUARD();
    if (!failed)
    {
        for (u32 i = 0; i < kDmaDeviceMaxRanges; ++i)
        {
            if (dev->ranges[i].state == kRangeStuck)
            {
                failed = true;
                break;
            }
        }
    }
    if (failed)
    {
        // The device may still reach memory through its domain: keep the
        // slot (and its stuck ranges) forever so nothing is freed into it.
        dev->quarantined = true;
        dev->detaching = false;
        KLOG_WARN_V("mm/dma", "DmaDeviceDetach: IOMMU teardown failed; device quarantined", dev->bdf);
        return;
    }
    for (u32 i = 0; i < kDmaDeviceMaxRanges; ++i)
        SetEntry(dev->ranges[i], 0, 0, kRangeFree);
    ++g_dma_slot_gen[dev_idx];
    __atomic_store_n(&dev->isolated, false, __ATOMIC_RELEASE);
    __atomic_store_n(&dev->in_use, false, __ATOMIC_RELEASE);
    dev->domain_id = 0;
    dev->detaching = false;
}

::duetos::core::Result<void> DmaMapRange(DmaDevice& dev, PhysAddr phys, u64 bytes, bool write)
{
    u64 start = 0;
    u64 end = 0;
    if (!SlotOwnedBy(dev) || !PageSpan(phys, bytes, &start, &end))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 dev_idx = SlotIndex(dev);
    u32 slot_idx = kDmaDeviceMaxRanges;
    bool isolated = false;
    u16 domain = 0;
    u64 gen = 0;
    {
        DMA_REGISTRY_GUARD();
        if (!dev.in_use || dev.quarantined || dev.attaching || dev.detaching)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        for (u32 i = 0; i < kDmaDeviceMaxRanges; ++i)
        {
            if (dev.ranges[i].state == kRangeFree)
            {
                slot_idx = i;
                break;
            }
        }
        if (slot_idx == kDmaDeviceMaxRanges)
        {
            KLOG_WARN_V("mm/dma", "DmaMapRange: per-device range table full; map refused", dev.bdf);
            return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
        }
        // Reserve invisibly: readers ignore pending entries. Pin the slot
        // against DmaDeviceDetach teardown until this operation finishes.
        SetEntry(dev.ranges[slot_idx], start, end, kRangePending);
        isolated = dev.isolated;
        domain = dev.domain_id;
        gen = g_dma_slot_gen[dev_idx];
        ++g_dma_slot_in_flight[dev_idx];
    }

    const DmaIommuOps* ops = LoadOps();
    if (isolated && ops != nullptr)
    {
        auto r = ops->map(domain, start, end - start, write);
        if (!r.has_value())
        {
            // The error may come after the leaf entries were written (a failed
            // IOTLB flush, a partial multi-page map), so the device may already
            // reach part of the range. Roll it back; only a successful unmap
            // frees the entry. A failed rollback leaves it stuck, so the
            // caller's DmaUnmapRange / FreeDmaCoherent retries the unmap and
            // leaks the memory instead of freeing it into the device's reach.
            auto rollback = ops->unmap(domain, start, end - start);
            DMA_REGISTRY_GUARD();
            if (dev.in_use && g_dma_slot_gen[dev_idx] == gen)
            {
                if (rollback.has_value())
                {
                    SetEntry(dev.ranges[slot_idx], 0, 0, kRangeFree);
                }
                else
                {
                    __atomic_store_n(&dev.ranges[slot_idx].state, kRangeStuck, __ATOMIC_RELAXED);
                    KLOG_WARN_V("mm/dma", "DmaMapRange: map failed and rollback unmap failed; range kept stuck", start);
                }
            }
            if (g_dma_slot_in_flight[dev_idx] > 0u)
                --g_dma_slot_in_flight[dev_idx];
            return ::duetos::core::Err{r.error()};
        }
    }

    bool raced_detach = false;
    {
        DMA_REGISTRY_GUARD();
        if (!dev.in_use || dev.quarantined || dev.detaching || g_dma_slot_gen[dev_idx] != gen)
        {
            raced_detach = true;
            if (dev.in_use && g_dma_slot_gen[dev_idx] == gen)
                __atomic_store_n(&dev.ranges[slot_idx].state, kRangeUnmapping, __ATOMIC_RELAXED);
        }
        else
        {
            SeqWriteBegin(dev);
            __atomic_store_n(&dev.ranges[slot_idx].state, kRangeLive, __ATOMIC_RELAXED);
            SeqWriteEnd(dev);
            if (g_dma_slot_in_flight[dev_idx] > 0u)
                --g_dma_slot_in_flight[dev_idx];
            return {};
        }
    }

    // DmaDeviceDetach began while ops->map was in flight (gm:s27:00). Keep
    // g_dma_slot_in_flight pinned while rolling back the mapping so detach
    // cannot destroy or reuse the domain/slot before rollback completes.
    if (raced_detach)
    {
        bool unmap_ok = !isolated;
        if (isolated && ops != nullptr)
            unmap_ok = ops->unmap(domain, start, end - start).has_value();
        DMA_REGISTRY_GUARD();
        if (dev.in_use && g_dma_slot_gen[dev_idx] == gen)
        {
            if (unmap_ok)
                SetEntry(dev.ranges[slot_idx], 0, 0, kRangeFree);
            else
                __atomic_store_n(&dev.ranges[slot_idx].state, kRangeStuck, __ATOMIC_RELAXED);
        }
        if (g_dma_slot_in_flight[dev_idx] > 0u)
            --g_dma_slot_in_flight[dev_idx];
    }
    return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
}

::duetos::core::Result<void> DmaUnmapRange(DmaDevice& dev, PhysAddr phys, u64 bytes)
{
    u64 start = 0;
    u64 end = 0;
    if (!SlotOwnedBy(dev) || !PageSpan(phys, bytes, &start, &end))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 dev_idx = SlotIndex(dev);
    u32 slot_idx = kDmaDeviceMaxRanges;
    bool isolated = false;
    u16 domain = 0;
    u64 gen = 0;
    {
        DMA_REGISTRY_GUARD();
        if (!dev.in_use)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        bool in_flight = false;
        for (u32 i = 0; i < kDmaDeviceMaxRanges; ++i)
        {
            const DmaRangeEntry& e = dev.ranges[i];
            if (e.start != start || e.end != end)
                continue;
            if (e.state == kRangeLive || (e.state == kRangeStuck && !dev.detaching))
            {
                slot_idx = i;
                break;
            }
            if (e.state == kRangePending || e.state == kRangeUnmapping || (e.state == kRangeStuck && dev.detaching))
                in_flight = true;
        }
        if (slot_idx == kDmaDeviceMaxRanges)
        {
            // A map or unmap of this exact range is running on another thread
            // (DmaDeviceDetach marks every live range unmapping before it
            // starts): the hardware state is unsettled, so never report the
            // NotFound that callers read as "safe to free".
            return ::duetos::core::Err{in_flight ? ::duetos::core::ErrorCode::Busy
                                                 : ::duetos::core::ErrorCode::NotFound};
        }
        // Hide from readers before the hardware unmap starts and pin the slot
        // against DmaDeviceDetach until this unmap completes (gm:s27:00).
        SeqWriteBegin(dev);
        __atomic_store_n(&dev.ranges[slot_idx].state, kRangeUnmapping, __ATOMIC_RELAXED);
        SeqWriteEnd(dev);
        isolated = dev.isolated;
        domain = dev.domain_id;
        gen = g_dma_slot_gen[dev_idx];
        ++g_dma_slot_in_flight[dev_idx];
    }

    const DmaIommuOps* ops = LoadOps();
    if (isolated)
    {
        // An isolated device whose ops table is gone may still have this range
        // in its page tables: without a hardware unmap the frames must not be
        // handed back, so the range stays stuck exactly as on a failed unmap.
        auto r = ops != nullptr
                     ? ops->unmap(domain, start, end - start)
                     : ::duetos::core::Result<void>{::duetos::core::Err{::duetos::core::ErrorCode::BadState}};
        if (!r.has_value())
        {
            {
                DMA_REGISTRY_GUARD();
                if (dev.in_use && g_dma_slot_gen[dev_idx] == gen)
                    __atomic_store_n(&dev.ranges[slot_idx].state, kRangeStuck, __ATOMIC_RELAXED);
                if (g_dma_slot_in_flight[dev_idx] > 0u)
                    --g_dma_slot_in_flight[dev_idx];
            }
            // NotFound is reserved for the registry's own "no such range"
            // answer, which callers (FreeDmaCoherent, AllocDmaCoherent's map
            // rollback) read as "safe to free". A failed hardware unmap never
            // means that, whatever code the IOMMU backend chose, so it is
            // reported as IoError and the range stays stuck (frames leaked).
            const ::duetos::core::ErrorCode hw_error =
                r.error() == ::duetos::core::ErrorCode::NotFound ? ::duetos::core::ErrorCode::IoError : r.error();
            return ::duetos::core::Err{hw_error};
        }
    }

    DMA_REGISTRY_GUARD();
    if (dev.in_use && g_dma_slot_gen[dev_idx] == gen)
        SetEntry(dev.ranges[slot_idx], 0, 0, kRangeFree);
    if (g_dma_slot_in_flight[dev_idx] > 0u)
        --g_dma_slot_in_flight[dev_idx];
    return {};
}

::duetos::core::Result<DmaBuffer> AllocDmaCoherent(DmaDevice& dev, u64 bytes, Zone zone)
{
    if (!SlotOwnedBy(dev))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    auto r = AllocDmaCoherent(bytes, zone);
    if (!r.has_value())
        return r;
    DmaBuffer buf = r.value();
    buf.owner = &dev;
    auto m = DmaMapRange(dev, buf.phys, buf.bytes, /*write=*/true);
    if (!m.has_value())
    {
        // Free through the owner: the registry answers NotFound (frames
        // returned) when DmaMapRange's rollback proved nothing is reachable,
        // and keeps the range stuck (frames leaked) when it could not.
        FreeDmaCoherent(buf);
        return ::duetos::core::Err{m.error()};
    }
    return buf;
}

bool DmaRangeIsMapped(const DmaDevice& dev, PhysAddr phys, u64 bytes)
{
    if (!SlotOwnedBy(dev) || bytes == 0 || phys > (~0ULL - bytes))
        return false;
    if (!__atomic_load_n(&dev.isolated, __ATOMIC_ACQUIRE))
        return true;
    const u64 end = phys + bytes;
    // Bounded: a writer holds the registry lock only briefly, but in panic
    // context the CPU inside the window may be frozen forever. Failing closed
    // ("not mapped") makes the caller bounce or refuse instead of hanging.
    for (u32 attempt = 0; attempt < kSeqReadMaxAttempts; ++attempt)
    {
        const u32 seq0 = __atomic_load_n(&dev.seq, __ATOMIC_ACQUIRE);
        if ((seq0 & 1u) != 0u)
        {
            CpuRelax();
            continue;
        }
        bool covered = true;
        u64 cur = phys;
        // Each step lands on a distinct entry's end, so at most
        // kDmaDeviceMaxRanges steps can make progress.
        for (u32 step = 0; step <= kDmaDeviceMaxRanges && cur < end; ++step)
        {
            const u64 next = LiveEntryCovering(dev, cur);
            if (next == 0)
            {
                covered = false;
                break;
            }
            cur = next;
        }
        if (cur < end)
            covered = false;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&dev.seq, __ATOMIC_RELAXED) == seq0)
            return covered;
    }
    return false;
}

bool DmaDeviceIsolated(const DmaDevice& dev)
{
    return SlotOwnedBy(dev) && __atomic_load_n(&dev.isolated, __ATOMIC_ACQUIRE);
}

const char* DmaDeviceNoteFault(u16 segment, u16 bdf, u64* count_out)
{
    if (count_out != nullptr)
        *count_out = 0;
    // Lock-free scan: slot identity fields only change under the registry
    // lock while the slot is not yet (or no longer) published as in_use.
    for (u32 i = 0; i < kDmaMaxDevices; ++i)
    {
        DmaDevice& d = g_dma_devices[i];
        if (!__atomic_load_n(&d.in_use, __ATOMIC_ACQUIRE))
            continue;
        if (__atomic_load_n(&d.segment, __ATOMIC_RELAXED) != segment ||
            __atomic_load_n(&d.bdf, __ATOMIC_RELAXED) != bdf)
            continue;
        const u64 n = __atomic_add_fetch(&d.fault_count, 1ULL, __ATOMIC_RELAXED);
        if (count_out != nullptr)
            *count_out = n;
        return __atomic_load_n(&d.tag, __ATOMIC_RELAXED);
    }
    return nullptr;
}

#if defined(DUETOS_HOST_TEST)
void DmaResetForHostTest()
{
    DMA_REGISTRY_GUARD();
    for (u32 i = 0; i < kDmaMaxDevices; ++i)
    {
        g_dma_devices[i] = DmaDevice{};
        g_dma_slot_in_flight[i] = 0u;
        g_dma_slot_gen[i] = 0ULL;
    }
    __atomic_store_n(&g_dma_iommu_ops, static_cast<const DmaIommuOps*>(nullptr), __ATOMIC_RELEASE);
}
#endif

#if defined(__aarch64__)

namespace
{

// Clamp [offset, offset+len) to the buffer; returns false if empty.
bool DmaSyncWindow(const DmaBuffer& buf, u64 offset, u64 len, u8** out_va, u64* out_len)
{
    if (buf.virt == nullptr || offset >= buf.bytes || len == 0)
        return false;
    const u64 avail = buf.bytes - offset;
    *out_va = static_cast<u8*>(buf.virt) + offset;
    *out_len = (len < avail) ? len : avail;
    return true;
}

} // namespace

void DmaSyncForDevice(const DmaBuffer& buf, u64 offset, u64 len)
{
    // AArch64 DMA masters are not assumed to snoop the CPU caches: clean
    // every D-cache line of the window to the Point of Coherency (DC CVAC
    // by CTR_EL0.DminLine stride, then DSB SY) so the device observes the
    // CPU's writes. Also correct for device-to-memory buffers: no dirty
    // line can later be evicted on top of the DMA'd data.
    u8* va = nullptr;
    u64 n = 0;
    if (!DmaSyncWindow(buf, offset, len, &va, &n))
    {
        asm volatile("dsb sy" ::: "memory");
        return;
    }
    arch::aarch64::DcacheCleanRange(va, n);
}

void DmaSyncForCpu(const DmaBuffer& buf, u64 offset, u64 len)
{
    // Discard any (possibly speculatively refilled) stale lines so CPU
    // reads observe what the device wrote: DC IVAC for whole lines,
    // DC CIVAC for partial edge lines (bytes outside the window that
    // share a line are preserved), then DSB SY.
    u8* va = nullptr;
    u64 n = 0;
    if (!DmaSyncWindow(buf, offset, len, &va, &n))
    {
        asm volatile("dsb sy" ::: "memory");
        return;
    }
    arch::aarch64::DcacheInvalidateRange(va, n);
}

#else

void DmaSyncForDevice(const DmaBuffer& buf, u64 offset, u64 len)
{
    (void)buf;
    (void)offset;
    (void)len;
    // x86_64 PCIe is cache-coherent; no clflush / clflushopt is
    // required for the device to observe CPU writes. mfence is the
    // strongest store-store barrier the kernel needs here.
    // (The AArch64 build takes the DC CVAC branch above.)
    asm volatile("mfence" ::: "memory");
}

void DmaSyncForCpu(const DmaBuffer& buf, u64 offset, u64 len)
{
    (void)buf;
    (void)offset;
    (void)len;
    // Symmetric to DmaSyncForDevice. lfence is sufficient for the
    // CPU to observe DMA-deposited bytes ordered after the device
    // posted them. (The AArch64 build takes the DC IVAC branch above.)
    asm volatile("lfence" ::: "memory");
}

#endif

void DmaSelfTest()
{
    KLOG_TRACE_SCOPE("mm/dma", "DmaSelfTest");
    KLOG_INFO("mm/dma", "self-test: alloc + write + read-back + free across zones");
    arch::SerialWrite("[mm/dma] self-test: alloc + write + read-back + free across zones\n");

    // 1) Mmio rejected with Unsupported.
    {
        auto r = AllocDmaCoherent(4096, Zone::Mmio);
        if (r.has_value())
            core::Panic("mm/dma", "self-test: Mmio alloc must be rejected");
        if (r.error() != ::duetos::core::ErrorCode::Unsupported)
            core::PanicWithValue("mm/dma", "self-test: Mmio alloc returned wrong error", static_cast<u64>(r.error()));
    }

    // 2) Zero-byte request rejected with InvalidArgument.
    {
        auto r = AllocDmaCoherent(0, Zone::Normal);
        if (r.has_value())
            core::Panic("mm/dma", "self-test: zero-byte alloc must be rejected");
        if (r.error() != ::duetos::core::ErrorCode::InvalidArgument)
            core::PanicWithValue("mm/dma", "self-test: zero-byte alloc returned wrong error",
                                 static_cast<u64>(r.error()));
    }

    // 3) Each viable zone: alloc + ceiling + write/read + free.
    const u64 dma_free = FreeFramesInRange(kZoneDmaCeiling);
    bool dma_skipped = false;
    constexpr Zone kZones[] = {Zone::Dma, Zone::Dma32, Zone::Normal};
    for (Zone z : kZones)
    {
        if (z == Zone::Dma && dma_free == 0)
        {
            // The kernel image extends past 16 MiB on every supported preset,
            // covering the entire legacy-ISA DMA window. Gate before calling
            // AllocDmaCoherent so a normal boot emits an explicit SKIP with
            // zero spurious OOM WARNs; Dma32 and Normal below remain mandatory.
            dma_skipped = true;
            arch::SerialWrite("[mm/dma] self-test SKIP (Zone::Dma: 0 free frames <16 MiB; "
                              "kernel image covers legacy ISA DMA window)\n");
            KLOG_INFO("mm/dma",
                      "self-test SKIP (Zone::Dma: 0 free frames <16 MiB; kernel image covers legacy ISA DMA window)");
            continue;
        }
        // Ask for 8 KiB so we exercise the >1 page contiguous path.
        const u64 kReq = 8 * 1024;
        auto r = AllocDmaCoherent(kReq, z);
        if (!r.has_value())
        {
            if (z == Zone::Dma && r.error() == ::duetos::core::ErrorCode::OutOfMemory)
            {
                // Frames below 16 MiB exist, but no 2-frame contiguous run is
                // available. Emit an explicit SKIP reporting the free-frame
                // count rather than blaming kernel image coverage.
                dma_skipped = true;
                arch::SerialWrite("[mm/dma] self-test SKIP (Zone::Dma: no contiguous 8 KiB run; free_frames=");
                arch::SerialWriteHex(dma_free);
                arch::SerialWrite(" <16 MiB)\n");
                KLOG_INFO_V("mm/dma", "self-test SKIP (Zone::Dma: no contiguous 8 KiB run <16 MiB; free frames)",
                            dma_free);
                continue;
            }
            core::PanicWithValue("mm/dma", "self-test: AllocDmaCoherent failed for required zone",
                                 static_cast<u64>(r.error()));
        }
        DmaBuffer buf = r.value();
        if (buf.virt == nullptr)
            core::Panic("mm/dma", "self-test: virt is null on success");
        if (buf.bytes < kReq)
            core::PanicWithValue("mm/dma", "self-test: bytes shorter than requested", buf.bytes);
        if ((buf.phys & (kPageSize - 1)) != 0)
            core::PanicWithValue("mm/dma", "self-test: phys not page-aligned", buf.phys);
        // Per-zone physical-address ceilings (phys + bytes <= kZoneDmaCeiling
        // for Dma, <= kZoneDma32Ceiling for Dma32) are enforced by
        // AllocDmaCoherent's runtime ceiling check above on every allocation,
        // including this self-test.

        // Write a marker pattern through `virt`; verify it round-trips
        // through the direct-map alias of the physical base. (For v0
        // these are the same VA — the test still proves the buffer
        // is reachable and the alloc didn't return a stale pointer.)
        auto* p = static_cast<volatile u32*>(buf.virt);
        const u32 kMarker = 0xCAFEF00Du;
        p[0] = kMarker;
        p[(buf.bytes / 4) - 1] = ~kMarker;
        DmaSyncForDevice(buf, 0, buf.bytes);

        auto* alias = static_cast<volatile u32*>(PhysToVirt(buf.phys));
        if (alias[0] != kMarker)
            core::PanicWithValue("mm/dma", "self-test: head marker mismatch through direct-map alias", alias[0]);
        if (alias[(buf.bytes / 4) - 1] != ~kMarker)
            core::PanicWithValue("mm/dma", "self-test: tail marker mismatch through direct-map alias",
                                 alias[(buf.bytes / 4) - 1]);

        DmaSyncForCpu(buf, 0, buf.bytes);
        FreeDmaCoherent(buf);
    }

    // 4) Free + re-alloc returns reusable address (proves the bitmap
    // actually reclaimed the run, not just the bookkeeping).
    {
        auto r1 = AllocDmaCoherent(kPageSize, Zone::Normal);
        if (!r1.has_value())
            core::Panic("mm/dma", "self-test: re-alloc round 1 failed");
        const PhysAddr first = r1.value().phys;
        FreeDmaCoherent(r1.value());

        auto r2 = AllocDmaCoherent(kPageSize, Zone::Normal);
        if (!r2.has_value())
            core::Panic("mm/dma", "self-test: re-alloc round 2 failed");
        // The hint-driven scan should immediately revisit the just-
        // freed slot. Pin that — drift would mean the free path
        // didn't update g_next_hint correctly.
        if (r2.value().phys != first)
            core::PanicWithValue("mm/dma", "self-test: free-then-alloc didn't reuse slot", r2.value().phys);
        FreeDmaCoherent(r2.value());
    }

    if (dma_skipped)
    {
        arch::SerialWrite("[mm/dma] self-test OK (Mmio reject + zero-byte reject + Dma32/Normal alloc/write/free + "
                          "reuse; Zone::Dma skipped).\n");
        KLOG_INFO("mm/dma", "self-test OK (Dma32/Normal verified; Zone::Dma skipped)");
    }
    else
    {
        arch::SerialWrite(
            "[mm/dma] self-test OK (Mmio reject + zero-byte reject + alloc/write/free across 3 zones + reuse).\n");
        KLOG_INFO("mm/dma", "self-test OK");
    }
}

} // namespace duetos::mm
