#include "drivers/storage/block.h"

#include "arch/x86_64/serial.h"
#include "core/boot_safety_policy.h"
#include "core/panic.h"
#include "drivers/storage/install_grant.h"
#include "drivers/storage/owned_write_registry.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/saturating.h"

namespace duetos::drivers::storage
{

namespace
{

// Capacity bumped to kBlockMaxDevices (64) to accommodate real NVMe /
// AHCI disks + partitions, RAID arrays, hot-plug re-attach cycles, and
// in-memory self-test RAM volumes across fat32/exfat/ext4/ntfs.
constexpr u32 kMaxDevices = kBlockMaxDevices;

constinit BlockSlotTable g_slots = {};
constinit sync::SpinLock g_slots_lock = {};
constinit bool g_initialised = false;
// Lock-free atomic mirror of each live slot's generation (0 when dead/unused),
// updated under g_slots_lock on every register/reattach/unregister/init so
// panic-time callers (e.g. GptFindCrashDumpRegion) can verify live generation
// without acquiring g_slots_lock.
constinit u32 g_panic_live_gen[kMaxDevices] = {};

inline void PublishPanicLiveGenLocked(u32 handle, u32 live_gen)
{
    if (handle < kMaxDevices)
        __atomic_store_n(&g_panic_live_gen[handle], live_gen, __ATOMIC_RELEASE);
}

bool ValidHandle(u32 handle)
{
    if (handle >= kMaxDevices)
        return false;
    sync::SpinLockGuard guard(g_slots_lock);
    return handle < g_slots.high_water && g_slots.entries[handle].alive;
}

bool SnapshotAliveDesc(u32 handle, BlockDesc* out)
{
    if (handle >= kMaxDevices)
        return false;
    sync::SpinLockGuard guard(g_slots_lock);
    if (handle >= g_slots.high_water || !g_slots.entries[handle].alive)
        return false;
    if (out != nullptr)
        *out = g_slots.entries[handle].desc;
    return true;
}

void InvalidateGuardsForHandleLocked(u32 handle);
// Frees `dev`'s per-device bounce buffer when no live handle names it (DP-20).
void ReleaseDeviceBounceIfUnused(mm::DmaDevice* dev);

// --- RAM-backed block device ------------------------------------------------

struct RamBlock
{
    u8* bytes; // KMalloc-backed; sector_size * sector_count bytes
    u32 sector_size;
    u64 sector_count;
    // Reference count: 1 held by the live registry slot plus 1 per in-flight
    // ReadChecked / WriteChecked / FlushChecked / DiscardChecked invocation.
    // Reclaimed outside g_slots_lock when the last reference drops.
    u32 refcount;
    // Leaf lock serializing concurrent Read / Write / Discard over `bytes`.
    // Always taken outside g_slots_lock.
    sync::SpinLock io_lock;
};

void RamBlockRef(RamBlock* dev)
{
    if (dev != nullptr)
        __atomic_fetch_add(&dev->refcount, 1u, __ATOMIC_RELAXED);
}

void RamBlockUnref(RamBlock* dev)
{
    if (dev == nullptr)
        return;
    if (__atomic_fetch_sub(&dev->refcount, 1u, __ATOMIC_ACQ_REL) == 1u)
    {
        mm::KFree(dev->bytes);
        mm::KFree(dev);
    }
}

i32 RamBlockRead(void* cookie, u64 lba, u32 count, void* buf)
{
    if (cookie == nullptr)
        return -1;
    auto* dev = static_cast<RamBlock*>(cookie);
    sync::SpinLockGuard guard(dev->io_lock);
    const u64 off = lba * dev->sector_size;
    const u64 n = u64(count) * dev->sector_size;
    const u8* src = dev->bytes + off;
    auto* dst = static_cast<u8*>(buf);
    for (u64 i = 0; i < n; ++i)
        dst[i] = src[i];
    return 0;
}

i32 RamBlockWrite(void* cookie, u64 lba, u32 count, const void* buf)
{
    if (cookie == nullptr)
        return -1;
    auto* dev = static_cast<RamBlock*>(cookie);
    sync::SpinLockGuard guard(dev->io_lock);
    const u64 off = lba * dev->sector_size;
    const u64 n = u64(count) * dev->sector_size;
    u8* dst = dev->bytes + off;
    const auto* src = static_cast<const u8*>(buf);
    for (u64 i = 0; i < n; ++i)
        dst[i] = src[i];
    return 0;
}

i32 RamBlockDiscard(void* cookie, u64 lba, u32 count)
{
    if (cookie == nullptr)
        return -1;
    // RAM disk has no media-aware deallocate concept, but treating
    // discard as "zero the range" makes the hint observable: a
    // hosted unit test can write a pattern, discard, and read
    // zeros back, exercising the FS-layer plumbing without needing
    // a real SSD. This matches NVMe's "may return zeroes" allowance
    // — callers don't depend on it, but a backend that DOES zero
    // makes the hint testable.
    auto* dev = static_cast<RamBlock*>(cookie);
    sync::SpinLockGuard guard(dev->io_lock);
    const u64 off = lba * dev->sector_size;
    const u64 n = u64(count) * dev->sector_size;
    u8* dst = dev->bytes + off;
    for (u64 i = 0; i < n; ++i)
        dst[i] = 0;
    return 0;
}

constinit const BlockOps kRamBlockOps = {
    /*.read = */ &RamBlockRead,
    /*.write = */ &RamBlockWrite,
    /*.flush = */ nullptr, // RAM disk is immediately durable; nothing to flush.
    /*.discard = */ &RamBlockDiscard,
};

struct RamBlockRefGuard
{
    RamBlock* dev = nullptr;
    RamBlockRefGuard() = default;
    ~RamBlockRefGuard() { RamBlockUnref(dev); }
    RamBlockRefGuard(const RamBlockRefGuard&) = delete;
    RamBlockRefGuard& operator=(const RamBlockRefGuard&) = delete;
    void TakeLocked(const BlockDesc& desc)
    {
        if (desc.ops == &kRamBlockOps && desc.cookie != nullptr)
        {
            dev = static_cast<RamBlock*>(desc.cookie);
            RamBlockRef(dev);
        }
    }
};

// --- Partition-view block device -----------------------------------------
//
// Translates (lba, count) on a child handle into (first_lba + lba, count)
// on a parent handle. No buffering, no caching — every I/O is a pass-through
// plus a pre-check that (lba + count) fits inside the partition span.
//
// The cookie is the value-encoded (parent handle, parent generation,
// first_lba) triple (block.h, PartitionCookieEncode); it is never
// dereferenced, so nothing is allocated for a view and nothing leaks when
// registration fails or the view is unregistered. A view whose parent
// re-attached (generation moved) refuses I/O instead of addressing the new
// disk. Kept tiny on purpose: the block layer already validates bounds
// against the view's declared sector_count before dispatch, so the wrapper
// only has to do the LBA shift.

// Internal generation-checked dispatchers (defined below); partition ops call
// these directly with `gen_mask = 0xFFFFu` so generation check, descriptor
// snapshot, bounds, and write-guard consultation execute under ONE g_slots_lock
// hold with zero TOCTOU window against parent detach/reattach.
i32 ReadChecked(u32 handle, bool check_gen, u32 expected_gen, u32 gen_mask, u64 lba, u32 count, void* buf);
i32 WriteChecked(u32 handle, bool check_gen, u32 expected_gen, u32 gen_mask, u64 lba, u32 count, const void* buf);
i32 FlushChecked(u32 handle, bool check_gen, u32 expected_gen, u32 gen_mask);
i32 DiscardChecked(u32 handle, bool check_gen, u32 expected_gen, u32 gen_mask, u64 lba, u32 count);

// Geometry of a partition view, decoded from its value cookie. Never
// dereferences `cookie`.
PartitionCookieFields PartitionFieldsOf(const void* cookie)
{
    return PartitionCookieDecode(static_cast<u64>(reinterpret_cast<uptr>(cookie)));
}

// False once the parent re-attached (generation moved) or vanished. Caller
// holds g_slots_lock.
bool PartitionParentCurrentLocked(const PartitionCookieFields& f)
{
    if (f.parent_handle >= g_slots.high_water || !g_slots.entries[f.parent_handle].alive)
        return false;
    return PartitionCookieGenMatches(f, g_slots.entries[f.parent_handle].generation);
}

i32 PartitionBlockRead(void* cookie, u64 lba, u32 count, void* buf)
{
    if (cookie == nullptr)
        return -1;
    const PartitionCookieFields f = PartitionFieldsOf(cookie);
    if (lba > ~0ULL - f.first_lba)
        return -1;
    return ReadChecked(f.parent_handle, /*check_gen=*/true, f.parent_gen16, /*gen_mask=*/0xFFFFu, f.first_lba + lba,
                       count, buf);
}

i32 PartitionBlockWrite(void* cookie, u64 lba, u32 count, const void* buf)
{
    if (cookie == nullptr)
        return -1;
    const PartitionCookieFields f = PartitionFieldsOf(cookie);
    if (lba > ~0ULL - f.first_lba)
        return -1;
    return WriteChecked(f.parent_handle, /*check_gen=*/true, f.parent_gen16, /*gen_mask=*/0xFFFFu, f.first_lba + lba,
                        count, buf);
}

i32 PartitionBlockFlush(void* cookie)
{
    if (cookie == nullptr)
        return -1;
    const PartitionCookieFields f = PartitionFieldsOf(cookie);
    return FlushChecked(f.parent_handle, /*check_gen=*/true, f.parent_gen16, /*gen_mask=*/0xFFFFu);
}

i32 PartitionBlockDiscard(void* cookie, u64 lba, u32 count)
{
    if (cookie == nullptr)
        return -1;
    const PartitionCookieFields f = PartitionFieldsOf(cookie);
    if (lba > ~0ULL - f.first_lba)
        return -1;
    return DiscardChecked(f.parent_handle, /*check_gen=*/true, f.parent_gen16, /*gen_mask=*/0xFFFFu, f.first_lba + lba,
                          count);
}

constinit const BlockOps kPartitionBlockOps = {
    /*.read = */ &PartitionBlockRead,
    /*.write = */ &PartitionBlockWrite,
    /*.flush = */ &PartitionBlockFlush,
    /*.discard = */ &PartitionBlockDiscard,
};

// Read-only variant used when the parent device exposes no write
// op. The block layer checks `BlockOps::write == nullptr` to
// populate `BlockDeviceIsWritable`, so picking the right vtable
// at create time keeps that flag accurate through the wrapper.
constinit const BlockOps kPartitionBlockOpsRO = {
    /*.read = */ &PartitionBlockRead,
    /*.write = */ nullptr,
    /*.flush = */ nullptr,
    /*.discard = */ nullptr,
};

bool IsRamBackedHandleLocked(u32 handle)
{
    u32 cur = handle;
    for (u32 depth = 0u; depth < 8u; ++depth)
    {
        if (cur >= kMaxDevices || cur >= g_slots.high_water || !g_slots.entries[cur].alive)
            return false;
        const BlockDesc& desc = g_slots.entries[cur].desc;
        if (desc.ops == &kRamBlockOps || desc.is_ram_backed)
            return true;
        if ((desc.ops == &kPartitionBlockOps || desc.ops == &kPartitionBlockOpsRO) && desc.cookie != nullptr)
        {
            cur = PartitionFieldsOf(desc.cookie).parent_handle;
            continue;
        }
        return false;
    }
    return false;
}

bool IsRamBackedHandle(u32 handle)
{
    sync::SpinLockGuard guard(g_slots_lock);
    return IsRamBackedHandleLocked(handle);
}

void LogBlockRegistered(const BlockDesc& desc, u32 h, u32 gen)
{
    arch::SerialLineGuard line;
    arch::SerialWrite("[block] registered name=");
    arch::SerialWrite(desc.name ? desc.name : "(unnamed)");
    arch::SerialWrite(" handle=");
    arch::SerialWriteHex(h);
    arch::SerialWrite(" gen=");
    arch::SerialWriteHex(gen);
    arch::SerialWrite(" sector_size=");
    arch::SerialWriteHex(desc.sector_size);
    arch::SerialWrite(" sector_count=");
    arch::SerialWriteHex(desc.sector_count);
    arch::SerialWrite(" writable=");
    arch::SerialWrite(desc.ops->write != nullptr ? "yes" : "no");
    arch::SerialWrite("\n");
}

} // namespace

bool BlockDeviceIsRamBacked(u32 handle)
{
    return IsRamBackedHandle(handle);
}

void BlockLayerInit()
{
    KLOG_TRACE_SCOPE("block", "BlockLayerInit");
    if (g_initialised)
        return;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        if (g_initialised)
            return;
        g_initialised = true;
        g_slots.Reset();
        for (u32 i = 0u; i < kMaxDevices; ++i)
            PublishPanicLiveGenLocked(i, 0u);
    }
    core::Log(core::LogLevel::Info, "block", "layer online");
}

u32 BlockDeviceRegister(const BlockDesc& desc)
{
    if (!g_initialised)
        BlockLayerInit();
    if (!BlockSlotTable::ValidDesc(desc))
    {
        core::Log(core::LogLevel::Error, "block", "invalid BlockDesc (null ops or zero dimensions)");
        return kBlockHandleInvalid;
    }
    u32 h = kBlockHandleInvalid;
    u32 gen = 0u;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        h = g_slots.Register(desc);
        if (h != kBlockHandleInvalid)
        {
            gen = g_slots.entries[h].generation;
            PublishPanicLiveGenLocked(h, gen);
        }
    }
    if (h == kBlockHandleInvalid)
    {
        core::Log(core::LogLevel::Error, "block", "registry full; cannot register device");
        return kBlockHandleInvalid;
    }

    LogBlockRegistered(desc, h, gen);
    return h;
}

namespace
{

bool BlockDeviceUnregisterImpl(u32 handle, bool check_gen, u32 expected_generation)
{
    if (handle >= kMaxDevices || (check_gen && expected_generation == 0u))
        return false;

    const char* name = nullptr;
    mm::DmaDevice* dma_device = nullptr;
    RamBlock* ram_to_release = nullptr;
    u32 gen = 0u;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        if (handle >= g_slots.high_water || !g_slots.entries[handle].alive)
            return false;
        if (check_gen && g_slots.entries[handle].generation != expected_generation)
            return false;

        // Transitively detach every descendant partition view referencing
        // `handle` (children, grandchildren, ...) to a fixed point so nested
        // views never outlive their root disk or alias reused slots, regardless
        // of slot-index order. Keep `desc` immutable until slot reuse so
        // concurrent snapshots never observe torn `{ops, cookie}` descriptors.
        bool detached[kMaxDevices] = {};
        detached[handle] = true;
        bool progress = true;
        while (progress)
        {
            progress = false;
            for (u32 i = 0u; i < g_slots.high_water; ++i)
            {
                if (detached[i] || !g_slots.entries[i].alive)
                    continue;
                const BlockDesc& child_desc = g_slots.entries[i].desc;
                if (child_desc.ops != &kPartitionBlockOps && child_desc.ops != &kPartitionBlockOpsRO)
                    continue;
                if (child_desc.cookie == nullptr)
                    continue;
                const u32 parent_h = PartitionFieldsOf(child_desc.cookie).parent_handle;
                if (parent_h < kMaxDevices && detached[parent_h])
                {
                    InvalidateGuardsForHandleLocked(i);
                    (void)g_slots.Unregister(i);
                    PublishPanicLiveGenLocked(i, 0u);
                    detached[i] = true;
                    progress = true;
                }
            }
        }

        const BlockDesc& self_desc = g_slots.entries[handle].desc;
        name = self_desc.name;
        dma_device = self_desc.dma_device;
        if (self_desc.ops == &kRamBlockOps && self_desc.cookie != nullptr)
            ram_to_release = static_cast<RamBlock*>(self_desc.cookie);
        InvalidateGuardsForHandleLocked(handle);
        (void)g_slots.Unregister(handle);
        PublishPanicLiveGenLocked(handle, 0u);
        gen = g_slots.entries[handle].generation;
    }
    if (ram_to_release != nullptr)
        RamBlockUnref(ram_to_release);
    if (dma_device != nullptr)
        ReleaseDeviceBounceIfUnused(dma_device);

    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[block] unregistered name=");
        arch::SerialWrite(name ? name : "(unnamed)");
        arch::SerialWrite(" handle=");
        arch::SerialWriteHex(handle);
        arch::SerialWrite(" gen=");
        arch::SerialWriteHex(gen);
        arch::SerialWrite("\n");
    }
    return true;
}

} // namespace

bool BlockDeviceUnregister(u32 handle)
{
    return BlockDeviceUnregisterImpl(handle, /*check_gen=*/false, 0u);
}

bool BlockDeviceUnregisterForGeneration(u32 handle, u32 expected_generation)
{
    return BlockDeviceUnregisterImpl(handle, /*check_gen=*/true, expected_generation);
}

u32 BlockDeviceReattach(u32 prev_handle, const BlockDesc& desc)
{
    if (!g_initialised)
        BlockLayerInit();
    if (!BlockSlotTable::ValidDesc(desc))
    {
        core::Log(core::LogLevel::Error, "block", "invalid BlockDesc on reattach (null ops or zero dimensions)");
        return kBlockHandleInvalid;
    }
    u32 h = kBlockHandleInvalid;
    u32 gen = 0u;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        h = g_slots.Reattach(prev_handle, desc);
        if (h != kBlockHandleInvalid)
        {
            gen = g_slots.entries[h].generation;
            PublishPanicLiveGenLocked(h, gen);
        }
    }
    if (h == kBlockHandleInvalid)
    {
        core::Log(core::LogLevel::Error, "block", "registry full; cannot reattach device");
        return kBlockHandleInvalid;
    }

    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[block] reattached name=");
        arch::SerialWrite(desc.name ? desc.name : "(unnamed)");
        arch::SerialWrite(" handle=");
        arch::SerialWriteHex(h);
        arch::SerialWrite(" gen=");
        arch::SerialWriteHex(gen);
        arch::SerialWrite(" sector_size=");
        arch::SerialWriteHex(desc.sector_size);
        arch::SerialWrite(" sector_count=");
        arch::SerialWriteHex(desc.sector_count);
        arch::SerialWrite("\n");
    }
    return h;
}

u32 BlockDeviceCount()
{
    sync::SpinLockGuard guard(g_slots_lock);
    return g_slots.high_water;
}

u32 BlockDeviceAliveCount()
{
    sync::SpinLockGuard guard(g_slots_lock);
    return g_slots.AliveCount();
}

bool BlockDeviceIsAlive(u32 handle)
{
    return ValidHandle(handle);
}

u32 BlockDeviceGeneration(u32 handle)
{
    sync::SpinLockGuard guard(g_slots_lock);
    return g_slots.Generation(handle);
}

u32 BlockDeviceLiveGenerationPanic(u32 handle)
{
    if (handle >= kMaxDevices)
        return 0u;
    return __atomic_load_n(&g_panic_live_gen[handle], __ATOMIC_ACQUIRE);
}

const char* BlockDeviceName(u32 handle)
{
    BlockDesc d{};
    if (!SnapshotAliveDesc(handle, &d))
        return "<invalid>";
    return d.name ? d.name : "<unnamed>";
}

u32 BlockDeviceSectorSize(u32 handle)
{
    BlockDesc d{};
    if (!SnapshotAliveDesc(handle, &d))
        return 0;
    return d.sector_size;
}

u64 BlockDeviceSectorCount(u32 handle)
{
    BlockDesc d{};
    if (!SnapshotAliveDesc(handle, &d))
        return 0;
    return d.sector_count;
}

bool BlockDeviceUpdateCapacity(u32 handle, u64 new_sector_count)
{
    if (handle >= kMaxDevices)
        return false;
    sync::SpinLockGuard guard(g_slots_lock);
    return g_slots.UpdateCapacity(handle, new_sector_count);
}

bool BlockDeviceIsWritable(u32 handle)
{
    sync::SpinLockGuard guard(g_slots_lock);
    if (handle >= kMaxDevices || handle >= g_slots.high_water || !g_slots.entries[handle].alive)
        return false;
    const BlockDesc& d = g_slots.entries[handle].desc;
    if (d.ops == nullptr || d.ops->write == nullptr)
        return false;
    if (core::BootNoDiskWrite() && !IsRamBackedHandleLocked(handle))
        return false;
    return true;
}

bool BlockDeviceIsPartition(u32 handle)
{
    BlockDesc d{};
    if (!SnapshotAliveDesc(handle, &d))
        return false;
    return d.ops == &kPartitionBlockOps || d.ops == &kPartitionBlockOpsRO;
}

bool BlockDevicePartitionOf(u32 handle, u32* parent_out, u64* first_lba_out)
{
    BlockDesc d{};
    if (parent_out == nullptr || first_lba_out == nullptr || !SnapshotAliveDesc(handle, &d))
        return false;
    if (d.ops != &kPartitionBlockOps && d.ops != &kPartitionBlockOpsRO)
        return false;
    if (d.cookie == nullptr)
        return false;
    const PartitionCookieFields f = PartitionFieldsOf(d.cookie);
    *parent_out = f.parent_handle;
    *first_lba_out = f.first_lba;
    return true;
}

bool BlockDescNeedsDmaBounce(const BlockDesc& d, const void* buf, u32 count)
{
    // Only backends that DMA straight from the caller buffer opt in; everything
    // else (staging drivers, RAM, partition views, arrays) takes any kernel VA.
    if (!d.requires_direct_map_buffer)
        return false;
    const u64 bytes = u64(count) * d.sector_size;
    if (!BlockBufferIsDmaDirect(buf, bytes))
        return true;
    if (d.dma_device == nullptr || !mm::DmaDeviceIsolated(*d.dma_device))
        return false;
    // Isolated device: it reaches only its registered ranges.
    mm::PhysAddr phys = 0;
    if (!mm::TryVirtToPhys(reinterpret_cast<uptr>(buf), &phys))
        return true;
    return !mm::DmaRangeIsMapped(*d.dma_device, phys, bytes);
}

bool BlockBufferIsDmaDirect(const void* buf, u64 bytes)
{
    if (buf == nullptr || bytes == 0 || bytes > mm::kDirectMapBytes)
        return false;
    const u64 start = reinterpret_cast<uptr>(buf);
    if (start < mm::kKernelVirtualBase || start - mm::kKernelVirtualBase > mm::kDirectMapBytes - bytes)
        return false;
    // TryVirtToPhys adds the KASLR physical slide inside the kernel image
    // window only, so phys must advance with virt at every page start.
    mm::PhysAddr first_phys = 0;
    if (!mm::TryVirtToPhys(start, &first_phys))
        return false;
    const u64 last = start + bytes - 1;
    for (u64 page = (start & ~(mm::kPageSize - 1)) + mm::kPageSize; page <= last; page += mm::kPageSize)
    {
        mm::PhysAddr phys = 0;
        if (!mm::TryVirtToPhys(page, &phys) || phys != first_phys + (page - start))
            return false;
    }
    return true;
}

namespace
{

// DMA bounce for buffers a hardware backend cannot take directly (block.h
// contract: backends see only `BlockBufferIsDmaDirect` buffers). AHCI and
// virtio-blk hand `mm::VirtToPhys(buf)` straight to the device, so a kernel
// stack buffer (0xFFFFFFFFE0000000 band, outside the direct map) used to
// panic the box on the first GPT install write. KMalloc memory comes from the
// direct-map heap pool, so a KMalloc chunk is always DMA-direct.
//
// Cost: one KMalloc + one CPU copy per chunk, only on the non-direct path;
// direct-map callers (page cache, heap buffers) take no extra branch beyond
// the range check. 64 KiB chunks bound the allocation; longer transfers loop.
constexpr u64 kBounceChunkBytes = 64ULL * 1024ULL;

// Per-device bounce buffers for IOMMU-isolated backends (block.h, DP-20).
// One entry per mm::DmaDevice, created on first use, freed when the last
// registered handle naming that device unregisters. Every field is read and
// written only under g_bounce_lock (never held across I/O, an allocation or
// an IOMMU call): `busy` is the per-slot try-lock taken in the same critical
// section that finds the slot, so a lease never sees a slot being torn down.
// A slot whose device went away while an I/O held it is marked `retiring`:
// it is invisible to lookups (its buffer is mapped only in the old device's
// domain, so it must never serve whatever device reuses that DmaDevice slot)
// and the lease release frees it.
struct DmaBounceSlot
{
    mm::DmaDevice* dev;
    mm::DmaBuffer buf;
    bool busy;
    bool retiring;
};
constinit DmaBounceSlot g_dma_bounce[kBlockMaxDevices] = {};
constinit sync::SpinLock g_bounce_lock = {};

// Where a bounce chunk lives for one call: a per-device slot (try-locked), a
// per-call domain buffer (contention fallback), or a KMalloc chunk.
struct BounceLease
{
    u8* bytes = nullptr;
    DmaBounceSlot* slot = nullptr;
    mm::DmaBuffer owned{};
    bool kmalloc = false;
};

enum class SlotTake : u8
{
    Taken,     // lease filled from the device's slot
    Contended, // the device has a slot but another I/O holds it
    Absent,    // the device has no slot yet
};

// Caller holds g_bounce_lock.
SlotTake TakeSlotLocked(mm::DmaDevice* dev, BounceLease* lease)
{
    for (auto& s : g_dma_bounce)
    {
        if (s.dev != dev || s.retiring)
            continue;
        if (s.busy)
            return SlotTake::Contended;
        s.busy = true;
        lease->slot = &s;
        lease->bytes = static_cast<u8*>(s.buf.virt);
        return SlotTake::Taken;
    }
    return SlotTake::Absent;
}

bool AcquireBounce(const BlockDesc& d, u64 chunk_bytes, BounceLease* lease)
{
    if (d.dma_device == nullptr || !mm::DmaDeviceIsolated(*d.dma_device))
    {
        lease->bytes = static_cast<u8*>(mm::KMalloc(chunk_bytes));
        lease->kmalloc = true;
        return lease->bytes != nullptr;
    }
    SlotTake take = SlotTake::Absent;
    {
        sync::SpinLockGuard guard(g_bounce_lock);
        take = TakeSlotLocked(d.dma_device, lease);
    }
    if (take == SlotTake::Taken)
        return true;

    // Absent: allocate + map the device's persistent buffer outside the lock
    // (process context; may wait for the IOMMU), then install it already
    // leased. Contended: a per-call buffer inside the domain.
    const u64 alloc_bytes = (take == SlotTake::Absent) ? kBounceChunkBytes : chunk_bytes;
    auto r = mm::AllocDmaCoherent(*d.dma_device, alloc_bytes, mm::Zone::Normal);
    if (!r.has_value())
        return false;
    if (take == SlotTake::Absent)
    {
        sync::SpinLockGuard guard(g_bounce_lock);
        // A racing I/O may have installed one meanwhile; then ours is per-call.
        if (TakeSlotLocked(d.dma_device, lease) == SlotTake::Absent)
        {
            for (auto& s : g_dma_bounce)
            {
                if (s.dev != nullptr)
                    continue;
                s.dev = d.dma_device;
                s.buf = r.value();
                s.busy = true;
                s.retiring = false;
                lease->slot = &s;
                lease->bytes = static_cast<u8*>(s.buf.virt);
                return true;
            }
        }
    }
    if (lease->slot != nullptr)
    {
        mm::FreeDmaCoherent(r.value()); // lost the install race to a free slot
        return true;
    }
    lease->owned = r.value();
    lease->bytes = static_cast<u8*>(lease->owned.virt);
    return true;
}

void ReleaseDeviceBounceIfUnused(mm::DmaDevice* dev)
{
    {
        sync::SpinLockGuard guard(g_slots_lock);
        for (u32 i = 0u; i < g_slots.high_water; ++i)
        {
            if (g_slots.entries[i].alive && g_slots.entries[i].desc.dma_device == dev)
                return; // another handle (e.g. a second AHCI port) still uses it
        }
    }
    mm::DmaBuffer victim{};
    {
        sync::SpinLockGuard guard(g_bounce_lock);
        for (auto& slot : g_dma_bounce)
        {
            if (slot.dev != dev || slot.retiring)
                continue;
            if (slot.busy)
            {
                // An I/O still holds the buffer: hide the slot now, the lease
                // release frees it.
                slot.retiring = true;
                return;
            }
            victim = slot.buf;
            slot = DmaBounceSlot{};
            break;
        }
    }
    mm::FreeDmaCoherent(victim); // no-op for an empty buffer
}

void ReleaseBounce(BounceLease* lease)
{
    if (lease->kmalloc)
    {
        mm::KFree(lease->bytes);
    }
    else if (lease->slot != nullptr)
    {
        mm::DmaBuffer victim{};
        {
            sync::SpinLockGuard guard(g_bounce_lock);
            lease->slot->busy = false;
            if (lease->slot->retiring)
            {
                victim = lease->slot->buf;
                *lease->slot = DmaBounceSlot{};
            }
        }
        mm::FreeDmaCoherent(victim); // no-op unless the slot was retiring
    }
    else if (lease->bytes != nullptr)
    {
        mm::FreeDmaCoherent(lease->owned);
    }
    *lease = BounceLease{};
}

// Sectors per bounce chunk: at least one, at most `count`.
u32 BounceChunkSectors(const BlockDesc& d, u32 count)
{
    u64 per = kBounceChunkBytes / d.sector_size;
    if (per == 0)
        per = 1;
    if (per > count)
        per = count;
    return static_cast<u32>(per);
}

i32 BouncedRead(const BlockDesc& d, u64 lba, u32 count, void* buf)
{
    const u32 per = BounceChunkSectors(d, count);
    BounceLease lease{};
    if (!AcquireBounce(d, u64(per) * d.sector_size, &lease))
    {
        core::Log(core::LogLevel::Warn, "block", "DMA bounce alloc failed; read refused");
        return -1;
    }
    u8* bounce = lease.bytes;
    auto* dst = static_cast<u8*>(buf);
    i32 rc = 0;
    for (u32 done = 0; done < count;)
    {
        const u32 n = (count - done < per) ? (count - done) : per;
        rc = d.ops->read(d.cookie, lba + done, n, bounce);
        if (rc < 0)
            break;
        // Copy out only after the device reported success, so a failed
        // read never leaks stale heap bytes into the caller's buffer.
        const u64 bytes = u64(n) * d.sector_size;
        u8* out = dst + u64(done) * d.sector_size;
        for (u64 i = 0; i < bytes; ++i)
            out[i] = bounce[i];
        done += n;
    }
    ReleaseBounce(&lease);
    return rc < 0 ? rc : 0;
}

i32 BouncedWrite(const BlockDesc& d, u64 lba, u32 count, const void* buf)
{
    const u32 per = BounceChunkSectors(d, count);
    BounceLease lease{};
    if (!AcquireBounce(d, u64(per) * d.sector_size, &lease))
    {
        core::Log(core::LogLevel::Warn, "block", "DMA bounce alloc failed; write refused");
        return -1;
    }
    u8* bounce = lease.bytes;
    const auto* src = static_cast<const u8*>(buf);
    i32 rc = 0;
    for (u32 done = 0; done < count;)
    {
        const u32 n = (count - done < per) ? (count - done) : per;
        const u64 bytes = u64(n) * d.sector_size;
        const u8* in = src + u64(done) * d.sector_size;
        for (u64 i = 0; i < bytes; ++i)
            bounce[i] = in[i];
        rc = d.ops->write(d.cookie, lba + done, n, bounce);
        if (rc < 0)
            break;
        done += n;
    }
    ReleaseBounce(&lease);
    return rc < 0 ? rc : 0;
}

i32 ReadChecked(u32 handle, bool check_gen, u32 expected_gen, u32 gen_mask, u64 lba, u32 count, void* buf)
{
    if (buf == nullptr || count == 0 || handle >= kMaxDevices)
        return -1;
    BlockDesc d{};
    RamBlockRefGuard ram_ref;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        if (handle >= g_slots.high_water || !g_slots.entries[handle].alive)
            return -1;
        if (check_gen && (g_slots.entries[handle].generation & gen_mask) != (expected_gen & gen_mask))
            return -1;
        d = g_slots.entries[handle].desc;
        if (d.ops == nullptr || d.ops->read == nullptr)
            return -1;
        // Subtractive bound: `lba + count` wraps u64 if a caller passes lba near u64-max.
        if (lba >= d.sector_count || count > d.sector_count - lba)
            return -1;
        ram_ref.TakeLocked(d);
    }
    if (BlockDescNeedsDmaBounce(d, buf, count))
        return BouncedRead(d, lba, count, buf);
    return d.ops->read(d.cookie, lba, count, buf);
}

} // namespace

i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    return ReadChecked(handle, /*check_gen=*/false, 0u, 0xFFFFFFFFu, lba, count, buf);
}

i32 BlockDeviceReadForGeneration(u32 handle, u32 expected_generation, u64 lba, u32 count, void* buf)
{
    if (expected_generation == 0u)
        return -1;
    return ReadChecked(handle, /*check_gen=*/true, expected_generation, 0xFFFFFFFFu, lba, count, buf);
}

namespace
{

// Write-guard rule storage. Fixed-capacity array; linear scan
// on every write is fine because rule-count is tiny (the health
// subsystem arms LBA 0 + LBA 1 per device = <=64 rules on a
// 32-device system).
struct WriteRule
{
    u32 handle; // kBlockHandleInvalid = match every device
    u64 first_lba;
    u32 count;
    const char* tag; // string literal — no lifetime concerns
    bool valid;
};

constexpr u64 kMaxWriteRules = 64;
constinit WriteRule g_write_rules[kMaxWriteRules] = {};
constinit u64 g_write_rule_count = 0;
constinit WriteGuardMode g_write_guard_mode = WriteGuardMode::Off;
// Write-guard deny stat — saturating per class BB. A flood of denied
// writes from a misbehaving (or malicious) workload cannot wrap the
// counter to zero and obscure the deny pattern in post-incident audit.
constinit util::SatU64 g_write_guard_deny_count = 0;
// Install grant (install_grant.h): the one scoped exemption from the
// boot-sector write rules above. Guarded by g_slots_lock like the rules.
static_assert(kInstallGrantMaxDevices == kBlockMaxDevices, "install grant table must cover every block handle");
constinit InstallGrantState g_install_grant = {};

// Returns the first rule that covers any byte of [lba, lba+count)
// on the given device, or nullptr if none matches.
const WriteRule* FindMatchingRule(u32 handle, u64 lba, u32 count)
{
    for (u64 i = 0; i < g_write_rule_count; ++i)
    {
        const WriteRule& r = g_write_rules[i];
        if (!r.valid)
            continue;
        if (r.handle != kBlockHandleInvalid && r.handle != handle)
            continue;
        // Overflow-safe closed-interval overlap so an LBA near UINT64_MAX
        // cannot wrap `lba + count` back past LBA 0 and evade a rule.
        if (BlockRangesOverlap(lba, static_cast<u64>(count), r.first_lba, r.count))
            return &r;
    }
    return nullptr;
}

// True iff at least one rule covers [lba, lba+count) on `handle` and EVERY
// covering rule is a boot-sector rule (LBA 0 / 1 only). An install grant
// exempts only such writes: a rule anywhere else is never waived.
bool OnlyBootSectorRulesMatch(u32 handle, u64 lba, u32 count)
{
    bool any = false;
    for (u64 i = 0; i < g_write_rule_count; ++i)
    {
        const WriteRule& r = g_write_rules[i];
        if (!r.valid || (r.handle != kBlockHandleInvalid && r.handle != handle))
            continue;
        if (!BlockRangesOverlap(lba, static_cast<u64>(count), r.first_lba, r.count))
            continue;
        if (r.first_lba >= kInstallGrantGuardedLbas || r.count > kInstallGrantGuardedLbas - r.first_lba)
            return false;
        any = true;
    }
    return any;
}

} // namespace

WriteGuardMode BlockWriteGuardMode()
{
    sync::SpinLockGuard guard(g_slots_lock);
    return g_write_guard_mode;
}

void BlockWriteGuardSetMode(WriteGuardMode m)
{
    WriteGuardMode old = WriteGuardMode::Off;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        old = g_write_guard_mode;
        g_write_guard_mode = m;
    }
    const char* names[] = {"Off", "Advisory", "Deny"};
    arch::SerialWrite("[blockguard] mode ");
    arch::SerialWrite(names[u8(old)]);
    arch::SerialWrite(" -> ");
    arch::SerialWrite(names[u8(m)]);
    arch::SerialWrite("\n");
}

bool BlockWriteGuardPromoteOffToAdvisory()
{
    bool promoted = false;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        if (g_write_guard_mode == WriteGuardMode::Off)
        {
            g_write_guard_mode = WriteGuardMode::Advisory;
            promoted = true;
        }
    }
    if (promoted)
        arch::SerialWrite("[blockguard] mode Off -> Advisory\n");
    return promoted;
}

void BlockWriteGuardAddRule(u32 handle, u64 first_lba, u32 count, const char* tag)
{
    bool added = false;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        const char* safe_tag = (tag != nullptr) ? tag : "(untagged)";
        // Reclaim any invalidated rule slot from a detached block device first
        // so repeated hotplug cycles never exhaust kMaxWriteRules.
        for (u64 i = 0; i < g_write_rule_count; ++i)
        {
            if (!g_write_rules[i].valid)
            {
                g_write_rules[i] = {handle, first_lba, count, safe_tag, true};
                added = true;
                break;
            }
        }
        if (!added && g_write_rule_count < kMaxWriteRules)
        {
            g_write_rules[g_write_rule_count] = {handle, first_lba, count, safe_tag, true};
            ++g_write_rule_count;
            added = true;
        }
    }
    if (!added)
    {
        core::Log(core::LogLevel::Warn, "blockguard", "rule table full — dropping new rule");
    }
}

bool BlockWriteGuardAddRuleForGeneration(u32 handle, u32 expected_gen, u64 first_lba, u32 count, const char* tag)
{
    if (handle == kBlockHandleInvalid || expected_gen == 0u || count == 0u)
        return false;
    bool ok = false;
    bool table_full = false;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        if (handle >= g_slots.high_water || !g_slots.entries[handle].alive ||
            g_slots.entries[handle].generation != expected_gen)
        {
            return false;
        }
        const char* safe_tag = (tag != nullptr) ? tag : "(untagged)";
        // Deduplicate an active rule for the same (handle, first_lba, count).
        for (u64 i = 0; i < g_write_rule_count; ++i)
        {
            const WriteRule& r = g_write_rules[i];
            if (r.valid && r.handle == handle && r.first_lba == first_lba && r.count == count)
                return true;
        }
        for (u64 i = 0; i < g_write_rule_count; ++i)
        {
            if (!g_write_rules[i].valid)
            {
                g_write_rules[i] = {handle, first_lba, count, safe_tag, true};
                ok = true;
                break;
            }
        }
        if (!ok && g_write_rule_count < kMaxWriteRules)
        {
            g_write_rules[g_write_rule_count] = {handle, first_lba, count, safe_tag, true};
            ++g_write_rule_count;
            ok = true;
        }
        table_full = !ok;
    }
    if (table_full)
    {
        core::Log(core::LogLevel::Warn, "blockguard", "rule table full — dropping new rule");
    }
    return ok;
}

u64 BlockWriteGuardDenyCount()
{
    sync::SpinLockGuard guard(g_slots_lock);
    return g_write_guard_deny_count;
}

BlockInstallGrant::BlockInstallGrant(u32 handle, u32 expected_generation)
{
    // The grant is spendable only by the task constructing it (the installer
    // running the operator's `install` line): BlockDeviceWrite compares the
    // writer's task id, so a concurrent writer on the same disk is not waived.
    const u64 owner = sched::CurrentTaskId();
    bool is_view = false;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        if (handle < g_slots.high_water && g_slots.entries[handle].alive)
        {
            // Partition views have no boot-sector rules of their own; the
            // grant is for the whole disk the installer repartitions.
            is_view = g_slots.entries[handle].desc.ops == &kPartitionBlockOps ||
                      g_slots.entries[handle].desc.ops == &kPartitionBlockOpsRO;
            if (!is_view &&
                g_install_grant.Acquire(handle, expected_generation, g_slots.entries[handle].generation, owner))
            {
                m_handle = handle;
                m_generation = g_slots.entries[handle].generation;
                m_owner_task = owner;
                m_held = true;
            }
        }
    }
    if (m_held)
        arch::SerialWrite("[blockguard] install grant acquired\n");
    else
        arch::SerialWrite("[blockguard] install grant refused\n");
}

BlockInstallGrant::~BlockInstallGrant()
{
    if (!m_held)
        return;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        if (g_install_grant.Covers(m_handle, m_generation, m_owner_task))
            g_install_grant.Release();
    }
    arch::SerialWrite("[blockguard] install grant released\n");
}

bool BlockInstallAuthorizedHashTake(u32 handle, u32 lba, u64* out_hash, u32* out_generation)
{
    sync::SpinLockGuard guard(g_slots_lock);
    return g_install_grant.TakeMark(handle, lba, out_hash, out_generation);
}

// ---- Owned-region write chokepoint (allow-list) ----
namespace
{
static_assert(kOwnedWildcardHandle == kBlockHandleInvalid,
              "OwnedWriteRegistry wildcard must match kBlockHandleInvalid");
constinit OwnedWriteRegistry g_owned_registry = {};

// Caller holds g_slots_lock. Resolves a partition handle down to its parent
// disk handle, accumulating the LBA offset. Returns false if any partition view
// along the chain is stale (parent reattached / generation mismatch) or dead.
bool ResolveToParentLocked(u32& handle, u64& first_lba)
{
    for (int depth = 0; depth < 8; ++depth)
    {
        if (handle >= kMaxDevices || handle >= g_slots.high_water || !g_slots.entries[handle].alive)
            return true; // synthetic / non-registry handle (e.g. selftest)
        const BlockDesc& d = g_slots.entries[handle].desc;
        if (d.ops != &kPartitionBlockOps && d.ops != &kPartitionBlockOpsRO)
            return true;
        if (d.cookie == nullptr)
            return false;
        const PartitionCookieFields f = PartitionFieldsOf(d.cookie);
        if (!PartitionParentCurrentLocked(f) || first_lba > ~0ULL - f.first_lba)
            return false; // stale view: never attach owned region to a new disk
        first_lba += f.first_lba;
        handle = f.parent_handle;
    }
    return false;
}

// Drop owned regions [to, count) — append-only truncation. Lets the
// self-test append + roll back its own test regions without clobbering
// production registrations that came before it.
void TruncateOwnedRegions(u64 to)
{
    sync::SpinLockGuard guard(g_slots_lock);
    g_owned_registry.Truncate(to);
}

void InvalidateGuardsForHandleLocked(u32 handle)
{
    if (handle == kBlockHandleInvalid)
        return;
    for (u64 i = 0; i < g_write_rule_count; ++i)
    {
        if (g_write_rules[i].valid && g_write_rules[i].handle == handle)
            g_write_rules[i].valid = false;
    }
    (void)g_owned_registry.InvalidateHandle(handle);
    (void)g_install_grant.InvalidateHandle(handle);
}
bool BlockOwnedRegionAddImpl(u32 handle, bool check_gen, u32 expected_generation, u64 first_lba, u64 count,
                             const char* tag)
{
    if (count == 0 || first_lba > ~0ULL - count)
        return false;
    if (check_gen && expected_generation == 0u)
        return false;
    bool ok = false;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        if (check_gen)
        {
            if (handle >= kMaxDevices || handle >= g_slots.high_water || !g_slots.entries[handle].alive ||
                g_slots.entries[handle].generation != expected_generation)
                return false;
        }
        u32 parent = handle;
        u64 parent_lba = first_lba;
        const bool resolved = ResolveToParentLocked(parent, parent_lba);
        if (!resolved && check_gen)
            return false;
        // The chokepoint runs at BOTH the FS-facing handle and — because
        // PartitionBlockWrite re-enters WriteChecked on the parent — the parent
        // disk. Own the region in both terms atomically under g_slots_lock.
        ok = g_owned_registry.Add(handle, first_lba, count, tag);
        if (ok && resolved && parent != handle)
            ok = g_owned_registry.Add(parent, parent_lba, count, tag);
    }
    if (!ok)
        core::Log(core::LogLevel::Warn, "blockguard", "owned-region table full or invalid range — dropping new region");
    return ok;
}
} // namespace

void BlockOwnedRegionAdd(u32 handle, u64 first_lba, u64 count, const char* tag)
{
    (void)BlockOwnedRegionAddImpl(handle, /*check_gen=*/false, 0u, first_lba, count, tag);
}

bool BlockOwnedRegionAddForGeneration(u32 handle, u32 expected_generation, u64 first_lba, u64 count, const char* tag)
{
    return BlockOwnedRegionAddImpl(handle, /*check_gen=*/true, expected_generation, first_lba, count, tag);
}

u64 BlockOwnedRegionSnapshot()
{
    sync::SpinLockGuard guard(g_slots_lock);
    return g_owned_registry.region_count;
}

void BlockOwnedRegionRollback(u64 snapshot)
{
    TruncateOwnedRegions(snapshot);
}

bool DiskRegionIsOwned(u32 handle, u64 lba, u32 count)
{
    sync::SpinLockGuard guard(g_slots_lock);
    return g_owned_registry.IsOwned(handle, lba, static_cast<u64>(count));
}

WriteGuardMode BlockOwnedWriteMode()
{
    sync::SpinLockGuard guard(g_slots_lock);
    return static_cast<WriteGuardMode>(g_owned_registry.mode);
}

void BlockOwnedWriteSetMode(WriteGuardMode m)
{
    {
        sync::SpinLockGuard guard(g_slots_lock);
        g_owned_registry.mode = static_cast<u8>(m);
    }
    const char* names[] = {"Off", "Advisory", "Deny"};
    arch::SerialWrite("[blockguard] owned-write mode -> ");
    arch::SerialWrite(names[u8(m)]);
    arch::SerialWrite("\n");
}

u64 BlockOwnedWriteDenyCount()
{
    sync::SpinLockGuard guard(g_slots_lock);
    return g_owned_registry.deny_count;
}

void BlockOwnedRegionSelfTest()
{
    using ::duetos::core::PanicWithValue;
    // Preserve production owned regions registered before this test (RAM
    // auto-owns, the FAT32 system volume): we only append + roll back.
    const u64 snap = g_owned_registry.region_count;

    // --- Predicate logic on a fake handle no real device uses.
    const u32 H = 0xFFFF0001u;
    if (DiskRegionIsOwned(H, 0, 1))
        PanicWithValue("blockguard", "owned with no region for handle", 0);
    BlockOwnedRegionAdd(H, 100, 50, "test"); // owns [100, 150)
    if (!DiskRegionIsOwned(H, 100, 50))
        PanicWithValue("blockguard", "exact region not owned", 1);
    if (!DiskRegionIsOwned(H, 120, 10))
        PanicWithValue("blockguard", "inside region not owned", 2);
    if (DiskRegionIsOwned(H, 90, 20))
        PanicWithValue("blockguard", "low straddle owned", 3);
    if (DiskRegionIsOwned(H, 145, 20))
        PanicWithValue("blockguard", "high straddle owned", 4);
    if (DiskRegionIsOwned(H, 200, 1))
        PanicWithValue("blockguard", "outside region owned", 5);
    if (DiskRegionIsOwned(H + 1, 120, 10))
        PanicWithValue("blockguard", "wrong handle owned", 6);
    BlockOwnedRegionAdd(kBlockHandleInvalid, 0, 1000000, "any"); // wildcard
    if (!DiskRegionIsOwned(H + 1, 500, 1))
        PanicWithValue("blockguard", "wildcard region miss", 7);
    TruncateOwnedRegions(snap); // drop the test + wildcard regions

    // --- Deny-mode write refusal on a fresh RAM disk owning only [0, 4).
    const u32 ram = RamBlockDeviceCreate("ramowntest", 512, 8); // auto-owns [0, 8)
    if (ram == kBlockHandleInvalid)
        PanicWithValue("blockguard", "ram create failed", 8);
    TruncateOwnedRegions(snap); // drop the auto-own so sector 5 is unowned
    BlockOwnedRegionAdd(ram, 0, 4, "owned-half");
    const WriteGuardMode saved_mode = BlockOwnedWriteMode();
    BlockOwnedWriteSetMode(WriteGuardMode::Deny);
    u8 buf[512] = {};
    if (BlockDeviceWrite(ram, 0, 1, buf) < 0)
        PanicWithValue("blockguard", "owned write was denied", 9);
    if (BlockDeviceWrite(ram, 5, 1, buf) >= 0)
        PanicWithValue("blockguard", "unowned write was allowed", 10);
    if (BlockOwnedWriteDenyCount() == 0)
        PanicWithValue("blockguard", "deny counter did not advance", 11);
    // Restore the operator's mode (may be advisory/deny via cmdline) and
    // roll back to exactly the production regions we started with.
    BlockOwnedWriteSetMode(saved_mode);
    TruncateOwnedRegions(snap);

    arch::SerialWrite("[block-owned-selftest] PASS (containment + straddle + wildcard + Deny refusal)\n");
}

namespace
{

i32 WriteChecked(u32 handle, bool check_gen, u32 expected_gen, u32 gen_mask, u64 lba, u32 count, const void* buf)
{
    if (buf == nullptr || count == 0 || handle >= kMaxDevices)
        return -1;
    // The writer's identity, sampled outside g_slots_lock: an install grant
    // waives the boot-sector rules only for the task that holds it.
    const u64 writer_task = sched::CurrentTaskId();

    BlockDesc d{};
    RamBlockRefGuard ram_ref;
    bool matched_rule = false;
    bool wg_denied = false;
    bool grant_authorized = false;
    u32 grant_generation = 0;
    const char* matched_tag = "(untagged)";
    OwnedWriteVerdict owned_verdict = OwnedWriteVerdict::Allowed;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        if (handle >= g_slots.high_water || !g_slots.entries[handle].alive)
            return -1;
        const u32 cur_gen = g_slots.entries[handle].generation;
        if (check_gen && (cur_gen & gen_mask) != (expected_gen & gen_mask))
            return -1;
        d = g_slots.entries[handle].desc;
        if (d.ops == nullptr || d.ops->write == nullptr)
            return -1;
        if (core::BootNoDiskWrite() && !IsRamBackedHandleLocked(handle))
            return -1;
        if (lba >= d.sector_count || count > d.sector_count - lba)
            return -1;

        const WriteGuardMode wg_mode = g_write_guard_mode;
        if (wg_mode != WriteGuardMode::Off)
        {
            const WriteRule* r = FindMatchingRule(handle, lba, count);
            if (r != nullptr)
            {
                matched_rule = true;
                matched_tag = (r->tag != nullptr) ? r->tag : "(untagged)";
                if (g_install_grant.Covers(handle, cur_gen, writer_task) && d.sector_size == 512u &&
                    OnlyBootSectorRulesMatch(handle, lba, count))
                {
                    grant_authorized = true;
                    grant_generation = cur_gen;
                }
                else if (wg_mode == WriteGuardMode::Deny)
                {
                    ++g_write_guard_deny_count;
                    wg_denied = true;
                }
            }
        }
        if (!wg_denied)
        {
            owned_verdict = g_owned_registry.CheckWrite(handle, lba, static_cast<u64>(count));
        }
        if (!wg_denied && owned_verdict != OwnedWriteVerdict::DeniedUnowned)
            ram_ref.TakeLocked(d);
    }

    if (matched_rule)
    {
        arch::SerialWrite(grant_authorized ? "[blockguard] install-grant write to guarded LBA: dev="
                                           : "[blockguard] write to guarded LBA: dev=");
        arch::SerialWriteHex(handle);
        arch::SerialWrite(" lba=");
        arch::SerialWriteHex(lba);
        arch::SerialWrite(" count=");
        arch::SerialWriteHex(count);
        arch::SerialWrite(" rule=\"");
        arch::SerialWrite(matched_tag);
        arch::SerialWrite(wg_denied ? "\" DENIED\n" : (grant_authorized ? "\" (authorized)\n" : "\" (advisory)\n"));
        if (wg_denied)
            return -1;
    }

    if (owned_verdict != OwnedWriteVerdict::Allowed)
    {
        arch::SerialWrite("[blockguard] write outside owned region: dev=");
        arch::SerialWriteHex(handle);
        arch::SerialWrite(" lba=");
        arch::SerialWriteHex(lba);
        arch::SerialWrite(" count=");
        arch::SerialWriteHex(count);
        arch::SerialWrite(owned_verdict == OwnedWriteVerdict::DeniedUnowned ? " DENIED\n" : " (advisory)\n");
        if (owned_verdict == OwnedWriteVerdict::DeniedUnowned)
            return -1;
    }

    const i32 rc = BlockDescNeedsDmaBounce(d, buf, count) ? BouncedWrite(d, lba, count, buf)
                                                          : d.ops->write(d.cookie, lba, count, buf);
    if (rc >= 0 && grant_authorized)
    {
        const u8* bytes = static_cast<const u8*>(buf);
        for (u32 g = 0; g < kInstallGrantGuardedLbas; ++g)
        {
            if (lba > g || g - lba >= count)
                continue;
            const u64 sector_hash = InstallGrantHashSector(bytes + (g - lba) * 512u);
            sync::SpinLockGuard guard(g_slots_lock);
            g_install_grant.NoteAuthorizedHash(handle, grant_generation, writer_task, g, sector_hash);
        }
    }
    return rc;
}

} // namespace

i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    return WriteChecked(handle, /*check_gen=*/false, 0u, 0xFFFFFFFFu, lba, count, buf);
}

i32 BlockDeviceWriteForGeneration(u32 handle, u32 expected_generation, u64 lba, u32 count, const void* buf)
{
    if (expected_generation == 0u)
        return -1;
    return WriteChecked(handle, /*check_gen=*/true, expected_generation, 0xFFFFFFFFu, lba, count, buf);
}

namespace
{

// One "no flush" WARN per device: the slot remembers the generation it warned
// for (generation + 1, so 0 means "never"), and a re-attached device in the
// same slot gets a fresh generation and warns again.
constinit u64 g_flush_unsupported_warned_gen[kMaxDevices] = {};

void WarnFlushUnsupportedOnce(u32 handle, const char* name)
{
    if (handle >= kMaxDevices)
        return;
    const u64 mark = u64(BlockDeviceGeneration(handle)) + 1u;
    if (__atomic_exchange_n(&g_flush_unsupported_warned_gen[handle], mark, __ATOMIC_RELAXED) == mark)
        return;
    core::LogWithString(core::LogLevel::Warn, "block", "no flush support; crash ordering not guaranteed", "dev",
                        (name != nullptr) ? name : "(unnamed)");
}

i32 FlushChecked(u32 handle, bool check_gen, u32 expected_gen, u32 gen_mask)
{
    if (handle >= kMaxDevices)
        return -1;
    BlockDesc d{};
    RamBlockRefGuard ram_ref;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        if (handle >= g_slots.high_water || !g_slots.entries[handle].alive)
            return -1;
        if (check_gen && (g_slots.entries[handle].generation & gen_mask) != (expected_gen & gen_mask))
            return -1;
        d = g_slots.entries[handle].desc;
        if (d.ops == nullptr)
            return -1;
        if (core::BootNoDiskWrite() && !IsRamBackedHandleLocked(handle))
            return 0;
        ram_ref.TakeLocked(d);
    }
    if (d.ops->flush == nullptr)
        return 0;
    const i32 rc = d.ops->flush(d.cookie);
    // Partition views forward to their parent, which reports for itself.
    if (rc == kBlockFlushUnsupported && d.ops != &kPartitionBlockOps && d.ops != &kPartitionBlockOpsRO)
        WarnFlushUnsupportedOnce(handle, d.name);
    return rc;
}

} // namespace

i32 BlockDeviceFlush(u32 handle)
{
    return FlushChecked(handle, /*check_gen=*/false, 0u, 0xFFFFFFFFu);
}

i32 BlockDeviceFlushForGeneration(u32 handle, u32 expected_generation)
{
    if (expected_generation == 0u)
        return -1;
    return FlushChecked(handle, /*check_gen=*/true, expected_generation, 0xFFFFFFFFu);
}

namespace
{

// Counters surfacing the block layer's discard activity since
// boot — saturating so a misbehaving caller cannot wrap them and
// obscure the actual hint volume in post-incident audit. Read
// without atomics: 64-bit aligned scalars on x86_64 are torn-free
// for reads against a single writer at this layer (the write-guard
// counter follows the same pattern at line 249).
constinit util::SatU64 g_discard_issued_count = 0;
constinit util::SatU64 g_discard_sectors_hinted = 0;

i32 DiscardChecked(u32 handle, bool check_gen, u32 expected_gen, u32 gen_mask, u64 lba, u32 count)
{
    if (count == 0 || handle >= kMaxDevices)
        return -1;
    BlockDesc d{};
    RamBlockRefGuard ram_ref;
    bool matched_rule = false;
    bool wg_denied = false;
    const char* matched_tag = "(untagged)";
    OwnedWriteVerdict owned_verdict = OwnedWriteVerdict::Allowed;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        if (handle >= g_slots.high_water || !g_slots.entries[handle].alive)
            return -1;
        if (check_gen && (g_slots.entries[handle].generation & gen_mask) != (expected_gen & gen_mask))
            return -1;
        d = g_slots.entries[handle].desc;
        if (d.ops == nullptr)
            return -1;
        if (core::BootNoDiskWrite() && !IsRamBackedHandleLocked(handle))
            return -1;
        if (lba >= d.sector_count || count > d.sector_count - lba)
            return -1;

        const WriteGuardMode wg_mode = g_write_guard_mode;
        if (wg_mode != WriteGuardMode::Off)
        {
            const WriteRule* r = FindMatchingRule(handle, lba, count);
            if (r != nullptr)
            {
                matched_rule = true;
                matched_tag = (r->tag != nullptr) ? r->tag : "(untagged)";
                if (wg_mode == WriteGuardMode::Deny)
                {
                    ++g_write_guard_deny_count;
                    wg_denied = true;
                }
            }
        }
        if (!wg_denied)
        {
            owned_verdict = g_owned_registry.CheckWrite(handle, lba, static_cast<u64>(count));
        }
        if (!wg_denied && owned_verdict != OwnedWriteVerdict::DeniedUnowned)
            ram_ref.TakeLocked(d);
    }

    if (matched_rule)
    {
        arch::SerialWrite("[blockguard] discard of guarded LBA: dev=");
        arch::SerialWriteHex(handle);
        arch::SerialWrite(" lba=");
        arch::SerialWriteHex(lba);
        arch::SerialWrite(" count=");
        arch::SerialWriteHex(count);
        arch::SerialWrite(" rule=\"");
        arch::SerialWrite(matched_tag);
        arch::SerialWrite(wg_denied ? "\" DENIED\n" : "\" (advisory)\n");
        if (wg_denied)
            return -1;
    }

    if (owned_verdict != OwnedWriteVerdict::Allowed)
    {
        arch::SerialWrite("[blockguard] discard outside owned region: dev=");
        arch::SerialWriteHex(handle);
        arch::SerialWrite(" lba=");
        arch::SerialWriteHex(lba);
        arch::SerialWrite(" count=");
        arch::SerialWriteHex(count);
        arch::SerialWrite(owned_verdict == OwnedWriteVerdict::DeniedUnowned ? " DENIED\n" : " (advisory)\n");
        if (owned_verdict == OwnedWriteVerdict::DeniedUnowned)
            return -1;
    }

    ++g_discard_issued_count;
    g_discard_sectors_hinted += static_cast<u64>(count);

    if (d.ops->discard == nullptr)
        return 0;
    return d.ops->discard(d.cookie, lba, count);
}

} // namespace

i32 BlockDeviceDiscard(u32 handle, u64 lba, u32 count)
{
    return DiscardChecked(handle, /*check_gen=*/false, 0u, 0xFFFFFFFFu, lba, count);
}

i32 BlockDeviceDiscardForGeneration(u32 handle, u32 expected_generation, u64 lba, u32 count)
{
    if (expected_generation == 0u)
        return -1;
    return DiscardChecked(handle, /*check_gen=*/true, expected_generation, 0xFFFFFFFFu, lba, count);
}

bool BlockDeviceSupportsDiscard(u32 handle)
{
    if (handle >= kMaxDevices)
        return false;
    sync::SpinLockGuard guard(g_slots_lock);
    if (handle >= g_slots.high_water || !g_slots.entries[handle].alive)
        return false;
    const BlockDesc& d = g_slots.entries[handle].desc;
    if (core::BootNoDiskWrite() && !IsRamBackedHandleLocked(handle))
        return false;
    return d.ops != nullptr && d.ops->discard != nullptr;
}

u64 BlockDiscardIssuedCount()
{
    return g_discard_issued_count;
}

u64 BlockDiscardSectorsHinted()
{
    return g_discard_sectors_hinted;
}

u32 RamBlockDeviceCreate(const char* name, u32 sector_size, u64 sector_count)
{
    u64 total = 0;
    if (!BlockCheckedTotalBytes(sector_size, sector_count, &total))
        return kBlockHandleInvalid;
    auto* bytes = static_cast<u8*>(mm::KMalloc(total));
    if (bytes == nullptr)
    {
        core::Log(core::LogLevel::Error, "block", "RAM device KMalloc failed");
        return kBlockHandleInvalid;
    }
    for (u64 i = 0; i < total; ++i)
        bytes[i] = 0;
    auto* dev = static_cast<RamBlock*>(mm::KMalloc(sizeof(RamBlock)));
    if (dev == nullptr)
    {
        mm::KFree(bytes);
        core::Log(core::LogLevel::Error, "block", "RAM device cookie KMalloc failed");
        return kBlockHandleInvalid;
    }
    dev->bytes = bytes;
    dev->sector_size = sector_size;
    dev->sector_count = sector_count;
    dev->refcount = 1u;
    dev->io_lock = {};

    BlockDesc desc{};
    desc.name = name;
    desc.ops = &kRamBlockOps;
    desc.cookie = dev;
    desc.sector_size = sector_size;
    desc.sector_count = sector_count;
    desc.is_ram_backed = true;
    const u32 handle = BlockDeviceRegister(desc);
    if (handle == kBlockHandleInvalid)
    {
        mm::KFree(dev);
        mm::KFree(bytes);
        return kBlockHandleInvalid;
    }
    // RAM block devices are kernel-owned scratch — register the whole
    // device as a DuetOS-owned region so the owned-write chokepoint
    // permits writes to it when enforcement is enabled.
    BlockOwnedRegionAdd(handle, 0, sector_count, "ram-scratch");
    return handle;
}

namespace
{

u32 PartitionBlockDeviceCreateImpl(const char* name, u32 parent_handle, bool check_gen, u32 expected_parent_generation,
                                   u64 first_lba, u64 last_lba, u32* out_child_generation, bool read_only)
{
    if (out_child_generation != nullptr)
        *out_child_generation = 0u;
    if (!g_initialised)
        BlockLayerInit();
    if (first_lba > last_lba)
    {
        core::Log(core::LogLevel::Error, "block", "partition create: first_lba > last_lba");
        return kBlockHandleInvalid;
    }
    if (parent_handle >= kMaxDevices || (check_gen && expected_parent_generation == 0u))
    {
        core::Log(core::LogLevel::Error, "block", "partition create: invalid parent handle");
        return kBlockHandleInvalid;
    }

    u32 h = kBlockHandleInvalid;
    u32 gen = 0u;
    BlockDesc desc{};
    const char* err_msg = nullptr;
    {
        sync::SpinLockGuard guard(g_slots_lock);
        if (parent_handle >= g_slots.high_water || !g_slots.entries[parent_handle].alive)
        {
            err_msg = "partition create: invalid parent handle";
        }
        else if (check_gen && g_slots.entries[parent_handle].generation != expected_parent_generation)
        {
            err_msg = "partition create: parent generation changed";
        }
        else
        {
            const BlockDesc& parent = g_slots.entries[parent_handle].desc;
            const u32 parent_gen = g_slots.entries[parent_handle].generation;
            if (parent.ops == nullptr || last_lba >= parent.sector_count)
            {
                err_msg = "partition create: last_lba past end of parent";
            }
            else
            {
                u64 token = 0;
                if (!PartitionCookieEncode(parent_handle, parent_gen, first_lba, &token))
                {
                    err_msg = "partition create: geometry outside cookie encoding";
                }
                else
                {
                    desc.name = name;
                    desc.ops =
                        (parent.ops->write != nullptr && !read_only) ? &kPartitionBlockOps : &kPartitionBlockOpsRO;
                    desc.cookie = reinterpret_cast<void*>(static_cast<uptr>(token));
                    desc.sector_size = parent.sector_size;
                    desc.sector_count = (last_lba - first_lba) + 1;
                    desc.is_ram_backed = IsRamBackedHandleLocked(parent_handle);
                    if (!BlockSlotTable::ValidDesc(desc))
                    {
                        err_msg = "partition create: invalid BlockDesc";
                    }
                    else
                    {
                        h = g_slots.Register(desc);
                        if (h != kBlockHandleInvalid)
                        {
                            gen = g_slots.entries[h].generation;
                            PublishPanicLiveGenLocked(h, gen);
                        }
                        else
                            err_msg = "registry full; cannot register device";
                    }
                }
            }
        }
    }
    if (err_msg != nullptr)
    {
        core::Log(core::LogLevel::Error, "block", err_msg);
        return kBlockHandleInvalid;
    }
    if (out_child_generation != nullptr)
        *out_child_generation = gen;
    LogBlockRegistered(desc, h, gen);
    return h;
}

} // namespace

u32 PartitionBlockDeviceCreateForGeneration(const char* name, u32 parent_handle, u32 expected_parent_generation,
                                            u64 first_lba, u64 last_lba, u32* out_child_generation, bool read_only)
{
    return PartitionBlockDeviceCreateImpl(name, parent_handle, /*check_gen=*/true, expected_parent_generation,
                                          first_lba, last_lba, out_child_generation, read_only);
}

u32 PartitionBlockDeviceCreate(const char* name, u32 parent_handle, u64 first_lba, u64 last_lba)
{
    return PartitionBlockDeviceCreateImpl(name, parent_handle, /*check_gen=*/false, 0u, first_lba, last_lba, nullptr,
                                          /*read_only=*/false);
}

#ifdef DUETOS_HOST_TEST
const BlockOps* BlockTestPartitionOps()
{
    return &kPartitionBlockOps;
}
#endif

void BlockLayerSelfTest()
{
    KLOG_TRACE_SCOPE("block", "BlockLayerSelfTest");
    using arch::SerialWrite;
    const u32 h = RamBlockDeviceCreate("ramtest0", 512, 64);
    if (h == kBlockHandleInvalid)
    {
        SerialWrite("[block] self-test FAILED: could not create RAM device\n");
        return;
    }
    // Pattern A at LBA 0 (0xA5 alternating with sector-index bytes),
    // Pattern B at LBA 63 (0x5A alternating).
    u8 write_a[512];
    u8 write_b[512];
    for (u32 i = 0; i < 512; ++i)
    {
        write_a[i] = static_cast<u8>(0xA5 ^ (i & 0xFF));
        write_b[i] = static_cast<u8>(0x5A ^ (i & 0xFF));
    }
    if (BlockDeviceWrite(h, 0, 1, write_a) != 0)
    {
        SerialWrite("[block] self-test FAILED: write LBA 0\n");
        return;
    }
    if (BlockDeviceWrite(h, 63, 1, write_b) != 0)
    {
        SerialWrite("[block] self-test FAILED: write LBA 63\n");
        return;
    }
    // Out-of-range write must fail.
    if (BlockDeviceWrite(h, 64, 1, write_a) != -1)
    {
        SerialWrite("[block] self-test FAILED: oob write accepted\n");
        return;
    }
    u8 read_buf[512];
    for (u32 i = 0; i < 512; ++i)
        read_buf[i] = 0;
    if (BlockDeviceRead(h, 0, 1, read_buf) != 0)
    {
        SerialWrite("[block] self-test FAILED: read LBA 0\n");
        return;
    }
    for (u32 i = 0; i < 512; ++i)
    {
        if (read_buf[i] != write_a[i])
        {
            SerialWrite("[block] self-test FAILED: LBA 0 mismatch\n");
            return;
        }
    }
    if (BlockDeviceRead(h, 63, 1, read_buf) != 0)
    {
        SerialWrite("[block] self-test FAILED: read LBA 63\n");
        return;
    }
    for (u32 i = 0; i < 512; ++i)
    {
        if (read_buf[i] != write_b[i])
        {
            SerialWrite("[block] self-test FAILED: LBA 63 mismatch\n");
            return;
        }
    }
    // Out-of-range read must also fail.
    if (BlockDeviceRead(h, 64, 1, read_buf) != -1)
    {
        SerialWrite("[block] self-test FAILED: oob read accepted\n");
        return;
    }

    // Discard end-to-end: the RAM backend implements discard as
    // "zero the range," so we can prove the hint reaches the
    // backend by checking a previously-written sector reads back
    // as all zeros after the call. Also exercises the counter
    // bookkeeping in BlockDeviceDiscard.
    const u64 before_issued = BlockDiscardIssuedCount();
    const u64 before_hinted = BlockDiscardSectorsHinted();
    if (!BlockDeviceSupportsDiscard(h))
    {
        SerialWrite("[block] self-test FAILED: RAM backend missing discard hook\n");
        return;
    }
    if (BlockDeviceDiscard(h, 0, 1) != 0)
    {
        SerialWrite("[block] self-test FAILED: discard LBA 0\n");
        return;
    }
    for (u32 i = 0; i < 512; ++i)
        read_buf[i] = 0xFF;
    if (BlockDeviceRead(h, 0, 1, read_buf) != 0)
    {
        SerialWrite("[block] self-test FAILED: read after discard\n");
        return;
    }
    for (u32 i = 0; i < 512; ++i)
    {
        if (read_buf[i] != 0)
        {
            SerialWrite("[block] self-test FAILED: discard did not zero LBA 0\n");
            return;
        }
    }
    // Out-of-range discard must fail.
    if (BlockDeviceDiscard(h, 64, 1) != -1)
    {
        SerialWrite("[block] self-test FAILED: oob discard accepted\n");
        return;
    }
    // Zero-count discard must fail (caller bug).
    if (BlockDeviceDiscard(h, 0, 0) != -1)
    {
        SerialWrite("[block] self-test FAILED: zero-count discard accepted\n");
        return;
    }
    if (BlockDiscardIssuedCount() != before_issued + 1)
    {
        SerialWrite("[block] self-test FAILED: issued counter did not advance by 1\n");
        return;
    }
    if (BlockDiscardSectorsHinted() != before_hinted + 1)
    {
        SerialWrite("[block] self-test FAILED: sectors-hinted counter did not advance by 1\n");
        return;
    }

    // Partition view [8, 15] over the same RAM device: the value-encoded
    // cookie must route view LBA 0 to parent LBA 8 and refuse view LBA 8.
    // The view is unregistered afterwards; its cookie owns no storage.
    {
        const u64 owned_snap = BlockOwnedRegionSnapshot();
        const u32 ph = PartitionBlockDeviceCreate("ramtest0p1", h, 8, 15);
        if (ph == kBlockHandleInvalid)
        {
            SerialWrite("[block] self-test FAILED: partition view create\n");
            return;
        }
        BlockOwnedRegionAdd(ph, 0, 8, "selftest-part");
        const bool wrote_ok = BlockDeviceWrite(ph, 0, 1, write_b) == 0;
        const bool read_ok = BlockDeviceRead(h, 8, 1, read_buf) == 0;
        const bool oob_refused = BlockDeviceWrite(ph, 8, 1, write_a) == -1;
        BlockOwnedRegionRollback(owned_snap);
        (void)BlockDeviceUnregister(ph);
        if (!wrote_ok || !read_ok || !oob_refused)
        {
            SerialWrite("[block] self-test FAILED: partition view I/O\n");
            return;
        }
        for (u32 i = 0; i < 512; ++i)
        {
            if (read_buf[i] != write_b[i])
            {
                SerialWrite("[block] self-test FAILED: partition view LBA mapping\n");
                return;
            }
        }
    }

    // Flush must succeed on any registered handle — RAM backend
    // has no flush op so this exercises the absent-flush-success
    // path documented in BlockDeviceFlush().
    if (BlockDeviceFlush(h) != 0)
    {
        SerialWrite("[block] self-test FAILED: flush rejected on RAM device\n");
        return;
    }
    // Flush on an invalid handle is a caller bug.
    if (BlockDeviceFlush(kBlockHandleInvalid) != -1)
    {
        SerialWrite("[block] self-test FAILED: flush on invalid handle accepted\n");
        return;
    }

    SerialWrite("[block] self-test OK (RAM device write + read + OOB reject + discard + flush)\n");
}

} // namespace duetos::drivers::storage
