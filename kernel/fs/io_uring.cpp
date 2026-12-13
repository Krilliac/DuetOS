/*
 * DuetOS — Kernel io_uring asynchronous I/O ring implementation (Wave 16).
 *
 * See `kernel/fs/io_uring.h` for ABI constants, UAPI struct layout, and the
 * portable freestanding `IoUringEngine` state machine.
 *
 * This TU owns:
 *   - Bounded kernel pool (`kIoUringPoolCap = 8`) backed by 4 KiB physical
 *     frames (`mm::AllocateFrame` / `mm::FreeFrame`).
 *   - Reference-counted lifetime (`fd_refs`, `map_refs`, `active_ops`) so
 *     concurrent close, munmap, active enter/register, and process teardown
 *     cannot trigger use-after-free on backing pages.
 *   - Borrowed shared-page `mmap(2)` / `munmap(2)` for `IORING_OFF_SQ_RING`,
 *     `IORING_OFF_CQ_RING`, and `IORING_OFF_SQES`, plus `IORING_SETUP_NO_MMAP`
 *     user-copy fallback (`CopyFromUser` / `CopyToUser`).
 *   - `IORING_ENTER_GETEVENTS` waiting via `sched::WaitQueue` (min_complete,
 *     ext-arg timeout, signal interruption; exclusive-enter ownership is
 *     dropped while sleeping).
 *   - `IoUringSelfTest()` boot self-test.
 *
 * Lock-order invariants:
 *   - `g_io_uring_lock` (`sync::kLockClassIoUring`) is a leaf metadata lock.
 *   - NEVER held across: `AllocateFrame` / `FreeFrame`, `CopyFromUser` /
 *     `CopyToUser`, VFS/Linux I/O callbacks, `AddressSpace*`, `ProcessRetain`
 *     / `ProcessRelease`, `WaitQueueBlock*`, `WaitQueueWakeAll`, or logging.
 */

#include "fs/io_uring.h"
#include "fs/io_uring_engine.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "util/nospec.h"

namespace duetos::fs
{

namespace
{

constexpr u64 kMapShared = 0x01;
constexpr u64 kMapPrivate = 0x02;
constexpr u64 kMapFixed = 0x10;
constexpr u64 kMapAnonymous = 0x20;
constexpr u64 kMapFixedNoreplace = 0x100000;

constexpr u64 kProtWrite = 0x2;
constexpr u64 kProtExec = 0x4;

struct ReclaimFrames
{
    mm::PhysAddr ring_frames[kIoUringMaxRingPages]{};
    u32 ring_page_count = 0;
    mm::PhysAddr sqe_frames[kIoUringMaxSqePages]{};
    u32 sqe_page_count = 0;
};

void FreeReclaimedFrames(const ReclaimFrames& rf)
{
    for (u32 i = 0; i < rf.ring_page_count; ++i)
    {
        if (rf.ring_frames[i] != mm::kNullFrame)
        {
            mm::FreeFrame(rf.ring_frames[i]);
        }
    }
    for (u32 i = 0; i < rf.sqe_page_count; ++i)
    {
        if (rf.sqe_frames[i] != mm::kNullFrame)
        {
            mm::FreeFrame(rf.sqe_frames[i]);
        }
    }
}

struct IoUringSlot
{
    bool in_use = false;
    bool closing = false;
    bool enter_in_progress = false;
    bool no_mmap = false;
    u32 fd_refs = 0;
    u32 map_refs = 0;
    u32 active_ops = 0;
    u64 owner_pid = 0;
    u64 generation = 0;
    u32 sq_entries = 0;
    u32 cq_entries = 0;
    u32 ring_page_count = 0;
    u32 sqe_page_count = 0;
    mm::PhysAddr ring_frames[kIoUringMaxRingPages]{};
    mm::PhysAddr sqe_frames[kIoUringMaxSqePages]{};
    u64 user_ring_addr = 0;
    u64 user_sqes_addr = 0;
    u64 cqe_seq = 0;
    sched::WaitQueue cqe_wq{};
    IoUringEngine engine{};
};

struct IoUringSharedMap
{
    bool in_use = false;
    bool publishing = false;
    bool is_sqes = false;
    u8 _pad = 0;
    u32 ring_idx = 0;
    u32 page_count = 0;
    u64 base_va = 0;
    u64 owner_pid = 0;
    core::Process* owner = nullptr;
};

IoUringSlot g_rings[kIoUringPoolCap]{};
IoUringSharedMap g_ring_maps[kIoUringMapCap]{};

constinit sync::SpinLock g_io_uring_lock = {
    .next_ticket = 0,
    .now_serving = 0,
    .owner_cpu = 0xFFFFFFFFu,
    .class_id = sync::kLockClassIoUring,
};

u64 PageUp(u64 x)
{
    if (x > (~u64{0} - (kIoUringPageBytes - 1ULL)))
    {
        return 0;
    }
    return (x + (kIoUringPageBytes - 1ULL)) & ~static_cast<u64>(kIoUringPageBytes - 1ULL);
}

bool RangeHasAnyPresentPte(const mm::AddressSpace* as, u64 base, u64 aligned)
{
    if (as == nullptr || aligned == 0)
    {
        return false;
    }
    for (u64 off = 0; off < aligned; off += mm::kPageSize)
    {
        if ((mm::AddressSpaceProbePteRaw(as, base + off) & mm::kPagePresent) != 0)
        {
            return true;
        }
    }
    return false;
}

void AdvanceCqeSequenceLocked(IoUringSlot& slot)
{
    const u64 prev = __atomic_load_n(&slot.cqe_seq, __ATOMIC_RELAXED);
    if (prev != ~u64{0})
    {
        __atomic_store_n(&slot.cqe_seq, prev + 1ULL, __ATOMIC_RELEASE);
    }
}

void ClaimReclaimableLocked(IoUringSlot& slot, ReclaimFrames* out)
{
    if (!slot.in_use || slot.fd_refs != 0 || slot.map_refs != 0 || slot.active_ops != 0)
    {
        return;
    }
    out->ring_page_count = slot.ring_page_count;
    for (u32 i = 0; i < slot.ring_page_count && i < kIoUringMaxRingPages; ++i)
    {
        out->ring_frames[i] = slot.ring_frames[i];
        slot.ring_frames[i] = mm::kNullFrame;
    }
    out->sqe_page_count = slot.sqe_page_count;
    for (u32 i = 0; i < slot.sqe_page_count && i < kIoUringMaxSqePages; ++i)
    {
        out->sqe_frames[i] = slot.sqe_frames[i];
        slot.sqe_frames[i] = mm::kNullFrame;
    }
    // Reset slot fields individually without overwriting `slot.cqe_wq`,
    // `slot.generation`, or `slot.cqe_seq`: `cqe_wq` is owned by `g_sched_lock`
    // and concurrent `WaitQueueWakeAll(&s.cqe_wq)` calls execute after
    // `g_io_uring_lock` is released.
    slot.in_use = false;
    slot.closing = false;
    slot.enter_in_progress = false;
    slot.no_mmap = false;
    slot.fd_refs = 0;
    slot.map_refs = 0;
    slot.active_ops = 0;
    slot.owner_pid = 0;
    slot.sq_entries = 0;
    slot.cq_entries = 0;
    slot.ring_page_count = 0;
    slot.sqe_page_count = 0;
    slot.user_ring_addr = 0;
    slot.user_sqes_addr = 0;
    slot.engine.Reset();
}

void IoUringReapExitedOwners()
{
    struct ReapItem
    {
        u32 ring_idx = 0;
        core::Process* owner = nullptr;
    };
    ReapItem items[kIoUringMapCap]{};
    u32 item_count = 0;
    ReclaimFrames reclaimed[kIoUringPoolCap]{};
    u32 reclaimed_count = 0;

    {
        sync::SpinLockGuard guard(g_io_uring_lock);
        for (u32 i = 0; i < kIoUringMapCap; ++i)
        {
            IoUringSharedMap& entry = g_ring_maps[i];
            if (!entry.in_use || entry.publishing || entry.owner == nullptr)
            {
                continue;
            }
            if (core::ProcessLifecycleLoad(entry.owner) != core::ProcessLifecycleState::Exited)
            {
                continue;
            }
            const u32 ridx = entry.ring_idx;
            items[item_count].ring_idx = ridx;
            items[item_count].owner = entry.owner;
            ++item_count;
            entry = IoUringSharedMap{};
            if (ridx < kIoUringPoolCap && g_rings[ridx].map_refs > 0)
            {
                --g_rings[ridx].map_refs;
                if (g_rings[ridx].fd_refs == 0 && g_rings[ridx].map_refs == 0 && g_rings[ridx].active_ops == 0 &&
                    reclaimed_count < kIoUringPoolCap)
                {
                    ClaimReclaimableLocked(g_rings[ridx], &reclaimed[reclaimed_count++]);
                }
            }
        }
    }

    for (u32 i = 0; i < reclaimed_count; ++i)
    {
        FreeReclaimedFrames(reclaimed[i]);
    }
    for (u32 i = 0; i < item_count; ++i)
    {
        core::ProcessRelease(items[i].owner);
    }
}

struct IoUringPin
{
    u32 idx = kIoUringPoolCap;
    IoUringSlot* slot = nullptr;

    IoUringPin(u32 slot_idx, u64 expected_owner_pid)
    {
        if (slot_idx >= kIoUringPoolCap)
        {
            return;
        }
        sync::SpinLockGuard guard(g_io_uring_lock);
        IoUringSlot& s = g_rings[slot_idx];
        if (s.in_use && !s.closing && s.fd_refs > 0 && s.owner_pid == expected_owner_pid && s.active_ops != ~0u)
        {
            ++s.active_ops;
            idx = slot_idx;
            slot = &s;
        }
    }

    ~IoUringPin() { Release(); }

    void Release()
    {
        if (slot == nullptr)
        {
            return;
        }
        ReclaimFrames rf{};
        {
            sync::SpinLockGuard guard(g_io_uring_lock);
            IoUringSlot& s = g_rings[idx];
            if (s.active_ops > 0)
            {
                --s.active_ops;
            }
            ClaimReclaimableLocked(s, &rf);
        }
        FreeReclaimedFrames(rf);
        slot = nullptr;
        idx = kIoUringPoolCap;
    }

    explicit operator bool() const { return slot != nullptr; }

    IoUringPin(const IoUringPin&) = delete;
    IoUringPin& operator=(const IoUringPin&) = delete;
};

// Exclusive ownership of one ring's engine (one enter / register at a time).
// Task context only; never held across a sleep by IoUringEnterRing's wait.
struct IoUringExclusiveGuard
{
    IoUringSlot* slot = nullptr;
    bool owned = false;
    u64 posted_at_acquire = 0;
    u64 consumed_at_acquire = 0;

    explicit IoUringExclusiveGuard(IoUringSlot* s, bool wait_if_busy) : slot(s)
    {
        if (slot == nullptr)
        {
            return;
        }
        for (;;)
        {
            u64 observed = 0;
            bool should_wait = false;
            {
                sync::SpinLockGuard guard(g_io_uring_lock);
                if (slot->closing)
                {
                    return;
                }
                if (!slot->enter_in_progress)
                {
                    slot->enter_in_progress = true;
                    owned = true;
                    posted_at_acquire = slot->engine.CqePostedTotal();
                    consumed_at_acquire = slot->engine.SqesConsumed();
                    return;
                }
                if (!wait_if_busy)
                {
                    return;
                }
                observed = __atomic_load_n(&slot->cqe_seq, __ATOMIC_ACQUIRE);
                should_wait = true;
            }
            if (!should_wait)
            {
                return;
            }
            const auto wr =
                sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(&slot->cqe_wq, &slot->cqe_seq, observed, 1);
            if (wr == sched::WaitQueueBlockResult::Cancelled)
            {
                return;
            }
        }
    }

    ~IoUringExclusiveGuard() { (void)Release(); }

    /// Drop ownership now and return the CQ sequence right after the release
    /// (a GETEVENTS waiter blocks on that value, so a CQE posted by any later
    /// owner wakes it). Waiters are woken only when this hold posted a CQE or
    /// consumed an SQE: idle waiters that re-take the guard just to sweep must
    /// not wake each other in a loop. Contending owners poll every tick.
    u64 Release()
    {
        if (slot == nullptr)
        {
            return 0;
        }
        if (!owned)
        {
            return __atomic_load_n(&slot->cqe_seq, __ATOMIC_ACQUIRE);
        }
        const bool changed =
            slot->engine.CqePostedTotal() != posted_at_acquire || slot->engine.SqesConsumed() != consumed_at_acquire;
        u64 seq = 0;
        {
            sync::SpinLockGuard guard(g_io_uring_lock);
            slot->enter_in_progress = false;
            if (changed)
            {
                AdvanceCqeSequenceLocked(*slot);
            }
            seq = __atomic_load_n(&slot->cqe_seq, __ATOMIC_ACQUIRE);
        }
        owned = false;
        if (changed)
        {
            sched::WaitQueueWakeAll(&slot->cqe_wq);
        }
        return seq;
    }

    explicit operator bool() const { return owned; }

    IoUringExclusiveGuard(const IoUringExclusiveGuard&) = delete;
    IoUringExclusiveGuard& operator=(const IoUringExclusiveGuard&) = delete;
};

bool SyncNoMmapIn(IoUringSlot& slot)
{
    if (!slot.no_mmap)
    {
        return true;
    }
    // Copy user-maintained tail/head/sq_array + SQEs into kernel backing pages.
    IoUringRingHeader user_hdr{};
    if (!mm::CopyFromUser(&user_hdr, reinterpret_cast<const void*>(slot.user_ring_addr), sizeof(user_hdr)))
    {
        return false;
    }
    IoUringRingHeader* khdr = slot.engine.Header();
    khdr->sq_tail = user_hdr.sq_tail;
    khdr->cq_head = user_hdr.cq_head;

    const u64 sq_array_bytes = static_cast<u64>(slot.sq_entries) * sizeof(u32);
    if (!mm::CopyFromUser(slot.engine.SqArray(),
                          reinterpret_cast<const void*>(slot.user_ring_addr + kIoUringSqArrayOffset), sq_array_bytes))
    {
        return false;
    }

    u64 copied = 0;
    const u64 total_sqe_bytes = static_cast<u64>(slot.sq_entries) * sizeof(IoUringSqe);
    for (u32 pg = 0; pg < slot.sqe_page_count && copied < total_sqe_bytes; ++pg)
    {
        u64 chunk = total_sqe_bytes - copied;
        if (chunk > kIoUringPageBytes)
        {
            chunk = kIoUringPageBytes;
        }
        void* dst = mm::PhysToVirt(slot.sqe_frames[pg]);
        if (!mm::CopyFromUser(dst, reinterpret_cast<const void*>(slot.user_sqes_addr + copied), chunk))
        {
            return false;
        }
        copied += chunk;
    }
    return true;
}

bool CopyOutToUserRing(void* ctx, u64 ring_offset, const void* src, u64 len)
{
    const auto* slot = static_cast<const IoUringSlot*>(ctx);
    return mm::CopyToUser(reinterpret_cast<void*>(slot->user_ring_addr + ring_offset), src, len);
}

// CQEs first, then kernel-owned header fields, cq_tail last (see
// IoUringEngine::PublishToUser). `full_header` only at setup.
bool SyncNoMmapOut(IoUringSlot& slot, bool full_header = false)
{
    if (!slot.no_mmap)
    {
        return true;
    }
    return slot.engine.PublishToUser(&CopyOutToUserRing, &slot, full_header);
}

} // namespace

i64 IoUringCreateRing(core::Process* owner, u32 entries, IoUringParams* params, u32* slot_out)
{
    IoUringReapExitedOwners();
    if (params == nullptr || slot_out == nullptr)
    {
        return kIoUringErrFault;
    }
    *slot_out = kIoUringPoolCap;

    if (params->resv[0] != 0 || params->resv[1] != 0 || params->resv[2] != 0)
    {
        return kIoUringErrInval;
    }
    if ((params->flags & ~kIoUringSetupSupportedFlags) != 0)
    {
        return kIoUringErrInval;
    }

    const bool clamp = (params->flags & kIoUringSetupClamp) != 0;
    const u32 sq_entries = IoUringRoundPow2(entries, kIoUringMaxEntries, clamp);
    if (sq_entries == 0)
    {
        return kIoUringErrInval;
    }

    u32 cq_entries = 0;
    if ((params->flags & kIoUringSetupCqSize) != 0)
    {
        if (params->cq_entries < sq_entries)
        {
            return kIoUringErrInval;
        }
        cq_entries = IoUringRoundPow2(params->cq_entries, kIoUringMaxCqEntries, clamp);
        if (cq_entries == 0 || cq_entries < sq_entries)
        {
            return kIoUringErrInval;
        }
    }
    else
    {
        cq_entries = sq_entries * 2u;
        if (cq_entries > kIoUringMaxCqEntries)
        {
            cq_entries = kIoUringMaxCqEntries;
        }
    }

    const u32 ring_pages = IoUringRingPageCount(cq_entries);
    const u32 sqe_pages = IoUringSqePageCount(sq_entries);
    if (ring_pages > kIoUringMaxRingPages || sqe_pages > kIoUringMaxSqePages)
    {
        return kIoUringErrInval;
    }

    const bool no_mmap = (params->flags & kIoUringSetupNoMmap) != 0;
    u64 user_ring_addr = 0;
    u64 user_sqes_addr = 0;
    if (no_mmap)
    {
        user_ring_addr = params->sq_off.user_addr;
        user_sqes_addr = params->cq_off.user_addr;
        const bool is_pe32 = (owner != nullptr && owner->user_is_pe32);
        const u64 ring_bytes = static_cast<u64>(ring_pages) * kIoUringPageBytes;
        const u64 sqe_bytes = static_cast<u64>(sqe_pages) * kIoUringPageBytes;
        if (user_ring_addr == 0 || user_sqes_addr == 0 || (user_ring_addr & 7ULL) != 0 ||
            (user_sqes_addr & 7ULL) != 0 || !mm::IsUserAddressRangeForMode(user_ring_addr, ring_bytes, is_pe32) ||
            !mm::IsUserAddressRangeForMode(user_sqes_addr, sqe_bytes, is_pe32))
        {
            return kIoUringErrFault;
        }
    }

    // Allocate & zero backing frames strictly outside g_io_uring_lock.
    ReclaimFrames alloc{};
    for (u32 i = 0; i < ring_pages; ++i)
    {
        const mm::PhysAddr f = mm::AllocateFrame().value_or(mm::kNullFrame);
        if (f == mm::kNullFrame)
        {
            FreeReclaimedFrames(alloc);
            return kIoUringErrNomem;
        }
        auto* p = static_cast<u8*>(mm::PhysToVirt(f));
        for (u32 b = 0; b < kIoUringPageBytes; ++b)
        {
            p[b] = 0;
        }
        alloc.ring_frames[alloc.ring_page_count++] = f;
    }
    for (u32 i = 0; i < sqe_pages; ++i)
    {
        const mm::PhysAddr f = mm::AllocateFrame().value_or(mm::kNullFrame);
        if (f == mm::kNullFrame)
        {
            FreeReclaimedFrames(alloc);
            return kIoUringErrNomem;
        }
        auto* p = static_cast<u8*>(mm::PhysToVirt(f));
        for (u32 b = 0; b < kIoUringPageBytes; ++b)
        {
            p[b] = 0;
        }
        alloc.sqe_frames[alloc.sqe_page_count++] = f;
    }

    IoUringMemoryView view{};
    view.ring_page_count = ring_pages;
    for (u32 i = 0; i < ring_pages; ++i)
    {
        view.ring_pages[i] = static_cast<u8*>(mm::PhysToVirt(alloc.ring_frames[i]));
    }
    view.sqe_page_count = sqe_pages;
    for (u32 i = 0; i < sqe_pages; ++i)
    {
        view.sqe_pages[i] = static_cast<u8*>(mm::PhysToVirt(alloc.sqe_frames[i]));
    }

    i32 chosen = -1;
    {
        sync::SpinLockGuard guard(g_io_uring_lock);
        for (u32 i = 0; i < kIoUringPoolCap; ++i)
        {
            if (!g_rings[i].in_use && g_rings[i].generation != ~u64{0})
            {
                IoUringSlot& s = g_rings[i];
                ++s.generation;
                s.in_use = true;
                s.closing = false;
                s.enter_in_progress = false;
                s.no_mmap = no_mmap;
                s.fd_refs = 1;
                s.map_refs = 0;
                s.active_ops = 0;
                s.owner_pid = (owner != nullptr) ? owner->pid : 0ULL;
                s.sq_entries = sq_entries;
                s.cq_entries = cq_entries;
                s.ring_page_count = ring_pages;
                s.sqe_page_count = sqe_pages;
                for (u32 p = 0; p < ring_pages; ++p)
                {
                    s.ring_frames[p] = alloc.ring_frames[p];
                }
                for (u32 p = 0; p < sqe_pages; ++p)
                {
                    s.sqe_frames[p] = alloc.sqe_frames[p];
                }
                s.user_ring_addr = user_ring_addr;
                s.user_sqes_addr = user_sqes_addr;
                (void)s.engine.Init(sq_entries, cq_entries, view);
                s.engine.PopulateParams(params, params->flags);
                if (no_mmap)
                {
                    params->sq_off.user_addr = user_ring_addr;
                    params->cq_off.user_addr = user_sqes_addr;
                }
                chosen = static_cast<i32>(i);
                break;
            }
        }
    }

    if (chosen < 0)
    {
        FreeReclaimedFrames(alloc);
        return kIoUringErrNomem;
    }

    if (no_mmap && owner != nullptr)
    {
        const u32 idx = static_cast<u32>(chosen);
        IoUringPin pin(idx, owner->pid);
        if (!pin || !SyncNoMmapOut(*pin.slot, /*full_header=*/true))
        {
            pin.Release();
            IoUringCloseFd(idx);
            return kIoUringErrFault;
        }
    }

    *slot_out = static_cast<u32>(chosen);
    return 0;
}

void IoUringCloseFd(u32 slot_idx)
{
    if (slot_idx >= kIoUringPoolCap)
    {
        return;
    }
    ReclaimFrames rf{};
    sched::WaitQueue* wq_to_wake = nullptr;
    {
        sync::SpinLockGuard guard(g_io_uring_lock);
        IoUringSlot& s = g_rings[slot_idx];
        if (!s.in_use)
        {
            return;
        }
        s.closing = true;
        if (s.fd_refs > 0)
        {
            --s.fd_refs;
        }
        AdvanceCqeSequenceLocked(s);
        wq_to_wake = &s.cqe_wq;
        ClaimReclaimableLocked(s, &rf);
    }
    if (wq_to_wake != nullptr)
    {
        sched::WaitQueueWakeAll(wq_to_wake);
    }
    FreeReclaimedFrames(rf);
}

void IoUringDetachProcess(u64 pid)
{
    if (pid == 0)
    {
        return;
    }

    // Step 1: Unmap and release any borrowed shared mappings owned by `pid`.
    for (;;)
    {
        IoUringSharedMap claimed{};
        mm::PhysAddr frames_copy[kIoUringMaxSqePages]{};
        u32 frame_count = 0;
        bool found = false;
        {
            sync::SpinLockGuard guard(g_io_uring_lock);
            for (u32 i = 0; i < kIoUringMapCap; ++i)
            {
                IoUringSharedMap& entry = g_ring_maps[i];
                if (!entry.in_use || entry.publishing || entry.owner_pid != pid)
                {
                    continue;
                }
                claimed = entry;
                entry = IoUringSharedMap{};
                if (claimed.ring_idx < kIoUringPoolCap)
                {
                    const IoUringSlot& s = g_rings[claimed.ring_idx];
                    if (s.in_use)
                    {
                        const u32 avail = claimed.is_sqes ? s.sqe_page_count : s.ring_page_count;
                        frame_count = (claimed.page_count < avail) ? claimed.page_count : avail;
                        for (u32 p = 0; p < frame_count; ++p)
                        {
                            frames_copy[p] = claimed.is_sqes ? s.sqe_frames[p] : s.ring_frames[p];
                        }
                    }
                }
                found = true;
                break;
            }
        }
        if (!found)
        {
            break;
        }

        if (claimed.owner != nullptr && claimed.owner->as != nullptr &&
            core::ProcessLifecycleLoad(claimed.owner) != core::ProcessLifecycleState::Exited)
        {
            bool unmapped = false;
            if (frame_count == claimed.page_count && frame_count > 0)
            {
                unmapped = mm::AddressSpaceUnmapBorrowedRangeExpected(claimed.owner->as, claimed.base_va, frames_copy,
                                                                      frame_count);
            }
            if (!unmapped)
            {
                for (u32 pg = 0; pg < claimed.page_count; ++pg)
                {
                    (void)mm::AddressSpaceUnmapBorrowedPage(claimed.owner->as,
                                                            claimed.base_va + static_cast<u64>(pg) * mm::kPageSize);
                }
            }
        }

        ReclaimFrames rf{};
        {
            sync::SpinLockGuard guard(g_io_uring_lock);
            if (claimed.ring_idx < kIoUringPoolCap)
            {
                IoUringSlot& s = g_rings[claimed.ring_idx];
                if (s.map_refs > 0)
                {
                    --s.map_refs;
                }
                ClaimReclaimableLocked(s, &rf);
            }
        }
        FreeReclaimedFrames(rf);
        if (claimed.owner != nullptr)
        {
            core::ProcessRelease(claimed.owner);
        }
    }

    // Step 2: Mark any rings owned by `pid` closing, wake waiters, and reclaim
    // slots whose fd_refs & active_ops are already drained.
    sched::WaitQueue* wqs[kIoUringPoolCap]{};
    u32 wq_count = 0;
    ReclaimFrames reclaimed[kIoUringPoolCap]{};
    u32 reclaimed_count = 0;
    {
        sync::SpinLockGuard guard(g_io_uring_lock);
        for (u32 i = 0; i < kIoUringPoolCap; ++i)
        {
            IoUringSlot& s = g_rings[i];
            if (!s.in_use || s.owner_pid != pid)
            {
                continue;
            }
            s.closing = true;
            AdvanceCqeSequenceLocked(s);
            wqs[wq_count++] = &s.cqe_wq;
            if (s.fd_refs == 0 && s.map_refs == 0 && s.active_ops == 0)
            {
                ClaimReclaimableLocked(s, &reclaimed[reclaimed_count++]);
            }
        }
    }
    for (u32 i = 0; i < wq_count; ++i)
    {
        sched::WaitQueueWakeAll(wqs[i]);
    }
    for (u32 i = 0; i < reclaimed_count; ++i)
    {
        FreeReclaimedFrames(reclaimed[i]);
    }
}

i64 IoUringEnterRing(core::Process* caller, u32 slot_idx, u32 to_submit, u32 min_complete, u32 flags,
                     const IoUringTimespec* wait_ts, const IoUringBackendOps& ops)
{
    if ((flags & ~kIoUringEnterSupportedMask) != 0)
    {
        return kIoUringErrInval;
    }

    const u64 caller_pid = (caller != nullptr) ? caller->pid : 0ULL;
    IoUringPin pin(slot_idx, caller_pid);
    if (!pin)
    {
        return kIoUringErrBadf;
    }
    IoUringSlot& slot = *pin.slot;
    const auto now_ticks = [&ops]() -> u64
    { return (ops.now_ticks != nullptr) ? ops.now_ticks(ops.ctx) : sched::SchedNowTicks(); };

    u64 consumed = 0;
    bool blocked = false;
    {
        IoUringExclusiveGuard excl(&slot, /*wait_if_busy=*/true);
        if (!excl)
        {
            return kIoUringErrIntr;
        }
        if (!SyncNoMmapIn(slot))
        {
            return kIoUringErrFault;
        }
        const u64 consumed_before = slot.engine.SqesConsumed();
        if (to_submit > 0)
        {
            (void)slot.engine.DrainAndExecute(to_submit, ops);
            blocked = slot.engine.LastSubmitBlocked();
        }
        // Sweep once so already-ready poll/timeout requests complete (and
        // SQEs held by a drain are re-driven) without entering the wait.
        (void)slot.engine.PollPending(ops);
        consumed = slot.engine.SqesConsumed() - consumed_before;
        if (!SyncNoMmapOut(slot))
        {
            return kIoUringErrFault;
        }
    }

    // SQEs re-driven on behalf of an earlier call are not reported here: the
    // caller sees consumption through sq_head (liburing recomputes to_submit
    // from it), and reporting more than to_submit would underflow its count.
    const u32 reported = (consumed < to_submit) ? static_cast<u32>(consumed) : to_submit;
    if (to_submit > 0 && reported == 0 && blocked)
    {
        return kIoUringErrBusy; // IORING_FEAT_NODROP backpressure: reap CQEs, then retry
    }
    if ((flags & kIoUringEnterGetEvents) == 0 || min_complete == 0)
    {
        return static_cast<i64>(reported);
    }
    const auto finish = [reported](i64 err) -> i64 { return (reported > 0) ? static_cast<i64>(reported) : err; };

    const u32 want = (min_complete < slot.cq_entries) ? min_complete : slot.cq_entries;
    IoUringWaitInputs in{};
    in.min_complete = want;
    if (wait_ts != nullptr)
    {
        if (!IoUringTimespecToTicks(*wait_ts, now_ticks(), /*abs_time=*/false, &in.deadline))
        {
            return finish(kIoUringErrInval);
        }
        in.has_deadline = true;
    }

    bool resweep_once = false;
    for (;;)
    {
        u64 observed = 0;
        {
            IoUringExclusiveGuard excl(&slot, /*wait_if_busy=*/true);
            if (!excl)
            {
                return finish(kIoUringErrIntr); // ring closing or task cancelled
            }
            if (!SyncNoMmapIn(slot))
            {
                return finish(kIoUringErrFault);
            }
            (void)slot.engine.PollPending(ops);
            in.ready = slot.engine.CqReadyCount();
            in.has_polls = slot.engine.HasPendingPolls();
            in.has_timeout = slot.engine.EarliestTimeoutDeadline(&in.earliest_timeout);
            if (!SyncNoMmapOut(slot))
            {
                return finish(kIoUringErrFault);
            }
            // Drop ownership before sleeping so other submitters progress.
            observed = excl.Release();
        }
        in.interrupted = (in.ready < want) && ops.interrupted != nullptr && ops.interrupted(ops.ctx);
        in.now = now_ticks();
        const IoUringWaitPlan plan = IoUringPlanWait(in);
        if (plan.action == IoUringWaitAction::Done)
        {
            return static_cast<i64>(reported);
        }
        if (plan.action == IoUringWaitAction::Interrupted)
        {
            return finish(kIoUringErrIntr);
        }
        if (plan.action == IoUringWaitAction::TimedOut)
        {
            return finish(kIoUringErrTime);
        }
        if (plan.ticks == 0 && !resweep_once)
        {
            resweep_once = true; // an armed TIMEOUT fell due after the sweep: sweep again now
            continue;
        }
        // The clock moved past an armed TIMEOUT again between the re-sweep
        // and the plan: wait one tick instead of spinning.
        const u64 ticks = (plan.ticks == 0) ? 1ULL : plan.ticks;
        resweep_once = false;
        const auto wr =
            sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(&slot.cqe_wq, &slot.cqe_seq, observed, ticks);
        if (wr == sched::WaitQueueBlockResult::Cancelled)
        {
            return finish(kIoUringErrIntr);
        }
    }
}

i64 IoUringRegisterRing(core::Process* caller, u32 slot_idx, u32 opcode, u64 user_arg, u32 nr_args)
{
    const u64 caller_pid = (caller != nullptr) ? caller->pid : 0ULL;
    IoUringPin pin(slot_idx, caller_pid);
    if (!pin)
    {
        return kIoUringErrBadf;
    }

    IoUringExclusiveGuard excl(pin.slot, /*wait_if_busy=*/false);
    if (!excl)
    {
        return kIoUringErrBusy;
    }

    IoUringSlot& slot = *pin.slot;
    switch (opcode)
    {
    case kIoUringRegisterBuffers:
    {
        if (user_arg == 0 || nr_args == 0 || nr_args > kIoUringMaxRegBuffers)
        {
            return kIoUringErrInval;
        }
        IoUringIovec iovs[kIoUringMaxRegBuffers]{};
        if (caller != nullptr)
        {
            if (!mm::CopyFromUser(iovs, reinterpret_cast<const void*>(user_arg),
                                  static_cast<u64>(nr_args) * sizeof(IoUringIovec)))
            {
                return kIoUringErrFault;
            }
            for (u32 i = 0; i < nr_args; ++i)
            {
                if (iovs[i].base == 0 || iovs[i].len == 0 || iovs[i].len > kIoUringMaxRegBufBytes ||
                    !mm::IsUserAddressRangeForMode(iovs[i].base, iovs[i].len, caller->user_is_pe32))
                {
                    return kIoUringErrFault;
                }
            }
        }
        else
        {
            const auto* src = reinterpret_cast<const IoUringIovec*>(user_arg);
            for (u32 i = 0; i < nr_args; ++i)
            {
                iovs[i] = src[i];
            }
        }
        return slot.engine.RegisterBuffers(iovs, nr_args);
    }

    case kIoUringUnregisterBuffers:
        if (user_arg != 0 || nr_args != 0)
        {
            return kIoUringErrInval;
        }
        return slot.engine.UnregisterBuffers();

    case kIoUringRegisterFiles:
    {
        if (user_arg == 0 || nr_args == 0 || nr_args > kIoUringMaxRegFiles)
        {
            return kIoUringErrInval;
        }
        i32 fds[kIoUringMaxRegFiles]{};
        // Descriptor identity per slot: a later close+reopen (or dup2) at the
        // same fd number must not redirect fixed-file I/O to the new file.
        u64 identities[kIoUringMaxRegFiles]{};
        if (caller != nullptr)
        {
            if (!mm::CopyFromUser(fds, reinterpret_cast<const void*>(user_arg),
                                  static_cast<u64>(nr_args) * sizeof(i32)))
            {
                return kIoUringErrFault;
            }
            for (u32 i = 0; i < nr_args; ++i)
            {
                if (fds[i] == -1)
                {
                    continue; // sparse slot
                }
                if (fds[i] < 0 || fds[i] >= 16)
                {
                    return kIoUringErrBadf;
                }
                const u32 masked = static_cast<u32>(util::MaskedIndex(static_cast<u64>(fds[i]), 16));
                core::LinuxFdAcquired acquired{};
                if (!core::LinuxFdAcquire(caller, masked, 0, &acquired))
                {
                    return kIoUringErrBadf;
                }
                const bool is_uring = (acquired.snapshot.state == kLinuxFdStateIoUring);
                identities[i] = IoUringFdIdentityToken(acquired.snapshot.generation, acquired.snapshot.state);
                core::LinuxFdAcquiredRelease(&acquired);
                if (is_uring)
                {
                    return kIoUringErrBadf; // disallow self-referential io_uring fd registration
                }
            }
        }
        else
        {
            const auto* src = reinterpret_cast<const i32*>(user_arg);
            for (u32 i = 0; i < nr_args; ++i)
            {
                fds[i] = src[i];
            }
        }
        return slot.engine.RegisterFiles(fds, nr_args, identities);
    }

    case kIoUringUnregisterFiles:
        if (user_arg != 0 || nr_args != 0)
        {
            return kIoUringErrInval;
        }
        return slot.engine.UnregisterFiles();

    case kIoUringRegisterProbe:
    {
        if (user_arg == 0)
        {
            return kIoUringErrFault;
        }
        if (nr_args > kIoUringMaxProbeOps)
        {
            return kIoUringErrInval;
        }
        IoUringProbe hdr{};
        IoUringProbeOp ops[kIoUringOpLast]{};
        IoUringFillProbe(&hdr, ops, nr_args);
        if (caller != nullptr)
        {
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_arg), &hdr, sizeof(hdr)))
            {
                return kIoUringErrFault;
            }
            if (hdr.ops_len > 0)
            {
                if (!mm::CopyToUser(reinterpret_cast<void*>(user_arg + sizeof(hdr)), ops,
                                    static_cast<u64>(hdr.ops_len) * sizeof(IoUringProbeOp)))
                {
                    return kIoUringErrFault;
                }
            }
        }
        else
        {
            *reinterpret_cast<IoUringProbe*>(user_arg) = hdr;
            auto* dst_ops = reinterpret_cast<IoUringProbeOp*>(user_arg + sizeof(hdr));
            for (u32 i = 0; i < hdr.ops_len; ++i)
            {
                dst_ops[i] = ops[i];
            }
        }
        return 0;
    }

    default:
        return kIoUringErrInval;
    }
}

i64 IoUringTryMmap(core::Process* p, u64 addr, u64 len, u64 prot, u64 flags, u64 fd, u64 off)
{
    IoUringReapExitedOwners();
    if (p == nullptr || p->as == nullptr || (flags & kMapAnonymous) != 0 || fd >= 16)
    {
        return kIoUringMmapNotMine;
    }
    const u32 masked_fd = static_cast<u32>(util::MaskedIndex(fd, 16));
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, masked_fd, kLinuxFdStateIoUring, &acquired))
    {
        return kIoUringMmapNotMine;
    }
    const u32 slot_idx = acquired.snapshot.first_cluster;
    core::LinuxFdAcquiredRelease(&acquired);

    const u64 share_type = flags & 0x0Fu;
    const bool is_shared = (share_type == kMapShared || share_type == (kMapShared | kMapPrivate));
    if (!is_shared || len == 0)
    {
        return kIoUringErrInval;
    }
    if ((prot & kProtExec) != 0)
    {
        return kIoUringErrAcces; // W^X: io_uring rings are never executable
    }

    bool is_sqes = false;
    if (off == kIoUringOffSqRing || off == kIoUringOffCqRing)
    {
        is_sqes = false;
    }
    else if (off == kIoUringOffSqes)
    {
        is_sqes = true;
    }
    else
    {
        return kIoUringErrInval;
    }

    const u64 aligned = PageUp(len);
    if (aligned == 0)
    {
        return kIoUringErrInval;
    }
    const u64 map_pages_u64 = aligned / kIoUringPageBytes;
    if (map_pages_u64 == 0 || map_pages_u64 > kIoUringMaxSqePages)
    {
        return kIoUringErrInval;
    }
    const u32 map_pages = static_cast<u32>(map_pages_u64);

    const bool is_fixed_noreplace = (flags & kMapFixedNoreplace) != 0;
    const bool is_fixed = (flags & kMapFixed) != 0 || is_fixed_noreplace;
    u64 base = 0;
    if (is_fixed)
    {
        if (addr == 0 || (addr & (mm::kPageSize - 1ULL)) != 0 ||
            !mm::IsUserAddressRangeForMode(addr, aligned, p->user_is_pe32))
        {
            return kIoUringErrInval;
        }
        if (is_fixed_noreplace && RangeHasAnyPresentPte(p->as, addr, aligned))
        {
            return kIoUringErrExist;
        }
        base = addr;
    }
    else
    {
        if (!core::ProcessReserveMmapRange(p, aligned, &base) || base == 0 ||
            !mm::IsUserAddressRangeForMode(base, aligned, p->user_is_pe32))
        {
            return kIoUringErrNomem;
        }
    }

    i32 map_slot = -1;
    mm::PhysAddr frames_copy[kIoUringMaxSqePages]{};
    {
        sync::SpinLockGuard guard(g_io_uring_lock);
        if (slot_idx >= kIoUringPoolCap)
        {
            return kIoUringErrBadf;
        }
        IoUringSlot& s = g_rings[slot_idx];
        if (!s.in_use || s.closing || s.fd_refs == 0 || s.owner_pid != p->pid || s.no_mmap)
        {
            return kIoUringErrBadf;
        }
        const u32 region_pages = is_sqes ? s.sqe_page_count : s.ring_page_count;
        if (map_pages > region_pages)
        {
            return kIoUringErrInval;
        }
        for (u32 i = 0; i < kIoUringMapCap; ++i)
        {
            if (!g_ring_maps[i].in_use)
            {
                map_slot = static_cast<i32>(i);
                g_ring_maps[i].in_use = true;
                g_ring_maps[i].publishing = true;
                g_ring_maps[i].is_sqes = is_sqes;
                g_ring_maps[i].ring_idx = slot_idx;
                g_ring_maps[i].page_count = map_pages;
                g_ring_maps[i].base_va = base;
                g_ring_maps[i].owner_pid = p->pid;
                g_ring_maps[i].owner = p;
                break;
            }
        }
        if (map_slot < 0)
        {
            return kIoUringErrNomem;
        }
        ++s.map_refs;
        for (u32 pg = 0; pg < map_pages; ++pg)
        {
            frames_copy[pg] = is_sqes ? s.sqe_frames[pg] : s.ring_frames[pg];
        }
    }

    u64 pte_flags = mm::kPagePresent | mm::kPageUser | mm::kPageNoExecute;
    if ((prot & kProtWrite) != 0)
    {
        pte_flags |= mm::kPageWritable;
    }

    core::ProcessRetain(p);
    if (!mm::AddressSpaceMapBorrowedRange(p->as, base, frames_copy, map_pages, pte_flags))
    {
        ReclaimFrames rf{};
        {
            sync::SpinLockGuard guard(g_io_uring_lock);
            g_ring_maps[map_slot] = IoUringSharedMap{};
            if (g_rings[slot_idx].map_refs > 0)
            {
                --g_rings[slot_idx].map_refs;
            }
            ClaimReclaimableLocked(g_rings[slot_idx], &rf);
        }
        FreeReclaimedFrames(rf);
        core::ProcessRelease(p);
        return kIoUringErrNomem;
    }

    {
        sync::SpinLockGuard guard(g_io_uring_lock);
        g_ring_maps[map_slot].publishing = false;
    }
    return static_cast<i64>(base);
}

u64 IoUringUnmapRange(core::Process* p, u64 addr, u64 len)
{
    IoUringReapExitedOwners();
    if (p == nullptr || p->as == nullptr || len == 0 || (addr & (mm::kPageSize - 1ULL)) != 0)
    {
        return 0;
    }
    const u64 aligned_len = PageUp(len);
    if (aligned_len == 0 || addr > (~u64{0} - aligned_len))
    {
        return 0;
    }
    const u64 req_end = addr + aligned_len;
    u64 unmapped_pages = 0;

    for (;;)
    {
        IoUringSharedMap claimed{};
        mm::PhysAddr frames_copy[kIoUringMaxSqePages]{};
        u32 frame_count = 0;
        bool found = false;
        {
            sync::SpinLockGuard guard(g_io_uring_lock);
            for (u32 i = 0; i < kIoUringMapCap; ++i)
            {
                IoUringSharedMap& entry = g_ring_maps[i];
                if (!entry.in_use || entry.publishing || entry.owner != p)
                {
                    continue;
                }
                const u64 entry_end = entry.base_va + static_cast<u64>(entry.page_count) * mm::kPageSize;
                if (entry.base_va >= addr && entry_end <= req_end)
                {
                    claimed = entry;
                    entry = IoUringSharedMap{};
                    if (claimed.ring_idx < kIoUringPoolCap)
                    {
                        const IoUringSlot& s = g_rings[claimed.ring_idx];
                        if (s.in_use)
                        {
                            const u32 avail = claimed.is_sqes ? s.sqe_page_count : s.ring_page_count;
                            frame_count = (claimed.page_count < avail) ? claimed.page_count : avail;
                            for (u32 pg = 0; pg < frame_count; ++pg)
                            {
                                frames_copy[pg] = claimed.is_sqes ? s.sqe_frames[pg] : s.ring_frames[pg];
                            }
                        }
                    }
                    found = true;
                    break;
                }
            }
        }
        if (!found)
        {
            break;
        }

        bool unmapped = false;
        if (frame_count == claimed.page_count && frame_count > 0)
        {
            unmapped = mm::AddressSpaceUnmapBorrowedRangeExpected(p->as, claimed.base_va, frames_copy, frame_count);
        }
        if (!unmapped)
        {
            for (u32 pg = 0; pg < claimed.page_count; ++pg)
            {
                (void)mm::AddressSpaceUnmapBorrowedPage(p->as, claimed.base_va + static_cast<u64>(pg) * mm::kPageSize);
            }
        }
        unmapped_pages += claimed.page_count;

        ReclaimFrames rf{};
        {
            sync::SpinLockGuard guard(g_io_uring_lock);
            if (claimed.ring_idx < kIoUringPoolCap)
            {
                IoUringSlot& s = g_rings[claimed.ring_idx];
                if (s.map_refs > 0)
                {
                    --s.map_refs;
                }
                ClaimReclaimableLocked(s, &rf);
            }
        }
        FreeReclaimedFrames(rf);
        core::ProcessRelease(claimed.owner);
    }

    return unmapped_pages;
}

// =========================================================================
// Boot-time kernel self-test (`IoUringSelfTest`)
// =========================================================================

namespace
{

[[noreturn]] void PanicUring(const char* what)
{
    core::Panic("fs/io_uring self-test", what);
}

struct SelfTestBackend
{
    u8 file_buf[64]{};
    u32 file_len = 0;
    u32 poll_revents = 0;
    u64 tick = 100;
    bool report_interrupt = false;    // StInterrupted: a signal is pending
    bool ready_on_wait_check = false; // StInterrupted: the poll fd becomes ready
    u32 interrupt_checks = 0;
};

i64 StRead(void* ctx, i32 fd, u64 addr, u32 len, u64 off)
{
    auto* st = static_cast<SelfTestBackend*>(ctx);
    if (fd != 7)
    {
        return kIoUringErrBadf;
    }
    const u64 pos = (off == ~u64{0}) ? 0ULL : off;
    if (pos >= st->file_len)
    {
        return 0;
    }
    u32 avail = st->file_len - static_cast<u32>(pos);
    if (avail > len)
    {
        avail = len;
    }
    auto* dst = reinterpret_cast<u8*>(addr);
    for (u32 i = 0; i < avail; ++i)
    {
        dst[i] = st->file_buf[pos + i];
    }
    return static_cast<i64>(avail);
}

i64 StWrite(void* ctx, i32 fd, u64 addr, u32 len, u64 off)
{
    auto* st = static_cast<SelfTestBackend*>(ctx);
    if (fd != 7)
    {
        return kIoUringErrBadf;
    }
    const u64 pos = (off == ~u64{0}) ? 0ULL : off;
    if (pos + len > sizeof(st->file_buf))
    {
        return kIoUringErrInval;
    }
    const auto* src = reinterpret_cast<const u8*>(addr);
    for (u32 i = 0; i < len; ++i)
    {
        st->file_buf[pos + i] = src[i];
    }
    if (pos + len > st->file_len)
    {
        st->file_len = static_cast<u32>(pos + len);
    }
    return static_cast<i64>(len);
}

i64 StPollProbe(void* ctx, i32 fd, u32 interest)
{
    auto* st = static_cast<SelfTestBackend*>(ctx);
    if (fd != 7)
    {
        return kIoUringErrBadf;
    }
    return static_cast<i64>(st->poll_revents & interest);
}

bool StCopyTimespec(void*, u64 addr, IoUringTimespec* out)
{
    if (addr == 0 || out == nullptr)
    {
        return false;
    }
    *out = *reinterpret_cast<const IoUringTimespec*>(addr);
    return true;
}

u64 StNowTicks(void* ctx)
{
    return static_cast<SelfTestBackend*>(ctx)->tick;
}

// Called by the GETEVENTS loop only while fewer than min_complete CQEs are
// ready, i.e. after a sweep that left the caller short.
bool StInterrupted(void* ctx)
{
    auto* st = static_cast<SelfTestBackend*>(ctx);
    ++st->interrupt_checks;
    if (st->ready_on_wait_check)
    {
        st->poll_revents = 0x1;
    }
    return st->report_interrupt;
}

} // namespace

void IoUringSelfTest()
{
    IoUringParams params{};
    u32 slot_idx = kIoUringPoolCap;
    if (IoUringCreateRing(nullptr, 5, &params, &slot_idx) != 0)
    {
        PanicUring("IoUringCreateRing(5) failed");
    }
    if (params.sq_entries != 8 || params.cq_entries != 16 || (params.features & kIoUringFeatSingleMmap) == 0)
    {
        PanicUring("ring sizing or feature bits mismatch");
    }

    SelfTestBackend st{};
    IoUringBackendOps ops{};
    ops.ctx = &st;
    ops.read = &StRead;
    ops.write = &StWrite;
    ops.poll_probe = &StPollProbe;
    ops.copy_timespec = &StCopyTimespec;
    ops.now_ticks = &StNowTicks;
    ops.interrupted = &StInterrupted;

    // Helper to enqueue one SQE directly into the kernel self-test ring.
    IoUringEngine& eng = g_rings[slot_idx].engine;
    auto push_sqe = [&](const IoUringSqe& sqe)
    {
        IoUringRingHeader* hdr = eng.Header();
        const u32 idx = hdr->sq_tail & (eng.SqEntries() - 1u);
        *eng.SqeAt(idx) = sqe;
        eng.SqArray()[idx] = idx;
        hdr->sq_tail = hdr->sq_tail + 1u;
    };
    auto pop_cqe = [&](IoUringCqe* out) -> bool
    {
        IoUringRingHeader* hdr = eng.Header();
        if (hdr->cq_head == hdr->cq_tail)
        {
            return false;
        }
        *out = *eng.CqeAt(hdr->cq_head & (eng.CqEntries() - 1u));
        hdr->cq_head = hdr->cq_head + 1u;
        return true;
    };

    // (1) NOP + IOSQE_IO_LINK cancel propagation + unlinked trailing NOP.
    IoUringSqe s0{};
    s0.opcode = kIoUringOpNop;
    s0.user_data = 0x101;
    push_sqe(s0);

    IoUringSqe s1{};
    s1.opcode = kIoUringOpWrite;
    s1.flags = kIoSqeIoLink;
    s1.fd = 99; // invalid -> -EBADF
    s1.user_data = 0x102;
    push_sqe(s1);

    IoUringSqe s2{};
    s2.opcode = kIoUringOpNop;
    s2.flags = kIoSqeIoLink;
    s2.user_data = 0x103;
    push_sqe(s2);

    IoUringSqe s3{};
    s3.opcode = kIoUringOpNop;
    s3.user_data = 0x104;
    push_sqe(s3);

    IoUringSqe s4{};
    s4.opcode = kIoUringOpNop;
    s4.flags = kIoSqeIoDrain;
    s4.user_data = 0x105;
    push_sqe(s4);

    if (IoUringEnterRing(nullptr, slot_idx, 5, 5, kIoUringEnterGetEvents, nullptr, ops) != 5)
    {
        PanicUring("enter(5) did not submit 5 SQEs");
    }
    IoUringCqe c{};
    if (!pop_cqe(&c) || c.user_data != 0x101 || c.res != 0)
    {
        PanicUring("NOP CQE mismatch");
    }
    if (!pop_cqe(&c) || c.user_data != 0x102 || c.res != kIoUringErrBadf)
    {
        PanicUring("failing linked SQE did not report -EBADF");
    }
    if (!pop_cqe(&c) || c.user_data != 0x103 || c.res != kIoUringErrCanceled)
    {
        PanicUring("linked middle SQE not canceled with -ECANCELED");
    }
    if (!pop_cqe(&c) || c.user_data != 0x104 || c.res != kIoUringErrCanceled)
    {
        PanicUring("linked tail SQE not canceled with -ECANCELED");
    }
    if (!pop_cqe(&c) || c.user_data != 0x105 || c.res != 0)
    {
        PanicUring("post-link IO_DRAIN NOP did not succeed");
    }

    // (2) Fixed buffers + fixed files round-trip + OOB check.
    u8 fixed_buf[16] = {'D', 'u', 'e', 't', 'O', 'S', '-', 'U', 'r', 'i', 'n', 'g', 0, 0, 0, 0};
    u8 read_buf[16]{};
    IoUringIovec reg_iovs[2] = {
        {reinterpret_cast<u64>(fixed_buf), sizeof(fixed_buf)},
        {reinterpret_cast<u64>(read_buf), sizeof(read_buf)},
    };
    if (IoUringRegisterRing(nullptr, slot_idx, kIoUringRegisterBuffers, reinterpret_cast<u64>(reg_iovs), 2) != 0)
    {
        PanicUring("REGISTER_BUFFERS failed");
    }
    const i32 reg_fds[1] = {7};
    if (IoUringRegisterRing(nullptr, slot_idx, kIoUringRegisterFiles, reinterpret_cast<u64>(reg_fds), 1) != 0)
    {
        PanicUring("REGISTER_FILES failed");
    }

    IoUringSqe wf{};
    wf.opcode = kIoUringOpWriteFixed;
    wf.flags = kIoSqeFixedFile;
    wf.fd = 0; // fixed file index 0 -> fd 7
    wf.addr = reinterpret_cast<u64>(fixed_buf);
    wf.len = 12;
    wf.off = 0;
    wf.buf_index = 0;
    wf.user_data = 0x201;
    push_sqe(wf);

    IoUringSqe rf{};
    rf.opcode = kIoUringOpReadFixed;
    rf.flags = kIoSqeFixedFile;
    rf.fd = 0;
    rf.addr = reinterpret_cast<u64>(read_buf);
    rf.len = 12;
    rf.off = 0;
    rf.buf_index = 1;
    rf.user_data = 0x202;
    push_sqe(rf);

    IoUringSqe oob{};
    oob.opcode = kIoUringOpReadFixed;
    oob.flags = kIoSqeFixedFile;
    oob.fd = 0;
    oob.addr = reinterpret_cast<u64>(read_buf);
    oob.len = 32; // exceeds registered 16-byte buffer -> -EFAULT
    oob.off = 0;
    oob.buf_index = 1;
    oob.user_data = 0x203;
    push_sqe(oob);

    if (IoUringEnterRing(nullptr, slot_idx, 3, 3, kIoUringEnterGetEvents, nullptr, ops) != 3)
    {
        PanicUring("fixed buf/file enter failed");
    }
    if (!pop_cqe(&c) || c.user_data != 0x201 || c.res != 12)
    {
        PanicUring("WRITE_FIXED failed");
    }
    if (!pop_cqe(&c) || c.user_data != 0x202 || c.res != 12)
    {
        PanicUring("READ_FIXED failed");
    }
    for (u32 i = 0; i < 12; ++i)
    {
        if (read_buf[i] != fixed_buf[i])
        {
            PanicUring("READ_FIXED payload mismatch");
        }
    }
    if (!pop_cqe(&c) || c.user_data != 0x203 || c.res != kIoUringErrFault)
    {
        PanicUring("OOB READ_FIXED did not return -EFAULT");
    }

    // (3) POLL_ADD + POLL_REMOVE + immediate TIMEOUT.
    IoUringSqe pa{};
    pa.opcode = kIoUringOpPollAdd;
    pa.fd = 7;
    pa.op_flags = 0x1; // POLLIN
    pa.user_data = 0x301;
    push_sqe(pa);

    IoUringSqe pr{};
    pr.opcode = kIoUringOpPollRemove;
    pr.addr = 0x301;
    pr.user_data = 0x302;
    push_sqe(pr);

    IoUringTimespec zero_ts{0, 0};
    IoUringSqe to{};
    to.opcode = kIoUringOpTimeout;
    to.addr = reinterpret_cast<u64>(&zero_ts);
    to.len = 1;
    to.off = 0;
    to.user_data = 0x303;
    push_sqe(to);

    if (IoUringEnterRing(nullptr, slot_idx, 3, 3, kIoUringEnterGetEvents, nullptr, ops) != 3)
    {
        PanicUring("poll/timeout enter failed");
    }
    if (!pop_cqe(&c) || c.user_data != 0x301 || c.res != kIoUringErrCanceled)
    {
        PanicUring("POLL_REMOVE did not cancel armed POLL_ADD");
    }
    if (!pop_cqe(&c) || c.user_data != 0x302 || c.res != 0)
    {
        PanicUring("POLL_REMOVE did not return 0");
    }
    if (!pop_cqe(&c) || c.user_data != 0x303 || c.res != kIoUringErrTime)
    {
        PanicUring("zero TIMEOUT did not return -ETIME");
    }

    // (4) Probe.
    struct
    {
        IoUringProbe hdr;
        IoUringProbeOp ops[kIoUringOpLast];
    } probe{};
    if (IoUringRegisterRing(nullptr, slot_idx, kIoUringRegisterProbe, reinterpret_cast<u64>(&probe), kIoUringOpLast) !=
        0)
    {
        PanicUring("REGISTER_PROBE failed");
    }
    if (probe.hdr.last_op != kIoUringOpWrite || probe.hdr.ops_len != kIoUringOpLast ||
        (probe.ops[kIoUringOpNop].flags & kIoUringOpSupported) == 0 ||
        (probe.ops[kIoUringOpRead].flags & kIoUringOpSupported) == 0 ||
        (probe.ops[kIoUringOpWrite].flags & kIoUringOpSupported) == 0 ||
        (probe.ops[8].flags & kIoUringOpSupported) != 0)
    {
        PanicUring("REGISTER_PROBE bitmap mismatch");
    }

    // (5) IOSQE_IO_LINK behind a deferred POLL_ADD: the WRITE is parked and
    //     must not run until the poll completes.
    st.poll_revents = 0;
    const u32 len_before_link = st.file_len;
    const u8 link_payload[4] = {'L', 'N', 'K', '!'};
    IoUringSqe lp{};
    lp.opcode = kIoUringOpPollAdd;
    lp.flags = kIoSqeIoLink;
    lp.fd = 7;
    lp.op_flags = 0x1; // POLLIN
    lp.user_data = 0x501;
    push_sqe(lp);
    IoUringSqe lw{};
    lw.opcode = kIoUringOpWrite;
    lw.fd = 7;
    lw.addr = reinterpret_cast<u64>(link_payload);
    lw.len = sizeof(link_payload);
    lw.off = 32;
    lw.user_data = 0x502;
    push_sqe(lw);
    if (IoUringEnterRing(nullptr, slot_idx, 2, 0, 0, nullptr, ops) != 2 || eng.CqReadyCount() != 0 ||
        st.file_len != len_before_link || eng.ParkedCount() != 1)
    {
        PanicUring("IO_LINK successor ran before its deferred POLL_ADD completed");
    }
    st.poll_revents = 0x1;
    if (IoUringEnterRing(nullptr, slot_idx, 0, 2, kIoUringEnterGetEvents, nullptr, ops) != 0)
    {
        PanicUring("GETEVENTS after poll readiness failed");
    }
    if (!pop_cqe(&c) || c.user_data != 0x501 || c.res != 1 || !pop_cqe(&c) || c.user_data != 0x502 ||
        c.res != static_cast<i32>(sizeof(link_payload)) || st.file_len != 36)
    {
        PanicUring("parked IO_LINK successor did not run after its POLL_ADD");
    }

    // (6) GETEVENTS with an ext-arg timeout and nothing in flight waits for
    //     the timeout and reports -ETIME (real scheduler ticks: 30 ms).
    IoUringBackendOps real_clock_ops = ops;
    real_clock_ops.now_ticks = nullptr;
    const IoUringTimespec wait_ts{0, 30000000};
    const u64 wait_start = sched::SchedNowTicks();
    if (IoUringEnterRing(nullptr, slot_idx, 0, 1, kIoUringEnterGetEvents, &wait_ts, real_clock_ops) !=
            kIoUringErrTime ||
        sched::SchedNowTicks() - wait_start < 3)
    {
        PanicUring("GETEVENTS ext-arg timeout did not wait for -ETIME");
    }

    // (6b) A pending signal ends an idle GETEVENTS wait with -EINTR.
    st.poll_revents = 0;
    st.report_interrupt = true;
    st.interrupt_checks = 0;
    if (IoUringEnterRing(nullptr, slot_idx, 0, 1, kIoUringEnterGetEvents, nullptr, ops) != kIoUringErrIntr ||
        st.interrupt_checks != 1)
    {
        PanicUring("GETEVENTS did not return -EINTR for a pending signal");
    }
    st.report_interrupt = false;

    // (6c) min_complete is still short after the entry sweep: the wait sleeps
    //      with the poll armed and returns once a later sweep posts its CQE.
    IoUringSqe wp{};
    wp.opcode = kIoUringOpPollAdd;
    wp.fd = 7;
    wp.op_flags = 0x1; // POLLIN
    wp.user_data = 0x601;
    push_sqe(wp);
    st.interrupt_checks = 0;
    st.ready_on_wait_check = true; // readiness arrives while the caller waits
    if (IoUringEnterRing(nullptr, slot_idx, 1, 1, kIoUringEnterGetEvents, nullptr, ops) != 1 ||
        st.interrupt_checks == 0 || !pop_cqe(&c) || c.user_data != 0x601 || c.res != 1)
    {
        PanicUring("GETEVENTS did not wait for a poll that became ready after the sweep");
    }
    st.ready_on_wait_check = false;
    st.poll_revents = 0;

    // (7) Unregister + teardown + verify slot reclaimed.
    if (IoUringRegisterRing(nullptr, slot_idx, kIoUringUnregisterBuffers, 0, 0) != 0 ||
        IoUringRegisterRing(nullptr, slot_idx, kIoUringUnregisterFiles, 0, 0) != 0)
    {
        PanicUring("UNREGISTER buffers/files failed");
    }
    IoUringCloseFd(slot_idx);
    if (g_rings[slot_idx].in_use)
    {
        PanicUring("IoUringCloseFd leaked pool slot");
    }

    arch::SerialWrite("[io-uring-selftest] PASS (setup, sqe/cqe, io_link cancel, io_drain, fixed buf/file, "
                      "poll/timeout, probe, deferred io_link, getevents timeout/eintr/wait, teardown)\n");
}

} // namespace duetos::fs
