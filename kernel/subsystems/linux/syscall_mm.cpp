/*
 * DuetOS — Linux ABI: memory-management handlers.
 *
 * Sibling TU of syscall.cpp. Houses brk / mmap / munmap /
 * mprotect / madvise / mremap / msync / mincore / mlock /
 * munlock / mlockall / munlockall.
 *
 * Supports MAP_PRIVATE and MAP_SHARED, anonymous and file-backed
 * (see DoMmap below for the backing kinds; memfd MAP_SHARED borrows
 * the shared physical frames). mprotect /
 * madvise / mremap / msync / mincore / mlock validate inputs the
 * way Linux does but mostly accept as no-op since there's no
 * swap and no page reclaim.
 */

#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/linux_file_mmap.h"
#include "subsystems/linux/linux_membarrier_rules.h"
#include "subsystems/linux/signal_deliver.h"

#include "arch/x86_64/serial.h"
#include "fs/duetfs.h"
#include "fs/fat32.h"
#include "fs/io_uring.h"
#include "fs/page_cache_identity.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "proc/process.h"
#include "util/defer.h"
#include "util/nospec.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

// Linux mmap flag bits we care about (asm-generic definitions,
// matches x86_64 too).
constexpr u64 kMapShared = 0x01;
constexpr u64 kMapPrivate = 0x02;
constexpr u64 kMapFixed = 0x10;
constexpr u64 kMapAnonymous = 0x20;
constexpr u64 kMapJit = 0x0800;
constexpr u64 kMapFixedNoreplace = 0x100000;

bool ProcessAllowsJitWx(const core::Process* p)
{
    return p != nullptr && p->jit_wx_enabled && core::ProcessHasCap(p, core::kCapJitCode);
}

bool TryReserveJitPages(core::Process* p, u32 count)
{
    if (p == nullptr || count == 0)
        return true;
    if (count > core::Process::kMaxJitPagesPerProcess)
        return false;
    u32 cur = __atomic_load_n(&p->jit_pages_used, __ATOMIC_RELAXED);
    for (;;)
    {
        if (cur > core::Process::kMaxJitPagesPerProcess || count > core::Process::kMaxJitPagesPerProcess - cur)
            return false;
        const u32 next = cur + count;
        if (__atomic_compare_exchange_n(&p->jit_pages_used, &cur, next, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return true;
    }
}

void ReleaseJitPages(core::Process* p, u32 count)
{
    if (p == nullptr || count == 0)
        return;
    u32 cur = __atomic_load_n(&p->jit_pages_used, __ATOMIC_RELAXED);
    for (;;)
    {
        const u32 next = (count >= cur) ? 0u : (cur - count);
        if (__atomic_compare_exchange_n(&p->jit_pages_used, &cur, next, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return;
    }
}

bool MarkCommittedJitRange(core::Process* p, u64 base, u64 aligned, bool initial_exec)
{
    for (u64 va = base; va < base + aligned; va += mm::kPageSize)
    {
        const bool marked = mm::AddressSpaceMarkJitPage(p->as, va);
        const bool flipped = marked && (!initial_exec || mm::AddressSpaceFlipJitPage(p->as, va, true));
        if (!flipped)
        {
            // Demote any prefix pages we tagged back to ordinary RW+NX without
            // unmapping VAs that a concurrent thread may have already remapped.
            constexpr u64 kOrdinaryRwNx = mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute;
            for (u64 rollback_va = base; rollback_va <= va; rollback_va += mm::kPageSize)
            {
                if (mm::UserPteIsJit(mm::AddressSpaceProbePteRaw(p->as, rollback_va)))
                    (void)mm::AddressSpaceProtectUserPage(p->as, rollback_va, kOrdinaryRwNx);
            }
            return false;
        }
    }
    return true;
}

constexpr i64 kMmapNotMemfdSentinel = 1;

// "No such page" of the mm range queries.
constexpr u64 kNoPage = ~u64{0};

// Page-align `x` up. Our cluster size is 4 KiB, matching FAT32's
// native page; the mmap / brk paths map 4 KiB frames directly,
// so all lengths round up to a 4 KiB boundary before allocation.
u64 PageUp(u64 x)
{
    if (x > (~u64(0) - 0xFFFu))
        return 0; // caller treats an unrepresentable span as invalid
    return (x + 0xFFFu) & ~0xFFFull;
}

bool RangeHasAnyPresentPte(const mm::AddressSpace* as, u64 base, u64 aligned)
{
    if (as == nullptr || aligned == 0)
        return false;
    if (mm::AddressSpaceNextPresentPage(as, base, base + aligned) != kNoPage)
        return true;
    // A file VMA occupies its range before any page is faulted in.
    return mm::AddressSpaceLastFileVmaPage(as, base, base + aligned) != kNoPage;
}

// Unmap every owned page in [begin, end) and give its JIT quota back. Holes
// cost nothing and borrowed pages stay. Returns the number of pages unmapped;
// the caller uncharges them from its cgroup.
u64 UnmapOwnedPages(core::Process* p, u64 begin, u64 end)
{
    u64 unmapped = 0;
    for (u64 va = mm::AddressSpaceNextPresentPage(p->as, begin, end); va != kNoPage;
         va = mm::AddressSpaceNextPresentPage(p->as, va + mm::kPageSize, end))
    {
        const bool was_jit = (mm::AddressSpaceProbePteRaw(p->as, va) & mm::kPageUserJit) != 0;
        if (!mm::AddressSpaceUnmapUserPage(p->as, va))
            continue;
        if (was_jit)
            ReleaseJitPages(p, 1);
        ++unmapped;
    }
    return unmapped;
}

// Does [begin, end) contain a page that belongs to a shared object: anonymous
// MAP_SHARED memory, or a borrowed page (memfd, System V segment), which has
// no row in the owned-page ledger? The range must hold no file VMA.
bool RangeHasSharedPages(core::Process* p, u64 begin, u64 end)
{
    u64 present = 0;
    for (u64 va = mm::AddressSpaceNextPresentPage(p->as, begin, end); va != kNoPage;
         va = mm::AddressSpaceNextPresentPage(p->as, va + mm::kPageSize, end))
    {
        if ((mm::AddressSpaceProbePteRaw(p->as, va) & mm::kPageUserShared) != 0)
            return true;
        ++present;
    }
    return present > mm::AddressSpaceCountOwnedNonFilePages(p->as, begin, end);
}

// First address at or after the cursor with `aligned` free bytes; also stores
// it as the new cursor. 0 when the user range is exhausted. The candidate only
// moves up, past one mapped page or file VMA per round.
u64 AdvanceMmapCursorPastOccupied(core::Process* p, u64 aligned)
{
    if (p == nullptr || p->as == nullptr || aligned == 0)
        return 0;
    u64 candidate = p->linux_mmap_cursor;
    for (;;)
    {
        if (!mm::IsUserAddressRangeForMode(candidate, aligned, p->user_is_pe32))
            return 0;
        u64 colliding_page = mm::AddressSpaceLastFileVmaPage(p->as, candidate, candidate + aligned);
        if (colliding_page == kNoPage)
            colliding_page = mm::AddressSpaceNextPresentPage(p->as, candidate, candidate + aligned);
        if (colliding_page == kNoPage)
        {
            p->linux_mmap_cursor = candidate;
            return candidate;
        }
        candidate = colliding_page + mm::kPageSize;
    }
}

bool PrepareFixedTargetRange(core::Process* p, u64 base, u64 aligned, i32* reserved_split_slot = nullptr,
                             u64* owned_unmapped_out = nullptr)
{
    if (owned_unmapped_out != nullptr)
        *owned_unmapped_out = 0;
    if (p == nullptr || p->as == nullptr || aligned == 0)
        return true;
    if (MemfdUnmapRangeWithSplitReserve(p, base, aligned, reserved_split_slot) < 0)
        return false;
    // File VMAs first: their present pages are retired (dirty MAP_SHARED
    // data noted + written back) and the lazily-filled range is released.
    // Fail closed if a partial FileVma split fails (e.g. -ENOMEM) so we never
    // detach resident FileVma pages via AddressSpaceUnmapUserPage (which would
    // mis-uncharge them from memory.max and leave surviving FileVma metadata).
    const i64 file_rc = mm::AddressSpaceUnmapFileRange(p->as, base, base + aligned);
    if (file_rc < 0)
        return false;
    const u64 owned_unmapped = UnmapOwnedPages(p, base, base + aligned);
    if (owned_unmapped_out != nullptr)
        *owned_unmapped_out = owned_unmapped;
    return true;
}

i64 TryMmapMemfd(core::Process* p, u32 fd, u64 base, u64 aligned, u64 pte_flags, u64 off, bool is_shared, bool is_fixed,
                 bool is_fixed_noreplace)
{
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, fd, 14, &acquired))
        return kMmapNotMemfdSentinel;
    DUETOS_DEFER(core::LinuxFdAcquiredRelease(&acquired));

    core::LinuxFdIoGuard io_guard{};
    if (!core::LinuxFdIoGuardEnter(&acquired, &io_guard))
        return kEBADF;
    DUETOS_DEFER(core::LinuxFdIoGuardExit(&io_guard));

    const u32 cg_pid = (p->pid > 0 && p->pid <= 0xFFFFFFFFULL) ? static_cast<u32>(p->pid) : 0u;
    const u32 memfd_idx = acquired.snapshot.first_cluster;
    if (is_shared)
    {
        // Atomically reserve capacity, seal eligibility, claim slot, and any
        // MAP_FIXED middle-split slot BEFORE PrepareFixedTargetRange unmaps
        // existing destination pages.
        const bool fixed_replace = is_fixed && !is_fixed_noreplace;
        MemfdMapReservation res{};
        if (const i64 rrc = MemfdReserveMapShared(p, memfd_idx, base, aligned, off, pte_flags, fixed_replace, &res);
            rrc < 0)
            return rrc;
        DUETOS_DEFER(MemfdAbortMapShared(&res));
        if (fixed_replace)
        {
            u64 cleared_pages = 0;
            const bool cleared = PrepareFixedTargetRange(p, base, aligned, &res.split_slot, &cleared_pages);
            if (cleared_pages > 0)
                LinuxCgroupUnchargePidMemoryClamped(cg_pid, cleared_pages * mm::kPageSize);
            if (!cleared)
                return kENOMEM;
        }
        const i64 rc = MemfdCommitMapShared(&res);
        if (rc < 0)
            return rc;
        if (!is_fixed)
            p->linux_mmap_cursor += aligned;
        return static_cast<i64>(base);
    }

    // Private memfd mapping allocates owned frames: obtain memory.max net
    // admission BEFORE any destructive MAP_FIXED target clear so a cgroup
    // refusal never wipes the existing mapping.
    const bool fixed_replace = is_fixed && !is_fixed_noreplace;
    const u64 dest_owned_pages =
        fixed_replace ? mm::AddressSpaceCountOwnedNonFilePages(p->as, base, base + aligned) : 0u;
    const u64 dest_owned_bytes = dest_owned_pages * mm::kPageSize;
    const u64 net_precharge = (aligned > dest_owned_bytes) ? (aligned - dest_owned_bytes) : 0ULL;
    if (net_precharge > 0ULL && LinuxCgroupChargePidMemoryChecked(cg_pid, net_precharge) < 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap memfd priv: cgroup memory.max -> ENOMEM; bytes",
                     net_precharge);
        return kENOMEM;
    }
    u64 cleared_pages = 0;
    bool committed = false;
    DUETOS_DEFER_NAMED(reconcile_memfd_priv_mem,
                       LinuxCgroupReconcilePidMemory(cg_pid, net_precharge, cleared_pages,
                                                     committed ? (aligned / mm::kPageSize) : 0ULL, mm::kPageSize));

    if (fixed_replace && !PrepareFixedTargetRange(p, base, aligned, nullptr, &cleared_pages))
        return kENOMEM;

    const u64 end = base + aligned;
    mm::AddressSpaceReservationToken reservation{};
    if (!mm::AddressSpaceReserveUserRange(p->as, base, end, &reservation))
        return kENOMEM;
    DUETOS_DEFER_NAMED(release_memfd_priv, (void)mm::AddressSpaceReleaseUserReservation(p->as, reservation, base, end));

    const u64 memfd_size = MemfdSize(memfd_idx);
    for (u64 page_idx = 0; page_idx * mm::kPageSize < aligned; ++page_idx)
    {
        const u64 va = base + page_idx * mm::kPageSize;
        const mm::PhysAddr frame = mm::AllocateFrame().value_or(mm::kNullFrame);
        if (frame == mm::kNullFrame)
            return kENOMEM;
        const u64 page_off = off + page_idx * mm::kPageSize;
        if (page_off < memfd_size)
        {
            if (MemfdRead(memfd_idx, page_off, mm::PhysToVirt(frame), mm::kPageSize) < 0)
            {
                mm::FreeFrame(frame);
                return kEIO;
            }
        }
        if (!mm::AddressSpaceMapReservedUserPage(p->as, reservation, va, frame, pte_flags))
        {
            mm::FreeFrame(frame);
            return kENOMEM;
        }
    }
    if (!mm::AddressSpaceCommitUserReservation(p->as, reservation, base, end))
        return kENOMEM;
    committed = true;
    release_memfd_priv.dismiss();
    if (!is_fixed)
        p->linux_mmap_cursor += aligned;
    return static_cast<i64>(base);
}

// Copy one same-address-space byte range without allowing an unpinned
// physical-frame snapshot or direct-map pointer to escape the VM mutation
// transaction. The direction matches memmove: a destination beginning
// inside and above the source is copied from the end, every other shape is
// copied from the beginning. Each transaction is bounded by both source and
// destination page boundaries because the AddressSpace copy API deliberately
// refuses cross-page ranges.
bool CopyUserRangeOverlapSafe(mm::AddressSpace* as, u64 source, u64 destination, u64 length)
{
    constexpr u64 kUserMaxExclusive = ::duetos::mm::kUserVaTopExclusive;
    if (length == 0 || source == destination)
        return true;
    if (as == nullptr || source >= kUserMaxExclusive || destination >= kUserMaxExclusive ||
        length > (kUserMaxExclusive - source) || length > (kUserMaxExclusive - destination))
    {
        return false;
    }

    u8 bounce[mm::kPageSize];
    const u64 source_end = source + length;
    const bool copy_backward = destination > source && destination < source_end;
    if (!copy_backward)
    {
        u64 copied = 0;
        while (copied < length)
        {
            const u64 source_va = source + copied;
            const u64 destination_va = destination + copied;
            const u64 source_room = mm::kPageSize - (source_va & (mm::kPageSize - 1));
            const u64 destination_room = mm::kPageSize - (destination_va & (mm::kPageSize - 1));
            u64 chunk = length - copied;
            if (chunk > sizeof(bounce))
                chunk = sizeof(bounce);
            if (chunk > source_room)
                chunk = source_room;
            if (chunk > destination_room)
                chunk = destination_room;
            if (!mm::AddressSpaceReadUserMemory(as, source_va, bounce, chunk) ||
                !mm::AddressSpaceWriteUserMemory(as, destination_va, bounce, chunk))
            {
                return false;
            }
            copied += chunk;
        }
        return true;
    }

    u64 remaining = length;
    while (remaining != 0)
    {
        const u64 source_end_va = source + remaining;
        const u64 destination_end_va = destination + remaining;
        const u64 source_room = ((source_end_va - 1) & (mm::kPageSize - 1)) + 1;
        const u64 destination_room = ((destination_end_va - 1) & (mm::kPageSize - 1)) + 1;
        u64 chunk = remaining;
        if (chunk > sizeof(bounce))
            chunk = sizeof(bounce);
        if (chunk > source_room)
            chunk = source_room;
        if (chunk > destination_room)
            chunk = destination_room;
        remaining -= chunk;
        if (!mm::AddressSpaceReadUserMemory(as, source + remaining, bounce, chunk) ||
            !mm::AddressSpaceWriteUserMemory(as, destination + remaining, bounce, chunk))
        {
            return false;
        }
    }
    return true;
}

} // namespace

// Linux: madvise(addr, len, advice).
//
// v0 has no page reclaim or readahead — most advice values are
// genuinely no-ops on our system. The exceptions worth honoring
// are the data-clearing ones: a process that issues MADV_DONTNEED
// / MADV_FREE / MADV_REMOVE expects subsequent reads to return
// zero (anonymous mappings) or trigger a re-read from backing
// store (file mappings — sub-GAP since v0 has no file-backed
// mmap). For anonymous mappings we zero the requested range,
// matching the contract callers actually depend on (jemalloc /
// glibc free arenas use MADV_DONTNEED to reclaim large blocks).
//
// Invalid-input shapes (Linux-conformant -EINVAL):
//   - addr not page-aligned
//   - addr + len overflows
i64 DoMadvise(u64 addr, u64 len, u64 advice)
{
    constexpr u64 kPageSize = 4096;
    constexpr u64 kMadvNormal = 0;
    constexpr u64 kMadvRandom = 1;
    constexpr u64 kMadvSequential = 2;
    constexpr u64 kMadvWillneed = 3;
    constexpr u64 kMadvDontneed = 4;
    constexpr u64 kMadvFree = 8;
    constexpr u64 kMadvRemove = 9;
    constexpr u64 kMadvDontfork = 10;
    constexpr u64 kMadvDofork = 11;
    constexpr u64 kMadvWipeonfork = 18;
    constexpr u64 kMadvKeeponfork = 19;

    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/mm", "madvise ENTRY; addr", addr);
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/mm", "  len", len);
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/mm", "  advice", advice);
    if ((addr & (kPageSize - 1)) != 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "madvise: addr not page-aligned -> EINVAL", addr);
        return kEINVAL;
    }
    if (addr + len < addr)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "madvise: addr+len overflow -> EINVAL", addr);
        return kEINVAL;
    }
    core::Process* p = core::CurrentProcess();
    const bool is_pe32 = (p != nullptr && p->user_is_pe32);
    if (addr > mm::UserMaxAddressForMode(is_pe32) || !mm::IsUserAddressRangeForMode(addr, len, is_pe32))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "madvise: addr outside user range -> ENOMEM", addr);
        return kENOMEM;
    }
    if (len == 0)
        return 0;

    switch (advice)
    {
    case kMadvNormal:
    case kMadvRandom:
    case kMadvSequential:
    case kMadvWillneed:
        // No reclaim or readahead policy — accept silently.
        return 0;
    case kMadvDontneed:
    case kMadvFree:
    case kMadvRemove:
    {
        if (p == nullptr || p->as == nullptr)
            return kEINVAL;
        core::ScopedProcessRuntimeAccess runtime_access(p);
        if (!runtime_access)
            return kESRCH;
        // Seal check inside the VM transaction: DoMseal records seals under
        // the same vm_transaction_lock, so a concurrent mseal cannot land
        // between this check and the destructive clear below.
        if (LinuxIsRangeSealed(p->pid, addr, len))
            return kEPERM;

        const u64 end = addr + len;
        const u64 page_limit = PageUp(end);
        if (page_limit == 0)
            return kENOMEM;

        // A page of a shared object (memfd, System V segment, MAP_SHARED
        // memory) belongs to every mapping of it. Only MADV_REMOVE may clear
        // one; MADV_FREE takes private anonymous memory only.
        // Both refuse before the first page is touched.
        if (advice == kMadvFree && mm::AddressSpaceLastFileVmaPage(p->as, addr, page_limit) != kNoPage)
            return kEINVAL;
        // Asking about one page scans the ledger; a private heap has none.
        const bool any_shared = RangeHasSharedPages(p, addr, page_limit);
        const auto is_shared = [&](u64 va, u64 pte)
        { return any_shared && ((pte & mm::kPageUserShared) != 0 || mm::AddressSpaceIsBorrowedVa(p->as, va)); };
        if (advice == kMadvFree && any_shared)
            return kEINVAL;
        if (advice == kMadvRemove)
        {
            for (u64 va = mm::AddressSpaceNextPresentPage(p->as, addr, page_limit); va != kNoPage;
                 va = mm::AddressSpaceNextPresentPage(p->as, va + kPageSize, page_limit))
            {
                const u64 pte = mm::AddressSpaceProbePteRaw(p->as, va);
                if (!is_shared(va, pte))
                    return kEINVAL;
                if (!mm::UserPteLogicallyWritable(pte))
                    return kEACCES;
            }
        }

        // File-backed pages are dropped, not zeroed: the next touch refills
        // from the file (MAP_PRIVATE loses its COW copy, MAP_SHARED keeps
        // the cached data), exactly Linux's MADV_DONTNEED semantics.
        // GAP: MADV_REMOVE punches no hole into a mapped regular file - revisit with fallocate(PUNCH_HOLE).
        (void)mm::AddressSpaceDropFileRangePages(p->as, addr, page_limit);

        u8 zeros[256] = {};
        for (u64 page_va = mm::AddressSpaceNextPresentPage(p->as, addr, page_limit); page_va != kNoPage;
             page_va = mm::AddressSpaceNextPresentPage(p->as, page_va + kPageSize, page_limit))
        {
            const u64 pte = mm::AddressSpaceProbePteRaw(p->as, page_va);
            // Logically writable = W or copy-on-write (the zeroing store
            // below breaks COW through the fault path).
            if ((pte & mm::kPageUser) == 0 || !mm::UserPteLogicallyWritable(pte))
                continue;
            // Dropping one mapping's view of a shared object changes nothing:
            // the next access must see the object's data again.
            if (advice == kMadvDontneed && is_shared(page_va, pte))
                continue;
            u64 cur = page_va;
            const u64 page_end = (end < page_va + kPageSize) ? end : (page_va + kPageSize);
            while (cur < page_end)
            {
                const u64 chunk = (page_end - cur < sizeof(zeros)) ? (page_end - cur) : sizeof(zeros);
                (void)mm::CopyToUser(reinterpret_cast<void*>(cur), zeros, chunk);
                cur += chunk;
            }
        }
        return 0;
    }
    case kMadvDontfork:
    case kMadvDofork:
    case kMadvWipeonfork:
    case kMadvKeeponfork:
    {
        if (p == nullptr || p->as == nullptr)
            return kEINVAL;
        core::ScopedProcessRuntimeAccess runtime_access(p);
        if (!runtime_access)
            return kESRCH;
        const u64 policy_end = PageUp(addr + len);
        if (policy_end <= addr)
            return kEINVAL;
        const mm::ForkPolicy policy = (advice == kMadvDontfork)     ? mm::ForkPolicy::DontFork
                                      : (advice == kMadvDofork)     ? mm::ForkPolicy::DoFork
                                      : (advice == kMadvWipeonfork) ? mm::ForkPolicy::WipeOnFork
                                                                    : mm::ForkPolicy::KeepOnFork;
        const i64 rc = mm::AddressSpaceSetForkPolicy(p->as, addr, policy_end, policy);
        return (rc == 0) ? 0 : ((rc == -12) ? kENOMEM : kEINVAL);
    }
    default:
        // Unknown advice — Linux returns -EINVAL.
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "madvise: unknown advice value -> EINVAL", advice);
        return kEINVAL;
    }
}

// Linux: mprotect(addr, len, prot). Enforces W^X and flips leaf PTE bits
// across owned, non-reserved pages via AddressSpaceProtectUserPage.
//
// Validation:
//   * addr must be page-aligned (4 KiB).
//   * (addr + len) must not overflow and must stay within the process ABI's
//     user range (4 GiB for PE32, canonical low half for 64-bit).
//   * len == 0 is success in Linux; mirror that.
//   * prot has 3 valid permission bits (PROT_READ=1, PROT_WRITE=2, PROT_EXEC=4;
//     PROT_GROWSDOWN/UP at 0x01000000 and 0x02000000 are accepted).
//   * PROT_WRITE|PROT_EXEC and any W->X upgrade are rejected with -EACCES.
i64 DoMprotect(u64 addr, u64 len, u64 prot)
{
    constexpr u64 kPageSize = 4096;
    constexpr u64 kProtWrite = 0x2;
    constexpr u64 kProtExec = 0x4;
    constexpr u64 kProtValid = 0x7 | 0x01000000ull | 0x02000000ull;
    // Every page of the range must be mapped, so this only stops a file
    // mapping larger than an address space can hold resident.
    constexpr u64 kMaxMprotectPages = mm::kMaxUserVmRegionsPerAs;
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/mm", "mprotect ENTRY; addr", addr);
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/mm", "  len", len);
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/mm", "  prot", prot);
    if (len == 0)
        return 0;
    if ((addr & (kPageSize - 1)) != 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mprotect: addr not page-aligned -> EINVAL", addr);
        return kEINVAL;
    }
    if ((prot & ~kProtValid) != 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mprotect: prot has reserved bits -> EINVAL", prot);
        return kEINVAL;
    }
    if (addr + len < addr)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mprotect: addr+len overflow -> EINVAL", addr);
        return kEINVAL;
    }
    if ((prot & kProtWrite) != 0 && (prot & kProtExec) != 0)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Linux, "linux/mm",
                    "mprotect: W^X violation (PROT_WRITE|PROT_EXEC) rejected -> EACCES");
        return kEACCES;
    }
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || p->as == nullptr)
        return kEINVAL;
    core::ScopedProcessRuntimeAccess runtime_access(p);
    if (!runtime_access)
        return kESRCH;

    const u64 aligned_len = PageUp(len);
    if (aligned_len == 0 || !mm::IsUserAddressRangeForMode(addr, aligned_len, p->user_is_pe32))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mprotect: addr outside user range -> EINVAL", addr);
        return kEINVAL;
    }
    // mseal(2): checked under the VM transaction DoMseal also records under.
    if (LinuxIsRangeSealed(p->pid, addr, aligned_len))
        return kEPERM;
    // A MAP_SHARED claim of a write-sealed memfd lost VM_MAYWRITE: adding
    // PROT_WRITE is -EACCES. Checked here, inside the VM transaction, so a
    // munmap+mmap of the claim cannot race the protection walk below.
    if ((prot & kProtWrite) != 0 && MemfdRangeDeniesWrite(p, addr, aligned_len))
        return kEACCES;
    const u64 pages = aligned_len / kPageSize;
    if (pages > kMaxMprotectPages)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mprotect: span exceeds cap -> ENOMEM", addr);
        return kENOMEM;
    }

    u64 new_flags = mm::kPagePresent | mm::kPageUser;
    if ((prot & kProtWrite) != 0)
        new_flags |= mm::kPageWritable;
    if ((prot & kProtExec) == 0)
        new_flags |= mm::kPageNoExecute;

    // Two-pass: verify every target page is present and obeys sticky W^X before
    // flipping any leaf PTE so a failing range cannot partially mutate state.
    const bool jit_allowed = ProcessAllowsJitWx(p);
    bool has_jit_pages = false;
    for (u64 i = 0; i < pages; ++i)
    {
        const u64 va = addr + i * kPageSize;
        const u64 pte = mm::AddressSpaceProbePteRaw(p->as, va);
        if ((pte & mm::kPagePresent) == 0)
        {
            // A not-yet-faulted page of a file mapping is still mapped.
            if (!mm::AddressSpaceFileRangeCovers(p->as, va))
                return kENOMEM;
            continue;
        }
        const bool is_jit_page = jit_allowed && mm::UserPteIsJit(pte);
        if (is_jit_page)
            has_jit_pages = true;
        if (!is_jit_page && (prot & kProtExec) != 0 && mm::UserPteEverWritable(pte))
        {
            KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm",
                         "mprotect: W->X / ever-writable->X refused -> EACCES", va);
            return kEACCES;
        }
    }
    // File VMAs record the protection future faults install. Validate them
    // as a whole first (sticky W^X; a MAP_SHARED VMA that was not
    // writable-capable at mmap, or a read-only file's shared mapping, refuses
    // PROT_WRITE with EACCES) and pre-split at the range edges; the stored
    // protection is committed only after every present PTE changed, so a
    // failing PTE pass leaves the file VMAs untouched.
    if (!mm::AddressSpaceProtectFileRange(p->as, addr, addr + aligned_len, new_flags, /*commit=*/false))
        return kEACCES;
    for (u64 i = 0; i < pages; ++i)
    {
        const u64 va = addr + i * kPageSize;
        if ((mm::AddressSpaceProbePteRaw(p->as, va) & mm::kPagePresent) == 0)
            continue; // unfaulted file page: covered by the VMA update above
        if (has_jit_pages)
        {
            const u64 pte = mm::AddressSpaceProbePteRaw(p->as, va);
            if (mm::UserPteIsJit(pte))
            {
                if ((prot & kProtExec) != 0 || (prot & kProtWrite) != 0)
                {
                    if (!mm::AddressSpaceFlipJitPage(p->as, va, (prot & kProtExec) != 0))
                        return kEACCES;
                    continue;
                }
                if (!mm::AddressSpaceProtectUserPage(p->as, va, new_flags))
                    return kENOMEM;
                ReleaseJitPages(p, 1);
                continue;
            }
        }
        if (const i64 mrc = MemfdProtectPage(p, va, new_flags); mrc != 0)
        {
            if (mrc < 0)
                return mrc;
            continue;
        }
        if (!mm::AddressSpaceProtectUserPage(p->as, va, new_flags))
        {
            if ((prot & kProtExec) != 0 && mm::UserPteEverWritable(mm::AddressSpaceProbePteRaw(p->as, va)))
                return kEACCES;
            return kENOMEM;
        }
    }
    // Pre-split above: only a concurrent remap of the range can fail here.
    if (!mm::AddressSpaceProtectFileRange(p->as, addr, addr + aligned_len, new_flags, /*commit=*/true))
        return kENOMEM;
    return 0;
}

// Linux: brk(addr). Four cases:
//   addr == 0 -> return current brk (the `sbrk(0)` query path).
//   addr < linux_brk_base -> ignore, return current. Linux
//     doesn't shrink past the initial segment end.
//   addr < linux_brk_current -> unmap the pages above it and zero the
//     rest of the last page that stays, so memory the heap grows into
//     again reads as zeros. An mseal'ed page in the way refuses the call.
//   addr > linux_brk_current -> map fresh RW+U+NX pages to extend
//     the heap; return the new brk on success. Allocation failure
//     partway through is "treat as unchanged", which is what Linux
//     does — the caller checks the return == the requested addr.
i64 DoBrk(u64 new_brk)
{
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/mm", "brk ENTRY; new_brk", new_brk);
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || p->abi_flavor != core::kAbiLinux)
    {
        KLOG_DEBUG_A(::duetos::core::LogArea::Linux, "linux/mm", "brk: not a Linux ABI process — returning 0");
        return 0;
    }
    core::ScopedProcessRuntimeAccess runtime_access(p);
    if (!runtime_access)
        return 0;
    if (new_brk == 0)
    {
        return static_cast<i64>(p->linux_brk_current);
    }
    if (new_brk < p->linux_brk_base)
    {
        return static_cast<i64>(p->linux_brk_current);
    }
    // Reject brk targets in the kernel half — without this an
    // unprivileged Linux ABI process can pass new_brk =
    // 0xFFFFFFFF80000000 and drive AddressSpaceMapUserPage into
    // PanicAs (kernel DoS via mm/address_space.cpp:315). Real Linux
    // returns the current brk on failure rather than -1.
    constexpr u64 kBrkUserMaxExclusive = ::duetos::mm::kUserVaTopExclusive;
    if (new_brk >= kBrkUserMaxExclusive)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "brk: new_brk in kernel half — refused", new_brk);
        return static_cast<i64>(p->linux_brk_current);
    }
    const u64 cur_aligned = PageUp(p->linux_brk_current);
    const u64 new_aligned = PageUp(new_brk);
    if (cur_aligned == 0 || new_aligned == 0)
        return static_cast<i64>(p->linux_brk_current);
    if (new_aligned > cur_aligned)
    {
        const u32 cg_pid = (p->pid > 0 && p->pid <= 0xFFFFFFFFULL) ? static_cast<u32>(p->pid) : 0u;
        const u64 precharge = new_aligned - cur_aligned;
        if (LinuxCgroupChargePidMemoryChecked(cg_pid, precharge) < 0)
        {
            KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "brk: cgroup memory.max refused grow; bytes",
                         precharge);
            return static_cast<i64>(p->linux_brk_current);
        }
        u64 mapped_pages = 0;
        DUETOS_DEFER_NAMED(reconcile_brk_mem,
                           LinuxCgroupReconcilePidMemory(cg_pid, precharge, 0ULL, mapped_pages, mm::kPageSize));
        for (u64 va = cur_aligned; va < new_aligned; va += mm::kPageSize)
        {
            const mm::PhysAddr frame = mm::AllocateFrame().value_or(mm::kNullFrame);
            if (frame == mm::kNullFrame)
            {
                // Partial-brk contract: report the page-aligned
                // boundary we actually reached. Invariant held:
                // every page below linux_brk_current stays mapped,
                // and `va` is the first UNmapped page, so the next
                // grow resumes here with no overlap (no leak, no
                // double-map panic). Caller detects the short grow
                // via ret < requested. Do NOT "round up" this value.
                p->linux_brk_current = va;
                KLOG_ERROR_AV(::duetos::core::LogArea::Linux, "linux/mm",
                              "brk: AllocateFrame OOM mid-grow; partial brk", va);
                return static_cast<i64>(p->linux_brk_current);
            }
            if (!mm::AddressSpaceMapUserPage(p->as, va, frame,
                                             mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute))
            {
                mm::FreeFrame(frame);
                p->linux_brk_current = va;
                KLOG_ERROR_AV(::duetos::core::LogArea::Linux, "linux/mm",
                              "brk: AddressSpaceMapUserPage refused; partial brk", va);
                return static_cast<i64>(p->linux_brk_current);
            }
            ++mapped_pages;
        }
    }
    else if (new_brk < p->linux_brk_current)
    {
        const u64 first_page = new_brk & ~(mm::kPageSize - 1);
        if (LinuxIsRangeSealed(p->pid, first_page, cur_aligned - first_page))
            return static_cast<i64>(p->linux_brk_current);
        if (new_aligned < cur_aligned)
        {
            u64 owned_unmapped = 0;
            const bool cleared =
                PrepareFixedTargetRange(p, new_aligned, cur_aligned - new_aligned, nullptr, &owned_unmapped);
            const u32 cg_pid = (p->pid > 0 && p->pid <= 0xFFFFFFFFULL) ? static_cast<u32>(p->pid) : 0u;
            if (owned_unmapped > 0)
                LinuxCgroupUnchargePidMemoryClamped(cg_pid, owned_unmapped * mm::kPageSize);
            if (!cleared)
                return static_cast<i64>(p->linux_brk_current);
        }
        u8 zeros[256] = {};
        const u64 tail_end = p->linux_brk_current < new_aligned ? p->linux_brk_current : new_aligned;
        for (u64 va = new_brk; va < tail_end;)
        {
            const u64 chunk = (tail_end - va < sizeof(zeros)) ? (tail_end - va) : sizeof(zeros);
            // The program may have unmapped or write-protected its own page.
            (void)mm::CopyToUser(reinterpret_cast<void*>(va), zeros, chunk);
            va += chunk;
        }
    }
    p->linux_brk_current = new_brk;
    KLOG_INFO_AV(::duetos::core::LogArea::Linux, "linux/mm", "brk OK; new brk", p->linux_brk_current);
    return static_cast<i64>(p->linux_brk_current);
}

// Linux: mmap(addr, len, prot, flags, fd, offset).
// Supports:
//   1. MAP_PRIVATE / MAP_SHARED + MAP_ANONYMOUS
//   2. MAP_PRIVATE / MAP_SHARED + file-backed (FAT32 on any mounted volume,
//      RamVol /tmp, Ramfs, DuetFs, virtual /dev & /proc, and memfd with true
//      shared borrowed physical frames on MAP_SHARED)
//   3. MAP_FIXED (replaces overlapping mappings) and MAP_FIXED_NOREPLACE
//      (returns -EEXIST on any present PTE in [addr, addr + aligned)).
i64 DoMmap(u64 addr, u64 len, u64 prot, u64 flags, u64 fd, u64 off)
{
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap ENTRY; len", len);
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/mm", "  prot", prot);
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/mm", "  flags", flags);
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/mm", "  fd", fd);
    const u64 share_type = flags & 0x0Fu;
    if (share_type != kMapPrivate && share_type != kMapShared && share_type != (kMapShared | kMapPrivate))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap: invalid MAP_TYPE -> EINVAL; flags", flags);
        return kEINVAL;
    }
    const bool is_shared = (share_type == kMapShared || share_type == (kMapShared | kMapPrivate));
    const bool is_fixed_noreplace = (flags & kMapFixedNoreplace) != 0;
    const bool is_fixed = (flags & kMapFixed) != 0 || is_fixed_noreplace;
    if (len == 0)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Linux, "linux/mm", "mmap: len=0 -> EINVAL");
        return kEINVAL;
    }
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || p->abi_flavor != core::kAbiLinux)
        return kENOSYS;
    core::ScopedProcessRuntimeAccess runtime_access(p);
    if (!runtime_access)
        return kESRCH;
    // W^X enforcement — refuse PROT_WRITE|PROT_EXEC upfront instead of
    // panicking inside AddressSpaceMapReservedUserPage, and derive Writable
    // only when PROT_WRITE is explicitly requested. Capability-gated `jit=1`
    // processes may opt into strict hardware temporal-W^X (RW+NX + kPageUserJit,
    // never simultaneous W+X) on private anonymous mappings only.
    constexpr u64 kProtWrite = 0x2;
    constexpr u64 kProtExec = 0x4;
    const bool jit_allowed = ProcessAllowsJitWx(p);
    const bool wants_wx = (prot & kProtWrite) != 0 && (prot & kProtExec) != 0;
    const bool wants_jit = wants_wx || ((flags & kMapJit) != 0);
    if (wants_wx && !jit_allowed)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Linux, "linux/mm",
                    "mmap: W^X violation (PROT_WRITE|PROT_EXEC) rejected -> EACCES");
        return kEACCES;
    }
    if (wants_jit && (!jit_allowed || (flags & kMapAnonymous) == 0 || is_shared))
    {
        KLOG_WARN_A(::duetos::core::LogArea::Linux, "linux/mm",
                    "mmap: temporal-W^X JIT request rejected (requires jit=1, kCapJitCode, private anon) -> EACCES");
        return kEACCES;
    }

    const u64 aligned = PageUp(len);
    u64 base = p->linux_mmap_cursor;
    if (is_fixed)
    {
        if (addr == 0 || (addr & (mm::kPageSize - 1)) != 0)
            return kEINVAL;
        base = addr;
    }
    else
    {
        base = AdvanceMmapCursorPastOccupied(p, aligned);
    }

    // Defense-in-depth: refuse if the requested mapping would extend
    // beyond the active process ABI's user range (4 GiB for PE32 compat,
    // canonical low half minus the reserved top page for 64-bit, so
    // MAP_FIXED at 0x7FFFFFFFF000 gets ENOMEM as on Linux).
    if (aligned == 0 || base == 0 || !mm::IsUserAddressRangeForMode(base, aligned, p->user_is_pe32))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap: span exits user range -> ENOMEM; aligned",
                     aligned);
        return kENOMEM;
    }

    if (is_fixed_noreplace && RangeHasAnyPresentPte(p->as, base, aligned))
        return kEEXIST;
    // Held under runtime_access (vm_transaction_lock), the lock DoMseal
    // records under, so the check and the replacement below are atomic.
    if (is_fixed && !is_fixed_noreplace && LinuxIsRangeSealed(p->pid, base, aligned))
        return kEPERM;

    const u64 jit_pages = wants_jit ? (aligned / mm::kPageSize) : 0ULL;
    if (wants_jit)
    {
        if (jit_pages == 0 || jit_pages > core::Process::kMaxJitPagesPerProcess ||
            !TryReserveJitPages(p, static_cast<u32>(jit_pages)))
        {
            KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap: JIT page quota exceeded -> ENOMEM; pages",
                         jit_pages);
            return kENOMEM;
        }
    }
    DUETOS_DEFER_NAMED(release_jit_quota, {
        if (wants_jit)
            ReleaseJitPages(p, static_cast<u32>(jit_pages));
    });

    u64 pte_flags = mm::kPagePresent | mm::kPageUser;
    if (wants_jit)
    {
        // Temporal W^X: JIT pages always map initially RW+NX (never W+X).
        pte_flags |= mm::kPageWritable | mm::kPageNoExecute;
    }
    else
    {
        if ((prot & kProtWrite) != 0)
            pte_flags |= mm::kPageWritable;
        if ((prot & kProtExec) == 0)
            pte_flags |= mm::kPageNoExecute;
    }

    const u32 cg_pid = (p->pid > 0 && p->pid <= 0xFFFFFFFFULL) ? static_cast<u32>(p->pid) : 0u;

    if ((flags & kMapAnonymous) != 0)
    {
        // fork shares these pages with the child instead of copying them.
        if (is_shared)
            pte_flags |= mm::kPageUserShared;
        // Obtain cgroup memory.max net admission BEFORE destructive MAP_FIXED
        // target clear so a cgroup refusal leaves the existing mapping intact.
        const bool fixed_replace = is_fixed && !is_fixed_noreplace;
        const u64 dest_owned_pages =
            fixed_replace ? mm::AddressSpaceCountOwnedNonFilePages(p->as, base, base + aligned) : 0u;
        // Anonymous memory is committed at once: a mapping that cannot fit
        // fails here, before anything is charged, unmapped or allocated.
        if (aligned / mm::kPageSize > mm::AddressSpaceFrameBudgetFree(p->as) + dest_owned_pages)
        {
            KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap anon: over the frame budget -> ENOMEM",
                         aligned);
            return kENOMEM;
        }
        const u64 dest_owned_bytes = dest_owned_pages * mm::kPageSize;
        const u64 net_precharge = (aligned > dest_owned_bytes) ? (aligned - dest_owned_bytes) : 0ULL;
        if (net_precharge > 0ULL && LinuxCgroupChargePidMemoryChecked(cg_pid, net_precharge) < 0)
        {
            KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap anon: cgroup memory.max -> ENOMEM; bytes",
                         net_precharge);
            return kENOMEM;
        }
        u64 cleared_pages = 0;
        bool committed = false;
        DUETOS_DEFER_NAMED(reconcile_anon_mem,
                           LinuxCgroupReconcilePidMemory(cg_pid, net_precharge, cleared_pages,
                                                         committed ? (aligned / mm::kPageSize) : 0ULL, mm::kPageSize));
        if (fixed_replace && !PrepareFixedTargetRange(p, base, aligned, nullptr, &cleared_pages))
            return kENOMEM;
        const u64 anonymous_end = base + aligned;
        mm::AddressSpaceReservationToken anonymous_reservation{};
        if (!mm::AddressSpaceReserveUserRange(p->as, base, anonymous_end, &anonymous_reservation))
            return kENOMEM;
        DUETOS_DEFER_NAMED(release_anonymous_mapping, (void)mm::AddressSpaceReleaseUserReservation(
                                                          p->as, anonymous_reservation, base, anonymous_end));
        for (u64 va = base; va < base + aligned; va += mm::kPageSize)
        {
            const mm::PhysAddr frame = mm::AllocateFrame().value_or(mm::kNullFrame);
            if (frame == mm::kNullFrame)
            {
                KLOG_ERROR_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap anon: AllocateFrame OOM at va", va);
                // The exact reservation defer retires every page already
                // tagged by this attempt and leaves the cursor reusable.
                return kENOMEM;
            }
            if (!mm::AddressSpaceMapReservedUserPage(p->as, anonymous_reservation, va, frame, pte_flags))
            {
                mm::FreeFrame(frame);
                return kENOMEM;
            }
        }
        if (!mm::AddressSpaceCommitUserReservation(p->as, anonymous_reservation, base, anonymous_end))
            return kENOMEM;
        committed = true;
        release_anonymous_mapping.dismiss();
        if (wants_jit)
        {
            const bool initial_exec = ((prot & kProtExec) != 0) && ((prot & kProtWrite) == 0);
            if (!MarkCommittedJitRange(p, base, aligned, initial_exec))
                return kENOMEM;
            release_jit_quota.dismiss();
        }
        if (!is_fixed)
            p->linux_mmap_cursor += aligned;
        KLOG_INFO_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap anon OK; base", base);
        KLOG_INFO_AV(::duetos::core::LogArea::Linux, "linux/mm", "  aligned len", aligned);
        return static_cast<i64>(base);
    }

    // File-backed.
    if (fd >= 16)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap file: fd out of range -> EBADF; fd", fd);
        return kEBADF;
    }
    if ((off & (mm::kPageSize - 1)) != 0 || off > ~u64{0} - aligned)
        return kEINVAL;

    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd = util::MaskedIndex(fd, 16);

    const i64 memfd_result =
        TryMmapMemfd(p, static_cast<u32>(fd), base, aligned, pte_flags, off, is_shared, is_fixed, is_fixed_noreplace);
    if (memfd_result != kMmapNotMemfdSentinel)
        return memfd_result;

    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 2, &acquired))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap file: fd not open -> EBADF; fd", fd);
        return kEBADF;
    }
    DUETOS_DEFER(core::LinuxFdAcquiredRelease(&acquired));

    core::LinuxFdIoGuard io_guard{};
    if (!core::LinuxFdIoGuardEnter(&acquired, &io_guard))
        return kEBADF;
    DUETOS_DEFER(core::LinuxFdIoGuardExit(&io_guard));

    core::Process::LinuxFd snapshot{};
    if (!core::LinuxFdRefreshRetainedRegular(&acquired, &io_guard, &snapshot))
        return kEBADF;
    if (snapshot.vfs_backing == core::Process::kLinuxFdBackingDevPts ||
        snapshot.vfs_backing == core::Process::kLinuxFdBackingCgroup)
        return kENODEV;

    const bool is_fat32 = (snapshot.vfs_backing == core::Process::kLinuxFdBackingFat32);
    const fs::fat32::Volume* v = is_fat32 ? fs::fat32::Fat32Volume(snapshot.vfs_volume) : nullptr;
    if (is_fat32 && v == nullptr)
        return kEIO;

    u32 mmap_status_flags = 0;
    if (!core::LinuxFdIoGuardGetStatusFlags(&io_guard, &mmap_status_flags))
        return kEBADF;

    const bool fixed_replace = is_fixed && !is_fixed_noreplace;
    const bool will_page_cache = fs::PageCacheBackingIsCached(snapshot.vfs_backing);

    if (will_page_cache)
    {
        // Pre-validate stale/unpinned DuetFS fds BEFORE PrepareFixedTargetRange
        // so MAP_FIXED cannot destroy existing mappings at [base, base+aligned)
        // only to fail in LinuxMmapFilePageCached (FL-w6-pr3-merge-followups).
        if (snapshot.vfs_backing == core::Process::kLinuxFdBackingDuetFs)
        {
            if (snapshot.vfs_volume != fs::duetfs::kBootHandleSentinel && snapshot.vfs_block_gen == 0u)
                return kEIO;
            const fs::duetfs::Device dev =
                fs::duetfs::DeviceForMountHandleForGeneration(snapshot.vfs_volume, snapshot.vfs_block_gen);
            if (dev.read == nullptr)
                return kEIO;
        }
        if (fixed_replace)
        {
            u64 cleared_pages = 0;
            const bool cleared = PrepareFixedTargetRange(p, base, aligned, nullptr, &cleared_pages);
            if (cleared_pages > 0)
                LinuxCgroupUnchargePidMemoryClamped(cg_pid, cleared_pages * mm::kPageSize);
            if (!cleared)
                return kENOMEM;
        }
        // Page-cached backends get a lazily-filled file VMA (shared cache
        // frames, COW for MAP_PRIVATE, writeback for MAP_SHARED).
        const i64 cached_result =
            LinuxMmapFilePageCached(p, snapshot, mmap_status_flags, base, aligned, pte_flags, off, is_shared);
        if (cached_result < 0)
            return cached_result;
        if (!is_fixed)
            p->linux_mmap_cursor += aligned;
        KLOG_INFO_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap file (page cache) OK; base", base);
        return cached_result;
    }

    // Eager non-page-cached file copy (ramfs / virtual): obtain memory.max net
    // admission BEFORE any destructive MAP_FIXED target clear.
    const u64 dest_owned_pages =
        fixed_replace ? mm::AddressSpaceCountOwnedNonFilePages(p->as, base, base + aligned) : 0u;
    const u64 dest_owned_bytes = dest_owned_pages * mm::kPageSize;
    const u64 net_precharge = (aligned > dest_owned_bytes) ? (aligned - dest_owned_bytes) : 0ULL;
    if (net_precharge > 0ULL && LinuxCgroupChargePidMemoryChecked(cg_pid, net_precharge) < 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap file: cgroup memory.max -> ENOMEM; bytes",
                     net_precharge);
        return kENOMEM;
    }
    u64 cleared_pages = 0;
    bool committed = false;
    DUETOS_DEFER_NAMED(reconcile_file_mem,
                       LinuxCgroupReconcilePidMemory(cg_pid, net_precharge, cleared_pages,
                                                     committed ? (aligned / mm::kPageSize) : 0ULL, mm::kPageSize));
    if (fixed_replace && !PrepareFixedTargetRange(p, base, aligned, nullptr, &cleared_pages))
        return kENOMEM;

    const u64 file_mapping_end = base + aligned;
    mm::AddressSpaceReservationToken file_mapping_reservation{};
    if (!mm::AddressSpaceReserveUserRange(p->as, base, file_mapping_end, &file_mapping_reservation))
        return kENOMEM;
    DUETOS_DEFER_NAMED(release_file_mapping, (void)mm::AddressSpaceReleaseUserReservation(
                                                 p->as, file_mapping_reservation, base, file_mapping_end));

    // Defensive fallback for uncached VFS backends (FAT32 currently routes via
    // `will_page_cache` above whenever `PageCacheBackingIsCached` is true).
    fs::fat32::DirEntry entry;
    for (u64 i = 0; i < sizeof(entry.name); ++i)
        entry.name[i] = 0;
    entry.attributes = 0;
    entry.first_cluster = snapshot.first_cluster;
    entry.size_bytes = snapshot.size;

    for (u64 page_idx = 0; page_idx * mm::kPageSize < aligned; ++page_idx)
    {
        const u64 va = base + page_idx * mm::kPageSize;
        const mm::PhysAddr frame = mm::AllocateFrame().value_or(mm::kNullFrame);
        if (frame == mm::kNullFrame)
        {
            // The reservation cleanup retires every page already tagged by
            // this mapping attempt and keeps the cursor reusable.
            return kENOMEM;
        }
        const u64 page_off_in_file = off + page_idx * mm::kPageSize;
        if (is_fat32)
        {
            if (page_off_in_file < snapshot.size)
            {
                void* destination = mm::PhysToVirt(frame);
                if (fs::fat32::Fat32ReadAt(v, &entry, page_off_in_file, destination, mm::kPageSize) < 0)
                {
                    mm::FreeFrame(frame);
                    return kEIO;
                }
            }
        }
        else
        {
            void* destination = mm::PhysToVirt(frame);
            if (LinuxReadRegularVfsBytes(p, snapshot, page_off_in_file, destination, mm::kPageSize) < 0)
            {
                mm::FreeFrame(frame);
                return kEIO;
            }
        }
        if (!mm::AddressSpaceMapReservedUserPage(p->as, file_mapping_reservation, va, frame, pte_flags))
        {
            mm::FreeFrame(frame);
            return kENOMEM;
        }
    }
    if (!mm::AddressSpaceCommitUserReservation(p->as, file_mapping_reservation, base, file_mapping_end))
        return kENOMEM;
    committed = true;
    release_file_mapping.dismiss();
    if (!is_fixed)
        p->linux_mmap_cursor += aligned;
    KLOG_INFO_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap file OK; base", base);
    KLOG_INFO_AV(::duetos::core::LogArea::Linux, "linux/mm", "  fd", fd);
    KLOG_INFO_AV(::duetos::core::LogArea::Linux, "linux/mm", "  aligned len", aligned);
    KLOG_INFO_AV(::duetos::core::LogArea::Linux, "linux/mm", "  file offset", off);
    return static_cast<i64>(base);
}

// Linux: munmap(addr, len). Walks every 4 KiB page in
// [addr, addr+len) and asks the AS to release it. Pages that
// weren't mapped by mmap() (or were already unmapped) are silently
// ignored — matches Linux's relaxed behaviour where munmap of an
// un-mapped range is a no-op rather than -EINVAL. A zero length is
// -EINVAL, as on Linux since 2.6.12.
i64 DoMunmap(u64 addr, u64 len)
{
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/mm", "munmap ENTRY; addr", addr);
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/mm", "  len", len);
    if (len == 0)
        return kEINVAL;
    if ((addr & 0xFFF) != 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "munmap: addr not page-aligned -> EINVAL", addr);
        return kEINVAL;
    }
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || p->as == nullptr)
        return kEINVAL;
    core::ScopedProcessRuntimeAccess runtime_access(p);
    if (!runtime_access)
        return kESRCH;
    const u64 aligned_len = PageUp(len);
    if (aligned_len == 0 || !mm::IsUserAddressRangeForMode(addr, aligned_len, p->user_is_pe32))
        return kEINVAL;
    // mseal(2): checked under the VM transaction DoMseal also records under.
    if (LinuxIsRangeSealed(p->pid, addr, aligned_len))
        return kEPERM;

    const u32 cg_pid = (p->pid > 0 && p->pid <= 0xFFFFFFFFULL) ? static_cast<u32>(p->pid) : 0u;

    // io_uring ring mappings are borrowed frames tracked in the io_uring map
    // table, not AS regions, so they are torn down explicitly. This runs after
    // the seal check and inside the same VM transaction: a sibling thread's
    // mseal(2) can no longer land between the check and the teardown and leave
    // the ring unmapped behind an -EPERM. Lock order: vm_transaction_lock ->
    // g_io_uring_lock (spin, dropped before every AS edit) -> AS mutation_lock;
    // IoUringUnmapRange never takes vm_transaction_lock.
    u64 borrowed_freed = fs::IoUringUnmapRange(p, addr, aligned_len);
    const i64 memfd_freed = MemfdUnmapRange(p, addr, aligned_len);
    if (memfd_freed < 0)
        return memfd_freed;
    borrowed_freed += static_cast<u64>(memfd_freed);
    // File VMAs: retire present pages (dirty MAP_SHARED data written back)
    // and drop the lazily-filled part of the range. File-VMA pages are not
    // charged to memory.max on mmap, so they are never uncharged below.
    // Fail closed on VMA-split OOM (< 0) before entering AddressSpaceUnmapUserPage.
    const i64 file_freed = mm::AddressSpaceUnmapFileRange(p->as, addr, addr + aligned_len);
    if (file_freed < 0)
        return kENOMEM;
    borrowed_freed += static_cast<u64>(file_freed);

    u64 unmap_begin = addr;
    u64 unmap_end = addr + aligned_len;
    mm::AddressSpaceUserRegionSummary summary{};
    if (mm::AddressSpaceTrySnapshotUserRegionSummary(p->as, &summary))
    {
        if (summary.page_count == 0 || unmap_end <= summary.min_vaddr || unmap_begin >= summary.max_vaddr_exclusive)
        {
            KLOG_INFO_AV(::duetos::core::LogArea::Linux, "linux/mm", "munmap OK; addr", addr);
            KLOG_INFO_AV(::duetos::core::LogArea::Linux, "linux/mm", "  pages_released", borrowed_freed);
            return 0;
        }
        if (summary.min_vaddr > unmap_begin)
            unmap_begin = summary.min_vaddr;
        if (summary.max_vaddr_exclusive < unmap_end)
            unmap_end = summary.max_vaddr_exclusive;
    }
    if (unmap_end <= unmap_begin)
        return 0;

    // Count strictly the charged non-file owned pages THIS munmap retires
    // (borrowed io_uring/memfd and lazy file-VMA pages were already removed
    // above, and holes return false from AddressSpaceUnmapUserPage).
    const u64 owned_unmapped = UnmapOwnedPages(p, unmap_begin, unmap_end);
    if (owned_unmapped > 0)
        LinuxCgroupUnchargePidMemoryClamped(cg_pid, owned_unmapped * mm::kPageSize);
    const u64 freed = borrowed_freed + owned_unmapped;
    KLOG_INFO_AV(::duetos::core::LogArea::Linux, "linux/mm", "munmap OK; addr", addr);
    KLOG_INFO_AV(::duetos::core::LogArea::Linux, "linux/mm", "  pages_released", freed);
    return 0;
}

// Linux: mremap(old_addr, old_size, new_size, flags, new_addr).
// v0 has no mremap engine. If the request shrinks, accept and
// keep the original VA — every page above new_size stays mapped
// but the caller agreed to ignore them. Otherwise -ENOMEM.
// Linux: mremap(old_addr, old_len, new_len, flags, new_addr).
//
// flags:
//   MREMAP_MAYMOVE = 0x1 — kernel may relocate the mapping if it
//     can't grow in place. Without this flag, growth requires
//     contiguous free VA at the existing position; v0's mmap
//     cursor is bump-only so we can never grow in place and
//     return -ENOMEM as Linux does.
//   MREMAP_FIXED   = 0x2 — caller-supplied target VA (requires
//     MAYMOVE, page-aligned, must not overlap the source). Like
//     Linux, whatever is mapped at the target is unmapped first and
//     the mapping always moves there, whatever the size change.
//
// mseal(2): the source range and an MREMAP_FIXED target are checked
// for seals inside the VM transaction (the lock DoMseal records under).
//
// Cases handled without MREMAP_FIXED:
//   shrink (new_len < old_len): unmap pages in the tail
//     [old_addr + new_len, old_addr + old_len), return old_addr.
//   same  (new_len == old_len): no-op, return old_addr.
//   grow with MAYMOVE: allocate a fresh range at the linux_mmap
//     cursor (same shape as DoMmap anonymous), copy through the
//     mutation-serialized AddressSpace API, unmap the old range,
//     return the new base.
i64 DoMremap(u64 old_addr, u64 old_len, u64 new_len, u64 flags, u64 new_addr)
{
    constexpr u64 kPageSize = 4096;
    constexpr u64 kMremapMaymove = 0x1;
    constexpr u64 kMremapFixed = 0x2;
    const bool fixed = (flags & kMremapFixed) != 0;

    if ((old_addr & (kPageSize - 1)) != 0)
        return kEINVAL;
    if (old_len == 0 || new_len == 0)
        return kEINVAL;
    if (fixed && ((flags & kMremapMaymove) == 0 || (new_addr & (kPageSize - 1)) != 0 || new_addr == 0))
        return kEINVAL;

    core::Process* p = core::CurrentProcess();
    if (p == nullptr || p->as == nullptr || p->abi_flavor != core::kAbiLinux)
        return kEINVAL;
    core::ScopedProcessRuntimeAccess runtime_access(p);
    if (!runtime_access)
        return kESRCH;

    const u64 old_aligned = PageUp(old_len);
    const u64 new_aligned = PageUp(new_len);
    if (old_aligned == 0 || new_aligned == 0)
        return kEINVAL;
    constexpr u64 kMremapUserMaxExclusive = ::duetos::mm::kUserVaTopExclusive;
    if (old_addr >= kMremapUserMaxExclusive || old_aligned > (kMremapUserMaxExclusive - old_addr))
        return kEFAULT;
    const u64 old_pages = old_aligned / kPageSize;
    const u64 new_pages = new_aligned / kPageSize;

    if (LinuxIsRangeSealed(p->pid, old_addr, old_aligned))
        return kEPERM;

    // The mremap engine moves owned anonymous pages only; a file VMA or
    // MAP_SHARED memfd claim would lose its backing/claim binding if moved or
    // shrunk through the owned-page unmap API.
    if (mm::AddressSpaceLastFileVmaPage(p->as, old_addr, old_addr + old_aligned) != ~u64{0} ||
        MemfdRangeOverlaps(p, old_addr, old_aligned))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm",
                     "mremap: file/memfd-backed range unsupported -> EINVAL", old_addr);
        return kEINVAL;
    }

    if (fixed)
    {
        if (new_addr >= kMremapUserMaxExclusive || new_aligned > (kMremapUserMaxExclusive - new_addr))
            return kEINVAL;
        if (new_addr < old_addr + old_aligned && new_addr + new_aligned > old_addr)
            return kEINVAL; // Linux: source and target may not overlap
        if (LinuxIsRangeSealed(p->pid, new_addr, new_aligned))
            return kEPERM;
    }

    const u32 cg_pid = (p->pid > 0 && p->pid <= 0xFFFFFFFFULL) ? static_cast<u32>(p->pid) : 0u;

    if (!fixed && new_pages == old_pages)
        return static_cast<i64>(old_addr);

    if (!fixed && new_pages < old_pages)
    {
        const u64 unmapped_pages = UnmapOwnedPages(p, old_addr + new_aligned, old_addr + old_aligned);
        if (unmapped_pages > 0)
            LinuxCgroupUnchargePidMemoryClamped(cg_pid, unmapped_pages * kPageSize);
        return static_cast<i64>(old_addr);
    }

    // new_pages > old_pages — needs MAYMOVE (MREMAP_FIXED implies it).
    if ((flags & kMremapMaymove) == 0)
        return kENOMEM;
    // The copy exists next to the source until the move is committed. A fixed
    // target's own pages are cleared first and only make this stricter.
    if (!fixed && new_pages > mm::AddressSpaceFrameBudgetFree(p->as))
        return kENOMEM;

    // Moving copies the pages, and a copy would no longer be shared with the
    // other mappings of the object.
    if (RangeHasSharedPages(p, old_addr, old_addr + old_aligned))
        return kEINVAL;

    const u64 base = fixed ? new_addr : p->linux_mmap_cursor;
    const u64 pte_flags = mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute;

    // Defense-in-depth — same kUserMax gate as DoMmap. Validate destination
    // bounds and source presence BEFORE clearing an MREMAP_FIXED target or
    // charging cgroup memory.
    if (base >= kMremapUserMaxExclusive || new_aligned > (kMremapUserMaxExclusive - base))
        return kENOMEM;

    const u64 destination_end = base + new_aligned;
    const u64 source_end = old_addr + old_aligned;
    if (base < source_end && destination_end > old_addr)
        return kENOMEM;

    if (fixed)
    {
        // Bound the per-page target clear below (it runs under the VM
        // transaction); 1 GiB matches the scale of the other bounded spans.
        constexpr u64 kMaxMremapFixedPages = 262144ULL;
        if (new_pages > kMaxMremapFixedPages || old_pages > kMaxMremapFixedPages)
            return kENOMEM;
        // The source must be fully mapped before the target is cleared, so a
        // bad source fails with EFAULT without destroying the target.
        for (u64 i = 0; i < old_pages; ++i)
        {
            if ((mm::AddressSpaceProbePteRaw(p->as, old_addr + i * kPageSize) & mm::kPagePresent) == 0)
                return kEFAULT;
        }
    }

    // Obtain cgroup memory.max net admission BEFORE destructive MREMAP_FIXED
    // target clear so a cgroup refusal never wipes the existing destination.
    const u64 dest_owned_pages = fixed ? mm::AddressSpaceCountOwnedNonFilePages(p->as, new_addr, destination_end) : 0u;
    const u64 credit_pages = old_pages + dest_owned_pages;
    const u64 grow_precharge = (new_pages > credit_pages) ? ((new_pages - credit_pages) * kPageSize) : 0ULL;
    if (grow_precharge > 0ULL && LinuxCgroupChargePidMemoryChecked(cg_pid, grow_precharge) < 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mremap: cgroup memory.max -> ENOMEM; grow_bytes",
                     grow_precharge);
        return kENOMEM;
    }
    u64 cleared_pages = 0;
    bool committed = false;
    DUETOS_DEFER_NAMED(reconcile_mremap_mem, LinuxCgroupReconcilePidMemory(
                                                 cg_pid, grow_precharge, cleared_pages + (committed ? old_pages : 0ULL),
                                                 committed ? new_pages : 0ULL, kPageSize));

    if (fixed && !PrepareFixedTargetRange(p, new_addr, new_aligned, nullptr, &cleared_pages))
        return kENOMEM;

    mm::AddressSpaceReservationToken destination_reservation{};
    if (!mm::AddressSpaceReserveUserRange(p->as, base, destination_end, &destination_reservation))
        return kENOMEM;
    DUETOS_DEFER_NAMED(release_destination, (void)mm::AddressSpaceReleaseUserReservation(p->as, destination_reservation,
                                                                                         base, destination_end));

    // Allocate new frames for the entire new range.
    for (u64 i = 0; i < new_pages; ++i)
    {
        const mm::PhysAddr fr = mm::AllocateFrame().value_or(mm::kNullFrame);
        if (fr == mm::kNullFrame)
        {
            // The reservation cleanup retires only pages tagged with this
            // exact token; it cannot tear down a peer's replacement mapping.
            return kENOMEM;
        }
        if (!mm::AddressSpaceMapReservedUserPage(p->as, destination_reservation, base + i * kPageSize, fr, pte_flags))
        {
            mm::FreeFrame(fr);
            return kENOMEM;
        }
    }

    // Keep the source intact until every bounded read/write transaction has
    // succeeded. A missing source page is EFAULT, and any failure releases
    // the exact destination reservation so the operation is failure-atomic.
    // A fixed move may shrink: copy only what fits in the new mapping.
    const u64 copy_len = old_aligned < new_aligned ? old_aligned : new_aligned;
    if (!CopyUserRangeOverlapSafe(p->as, old_addr, base, copy_len))
        return kEFAULT;

    if (!mm::AddressSpaceCommitUserReservationReplacingOwnedRange(p->as, destination_reservation, base, destination_end,
                                                                  old_addr, source_end))
        return kENOMEM;
    committed = true;
    release_destination.dismiss();

    if (!fixed)
        p->linux_mmap_cursor += new_aligned;
    arch::SerialWrite(fixed ? "[linux] mremap FIXED old=" : "[linux] mremap MAYMOVE old=");
    arch::SerialWriteHex(old_addr);
    arch::SerialWrite(" old_pages=");
    arch::SerialWriteHex(old_pages);
    arch::SerialWrite(" -> new=");
    arch::SerialWriteHex(base);
    arch::SerialWrite(" new_pages=");
    arch::SerialWriteHex(new_pages);
    arch::SerialWrite("\n");
    return static_cast<i64>(base);
}

// msync(): write-back of a memory mapping. v0 mmap is anonymous-
// only; there's nothing to flush. Validate flags so a bug that
// passes garbage gets a clean -EINVAL.
//   MS_ASYNC      = 1
//   MS_INVALIDATE = 2
//   MS_SYNC       = 4
i64 DoMsync(u64 addr, u64 len, u64 flags)
{
    constexpr u64 kPageSize = 4096;
    constexpr u64 kMsValid = 0x7;
    if ((addr & (kPageSize - 1)) != 0)
        return kEINVAL;
    if ((flags & ~kMsValid) != 0)
        return kEINVAL;
    // MS_ASYNC and MS_SYNC are mutually exclusive.
    if ((flags & 0x1) && (flags & 0x4))
        return kEINVAL;
    if (len == 0)
        return 0;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || p->as == nullptr)
        return kENOMEM;
    const u64 end = PageUp(addr + len);
    if (end <= addr || !mm::IsUserAddressRangeForMode(addr, end - addr, p->user_is_pe32))
        return kENOMEM;
    core::ScopedProcessRuntimeAccess runtime_access(p);
    if (!runtime_access)
        return kESRCH;
    // MS_ASYNC is honoured synchronously too (no flusher thread): harvest
    // hardware dirty bits of MAP_SHARED file pages and write them back.
    // MS_INVALIDATE needs nothing: cached pages are the file's only copy.
    const i64 rc = mm::AddressSpaceSyncFileRange(p->as, addr, end);
    if (rc == -12)
        return kENOMEM;
    return (rc < 0) ? kEIO : 0;
}

// mincore(addr, len, vec): mark every page in [addr, addr+len)
// as resident by writing 1 to each byte of the user vec. v0
// has no swap and no page reclaim, so every mapped page IS
// resident. Bad address surfaces as EFAULT.
i64 DoMincore(u64 addr, u64 len, u64 user_vec)
{
    if (user_vec == 0)
        return kEFAULT;
    if ((addr & (mm::kPageSize - 1)) != 0)
        return kEINVAL;
    if (len == 0)
        return 0;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || p->as == nullptr)
        return kEINVAL;
    core::ScopedProcessRuntimeAccess runtime_access(p);
    if (!runtime_access)
        return kESRCH;
    const u64 aligned_len = PageUp(len);
    if (aligned_len == 0)
        return kEINVAL;
    constexpr u64 kUserMaxExclusive = ::duetos::mm::kUserVaTopExclusive;
    if (addr >= kUserMaxExclusive || aligned_len > (kUserMaxExclusive - addr))
        return kEFAULT;
    const u64 pages = aligned_len / mm::kPageSize;
    constexpr u64 kMaxPages = 4096;
    if (pages > kMaxPages)
        return kENOMEM;
    for (u64 i = 0; i < pages; ++i)
    {
        if (mm::AddressSpaceProbePte(p->as, addr + i * mm::kPageSize) == mm::kNullFrame)
            return kEFAULT;
    }
    u8 ones[kMaxPages]; // per-call, not process-shared static
    for (u64 i = 0; i < pages; ++i)
        ones[i] = 1;
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_vec), ones, pages))
        return kEFAULT;
    return 0;
}

// mlock / munlock / mlockall / munlockall: pin pages in RAM.
// v0 has no swap and no page reclaim — every mapped page is
// already pinned, so the call is semantically a no-op. We still
// validate inputs so a malformed call sees -EINVAL / -ENOMEM
// instead of silent success — matches Linux's behaviour and lets
// libc abort early when the caller hands in garbage.
i64 DoMlock(u64 addr, u64 len)
{
    constexpr u64 kPageSize = 4096;
    constexpr u64 kUserMaxExclusive = ::duetos::mm::kUserVaTopExclusive;
    if (len == 0)
        return 0;
    if ((addr & (kPageSize - 1)) != 0)
        return kEINVAL;
    if (addr + len < addr)
        return kEINVAL;
    if (addr >= kUserMaxExclusive || (addr + len) > kUserMaxExclusive)
        return kENOMEM;
    return 0;
}
i64 DoMunlock(u64 addr, u64 len)
{
    return DoMlock(addr, len);
}
// MCL_CURRENT (1), MCL_FUTURE (2), MCL_ONFAULT (4) are the only
// flags Linux accepts; any other bit is -EINVAL.
i64 DoMlockall(u64 flags)
{
    constexpr u64 kMclValid = 0x7;
    if ((flags & ~kMclValid) != 0 || flags == 0)
        return kEINVAL;
    return 0;
}
i64 DoMunlockall()
{
    return 0;
}

// =============================================================
// membarrier + mlock2 — small mm-adjacent calls.
// =============================================================

namespace
{

// Ticks slept by a membarrier grace period. Every CPU takes its periodic
// scheduler tick IRQ (OnTimerTick / OnApTimerTick) and an interrupt is a full
// barrier (iretq to ring 3 serialises), so after a full tick period every CPU
// running a thread of the caller has executed one. SchedSleepTicks(n)
// guarantees at least n-1 full periods; 3 leaves margin for AP timer drift.
constexpr u64 kMembarrierGraceTicks = 3;

void MembarrierGracePeriod()
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    // GAP: PRIVATE_EXPEDITED waits out this tick grace period (~20-30 ms)
    // instead of IPIing the CPUs running the caller's threads -- revisit with
    // a per-process IPI helper.
    // GAP: dynamic-musl smoke does not yet cover dlopen TLS install while a
    // second thread is alive (the real consumer of PRIVATE_EXPEDITED).
    sched::SchedSleepTicks(kMembarrierGraceTicks);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

} // namespace

// membarrier(cmd, flags): QUERY reports the supported mask (25), GLOBAL and a
// registered PRIVATE_EXPEDITED wait for a grace period, REGISTER_PRIVATE_
// EXPEDITED records the registration (inherited on fork, reset on exec).
// Rules: linux_membarrier_rules.h.
i64 DoMembarrier(u64 cmd, u64 flags)
{
    core::Process* p = core::CurrentProcess();
    const bool registered = p != nullptr && __atomic_load_n(&p->linux_membarrier_registered, __ATOMIC_ACQUIRE) != 0;
    const LinuxMembarrierDecision d = LinuxMembarrierDecide(cmd, flags, registered);
    switch (d.action)
    {
    case LinuxMembarrierAction::Register:
        if (p == nullptr)
            return kEPERM;
        __atomic_store_n(&p->linux_membarrier_registered, 1u, __ATOMIC_RELEASE);
        return 0;
    case LinuxMembarrierAction::GracePeriod:
        MembarrierGracePeriod();
        return 0;
    case LinuxMembarrierAction::Return:
    default:
        return d.rc;
    }
}

// mlock2(addr, len, flags) — pin pages. v0 doesn't swap, so
// pinning is implicit; accept the call as advisory.
i64 DoMlock2(u64 addr, u64 len, u64 flags)
{
    (void)addr;
    (void)len;
    (void)flags;
    return 0;
}

} // namespace duetos::subsystems::linux::internal
