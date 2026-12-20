/*
 * Extra Linux syscalls — modern fs / mm / fd / numa / namespacing
 * surface that callers (modern musl, glibc 2.34+, busybox) probe at
 * startup. Most are bounded; a handful are honest-no-ops because the
 * underlying machinery doesn't exist (NUMA: single-node OS; PKU: no
 * MPK support).
 *
 * Real implementations:
 *   statx              — extended stat (256-byte struct statx)
 *   copy_file_range    — kernel-side fd-to-fd file copy
 *   memfd_create       — anonymous memory file (LinuxFd state 14)
 *   close_range        — close a contiguous range of fds
 *   statfs / fstatfs   — filesystem info (with path validation)
 *   io_uring_*         — async I/O ring (LinuxFd state 16, kernel/fs/io_uring)
 *   mseal              — per-PID bounded VA range sealing with overlap enforcement
 *
 * No-ops returning success (caller's behavior unchanged):
 *   set_mempolicy / get_mempolicy / mbind / migrate_pages /
 *   move_pages       — single-node OS; advice ignored
 *   process_madvise   — cross-process advice (we ignore advice anyway)
 *   process_mrelease  — refuse cleanly
 *   landlock_*        — sandboxing facade (no engine)
 *
 * Honest -ENOSYS / -EINVAL:
 *   userfaultfd       — no userfault engine
 *   pkey_*            — no PKU; -EINVAL is the canonical "no key
 *                        slots" return
 *   name_to_handle_at /
 *   open_by_handle_at — no portable file-handle scheme
 *   fsopen / fsconfig /
 *   fsmount / fspick /
 *   open_tree / move_mount /
 *   mount_setattr     — modern mount API; static topology
 */

#include "subsystems/linux/fs_modify_notify.h"
#include "subsystems/linux/io_uring_enter_args.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/syscall_async_io.h"
#include "subsystems/linux/syscall_internal.h"

#include "arch/x86_64/serial.h"
#include "fs/fat32.h"
#include "fs/io_uring.h"
#include "fs/vfs.h"
#include "ipc/kfile.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/canary.h"
#include "sync/spinlock.h"
#include "util/nospec.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

constexpr u32 kMemfdPoolCap = 32;
constexpr u32 kMemfdMaxPages = 1024; // 4 MiB / memfd cap (matches kMaxBorrowedRangePages)
constexpr u32 kMemfdMapCap = 64;

constexpr u64 kPage = 4096ull;

// memfd: anonymous memory backed by physical frames. Creates land
// in this pool; MAP_SHARED mmap on the fd installs borrowed PTEs
// into the caller's AS via AddressSpaceMapBorrowedRange and pins
// the backing frame vector immutable while map_count > 0.
struct Memfd
{
    bool in_use;
    u8 _pad[3];
    u32 refs;
    u32 page_count;
    u32 map_count;
    u64 size_bytes;
    mm::PhysAddr* frames; // KMalloc'd page_count entries
    char name[32];
};

struct MemfdSharedMap
{
    bool in_use;
    bool publishing;
    u8 _pad[2];
    u32 memfd_idx;
    u32 page_offset;
    u32 page_count;
    u64 base_va;
    core::Process* owner;
};

Memfd g_memfd_pool[kMemfdPoolCap];
MemfdSharedMap g_memfd_maps[kMemfdMapCap];
constinit sync::SpinLock g_memfd_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

LinuxMsealTable g_mseal_table{};
constinit sync::SpinLock g_mseal_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

void MemfdReapExitedOwners()
{
    struct ReapItem
    {
        u32 memfd_idx;
        core::Process* owner;
    };
    ReapItem items[kMemfdMapCap]{};
    u32 item_count = 0;

    {
        sync::SpinLockGuard guard(g_memfd_lock);
        for (u32 i = 0; i < kMemfdMapCap; ++i)
        {
            MemfdSharedMap& entry = g_memfd_maps[i];
            if (!entry.in_use || entry.publishing || entry.owner == nullptr)
                continue;
            if (core::ProcessLifecycleLoad(entry.owner) != core::ProcessLifecycleState::Exited)
                continue;
            const u32 midx = entry.memfd_idx;
            items[item_count].memfd_idx = midx;
            items[item_count].owner = entry.owner;
            ++item_count;
            if (midx < kMemfdPoolCap && g_memfd_pool[midx].map_count > 0)
                --g_memfd_pool[midx].map_count;
            entry = {};
        }
    }

    for (u32 i = 0; i < item_count; ++i)
    {
        MemfdRelease(items[i].memfd_idx);
        core::ProcessRelease(items[i].owner);
    }
}

i32 MemfdAlloc(const char* name, u64 page_count)
{
    MemfdReapExitedOwners();
    if (page_count == 0)
        page_count = 1;
    if (page_count > kMemfdMaxPages)
        return -1;

    i32 slot_idx = -1;
    {
        sync::SpinLockGuard guard(g_memfd_lock);
        for (u32 i = 0; i < kMemfdPoolCap; ++i)
        {
            if (g_memfd_pool[i].in_use)
                continue;
            Memfd& m = g_memfd_pool[i];
            m.in_use = true;
            m.refs = 1;
            m.page_count = 0;
            m.map_count = 0;
            m.size_bytes = 0;
            m.frames = nullptr;
            for (u32 j = 0; j < sizeof(m.name); ++j)
                m.name[j] = 0;
            if (name != nullptr)
                for (u32 j = 0; j < sizeof(m.name) - 1 && name[j] != '\0'; ++j)
                    m.name[j] = name[j];
            slot_idx = static_cast<i32>(i);
            break;
        }
    }
    if (slot_idx < 0)
        return -1;

    auto* frames = static_cast<mm::PhysAddr*>(mm::KMalloc(sizeof(mm::PhysAddr) * page_count));
    if (frames == nullptr)
    {
        sync::SpinLockGuard guard(g_memfd_lock);
        g_memfd_pool[slot_idx].refs = 0;
        g_memfd_pool[slot_idx].in_use = false;
        return -1;
    }
    for (u32 p = 0; p < page_count; ++p)
    {
        const mm::PhysAddr f = mm::AllocateFrame().value_or(mm::kNullFrame);
        if (f == mm::kNullFrame)
        {
            for (u32 q = 0; q < p; ++q)
                mm::FreeFrame(frames[q]);
            mm::KFree(frames);
            const sync::IrqFlags rollback_flags = sync::SpinLockAcquire(g_memfd_lock);
            g_memfd_pool[slot_idx].frames = nullptr;
            g_memfd_pool[slot_idx].refs = 0;
            g_memfd_pool[slot_idx].in_use = false;
            sync::SpinLockRelease(g_memfd_lock, rollback_flags);
            return -1;
        }
        // Zero-fill (memfd_create contract).
        volatile u8* page = reinterpret_cast<u8*>(mm::PhysToVirt(f));
        for (u32 b = 0; b < kPage; ++b)
            page[b] = 0;
        frames[p] = f;
    }

    // The frames are backing capacity only: a fresh memfd is empty (Linux
    // memfd_create gives st_size 0). Publishing page_count * kPage made
    // fstat report 4096 and read() return a page of zeros nobody wrote.
    const sync::IrqFlags publish_flags = sync::SpinLockAcquire(g_memfd_lock);
    Memfd& m = g_memfd_pool[slot_idx];
    m.frames = frames;
    m.page_count = static_cast<u32>(page_count);
    m.size_bytes = 0;
    sync::SpinLockRelease(g_memfd_lock, publish_flags);
    return slot_idx;
}

// Backing pages for a memfd of `size` bytes (at least one). The size cap is
// checked BEFORE rounding up: `(size + kPage - 1) / kPage` wraps for sizes
// within a page of 2^64, which used to yield 0 pages and let MemfdResize
// record a near-2^64 size_bytes over a one-page frame vector.
bool MemfdPagesForSize(u64 size, u32* out_pages)
{
    constexpr u64 kMemfdMaxBytes = static_cast<u64>(kMemfdMaxPages) * kPage;
    if (out_pages == nullptr || size > kMemfdMaxBytes)
        return false;
    const u64 pages = (size == 0) ? 1ull : ((size + kPage - 1) / kPage);
    *out_pages = static_cast<u32>(pages);
    return true;
}

// memfd_create flag validation, mirroring Linux mm/memfd.c. The syscall
// argument is an `unsigned int`, so the upper register half is ignored.
// Unknown bits are -EINVAL (they used to be accepted and fed to the OFD as
// O_* status flags, so MFD_CLOEXEC read back as O_WRONLY from F_GETFL).
// The flags DuetOS cannot honour fail the way a kernel without them does,
// which every caller already handles by retrying without the flag.
i64 MemfdCreateFlagsError(u64 flags)
{
    constexpr u32 kMfdCloexec = 0x1u;
    constexpr u32 kMfdAllowSealing = 0x2u;
    constexpr u32 kMfdHugetlb = 0x4u;
    constexpr u32 kMfdNoexecSeal = 0x8u;
    constexpr u32 kMfdExec = 0x10u;
    constexpr u32 kMfdAllFlags = kMfdCloexec | kMfdAllowSealing | kMfdHugetlb | kMfdNoexecSeal | kMfdExec;
    const u32 f = static_cast<u32>(flags);
    if ((f & ~kMfdAllFlags) != 0)
        return kEINVAL;
    if ((f & kMfdExec) != 0 && (f & kMfdNoexecSeal) != 0)
        return kEINVAL;
    // GAP: no hugetlbfs backing (MFD_HUGETLB) — revisit with huge-page memfds.
    if ((f & kMfdHugetlb) != 0)
        return kEINVAL;
    // GAP: no F_SEAL_EXEC / exec-mode tracking (MFD_NOEXEC_SEAL, MFD_EXEC are
    // Linux 6.3+); fail as a pre-6.3 kernel does — revisit with memfd seals.
    if ((f & (kMfdNoexecSeal | kMfdExec)) != 0)
        return kEINVAL;
    return 0;
}

// Copy the memfd_create name into `out` (cap `out_cap`, always terminated).
// Linux accepts up to MFD_NAME_MAX_LEN = NAME_MAX - strlen("memfd:") = 249
// characters and fails a longer name with -EINVAL. The name is diagnostic
// only, so a name longer than `out_cap - 1` is truncated, not refused (a
// 32-byte copy used to fail any name of 32+ characters with -ENAMETOOLONG).
i64 MemfdCopyUserName(u64 user_name, char* out, u64 out_cap)
{
    constexpr u64 kMfdNameMaxLen = 249;
    if (out == nullptr || out_cap == 0)
        return kEINVAL;
    out[0] = '\0';
    if (user_name == 0)
        return 0;
    char full[kMfdNameMaxLen + 1] = {};
    const auto copy = mm::CopyUserCString(full, sizeof(full), reinterpret_cast<const void*>(user_name));
    if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (copy.status != mm::UserStringCopyStatus::Ok)
        return kEINVAL;
    u64 i = 0;
    for (; i + 1 < out_cap && full[i] != '\0'; ++i)
        out[i] = full[i];
    out[i] = '\0';
    return 0;
}

} // namespace

void MemfdRetain(u32 idx)
{
    if (idx >= kMemfdPoolCap)
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_memfd_lock);
    if (g_memfd_pool[idx].in_use)
        ++g_memfd_pool[idx].refs;
    sync::SpinLockRelease(g_memfd_lock, flags);
}

void MemfdRelease(u32 idx)
{
    if (idx >= kMemfdPoolCap)
        return;
    mm::PhysAddr* frames = nullptr;
    u32 count = 0;
    {
        sync::SpinLockGuard guard(g_memfd_lock);
        Memfd& m = g_memfd_pool[idx];
        if (!m.in_use || m.refs == 0)
            return;
        --m.refs;
        if (m.refs == 0)
        {
            frames = m.frames;
            count = m.page_count;
            m.frames = nullptr;
            m.page_count = 0;
            m.map_count = 0;
            m.size_bytes = 0;
            m.in_use = false;
        }
    }
    if (frames != nullptr)
    {
        for (u32 i = 0; i < count; ++i)
            mm::FreeFrame(frames[i]);
        mm::KFree(frames);
    }
}

bool MemfdSnapshotFrames(u32 idx, u64* out_frames, u32 max_pages, u32* out_page_count, u64* out_size)
{
    if (idx >= kMemfdPoolCap)
        return false;
    sync::SpinLockGuard guard(g_memfd_lock);
    const Memfd& m = g_memfd_pool[idx];
    if (!m.in_use || m.frames == nullptr)
        return false;
    if (out_page_count != nullptr)
        *out_page_count = m.page_count;
    if (out_size != nullptr)
        *out_size = m.size_bytes;
    if (out_frames != nullptr)
    {
        const u32 n = (m.page_count < max_pages) ? m.page_count : max_pages;
        for (u32 i = 0; i < n; ++i)
            out_frames[i] = m.frames[i];
    }
    return true;
}

u64 MemfdSize(u32 idx)
{
    if (idx >= kMemfdPoolCap)
        return 0;
    sync::SpinLockGuard guard(g_memfd_lock);
    const Memfd& m = g_memfd_pool[idx];
    return m.in_use ? m.size_bytes : 0;
}

bool MemfdResize(u32 idx, u64 new_size)
{
    MemfdReapExitedOwners();
    if (idx >= kMemfdPoolCap)
        return false;
    u32 needed_pages = 0;
    if (!MemfdPagesForSize(new_size, &needed_pages))
        return false;

    u32 old_pages = 0;
    {
        sync::SpinLockGuard guard(g_memfd_lock);
        Memfd& m = g_memfd_pool[idx];
        if (!m.in_use || m.frames == nullptr)
            return false;
        if (needed_pages <= m.page_count)
        {
            if (new_size < m.size_bytes)
            {
                u64 pos = new_size;
                while (pos < m.size_bytes)
                {
                    const u32 pg = static_cast<u32>(pos / kPage);
                    if (pg >= m.page_count)
                        break;
                    const u64 pg_off = pos % kPage;
                    u64 chunk = kPage - pg_off;
                    if (chunk > m.size_bytes - pos)
                        chunk = m.size_bytes - pos;
                    auto* dst = reinterpret_cast<u8*>(mm::PhysToVirt(m.frames[pg])) + pg_off;
                    for (u64 b = 0; b < chunk; ++b)
                        dst[b] = 0;
                    pos += chunk;
                }
            }
            m.size_bytes = new_size;
            return true;
        }
        if (m.map_count > 0)
            return false; // Frame vector is pinned immutable while borrowed mappings exist.
        old_pages = m.page_count;
        ++m.refs; // Pin slot across unlocked frame allocation.
    }

    auto* new_frames = static_cast<mm::PhysAddr*>(mm::KMalloc(sizeof(mm::PhysAddr) * needed_pages));
    if (new_frames == nullptr)
    {
        MemfdRelease(idx);
        return false;
    }
    const u32 extra = needed_pages - old_pages;
    for (u32 i = 0; i < extra; ++i)
    {
        const mm::PhysAddr f = mm::AllocateFrame().value_or(mm::kNullFrame);
        if (f == mm::kNullFrame)
        {
            for (u32 q = 0; q < i; ++q)
                mm::FreeFrame(new_frames[old_pages + q]);
            mm::KFree(new_frames);
            MemfdRelease(idx);
            return false;
        }
        volatile u8* page = reinterpret_cast<u8*>(mm::PhysToVirt(f));
        for (u32 b = 0; b < kPage; ++b)
            page[b] = 0;
        new_frames[old_pages + i] = f;
    }

    mm::PhysAddr* old_frames = nullptr;
    bool ok = false;
    {
        sync::SpinLockGuard guard(g_memfd_lock);
        Memfd& m = g_memfd_pool[idx];
        if (m.in_use && m.frames != nullptr && m.page_count == old_pages && m.map_count == 0)
        {
            for (u32 i = 0; i < old_pages; ++i)
                new_frames[i] = m.frames[i];
            old_frames = m.frames;
            m.frames = new_frames;
            m.page_count = needed_pages;
            m.size_bytes = new_size;
            ok = true;
        }
    }
    if (!ok)
    {
        for (u32 i = 0; i < extra; ++i)
            mm::FreeFrame(new_frames[old_pages + i]);
        mm::KFree(new_frames);
    }
    else if (old_frames != nullptr)
    {
        mm::KFree(old_frames);
    }
    MemfdRelease(idx);
    return ok;
}

i64 MemfdRead(u32 idx, u64 offset, void* dst, u64 len)
{
    if (idx >= kMemfdPoolCap || dst == nullptr)
        return kEBADF;
    if (len == 0)
        return 0;
    sync::SpinLockGuard guard(g_memfd_lock);
    const Memfd& m = g_memfd_pool[idx];
    if (!m.in_use || m.frames == nullptr)
        return kEBADF;
    if (offset >= m.size_bytes)
        return 0;
    u64 remain = m.size_bytes - offset;
    if (remain > len)
        remain = len;
    u8* out = static_cast<u8*>(dst);
    u64 copied = 0;
    while (copied < remain)
    {
        const u64 pos = offset + copied;
        const u32 pg = static_cast<u32>(pos / kPage);
        if (pg >= m.page_count)
            break;
        const u64 pg_off = pos % kPage;
        u64 chunk = kPage - pg_off;
        if (chunk > remain - copied)
            chunk = remain - copied;
        const auto* src = reinterpret_cast<const u8*>(mm::PhysToVirt(m.frames[pg])) + pg_off;
        for (u64 b = 0; b < chunk; ++b)
            out[copied + b] = src[b];
        copied += chunk;
    }
    return static_cast<i64>(copied);
}

i64 MemfdWrite(u32 idx, u64 offset, const void* src, u64 len)
{
    if (idx >= kMemfdPoolCap || src == nullptr)
        return kEBADF;
    if (len == 0)
        return 0;
    if (offset > ~u64{0} - len)
        return kEFBIG;
    const u64 end_pos = offset + len;
    if (end_pos > static_cast<u64>(kMemfdMaxPages) * kPage)
        return kEFBIG;

    // Grow backing pages if the write extends beyond the current allocation.
    bool need_grow = false;
    {
        sync::SpinLockGuard guard(g_memfd_lock);
        const Memfd& m = g_memfd_pool[idx];
        if (!m.in_use || m.frames == nullptr)
            return kEBADF;
        if (end_pos > static_cast<u64>(m.page_count) * kPage)
            need_grow = true;
    }
    if (need_grow && !MemfdResize(idx, end_pos))
        return kENOSPC;

    sync::SpinLockGuard guard(g_memfd_lock);
    Memfd& m = g_memfd_pool[idx];
    if (!m.in_use || m.frames == nullptr)
        return kEBADF;
    if (end_pos > static_cast<u64>(m.page_count) * kPage)
        return kENOSPC;
    const auto* in = static_cast<const u8*>(src);
    u64 written = 0;
    while (written < len)
    {
        const u64 pos = offset + written;
        const u32 pg = static_cast<u32>(pos / kPage);
        if (pg >= m.page_count)
            break;
        const u64 pg_off = pos % kPage;
        u64 chunk = kPage - pg_off;
        if (chunk > len - written)
            chunk = len - written;
        auto* dst = reinterpret_cast<u8*>(mm::PhysToVirt(m.frames[pg])) + pg_off;
        for (u64 b = 0; b < chunk; ++b)
            dst[b] = in[written + b];
        written += chunk;
    }
    if (offset + written > m.size_bytes)
        m.size_bytes = offset + written;
    return static_cast<i64>(written);
}

i64 MemfdMapShared(core::Process* p, u32 idx, u64 base, u64 aligned_len, u64 file_off, u64 pte_flags)
{
    MemfdReapExitedOwners();
    if (p == nullptr || p->as == nullptr || idx >= kMemfdPoolCap || aligned_len == 0)
        return kEINVAL;
    if ((file_off & (kPage - 1)) != 0 || (aligned_len & (kPage - 1)) != 0)
        return kEINVAL;
    const u64 page_off_u64 = file_off / kPage;
    const u64 page_count_u64 = aligned_len / kPage;
    if (page_count_u64 == 0 || page_count_u64 > mm::kMaxBorrowedRangePages || page_off_u64 > kMemfdMaxPages ||
        page_count_u64 > kMemfdMaxPages - page_off_u64)
    {
        return kENOMEM;
    }
    const u32 page_off = static_cast<u32>(page_off_u64);
    const u32 page_count = static_cast<u32>(page_count_u64);

    // Ensure backing frames exist up to file_off + aligned_len before pinning.
    bool need_grow = false;
    {
        sync::SpinLockGuard guard(g_memfd_lock);
        const Memfd& m = g_memfd_pool[idx];
        if (!m.in_use || m.frames == nullptr)
            return kEBADF;
        if (page_off + page_count > m.page_count)
            need_grow = true;
    }
    if (need_grow && !MemfdResize(idx, static_cast<u64>(page_off + page_count) * kPage))
        return kENOMEM;

    i32 map_slot = -1;
    const mm::PhysAddr* frames_slice = nullptr;
    {
        sync::SpinLockGuard guard(g_memfd_lock);
        Memfd& m = g_memfd_pool[idx];
        if (!m.in_use || m.frames == nullptr || page_off + page_count > m.page_count)
            return kENOMEM;
        for (u32 i = 0; i < kMemfdMapCap; ++i)
        {
            if (!g_memfd_maps[i].in_use)
            {
                map_slot = static_cast<i32>(i);
                g_memfd_maps[i].in_use = true;
                g_memfd_maps[i].publishing = true;
                g_memfd_maps[i].memfd_idx = idx;
                g_memfd_maps[i].page_offset = page_off;
                g_memfd_maps[i].page_count = page_count;
                g_memfd_maps[i].base_va = base;
                g_memfd_maps[i].owner = p;
                break;
            }
        }
        if (map_slot < 0)
            return kENOMEM;
        ++m.refs;
        ++m.map_count;
        frames_slice = m.frames + page_off;
    }

    core::ProcessRetain(p);
    if (!mm::AddressSpaceMapBorrowedRange(p->as, base, frames_slice, page_count, pte_flags))
    {
        {
            sync::SpinLockGuard guard(g_memfd_lock);
            g_memfd_maps[map_slot] = {};
            if (g_memfd_pool[idx].map_count > 0)
                --g_memfd_pool[idx].map_count;
        }
        MemfdRelease(idx);
        core::ProcessRelease(p);
        return kENOMEM;
    }

    {
        sync::SpinLockGuard guard(g_memfd_lock);
        g_memfd_maps[map_slot].publishing = false;
    }
    return 0;
}

u64 MemfdUnmapRange(core::Process* p, u64 addr, u64 aligned_len)
{
    MemfdReapExitedOwners();
    if (p == nullptr || p->as == nullptr || aligned_len == 0)
        return 0;
    if (LinuxIsRangeSealed(p->pid, addr, aligned_len))
        return 0;
    const u64 req_end = addr + aligned_len;
    u64 unmapped_pages = 0;

    for (;;)
    {
        MemfdSharedMap claimed{};
        const mm::PhysAddr* frames_slice = nullptr;
        bool found_full = false;
        {
            sync::SpinLockGuard guard(g_memfd_lock);
            for (u32 i = 0; i < kMemfdMapCap; ++i)
            {
                MemfdSharedMap& entry = g_memfd_maps[i];
                if (!entry.in_use || entry.publishing || entry.owner != p)
                    continue;
                const u64 entry_end = entry.base_va + static_cast<u64>(entry.page_count) * kPage;
                if (entry.base_va >= addr && entry_end <= req_end)
                {
                    claimed = entry;
                    entry = {};
                    if (claimed.memfd_idx < kMemfdPoolCap)
                    {
                        const Memfd& m = g_memfd_pool[claimed.memfd_idx];
                        if (m.in_use && m.frames != nullptr && claimed.page_offset + claimed.page_count <= m.page_count)
                            frames_slice = m.frames + claimed.page_offset;
                    }
                    found_full = true;
                    break;
                }
            }
        }
        if (!found_full)
            break;

        bool unmapped = false;
        if (frames_slice != nullptr)
            unmapped =
                mm::AddressSpaceUnmapBorrowedRangeExpected(p->as, claimed.base_va, frames_slice, claimed.page_count);
        if (!unmapped)
        {
            for (u32 pg = 0; pg < claimed.page_count; ++pg)
                (void)mm::AddressSpaceUnmapBorrowedPage(p->as, claimed.base_va + static_cast<u64>(pg) * kPage);
        }
        unmapped_pages += claimed.page_count;
        {
            sync::SpinLockGuard guard(g_memfd_lock);
            if (claimed.memfd_idx < kMemfdPoolCap && g_memfd_pool[claimed.memfd_idx].map_count > 0)
                --g_memfd_pool[claimed.memfd_idx].map_count;
        }
        MemfdRelease(claimed.memfd_idx);
        core::ProcessRelease(claimed.owner);
    }

    return unmapped_pages;
}

i64 DoMemfdCreate(u64 user_name, u64 flags)
{
    constexpr u64 kMFD_CLOEXEC = 0x1;
    // A memfd is always opened read-write; the MFD_* bits are not O_* bits.
    constexpr u32 kMemfdStatusFlags = 0x2u; // O_RDWR
    if (const i64 frc = MemfdCreateFlagsError(flags); frc != 0)
        return frc;
    char name[32] = {};
    if (const i64 nrc = MemfdCopyUserName(user_name, name, sizeof(name)); nrc != 0)
        return nrc;

    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    // Create an empty (0-byte) memfd with one backing page up front;
    // ftruncate / write grow it (bounded by kMemfdMaxPages).
    const i32 idx = MemfdAlloc(name, 1);
    if (idx < 0)
        return kENOMEM;

    auto kfile_result = ipc::KFileCreate(ipc::KFileKind::Memfd, static_cast<u32>(idx), &MemfdRelease, nullptr, 0);
    if (!kfile_result.has_value())
    {
        MemfdRelease(static_cast<u32>(idx));
        return kENOMEM;
    }

    core::Process::LinuxFd payload{};
    payload.state = 14;
    payload.first_cluster = static_cast<u32>(idx);
    payload.size = 0; // the live size is MemfdSize(); a fresh memfd is empty
    core::LinuxFdPrepared prepared{};
    if (!core::LinuxFdPrepare(&prepared, payload, &kfile_result.value()->base, kMemfdStatusFlags))
    {
        ipc::KObjectRelease(&kfile_result.value()->base);
        return kENFILE;
    }
    const i32 fd = core::LinuxFdBindLowest(p, 3, &prepared, (flags & kMFD_CLOEXEC) != 0);
    if (fd < 0)
    {
        core::LinuxFdPreparedRelease(&prepared);
        return kEMFILE;
    }
    arch::SerialWrite("[linux/memfd] create fd=");
    arch::SerialWriteHex(fd);
    arch::SerialWrite(" idx=");
    arch::SerialWriteHex(static_cast<u64>(idx));
    arch::SerialWrite(" name=\"");
    arch::SerialWrite(name);
    arch::SerialWrite("\"\n");
    return static_cast<i64>(fd);
}

// =========================================================
// statx — extended stat
// =========================================================

namespace
{

// struct statx — Linux 4.11+. 256 bytes total.
struct __attribute__((packed)) Statx
{
    u32 stx_mask;
    u32 stx_blksize;
    u64 stx_attributes;
    u32 stx_nlink;
    u32 stx_uid;
    u32 stx_gid;
    u16 stx_mode;
    u16 _pad1;
    u64 stx_ino;
    u64 stx_size;
    u64 stx_blocks;
    u64 stx_attributes_mask;
    // statx_timestamp: { i64 tv_sec; u32 tv_nsec; i32 _pad; } = 16 bytes
    i64 stx_atime_sec;
    u32 stx_atime_nsec;
    i32 _pad_a;
    i64 stx_btime_sec;
    u32 stx_btime_nsec;
    i32 _pad_b;
    i64 stx_ctime_sec;
    u32 stx_ctime_nsec;
    i32 _pad_c;
    i64 stx_mtime_sec;
    u32 stx_mtime_nsec;
    i32 _pad_m;
    u32 stx_rdev_major;
    u32 stx_rdev_minor;
    u32 stx_dev_major;
    u32 stx_dev_minor;
    u64 stx_mnt_id;
    u64 stx_dio_mem_align;
    u64 stx_dio_offset_align;
    u64 _spare[11];
};
static_assert(sizeof(Statx) == 256, "Statx size drift");

void Stat144ToStatx(const u8* sbuf, Statx* out)
{
    auto get_u64 = [&](u64 off) -> u64
    {
        u64 v = 0;
        for (u64 i = 0; i < 8; ++i)
            v |= static_cast<u64>(sbuf[off + i]) << (i * 8);
        return v;
    };
    auto get_u32 = [&](u64 off) -> u32
    {
        u32 v = 0;
        for (u64 i = 0; i < 4; ++i)
            v |= static_cast<u32>(sbuf[off + i]) << (i * 8);
        return v;
    };
    for (u64 i = 0; i < sizeof(*out); ++i)
        reinterpret_cast<u8*>(out)[i] = 0;
    out->stx_mask = 0x07ff; // STATX_BASIC_STATS
    out->stx_blksize = static_cast<u32>(get_u64(56));
    out->stx_nlink = static_cast<u32>(get_u64(16));
    out->stx_mode = static_cast<u16>(get_u32(24));
    out->stx_ino = get_u64(8);
    out->stx_size = get_u64(48);
    out->stx_blocks = get_u64(64);
    const u64 rdev = get_u64(40);
    out->stx_rdev_major = static_cast<u32>((rdev >> 8) & 0xFFFu);
    out->stx_rdev_minor = static_cast<u32>(rdev & 0xFFu);
    const u64 dev = get_u64(0);
    out->stx_dev_major = static_cast<u32>((dev >> 8) & 0xFFFu);
    out->stx_dev_minor = static_cast<u32>(dev & 0xFFu);
}

} // namespace

i64 DoStatx(u64 dirfd, u64 user_path, u64 flags, u64 mask, u64 user_buf)
{
    (void)mask; // we always populate STATX_BASIC_STATS
    constexpr u64 kAtSymlinkNofollow = 0x100;
    constexpr u64 kAtEmptyPath = 0x1000;
    const i64 sdir = static_cast<i64>(static_cast<i32>(dirfd));
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;

    bool empty_path = (user_path == 0);
    if (!empty_path && (flags & kAtEmptyPath) != 0)
    {
        char probe = '\0';
        if (!mm::CopyFromUser(&probe, reinterpret_cast<const void*>(user_path), 1))
            return kEFAULT;
        empty_path = (probe == '\0');
    }

    Statx out{};
    if (empty_path)
    {
        if (sdir == kAtFdCwd)
        {
            out.stx_mask = 0x07ff;
            out.stx_blksize = 4096;
            out.stx_nlink = 1;
            out.stx_mode = 0x41ED;
            out.stx_ino = 1;
        }
        else
        {
            if (sdir < 0 || sdir >= 16)
                return kEBADF;
            const u64 masked_fd = util::MaskedIndex(static_cast<u64>(sdir), 16);
            core::LinuxFdAcquired acquired{};
            if (!core::LinuxFdAcquire(p, static_cast<u32>(masked_fd), 0, &acquired))
                return kEBADF;
            u8 sbuf[144];
            const bool ok = LinuxFillStatFromSnapshot(p, acquired.snapshot, sbuf);
            core::LinuxFdAcquiredRelease(&acquired);
            if (!ok)
                return kEBADF;
            Stat144ToStatx(sbuf, &out);
        }
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), &out, sizeof(out)))
            return kEFAULT;
        return 0;
    }

    const bool follow_final = (flags & kAtSymlinkNofollow) == 0;
    char canon[256];
    const i64 path_rc = CopyAndCanonicalizeLinuxPathAt(p, sdir, user_path, canon, follow_final);
    if (path_rc < 0)
        return path_rc;

    const bool is_virtual = (canon[0] == '/' && canon[1] == 'd' && canon[2] == 'e' && canon[3] == 'v' &&
                             (canon[4] == '\0' || canon[4] == '/')) ||
                            (canon[0] == '/' && canon[1] == 'p' && canon[2] == 'r' && canon[3] == 'o' &&
                             canon[4] == 'c' && (canon[5] == '\0' || canon[5] == '/'));
    if (!is_virtual)
    {
        if (!core::ProcessHasCap(p, core::kCapFsRead))
        {
            core::RecordSandboxDenial(core::kCapFsRead);
            return kEACCES;
        }
        const bool tmp_or_run = (canon[0] == '/' && canon[1] == 't' && canon[2] == 'm' && canon[3] == 'p' &&
                                 (canon[4] == '\0' || canon[4] == '/')) ||
                                (canon[0] == '/' && canon[1] == 'r' && canon[2] == 'u' && canon[3] == 'n' &&
                                 (canon[4] == '\0' || canon[4] == '/'));
        if (!tmp_or_run && !fs::VfsMountVisibleFromRoot(p->root, "/disk/0"))
        {
            // Still allow explicit visible mounts or ramfs via LinuxStatCanonicalPath.
        }
    }

    u8 sbuf[144];
    const i64 stat_rc = LinuxStatCanonicalPath(p, canon, follow_final, sbuf);
    if (stat_rc < 0)
        return stat_rc;
    Stat144ToStatx(sbuf, &out);
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), &out, sizeof(out)))
        return kEFAULT;
    return 0;
}

// =========================================================
// copy_file_range — kernel-side fd-to-fd copy
// =========================================================

i64 DoCopyFileRange(u64 fd_in, u64 user_off_in, u64 fd_out, u64 user_off_out, u64 len, u64 flags)
{
    if (flags != 0)
        return kEINVAL;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd_in >= 16 || fd_out >= 16)
        return kEBADF;
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd_in = util::MaskedIndex(fd_in, 16);
    fd_out = util::MaskedIndex(fd_out, 16);
    i64 explicit_in = 0;
    i64 explicit_out = 0;
    // Bounce through the kernel heap directly via FAT32 primitives.
    // Earlier v0 went through DoRead / DoWrite on the kernel buffer,
    // but those call CopyTo/FromUser which reject kernel VAs as
    // -EFAULT — synfs caught it as `copy_file_range rc=-14` even
    // though both fds were valid. Using Fat32ReadFile + (WriteAtPath /
    // Create)AtPath is a single bounce in kernel-space, no user-VA
    // checks involved.
    core::LinuxFdAcquired input{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd_in), 0, &input))
        return kEBADF;
    core::LinuxFdAcquired output{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd_out), 0, &output))
    {
        core::LinuxFdAcquiredRelease(&input);
        return kEBADF;
    }
    if (input.snapshot.state != 2 || output.snapshot.state != 2)
    {
        core::LinuxFdAcquiredRelease(&output);
        core::LinuxFdAcquiredRelease(&input);
        return kEINVAL;
    }
    if (len == 0)
    {
        core::LinuxFdAcquiredRelease(&output);
        core::LinuxFdAcquiredRelease(&input);
        return 0;
    }
    if (!core::ProcessHasCap(p, core::kCapFsRead))
    {
        core::RecordSandboxDenial(core::kCapFsRead);
        core::LinuxFdAcquiredRelease(&output);
        core::LinuxFdAcquiredRelease(&input);
        return kEACCES;
    }
    if (!core::ProcessHasCap(p, core::kCapFsWrite))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        core::LinuxFdAcquiredRelease(&output);
        core::LinuxFdAcquiredRelease(&input);
        return kEACCES;
    }
    if (!fs::VfsMountVisibleFromRoot(p->root, "/disk/0"))
    {
        core::LinuxFdAcquiredRelease(&output);
        core::LinuxFdAcquiredRelease(&input);
        return kEACCES;
    }
    if ((output.snapshot.flags & core::Process::kLinuxFdFlagCanary) != 0)
    {
        ::duetos::security::CanaryTrip(output.snapshot.path, "copy_file_range-existing");
        core::LinuxFdAcquiredRelease(&output);
        core::LinuxFdAcquiredRelease(&input);
        return kEACCES;
    }
    if (user_off_in != 0)
    {
        if (!mm::CopyFromUser(&explicit_in, reinterpret_cast<const void*>(user_off_in), sizeof(explicit_in)))
        {
            core::LinuxFdAcquiredRelease(&output);
            core::LinuxFdAcquiredRelease(&input);
            return kEFAULT;
        }
        if (explicit_in < 0)
        {
            core::LinuxFdAcquiredRelease(&output);
            core::LinuxFdAcquiredRelease(&input);
            return kEINVAL;
        }
    }
    if (user_off_out != 0)
    {
        if (!mm::CopyFromUser(&explicit_out, reinterpret_cast<const void*>(user_off_out), sizeof(explicit_out)))
        {
            core::LinuxFdAcquiredRelease(&output);
            core::LinuxFdAcquiredRelease(&input);
            return kEFAULT;
        }
        if (explicit_out < 0)
        {
            core::LinuxFdAcquiredRelease(&output);
            core::LinuxFdAcquiredRelease(&input);
            return kEINVAL;
        }
    }
    if (input.snapshot.ofd == 0 || output.snapshot.ofd == 0)
    {
        core::LinuxFdAcquiredRelease(&output);
        core::LinuxFdAcquiredRelease(&input);
        return kEINVAL;
    }

    // Same-OFD copies (fd_in == fd_out or dup'd fds sharing one open-file
    // description) take the OFD position mutex once so we never recursively
    // acquire a non-reentrant mutex. Distinct OFDs lock in ascending OFD order.
    const bool same_ofd = (input.snapshot.ofd == output.snapshot.ofd);
    core::LinuxFdIoGuard input_guard{};
    core::LinuxFdIoGuard output_guard{};
    const bool input_guard_first = input.snapshot.ofd < output.snapshot.ofd;
    if (same_ofd)
    {
        if (!core::LinuxFdIoGuardEnter(&input, &input_guard))
        {
            core::LinuxFdAcquiredRelease(&output);
            core::LinuxFdAcquiredRelease(&input);
            return kEINTR;
        }
    }
    else
    {
        const bool first_entered = input_guard_first ? core::LinuxFdIoGuardEnter(&input, &input_guard)
                                                     : core::LinuxFdIoGuardEnter(&output, &output_guard);
        if (!first_entered)
        {
            core::LinuxFdAcquiredRelease(&output);
            core::LinuxFdAcquiredRelease(&input);
            return kEINTR;
        }
        const bool second_entered = input_guard_first ? core::LinuxFdIoGuardEnter(&output, &output_guard)
                                                      : core::LinuxFdIoGuardEnter(&input, &input_guard);
        if (!second_entered)
        {
            if (input_guard_first)
                core::LinuxFdIoGuardExit(&input_guard);
            else
                core::LinuxFdIoGuardExit(&output_guard);
            core::LinuxFdAcquiredRelease(&output);
            core::LinuxFdAcquiredRelease(&input);
            return kEINTR;
        }
    }

    auto exit_guards = [&]()
    {
        if (same_ofd)
        {
            core::LinuxFdIoGuardExit(&input_guard);
        }
        else if (input_guard_first)
        {
            core::LinuxFdIoGuardExit(&output_guard);
            core::LinuxFdIoGuardExit(&input_guard);
        }
        else
        {
            core::LinuxFdIoGuardExit(&input_guard);
            core::LinuxFdIoGuardExit(&output_guard);
        }
    };

    core::LinuxFdIoGuard* const in_guard = &input_guard;
    core::LinuxFdIoGuard* const out_guard = same_ofd ? &input_guard : &output_guard;

    core::Process::LinuxFd input_snapshot{};
    core::Process::LinuxFd output_snapshot{};
    if (!core::LinuxFdRefreshAcquired(p, static_cast<u32>(fd_in), &input, in_guard, &input_snapshot) ||
        !core::LinuxFdRefreshAcquired(p, static_cast<u32>(fd_out), &output, out_guard, &output_snapshot))
    {
        exit_guards();
        core::LinuxFdAcquiredRelease(&output);
        core::LinuxFdAcquiredRelease(&input);
        return kEBADF;
    }

    u64 src_off = static_cast<u64>(explicit_in);
    u64 dst_off = static_cast<u64>(explicit_out);
    if ((user_off_in == 0 && !core::LinuxFdIoGuardGetOffset(in_guard, &src_off)) ||
        (user_off_out == 0 && !core::LinuxFdIoGuardGetOffset(out_guard, &dst_off)))
    {
        exit_guards();
        core::LinuxFdAcquiredRelease(&output);
        core::LinuxFdAcquiredRelease(&input);
        return kEIO;
    }

    // Set once bytes landed in the destination; the kModify publish runs after
    // the guards are released (sinks take their own locks).
    bool destination_modified = false;
    const i64 operation_result = [&]() -> i64
    {
        if ((output_snapshot.flags & core::Process::kLinuxFdFlagCanary) != 0)
        {
            ::duetos::security::CanaryTrip(output_snapshot.path, "copy_file_range-existing");
            return kEACCES;
        }
        if (::duetos::security::CanaryCheck(output_snapshot.path, "copy_file_range"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(output_snapshot.path, "copy_file_range"))
            return kEACCES;
        constexpr u64 kStageCap = 4096;
        auto* stage = static_cast<u8*>(mm::KMalloc(kStageCap));
        if (stage == nullptr)
            return kENOMEM;
        const auto* vol = fs::fat32::Fat32Volume(0);
        if (vol == nullptr)
        {
            mm::KFree(stage);
            return kEIO;
        }
        fs::fat32::DirEntry src_e;
        if (!fs::fat32::Fat32LookupPath(vol, input_snapshot.path, &src_e) ||
            (input_snapshot.vfs_object != 0 &&
             (src_e.slot_pos != input_snapshot.vfs_object || src_e.slot_gen != input_snapshot.vfs_generation)))
        {
            // Missing, or the path names another file than the input fd's
            // (slot freed / reused): never read it.
            mm::KFree(stage);
            return kEIO;
        }
        if (output_snapshot.vfs_object != 0)
        {
            fs::fat32::DirEntry dst_e;
            if (!fs::fat32::Fat32LookupPath(vol, output_snapshot.path, &dst_e) ||
                dst_e.slot_pos != output_snapshot.vfs_object || dst_e.slot_gen != output_snapshot.vfs_generation)
            {
                mm::KFree(stage);
                return kEIO; // the output path names another file now
            }
        }
        const u64 src_size = src_e.size_bytes;
        u8 output_flags = output_snapshot.flags;
        u32 output_first_cluster = output_snapshot.first_cluster;
        u32 output_size = output_snapshot.size;
        bool output_metadata_dirty = false;
        bool output_cluster_dirty = false;
        bool output_identity_dirty = false;
        u64 output_object = output_snapshot.vfs_object;
        u64 output_generation = output_snapshot.vfs_generation;
        if (src_off > src_size)
        {
            mm::KFree(stage);
            return 0;
        }

        auto paths_equal = [](const char* a, const char* b) -> bool
        {
            for (u64 i = 0; i < sizeof(input_snapshot.path); ++i)
            {
                if (a[i] != b[i])
                    return false;
                if (a[i] == '\0')
                    return true;
            }
            return true;
        };
        const bool same_file = same_ofd || paths_equal(input_snapshot.path, output_snapshot.path);
        const u64 src_base = src_off;
        const u64 dst_base = dst_off;
        const u64 avail_total = src_size - src_base;
        const u64 to_copy = (len < avail_total) ? len : avail_total;
        // When copying within the same backing file and destination overlaps
        // ahead of source (`dst_base > src_base && dst_base < src_base + to_copy`),
        // copy chunks tail-to-head (memmove direction) so earlier writes never
        // clobber unread source bytes.
        const bool copy_backward = same_file && (dst_base > src_base) && ((dst_base - src_base) < to_copy);

        u64 total = 0;
        i64 transfer_error = 0;
        if (copy_backward)
        {
            u64 remaining = to_copy;
            while (remaining > 0)
            {
                const u64 want = (remaining < kStageCap) ? remaining : kStageCap;
                const u64 chunk_src = src_base + (remaining - want);
                const u64 chunk_dst = dst_base + (remaining - want);
                if (chunk_dst > 0xFFFFFFFFull || want > 0xFFFFFFFFull - chunk_dst)
                {
                    transfer_error = kEFBIG;
                    break;
                }
                const i64 rd = fs::fat32::Fat32ReadAt(vol, &src_e, chunk_src, stage, want);
                if (rd < 0 || static_cast<u64>(rd) < want)
                {
                    transfer_error = kEIO;
                    break;
                }
                const i64 wr = fs::fat32::Fat32WriteAtPath(vol, output_snapshot.path, chunk_dst, stage, want);
                if (wr < 0 || static_cast<u64>(wr) < want)
                {
                    transfer_error = kEIO;
                    break;
                }
                const u32 end = static_cast<u32>(chunk_dst + static_cast<u64>(wr));
                if (end > output_size)
                    output_size = end;
                output_metadata_dirty = true;
                total += static_cast<u64>(wr);
                remaining -= want;
            }
        }
        else
        {
            while (total < to_copy)
            {
                const u64 cur_src = src_base + total;
                const u64 cur_dst = dst_base + total;
                u64 want = to_copy - total;
                if (want > kStageCap)
                    want = kStageCap;
                // Stream directly from cur_src via Fat32ReadAt so copies past
                // kStageCap work in bounded 4 KiB chunks.
                const i64 rd = fs::fat32::Fat32ReadAt(vol, &src_e, cur_src, stage, want);
                if (rd < 0)
                {
                    transfer_error = kEIO;
                    break;
                }
                if (rd == 0)
                    break;
                const u64 to_write = (static_cast<u64>(rd) < want) ? static_cast<u64>(rd) : want;
                if (cur_dst > 0xFFFFFFFFull || to_write > 0xFFFFFFFFull - cur_dst)
                {
                    transfer_error = kEFBIG;
                    break;
                }
                // Write at the destination OFD's exact serialized offset.
                i64 wr = -1;
                if ((output_flags & core::Process::kLinuxFdFlagPendingCreate) != 0)
                {
                    if (cur_dst != 0)
                    {
                        transfer_error = kEINVAL;
                        break;
                    }
                    wr = fs::fat32::Fat32CreateAtPath(vol, output_snapshot.path, stage, to_write);
                    if (wr >= 0)
                    {
                        output_flags = static_cast<u8>(output_flags & ~core::Process::kLinuxFdFlagPendingCreate);
                        fs::fat32::DirEntry de;
                        if (fs::fat32::Fat32LookupPath(vol, output_snapshot.path, &de))
                        {
                            output_first_cluster = de.first_cluster;
                            output_size = de.size_bytes;
                            output_cluster_dirty = true;
                            // The output file exists now: adopt its slot identity.
                            output_object = de.slot_pos;
                            output_generation = de.slot_gen;
                            output_identity_dirty = true;
                        }
                        output_metadata_dirty = true;
                    }
                }
                else
                {
                    wr = fs::fat32::Fat32WriteAtPath(vol, output_snapshot.path, cur_dst, stage, to_write);
                    if (wr >= 0)
                    {
                        const u32 end = static_cast<u32>(cur_dst + static_cast<u64>(wr));
                        if (end > output_size)
                            output_size = end;
                        output_metadata_dirty = true;
                    }
                }
                if (wr < 0)
                {
                    transfer_error = kEIO;
                    break;
                }
                total += static_cast<u64>(wr);
                if (static_cast<u64>(wr) < to_write)
                    break;
            }
        }
        src_off = src_base + total;
        dst_off = dst_base + total;
        mm::KFree(stage);
        ::duetos::core::RecordFsWrite(p, total);
        destination_modified = total > 0;
        if (same_ofd)
        {
            // When both arguments share one OFD, advance the shared OFD offset
            // once for whichever side(s) used implicit offsets.
            if (user_off_in == 0 && !core::LinuxFdIoGuardSetOffset(in_guard, src_off))
                return total > 0 ? static_cast<i64>(total) : kEIO;
            if (user_off_out == 0 && user_off_in != 0 && !core::LinuxFdIoGuardSetOffset(out_guard, dst_off))
                return total > 0 ? static_cast<i64>(total) : kEIO;
        }
        else
        {
            if (user_off_in == 0 && !core::LinuxFdIoGuardSetOffset(in_guard, src_off))
                return total > 0 ? static_cast<i64>(total) : kEIO;
            if (user_off_out == 0 && !core::LinuxFdIoGuardSetOffset(out_guard, dst_off))
                return total > 0 ? static_cast<i64>(total) : kEIO;
        }

        if (output_metadata_dirty)
        {
            core::LinuxFdRegularMetadataCommit commit{};
            commit.flags_mask = core::Process::kLinuxFdFlagPendingCreate;
            commit.flags_value = static_cast<u8>(output_flags & core::Process::kLinuxFdFlagPendingCreate);
            commit.update_first_cluster = output_cluster_dirty;
            commit.update_size = true;
            commit.first_cluster = output_first_cluster;
            commit.size = output_size;
            commit.update_identity = output_identity_dirty;
            commit.vfs_object = output_object;
            commit.vfs_generation = output_generation;
            if (!core::LinuxFdCommitRegularMetadataAcquired(p, static_cast<u32>(fd_out), &output, out_guard, &commit))
            {
                return total > 0 ? static_cast<i64>(total) : kEBADF;
            }
        }

        // Write updated explicit offsets back to caller pointers. Explicit offset
        // arguments never perturb the shared open-file-description position.
        if (user_off_in != 0)
        {
            const i64 final_in = static_cast<i64>(src_off);
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_off_in), &final_in, sizeof(final_in)))
            {
                // Linux copy_file_range contract: when off_in is non-NULL
                // the kernel updates *off_in. A faulting writeback is
                // -EFAULT — silently swallowing it would leave the caller
                // reading their pre-call value while believing the syscall
                // succeeded. Bytes already moved stay moved (no rollback).
                return kEFAULT;
            }
        }
        if (user_off_out != 0)
        {
            const i64 final_out = static_cast<i64>(dst_off);
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_off_out), &final_out, sizeof(final_out)))
                return kEFAULT;
        }
        return total > 0 || transfer_error == 0 ? static_cast<i64>(total) : transfer_error;
    }();

    exit_guards();
    core::LinuxFdAcquiredRelease(&output);
    core::LinuxFdAcquiredRelease(&input);
    if (destination_modified)
        PublishLinuxFdModify(p, output_snapshot);
    return operation_result;
}

// =========================================================
// close_range — close a contiguous fd range
// =========================================================

i64 DoCloseRange(u64 first, u64 last, u64 flags)
{
    (void)flags; // CLOSE_RANGE_UNSHARE / CLOEXEC ignored in v0
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    if (last < first)
        return kEINVAL;
    if (last >= 16)
        last = 15;
    for (u32 fd = static_cast<u32>(first); fd <= static_cast<u32>(last); ++fd)
    {
        if (fd < 3)
            continue; // never close stdin/out/err
        core::LinuxFdDetached detached{};
        if (core::LinuxFdUnbind(p, fd, &detached))
            core::LinuxFdDetachedRelease(&detached);
    }
    return 0;
}

// =========================================================
// statfs / fstatfs — filesystem info
// =========================================================

namespace
{

// struct statfs — 120 bytes on x86_64 (f_fsid is __kernel_fsid_t = int[2] = 8 bytes).
struct __attribute__((packed)) Statfs
{
    u64 f_type;
    u64 f_bsize;
    u64 f_blocks;
    u64 f_bfree;
    u64 f_bavail;
    u64 f_files;
    u64 f_ffree;
    u32 f_fsid[2];
    u64 f_namelen;
    u64 f_frsize;
    u64 f_flags;
    u64 _spare[4];
};
static_assert(sizeof(Statfs) == 120, "Linux x86_64 struct statfs is 120 bytes");

void FillStatfs(Statfs& s)
{
    for (u64 i = 0; i < sizeof(s); ++i)
        reinterpret_cast<u8*>(&s)[i] = 0;
    s.f_type = 0x4d44; // MSDOS_SUPER_MAGIC (FAT)
    s.f_bsize = 4096;
    s.f_blocks = 65536; // 256 MiB approximation
    s.f_bfree = 32768;
    s.f_bavail = 32768;
    s.f_files = 16384;
    s.f_ffree = 16000;
    s.f_namelen = 255;
    s.f_frsize = 4096;
}

} // namespace

i64 DoStatfs(u64 user_path, u64 user_buf)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    if (user_path == 0 || user_buf == 0)
        return kEFAULT;

    char canon[256];
    const i64 path_rc = CopyAndCanonicalizeLinuxPath(p, user_path, canon, true);
    if (path_rc < 0)
        return path_rc;

    const bool is_dev = (canon[0] == '/' && canon[1] == 'd' && canon[2] == 'e' && canon[3] == 'v' &&
                         (canon[4] == '\0' || canon[4] == '/'));
    const bool is_proc = (canon[0] == '/' && canon[1] == 'p' && canon[2] == 'r' && canon[3] == 'o' && canon[4] == 'c' &&
                          (canon[5] == '\0' || canon[5] == '/'));
    const bool is_tmp_or_run = (canon[0] == '/' && canon[1] == 't' && canon[2] == 'm' && canon[3] == 'p' &&
                                (canon[4] == '\0' || canon[4] == '/')) ||
                               (canon[0] == '/' && canon[1] == 'r' && canon[2] == 'u' && canon[3] == 'n' &&
                                (canon[4] == '\0' || canon[4] == '/'));

    if (!is_dev && !is_proc)
    {
        if (!core::ProcessHasCap(p, core::kCapFsRead))
        {
            core::RecordSandboxDenial(core::kCapFsRead);
            return kEACCES;
        }
    }

    u8 sbuf[144];
    const i64 stat_rc = LinuxStatCanonicalPath(p, canon, true, sbuf);
    if (stat_rc < 0)
        return stat_rc;

    Statfs out;
    FillStatfs(out);
    if (is_proc)
        out.f_type = 0x9fa0; // PROC_SUPER_MAGIC
    else if (is_dev || is_tmp_or_run)
        out.f_type = 0x01021994; // TMPFS_MAGIC
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), &out, sizeof(out)))
        return kEFAULT;
    return 0;
}

i64 DoFstatfs(u64 fd, u64 user_buf)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Spectre v1 nospec — mask before the retained fd-table lookup.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    Statfs out;
    FillStatfs(out);
    const bool copied = mm::CopyToUser(reinterpret_cast<void*>(user_buf), &out, sizeof(out));
    core::LinuxFdAcquiredRelease(&acquired);
    if (!copied)
        return kEFAULT;
    return 0;
}

// =========================================================
// NUMA family — single-node OS, accept-as-no-op
// =========================================================

i64 DoSetMempolicy(u64 mode, u64 user_nodemask, u64 maxnode)
{
    (void)mode;
    (void)user_nodemask;
    (void)maxnode;
    return 0;
}

i64 DoGetMempolicy(u64 user_mode, u64 user_nodemask, u64 maxnode, u64 addr, u64 flags)
{
    (void)maxnode;
    (void)addr;
    (void)flags;
    if (user_mode != 0)
    {
        const u32 mode = 0; // MPOL_DEFAULT
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_mode), &mode, sizeof(mode)))
            return kEFAULT;
    }
    if (user_nodemask != 0)
    {
        const u64 nodemask = 1; // node 0
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_nodemask), &nodemask, sizeof(nodemask)))
            return kEFAULT;
    }
    return 0;
}

i64 DoMbind(u64 addr, u64 len, u64 mode, u64 user_nodemask, u64 maxnode, u64 flags)
{
    (void)addr;
    (void)len;
    (void)mode;
    (void)user_nodemask;
    (void)maxnode;
    (void)flags;
    return 0;
}

i64 DoMigratePages(u64 pid, u64 maxnode, u64 user_old, u64 user_new)
{
    (void)pid;
    (void)maxnode;
    (void)user_old;
    (void)user_new;
    return 0;
}

i64 DoMovePages(u64 pid, u64 nr_pages, u64 user_pages, u64 user_nodes, u64 user_status, u64 flags)
{
    (void)pid;
    (void)nr_pages;
    (void)user_pages;
    (void)user_nodes;
    (void)user_status;
    (void)flags;
    return 0;
}

// =========================================================
// mseal / process_madvise / process_mrelease
// =========================================================

bool LinuxIsRangeSealed(u64 pid, u64 addr, u64 len)
{
    if (pid == 0 || len == 0)
        return false;
    sync::SpinLockGuard guard(g_mseal_lock);
    return LinuxMsealRangeOverlaps(&g_mseal_table, pid, addr, len);
}

void LinuxMsealReleaseProcess(u64 pid)
{
    if (pid == 0)
        return;
    sync::SpinLockGuard guard(g_mseal_lock);
    LinuxMsealClearProcess(&g_mseal_table, pid);
}

bool LinuxMsealInheritForFork(u64 parent_pid, u64 child_pid)
{
    if (parent_pid == 0 || child_pid == 0)
        return false;
    sync::SpinLockGuard guard(g_mseal_lock);
    return LinuxMsealCopyProcess(&g_mseal_table, parent_pid, child_pid) == 0;
}

i64 DoMseal(u64 start, u64 len, u64 flags)
{
    u64 aligned_len = 0;
    const i64 val_rc = LinuxMsealValidateRange(start, len, flags, &aligned_len);
    if (val_rc < 0)
        return val_rc;
    if (aligned_len == 0)
        return 0;

    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;

    // Record the seal inside the process VM transaction
    // (ScopedProcessRuntimeAccess holds vm_transaction_lock) so it serializes
    // with munmap / mprotect / mremap / madvise / MAP_FIXED / shmdt, which all
    // check seals under the same lock. Lock order: vm_transaction_lock ->
    // g_mseal_lock.
    core::ScopedProcessRuntimeAccess runtime_access(p);
    if (!runtime_access)
        return kESRCH;
    // Linux: every page of the range must be mapped, else ENOMEM. A mapping
    // here is a present user PTE (PROT_NONE pages are present too, the same
    // rule mprotect uses). Bounded at 1 GiB of probing.
    constexpr u64 kMaxMsealProbePages = 262144ULL;
    const i64 mapped_rc =
        LinuxMsealCheckRangeMapped(start, aligned_len, kMaxMsealProbePages, [p](u64 va)
                                   { return (mm::AddressSpaceProbePteRaw(p->as, va) & mm::kPagePresent) != 0; });
    if (mapped_rc < 0)
        return mapped_rc;
    sync::SpinLockGuard guard(g_mseal_lock);
    return LinuxMsealRecordRange(&g_mseal_table, p->pid, start, aligned_len);
}

i64 DoProcessMadvise(u64 pidfd, u64 user_iovec, u64 vlen, u64 advice, u64 flags)
{
    (void)pidfd;
    (void)user_iovec;
    (void)vlen;
    (void)advice;
    (void)flags;
    // v0 ignores all madvise hints anyway; cross-process advice
    // collapses to the same no-op.
    return 0;
}

i64 DoProcessMrelease(u64 pidfd, u64 flags)
{
    (void)pidfd;
    (void)flags;
    // process_mrelease releases reclaimable memory of a dying
    // process. v0 reaper does this on SchedExit; this syscall is
    // a no-op success return.
    return 0;
}

// =========================================================
// Honest -ENOSYS / -EINVAL — no engine
// =========================================================

i64 DoUserfaultfd(u64 flags)
{
    (void)flags;
    return kENOSYS;
}

namespace
{

i64 UringOpRead(void*, i32 fd, u64 addr, u32 len, u64 off)
{
    if (fd < 0)
        return kEBADF;
    if (off == ~u64{0})
        return DoRead(static_cast<u64>(fd), addr, len);
    if (static_cast<i64>(off) < 0)
        return kEINVAL;
    return DoPread64(static_cast<u64>(fd), addr, len, static_cast<i64>(off));
}

i64 UringOpWrite(void*, i32 fd, u64 addr, u32 len, u64 off)
{
    if (fd < 0)
        return kEBADF;
    if (off == ~u64{0})
        return DoWrite(static_cast<u64>(fd), addr, len);
    if (static_cast<i64>(off) < 0)
        return kEINVAL;
    return DoPwrite64(static_cast<u64>(fd), addr, len, static_cast<i64>(off));
}

i64 UringOpReadv(void*, i32 fd, u64 addr, u32 len, u64 off)
{
    if (fd < 0)
        return kEBADF;
    if (off == ~u64{0})
        return DoReadv(static_cast<u64>(fd), addr, len);
    if (static_cast<i64>(off) < 0)
        return kEINVAL;
    return DoPreadv(static_cast<u64>(fd), addr, len, static_cast<i64>(off));
}

i64 UringOpWritev(void*, i32 fd, u64 addr, u32 len, u64 off)
{
    if (fd < 0)
        return kEBADF;
    if (off == ~u64{0})
        return DoWritev(static_cast<u64>(fd), addr, len);
    if (static_cast<i64>(off) < 0)
        return kEINVAL;
    return DoPwritev(static_cast<u64>(fd), addr, len, static_cast<i64>(off));
}

i64 UringOpFsync(void*, i32 fd, u32 fsync_flags)
{
    if (fd < 0)
        return kEBADF;
    return (fsync_flags & fs::kIoUringFsyncDatasync) != 0 ? DoFdatasync(static_cast<u64>(fd))
                                                          : DoFsync(static_cast<u64>(fd));
}

i64 UringOpOpenat(void*, i32 dirfd, u64 path_addr, u32 open_flags, u32 mode)
{
    return DoOpenat(static_cast<i64>(dirfd), path_addr, open_flags, mode);
}

i64 UringOpCloseFd(void*, i32 fd)
{
    if (fd < 0)
        return kEBADF;
    return DoClose(static_cast<u64>(fd));
}

i64 UringOpStatx(void*, i32 dirfd, u64 path_addr, u32 flags, u32 mask, u64 buf_addr)
{
    return DoStatx(static_cast<u64>(static_cast<i64>(dirfd)), path_addr, flags, mask, buf_addr);
}

i64 UringOpPollProbe(void* ctx, i32 fd, u32 interest_mask)
{
    auto* p = static_cast<core::Process*>(ctx);
    if (p == nullptr || fd < 0 || fd >= 16)
        return kEBADF;
    const u32 masked = static_cast<u32>(util::MaskedIndex(static_cast<u64>(fd), 16));
    core::LinuxFdAcquired target{};
    if (!core::LinuxFdAcquire(p, masked, 0, &target))
        return kEBADF;
    constexpr u32 kPollErr = 0x008u;
    constexpr u32 kPollHup = 0x010u;
    const u32 want = (interest_mask & 0x005u) | kPollErr | kPollHup;
    const u32 got = LinuxFdEpollReady(target, want, p);
    core::LinuxFdAcquiredRelease(&target);
    return static_cast<i64>(got);
}

bool UringOpCopyTimespec(void*, u64 addr, fs::IoUringTimespec* out)
{
    if (addr == 0 || out == nullptr)
        return false;
    return mm::CopyFromUser(out, reinterpret_cast<const void*>(addr), sizeof(*out));
}

bool UringCopyFromUser(void*, void* dst, u64 user_src, u64 len)
{
    return mm::CopyFromUser(dst, reinterpret_cast<const void*>(user_src), len);
}

u64 UringOpNowTicks(void*)
{
    return sched::SchedNowTicks();
}

// Identity token of the descriptor currently at `fd` (0 = not open); fixed
// files compare it with the token captured at IORING_REGISTER_FILES.
u64 UringOpFdIdentity(void* ctx, i32 fd)
{
    auto* p = static_cast<core::Process*>(ctx);
    if (p == nullptr || fd < 0 || fd >= 16)
        return 0;
    const u32 masked = static_cast<u32>(util::MaskedIndex(static_cast<u64>(fd), 16));
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, masked, 0, &acquired))
        return 0;
    const u64 token = fs::IoUringFdIdentityToken(acquired.snapshot.generation, acquired.snapshot.state);
    core::LinuxFdAcquiredRelease(&acquired);
    return token;
}

bool UringOpInterrupted(void* ctx)
{
    return LinuxWaitInterrupted(static_cast<core::Process*>(ctx));
}

} // namespace

i64 DoIoUringSetup(u64 entries, u64 user_params)
{
    if (user_params == 0)
        return kEFAULT;
    if (entries == 0 || entries > 0xFFFFFFFFULL)
        return kEINVAL;

    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;

    fs::IoUringParams params{};
    if (!mm::CopyFromUser(&params, reinterpret_cast<const void*>(user_params), sizeof(params)))
        return kEFAULT;

    u32 slot_idx = fs::kIoUringPoolCap;
    const i64 rc = fs::IoUringCreateRing(p, static_cast<u32>(entries), &params, &slot_idx);
    if (rc < 0)
        return rc;

    auto kfile_result = ipc::KFileCreate(ipc::KFileKind::None, slot_idx, &fs::IoUringCloseFd, nullptr, 0);
    if (!kfile_result.has_value())
    {
        fs::IoUringCloseFd(slot_idx);
        return kENOMEM;
    }

    core::Process::LinuxFd payload{};
    payload.state = fs::kLinuxFdStateIoUring;
    payload.first_cluster = slot_idx;
    core::LinuxFdPrepared prepared{};
    if (!core::LinuxFdPrepare(&prepared, payload, &kfile_result.value()->base, 0))
    {
        ipc::KObjectRelease(&kfile_result.value()->base);
        return kENFILE;
    }

    const i32 fd = core::LinuxFdBindLowest(p, 3, &prepared, /*cloexec=*/true);
    if (fd < 0)
    {
        core::LinuxFdPreparedRelease(&prepared);
        return kEMFILE;
    }

    if (!mm::CopyToUser(reinterpret_cast<void*>(user_params), &params, sizeof(params)))
    {
        core::LinuxFdDetached detached{};
        if (core::LinuxFdUnbind(p, static_cast<u32>(fd), &detached))
            core::LinuxFdDetachedRelease(&detached);
        return kEFAULT;
    }
    return static_cast<i64>(fd);
}

i64 DoIoUringEnter(u64 fd, u64 to_submit, u64 min_complete, u64 flags, u64 user_sig, u64 sigsz)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    if (to_submit > 0xFFFFFFFFULL || min_complete > 0xFFFFFFFFULL || flags > 0xFFFFFFFFULL)
        return kEINVAL;

    // IORING_ENTER_EXT_ARG / sigset decoding (pure; tests/host covers it).
    IoUringEnterArgs args{};
    const i64 arg_rc = IoUringDecodeEnterArgs(flags, min_complete, user_sig, sigsz, &UringCopyFromUser, nullptr, &args);
    if (arg_rc != 0)
        return arg_rc;

    const u32 masked_fd = static_cast<u32>(util::MaskedIndex(fd, 16));
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, masked_fd, fs::kLinuxFdStateIoUring, &acquired))
        return kEBADF;

    // The caller's sigmask applies for the duration of the call: a handler
    // frame delivered meanwhile records the original mask (sigreturn restores
    // it), otherwise the syscall-exit path puts it back.
    // GAP: the process-wide mask has one saved-original slot, so a concurrent
    // rt_sigsuspend / masked wait in a sibling thread makes this call report
    // -EINTR before it submits anything (the libc retry loop runs again) —
    // revisit when the Linux layer keeps a per-thread saved sigmask.
    if (args.have_mask && !LinuxSigsuspendBegin(p, sched::CurrentTaskId(), args.wait_mask))
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEINTR;
    }

    const u32 slot_idx = acquired.snapshot.first_cluster;

    fs::IoUringBackendOps ops{};
    ops.ctx = p;
    ops.read = &UringOpRead;
    ops.write = &UringOpWrite;
    ops.readv = &UringOpReadv;
    ops.writev = &UringOpWritev;
    ops.fsync = &UringOpFsync;
    ops.openat = &UringOpOpenat;
    ops.close_fd = &UringOpCloseFd;
    ops.statx = &UringOpStatx;
    ops.poll_probe = &UringOpPollProbe;
    ops.copy_timespec = &UringOpCopyTimespec;
    ops.now_ticks = &UringOpNowTicks;
    ops.fd_identity = &UringOpFdIdentity;
    ops.interrupted = &UringOpInterrupted;

    const i64 rc = fs::IoUringEnterRing(p, slot_idx, static_cast<u32>(to_submit), static_cast<u32>(min_complete),
                                        static_cast<u32>(flags), args.have_ts ? &args.wait_ts : nullptr, ops);
    core::LinuxFdAcquiredRelease(&acquired);
    return rc;
}

i64 DoIoUringRegister(u64 fd, u64 op, u64 user_arg, u64 nr_args)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    if (op > 0xFFFFFFFFULL || nr_args > 0xFFFFFFFFULL)
        return kEINVAL;

    const u32 masked_fd = static_cast<u32>(util::MaskedIndex(fd, 16));
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, masked_fd, fs::kLinuxFdStateIoUring, &acquired))
        return kEBADF;

    const u32 slot_idx = acquired.snapshot.first_cluster;
    const i64 rc = fs::IoUringRegisterRing(p, slot_idx, static_cast<u32>(op), user_arg, static_cast<u32>(nr_args));
    core::LinuxFdAcquiredRelease(&acquired);
    return rc;
}

i64 DoPkeyAlloc(u64 flags, u64 init_val)
{
    (void)flags;
    (void)init_val;
    // No PKU / MPK on v0. -EINVAL is the canonical "no key slots
    // available" return; libraries detect it and fall back.
    return kEINVAL;
}

i64 DoPkeyFree(u64 pkey)
{
    (void)pkey;
    return kEINVAL;
}

i64 DoPkeyMprotect(u64 addr, u64 len, u64 prot, u64 pkey)
{
    (void)pkey;
    core::Process* p = core::CurrentProcess();
    if (p != nullptr && len > 0 && LinuxIsRangeSealed(p->pid, addr, len))
        return kEPERM;
    // Forward to the regular mprotect path.
    return DoMprotect(addr, len, prot);
}

// name_to_handle_at(dirfd, path, handle, mount_id, flags) — encode
// a path into a struct file_handle the caller can later pass to
// open_by_handle_at. v0 file_handle layout:
//   u32 handle_bytes  (caller-provided cap; we write 8)
//   u32 handle_type   (1 = generic FAT32 cluster ref)
//   u8  f_handle[handle_bytes]:
//     u32 first_cluster (FAT32 entry's first cluster — stable per-file)
//     u32 size_low      (low 32 bits of file size — disambiguates
//                        cluster reuse if a file is unlinked + re-
//                        created at the same cluster, which v0
//                        currently can't avoid because we have no
//                        per-file inode generation)
i64 DoNameToHandleAt(u64 dirfd, u64 user_path, u64 user_handle, u64 user_mount_id, u64 flags)
{
    (void)flags;
    if (static_cast<i64>(dirfd) != kAtFdCwd)
        return kEBADF;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    if (!core::ProcessHasCap(p, core::kCapFsRead))
    {
        core::RecordSandboxDenial(core::kCapFsRead);
        return kEACCES;
    }
    if (!fs::VfsMountVisibleFromRoot(p->root, "/disk/0"))
        return kENOENT;
    char path[64];
    const auto copy = mm::CopyUserCString(path, sizeof(path), reinterpret_cast<const void*>(user_path));
    if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;
    const auto* v = fs::fat32::Fat32Volume(0);
    if (v == nullptr)
        return kENOENT;
    fs::fat32::DirEntry e;
    const char* leaf = StripFatPrefix(path);
    if (!fs::fat32::Fat32LookupPath(v, leaf, &e))
        return kENOENT;
    // Read the caller's caps field first so we honour their
    // handle_bytes ask.
    u32 caller_bytes = 0;
    if (!mm::CopyFromUser(&caller_bytes, reinterpret_cast<const void*>(user_handle), sizeof(caller_bytes)))
        return kEFAULT;
    if (caller_bytes < 8)
    {
        // Set handle_bytes to 8 + return -EOVERFLOW.
        caller_bytes = 8;
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_handle), &caller_bytes, sizeof(caller_bytes)))
            return kEFAULT;
        return kEOVERFLOW;
    }
    u8 buf[16];
    for (u32 i = 0; i < sizeof(buf); ++i)
        buf[i] = 0;
    const u32 hb = 8;
    const u32 ht = 1;
    for (u32 i = 0; i < 4; ++i)
    {
        buf[i] = static_cast<u8>((hb >> (i * 8)) & 0xFF);
        buf[4 + i] = static_cast<u8>((ht >> (i * 8)) & 0xFF);
        buf[8 + i] = static_cast<u8>((e.first_cluster >> (i * 8)) & 0xFF);
        buf[12 + i] = static_cast<u8>((e.size_bytes >> (i * 8)) & 0xFF);
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_handle), buf, sizeof(buf)))
        return kEFAULT;
    if (user_mount_id != 0)
    {
        const u32 mount_id = 1;
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_mount_id), &mount_id, sizeof(mount_id)))
            return kEFAULT;
    }
    return 0;
}

// open_by_handle_at(mount_fd, handle, flags) — decode a file_handle
// produced by name_to_handle_at and open it. v0 walks the FAT32
// volume's root looking for an entry whose first_cluster + size
// match the handle. (This is O(N) in directory size but bounded by
// the v0 filesystems we care about.) Returns a Linux fd.
i64 DoOpenByHandleAt(u64 mount_fd, u64 user_handle, u64 flags)
{
    (void)mount_fd;
    // Linux requires CAP_DAC_READ_SEARCH for open_by_handle_at(2) because
    // raw cluster handles bypass directory traversal and sandbox roots.
    // Gate on kCapDebug (privileged search/inspection) plus filesystem read
    // (and write if the requested open mode permits mutation).
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    // debug-access: not-required (privileged filesystem handle lookup; no foreign process involved)
    if (!core::ProcessHasCap(p, core::kCapDebug))
    {
        core::RecordSandboxDenial(core::kCapDebug);
        return kEPERM;
    }
    if (!core::ProcessHasCap(p, core::kCapFsRead))
    {
        core::RecordSandboxDenial(core::kCapFsRead);
        return kEACCES;
    }
    constexpr u64 kOAccMode = 0x3;
    constexpr u64 kOWronly = 0x1;
    constexpr u64 kORdwr = 0x2;
    constexpr u64 kOTrunc = 0x200;
    const u64 acc = flags & kOAccMode;
    if ((acc == kOWronly || acc == kORdwr || (flags & kOTrunc) != 0) && !core::ProcessHasCap(p, core::kCapFsWrite))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        return kEACCES;
    }
    if (!fs::VfsMountVisibleFromRoot(p->root, "/disk/0"))
        return kENOENT;
    u8 buf[16];
    if (!mm::CopyFromUser(buf, reinterpret_cast<const void*>(user_handle), sizeof(buf)))
        return kEFAULT;
    u32 hb = 0;
    u32 ht = 0;
    for (u32 i = 0; i < 4; ++i)
    {
        hb |= static_cast<u32>(buf[i]) << (i * 8);
        ht |= static_cast<u32>(buf[4 + i]) << (i * 8);
    }
    if (hb < 8 || ht != 1)
        return kEINVAL;
    u32 want_cluster = 0;
    u32 want_size = 0;
    for (u32 i = 0; i < 4; ++i)
    {
        want_cluster |= static_cast<u32>(buf[8 + i]) << (i * 8);
        want_size |= static_cast<u32>(buf[12 + i]) << (i * 8);
    }
    const auto* v = fs::fat32::Fat32Volume(0);
    if (v == nullptr)
        return kENOENT;
    // Bounded BFS directory walk (root + nested subdirectories up to 16 dirs,
    // depth 4) so handles created by name_to_handle_at for both root-level and
    // nested files resolve with full path reconstruction and canary tagging.
    fs::fat32::DirEntry root;
    if (!fs::fat32::Fat32LookupPath(v, "/", &root))
        return kENOENT;

    struct HandleWalkDir
    {
        u32 cluster;
        u32 depth;
        char prefix[64];
    };
    constexpr u32 kMaxWalkDirs = 16;
    constexpr u32 kMaxWalkDepth = 4;
    HandleWalkDir queue[kMaxWalkDirs]{};
    u32 q_head = 0;
    u32 q_tail = 0;
    queue[q_tail].cluster = root.first_cluster;
    queue[q_tail].depth = 0;
    queue[q_tail].prefix[0] = '\0';
    ++q_tail;

    fs::fat32::DirEntry entries[32];
    while (q_head < q_tail)
    {
        const HandleWalkDir cur = queue[q_head++];
        u32 n = 0;
        if (!fs::fat32::Fat32ListDirByClusterChecked(v, cur.cluster, entries, 32, &n))
            return kEIO;
        for (u32 i = 0; i < n; ++i)
        {
            char full[64];
            u32 pi = 0;
            for (u32 c = 0; cur.prefix[c] != '\0' && pi + 1 < sizeof(full); ++c)
                full[pi++] = cur.prefix[c];
            if (pi + 1 < sizeof(full))
                full[pi++] = '/';
            for (u32 c = 0; entries[i].name[c] != '\0' && pi + 1 < sizeof(full); ++c)
                full[pi++] = entries[i].name[c];
            full[pi] = '\0';

            const bool is_dir = (entries[i].attributes & 0x10) != 0;
            if (is_dir)
            {
                if (cur.depth < kMaxWalkDepth && q_tail < kMaxWalkDirs && entries[i].first_cluster != 0 &&
                    entries[i].first_cluster != cur.cluster)
                {
                    queue[q_tail].cluster = entries[i].first_cluster;
                    queue[q_tail].depth = cur.depth + 1;
                    for (u32 c = 0; c <= pi && c < sizeof(queue[q_tail].prefix); ++c)
                        queue[q_tail].prefix[c] = full[c];
                    ++q_tail;
                }
                continue;
            }

            if (entries[i].first_cluster == want_cluster && entries[i].size_bytes == want_size)
            {
                core::Process::LinuxFd payload{};
                payload.state = 2;
                payload.first_cluster = entries[i].first_cluster;
                payload.size = entries[i].size_bytes;
                // Slot identity of the entry (page cache / fd liveness).
                payload.vfs_object = entries[i].slot_pos;
                payload.vfs_generation = entries[i].slot_gen;

                for (u32 c = 0; c < sizeof(payload.path); ++c)
                    payload.path[c] = (c < pi) ? full[c] : '\0';

                if (::duetos::security::CanaryMatchesPath(full))
                    payload.flags |= core::Process::kLinuxFdFlagCanary;

                core::LinuxFdPrepared prepared{};
                if (!core::LinuxFdPrepare(&prepared, payload, nullptr, static_cast<u32>(flags)))
                    return kENFILE;
                constexpr u64 kOCloexec = 0x80000;
                const i32 fd = core::LinuxFdBindLowest(p, 3, &prepared, (flags & kOCloexec) != 0);
                if (fd < 0)
                {
                    core::LinuxFdPreparedRelease(&prepared);
                    return kEMFILE;
                }
                return static_cast<i64>(fd);
            }
        }
    }
    return kESTALE; // -ESTALE: handle decoded but the entry is gone
}

// Modern mount API — privileged ops on a static mount topology.
// Real Linux gates these on CAP_SYS_ADMIN; v0 returns -EPERM
// uniformly so callers exercise their CAP_SYS_ADMIN fallback rather
// than thinking the syscall is missing.
i64 DoFsopen(u64 user_fsname, u64 flags)
{
    (void)user_fsname;
    (void)flags;
    return kEPERM;
}

i64 DoFsconfig(u64 fd, u64 cmd, u64 user_key, u64 user_value, u64 aux)
{
    (void)fd;
    (void)cmd;
    (void)user_key;
    (void)user_value;
    (void)aux;
    return kEPERM;
}

i64 DoFsmount(u64 fs_fd, u64 flags, u64 attr_flags)
{
    (void)fs_fd;
    (void)flags;
    (void)attr_flags;
    return kEPERM;
}

i64 DoFspick(u64 dirfd, u64 user_path, u64 flags)
{
    (void)dirfd;
    (void)user_path;
    (void)flags;
    return kEPERM;
}

i64 DoOpenTree(u64 dirfd, u64 user_path, u64 flags)
{
    (void)dirfd;
    (void)user_path;
    (void)flags;
    return kEPERM;
}

i64 DoMoveMount(u64 from_dfd, u64 user_from, u64 to_dfd, u64 user_to, u64 flags)
{
    (void)from_dfd;
    (void)user_from;
    (void)to_dfd;
    (void)user_to;
    (void)flags;
    return kEPERM;
}

i64 DoMountSetattr(u64 dirfd, u64 user_path, u64 flags, u64 user_uattr, u64 size)
{
    (void)dirfd;
    (void)user_path;
    (void)flags;
    (void)user_uattr;
    (void)size;
    return kEPERM;
}

// Landlock — sandboxing facade. Real engine deferred; honest -ENOSYS
// triggers callers to fall back. (Earlier slices considered making
// this a noop but landlock_restrict_self with no engine could give
// a malicious caller a false sense of containment — explicit ENOSYS
// is safer.)
i64 DoLandlockCreateRuleset(u64 user_attr, u64 size, u64 flags)
{
    (void)user_attr;
    (void)size;
    (void)flags;
    return kENOSYS;
}

i64 DoLandlockAddRule(u64 ruleset_fd, u64 rule_type, u64 user_rule_attr, u64 flags)
{
    (void)ruleset_fd;
    (void)rule_type;
    (void)user_rule_attr;
    (void)flags;
    return kENOSYS;
}

i64 DoLandlockRestrictSelf(u64 ruleset_fd, u64 flags)
{
    (void)ruleset_fd;
    (void)flags;
    return kENOSYS;
}

} // namespace duetos::subsystems::linux::internal
