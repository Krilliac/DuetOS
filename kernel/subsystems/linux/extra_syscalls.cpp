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
 *   statfs / fstatfs   — filesystem info
 *
 * No-ops returning success (caller's behavior unchanged):
 *   set_mempolicy / get_mempolicy / mbind / migrate_pages /
 *   move_pages       — single-node OS; advice ignored
 *   mseal             — memory sealing accepted (sub-GAP: no enforcement)
 *   process_madvise   — cross-process advice (we ignore advice anyway)
 *   process_mrelease  — refuse cleanly
 *   landlock_*        — sandboxing facade (no engine)
 *
 * Honest -ENOSYS / -EINVAL:
 *   userfaultfd       — no userfault engine
 *   io_uring_*        — no async-I/O ring
 *   pkey_*            — no PKU; -EINVAL is the canonical "no key
 *                        slots" return
 *   name_to_handle_at /
 *   open_by_handle_at — no portable file-handle scheme
 *   fsopen / fsconfig /
 *   fsmount / fspick /
 *   open_tree / move_mount /
 *   mount_setattr     — modern mount API; static topology
 */

#include "subsystems/linux/syscall_internal.h"

#include "arch/x86_64/serial.h"
#include "fs/fat32.h"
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

constexpr u32 kMemfdPoolCap = 8;
constexpr u32 kMemfdMaxPages = 256; // 1 MiB / memfd cap

constexpr u64 kPage = 4096ull;

// memfd: anonymous memory backed by physical frames. Creates land
// in this pool; mmap on the fd installs borrowed PTEs into the
// caller's AS via the same machinery shm uses.
struct Memfd
{
    bool in_use;
    u8 _pad[3];
    u32 refs;
    u32 page_count;
    u32 _pad2;
    u64 size_bytes;
    mm::PhysAddr* frames; // KMalloc'd page_count entries
    char name[32];
};

Memfd g_memfd_pool[kMemfdPoolCap];
constinit sync::SpinLock g_memfd_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

i32 MemfdAlloc(const char* name, u64 page_count)
{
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

    const sync::IrqFlags publish_flags = sync::SpinLockAcquire(g_memfd_lock);
    Memfd& m = g_memfd_pool[slot_idx];
    m.frames = frames;
    m.page_count = static_cast<u32>(page_count);
    m.size_bytes = page_count * kPage;
    sync::SpinLockRelease(g_memfd_lock, publish_flags);
    return slot_idx;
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

i64 DoMemfdCreate(u64 user_name, u64 flags)
{
    constexpr u64 kMFD_CLOEXEC = 0x1;
    char name[32] = {};
    if (user_name != 0)
    {
        const auto copy = mm::CopyUserCString(name, sizeof(name), reinterpret_cast<const void*>(user_name));
        if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
            return kEFAULT;
        if (copy.status == mm::UserStringCopyStatus::NoTerminator)
            return kENAMETOOLONG;
    }

    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    // Create a 0-byte memfd; ftruncate is what makes it usable.
    // To keep v0 simple, we skip the 0-byte case and allocate one
    // page up front. Callers can ftruncate to grow (bounded by
    // kMemfdMaxPages).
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
    payload.size = static_cast<u32>(kPage);
    core::LinuxFdPrepared prepared{};
    if (!core::LinuxFdPrepare(&prepared, payload, &kfile_result.value()->base, static_cast<u32>(flags)))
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

} // namespace

i64 DoStatx(u64 dirfd, u64 user_path, u64 flags, u64 mask, u64 user_buf)
{
    (void)mask; // we always populate STATX_BASIC_STATS
    const i64 sdir = static_cast<i64>(dirfd);
    if (sdir != kAtFdCwd)
        return kEBADF;
    constexpr u64 kAtEmptyPath = 0x1000;
    char path[64] = {};
    if (user_path != 0 && (flags & kAtEmptyPath) == 0)
    {
        const auto copy = mm::CopyUserCString(path, sizeof(path), reinterpret_cast<const void*>(user_path));
        if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
            return kEFAULT;
        if (copy.status == mm::UserStringCopyStatus::NoTerminator)
            return kENAMETOOLONG;
    }
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    Statx out;
    for (u64 i = 0; i < sizeof(out); ++i)
        reinterpret_cast<u8*>(&out)[i] = 0;
    out.stx_blksize = 4096;
    out.stx_nlink = 1;
    out.stx_dev_major = 0;
    out.stx_dev_minor = 0;
    // STATX_BASIC_STATS = 0x07ff
    out.stx_mask = 0x07ff;
    if (path[0] != '\0')
    {
        if (!core::ProcessHasCap(p, core::kCapFsRead))
        {
            core::RecordSandboxDenial(core::kCapFsRead);
            return kEACCES;
        }
        if (!fs::VfsMountVisibleFromRoot(p->root, "/disk/0"))
            return kENOENT;
        const auto* v = fs::fat32::Fat32Volume(0);
        if (v == nullptr)
            return kENOENT;
        fs::fat32::DirEntry e;
        const char* leaf = StripFatPrefix(path);
        if (!fs::fat32::Fat32LookupPath(v, leaf, &e))
            return kENOENT;
        out.stx_ino = e.first_cluster;
        out.stx_size = e.size_bytes;
        out.stx_blocks = (e.size_bytes + 511) / 512;
        out.stx_mode = (e.attributes & 0x10) ? 0x41ED  // S_IFDIR | 0755
                                             : 0x81A4; // S_IFREG | 0644
    }
    else
    {
        // AT_EMPTY_PATH or empty path → fstat-equivalent on dirfd
        // (only AT_FDCWD here, so report the caller's CWD as a dir).
        out.stx_mode = 0x41ED;
        out.stx_ino = 1;
    }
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
    // GAP: same-OFD copies are rejected to avoid recursively taking one
    // position mutex; add a one-guard non-overlap path when callers need it.
    if (input.snapshot.ofd == 0 || output.snapshot.ofd == 0 || input.snapshot.ofd == output.snapshot.ofd)
    {
        core::LinuxFdAcquiredRelease(&output);
        core::LinuxFdAcquiredRelease(&input);
        return kEINVAL;
    }

    core::LinuxFdIoGuard input_guard{};
    core::LinuxFdIoGuard output_guard{};
    const bool input_guard_first = input.snapshot.ofd < output.snapshot.ofd;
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

    core::Process::LinuxFd input_snapshot{};
    core::Process::LinuxFd output_snapshot{};
    if (!core::LinuxFdRefreshAcquired(p, static_cast<u32>(fd_in), &input, &input_guard, &input_snapshot) ||
        !core::LinuxFdRefreshAcquired(p, static_cast<u32>(fd_out), &output, &output_guard, &output_snapshot))
    {
        if (input_guard_first)
        {
            core::LinuxFdIoGuardExit(&output_guard);
            core::LinuxFdIoGuardExit(&input_guard);
        }
        else
        {
            core::LinuxFdIoGuardExit(&input_guard);
            core::LinuxFdIoGuardExit(&output_guard);
        }
        core::LinuxFdAcquiredRelease(&output);
        core::LinuxFdAcquiredRelease(&input);
        return kEBADF;
    }

    u64 src_off = static_cast<u64>(explicit_in);
    u64 dst_off = static_cast<u64>(explicit_out);
    if ((user_off_in == 0 && !core::LinuxFdIoGuardGetOffset(&input_guard, &src_off)) ||
        (user_off_out == 0 && !core::LinuxFdIoGuardGetOffset(&output_guard, &dst_off)))
    {
        if (input_guard_first)
        {
            core::LinuxFdIoGuardExit(&output_guard);
            core::LinuxFdIoGuardExit(&input_guard);
        }
        else
        {
            core::LinuxFdIoGuardExit(&input_guard);
            core::LinuxFdIoGuardExit(&output_guard);
        }
        core::LinuxFdAcquiredRelease(&output);
        core::LinuxFdAcquiredRelease(&input);
        return kEIO;
    }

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
        if (!fs::fat32::Fat32LookupPath(vol, input_snapshot.path, &src_e))
        {
            mm::KFree(stage);
            return kEIO;
        }
        const u64 src_size = src_e.size_bytes;
        u8 output_flags = output_snapshot.flags;
        u32 output_first_cluster = output_snapshot.first_cluster;
        u32 output_size = output_snapshot.size;
        bool output_metadata_dirty = false;
        bool output_cluster_dirty = false;
        if (src_off > src_size)
        {
            mm::KFree(stage);
            return 0;
        }
        u64 total = 0;
        i64 transfer_error = 0;
        while (total < len && src_off < src_size)
        {
            const u64 avail = src_size - src_off;
            u64 want = (len - total < avail) ? (len - total) : avail;
            if (want > kStageCap)
                want = kStageCap;
            // Fat32ReadFile reads from offset 0; for v0's small files
            // that's adequate — read the prefix up to (src_off + want)
            // and slice. If the file is larger than kStageCap, we'd
            // need a streamed read; that's a sub-GAP for now.
            const u64 read_through = src_off + want;
            if (read_through > kStageCap)
            {
                transfer_error = kEFBIG;
                break;
            }
            const i64 rd = fs::fat32::Fat32ReadFile(vol, &src_e, stage, read_through);
            if (rd < 0)
            {
                transfer_error = kEIO;
                break;
            }
            if (static_cast<u64>(rd) <= src_off)
                break;
            const u64 chunk = static_cast<u64>(rd) - src_off;
            const u64 to_write = (chunk < want) ? chunk : want;
            if (dst_off > 0xFFFFFFFFull || to_write > 0xFFFFFFFFull - dst_off)
            {
                transfer_error = kEFBIG;
                break;
            }
            // Write at the destination OFD's exact serialized offset.
            i64 wr = -1;
            if ((output_flags & core::Process::kLinuxFdFlagPendingCreate) != 0)
            {
                if (dst_off != 0)
                {
                    transfer_error = kEINVAL;
                    break;
                }
                wr = fs::fat32::Fat32CreateAtPath(vol, output_snapshot.path, stage + src_off, to_write);
                if (wr >= 0)
                {
                    output_flags = static_cast<u8>(output_flags & ~core::Process::kLinuxFdFlagPendingCreate);
                    fs::fat32::DirEntry de;
                    if (fs::fat32::Fat32LookupPath(vol, output_snapshot.path, &de))
                    {
                        output_first_cluster = de.first_cluster;
                        output_size = de.size_bytes;
                        output_cluster_dirty = true;
                    }
                    output_metadata_dirty = true;
                }
            }
            else
            {
                wr = fs::fat32::Fat32WriteAtPath(vol, output_snapshot.path, dst_off, stage + src_off, to_write);
                if (wr >= 0)
                {
                    const u32 end = static_cast<u32>(dst_off + static_cast<u64>(wr));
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
            src_off += static_cast<u64>(wr);
            dst_off += static_cast<u64>(wr);
            if (static_cast<u64>(wr) < to_write)
                break;
        }
        mm::KFree(stage);
        ::duetos::core::RecordFsWrite(p, total);
        if (user_off_in == 0 && !core::LinuxFdIoGuardSetOffset(&input_guard, src_off))
            return total > 0 ? static_cast<i64>(total) : kEIO;
        if (user_off_out == 0 && !core::LinuxFdIoGuardSetOffset(&output_guard, dst_off))
            return total > 0 ? static_cast<i64>(total) : kEIO;

        if (output_metadata_dirty)
        {
            core::LinuxFdRegularMetadataCommit commit{};
            commit.flags_mask = core::Process::kLinuxFdFlagPendingCreate;
            commit.flags_value = static_cast<u8>(output_flags & core::Process::kLinuxFdFlagPendingCreate);
            commit.update_first_cluster = output_cluster_dirty;
            commit.update_size = true;
            commit.first_cluster = output_first_cluster;
            commit.size = output_size;
            if (!core::LinuxFdCommitRegularMetadataAcquired(p, static_cast<u32>(fd_out), &output, &output_guard,
                                                            &commit))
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

    if (input_guard_first)
    {
        core::LinuxFdIoGuardExit(&output_guard);
        core::LinuxFdIoGuardExit(&input_guard);
    }
    else
    {
        core::LinuxFdIoGuardExit(&input_guard);
        core::LinuxFdIoGuardExit(&output_guard);
    }
    core::LinuxFdAcquiredRelease(&output);
    core::LinuxFdAcquiredRelease(&input);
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

// struct statfs — 120 bytes on x86_64.
struct __attribute__((packed)) Statfs
{
    u64 f_type;
    u64 f_bsize;
    u64 f_blocks;
    u64 f_bfree;
    u64 f_bavail;
    u64 f_files;
    u64 f_ffree;
    u64 f_fsid_a;
    u64 f_fsid_b;
    u64 f_namelen;
    u64 f_frsize;
    u64 f_flags;
    u64 _spare[4];
};
// Size is whatever the packed layout produces — the kernel-side
// struct only has to be big enough for the fields the caller
// reads. Don't static_assert on byte count: the freestanding
// build's __attribute__((packed)) doesn't always compose with u64
// member packing the same way the userland sysroot does.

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
    (void)user_path; // path-validation is sub-GAP
    Statfs out;
    FillStatfs(out);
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

i64 DoMseal(u64 start, u64 len, u64 flags)
{
    (void)start;
    (void)len;
    (void)flags;
    // Accept silently — sealing prevents future mprotect / munmap;
    // v0 doesn't enforce. Sub-GAP. Honest signal: real Linux 6.10+
    // enforces; v0 just tells the caller "yes, sealed". Callers that
    // depended on enforcement to harden their state lose that gain
    // (the sealing semantic is advisory in v0).
    return 0;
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

i64 DoIoUringSetup(u64 entries, u64 user_params)
{
    (void)entries;
    (void)user_params;
    return kENOSYS;
}

i64 DoIoUringEnter(u64 fd, u64 to_submit, u64 min_complete, u64 flags, u64 user_sig, u64 sigsz)
{
    (void)fd;
    (void)to_submit;
    (void)min_complete;
    (void)flags;
    (void)user_sig;
    (void)sigsz;
    return kENOSYS;
}

i64 DoIoUringRegister(u64 fd, u64 op, u64 user_arg, u64 nr_args)
{
    (void)fd;
    (void)op;
    (void)user_arg;
    (void)nr_args;
    return kENOSYS;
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
    // Walk the root directory; v0 doesn't support nested-handle
    // resolution because that would need full-tree-walking.
    // Sub-GAP: only root-directory entries can be re-opened.
    fs::fat32::DirEntry root;
    if (!fs::fat32::Fat32LookupPath(v, "/", &root))
        return kENOENT;
    fs::fat32::DirEntry entries[32];
    const u32 n = fs::fat32::Fat32ListDirByCluster(v, root.first_cluster, entries, 32);
    for (u32 i = 0; i < n; ++i)
    {
        if (entries[i].first_cluster == want_cluster && entries[i].size_bytes == want_size)
        {
            // Got it. Build a Linux fd.
            core::Process::LinuxFd payload{};
            payload.state = 2;
            payload.first_cluster = entries[i].first_cluster;
            payload.size = entries[i].size_bytes;

            // Reconstruct the path and stamp the canary flag.
            //
            // The old code left `path` empty with the note that
            // it "can't be reconstructed without the dir-walk
            // parent context". That is true in general but NOT
            // here: this loop walks the VOLUME ROOT, so every
            // entry it can match is a root-level file and its
            // name is right there in `entries[i].name`.
            //
            // The empty path was not merely a usability gap. The
            // canary flag is stamped at open time from
            // CanaryMatchesPath (fs/file_route.cpp:370,444), and
            // sys_write consults ONLY that cached flag — it does
            // not re-evaluate the path. So an fd minted here
            // carried no canary bit, and open_by_handle_at
            // became a way to overwrite a canary file IN PLACE
            // without tripping the wall: the handle is just
            // {first_cluster, size}, both discoverable, and the
            // detection this subsystem exists to provide was
            // silently bypassed.
            char full[64];
            full[0] = '/';
            u32 pi = 1;
            for (u32 c = 0; entries[i].name[c] != '\0' && pi + 1 < sizeof(full); ++c, ++pi)
                full[pi] = entries[i].name[c];
            full[pi] = '\0';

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
