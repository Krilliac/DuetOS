/*
 * DuetOS — file-syscall routing layer: implementation.
 *
 * Companion to file_route.h — see there for the public router
 * API used by the syscall dispatcher.
 *
 * WHAT
 *   Decides which FS backend a path resolves into:
 *     - paths under `/bin/` -> embedded ramfs (binaries baked
 *                              into the kernel image at build time)
 *     - everything     -> the active mount at the longest
 *                         matching prefix (FAT32 / ext4 /
 *                         tmpfs / ramfs)
 *
 *   Insulates the syscall layer from per-FS specifics so
 *   SYS_READ / SYS_STAT can stay generic.
 *
 * HOW
 *   Mount table is a flat array of {prefix, fs-vtable}; lookup
 *   is a longest-prefix scan. Path normalisation (no `..`
 *   escapes, leading `/` enforcement) happens here before any
 *   FS-specific code sees the path.
 */

#include "fs/file_route.h"

#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/serial.h"
#include "core/boot_safety_policy.h"
#include "core/panic.h"
#include "fs/disk_path_policy.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "fs/file_times.h"
#include "fs/fs_watch.h"
#include "fs/mount.h"
#include "fs/ntfs.h"
#include "fs/page_cache_identity.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "fs/win32_fat32_holds.h"
#include "fs/win32_file_access.h"
#include "ipc/named_pipes.h"
#include "ipc/pipe_pool.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "security/canary.h"
#include "util/nospec.h"

namespace duetos::fs::routing
{

namespace
{

constexpr u64 kPathMax = 256; // mirror SyscallPathMax for the in-kernel callers

// Field-wise DirEntry copy. The struct is ~140 bytes; a default
// `=` assignment makes the freestanding compiler emit a memcpy
// call (no libc here). Open-coding the copy keeps the linker
// happy without introducing a project-wide memcpy thunk for one
// caller.
void CopyDirEntry(fat32::DirEntry& dst, const fat32::DirEntry& src)
{
    for (u32 i = 0; i < sizeof(dst.name); ++i)
        dst.name[i] = src.name[i];
    dst.attributes = src.attributes;
    dst.first_cluster = src.first_cluster;
    dst.size_bytes = src.size_bytes;
    dst.slot_pos = src.slot_pos;
    dst.slot_gen = src.slot_gen;
}

void ZeroDirEntry(fat32::DirEntry& e)
{
    for (u32 i = 0; i < sizeof(e.name); ++i)
        e.name[i] = '\0';
    e.attributes = 0;
    e.first_cluster = 0;
    e.size_bytes = 0;
    e.slot_pos = 0;
    e.slot_gen = 0;
}

// Copy a NUL-terminated path into the handle's bounded path buffer.
// Returns true if the source fit; false (with the destination zeroed)
// if it didn't — caller treats that as "no growing-write path,
// fall back to in-place writes." The cap is set in process.h to
// match the longest path we expect from current shell + Win32 CWD
// flows; longer paths still open + read just fine, they just lose
// the past-EOF growth privilege.
bool CopyPathInto(char (&dst)[::duetos::core::Process::Win32FileHandle::kFat32PathCap], const char* src)
{
    using ::duetos::core::Process;
    constexpr u64 kCap = Process::Win32FileHandle::kFat32PathCap;
    if (src == nullptr)
    {
        for (u64 i = 0; i < kCap; ++i)
            dst[i] = '\0';
        return false;
    }
    u64 n = 0;
    while (src[n] != '\0' && n < kCap)
        ++n;
    if (n == kCap)
    {
        // Source longer than buffer (no NUL within cap). Drop it
        // — partial path would mis-route writes.
        for (u64 i = 0; i < kCap; ++i)
            dst[i] = '\0';
        return false;
    }
    for (u64 i = 0; i < n; ++i)
        dst[i] = src[i];
    for (u64 i = n; i < kCap; ++i)
        dst[i] = '\0';
    return true;
}

bool CopyCStringCap(char* dst, u64 dst_cap, const char* src)
{
    if (dst == nullptr || dst_cap == 0 || src == nullptr)
    {
        if (dst != nullptr && dst_cap > 0)
            dst[0] = '\0';
        return false;
    }
    u64 i = 0;
    while (src[i] != '\0' && i + 1 < dst_cap)
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
    return src[i] == '\0';
}

// Resolve `path` for `proc` into a FAT32 (volume_idx, volume-relative path).
// Honours custom per-process VfsNode roots (strictly jailed, no global /disk
// fallback) as well as visible global mounts and early-boot /disk/<idx>
// fallback for legacy ramfs-rooted processes.
bool ParseDiskPath(const ::duetos::core::Process* proc, const char* path, u32* out_idx, char (&out_rest)[kPathMax])
{
    if (proc == nullptr || path == nullptr || out_idx == nullptr)
        return false;
    out_rest[0] = '\0';

    VfsBackendTarget target{};
    if (duetos::fs::VfsMapPathForProcess(proc, path, kPathMax, &target))
    {
        if (target.backend == VfsBackend::Fat32)
        {
            *out_idx = target.handle;
            return CopyCStringCap(out_rest, sizeof(out_rest), target.backend_path);
        }
        if (target.custom_root)
            return false;
    }
    if (::duetos::core::ProcessHasCustomVfsRoot(proc) || duetos::fs::VfsPathHasTraversal(path, kPathMax))
        return false;

    // Hardcoded "/disk/<idx>/<rest>" fallback for early boot / fault-domain
    // recovery before auto-mount records are restored.
    u32 idx = 0;
    const char* rest = nullptr;
    if (!ParseBoundedDiskPath(path, fat32::kMaxVolumes, &idx, &rest))
        return false;
    if (rest[0] != '\0' && rest[0] != '/')
        return false;
    char mount_point[16] = {};
    if (!VfsFormatDiskMountPoint(idx, mount_point, sizeof(mount_point)) ||
        !VfsMountVisibleFromRoot(proc->root, mount_point))
        return false;
    *out_idx = idx;
    return CopyCStringCap(out_rest, sizeof(out_rest), (rest[0] == '\0') ? "/" : rest);
}

// Resolve `path` for `proc` into a DuetFS (block_handle, volume-relative path),
// expanding symlinks strictly inside the process's VFS root/jail and verifying
// that no existing strict ancestor prefix remains a non-directory (in particular,
// never handing an intermediate symlink to Rust `duetfs_*`, whose `lookup_path`
// resets absolute symlink targets to volume root inode 0).
// Works for mounted `/duetfs` / `/disks/duetfsN`, DuetFS custom VfsNode jails,
// and pivoted DuetFS global root.
bool ParseDuetFsPathForOp(const ::duetos::core::Process* proc, const char* path, bool follow_final,
                          u32* out_block_handle, char (&out_subpath)[kPathMax],
                          char (*out_expanded)[kPathMax] = nullptr)
{
    if (proc == nullptr || path == nullptr || path[0] == '\0' || out_block_handle == nullptr)
        return false;
    out_subpath[0] = '\0';
    if (out_expanded != nullptr)
        (*out_expanded)[0] = '\0';
    if (duetos::fs::VfsPathHasTraversal(path, kPathMax))
        return false;

    char expanded[kPathMax];
    bool sym_loop = false;
    if (!duetos::fs::VfsResolvePathFollowingSymlinksForProcess(proc, "/", path, expanded, sizeof(expanded),
                                                               follow_final, 8, &sym_loop) ||
        sym_loop)
    {
        return false;
    }

    VfsBackendTarget target{};
    if (!duetos::fs::VfsMapPathForProcess(proc, expanded, kPathMax, &target) || target.backend != VfsBackend::DuetFs)
        return false;

    u64 exp_len = 0;
    while (exp_len < kPathMax && expanded[exp_len] != '\0')
        ++exp_len;
    if (exp_len == 0 || exp_len >= kPathMax)
        return false;

    // Verify every existing strict ancestor prefix resolves via symlink-free
    // VfsResolveForProcess to a directory (never a symlink or regular file).
    for (u64 pos = 1; pos < exp_len; ++pos)
    {
        if (expanded[pos] != '/')
            continue;
        char prefix[kPathMax];
        for (u64 k = 0; k < pos; ++k)
            prefix[k] = expanded[k];
        prefix[pos] = '\0';
        const VfsNode anc = duetos::fs::VfsResolveForProcess(proc, prefix, kPathMax);
        if (!duetos::fs::VfsNodeIsValid(anc))
            break;
        if (!duetos::fs::VfsNodeIsDir(anc))
            return false;
    }

    *out_block_handle = target.handle;
    if (out_expanded != nullptr && !CopyCStringCap(*out_expanded, kPathMax, expanded))
        return false;
    return CopyCStringCap(out_subpath, sizeof(out_subpath), target.backend_path);
}

// Resolve `path` for `proc` into a RamVol in-volume absolute path (`/run/...`,
// `/tmp/...`, or jailed RamVol subtree). Rejects traversal and kernel-private
// RamVol paths (`/run/guard-allowed`).
bool ParseRamVolPath(const ::duetos::core::Process* proc, const char* path, char* out_abs, u64 out_cap)
{
    if (proc == nullptr || path == nullptr || out_abs == nullptr || out_cap < 2)
        return false;
    out_abs[0] = '\0';
    if (IsKernelPrivateRamVolPath(path) || duetos::fs::VfsPathHasTraversal(path, kPathMax))
        return false;
    VfsBackendTarget target{};
    if (!duetos::fs::VfsMapPathForProcess(proc, path, kPathMax, &target) || target.backend != VfsBackend::RamVol)
        return false;
    if (IsKernelPrivateRamVolPath(target.backend_path))
        return false;
    return CopyCStringCap(out_abs, out_cap, target.backend_path);
}

// Build a duetfs::Device descriptor from a mount block-handle.
// Volume identity for fs_watch events: the same (backend, handle) pair
// VfsMapPathForProcess reports, so a watch keyed on a backend path only
// sees events from its own volume.
::duetos::fs::FsWatchVolume WatchVolume(VfsBackend backend, u32 handle)
{
    return ::duetos::fs::FsWatchVolume{static_cast<u32>(backend), handle};
}

duetos::fs::duetfs::Device DuetFsDeviceFor(u32 block_handle)
{
    return duetos::fs::duetfs::DeviceForMountHandle(block_handle);
}

bool ParseNtfsPath(const ::duetos::core::Process* proc, const char* path, u32* out_block_handle,
                   char (&out_subpath)[kPathMax])
{
    if (proc == nullptr || path == nullptr || out_block_handle == nullptr)
        return false;
    out_subpath[0] = '\0';
    VfsBackendTarget target{};
    if (!duetos::fs::VfsMapPathForProcess(proc, path, kPathMax, &target) || target.backend != VfsBackend::Ntfs)
        return false;
    *out_block_handle = target.handle;
    return CopyCStringCap(out_subpath, sizeof(out_subpath), target.backend_path);
}

class NtfsRecordBuffer final
{
  public:
    explicit NtfsRecordBuffer(u32 bytes)
        : m_buf((bytes > 0 && bytes <= duetos::fs::ntfs::kMaxMftRecordSize)
                    ? static_cast<u8*>(::duetos::mm::KMalloc(bytes))
                    : nullptr)
    {
    }
    ~NtfsRecordBuffer()
    {
        if (m_buf != nullptr)
            ::duetos::mm::KFree(m_buf);
    }
    NtfsRecordBuffer(const NtfsRecordBuffer&) = delete;
    NtfsRecordBuffer& operator=(const NtfsRecordBuffer&) = delete;
    [[nodiscard]] u8* data() const { return m_buf; }

  private:
    u8* m_buf;
};

// Sequence number (incarnation) currently stamped in MFT record `record`,
// or 0 if it cannot be read.
u16 NtfsRecordSequence(const ntfs::Volume& vol, u64 record)
{
    NtfsRecordBuffer rec(vol.mft_record_size);
    if (rec.data() == nullptr || !ntfs::NtfsReadMftRecord(vol, record, rec.data()))
        return 0;
    return static_cast<u16>(rec.data()[0x10] | (static_cast<u16>(rec.data()[0x11]) << 8));
}

// A handle's NTFS record still holds the file it opened (a deleted record
// reused by another file carries a different sequence number).
bool NtfsHandleRecordIsLive(const ntfs::Volume& vol, const ::duetos::core::Process::Win32FileHandle& h)
{
    return h.ntfs_sequence == 0 || NtfsRecordSequence(vol, h.ntfs_mft_ref) == h.ntfs_sequence;
}

// A handle's DuetFS node id still names the file it opened (ids are reused).
bool DuetFsHandleNodeIsLive(const ::duetos::core::Process::Win32FileHandle& h)
{
    return duetos::fs::duetfs::DuetFsNodeGeneration(h.duetfs_block_handle, h.duetfs_node_id) == h.duetfs_generation;
}

// Page-cache identities of a Win32 handle's backing file (never narrowed).
BackingFileIdentity HandleNtfsIdentity(const ::duetos::core::Process::Win32FileHandle& h)
{
    return BackingIdentityNtfs(h.ntfs_block_handle, NtfsFullMftReference(h.ntfs_mft_ref, h.ntfs_sequence));
}

BackingFileIdentity HandleDuetFsIdentity(const ::duetos::core::Process::Win32FileHandle& h)
{
    return BackingIdentityOf(::duetos::core::Process::kLinuxFdBackingDuetFs, h.duetfs_block_handle, h.duetfs_node_id,
                             h.duetfs_generation);
}

// FAT32 handles name their file by directory slot + generation. Refresh the
// handle's entry snapshot from the live record (the first cluster may have
// been freed by a truncate-to-0 through another handle / fd and reused by
// another file). Resolved by identity (fat32::Fat32EntryAtSlot), not by
// path: no path walk, and a file renamed / unlinked while a Linux fd or a
// mapping also holds it is still found (see the GAP in fat32.h's tracking
// notes for handle-only holders). False = the file is gone: fail closed.
bool RefreshFat32HandleEntry(const fat32::Volume* vol, ::duetos::core::Process::Win32FileHandle& h)
{
    if (h.fat32_entry.slot_pos == 0)
        return true;
    fat32::DirEntry live;
    if (!fat32::Fat32EntryAtSlot(vol, h.fat32_entry.slot_pos, h.fat32_entry.slot_gen, &live))
        return false;
    CopyDirEntry(h.fat32_entry, live);
    return true;
}

bool ResolveNtfsFileSize(const duetos::fs::ntfs::Volume& vol, u64 mft_ref, u64* out_size)
{
    if (out_size == nullptr || vol.mft_record_size == 0 || vol.mft_record_size > duetos::fs::ntfs::kMaxMftRecordSize)
        return false;
    NtfsRecordBuffer rec(vol.mft_record_size);
    if (rec.data() == nullptr)
        return false;
    if (!duetos::fs::ntfs::NtfsReadMftRecord(vol, mft_ref, rec.data()))
        return false;
    duetos::fs::ntfs::DataLocation data{};
    if (!duetos::fs::ntfs::NtfsResolveData(vol, rec.data(), &data) || !data.valid)
        return false;
    *out_size = data.size_bytes;
    return true;
}

// Path length (NUL-terminated) bounded at kPathMax — used to size
// the path_max argument to duetfs FFI calls. Ramfs paths can
// theoretically be longer; the duetfs FFI walks until NUL or
// path_max so we hand it a generous bound.
u64 PathLen(const char* p)
{
    u64 n = 0;
    while (p[n] != '\0' && n < kPathMax)
        ++n;
    return n;
}

// Sleepable per-slot exclusion. Close takes the same lock, so once a caller
// owns this guard its row cannot be detached/recycled until the operation is
// complete. Publication may claim an already-empty slot while an old close is
// finishing its detached backing release, but a new operation cannot observe
// that publication until the close drops this mutex.
class HandleSlotGuard final
{
  public:
    HandleSlotGuard(::duetos::core::Process* process, u64 handle) : m_process(process), m_identity{}, m_locked(false)
    {
        if (process == nullptr || !::duetos::core::DecodeWin32FileHandle(handle, &m_identity))
            return;
        ::duetos::sched::MutexLock(&process->win32_file_operation_locks[m_identity.slot]);
        m_locked = true;
    }

    ~HandleSlotGuard()
    {
        if (m_locked)
            ::duetos::sched::MutexUnlock(&m_process->win32_file_operation_locks[m_identity.slot]);
    }

    HandleSlotGuard(const HandleSlotGuard&) = delete;
    HandleSlotGuard& operator=(const HandleSlotGuard&) = delete;

    [[nodiscard]] bool IsValid() const { return m_locked; }
    [[nodiscard]] u32 Slot() const { return m_identity.slot; }
    [[nodiscard]] const ::duetos::core::Process::Win32FileHandleIdentity& Identity() const { return m_identity; }

  private:
    ::duetos::core::Process* m_process;
    ::duetos::core::Process::Win32FileHandleIdentity m_identity;
    bool m_locked;
};

bool IsLiveFileKind(::duetos::core::Process::FsBackingKind kind)
{
    using Kind = ::duetos::core::Process::FsBackingKind;
    return kind == Kind::Ramfs || kind == Kind::Fat32 || kind == Kind::DuetFs || kind == Kind::Ntfs ||
           kind == Kind::RamVol || kind == Kind::Pipe;
}

// Snapshot one live row while it is protected by both the per-slot operation
// mutex and the identity spinlock. Pipe rows additionally acquire one backing
// reference after the identity lock is released. The operation mutex excludes
// close/recycle throughout that retain, so no nested Process->pipe lock edge is
// needed. This gives the caller immutable metadata and a live backing across
// arbitrary blocking I/O without exposing a raw table reference.
class HandleOperation final
{
  public:
    HandleOperation(::duetos::core::Process* process, u64 handle)
        : m_guard(process, handle), m_process(process), m_valid(false), m_pipe_retained(false)
    {
        if (!m_guard.IsValid())
            return;

        using ::duetos::core::Process;
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(process->win32_file_lock);
            const Process::Win32FileHandle& row = process->win32_handles[m_guard.Slot()];
            if (row.generation == m_guard.Identity().generation && IsLiveFileKind(row.kind))
            {
                m_snapshot = row;
                m_valid = true;
            }
            sync::SpinLockRelease(process->win32_file_lock, flags);
        }

        if (!m_valid || m_snapshot.kind != Process::FsBackingKind::Pipe)
            return;

        m_pipe_retained = m_snapshot.pipe_is_write_end ? ::duetos::ipc::PipeRetainWrite(m_snapshot.pipe_pool_idx)
                                                       : ::duetos::ipc::PipeRetainRead(m_snapshot.pipe_pool_idx);
        m_valid = m_pipe_retained;
    }

    ~HandleOperation()
    {
        if (!m_pipe_retained)
            return;
        if (m_snapshot.pipe_is_write_end)
            ::duetos::ipc::PipeReleaseWrite(m_snapshot.pipe_pool_idx);
        else
            ::duetos::ipc::PipeReleaseRead(m_snapshot.pipe_pool_idx);
    }

    HandleOperation(const HandleOperation&) = delete;
    HandleOperation& operator=(const HandleOperation&) = delete;

    [[nodiscard]] bool IsValid() const { return m_valid; }
    [[nodiscard]] const ::duetos::core::Process::Win32FileHandle& Snapshot() const { return m_snapshot; }

    // Positional (READ_AT / WRITE_AT) transfer: the I/O runs at a caller
    // offset and CommitMutable must leave the shared cursor alone (it still
    // commits the size / directory-entry refresh).
    void KeepCursor() { m_keep_cursor = true; }

    // Commit only fields an I/O operation is allowed to mutate. Even though
    // the slot mutex excludes Close, the generation/kind check is retained as
    // a hard identity fence against an accidental detach/publish bypass.
    [[nodiscard]] bool CommitMutable(const ::duetos::core::Process::Win32FileHandle& updated)
    {
        using ::duetos::core::Process;
        if (!m_valid || updated.kind != m_snapshot.kind)
            return false;

        bool committed = false;
        const sync::IrqFlags flags = sync::SpinLockAcquire(m_process->win32_file_lock);
        Process::Win32FileHandle& row = m_process->win32_handles[m_guard.Slot()];
        if (row.generation == m_snapshot.generation && row.kind == m_snapshot.kind)
        {
            if (!m_keep_cursor)
                row.cursor = updated.cursor;
            if (row.kind == Process::FsBackingKind::DuetFs)
                row.duetfs_size_bytes = updated.duetfs_size_bytes;
            else if (row.kind == Process::FsBackingKind::Ntfs)
                row.ntfs_size_bytes = updated.ntfs_size_bytes;
            else if (row.kind == Process::FsBackingKind::Fat32)
                CopyDirEntry(row.fat32_entry, updated.fat32_entry);
            committed = true;
        }
        sync::SpinLockRelease(m_process->win32_file_lock, flags);
        return committed;
    }

    // DuplicateForChild transfers the operation's retained pipe-end reference
    // into the published child row. Non-pipe snapshots own no backing here.
    [[nodiscard]] bool TransferPipeRetainToTable()
    {
        using ::duetos::core::Process;
        if (!m_valid || m_snapshot.kind != Process::FsBackingKind::Pipe || !m_pipe_retained)
            return false;
        m_pipe_retained = false;
        return true;
    }

  private:
    HandleSlotGuard m_guard;
    ::duetos::core::Process* m_process;
    ::duetos::core::Process::Win32FileHandle m_snapshot{};
    bool m_valid;
    bool m_pipe_retained;
    bool m_keep_cursor = false;
};

// RAII wrapper for the process-owned reserve/publish protocol. Filesystem
// lookup and mutation may block, so the process spinlock is never held across
// those operations; the exact generation token prevents a delayed publisher
// from landing in a recycled slot.
class HandleReservation final
{
  public:
    explicit HandleReservation(::duetos::core::Process* process) : m_process(process), m_held(false)
    {
        m_held = ::duetos::core::ProcessReserveWin32FileHandle(process, &m_token);
    }

    ~HandleReservation()
    {
        if (m_held)
            ::duetos::core::ProcessAbortWin32FileHandle(m_process, m_token);
    }

    HandleReservation(const HandleReservation&) = delete;
    HandleReservation& operator=(const HandleReservation&) = delete;

    [[nodiscard]] bool IsValid() const { return m_held; }

    u64 Publish(const ::duetos::core::Process::Win32FileHandle& candidate)
    {
        if (!m_held)
            return u64(-1);
        u64 handle = u64(-1);
        if (!::duetos::core::ProcessPublishWin32FileHandle(m_process, m_token, candidate, &handle))
            return u64(-1);
        m_held = false;
        return handle;
    }

  private:
    ::duetos::core::Process* m_process;
    ::duetos::core::Process::Win32FileReservation m_token{};
    bool m_held;
};

// Per-handle byte size accessor — every backing knows it.
u64 HandleSize(const ::duetos::core::Process::Win32FileHandle& h)
{
    using ::duetos::core::Process;
    if (h.kind == Process::FsBackingKind::Ramfs && h.ramfs_node != nullptr)
        return duetos::fs::RamfsFileSize(h.ramfs_node);
    if (h.kind == Process::FsBackingKind::Fat32)
        return h.fat32_entry.size_bytes;
    if (h.kind == Process::FsBackingKind::DuetFs)
        return h.duetfs_size_bytes;
    if (h.kind == Process::FsBackingKind::Ntfs)
        return h.ntfs_size_bytes;
    if (h.kind == Process::FsBackingKind::RamVol)
    {
        u64 sz = 0;
        return duetos::fs::RamVolStat(h.ramvol_path, &sz, nullptr, nullptr) ? sz : 0;
    }
    return 0;
}

// Apply an i64 seek delta without ever evaluating signed base + offset.
// The negative magnitude formula is defined even for INT64_MIN.
u64 ClampSeekPosition(u64 base, u64 size, i64 offset)
{
    if (base > size)
        base = size;
    if (offset >= 0)
    {
        const u64 delta = static_cast<u64>(offset);
        return delta >= (size - base) ? size : base + delta;
    }
    const u64 magnitude = static_cast<u64>(-(offset + 1)) + 1;
    return magnitude >= base ? 0 : base - magnitude;
}

u64 DeliverRegularRead(HandleOperation& operation, ::duetos::core::Process::Win32FileHandle& handle,
                       const void* staged_bytes, void* user_dst, u64 byte_count)
{
    if (user_dst != nullptr && byte_count != 0 && !mm::CopyToUser(user_dst, staged_bytes, byte_count))
        return u64(-1);
    handle.cursor += byte_count;
    return operation.CommitMutable(handle) ? byte_count : u64(-1);
}

} // namespace

u64 OpenForProcess(::duetos::core::Process* proc, const char* path, u32 granted_access, u32 share_mode)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    using ::duetos::core::Process;
    if (proc == nullptr || path == nullptr)
        return u64(-1);

    u32 disk_idx = 0;
    char disk_rest[kPathMax];
    const bool routed = ParseDiskPath(proc, path, &disk_idx, disk_rest);
    u32 duet_handle = 0;
    char duet_sub[kPathMax];
    char duet_expanded[kPathMax];
    const bool duet_routed = ParseDuetFsPathForOp(proc, path, true, &duet_handle, duet_sub, &duet_expanded);
    u32 ntfs_handle = 0;
    char ntfs_sub[kPathMax];
    const bool ntfs_routed = !duet_routed && ParseNtfsPath(proc, path, &ntfs_handle, ntfs_sub);

    HandleReservation reservation(proc);
    if (!reservation.IsValid())
    {
        SerialWrite("[fs/route] open out-of-handles pid=");
        SerialWriteHex(proc->pid);
        SerialWrite("\n");
        return u64(-1);
    }
    Process::Win32FileHandle h{};
    h.named_pipe_registry_slot = -1;
    h.granted_access = granted_access; // published with the row: never unchecked
    h.share_mode = share_mode;         // FAT32 rows register it with their file at publish

    if (duet_routed)
    {
        const VfsNode resolved = VfsResolveForProcess(proc, duet_expanded, kPathMax);
        if (resolved.backend == VfsBackend::DuetFs)
        {
            // Refuse open of a directory — Win32 file handles are file-only.
            if (resolved.duetfs_kind != duetos::fs::duetfs::kKindFile &&
                resolved.duetfs_kind != duetos::fs::duetfs::kKindSymlink)
            {
                SerialWrite("[fs/route] open: refusing duetfs non-file kind\n");
                return u64(-1);
            }
            h.kind = Process::FsBackingKind::DuetFs;
            h.ramfs_node = nullptr;
            h.fat32_volume_idx = 0;
            h.duetfs_block_handle = resolved.duetfs_block_handle;
            h.duetfs_node_id = resolved.duetfs_node_id;
            h.duetfs_generation =
                duetos::fs::duetfs::DuetFsNodeGeneration(resolved.duetfs_block_handle, resolved.duetfs_node_id);
            h.duetfs_size_bytes = static_cast<u64>(resolved.duetfs_size_bytes);
            h.cursor = 0;
            h.is_canary = ::duetos::security::CanaryMatchesPath(duet_sub);
            (void)CopyPathInto(h.fat32_path, nullptr);
            const u64 handle = reservation.Publish(h);
            if (handle == u64(-1))
                return u64(-1);
            SerialWrite("[fs/route] open ok pid=");
            SerialWriteHex(proc->pid);
            SerialWrite(" path=\"");
            SerialWrite(path);
            SerialWrite("\" backing=duetfs node=");
            SerialWriteHex(resolved.duetfs_node_id);
            SerialWrite(" size=");
            SerialWriteHex(resolved.duetfs_size_bytes);
            SerialWrite("\n");
            return handle;
        }
        // Only fall through to ramfs when an explicit embedded-fallback global
        // pivot resolved this path to ramfs; otherwise fail closed.
        if (resolved.backend != VfsBackend::Ramfs)
        {
            SerialWrite("[fs/route] open: duetfs miss path=\"");
            SerialWrite(path);
            SerialWrite("\"\n");
            return u64(-1);
        }
    }

    if (ntfs_routed)
    {
        const ntfs::Volume* vol = ntfs::NtfsVolumeByHandle(ntfs_handle);
        if (vol == nullptr)
            return u64(-1);
        ntfs::DirEntry entry{};
        if (!ntfs::NtfsLookupPath(*vol, ntfs_sub, &entry))
        {
            SerialWrite("[fs/route] open: ntfs miss path=\"");
            SerialWrite(path);
            SerialWrite("\"\n");
            return u64(-1);
        }
        if (entry.is_directory)
        {
            SerialWrite("[fs/route] open: refusing ntfs directory\n");
            return u64(-1);
        }
        u64 file_size = 0;
        if (!ResolveNtfsFileSize(*vol, entry.mft_reference, &file_size))
        {
            SerialWrite("[fs/route] open: ntfs $DATA resolve failed\n");
            return u64(-1);
        }
        h.kind = Process::FsBackingKind::Ntfs;
        h.ramfs_node = nullptr;
        h.fat32_volume_idx = 0;
        h.ntfs_block_handle = ntfs_handle;
        h.ntfs_mft_ref = entry.mft_reference;
        h.ntfs_sequence = entry.sequence;
        h.ntfs_size_bytes = file_size;
        h.cursor = 0;
        h.is_canary = ::duetos::security::CanaryMatchesPath(ntfs_sub);
        (void)CopyPathInto(h.fat32_path, nullptr);
        const u64 handle = reservation.Publish(h);
        if (handle == u64(-1))
            return u64(-1);
        SerialWrite("[fs/route] open ok pid=");
        SerialWriteHex(proc->pid);
        SerialWrite(" path=\"");
        SerialWrite(path);
        SerialWrite("\" backing=ntfs mft=");
        SerialWriteHex(entry.mft_reference);
        SerialWrite(" size=");
        SerialWriteHex(file_size);
        SerialWrite("\n");
        return handle;
    }

    if (routed)
    {
        const fat32::Volume* vol = fat32::Fat32Volume(disk_idx);
        if (vol == nullptr)
        {
            SerialWrite("[fs/route] open: no fat32 volume idx=");
            SerialWriteHex(disk_idx);
            SerialWrite(" path=\"");
            SerialWrite(path);
            SerialWrite("\"\n");
            return u64(-1);
        }
        fat32::DirEntry entry;
        ZeroDirEntry(entry);
        if (!fat32::Fat32LookupPath(vol, disk_rest, &entry))
        {
            SerialWrite("[fs/route] open: fat32 miss vol=");
            SerialWriteHex(disk_idx);
            SerialWrite(" path=\"");
            SerialWrite(disk_rest);
            SerialWrite("\"\n");
            return u64(-1);
        }
        // Reject directories — Win32 file handles are file-only in
        // v0. The directory-list syscall is a separate path.
        if ((entry.attributes & 0x10) != 0)
        {
            SerialWrite("[fs/route] open: refusing to open directory \"");
            SerialWrite(disk_rest);
            SerialWrite("\"\n");
            return u64(-1);
        }
        h.kind = Process::FsBackingKind::Fat32;
        h.ramfs_node = nullptr;
        h.fat32_volume_idx = disk_idx;
        CopyDirEntry(h.fat32_entry, entry);
        h.cursor = 0;
        // Stamp the in-volume path for past-EOF growing writes.
        // `disk_rest` already starts with '/' and addresses the
        // path inside the volume — exactly what Fat32WriteAtPath
        // wants. Long paths return false; the handle still works
        // for read + bounded write.
        (void)CopyPathInto(h.fat32_path, disk_rest);
        // Stamp the canary flag at open time. We only consult
        // the path-match side (CanaryMatchesPath) — suspicious-
        // extension matching at open is a false-positive
        // generator (existing files with these extensions
        // already on disk shouldn't all be quarantined; only
        // CREATE-time matches that, and CreateForProcess
        // already runs the full CanaryCheck before plant).
        h.is_canary = ::duetos::security::CanaryMatchesPath(disk_rest);
        const u64 handle = reservation.Publish(h);
        if (handle == u64(-1))
            return u64(-1);
        SerialWrite("[fs/route] open ok pid=");
        SerialWriteHex(proc->pid);
        SerialWrite(" path=\"");
        SerialWrite(path);
        SerialWrite("\" backing=fat32 vol=");
        SerialWriteHex(disk_idx);
        SerialWrite(" handle=");
        SerialWriteHex(handle);
        SerialWrite(" size=");
        SerialWriteHex(entry.size_bytes);
        SerialWrite("\n");
        return handle;
    }

    // RamVol (/run, /tmp, ...) — frame-backed writable RAM volume. Routed
    // through the VFS mount registry and per-process root so sandboxed and
    // custom-rooted processes stay strictly confined, and kernel-private
    // RamVol files (/run/guard-allowed) are always denied.
    char rv_abs[kPathMax];
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs)))
    {
        bool rv_dir = false;
        if (!duetos::fs::RamVolStat(rv_abs, nullptr, &rv_dir, nullptr))
        {
            SerialWrite("[fs/route] open: ramvol miss path=\"");
            SerialWrite(rv_abs);
            SerialWrite("\"\n");
            return u64(-1);
        }
        if (rv_dir)
        {
            SerialWrite("[fs/route] open: refusing ramvol directory \"");
            SerialWrite(rv_abs);
            SerialWrite("\"\n");
            return u64(-1);
        }
        u64 pl = 0;
        while (rv_abs[pl] != '\0')
            ++pl;
        if (pl >= Process::Win32FileHandle::kRamVolPathCap)
        {
            SerialWrite("[fs/route] open: ramvol path too long\n");
            return u64(-1);
        }
        h.kind = Process::FsBackingKind::RamVol;
        h.ramfs_node = nullptr;
        h.fat32_volume_idx = 0;
        for (u64 i = 0; i <= pl; ++i)
            h.ramvol_path[i] = rv_abs[i];
        h.cursor = 0;
        h.is_canary = false;
        (void)CopyPathInto(h.fat32_path, nullptr);
        const u64 handle = reservation.Publish(h);
        if (handle == u64(-1))
            return u64(-1);
        SerialWrite("[fs/route] open ok pid=");
        SerialWriteHex(proc->pid);
        SerialWrite(" path=\"");
        SerialWrite(rv_abs);
        SerialWrite("\" backing=ramvol\n");
        return handle;
    }

    // Ramfs fall-through (process-root-aware).
    const VfsNode vn = VfsResolveForProcess(proc, path, kPathMax);
    const RamfsNode* n = (vn.backend == VfsBackend::Ramfs) ? vn.ramfs : nullptr;
    if (n == nullptr || n->type != RamfsNodeType::kFile)
    {
        SerialWrite("[fs/route] open: ramfs miss path=\"");
        SerialWrite(path);
        SerialWrite("\"\n");
        return u64(-1);
    }
    // Sensitive kernel diagnostic /proc/* nodes (/proc/dumps, /proc/boottrace,
    // /proc/fixjournal, /proc/kstat) expose kernel addresses, trap frames, and
    // klog telemetry — require kCapDiag before issuing a readable handle.
    if ((duetos::fs::RamfsNodeRequiresDiagCap(n) || duetos::fs::RamfsPathRequiresDiagCap(path)) &&
        !::duetos::core::ProcessHasCap(proc, ::duetos::core::kCapDiag))
    {
        ::duetos::core::RecordSandboxDenial(::duetos::core::kCapDiag);
        SerialWrite("[fs/route] open: ramfs diag node denied (missing kCapDiag) path=\"");
        SerialWrite(path);
        SerialWrite("\"\n");
        return u64(-1);
    }
    h.kind = Process::FsBackingKind::Ramfs;
    h.ramfs_node = n;
    h.fat32_volume_idx = 0;
    h.cursor = 0;
    h.is_canary = ::duetos::security::CanaryMatchesPath(path);
    (void)CopyPathInto(h.fat32_path, nullptr); // ramfs handles never need it
    const u64 handle = reservation.Publish(h);
    if (handle == u64(-1))
        return u64(-1);
    SerialWrite("[fs/route] open ok pid=");
    SerialWriteHex(proc->pid);
    SerialWrite(" path=\"");
    SerialWrite(path);
    SerialWrite("\" backing=ramfs handle=");
    SerialWriteHex(handle);
    SerialWrite(" size=");
    SerialWriteHex(duetos::fs::RamfsFileSize(n));
    SerialWrite("\n");
    return handle;
}

// `position` non-null: positional read at *position; the handle cursor is
// neither used nor moved. Pipes have no position (fails).
static u64 ReadForProcessImpl(::duetos::core::Process* proc, u64 handle, void* dst, u64 len, void* user_dst,
                              const u64* position)
{
    using ::duetos::core::Process;
    if (proc == nullptr || dst == nullptr)
        return u64(-1);
    HandleOperation operation(proc, handle);
    if (!operation.IsValid())
        return u64(-1);
    Process::Win32FileHandle h = operation.Snapshot();
    if (!Win32FileAccessAllows(h.granted_access, kWin32FileNeedRead))
        return u64(-1); // handle not opened for read (S5)
    if (len == 0)
        return 0;
    if (position != nullptr)
    {
        if (h.kind == Process::FsBackingKind::Pipe)
            return u64(-1);
        operation.KeepCursor();
        h.cursor = *position;
    }
    // For streams the underlying consumer cursor cannot be rolled back after
    // bytes leave the ring. Probe before the destructive read; CopyToUser
    // below remains authoritative if an SMP unmap races this snapshot.
    if (user_dst != nullptr && !mm::ProbeUserWriteRange(user_dst, len))
        return u64(-1);

    if (h.kind == Process::FsBackingKind::Pipe)
    {
        // Pipe ends bypass the cursor / size machinery entirely
        // — the underlying ring buffer owns its own consumer
        // pointer. ReadForProcess on the write end is invalid
        // (returns -1); read end blocks via PipeRead's existing
        // wait-queue when the ring is empty AND writers remain.
        if (h.pipe_is_write_end)
            return u64(-1);
        const i64 got = ::duetos::ipc::PipeReadKernel(h.pipe_pool_idx, static_cast<u8*>(dst), len);
        if (got < 0)
            return u64(-1);
        if (user_dst != nullptr && got != 0 && !mm::CopyToUser(user_dst, dst, static_cast<u64>(got)))
        {
            // Stream contract: a post-probe SMP unmap can still fault the
            // delivery. Those already-consumed bytes cannot be replayed.
            return u64(-1);
        }
        return static_cast<u64>(got);
    }

    const u64 size = HandleSize(h);
    if (h.cursor >= size)
        return 0; // EOF

    if (h.kind == Process::FsBackingKind::Ramfs)
    {
        // Synchronised copy-out protects dynamic /proc/* snapshots against
        // concurrent heartbeat refreshers (zero torn reads).
        const u64 copied = duetos::fs::RamfsCopyFileBytes(h.ramfs_node, h.cursor, dst, len);
        return DeliverRegularRead(operation, h, dst, user_dst, copied);
    }

    if (h.kind == Process::FsBackingKind::RamVol)
    {
        const u64 remaining = size - h.cursor;
        const u64 take = (len < remaining) ? len : remaining;
        const duetos::i64 got = duetos::fs::RamVolRead(h.ramvol_path, h.cursor, dst, take);
        if (got < 0)
            return u64(-1);
        return DeliverRegularRead(operation, h, dst, user_dst, static_cast<u64>(got));
    }

    if (h.kind == Process::FsBackingKind::DuetFs)
    {
        const auto dev = DuetFsDeviceFor(h.duetfs_block_handle);
        const u64 remaining = size - h.cursor;
        const u64 take = (len < remaining) ? len : remaining;
        usize got = 0;
        if (!DuetFsHandleNodeIsLive(h))
            return u64(-1); // node id reused by another file
        if (h.cursor > 0xFFFFFFFFull)
            return 0; // past any DuetFS EOF (u32 sizes); never narrow the cursor
        const u32 st = duetfs_read_file(&dev, h.duetfs_node_id, static_cast<u32>(h.cursor), dst, take, &got);
        if (st != duetos::fs::duetfs::kStatusOk)
            return u64(-1);
        return DeliverRegularRead(operation, h, dst, user_dst, static_cast<u64>(got));
    }

    if (h.kind == Process::FsBackingKind::Ntfs)
    {
        const ntfs::Volume* vol = ntfs::NtfsVolumeByHandle(h.ntfs_block_handle);
        if (vol == nullptr || vol->mft_record_size > ntfs::kMaxMftRecordSize)
            return u64(-1);
        NtfsRecordBuffer rec(vol->mft_record_size);
        if (rec.data() == nullptr)
            return u64(-1);
        if (!ntfs::NtfsReadMftRecord(*vol, h.ntfs_mft_ref, rec.data()))
            return u64(-1);
        if (h.ntfs_sequence != 0 &&
            static_cast<u16>(rec.data()[0x10] | (static_cast<u16>(rec.data()[0x11]) << 8)) != h.ntfs_sequence)
            return u64(-1); // record reused by another file
        ntfs::DataLocation data{};
        if (!ntfs::NtfsResolveData(*vol, rec.data(), &data) || !data.valid)
            return u64(-1);
        const u64 remaining = size - h.cursor;
        const u64 take = (len < remaining) ? len : remaining;
        u64 got = 0;
        if (!ntfs::NtfsReadFile(*vol, rec.data(), data, h.cursor, dst, take, &got))
            return u64(-1);
        return DeliverRegularRead(operation, h, dst, user_dst, got);
    }

    // Fat32 backing — stream through the offset-aware reader so
    // we can resume from any cursor without staging the whole file.
    const fat32::Volume* vol = fat32::Fat32Volume(h.fat32_volume_idx);
    if (vol == nullptr)
        return u64(-1);
    if (!RefreshFat32HandleEntry(vol, h))
        return u64(-1);
    const i64 got = fat32::Fat32ReadAt(vol, &h.fat32_entry, h.cursor, dst, len);
    if (got < 0)
        return u64(-1);
    return DeliverRegularRead(operation, h, dst, user_dst, static_cast<u64>(got));
}

u64 ReadForProcess(::duetos::core::Process* proc, u64 handle, void* dst, u64 len)
{
    return ReadForProcessImpl(proc, handle, dst, len, nullptr, nullptr);
}

u64 ReadToUserForProcess(::duetos::core::Process* proc, u64 handle, void* user_dst, u64 len)
{
    constexpr u64 kStageBytes = 4096;
    if (user_dst == nullptr || len > kStageBytes)
        return u64(-1);
    u8 stage[kStageBytes];
    return ReadForProcessImpl(proc, handle, stage, len, user_dst, nullptr);
}

u64 ReadToUserAtForProcess(::duetos::core::Process* proc, u64 handle, void* user_dst, u64 len, u64 position)
{
    constexpr u64 kStageBytes = 4096;
    if (user_dst == nullptr || len > kStageBytes)
        return u64(-1);
    u8 stage[kStageBytes];
    return ReadForProcessImpl(proc, handle, stage, len, user_dst, &position);
}

// `position` non-null: positional write at *position (no further than the
// current end of file); the handle cursor is neither used nor moved.
static u64 WriteForProcessImpl(::duetos::core::Process* proc, u64 handle, const void* src, u64 len, const u64* position)
{
    using ::duetos::core::Process;
    if (proc == nullptr || src == nullptr)
        return u64(-1);
    HandleOperation operation(proc, handle);
    if (!operation.IsValid())
        return u64(-1);
    Process::Win32FileHandle h = operation.Snapshot();
    if (!Win32FileAccessAllows(h.granted_access, kWin32FileNeedWrite))
        return u64(-1); // handle not opened for write (S5)
    if (len == 0)
        return 0;
    // Positional write starting past EOF (Windows WriteFile with an
    // OVERLAPPED offset > file size): the file is extended and the gap reads
    // as zeros. RamVol and DuetFS writes zero-fill a sparse gap themselves;
    // NTFS and FAT32 are zero-extended to `*position` below, before the write.
    bool extend_past_eof = false;
    if (position != nullptr)
    {
        // Pipes have no position.
        if (h.kind == Process::FsBackingKind::Pipe)
            return u64(-1);
        extend_past_eof = *position > HandleSize(h);
        operation.KeepCursor();
        h.cursor = *position;
    }

    if (h.kind == Process::FsBackingKind::Pipe)
    {
        // Pipe ends — read end can't be written; write end appends
        // to the ring through the existing pipe pool. PipeWrite
        // blocks on the wait-queue if the ring is full AND readers
        // remain; returns 0 with EPIPE-equivalent semantics if
        // every reader has closed.
        if (!h.pipe_is_write_end)
            return u64(-1);
        const i64 wrote = ::duetos::ipc::PipeWriteKernel(h.pipe_pool_idx, static_cast<const u8*>(src), len);
        if (wrote < 0)
            return u64(-1);
        return static_cast<u64>(wrote);
    }
    // Canary wall — handle-stamped variant. Closes the
    // "write-to-existing-canary" gap the path-only check
    // couldn't cover (the write syscall doesn't carry a path
    // string; only the file handle). The flag was stamped at
    // open time by `OpenForProcess`. CanaryTrip flags the
    // calling task for kill; we report short-write of 0 so
    // the syscall surfaces the failure consistently.
    if (h.is_canary)
    {
        ::duetos::security::CanaryTrip("<by-handle>", "write-existing");
        return u64(-1);
    }

    if (h.kind == Process::FsBackingKind::Ramfs)
        return u64(-1); // ramfs is .rodata

    if (h.kind == Process::FsBackingKind::RamVol)
    {
        if (IsKernelPrivateRamVolPath(h.ramvol_path))
            return u64(-1);
        // Positioned write at the cursor; RamVolWrite grows the
        // file + charges the quota and rejects a sealed file
        // (-1 == EROFS/ENOSPC-equivalent, same shape as the other
        // backends' failure return).
        duetos::u64 ram_node = 0;
        const duetos::i64 wrote = duetos::fs::RamVolWrite(h.ramvol_path, h.cursor, src, len, &ram_node);
        if (wrote < 0)
            return u64(-1);
        // Keep Linux file mmaps of the same file coherent (page cache): by
        // the node the write reached, never by re-resolving the path.
        PageCacheNoteBackingWrite(BackingIdentityOf(Process::kLinuxFdBackingRamVol, 0, ram_node, 0), h.ramvol_path,
                                  h.cursor, src, static_cast<u64>(wrote));
        h.cursor += static_cast<u64>(wrote);
        if (!operation.CommitMutable(h))
            return u64(-1);
        return static_cast<u64>(wrote);
    }

    if (h.kind == Process::FsBackingKind::DuetFs)
    {
        const auto dev = DuetFsDeviceFor(h.duetfs_block_handle);
        if (!DuetFsHandleNodeIsLive(h))
            return u64(-1); // node id reused by another file: never write it
        // DuetFS files end at kMaxFileBytes (u32 on-disk size): a cursor at
        // or past 4 GiB narrowed to u32 would write at cursor - 4 GiB.
        if (h.cursor > duetos::fs::duetfs::kMaxFileBytes || len > duetos::fs::duetfs::kMaxFileBytes - h.cursor)
            return u64(-1);
        usize wrote = 0;
        const u32 st = duetfs_write_at(&dev, h.duetfs_node_id, static_cast<u32>(h.cursor), src, len, &wrote);
        if (st != duetos::fs::duetfs::kStatusOk)
            return u64(-1);
        PageCacheNoteBackingWrite(HandleDuetFsIdentity(h), nullptr, h.cursor, src, static_cast<u64>(wrote));
        h.cursor += static_cast<u64>(wrote);
        // Refresh the cached size — write_at auto-grew the file if the
        // write extended past EOF, and SeekForProcess / FstatForProcess
        // need the new size to clamp to a valid range.
        if (h.cursor > h.duetfs_size_bytes)
            h.duetfs_size_bytes = h.cursor;
        if (!operation.CommitMutable(h))
            return u64(-1);
        return static_cast<u64>(wrote);
    }

    if (h.kind == Process::FsBackingKind::Ntfs)
    {
        ntfs::Volume* vol = ntfs::NtfsVolumeByHandleMutable(h.ntfs_block_handle);
        if (vol == nullptr || !ntfs::NtfsVolumeIsWritable(vol) || !NtfsHandleRecordIsLive(*vol, h))
            return u64(-1);
        if (extend_past_eof)
        {
            if (!ntfs::NtfsTruncateFile(*vol, h.ntfs_mft_ref, h.cursor))
                return u64(-1);
            PageCacheNoteBackingTruncate(HandleNtfsIdentity(h), nullptr, h.cursor);
            h.ntfs_size_bytes = h.cursor;
        }
        u64 wrote = 0;
        if (!ntfs::NtfsWriteFile(*vol, h.ntfs_mft_ref, h.cursor, src, len, &wrote))
            return u64(-1);
        PageCacheNoteBackingWrite(HandleNtfsIdentity(h), nullptr, h.cursor, src, wrote);
        h.cursor += wrote;
        if (h.cursor > h.ntfs_size_bytes)
            h.ntfs_size_bytes = h.cursor;
        if (!operation.CommitMutable(h))
            return u64(-1);
        ::duetos::core::RecordFsWrite(proc, wrote);
        return wrote;
    }

    const fat32::Volume* vol = fat32::Fat32Volume(h.fat32_volume_idx);
    if (vol == nullptr)
        return u64(-1);
    if (!RefreshFat32HandleEntry(vol, h))
        return u64(-1); // the path names another file now: never write it

    if (extend_past_eof && h.cursor > h.fat32_entry.size_bytes)
    {
        // Zero-extend to the write position first (FAT32 writers never
        // leave a hole). Identity-checked so a racing replace of the path
        // is never extended through this handle.
        if (h.fat32_entry.slot_pos == 0)
            return u64(-1);
        const BackingFileIdentity ext_id = BackingIdentityFat32(h.fat32_volume_idx, h.fat32_entry);
        fat32::DirEntry extended{};
        if (fat32::Fat32TruncateAtSlot(vol, h.fat32_entry.slot_pos, h.fat32_entry.slot_gen, h.cursor) < 0 ||
            !fat32::Fat32EntryAtSlot(vol, h.fat32_entry.slot_pos, h.fat32_entry.slot_gen, &extended))
            return u64(-1);
        PageCacheNoteBackingTruncate(ext_id, h.fat32_path, h.cursor);
        CopyDirEntry(h.fat32_entry, extended);
    }

    const u64 size = h.fat32_entry.size_bytes;
    // Overflow-safe: if `h.cursor + len` wraps u64 we'd mis-classify
    // a humongous write as an in-place fast-path write. The cursor is
    // bounded by FAT32's 4 GiB file-size cap, but `len` is the
    // user-supplied count and can be u64-max. Use subtractive form.
    if (len > (u64(-1) - h.cursor))
        return u64(-1);
    const u64 end = h.cursor + len;

    // In-place fast path: write entirely within the existing file.
    // Avoids the per-call ResolveParentDir walk Fat32WriteAtPath
    // does. Writes that grow the file fall through to the
    // path-resolved growing write below.
    if (end <= size)
    {
        const i64 wrote = fat32::Fat32WriteInPlace(vol, &h.fat32_entry, h.cursor, src, len);
        if (wrote < 0)
            return u64(-1);
        PageCacheNoteBackingWrite(BackingIdentityFat32(h.fat32_volume_idx, h.fat32_entry), h.fat32_path, h.cursor, src,
                                  u64(wrote));
        h.cursor += u64(wrote);
        if (!operation.CommitMutable(h))
            return u64(-1);
        ::duetos::core::RecordFsWrite(proc, u64(wrote));
        return u64(wrote);
    }

    // Growing write — extends past EOF. Needs a path so the
    // FAT32 layer can patch the parent dir entry's size after
    // chaining a new cluster. The path was stamped at open /
    // create time; if it's empty we don't have one (path was
    // longer than the bounded buffer), so we cap the write at
    // the in-place region and return the short count.
    if (h.fat32_path[0] == '\0')
    {
        if (h.cursor >= size)
            return u64(-1);
        const u64 take = size - h.cursor;
        const i64 wrote = fat32::Fat32WriteInPlace(vol, &h.fat32_entry, h.cursor, src, take);
        if (wrote < 0)
            return u64(-1);
        PageCacheNoteBackingWrite(BackingIdentityFat32(h.fat32_volume_idx, h.fat32_entry), h.fat32_path, h.cursor, src,
                                  u64(wrote));
        h.cursor += u64(wrote);
        if (!operation.CommitMutable(h))
            return u64(-1);
        ::duetos::core::RecordFsWrite(proc, u64(wrote));
        return u64(wrote);
    }

    i64 wrote = -1;
    if (h.fat32_entry.slot_pos != 0)
    {
        // By identity: overwrite the in-file part in place, append the rest
        // (h.cursor <= size: a past-EOF position was zero-extended above).
        // The path may name another file by now (rename while open).
        const u64 in_file = (h.cursor < size) ? size - h.cursor : 0;
        u64 done = 0;
        if (in_file != 0)
        {
            const i64 in_place = fat32::Fat32WriteInPlace(vol, &h.fat32_entry, h.cursor, src, in_file);
            if (in_place < 0)
                return u64(-1);
            done = u64(in_place);
        }
        if (done == in_file)
        {
            const i64 appended = fat32::Fat32AppendAtSlot(vol, h.fat32_entry.slot_pos, h.fat32_entry.slot_gen,
                                                          static_cast<const u8*>(src) + done, len - done);
            if (appended >= 0)
                done += u64(appended);
            else if (done == 0)
                return u64(-1);
        }
        wrote = static_cast<i64>(done);
    }
    else
    {
        wrote = fat32::Fat32WriteAtPath(vol, h.fat32_path, h.cursor, src, len);
    }
    if (wrote < 0)
        return u64(-1);
    const u64 write_at = h.cursor;
    h.cursor += u64(wrote);
    // Refresh the cached DirEntry size — the on-disk record got patched by
    // the growing write, but our snapshot still reads the pre-grow value.
    // Without this, a follow-up SeekForProcess(SEEK_END) on the same handle
    // returns the stale size and subsequent reads stop early.
    fat32::DirEntry refreshed;
    if (h.fat32_entry.slot_pos != 0)
    {
        if (fat32::Fat32EntryAtSlot(vol, h.fat32_entry.slot_pos, h.fat32_entry.slot_gen, &refreshed))
            CopyDirEntry(h.fat32_entry, refreshed);
    }
    else if (fat32::Fat32LookupPath(vol, h.fat32_path, &refreshed))
    {
        CopyDirEntry(h.fat32_entry, refreshed);
    }
    // Identity is the directory slot + generation (unchanged by growth).
    PageCacheNoteBackingWrite(BackingIdentityFat32(h.fat32_volume_idx, h.fat32_entry), h.fat32_path, write_at, src,
                              u64(wrote));
    if (!operation.CommitMutable(h))
        return u64(-1);
    ::duetos::core::RecordFsWrite(proc, u64(wrote));
    return u64(wrote);
}

u64 WriteForProcess(::duetos::core::Process* proc, u64 handle, const void* src, u64 len)
{
    return WriteForProcessImpl(proc, handle, src, len, nullptr);
}

u64 WriteAtForProcess(::duetos::core::Process* proc, u64 handle, const void* src, u64 len, u64 position)
{
    return WriteForProcessImpl(proc, handle, src, len, &position);
}

u64 TruncateForProcess(::duetos::core::Process* proc, u64 handle, i64 new_size)
{
    using ::duetos::core::Process;
    if (proc == nullptr)
        return u64(-1);
    HandleOperation operation(proc, handle);
    if (!operation.IsValid())
        return u64(-1);
    Process::Win32FileHandle h = operation.Snapshot();
    if (!Win32FileAccessAllows(h.granted_access, kWin32FileNeedWrite))
        return u64(-1); // SetEndOfFile needs write access (S5)

    if (h.is_canary)
    {
        ::duetos::security::CanaryTrip("<by-handle>", "truncate-existing");
        return u64(-1);
    }

    if (h.kind == Process::FsBackingKind::Ntfs)
    {
        ntfs::Volume* vol = ntfs::NtfsVolumeByHandleMutable(h.ntfs_block_handle);
        if (vol == nullptr || !ntfs::NtfsVolumeIsWritable(vol) || !NtfsHandleRecordIsLive(*vol, h))
            return u64(-1);
        const u64 target_size = (new_size < 0) ? h.cursor : static_cast<u64>(new_size);
        if (!ntfs::NtfsTruncateFile(*vol, h.ntfs_mft_ref, target_size))
            return u64(-1);
        PageCacheNoteBackingTruncate(HandleNtfsIdentity(h), nullptr, target_size);
        h.ntfs_size_bytes = target_size;
        if (!operation.CommitMutable(h))
            return u64(-1);
        return 0;
    }

    if (h.kind != Process::FsBackingKind::Fat32)
        return u64(-1);

    const fat32::Volume* vol = fat32::Fat32Volume(h.fat32_volume_idx);
    if (vol == nullptr || h.fat32_entry.slot_pos == 0)
        return u64(-1);

    const u64 target_size = (new_size < 0) ? h.cursor : static_cast<u64>(new_size);
    if (!RefreshFat32HandleEntry(vol, h))
        return u64(-1); // the path names another file now: never truncate it
    // Pre-truncate identity: a shrink to 0 frees the chain and retires the
    // slot generation; the cached pages of the old generation are zeroed.
    const BackingFileIdentity before = BackingIdentityFat32(h.fat32_volume_idx, h.fat32_entry);
    // Resolve + truncate by identity under one volume-lock hold: the handle's
    // own file even if renamed since, never a file that took its path.
    fat32::DirEntry refreshed{};
    if (fat32::Fat32TruncateAtSlot(vol, h.fat32_entry.slot_pos, h.fat32_entry.slot_gen, target_size) < 0 ||
        !fat32::Fat32EntryAtSlot(vol, h.fat32_entry.slot_pos, h.fat32_entry.slot_gen, &refreshed))
        return u64(-1);
    PageCacheNoteBackingTruncate(before, h.fat32_path, target_size);

    // This handle follows the file to its (possibly new) slot generation.
    if (refreshed.slot_pos == h.fat32_entry.slot_pos)
        CopyDirEntry(h.fat32_entry, refreshed);
    else
        h.fat32_entry.size_bytes = static_cast<u32>(target_size);

    if (!operation.CommitMutable(h))
        return u64(-1);
    return 0;
}

u64 CreateForProcess(::duetos::core::Process* proc, const char* path, const void* init_bytes, u64 init_len)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    using ::duetos::core::Process;
    if (proc == nullptr || path == nullptr)
        return u64(-1);
    if (init_len > 0 && init_bytes == nullptr)
        return u64(-1);

    u32 disk_idx = 0;
    char disk_rest[kPathMax];
    u32 duet_handle = 0;
    char duet_sub[kPathMax];
    if (ParseDuetFsPathForOp(proc, path, false, &duet_handle, duet_sub))
    {
        // Canary wall + persistence-drop detector: mirror the FAT32 create
        // path so a ransomware or persistence dropper cannot bypass either
        // gate by targeting a DuetFS mount instead of /disk/*.
        if (::duetos::security::CanaryCheck(duet_sub, "create"))
            return u64(-1);
        if (::duetos::security::PersistenceCheck(duet_sub, "create"))
            return u64(-1);

        HandleReservation reservation(proc);
        if (!reservation.IsValid())
            return u64(-1);
        const auto dev = DuetFsDeviceFor(duet_handle);
        u32 new_id = 0;
        const u64 sub_len = PathLen(duet_sub);
        const u32 st = duetfs_create_path(&dev, reinterpret_cast<const u8*>(duet_sub), sub_len + 1,
                                          duetos::fs::duetfs::kKindFile, &new_id);
        if (st != duetos::fs::duetfs::kStatusOk)
        {
            SerialWrite("[fs/route] create: duetfs_create_path failed st=");
            SerialWriteHex(st);
            SerialWrite("\n");
            return u64(-1);
        }
        if (init_len > 0 && init_bytes != nullptr)
        {
            usize wrote = 0;
            const u32 wst = duetfs_write_at(&dev, new_id, 0, init_bytes, init_len, &wrote);
            if (wst != duetos::fs::duetfs::kStatusOk || wrote != init_len)
            {
                // Roll back the create — leaves the FS in its pre-call state.
                (void)DuetFsUnlinkPathTracked(&dev, duet_handle, reinterpret_cast<const u8*>(duet_sub), sub_len + 1);
                return u64(-1);
            }
        }
        Process::Win32FileHandle dh{};
        dh.named_pipe_registry_slot = -1;
        dh.kind = Process::FsBackingKind::DuetFs;
        dh.ramfs_node = nullptr;
        dh.fat32_volume_idx = 0;
        dh.duetfs_block_handle = duet_handle;
        dh.duetfs_node_id = new_id;
        dh.duetfs_generation = duetos::fs::duetfs::DuetFsNodeGeneration(duet_handle, new_id);
        dh.duetfs_size_bytes = init_len;
        dh.cursor = 0;
        dh.is_canary = ::duetos::security::CanaryMatchesPath(duet_sub);
        (void)CopyPathInto(dh.fat32_path, nullptr);
        const u64 handle = reservation.Publish(dh);
        if (handle == u64(-1))
        {
            (void)DuetFsUnlinkPathTracked(&dev, duet_handle, reinterpret_cast<const u8*>(duet_sub), sub_len + 1);
            return u64(-1);
        }
        if (init_len > 0)
            ::duetos::core::RecordFsWrite(proc, init_len);
        return handle;
    }
    u32 ntfs_handle = 0;
    char ntfs_sub[kPathMax];
    if (ParseNtfsPath(proc, path, &ntfs_handle, ntfs_sub))
    {
        if (::duetos::security::CanaryCheck(ntfs_sub, "create"))
            return u64(-1);
        if (::duetos::security::PersistenceCheck(ntfs_sub, "create"))
            return u64(-1);

        ntfs::Volume* vol = ntfs::NtfsVolumeByHandleMutable(ntfs_handle);
        if (vol == nullptr || !ntfs::NtfsVolumeIsWritable(vol))
            return u64(-1);

        HandleReservation reservation(proc);
        if (!reservation.IsValid())
            return u64(-1);

        u64 child_ref = 0;
        if (!ntfs::NtfsCreateFile(*vol, ntfs_sub, false, &child_ref))
            return u64(-1);

        if (init_len > 0 && init_bytes != nullptr)
        {
            u64 wrote = 0;
            if (!ntfs::NtfsWriteFile(*vol, child_ref, 0, init_bytes, init_len, &wrote) || wrote != init_len)
            {
                (void)ntfs::NtfsDeleteFile(*vol, ntfs_sub);
                return u64(-1);
            }
        }

        Process::Win32FileHandle nh{};
        nh.named_pipe_registry_slot = -1;
        nh.kind = Process::FsBackingKind::Ntfs;
        nh.ramfs_node = nullptr;
        nh.fat32_volume_idx = 0;
        nh.ntfs_block_handle = ntfs_handle;
        nh.ntfs_mft_ref = child_ref;
        nh.ntfs_sequence = NtfsRecordSequence(*vol, child_ref);
        nh.ntfs_size_bytes = init_len;
        nh.cursor = 0;
        nh.is_canary = ::duetos::security::CanaryMatchesPath(ntfs_sub);
        (void)CopyPathInto(nh.fat32_path, nullptr);
        const u64 handle = reservation.Publish(nh);
        if (handle == u64(-1))
        {
            (void)ntfs::NtfsDeleteFile(*vol, ntfs_sub);
            return u64(-1);
        }
        if (init_len > 0)
            ::duetos::core::RecordFsWrite(proc, init_len);
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Ntfs, ntfs_handle), ntfs_sub,
                                             ::duetos::fs::FsWatchMask::kCreate);
        return handle;
    }
    char rv_abs[kPathMax];
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs)))
    {
        if (::duetos::security::CanaryCheck(rv_abs, "create"))
            return u64(-1);
        if (::duetos::security::PersistenceCheck(rv_abs, "create"))
            return u64(-1);
        u64 pl = 0;
        while (rv_abs[pl] != '\0')
            ++pl;
        if (pl >= Process::Win32FileHandle::kRamVolPathCap)
            return u64(-1);
        HandleReservation reservation(proc);
        if (!reservation.IsValid())
            return u64(-1);
        if (!duetos::fs::RamVolCreate(rv_abs))
            return u64(-1);
        if (init_len > 0 && init_bytes != nullptr)
        {
            // RamVolCreate keeps an existing file, which may be mmapped:
            // note the write by the node it reached.
            duetos::u64 ram_node = 0;
            const i64 wrote = duetos::fs::RamVolWrite(rv_abs, 0, init_bytes, init_len, &ram_node);
            if (wrote < 0 || static_cast<u64>(wrote) != init_len)
            {
                (void)duetos::fs::RamVolUnlink(rv_abs);
                return u64(-1);
            }
            PageCacheNoteBackingWrite(BackingIdentityOf(Process::kLinuxFdBackingRamVol, 0, ram_node, 0), rv_abs, 0,
                                      init_bytes, init_len);
        }
        Process::Win32FileHandle rh{};
        rh.named_pipe_registry_slot = -1;
        rh.kind = Process::FsBackingKind::RamVol;
        rh.ramfs_node = nullptr;
        rh.fat32_volume_idx = 0;
        for (u64 i = 0; i <= pl; ++i)
            rh.ramvol_path[i] = rv_abs[i];
        rh.cursor = 0;
        rh.is_canary = false;
        (void)CopyPathInto(rh.fat32_path, nullptr);
        const u64 handle = reservation.Publish(rh);
        if (handle == u64(-1))
        {
            (void)duetos::fs::RamVolUnlink(rv_abs);
            return u64(-1);
        }
        if (init_len > 0)
            ::duetos::core::RecordFsWrite(proc, init_len);
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::RamVol, 0), rv_abs,
                                             ::duetos::fs::FsWatchMask::kCreate);
        return handle;
    }
    if (!ParseDiskPath(proc, path, &disk_idx, disk_rest))
    {
        SerialWrite("[fs/route] create: ramfs path rejected (read-only) \"");
        SerialWrite(path);
        SerialWrite("\"\n");
        return u64(-1);
    }

    // Canary wall: refuse the create if the path matches a
    // registered canary or a suspicious-extension pattern. Trip
    // happens BEFORE the on-disk plant — a ransomware that
    // tries to write its encrypted-output file dies before its
    // bytes ever land. CanaryCheck flags the calling task for
    // kill; we still return failure so the syscall reports
    // -1 to the caller (it'll be reaped before it sees the
    // return anyway, but the contract is consistent).
    if (::duetos::security::CanaryCheck(disk_rest, "create"))
        return u64(-1);
    // Persistence-drop detector. Default Advisory mode logs +
    // bumps the counter; Deny mode (escalated by the guard on
    // a security-critical event) kills the writer. Returns
    // true when we should short-circuit.
    if (::duetos::security::PersistenceCheck(disk_rest, "create"))
        return u64(-1);

    const fat32::Volume* vol = fat32::Fat32Volume(disk_idx);
    if (vol == nullptr)
    {
        SerialWrite("[fs/route] create: no fat32 volume idx=");
        SerialWriteHex(disk_idx);
        SerialWrite("\n");
        return u64(-1);
    }

    // Allocate the slot BEFORE the on-disk plant so a slot-table
    // failure doesn't leave a freshly-created file orphaned in
    // the directory. If the plant fails the slot returns to
    // FsBackingKind::None below.
    HandleReservation reservation(proc);
    if (!reservation.IsValid())
    {
        SerialWrite("[fs/route] create out-of-handles pid=");
        SerialWriteHex(proc->pid);
        SerialWrite("\n");
        return u64(-1);
    }
    Process::Win32FileHandle h{};
    h.named_pipe_registry_slot = -1;

    const i64 created = fat32::Fat32CreateAtPath(vol, disk_rest, init_bytes, init_len);
    if (created < 0)
    {
        SerialWrite("[fs/route] create: Fat32CreateAtPath failed path=\"");
        SerialWrite(disk_rest);
        SerialWrite("\"\n");
        return u64(-1);
    }

    // Re-look up the newly-planted entry to get the canonical
    // DirEntry (first_cluster + size populated by the FS) so the
    // handle's read/write paths can address it.
    fat32::DirEntry entry;
    ZeroDirEntry(entry);
    if (!fat32::Fat32LookupPath(vol, disk_rest, &entry))
    {
        SerialWrite("[fs/route] create: post-plant lookup miss \"");
        SerialWrite(disk_rest);
        SerialWrite("\"\n");
        // The on-disk create succeeded, but without a canonical DirEntry
        // the caller cannot receive a usable handle. Roll the plant back
        // so an internal lookup failure does not leak an orphaned file.
        if (!fat32::Fat32DeleteAtPath(vol, disk_rest))
        {
            SerialWrite("[fs/route] create: rollback delete failed \"");
            SerialWrite(disk_rest);
            SerialWrite("\"\n");
        }
        return u64(-1);
    }

    h.kind = Process::FsBackingKind::Fat32;
    h.ramfs_node = nullptr;
    h.fat32_volume_idx = disk_idx;
    CopyDirEntry(h.fat32_entry, entry);
    h.cursor = 0;
    // The create-path canary check ran above, before the plant —
    // any create that landed here got a clean verdict, so the
    // handle's is_canary is false. Stash it explicitly so the
    // write path doesn't read uninitialized state.
    h.is_canary = false;
    (void)CopyPathInto(h.fat32_path, disk_rest);
    // Ransomware-rate guard. Counts the create's init_bytes
    // payload toward the calling process's window — a typical
    // encrypt-loop is "create new file with encrypted contents"
    // followed by unlink-of-original, so the create surface
    // matters as much as the in-place write surface.
    if (init_len > 0)
        ::duetos::core::RecordFsWrite(proc, init_len);
    ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Fat32, disk_idx), disk_rest,
                                         ::duetos::fs::FsWatchMask::kCreate);
    const u64 handle = reservation.Publish(h);
    if (handle == u64(-1))
    {
        (void)fat32::Fat32DeleteAtPath(vol, disk_rest);
        return u64(-1);
    }
    SerialWrite("[fs/route] create ok pid=");
    SerialWriteHex(proc->pid);
    SerialWrite(" path=\"");
    SerialWrite(path);
    SerialWrite("\" backing=fat32 vol=");
    SerialWriteHex(disk_idx);
    SerialWrite(" handle=");
    SerialWriteHex(handle);
    SerialWrite(" size=");
    SerialWriteHex(entry.size_bytes);
    SerialWrite("\n");
    return handle;
}

u64 SeekForProcess(::duetos::core::Process* proc, u64 handle, i64 offset, u32 whence)
{
    using ::duetos::core::Process;
    if (proc == nullptr)
        return u64(-1);
    HandleOperation operation(proc, handle);
    if (!operation.IsValid())
        return u64(-1);
    Process::Win32FileHandle h = operation.Snapshot();
    const u64 size = HandleSize(h);
    u64 base = 0;
    switch (whence)
    {
    case 0:
        base = 0;
        break;
    case 1:
        base = h.cursor;
        break;
    case 2:
        base = size;
        break;
    default:
        return u64(-1);
    }
    h.cursor = ClampSeekPosition(base, size, offset);
    if (!operation.CommitMutable(h))
        return u64(-1);
    return h.cursor;
}

u64 FstatForProcess(::duetos::core::Process* proc, u64 handle, u64* out_size)
{
    using ::duetos::core::Process;
    if (proc == nullptr || out_size == nullptr)
        return u64(-1);
    HandleOperation operation(proc, handle);
    if (!operation.IsValid())
        return u64(-1);
    const Process::Win32FileHandle& h = operation.Snapshot();
    *out_size = HandleSize(h);
    return 0;
}

bool FileTimesForProcess(::duetos::core::Process* proc, u64 handle, file_times::FileTimesKey* key_out,
                         file_times::FileTimes* effective_out, u32 need_access)
{
    using ::duetos::core::Process;
    if (proc == nullptr || key_out == nullptr || effective_out == nullptr)
        return false;
    HandleOperation operation(proc, handle);
    if (!operation.IsValid())
        return false;
    const Process::Win32FileHandle& h = operation.Snapshot();
    if (need_access != 0 && !Win32FileAccessAllows(h.granted_access, need_access))
        return false; // e.g. SetFileTime without FILE_WRITE_ATTRIBUTES (S5)
    file_times::FileTimesKey key{};
    key.kind = static_cast<u32>(h.kind);
    u64 backend_time = 0;
    auto copy_path = [&key](const char* src, u64 cap) -> bool
    {
        u64 i = 0;
        for (; i < cap && src[i] != '\0'; ++i)
        {
            if (i + 1 >= file_times::kFileTimesPathCap)
                return false;
            key.path[i] = src[i];
        }
        key.path[i] = '\0';
        return i > 0;
    };
    switch (h.kind)
    {
    case Process::FsBackingKind::Fat32:
        key.volume = h.fat32_volume_idx;
        if (!copy_path(h.fat32_path, Process::Win32FileHandle::kFat32PathCap))
        {
            // Long FAT32 paths are not captured in the row; fall back to
            // the start cluster, which is unique per non-empty file.
            if (h.fat32_entry.first_cluster == 0)
                return false;
            key.id = h.fat32_entry.first_cluster;
        }
        backend_time = file_times::FatDateTimeToFiletime(h.fat32_entry.mtime_date, h.fat32_entry.mtime_time);
        break;
    case Process::FsBackingKind::RamVol:
        if (!copy_path(h.ramvol_path, Process::Win32FileHandle::kRamVolPathCap))
            return false;
        break;
    case Process::FsBackingKind::DuetFs:
        key.volume = h.duetfs_block_handle;
        key.id = h.duetfs_node_id;
        break;
    case Process::FsBackingKind::Ntfs:
        key.volume = h.ntfs_block_handle;
        key.id = h.ntfs_mft_ref;
        break;
    case Process::FsBackingKind::Ramfs:
        if (h.ramfs_node == nullptr)
            return false;
        key.id = reinterpret_cast<u64>(h.ramfs_node);
        break;
    default:
        return false; // pipes and reserved rows carry no file times
    }
    *key_out = key;
    file_times::FileTimes stored{};
    if (file_times::Get(key, &stored))
    {
        *effective_out = stored;
    }
    else
    {
        effective_out->creation = backend_time;
        effective_out->last_access = backend_time;
        effective_out->last_write = backend_time;
    }
    return true;
}

u64 CloseForProcess(::duetos::core::Process* proc, u64 handle)
{
    using ::duetos::core::Process;
    if (proc == nullptr)
        return 0;
    HandleSlotGuard operation_guard(proc, handle);
    if (!operation_guard.IsValid())
        return 0;
    Process::Win32FileHandle detached{};
    if (!::duetos::core::ProcessDetachWin32FileHandle(proc, handle, &detached))
        return 0;
    // The row is already empty and reusable here. Backing teardown may wake
    // tasks or free memory, so it deliberately happens after win32_file_lock.
    if (detached.kind == Process::FsBackingKind::Fat32)
    {
        // Detach withdrew this handle's hold on the file: if it was the last
        // holder of a file unlinked (or renamed) while open, free the orphan
        // chain / drop the forward now.
        fat32::Fat32ReapUnreferenced(fat32::Fat32Volume(detached.fat32_volume_idx));
    }
    if (detached.kind == Process::FsBackingKind::Pipe)
    {
        if (detached.pipe_is_write_end)
            ::duetos::ipc::PipeReleaseWrite(detached.pipe_pool_idx);
        else
            ::duetos::ipc::PipeReleaseRead(detached.pipe_pool_idx);
        // Server end of a named pipe: remove the exact registry entry and
        // release its always-owned opposite-end reservation. Any client has a
        // distinct fresh retain. Client ends and anonymous pipes keep slot ==
        // -1 and skip this hook.
        if (detached.named_pipe_registry_slot >= 0)
            ::duetos::ipc::NamedPipeOnServerClose(detached.named_pipe_registry_slot, detached.named_pipe_registry_gen);
    }
    return 0;
}

u64 DuplicateForChild(::duetos::core::Process* parent, u64 parent_handle, ::duetos::core::Process* child)
{
    using ::duetos::core::Process;
    if (parent == nullptr || child == nullptr)
        return 0;

    HandleOperation source_operation(parent, parent_handle);
    if (!source_operation.IsValid())
        return 0;

    Process::Win32FileReservation child_reservation{};
    if (!::duetos::core::ProcessReserveWin32FileHandle(child, &child_reservation))
        return 0;

    Process::Win32FileHandle candidate = source_operation.Snapshot();
    const Process::Win32FileHandle& source = candidate;
    bool valid = false;
    if (source.kind == Process::FsBackingKind::Pipe || source.kind == Process::FsBackingKind::Fat32 ||
        source.kind == Process::FsBackingKind::Ramfs || source.kind == Process::FsBackingKind::DuetFs ||
        source.kind == Process::FsBackingKind::Ntfs || source.kind == Process::FsBackingKind::RamVol)
    {
        valid = true;
    }

    if (!valid)
    {
        ::duetos::core::ProcessAbortWin32FileHandle(child, child_reservation);
        return 0;
    }

    // Inheritance duplicates the backing but not the open-file cursor in this
    // v0 ABI. Named-pipe registry ownership stays exclusively with the
    // original server handle; the child owns only one ordinary pipe end.
    candidate.cursor = 0;
    candidate.named_pipe_registry_slot = -1;
    candidate.named_pipe_registry_gen = 0;

    u64 child_handle = 0;
    if (!::duetos::core::ProcessPublishWin32FileHandle(child, child_reservation, candidate, &child_handle))
    {
        ::duetos::core::ProcessAbortWin32FileHandle(child, child_reservation);
        return 0;
    }
    if (candidate.kind == Process::FsBackingKind::Pipe && !source_operation.TransferPipeRetainToTable())
    {
        // Publication cannot reach this state: a live Pipe snapshot always
        // owns the retain transferred above. Do not route through normal close
        // here: the child row never acquired a backing reference, so releasing
        // one would steal the source/operation ref. Detach only the exact result
        // identity before it is returned; HandleOperation drops its own retain.
        Process::Win32FileHandle detached{};
        const bool detached_row = ::duetos::core::ProcessDetachWin32FileHandle(child, child_handle, &detached);
        KASSERT(detached_row, "fs/route", "failed to detach pipe row after retain-transfer invariant breach");
        return 0;
    }
    return child_handle;
}

// ---------------------------------------------------------------
// Mutation surface (unlink + rename). Cap-gated by the syscall
// layer; this facade performs the dispatch and the validation
// but no capability check.
//
// Routing rules:
//   - "/disk/<idx>/<rest>"      → fat32::Fat32{Delete,Rename}AtPath
//   - everything else           → false (ramfs is read-only;
//                                  tmpfs has its own shell-only
//                                  surface and isn't routed here
//                                  in v0)
// ---------------------------------------------------------------

bool UnlinkForProcess(::duetos::core::Process* proc, const char* path, bool* out_sharing_violation)
{
    if (out_sharing_violation != nullptr)
        *out_sharing_violation = false;
    if (proc == nullptr || path == nullptr || path[0] == '\0')
        return false;
    u32 duet_handle = 0;
    char duet_sub[kPathMax];
    if (ParseDuetFsPathForOp(proc, path, false, &duet_handle, duet_sub))
    {
        if (::duetos::security::CanaryCheck(duet_sub, "unlink"))
            return false;
        if (::duetos::security::PersistenceCheck(duet_sub, "unlink"))
            return false;
        const auto dev = DuetFsDeviceFor(duet_handle);
        const u64 sub_len = PathLen(duet_sub);
        if (DuetFsUnlinkPathTracked(&dev, duet_handle, reinterpret_cast<const u8*>(duet_sub), sub_len + 1) !=
            duetos::fs::duetfs::kStatusOk)
        {
            return false;
        }
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::DuetFs, duet_handle), duet_sub,
                                             ::duetos::fs::FsWatchMask::kDelete);
        return true;
    }
    u32 ntfs_handle = 0;
    char ntfs_sub[kPathMax];
    if (ParseNtfsPath(proc, path, &ntfs_handle, ntfs_sub))
    {
        if (::duetos::security::CanaryCheck(ntfs_sub, "unlink"))
            return false;
        if (::duetos::security::PersistenceCheck(ntfs_sub, "unlink"))
            return false;
        ntfs::Volume* vol = ntfs::NtfsVolumeByHandleMutable(ntfs_handle);
        if (vol == nullptr || !ntfs::NtfsVolumeIsWritable(vol))
            return false;
        ntfs::DirEntry entry{};
        if (!ntfs::NtfsLookupPath(*vol, ntfs_sub, &entry) || entry.is_directory)
            return false;
        if (!ntfs::NtfsDeleteFile(*vol, ntfs_sub))
            return false;
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Ntfs, ntfs_handle), ntfs_sub,
                                             ::duetos::fs::FsWatchMask::kDelete);
        return true;
    }
    char rv_abs[kPathMax];
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs)))
    {
        if (::duetos::security::CanaryCheck(rv_abs, "unlink"))
            return false;
        if (::duetos::security::PersistenceCheck(rv_abs, "unlink"))
            return false;
        if (!duetos::fs::RamVolUnlink(rv_abs))
            return false;
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::RamVol, 0), rv_abs,
                                             ::duetos::fs::FsWatchMask::kDelete);
        return true;
    }
    u32 idx = 0;
    char rest[kPathMax];
    if (!ParseDiskPath(proc, path, &idx, rest))
        return false;
    // Canary wall: refuse unlink of a canary path. Ransomware
    // typically deletes the original after writing the encrypted
    // copy, so the unlink surface is as important as create.
    if (::duetos::security::CanaryCheck(rest, "unlink"))
        return false;
    // Persistence-drop: deleting an autostart entry is a tell
    // (malware sometimes wipes alternative startup hooks). Note
    // it; in Deny mode the writer is killed.
    if (::duetos::security::PersistenceCheck(rest, "unlink"))
        return false;
    const fat32::Volume* v = fat32::Fat32Volume(idx);
    if (v == nullptr)
        return false;
    // Win32 sharing: refused while a handle lacks FILE_SHARE_DELETE; else the
    // open handles keep the file as an orphan until they close.
    const Win32Fat32MutateResult deleted = Win32Fat32DeleteChecked(v, rest);
    if (deleted != Win32Fat32MutateResult::Ok)
    {
        if (out_sharing_violation != nullptr)
            *out_sharing_violation = deleted == Win32Fat32MutateResult::SharingViolation;
        return false;
    }
    ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Fat32, idx), rest, ::duetos::fs::FsWatchMask::kDelete);
    return true;
}

bool StatPathForProcess(::duetos::core::Process* proc, const char* path, u64* out_size, bool* out_is_dir,
                        bool* out_read_only)
{
    if (out_read_only != nullptr)
        *out_read_only = false;
    if (proc == nullptr || path == nullptr || path[0] == '\0')
        return false;
    if (IsKernelPrivateRamVolPath(path))
        return false;

    const VfsNode node = VfsResolveForProcess(proc, path, kPathMax);
    if (VfsNodeIsValid(node))
    {
        if (node.backend == VfsBackend::RamVol && IsKernelPrivateRamVolPath(node.ramvol_path))
            return false;
        if (out_size != nullptr)
            *out_size = VfsNodeSize(node);
        if (out_is_dir != nullptr)
            *out_is_dir = VfsNodeIsDir(node);
        if (out_read_only != nullptr && node.backend == VfsBackend::DuetFs && node.duetfs_kind == duetfs::kKindFile)
        {
            // The resolve's lookup carried the mode; ask by node id only when
            // it did not (a jailed walk ending on a file).
            constexpr u32 kOwnerWrite = 0200;
            const u32 perm =
                node.duetfs_mode_known
                    ? node.duetfs_mode
                    : duetfs::DuetFsNodeModeOr(node.duetfs_block_handle, node.duetfs_node_id, duetfs::kModeDefaultFile);
            *out_read_only = (perm & kOwnerWrite) == 0;
        }
        return true;
    }

    // Legacy pre-mount `/disk/<idx>/...` compatibility fallback (strictly
    // disabled for custom VfsNode roots).
    u32 idx = 0;
    char rest[kPathMax];
    if (ParseDiskPath(proc, path, &idx, rest))
    {
        const fat32::Volume* v = fat32::Fat32Volume(idx);
        if (v == nullptr)
            return false;
        fat32::DirEntry e;
        if (!fat32::Fat32LookupPath(v, rest, &e))
            return false;
        if (out_size != nullptr)
            *out_size = e.size_bytes;
        if (out_is_dir != nullptr)
            *out_is_dir = (e.attributes & 0x10) != 0; // ATTR_DIRECTORY
        return true;
    }
    return false;
}

namespace
{
bool AllowRenameEndpoints(const char* src, const char* dst)
{
    // Canary wall: refuse rename if EITHER endpoint is a canary
    // / suspicious-extension target. Ransomware that does
    // "rename X to X.encrypted" trips the dst-side check; an
    // attacker masquerading "rename canary to something safe"
    // trips the src-side check.
    return !::duetos::security::CanaryCheck(src, "rename-src") && !::duetos::security::CanaryCheck(dst, "rename-dst") &&
           !::duetos::security::PersistenceCheck(src, "rename-src") &&
           !::duetos::security::PersistenceCheck(dst, "rename-dst");
}

void PublishRenameWatch(::duetos::fs::FsWatchVolume volume, const char* src, const char* dst)
{
    ::duetos::fs::FsWatchPublishOnVolume(volume, src, ::duetos::fs::FsWatchMask::kMovedFrom);
    ::duetos::fs::FsWatchPublishOnVolume(volume, dst, ::duetos::fs::FsWatchMask::kMovedTo);
}
} // namespace

bool RenameForProcess(::duetos::core::Process* proc, const char* src, const char* dst, bool* out_sharing_violation)
{
    if (out_sharing_violation != nullptr)
        *out_sharing_violation = false;
    if (proc == nullptr || src == nullptr || dst == nullptr || src[0] == '\0' || dst[0] == '\0')
        return false;
    u32 duet_src_h = 0;
    u32 duet_dst_h = 0;
    char duet_src_sub[kPathMax];
    char duet_dst_sub[kPathMax];
    if (ParseDuetFsPathForOp(proc, src, false, &duet_src_h, duet_src_sub) &&
        ParseDuetFsPathForOp(proc, dst, false, &duet_dst_h, duet_dst_sub))
    {
        if (!AllowRenameEndpoints(duet_src_sub, duet_dst_sub) || duet_src_h != duet_dst_h)
            return false;
        const auto dev = DuetFsDeviceFor(duet_src_h);
        const u64 s_len = PathLen(duet_src_sub);
        const u64 d_len = PathLen(duet_dst_sub);
        const u32 st = DuetFsRenameTracked(&dev, duet_src_h, reinterpret_cast<const u8*>(duet_src_sub), s_len + 1,
                                           reinterpret_cast<const u8*>(duet_dst_sub), d_len + 1);
        if (st != duetos::fs::duetfs::kStatusOk)
            return false;
        PublishRenameWatch(WatchVolume(VfsBackend::DuetFs, duet_src_h), duet_src_sub, duet_dst_sub);
        return true;
    }
    char rv_src[kPathMax];
    char rv_dst[kPathMax];
    if (ParseRamVolPath(proc, src, rv_src, sizeof(rv_src)) && ParseRamVolPath(proc, dst, rv_dst, sizeof(rv_dst)))
    {
        if (!AllowRenameEndpoints(rv_src, rv_dst) || !duetos::fs::RamVolRename(rv_src, rv_dst))
            return false;
        PublishRenameWatch(WatchVolume(VfsBackend::RamVol, 0), rv_src, rv_dst);
        return true;
    }
    u32 ntfs_src_h = 0;
    u32 ntfs_dst_h = 0;
    char ntfs_src_sub[kPathMax];
    char ntfs_dst_sub[kPathMax];
    if (ParseNtfsPath(proc, src, &ntfs_src_h, ntfs_src_sub) && ParseNtfsPath(proc, dst, &ntfs_dst_h, ntfs_dst_sub))
    {
        if (!AllowRenameEndpoints(ntfs_src_sub, ntfs_dst_sub) || ntfs_src_h != ntfs_dst_h)
            return false;
        ntfs::Volume* vol = ntfs::NtfsVolumeByHandleMutable(ntfs_src_h);
        if (vol == nullptr || !ntfs::NtfsVolumeIsWritable(vol))
            return false;
        if (!ntfs::NtfsRename(*vol, ntfs_src_sub, ntfs_dst_sub))
            return false;
        PublishRenameWatch(WatchVolume(VfsBackend::Ntfs, ntfs_src_h), ntfs_src_sub, ntfs_dst_sub);
        return true;
    }
    u32 src_idx = 0;
    u32 dst_idx = 0;
    char src_rest[kPathMax];
    char dst_rest[kPathMax];
    if (!ParseDiskPath(proc, src, &src_idx, src_rest))
        return false;
    if (!ParseDiskPath(proc, dst, &dst_idx, dst_rest))
        return false;
    if (!AllowRenameEndpoints(src_rest, dst_rest) || src_idx != dst_idx)
        return false; // cross-volume rename not supported in v0
    const fat32::Volume* v = fat32::Fat32Volume(src_idx);
    if (v == nullptr)
        return false;
    // Win32 sharing on the source and on a replaced destination; open
    // handles on the source follow the move (FAT32 forward table).
    const Win32Fat32MutateResult moved = Win32Fat32RenameChecked(v, src_rest, dst_rest);
    if (moved != Win32Fat32MutateResult::Ok)
    {
        if (out_sharing_violation != nullptr)
            *out_sharing_violation = moved == Win32Fat32MutateResult::SharingViolation;
        return false;
    }
    PublishRenameWatch(WatchVolume(VfsBackend::Fat32, src_idx), src_rest, dst_rest);
    return true;
}

// ---------------------------------------------------------------
// DuetFS-, RamVol-, and FAT32-backed metadata operations.
// Ramfs is read-only and returns false.
// ---------------------------------------------------------------

bool MkdirForProcess(::duetos::core::Process* proc, const char* path)
{
    if (proc == nullptr || path == nullptr || path[0] == '\0')
        return false;
    // DuetFS path: <duet-handle>:/sub/dir
    u32 duet_handle = 0;
    char duet_sub[kPathMax];
    if (ParseDuetFsPathForOp(proc, path, false, &duet_handle, duet_sub))
    {
        const auto dev = DuetFsDeviceFor(duet_handle);
        u32 new_id = 0;
        const u64 sub_len = PathLen(duet_sub);
        const u32 st = duetfs_create_path(&dev, reinterpret_cast<const u8*>(duet_sub), sub_len + 1,
                                          duetos::fs::duetfs::kKindDir, &new_id);
        if (st != duetos::fs::duetfs::kStatusOk)
            return false;
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::DuetFs, duet_handle), duet_sub,
                                             ::duetos::fs::FsWatchMask::kCreate | ::duetos::fs::FsWatchMask::kIsDir);
        return true;
    }
    u32 ntfs_handle = 0;
    char ntfs_sub[kPathMax];
    if (ParseNtfsPath(proc, path, &ntfs_handle, ntfs_sub))
    {
        if (::duetos::security::CanaryCheck(ntfs_sub, "mkdir"))
            return false;
        ntfs::Volume* vol = ntfs::NtfsVolumeByHandleMutable(ntfs_handle);
        if (vol == nullptr || !ntfs::NtfsVolumeIsWritable(vol))
            return false;
        if (!ntfs::NtfsCreateFile(*vol, ntfs_sub, true, nullptr))
            return false;
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Ntfs, ntfs_handle), ntfs_sub,
                                             ::duetos::fs::FsWatchMask::kCreate | ::duetos::fs::FsWatchMask::kIsDir);
        return true;
    }
    char rv_abs[kPathMax];
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs)))
    {
        if (::duetos::security::CanaryCheck(rv_abs, "mkdir"))
            return false;
        if (!duetos::fs::RamVolMkdir(rv_abs))
            return false;
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::RamVol, 0), rv_abs,
                                             ::duetos::fs::FsWatchMask::kCreate | ::duetos::fs::FsWatchMask::kIsDir);
        return true;
    }
    u32 disk_idx = 0;
    char disk_rest[kPathMax];
    if (!ParseDiskPath(proc, path, &disk_idx, disk_rest))
        return false;
    const fat32::Volume* vol = fat32::Fat32Volume(disk_idx);
    if (vol == nullptr)
        return false;
    if (!fat32::Fat32MkdirAtPath(vol, disk_rest))
    {
        arch::SerialWrite("[fs/route] mkdir: Fat32MkdirAtPath failed path=\"");
        arch::SerialWrite(disk_rest);
        arch::SerialWrite("\"\n");
        return false;
    }
    ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Fat32, disk_idx), disk_rest,
                                         ::duetos::fs::FsWatchMask::kCreate | ::duetos::fs::FsWatchMask::kIsDir);
    return true;
}

bool RmdirForProcess(::duetos::core::Process* proc, const char* path)
{
    if (proc == nullptr || path == nullptr || path[0] == '\0')
        return false;
    u32 duet_handle = 0;
    char duet_sub[kPathMax];
    if (ParseDuetFsPathForOp(proc, path, false, &duet_handle, duet_sub))
    {
        if (::duetos::security::CanaryCheck(duet_sub, "rmdir"))
            return false;
        const auto dev = DuetFsDeviceFor(duet_handle);
        const u64 sub_len = PathLen(duet_sub);
        if (DuetFsUnlinkPathTracked(&dev, duet_handle, reinterpret_cast<const u8*>(duet_sub), sub_len + 1) !=
            duetos::fs::duetfs::kStatusOk)
        {
            return false;
        }
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::DuetFs, duet_handle), duet_sub,
                                             ::duetos::fs::FsWatchMask::kDelete | ::duetos::fs::FsWatchMask::kIsDir);
        return true;
    }
    u32 ntfs_handle = 0;
    char ntfs_sub[kPathMax];
    if (ParseNtfsPath(proc, path, &ntfs_handle, ntfs_sub))
    {
        if (::duetos::security::CanaryCheck(ntfs_sub, "rmdir"))
            return false;
        ntfs::Volume* vol = ntfs::NtfsVolumeByHandleMutable(ntfs_handle);
        if (vol == nullptr || !ntfs::NtfsVolumeIsWritable(vol))
            return false;
        ntfs::DirEntry entry{};
        if (!ntfs::NtfsLookupPath(*vol, ntfs_sub, &entry) || !entry.is_directory)
            return false;
        if (!ntfs::NtfsDeleteFile(*vol, ntfs_sub))
            return false;
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Ntfs, ntfs_handle), ntfs_sub,
                                             ::duetos::fs::FsWatchMask::kDelete | ::duetos::fs::FsWatchMask::kIsDir);
        return true;
    }
    char rv_abs[kPathMax];
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs)))
    {
        if (::duetos::security::CanaryCheck(rv_abs, "rmdir"))
            return false;
        if (!duetos::fs::RamVolRmdir(rv_abs))
            return false;
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::RamVol, 0), rv_abs,
                                             ::duetos::fs::FsWatchMask::kDelete | ::duetos::fs::FsWatchMask::kIsDir);
        return true;
    }
    u32 disk_idx = 0;
    char disk_rest[kPathMax];
    if (!ParseDiskPath(proc, path, &disk_idx, disk_rest))
        return false;
    if (::duetos::security::CanaryCheck(disk_rest, "rmdir"))
        return false;
    const fat32::Volume* vol = fat32::Fat32Volume(disk_idx);
    if (vol == nullptr)
        return false;
    if (!fat32::Fat32RmdirAtPath(vol, disk_rest))
        return false;
    ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Fat32, disk_idx), disk_rest,
                                         ::duetos::fs::FsWatchMask::kDelete | ::duetos::fs::FsWatchMask::kIsDir);
    return true;
}

bool TruncateForProcess(::duetos::core::Process* proc, const char* path, u64 new_size)
{
    if (proc == nullptr || path == nullptr || path[0] == '\0')
        return false;
    u32 duet_handle = 0;
    char duet_sub[kPathMax];
    char duet_expanded[kPathMax];
    if (ParseDuetFsPathForOp(proc, path, true, &duet_handle, duet_sub, &duet_expanded))
    {
        if (::duetos::security::CanaryCheck(duet_sub, "truncate"))
            return false;
        if (::duetos::security::PersistenceCheck(duet_sub, "truncate"))
            return false;
        const VfsNode resolved = VfsResolveForProcess(proc, duet_expanded, kPathMax);
        if (resolved.backend != VfsBackend::DuetFs || resolved.duetfs_kind != duetos::fs::duetfs::kKindFile)
        {
            return false;
        }
        // DuetFS sizes end at kMaxFileBytes (u32): narrowing 4 GiB would
        // truncate to 0.
        if (new_size > duetos::fs::duetfs::kMaxFileBytes)
            return false;
        const auto dev = DuetFsDeviceFor(resolved.duetfs_block_handle);
        if (duetfs_truncate(&dev, resolved.duetfs_node_id, static_cast<u32>(new_size)) != duetos::fs::duetfs::kStatusOk)
            return false;
        PageCacheNoteBackingTruncate(
            BackingIdentityOf(
                ::duetos::core::Process::kLinuxFdBackingDuetFs, resolved.duetfs_block_handle, resolved.duetfs_node_id,
                duetos::fs::duetfs::DuetFsNodeGeneration(resolved.duetfs_block_handle, resolved.duetfs_node_id)),
            nullptr, new_size);
        return true;
    }
    u32 ntfs_handle = 0;
    char ntfs_sub[kPathMax];
    if (ParseNtfsPath(proc, path, &ntfs_handle, ntfs_sub))
    {
        if (::duetos::security::CanaryCheck(ntfs_sub, "truncate"))
            return false;
        if (::duetos::security::PersistenceCheck(ntfs_sub, "truncate"))
            return false;
        ntfs::Volume* vol = ntfs::NtfsVolumeByHandleMutable(ntfs_handle);
        if (vol == nullptr || !ntfs::NtfsVolumeIsWritable(vol))
            return false;
        ntfs::DirEntry entry{};
        if (!ntfs::NtfsLookupPath(*vol, ntfs_sub, &entry) || entry.is_directory)
            return false;
        if (!static_cast<bool>(ntfs::NtfsTruncateFile(*vol, entry.mft_reference, new_size)))
            return false;
        PageCacheNoteBackingTruncate(
            BackingIdentityNtfs(ntfs_handle, NtfsFullMftReference(entry.mft_reference, entry.sequence)), nullptr,
            new_size);
        return true;
    }
    char rv_abs[kPathMax];
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs)))
    {
        if (::duetos::security::CanaryCheck(rv_abs, "truncate"))
            return false;
        if (::duetos::security::PersistenceCheck(rv_abs, "truncate"))
            return false;
        duetos::u64 ram_node = 0;
        if (!duetos::fs::RamVolTruncate(rv_abs, new_size, &ram_node))
            return false;
        PageCacheNoteBackingTruncate(BackingIdentityOf(::duetos::core::Process::kLinuxFdBackingRamVol, 0, ram_node, 0),
                                     rv_abs, new_size);
        return true;
    }
    u32 disk_idx = 0;
    char disk_rest[kPathMax];
    if (!ParseDiskPath(proc, path, &disk_idx, disk_rest))
        return false;
    if (::duetos::security::CanaryCheck(disk_rest, "truncate"))
        return false;
    if (::duetos::security::PersistenceCheck(disk_rest, "truncate"))
        return false;
    const fat32::Volume* vol = fat32::Fat32Volume(disk_idx);
    if (vol == nullptr)
        return false;
    // Identity captured under the same volume-lock hold as the truncate.
    fat32::DirEntry before{};
    if (fat32::Fat32TruncateChecked(vol, disk_rest, 0, 0, new_size, &before, nullptr) != fat32::Fat32CheckedStatus::Ok)
        return false;
    PageCacheNoteBackingTruncate(BackingIdentityFat32(disk_idx, before), disk_rest, new_size);
    return true;
}

bool SymlinkForProcess(::duetos::core::Process* proc, const char* path, const char* target)
{
    if (proc == nullptr || path == nullptr || target == nullptr || path[0] == '\0' || target[0] == '\0')
        return false;
    char rv_abs[kPathMax];
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs)))
    {
        if (::duetos::security::CanaryCheck(rv_abs, "symlink"))
            return false;
        if (!duetos::fs::RamVolSymlink(rv_abs, target))
            return false;
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::RamVol, 0), rv_abs,
                                             ::duetos::fs::FsWatchMask::kCreate);
        return true;
    }
    u32 duet_handle = 0;
    char duet_sub[kPathMax];
    if (!ParseDuetFsPathForOp(proc, path, false, &duet_handle, duet_sub))
        return false;
    const auto dev = DuetFsDeviceFor(duet_handle);
    u32 new_id = 0;
    const u64 sub_len = PathLen(duet_sub);
    const u64 tgt_len = PathLen(target);
    const u32 st = duetfs_create_symlink(&dev, reinterpret_cast<const u8*>(duet_sub), sub_len + 1,
                                         reinterpret_cast<const u8*>(target), tgt_len + 1, &new_id);
    if (st != duetos::fs::duetfs::kStatusOk)
        return false;
    ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::DuetFs, duet_handle), duet_sub,
                                         ::duetos::fs::FsWatchMask::kCreate);
    return true;
}

bool LinkForProcess(::duetos::core::Process* proc, const char* existing_path, const char* new_path)
{
    if (proc == nullptr || existing_path == nullptr || new_path == nullptr || existing_path[0] == '\0' ||
        new_path[0] == '\0')
        return false;
    u32 e_handle = 0;
    u32 n_handle = 0;
    char e_sub[kPathMax];
    char n_sub[kPathMax];
    if (!ParseDuetFsPathForOp(proc, existing_path, false, &e_handle, e_sub) ||
        !ParseDuetFsPathForOp(proc, new_path, false, &n_handle, n_sub))
        return false;
    if (e_handle != n_handle)
        return false; // cross-volume link unsupported
    const auto dev = DuetFsDeviceFor(e_handle);
    const u64 e_len = PathLen(e_sub);
    const u64 n_len = PathLen(n_sub);
    const u32 st =
        duetfs_link(&dev, reinterpret_cast<const u8*>(e_sub), e_len + 1, reinterpret_cast<const u8*>(n_sub), n_len + 1);
    return st == duetos::fs::duetfs::kStatusOk;
}

u64 ReadlinkForProcess(::duetos::core::Process* proc, const char* path, char* dst, u64 dst_max)
{
    if (proc == nullptr || path == nullptr || dst == nullptr || dst_max == 0 || path[0] == '\0')
        return u64(-1);
    char rv_abs[kPathMax];
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs)))
    {
        const i64 got = duetos::fs::RamVolReadlink(rv_abs, dst, dst_max);
        return (got < 0) ? u64(-1) : static_cast<u64>(got);
    }
    u32 duet_handle = 0;
    char duet_sub[kPathMax];
    char duet_expanded[kPathMax];
    if (!ParseDuetFsPathForOp(proc, path, false, &duet_handle, duet_sub, &duet_expanded))
        return u64(-1);
    const VfsNode resolved = VfsResolveForProcess(proc, duet_expanded, kPathMax);
    if (resolved.backend != VfsBackend::DuetFs || resolved.duetfs_kind != duetos::fs::duetfs::kKindSymlink)
        return u64(-1);
    const auto dev = DuetFsDeviceFor(resolved.duetfs_block_handle);
    // Reserve one byte for NUL — duetfs_readlink writes raw bytes,
    // so we cap the read to dst_max - 1.
    usize copied = 0;
    if (duetfs_readlink(&dev, resolved.duetfs_node_id, dst, dst_max - 1, &copied) != duetos::fs::duetfs::kStatusOk)
        return u64(-1);
    if (copied >= dst_max)
        copied = dst_max - 1;
    dst[copied] = '\0';
    return static_cast<u64>(copied);
}

// ---------------------------------------------------------------
// SelfTest: open /disk/0/HELLO.TXT through the routing facade,
// verify the bytes match what the FAT32 image builder seeded.
// HELLO.TXT is the canonical test artifact — the existing
// `Fat32SelfTest` already proves it round-trips through
// `Fat32ReadFile`; this test asserts the routing layer surfaces
// the same content via the Win32-handle API.
// ---------------------------------------------------------------

void SelfTest()
{
    KLOG_TRACE_SCOPE("fs/route", "SelfTest");
    file_times::SelfTest();
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    using ::duetos::core::Process;

    constexpr i64 kI64Min = (-9223372036854775807LL - 1);
    constexpr i64 kI64Max = 9223372036854775807LL;
    constexpr u64 kU64Max = ~0ULL;
    if (ClampSeekPosition(0, 100, kI64Min) != 0 || ClampSeekPosition(50, 100, kI64Min) != 0 ||
        ClampSeekPosition(50, 100, kI64Max) != 100 || ClampSeekPosition(kU64Max, kU64Max, -1) != kU64Max - 1 ||
        ClampSeekPosition(kU64Max, kU64Max, kI64Min) != 0x7FFFFFFFFFFFFFFFULL ||
        ClampSeekPosition(0, kU64Max, kI64Max) != static_cast<u64>(kI64Max))
    {
        ::duetos::core::Panic("fs/route", "Seek clamp extreme-value regression");
    }

    if (fat32::Fat32VolumeCount() == 0)
    {
        SerialWrite("[fs/route-selftest] SKIP (no fat32 volumes registered)\n");
        return;
    }

    // Under a hypervisor, the routing self-test's open / read /
    // seek / write / close cycles each round-trip through the
    // emulated NVMe / AHCI front-end and dominate the boot smoke
    // wall clock. The ownership self-test already covers FAT32
    // read/write on a RAM-backed format fixture; the full physical-
    // disk route remains a bare-metal-only diagnostic.
    if (::duetos::arch::IsEmulator() || ::duetos::core::BootNoDiskWrite())
    {
        SerialWrite(::duetos::core::BootNoDiskWrite()
                        ? "[fs/route-selftest] no-disk-write=1 active — skipping read/write phases (probe only)\n"
                        : "[fs/route-selftest] emulator detected — skipping read/write phases (probe only)\n");
        return;
    }

    // Synthesise a thin Process so we can exercise the per-process
    // handle table without dragging the spawn pipeline in. Only the
    // fields the routing layer reads are populated.
    static Process s_test_proc = {};
    s_test_proc.pid = 0xFEEDU;
    s_test_proc.root = RamfsTrustedRoot();
    for (u32 i = 0; i < Process::kWin32HandleCap; ++i)
    {
        s_test_proc.win32_handles[i].kind = Process::FsBackingKind::None;
        s_test_proc.win32_handles[i].ramfs_node = nullptr;
        s_test_proc.win32_handles[i].fat32_volume_idx = 0;
        s_test_proc.win32_handles[i].cursor = 0;
    }

    const u64 handle = OpenForProcess(&s_test_proc, "/disk/0/HELLO.TXT", Win32FileAccessLegacy());
    if (handle == u64(-1))
    {
        SerialWrite("[fs/route-selftest] FAIL: open /disk/0/HELLO.TXT\n");
        ::duetos::core::Panic("fs/route", "SelfTest open failed");
    }

    // Expected content: image builder seeds HELLO.TXT with
    // "hello from fat32\n" (17 bytes — see
    // tools/qemu/make-gpt-image.py FAT_FILE_BODY). The existing
    // `Fat32SelfTest` runs BEFORE us and mutates the file:
    //   1. in-place rewrite restores bytes [0..5) to "hello"
    //      (lowercase) — same as the original prefix.
    //   2. append grows the file to 17 + 5000 = 5017 bytes,
    //      filling the tail with the A..Z pattern.
    // We assert the post-Fat32-test state: size is 17 + N for
    // some N>=0, and the first 17 bytes match the restored
    // "hello from fat32\n".
    u64 size = 0;
    if (FstatForProcess(&s_test_proc, handle, &size) != 0)
    {
        SerialWrite("[fs/route-selftest] FAIL: fstat\n");
        ::duetos::core::Panic("fs/route", "SelfTest fstat failed");
    }
    if (size < 17)
    {
        SerialWrite("[fs/route-selftest] FAIL: HELLO.TXT size=");
        SerialWriteHex(size);
        SerialWrite(" expected >= 17\n");
        ::duetos::core::Panic("fs/route", "SelfTest size below seed");
    }

    constexpr const char kExpected[] = "hello from fat32\n"; // image-builder seed (FAT_FILE_BODY)
    constexpr u64 kExpLen = sizeof(kExpected) - 1;
    char buf[32];
    for (u64 i = 0; i < sizeof(buf); ++i)
        buf[i] = 0;
    const u64 got = ReadForProcess(&s_test_proc, handle, buf, kExpLen);
    if (got != kExpLen)
    {
        SerialWrite("[fs/route-selftest] FAIL: read returned ");
        SerialWriteHex(got);
        SerialWrite(" want=");
        SerialWriteHex(kExpLen);
        SerialWrite("\n");
        ::duetos::core::Panic("fs/route", "SelfTest read length mismatch");
    }
    for (u64 i = 0; i < kExpLen; ++i)
    {
        if (buf[i] != kExpected[i])
        {
            SerialWrite("[fs/route-selftest] FAIL: byte ");
            SerialWriteHex(i);
            SerialWrite(" got=");
            SerialWriteHex(static_cast<u64>(static_cast<u8>(buf[i])));
            SerialWrite(" want=");
            SerialWriteHex(static_cast<u64>(static_cast<u8>(kExpected[i])));
            SerialWrite("\n");
            ::duetos::core::Panic("fs/route", "SelfTest byte mismatch");
        }
    }

    // Seek to EOF and verify a subsequent read returns 0 (true
    // end-of-file rather than zero-length-read on a fresh handle).
    if (SeekForProcess(&s_test_proc, handle, 0, /*END=*/2) != size)
    {
        SerialWrite("[fs/route-selftest] FAIL: seek to end\n");
        ::duetos::core::Panic("fs/route", "SelfTest seek end mismatch");
    }
    const u64 eof = ReadForProcess(&s_test_proc, handle, buf, sizeof(buf));
    if (eof != 0)
    {
        SerialWrite("[fs/route-selftest] FAIL: post-EOF read returned ");
        SerialWriteHex(eof);
        SerialWrite("\n");
        ::duetos::core::Panic("fs/route", "SelfTest EOF mismatch");
    }

    // Seek-rewind then re-read the prefix to prove SeekForProcess
    // works for fat32-backed handles.
    if (SeekForProcess(&s_test_proc, handle, 0, /*SET=*/0) != 0)
    {
        SerialWrite("[fs/route-selftest] FAIL: seek to 0\n");
        ::duetos::core::Panic("fs/route", "SelfTest seek failed");
    }
    char prefix[6];
    for (u64 i = 0; i < sizeof(prefix); ++i)
        prefix[i] = 0;
    const u64 got2 = ReadForProcess(&s_test_proc, handle, prefix, 5);
    if (got2 != 5 || prefix[0] != 'h' || prefix[4] != 'o')
    {
        SerialWrite("[fs/route-selftest] FAIL: post-seek prefix mismatch\n");
        ::duetos::core::Panic("fs/route", "SelfTest post-seek mismatch");
    }

    Process::Win32FileHandleIdentity handle_identity{};
    if (!::duetos::core::DecodeWin32FileHandle(handle, &handle_identity))
        ::duetos::core::Panic("fs/route", "SelfTest opaque handle decode failed");
    CloseForProcess(&s_test_proc, handle);
    const sync::IrqFlags handle_flags = sync::SpinLockAcquire(s_test_proc.win32_file_lock);
    const Process::FsBackingKind closed_kind = s_test_proc.win32_handles[handle_identity.slot].kind;
    sync::SpinLockRelease(s_test_proc.win32_file_lock, handle_flags);
    if (closed_kind != Process::FsBackingKind::None)
    {
        SerialWrite("[fs/route-selftest] FAIL: close did not free slot\n");
        ::duetos::core::Panic("fs/route", "SelfTest close did not free slot");
    }

    // Write + read-back round-trip on HELLO.TXT. Use uppercase
    // "HELLO" to mirror the existing Fat32SelfTest in-place pattern;
    // restore to lowercase at the end so the on-disk fixture matches
    // what the next boot would see (the image is rebuilt every run,
    // but a clean tail keeps the self-test deterministic on reruns
    // against a persistent disk).
    const u64 wh = OpenForProcess(&s_test_proc, "/disk/0/HELLO.TXT", Win32FileAccessLegacy());
    if (wh == u64(-1))
        ::duetos::core::Panic("fs/route", "SelfTest reopen for write failed");
    const char kUpper[5] = {'H', 'E', 'L', 'L', 'O'};
    if (WriteForProcess(&s_test_proc, wh, kUpper, 5) != 5)
    {
        SerialWrite("[fs/route-selftest] FAIL: write returned wrong count\n");
        ::duetos::core::Panic("fs/route", "SelfTest write count mismatch");
    }
    if (SeekForProcess(&s_test_proc, wh, 0, /*SET=*/0) != 0)
        ::duetos::core::Panic("fs/route", "SelfTest post-write seek failed");
    char vbuf[6];
    for (u64 i = 0; i < sizeof(vbuf); ++i)
        vbuf[i] = 0;
    if (ReadForProcess(&s_test_proc, wh, vbuf, 5) != 5 || vbuf[0] != 'H' || vbuf[4] != 'O')
    {
        SerialWrite("[fs/route-selftest] FAIL: post-write readback mismatch\n");
        ::duetos::core::Panic("fs/route", "SelfTest post-write readback");
    }
    // Restore so the on-disk content matches the seed prefix.
    if (SeekForProcess(&s_test_proc, wh, 0, /*SET=*/0) != 0)
        ::duetos::core::Panic("fs/route", "SelfTest restore seek failed");
    const char kLower[5] = {'h', 'e', 'l', 'l', 'o'};
    if (WriteForProcess(&s_test_proc, wh, kLower, 5) != 5)
        ::duetos::core::Panic("fs/route", "SelfTest restore write failed");
    CloseForProcess(&s_test_proc, wh);

    // Past-EOF write GROWS the file via Fat32WriteAtPath. Open
    // HELLO.TXT, seek to its end, append one byte, verify the
    // file grew + the new byte reads back.
    const u64 eh = OpenForProcess(&s_test_proc, "/disk/0/HELLO.TXT", Win32FileAccessLegacy());
    if (eh == u64(-1))
        ::duetos::core::Panic("fs/route", "SelfTest open-for-eof-write failed");
    u64 esize = 0;
    if (FstatForProcess(&s_test_proc, eh, &esize) != 0)
        ::duetos::core::Panic("fs/route", "SelfTest fstat-for-eof failed");
    if (SeekForProcess(&s_test_proc, eh, 0, /*END=*/2) != esize)
        ::duetos::core::Panic("fs/route", "SelfTest seek-end before eof-write failed");
    if (WriteForProcess(&s_test_proc, eh, "x", 1) != 1)
    {
        SerialWrite("[fs/route-selftest] FAIL: past-EOF growing write returned wrong count\n");
        ::duetos::core::Panic("fs/route", "SelfTest past-EOF growing write count");
    }
    u64 grown = 0;
    if (FstatForProcess(&s_test_proc, eh, &grown) != 0 || grown != esize + 1)
    {
        SerialWrite("[fs/route-selftest] FAIL: file did not grow after past-EOF write\n");
        ::duetos::core::Panic("fs/route", "SelfTest grown size mismatch");
    }
    if (SeekForProcess(&s_test_proc, eh, static_cast<i64>(esize), /*SET=*/0) != esize)
        ::duetos::core::Panic("fs/route", "SelfTest seek before grow-readback failed");
    char gbuf[2] = {0, 0};
    if (ReadForProcess(&s_test_proc, eh, gbuf, 1) != 1 || gbuf[0] != 'x')
    {
        SerialWrite("[fs/route-selftest] FAIL: grown byte didn't read back\n");
        ::duetos::core::Panic("fs/route", "SelfTest grown byte readback");
    }
    // Restore HELLO.TXT to its seed length so subsequent
    // self-tests on the same volume aren't perturbed.
    if (fat32::Fat32TruncateAtPath(fat32::Fat32Volume(0), "/HELLO.TXT", esize) != static_cast<i64>(esize))
    {
        SerialWrite("[fs/route-selftest] WARN: cleanup truncate of HELLO.TXT failed\n");
    }
    CloseForProcess(&s_test_proc, eh);

    // Create + write + readback + delete a brand-new file. The
    // path is unique per boot so a persistent disk doesn't collide
    // across runs — though the FAT32 image is rebuilt each boot in
    // the QEMU smoke today.
    const char* new_path = "/disk/0/RTNEW.TXT";
    const char kSeed[7] = {'r', 'o', 'u', 't', 'i', 'n', 'g'};
    const u64 ch = CreateForProcess(&s_test_proc, new_path, kSeed, 7);
    if (ch == u64(-1))
    {
        SerialWrite("[fs/route-selftest] FAIL: create RTNEW.TXT\n");
        ::duetos::core::Panic("fs/route", "SelfTest create failed");
    }
    u64 csz = 0;
    if (FstatForProcess(&s_test_proc, ch, &csz) != 0 || csz != 7)
    {
        SerialWrite("[fs/route-selftest] FAIL: created file size != 7\n");
        ::duetos::core::Panic("fs/route", "SelfTest created size mismatch");
    }
    char rbuf[8];
    for (u64 i = 0; i < sizeof(rbuf); ++i)
        rbuf[i] = 0;
    if (ReadForProcess(&s_test_proc, ch, rbuf, 7) != 7 || rbuf[0] != 'r' || rbuf[6] != 'g')
    {
        SerialWrite("[fs/route-selftest] FAIL: created file readback mismatch\n");
        ::duetos::core::Panic("fs/route", "SelfTest created readback mismatch");
    }
    CloseForProcess(&s_test_proc, ch);

    // Tidy up so reruns find a clean tree. Delete uses the
    // existing Fat32 path-CRUD API directly — the routing layer
    // doesn't expose Delete in this slice (it would just be a
    // syscall thunk — Fat32 already has the implementation).
    if (!fat32::Fat32DeleteAtPath(fat32::Fat32Volume(0), "/RTNEW.TXT"))
    {
        SerialWrite("[fs/route-selftest] WARN: cleanup delete of RTNEW.TXT failed\n");
        // not fatal — the disk is rebuilt each boot
    }

    SerialWrite("[fs/route-selftest] PASS (open + read + EOF + seek + close + write + create + readback "
                "on /disk/0/HELLO.TXT and /disk/0/RTNEW.TXT)\n");
}

void RamVolFdSelfTest()
{
    using arch::SerialWrite;
    using ::duetos::core::Process;

    auto fail = [&](const char* why)
    {
        SerialWrite("[fs/route-ramvol-selftest] FAIL (");
        SerialWrite(why);
        SerialWrite(")\n");
        (void)duetos::fs::RamVolUnlink("/run/fdtest");
    };

    if (!duetos::fs::RamVolCreate("/run/fdtest"))
    {
        return fail("create");
    }

    static Process p = {};
    p.pid = 0xFEEEU;
    p.root = RamfsTrustedRoot();
    for (u32 i = 0; i < Process::kWin32HandleCap; ++i)
    {
        p.win32_handles[i].kind = Process::FsBackingKind::None;
        p.win32_handles[i].ramfs_node = nullptr;
        p.win32_handles[i].fat32_volume_idx = 0;
        p.win32_handles[i].cursor = 0;
    }

    const char msg[] = "ramvol-fd-roundtrip";
    const u64 mlen = sizeof(msg) - 1;

    u64 h = OpenForProcess(&p, "/run/fdtest", Win32FileAccessLegacy());
    if (h == u64(-1))
    {
        return fail("open");
    }
    if (WriteForProcess(&p, h, msg, mlen) != mlen)
    {
        CloseForProcess(&p, h);
        return fail("write");
    }
    u64 sz = 0;
    if (FstatForProcess(&p, h, &sz) != 0 || sz != mlen)
    {
        CloseForProcess(&p, h);
        return fail("fstat size");
    }
    CloseForProcess(&p, h);

    // Reopen so the cursor restarts at 0 (avoids depending on a
    // particular SEEK_* whence constant — keeps the test minimal).
    h = OpenForProcess(&p, "/run/fdtest", Win32FileAccessLegacy());
    if (h == u64(-1))
    {
        return fail("reopen");
    }
    char buf[32];
    const u64 got = ReadForProcess(&p, h, buf, sizeof(buf));
    CloseForProcess(&p, h);
    if (got != mlen)
    {
        return fail("read len");
    }
    for (u64 i = 0; i < mlen; ++i)
    {
        if (buf[i] != msg[i])
        {
            return fail("read mismatch");
        }
    }

    // S5: a read-only open (GENERIC_READ) refuses writes and truncation;
    // item 7: positional transfers leave the cursor alone.
    h = OpenForProcess(&p, "/run/fdtest", Win32FileAccessNormalize(kGenericRead));
    if (h == u64(-1))
    {
        return fail("read-only open");
    }
    if (WriteForProcess(&p, h, msg, 1) != u64(-1) || WriteAtForProcess(&p, h, msg, 1, 0) != u64(-1) ||
        TruncateForProcess(&p, h, 0) != u64(-1))
    {
        CloseForProcess(&p, h);
        return fail("read-only handle wrote");
    }
    char at[4] = {};
    if (ReadForProcess(&p, h, at, 2) != 2 || at[0] != msg[0] || at[1] != msg[1])
    {
        CloseForProcess(&p, h);
        return fail("read-only handle read");
    }
    if (SeekForProcess(&p, h, 0, 1 /* CUR */) != 2)
    {
        CloseForProcess(&p, h);
        return fail("cursor after read");
    }
    CloseForProcess(&p, h);

    (void)duetos::fs::RamVolUnlink("/run/fdtest");
    SerialWrite("[fs/route-ramvol-selftest] PASS\n");
}

void NtfsFdSelfTest()
{
    using arch::SerialWrite;
    using ::duetos::core::Process;

    auto fail = [&](const char* why)
    {
        SerialWrite("[fs/route-ntfs-selftest] FAIL (");
        SerialWrite(why);
        SerialWrite(")\n");
        ::duetos::core::Panic("fs/route", "NtfsFdSelfTest failed");
    };

    if (VfsMountFind("/mnt/ntfs-selftest") == nullptr || VfsMountFind("/mnt/ntfs-rw-selftest") == nullptr)
    {
        SerialWrite("[fs/route-ntfs-selftest] SKIP (selftest NTFS mounts absent)\n");
        return;
    }

    static Process p = {};
    p.pid = 0xFEEFU;
    p.root = RamfsTrustedRoot();
    for (u32 i = 0; i < Process::kWin32HandleCap; ++i)
    {
        p.win32_handles[i].kind = Process::FsBackingKind::None;
        p.win32_handles[i].ramfs_node = nullptr;
        p.win32_handles[i].fat32_volume_idx = 0;
        p.win32_handles[i].cursor = 0;
    }

    // 1. Foreign NTFS read-only + mutation refusal via file_route.
    const u64 roh = OpenForProcess(&p, "/mnt/ntfs-selftest/hello.txt", Win32FileAccessLegacy());
    if (roh == u64(-1))
        return fail("ro-open");
    char ro_buf[32]{};
    const u64 ro_got = ReadForProcess(&p, roh, ro_buf, sizeof(ro_buf));
    if (ro_got != 16 || ro_buf[0] != 'h' || ro_buf[15] != '\n')
    {
        CloseForProcess(&p, roh);
        return fail("ro-read");
    }
    if (WriteForProcess(&p, roh, "X", 1) != u64(-1) || TruncateForProcess(&p, roh, 0) != u64(-1))
    {
        CloseForProcess(&p, roh);
        return fail("ro-handle-write-refusal");
    }
    CloseForProcess(&p, roh);
    if (CreateForProcess(&p, "/mnt/ntfs-selftest/bad.txt", "X", 1) != u64(-1) ||
        UnlinkForProcess(&p, "/mnt/ntfs-selftest/hello.txt") ||
        RenameForProcess(&p, "/mnt/ntfs-selftest/hello.txt", "/mnt/ntfs-selftest/m.txt") ||
        MkdirForProcess(&p, "/mnt/ntfs-selftest/bad"))
    {
        return fail("ro-path-write-refusal");
    }

    // 2. DuetOS-owned RW NTFS full routing round-trip.
    if (!MkdirForProcess(&p, "/mnt/ntfs-rw-selftest/rdir"))
        return fail("rw-mkdir");
    static constexpr char kSeed[] = "route-ntfs-ok";
    const u64 kSeedLen = sizeof(kSeed) - 1;
    const u64 wh = CreateForProcess(&p, "/mnt/ntfs-rw-selftest/rdir/a.txt", kSeed, kSeedLen);
    if (wh == u64(-1))
        return fail("rw-create");
    static constexpr char kTail[] = "-tail";
    if (SeekForProcess(&p, wh, 0, 2) != kSeedLen ||
        WriteForProcess(&p, wh, kTail, sizeof(kTail) - 1) != sizeof(kTail) - 1)
    {
        CloseForProcess(&p, wh);
        return fail("rw-append");
    }
    u64 sz = 0;
    if (FstatForProcess(&p, wh, &sz) != 0 || sz != kSeedLen + sizeof(kTail) - 1)
    {
        CloseForProcess(&p, wh);
        return fail("rw-fstat");
    }
    if (TruncateForProcess(&p, wh, static_cast<i64>(kSeedLen)) != 0 || FstatForProcess(&p, wh, &sz) != 0 ||
        sz != kSeedLen)
    {
        CloseForProcess(&p, wh);
        return fail("rw-truncate");
    }
    if (SeekForProcess(&p, wh, 0, 0) != 0)
    {
        CloseForProcess(&p, wh);
        return fail("rw-rewind");
    }
    char rbuf[32]{};
    if (ReadForProcess(&p, wh, rbuf, sizeof(rbuf)) != kSeedLen || rbuf[0] != 'r' || rbuf[kSeedLen - 1] != 'k')
    {
        CloseForProcess(&p, wh);
        return fail("rw-readback");
    }
    CloseForProcess(&p, wh);

    if (!RenameForProcess(&p, "/mnt/ntfs-rw-selftest/rdir/a.txt", "/mnt/ntfs-rw-selftest/b.txt"))
        return fail("rw-rename");
    bool is_dir = true;
    u64 stat_sz = 0;
    if (!StatPathForProcess(&p, "/mnt/ntfs-rw-selftest/b.txt", &stat_sz, &is_dir) || is_dir || stat_sz != kSeedLen)
        return fail("rw-stat");
    if (!UnlinkForProcess(&p, "/mnt/ntfs-rw-selftest/b.txt") || !RmdirForProcess(&p, "/mnt/ntfs-rw-selftest/rdir"))
        return fail("rw-cleanup");

    SerialWrite("[fs/route-ntfs-selftest] PASS\n");
}

} // namespace duetos::fs::routing
