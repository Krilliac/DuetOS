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
#include "debug/probes.h"
#include "drivers/storage/block.h"
#include "drivers/tty/devpts_native.h"
#include "fs/disk_path_policy.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/exfat.h"
#include "fs/fat32.h"
#include "fs/file_times.h"
#include "fs/fs_watch.h"
#include "fs/mount.h"
#include "fs/ntfs.h"
#include "fs/page_cache_identity.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "fs/win32_attrs.h"
#include "fs/win32_fat32_holds.h"
#include "fs/win32_file_access.h"
#include "ipc/named_pipes.h"
#include "ipc/pipe_pool.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "proc/selftest_authorization.h"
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
    dst.mount_incarnation = src.mount_incarnation;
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
    e.mount_incarnation = 0;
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

// Pinned volume identity propagated from `VfsBackendTarget` so FAT32 file
// operations validate `(expected_block_gen, expected_incarnation)` under the
// volume mutex at actual operation time (closing mount-to-op TOCTOU).
struct Fat32RoutePin
{
    u32 expected_block_gen = 0;
    u64 expected_incarnation = 0;

    bool IsPinned() const { return expected_incarnation != 0u || expected_block_gen != 0u; }
    bool Matches(const Fat32RoutePin& other) const
    {
        return expected_block_gen == other.expected_block_gen && expected_incarnation == other.expected_incarnation;
    }
};

class Fat32RoutePinGuard final
{
  public:
    Fat32RoutePinGuard(const fat32::Volume* vol, const Fat32RoutePin& pin)
        : m_guard(vol, drivers::storage::kBlockHandleInvalid, pin.expected_block_gen,
                  pin.IsPinned() ? (pin.expected_incarnation != 0u ? pin.expected_incarnation
                                                                   : fat32::Fat32VolumeMountIncarnation(vol))
                                 : 0u),
          m_valid(pin.IsPinned() ? m_guard.Valid() : (vol != nullptr))
    {
    }
    bool Valid() const { return m_valid; }
    Fat32RoutePinGuard(const Fat32RoutePinGuard&) = delete;
    Fat32RoutePinGuard& operator=(const Fat32RoutePinGuard&) = delete;

  private:
    fat32::Fat32PinnedVolumeGuard m_guard;
    bool m_valid;
};

// Apply read-only mount restrictions to a handle's granted_access mask
// (gm:s23:00). Explicit write-only (or set-times-only) opens are rejected;
// legacy / read+write opens succeed with write and set-times rights stripped
// and tracking enabled so Write/WriteAt/Truncate/SetFileTime all fail closed.
u32 ApplyReadOnlyMountAccess(u32 granted_access, bool* out_denied)
{
    if (out_denied != nullptr)
        *out_denied = false;
    const bool tracked = (granted_access & kWin32FileAccessTracked) != 0u;
    const u32 mutate_bits = kWin32FileNeedWrite | kWin32FileNeedSetTimes;
    if (tracked && (granted_access & mutate_bits) != 0u && (granted_access & kWin32FileNeedRead) == 0u)
    {
        if (out_denied != nullptr)
            *out_denied = true;
        return 0u;
    }
    const u32 base = tracked ? granted_access : (kFileGenericRead | kWin32FileAccessTracked);
    return (base | kWin32FileAccessTracked) & ~mutate_bits;
}

// Inode-keyed DuetFS canary tracker (gm:s23:01). Records (block_handle,
// node_id, generation) whenever a canary path is opened/created so opening
// or mutating the same inode via any non-canary hard-link alias still marks
// it as a canary and trips CanaryTrip.
bool CheckOrNoteCanaryDuetNode(u32 block_handle, u32 node_id, u64 generation, bool mark_canary)
{
    if (node_id == 0u)
        return mark_canary;
    struct CanaryDuetSlot
    {
        u32 block_handle;
        u32 node_id;
        u64 generation;
        bool used;
    };
    constexpr u32 kCap = 64u;
    static constinit sync::SpinLock s_lock{};
    static constinit CanaryDuetSlot s_slots[kCap] = {};
    static constinit u32 s_evict = 0u;

    const sync::IrqFlags flags = sync::SpinLockAcquire(s_lock);
    bool matched = false;
    u32 free_idx = kCap;
    for (u32 i = 0; i < kCap; ++i)
    {
        if (s_slots[i].used)
        {
            if (s_slots[i].block_handle == block_handle && s_slots[i].node_id == node_id &&
                s_slots[i].generation == generation)
            {
                matched = true;
                break;
            }
        }
        else if (free_idx == kCap)
        {
            free_idx = i;
        }
    }
    if (mark_canary && !matched)
    {
        const u32 dst = (free_idx < kCap) ? free_idx : (s_evict++ % kCap);
        s_slots[dst] = CanaryDuetSlot{block_handle, node_id, generation, true};
        matched = true;
    }
    sync::SpinLockRelease(s_lock, flags);
    return matched;
}

// Resolve `path` for `proc` into a FAT32 (volume_idx, volume-relative path)
// plus any pinned `(expected_block_gen, expected_incarnation)` from the mount.
// Honours custom per-process VfsNode roots (strictly jailed, no global /disk
// fallback) as well as visible global mounts and early-boot /disk/<idx>
// fallback (only when no mount entry exists for `/disk/<idx>`).
bool ParseDiskPath(const ::duetos::core::Process* proc, const char* path, u32* out_idx, char (&out_rest)[kPathMax],
                   Fat32RoutePin* out_pin = nullptr, bool* out_read_only = nullptr)
{
    if (out_read_only != nullptr)
        *out_read_only = false;
    if (proc == nullptr || path == nullptr || out_idx == nullptr)
        return false;
    out_rest[0] = '\0';
    if (out_pin != nullptr)
        *out_pin = Fat32RoutePin{};

    VfsBackendTarget target{};
    if (duetos::fs::VfsMapPathForProcess(proc, path, kPathMax, &target))
    {
        if (target.backend == VfsBackend::Fat32)
        {
            *out_idx = target.handle;
            if (out_pin != nullptr)
            {
                out_pin->expected_block_gen = target.expected_block_generation;
                out_pin->expected_incarnation = target.expected_mount_incarnation;
            }
            if (out_read_only != nullptr)
                *out_read_only = target.read_only;
            return CopyCStringCap(out_rest, sizeof(out_rest), target.backend_path);
        }
        if (target.custom_root)
            return false;
    }
    if (::duetos::core::ProcessHasCustomVfsRoot(proc) || duetos::fs::VfsPathHasTraversal(path, kPathMax))
        return false;

    // Hardcoded "/disk/<idx>/<rest>" fallback for early boot / fault-domain
    // recovery before auto-mount records are restored. Never bypass a mounted
    // (and possibly stale-pinned) `/disk/<idx>` mount entry.
    u32 idx = 0;
    const char* rest = nullptr;
    if (!ParseBoundedDiskPath(path, fat32::kMaxVolumes, &idx, &rest))
        return false;
    if (rest[0] != '\0' && rest[0] != '/')
        return false;
    char mount_point[16] = {};
    if (!VfsFormatDiskMountPoint(idx, mount_point, sizeof(mount_point)) ||
        !VfsMountVisibleFromRoot(proc->root, mount_point) || VfsMountFind(mount_point) != nullptr)
        return false;
    *out_idx = idx;
    // As in VfsMapPathForProcess: nothing outside a grant looks writable.
    if (out_read_only != nullptr)
        *out_read_only = ::duetos::core::ProcessWritesLimitedToGrants(proc);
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
                          char (*out_expanded)[kPathMax] = nullptr, u32* out_expected_gen = nullptr,
                          bool* out_read_only = nullptr)
{
    if (out_read_only != nullptr)
        *out_read_only = false;
    if (proc == nullptr || path == nullptr || path[0] == '\0' || out_block_handle == nullptr)
        return false;
    out_subpath[0] = '\0';
    if (out_expanded != nullptr)
        (*out_expanded)[0] = '\0';
    if (out_expected_gen != nullptr)
        *out_expected_gen = 0u;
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
    if (out_expected_gen != nullptr)
        *out_expected_gen = target.expected_block_generation;
    if (out_read_only != nullptr)
        *out_read_only = target.read_only;
    if (out_expanded != nullptr && !CopyCStringCap(*out_expanded, kPathMax, expanded))
        return false;
    return CopyCStringCap(out_subpath, sizeof(out_subpath), target.backend_path);
}

bool DuetFsResolvedMatchesPin(const VfsNode& resolved, u32 expected_handle, u32 expected_gen)
{
    return resolved.backend == VfsBackend::DuetFs && resolved.duetfs_block_handle == expected_handle &&
           resolved.expected_block_generation == expected_gen;
}

// Resolve `path` for `proc` into a RamVol in-volume absolute path (`/run/...`,
// `/tmp/...`, or jailed RamVol subtree). Rejects traversal and kernel-private
// RamVol paths (`/run/guard-allowed`).
bool ParseRamVolPath(const ::duetos::core::Process* proc, const char* path, char* out_abs, u64 out_cap,
                     bool* out_read_only = nullptr)
{
    if (out_read_only != nullptr)
        *out_read_only = false;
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
    if (out_read_only != nullptr)
        *out_read_only = target.read_only;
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

// Publish kModify for a content change made through an open handle. Only
// RamVol (full path) and FAT32 (in-volume path, empty when it outgrew the
// handle buffer) handles carry the path a watch is keyed on.
// GAP: DuetFS and NTFS handles store no path (node id / MFT reference only),
// so a write or truncate through such a handle publishes no kModify; a
// path-addressed truncate does (TruncateForProcess(path)).
void PublishHandleModify(const ::duetos::core::Process::Win32FileHandle& h)
{
    using ::duetos::core::Process;
    if (h.kind == Process::FsBackingKind::RamVol)
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::RamVol, 0), h.ramvol_path,
                                             ::duetos::fs::FsWatchMask::kModify);
    else if (h.kind == Process::FsBackingKind::Fat32 && h.fat32_path[0] != '\0')
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Fat32, h.fat32_volume_idx), h.fat32_path,
                                             ::duetos::fs::FsWatchMask::kModify);
}

duetos::fs::duetfs::Device DuetFsDeviceFor(u32 block_handle, u32 expected_gen = 0u)
{
    return duetos::fs::duetfs::DeviceForMountHandleForGeneration(block_handle, expected_gen);
}

bool ParseNtfsPath(const ::duetos::core::Process* proc, const char* path, u32* out_block_handle,
                   char (&out_subpath)[kPathMax], bool* out_read_only = nullptr)
{
    if (out_read_only != nullptr)
        *out_read_only = false;
    if (proc == nullptr || path == nullptr || out_block_handle == nullptr)
        return false;
    out_subpath[0] = '\0';
    VfsBackendTarget target{};
    if (!duetos::fs::VfsMapPathForProcess(proc, path, kPathMax, &target) || target.backend != VfsBackend::Ntfs)
        return false;
    *out_block_handle = target.handle;
    if (out_read_only != nullptr)
        *out_read_only = target.read_only;
    return CopyCStringCap(out_subpath, sizeof(out_subpath), target.backend_path);
}

// exFAT sibling of ParseNtfsPath. The mount maps the volume's registry slot and
// is always read-only for processes.
bool ParseExfatPath(const ::duetos::core::Process* proc, const char* path, u32* out_volume,
                    char (&out_subpath)[kPathMax])
{
    if (proc == nullptr || path == nullptr || out_volume == nullptr)
        return false;
    out_subpath[0] = '\0';
    VfsBackendTarget target{};
    if (!duetos::fs::VfsMapPathForProcess(proc, path, kPathMax, &target) || target.backend != VfsBackend::Exfat)
        return false;
    *out_volume = target.handle;
    return CopyCStringCap(out_subpath, sizeof(out_subpath), target.backend_path);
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
                             h.duetfs_generation, h.expected_block_gen);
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
    if (vol == nullptr)
        return false;
    const Fat32RoutePin pin{h.expected_block_gen, h.expected_mount_incarnation};
    Fat32RoutePinGuard pin_guard(vol, pin);
    if (!pin_guard.Valid())
        return false;
    if (h.fat32_entry.slot_pos == 0)
        return fat32::Fat32EntryMatchesLiveVolume(vol, h.fat32_entry);
    fat32::DirEntry live;
    if (!fat32::Fat32EntryAtSlot(vol, h.fat32_entry.slot_pos, h.fat32_entry.slot_gen, &live))
        return false;
    if (h.fat32_entry.mount_incarnation != 0 && live.mount_incarnation != h.fat32_entry.mount_incarnation)
        return false;
    if (h.expected_mount_incarnation != 0 && live.mount_incarnation != h.expected_mount_incarnation)
        return false;
    CopyDirEntry(h.fat32_entry, live);
    return true;
}

// Live $DATA length of the file that record `mft_ref` with `sequence` holds;
// false when the record holds another file by now.
bool ResolveNtfsFileSize(const duetos::fs::ntfs::Volume& vol, u64 mft_ref, u16 sequence, u64* out_size)
{
    return static_cast<bool>(
        duetos::fs::ntfs::NtfsReadByReference(vol, mft_ref, sequence, 0, nullptr, 0, nullptr, out_size));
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
           kind == Kind::RamVol || kind == Kind::Pipe || kind == Kind::DevPts || kind == Kind::Exfat;
}

// What the row of `handle` is now, or None for a dead handle; for a pipe also
// which one and which end. Read under win32_file_lock only: a transfer that is
// parked on a pipe holds the row's operation mutex for as long as the other side
// likes, and a DLL asks about the handle before its own transfer. If it had to
// wait here, that transfer would start in a later named-pipe session than the
// program's call (see PipeCallStart). The kind is fixed for a generation, but
// nothing keeps the row live after the return.
::duetos::core::Process::FsBackingKind LiveRowKind(::duetos::core::Process* proc, u64 handle, u32* pipe = nullptr,
                                                   bool* pipe_write_end = nullptr)
{
    using ::duetos::core::Process;
    Process::Win32FileHandleIdentity identity{};
    if (proc == nullptr || !::duetos::core::DecodeWin32FileHandle(handle, &identity))
        return Process::FsBackingKind::None;
    Process::FsBackingKind kind = Process::FsBackingKind::None;
    const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
    const Process::Win32FileHandle& row = proc->win32_handles[identity.slot];
    if (row.generation == identity.generation && IsLiveFileKind(row.kind))
    {
        kind = row.kind;
        if (pipe != nullptr)
            *pipe = row.pipe_pool_idx;
        if (pipe_write_end != nullptr)
            *pipe_write_end = row.pipe_is_write_end;
    }
    sync::SpinLockRelease(proc->win32_file_lock, flags);
    return kind;
}

// A pipe or terminal has no position and no size. Calls that need one answer
// for it before they wait for the row.
bool IsStreamHandle(::duetos::core::Process* proc, u64 handle)
{
    using Kind = ::duetos::core::Process::FsBackingKind;
    const Kind kind = LiveRowKind(proc, handle);
    return kind == Kind::Pipe || kind == Kind::DevPts;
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
    // `start` is for a caller that has waited already: PipeCallStart from before.
    HandleOperation(::duetos::core::Process* process, u64 handle, const ::duetos::ipc::PipeMark* start = nullptr)
        : m_pipe_start(start != nullptr ? *start : PipeCallStart(process, handle)), m_guard(process, handle),
          m_process(process), m_valid(false), m_pipe_retained(false)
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
    [[nodiscard]] const ::duetos::ipc::PipeMark& PipeStart() const { return m_pipe_start; }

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
            row.guard_state = updated.guard_state;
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
    ::duetos::ipc::PipeMark m_pipe_start; // before m_guard, whose constructor can wait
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

// Per-handle byte size (seek-from-end, fstat), read from the live file
// wherever the backend can say: another handle (or a Linux fd) may have
// grown or shrunk the file since this handle cached its size. FAT32 re-reads
// the directory record by identity, NTFS the MFT record (incarnation-
// checked), exFAT the directory entry (epoch-checked); the refreshed value is stored into `h` (a snapshot copy). If the
// refresh fails (file gone) the cached value is returned and the I/O paths,
// which re-check identity themselves, fail closed.
u64 HandleSize(::duetos::core::Process::Win32FileHandle& h)
{
    using ::duetos::core::Process;
    if (h.kind == Process::FsBackingKind::Ramfs && h.ramfs_node != nullptr)
        return duetos::fs::RamfsFileSize(h.ramfs_node);
    if (h.kind == Process::FsBackingKind::Fat32)
    {
        const fat32::Volume* vol = fat32::Fat32Volume(h.fat32_volume_idx);
        if (vol != nullptr)
            (void)RefreshFat32HandleEntry(vol, h);
        return h.fat32_entry.size_bytes;
    }
    if (h.kind == Process::FsBackingKind::DuetFs)
    {
        if (DuetFsHandleNodeIsLive(h))
        {
            const auto dev = DuetFsDeviceFor(h.duetfs_block_handle, h.expected_block_gen);
            u32 live_size = 0;
            if (dev.read != nullptr &&
                duetfs_node_size(&dev, h.duetfs_node_id, &live_size) == duetos::fs::duetfs::kStatusOk)
                h.duetfs_size_bytes = live_size;
        }
        return h.duetfs_size_bytes;
    }
    if (h.kind == Process::FsBackingKind::Ntfs)
    {
        const ntfs::Volume* vol = ntfs::NtfsVolumeByHandle(h.ntfs_block_handle);
        u64 live = 0;
        if (vol != nullptr && ResolveNtfsFileSize(*vol, h.ntfs_mft_ref, h.ntfs_sequence, &live))
            h.ntfs_size_bytes = live;
        return h.ntfs_size_bytes;
    }
    if (h.kind == Process::FsBackingKind::RamVol)
    {
        u64 sz = 0;
        return duetos::fs::RamVolStat(h.ramvol_path, &sz, nullptr, nullptr) ? sz : 0;
    }
    if (h.kind == Process::FsBackingKind::Exfat)
    {
        exfat::DirEntry entry{};
        if (exfat::ExfatFindByPathPinned(h.vfs_volume, h.vfs_generation, h.ramvol_path, &entry))
            h.vfs_size_bytes = entry.size_bytes;
        return h.vfs_size_bytes;
    }
    return 0;
}

// Largest Win32 file position: LARGE_INTEGER is signed, and SYS_FILE_SEEK
// reports failure as a negative return.
constexpr u64 kMaxWin32FilePosition = 0x7FFFFFFFFFFFFFFFULL;

// SetFilePointerEx arithmetic: apply an i64 delta to `base` without ever
// evaluating signed base + offset (the magnitude formula is defined even for
// INT64_MIN). A position past EOF is legal (the next write zero-fills the
// gap; a read there returns 0 bytes); a result below 0 (ERROR_NEGATIVE_SEEK)
// or above kMaxWin32FilePosition fails and the cursor is left unchanged.
bool ComputeSeekPosition(u64 base, i64 offset, u64* out)
{
    if (base > kMaxWin32FilePosition)
        return false;
    if (offset >= 0)
    {
        const u64 delta = static_cast<u64>(offset);
        if (delta > kMaxWin32FilePosition - base)
            return false;
        *out = base + delta;
        return true;
    }
    const u64 magnitude = static_cast<u64>(-(offset + 1)) + 1;
    if (magnitude > base)
        return false;
    *out = base - magnitude;
    return true;
}

u64 DeliverRegularRead(HandleOperation& operation, ::duetos::core::Process::Win32FileHandle& handle,
                       const void* staged_bytes, void* user_dst, u64 byte_count)
{
    if (user_dst != nullptr && byte_count != 0 && !mm::CopyToUser(user_dst, staged_bytes, byte_count))
        return u64(-1);
    handle.cursor += byte_count;
    return operation.CommitMutable(handle) ? byte_count : u64(-1);
}

::duetos::drivers::tty::DevPtsHandle DevPtsHandleOf(const ::duetos::core::Process::Win32FileHandle& h)
{
    return ::duetos::drivers::tty::DevPtsHandle{h.devpts_slot, h.devpts_generation};
}

// SYS_FILE_OPEN of /dev/ptmx or /dev/pts/<N>: the row owns one devpts
// reference from here until CloseForProcess (or process teardown) drops it.
// Reserve the slot first so a full table never allocates a PTY pair.
u64 OpenDevPtsForProcess(::duetos::core::Process* proc, const char* path, u32 granted_access, u32 share_mode)
{
    using ::duetos::core::Process;
    HandleReservation reservation(proc);
    if (!reservation.IsValid())
        return u64(-1);
    ::duetos::drivers::tty::DevPtsHandle endpoint = ::duetos::drivers::tty::kInvalidDevPtsHandle;
    if (::duetos::drivers::tty::DevPtsNativeOpen(path, static_cast<u32>(proc->pid), &endpoint) !=
        ::duetos::drivers::tty::kDevPtsOk)
        return u64(-1);
    Process::Win32FileHandle h{};
    h.kind = Process::FsBackingKind::DevPts;
    h.named_pipe_registry_slot = -1;
    h.granted_access = granted_access;
    h.share_mode = share_mode;
    h.devpts_slot = endpoint.slot;
    h.devpts_generation = endpoint.generation;
    const u64 handle = reservation.Publish(h);
    if (handle == u64(-1))
    {
        ::duetos::drivers::tty::DevPtsNativeClose(endpoint);
        return u64(-1);
    }
    return handle;
}

} // namespace

u64 OpenForProcess(::duetos::core::Process* proc, const char* path, u32 granted_access, u32 share_mode)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    using ::duetos::core::Process;
    if (proc == nullptr || path == nullptr)
        return u64(-1);
    // The grant mark is this function's to give (FAT32 branch below), never
    // the caller's: every branch stores a mask derived from this one.
    granted_access &= ~::duetos::core::kPathGrantWriteRow;

    // Pseudo-terminal device nodes are not files on any volume.
    if (::duetos::drivers::tty::DevPtsNativeMatchPath(path, nullptr) !=
        ::duetos::drivers::tty::DevPtsNativePathKind::None)
        return OpenDevPtsForProcess(proc, path, granted_access, share_mode);

    u32 disk_idx = 0;
    char disk_rest[kPathMax];
    Fat32RoutePin disk_pin{};
    bool disk_read_only = false;
    const bool routed = ParseDiskPath(proc, path, &disk_idx, disk_rest, &disk_pin, &disk_read_only);
    u32 duet_handle = 0;
    u32 duet_expected_gen = 0;
    char duet_sub[kPathMax];
    char duet_expanded[kPathMax];
    bool duet_read_only = false;
    const bool duet_routed = ParseDuetFsPathForOp(proc, path, true, &duet_handle, duet_sub, &duet_expanded,
                                                  &duet_expected_gen, &duet_read_only);
    u32 ntfs_handle = 0;
    char ntfs_sub[kPathMax];
    bool ntfs_read_only = false;
    const bool ntfs_routed = !duet_routed && ParseNtfsPath(proc, path, &ntfs_handle, ntfs_sub, &ntfs_read_only);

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
    // Mass-overwrite guard: a file that is empty when it is opened has nothing
    // to lose, whoever made it. CreateFileW makes a new file through one handle
    // and gives the program a second one, from here.
    const auto judge_for_guard = [&h](u64 size)
    {
        using GuardState = Process::Win32FileHandle::GuardState;
        h.guard_state = size == 0 ? GuardState::Fresh : GuardState::Existing;
    };

    if (duet_routed)
    {
        const VfsNode resolved = VfsResolveForProcess(proc, duet_expanded, kPathMax);
        if (DuetFsResolvedMatchesPin(resolved, duet_handle, duet_expected_gen))
        {
            if (duet_read_only)
            {
                bool ro_denied = false;
                h.granted_access = ApplyReadOnlyMountAccess(granted_access, &ro_denied);
                if (ro_denied)
                    return u64(-1);
            }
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
            h.expected_block_gen = duet_expected_gen;
            h.expected_mount_incarnation = 0;
            h.duetfs_block_handle = duet_handle;
            h.duetfs_node_id = resolved.duetfs_node_id;
            h.duetfs_generation = duetos::fs::duetfs::DuetFsNodeGeneration(duet_handle, resolved.duetfs_node_id);
            h.duetfs_size_bytes = static_cast<u64>(resolved.duetfs_size_bytes);
            judge_for_guard(h.duetfs_size_bytes);
            h.cursor = 0;
            h.is_canary = CheckOrNoteCanaryDuetNode(duet_handle, resolved.duetfs_node_id, h.duetfs_generation,
                                                    ::duetos::security::CanaryMatchesPath(duet_sub));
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
        if (ntfs_read_only || !ntfs::NtfsVolumeIsWritable(vol))
        {
            bool ro_denied = false;
            h.granted_access = ApplyReadOnlyMountAccess(granted_access, &ro_denied);
            if (ro_denied)
                return u64(-1);
        }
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
        if (!ResolveNtfsFileSize(*vol, entry.mft_reference, entry.sequence, &file_size))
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
        judge_for_guard(file_size);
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
        if (disk_read_only || vol->read_only)
        {
            bool ro_denied = false;
            h.granted_access = ApplyReadOnlyMountAccess(granted_access, &ro_denied);
            if (ro_denied)
                return u64(-1);
        }
        else if (::duetos::core::ProcessWritesLimitedToGrants(proc))
        {
            h.granted_access |= ::duetos::core::kPathGrantWriteRow; // writable target = inside the write grant
        }
        fat32::DirEntry entry;
        ZeroDirEntry(entry);
        {
            Fat32RoutePinGuard pin_guard(vol, disk_pin);
            if (!pin_guard.Valid() || !fat32::Fat32LookupPath(vol, disk_rest, &entry))
            {
                SerialWrite("[fs/route] open: fat32 miss vol=");
                SerialWriteHex(disk_idx);
                SerialWrite(" path=\"");
                SerialWrite(disk_rest);
                SerialWrite("\"\n");
                return u64(-1);
            }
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
        h.expected_block_gen = disk_pin.expected_block_gen;
        h.expected_mount_incarnation =
            (disk_pin.expected_incarnation != 0u) ? disk_pin.expected_incarnation : entry.mount_incarnation;
        CopyDirEntry(h.fat32_entry, entry);
        judge_for_guard(entry.size_bytes);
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
    bool rv_read_only = false;
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs), &rv_read_only))
    {
        if (rv_read_only)
        {
            bool ro_denied = false;
            h.granted_access = ApplyReadOnlyMountAccess(granted_access, &ro_denied);
            if (ro_denied)
                return u64(-1);
        }
        bool rv_dir = false;
        u64 rv_size = 0;
        if (!duetos::fs::RamVolStat(rv_abs, &rv_size, &rv_dir, nullptr))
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
        judge_for_guard(rv_size);
        h.cursor = 0;
        h.is_canary = ::duetos::security::CanaryMatchesPath(rv_abs);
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

    u32 exfat_volume = 0;
    if (ParseExfatPath(proc, path, &exfat_volume, h.ramvol_path))
    {
        bool ro_denied = false;
        h.granted_access = ApplyReadOnlyMountAccess(granted_access, &ro_denied);
        if (ro_denied)
            return u64(-1);
        // The epoch is read first and the lookup checks it: the row can only
        // name the volume whose file was found.
        h.vfs_volume = exfat_volume;
        h.vfs_generation = exfat::ExfatVolumeEpoch(exfat_volume);
        exfat::DirEntry entry{};
        if (!exfat::ExfatFindByPathPinned(exfat_volume, h.vfs_generation, h.ramvol_path, &entry) ||
            (entry.attributes & exfat::kAttrDirectory) != 0)
        {
            SerialWrite("[fs/route] open: exfat miss or directory path=\"");
            SerialWrite(path);
            SerialWrite("\"\n");
            return u64(-1);
        }
        h.kind = Process::FsBackingKind::Exfat;
        h.vfs_size_bytes = entry.size_bytes;
        h.is_canary = ::duetos::security::CanaryMatchesPath(h.ramvol_path);
        const u64 handle = reservation.Publish(h);
        if (handle == u64(-1))
            return u64(-1);
        SerialWrite("[fs/route] open ok pid=");
        SerialWriteHex(proc->pid);
        SerialWrite(" path=\"");
        SerialWrite(path);
        SerialWrite("\" backing=exfat vol=");
        SerialWriteHex(exfat_volume);
        SerialWrite(" size=");
        SerialWriteHex(entry.size_bytes);
        SerialWrite("\n");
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
    if (position != nullptr && IsStreamHandle(proc, handle))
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
        if (h.kind == Process::FsBackingKind::Pipe || h.kind == Process::FsBackingKind::DevPts)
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
        const i64 got =
            ::duetos::ipc::PipeReadKernel(h.pipe_pool_idx, static_cast<u8*>(dst), len, operation.PipeStart());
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

    if (h.kind == Process::FsBackingKind::DevPts)
    {
        // Pseudo-terminal stream: never blocks. 0 is end of file (a VEOF
        // record, or the peer side closed and the ring drained); u64(-1)
        // also covers "nothing readable yet", which callers tell apart with
        // SYS_PTY_IOCTL(kIoctlDuetPtyPoll) before they read.
        const u64 got = ::duetos::drivers::tty::DevPtsNativeRead(DevPtsHandleOf(h), static_cast<u8*>(dst), len);
        if (got == u64(-1))
            return u64(-1);
        if (user_dst != nullptr && got != 0 && !mm::CopyToUser(user_dst, dst, got))
            return u64(-1); // stream bytes already consumed, as for a pipe
        return got;
    }

    // EOF is decided by each backend against the LIVE file, never against a
    // size cached in the handle: another handle (or a Linux fd) may have
    // appended since this one last looked. Every reader below returns 0 at
    // or past the live end, and a cursor past EOF (a legal seek) reads 0.
    if (h.kind == Process::FsBackingKind::Ramfs)
    {
        // Synchronised copy-out protects dynamic /proc/* snapshots against
        // concurrent heartbeat refreshers (zero torn reads).
        const u64 copied = duetos::fs::RamfsCopyFileBytes(h.ramfs_node, h.cursor, dst, len);
        return DeliverRegularRead(operation, h, dst, user_dst, copied);
    }

    if (h.kind == Process::FsBackingKind::RamVol)
    {
        const duetos::i64 got = duetos::fs::RamVolRead(h.ramvol_path, h.cursor, dst, len);
        if (got < 0)
            return u64(-1);
        return DeliverRegularRead(operation, h, dst, user_dst, static_cast<u64>(got));
    }

    if (h.kind == Process::FsBackingKind::DuetFs)
    {
        const auto dev = DuetFsDeviceFor(h.duetfs_block_handle, h.expected_block_gen);
        usize got = 0;
        if (dev.read == nullptr || !DuetFsHandleNodeIsLive(h))
            return u64(-1); // unavailable device or node id reused by another file
        if (h.cursor > 0xFFFFFFFFull)
            return 0; // past any DuetFS EOF (u32 sizes); never narrow the cursor
        const u32 st = duetfs_read_file(&dev, h.duetfs_node_id, static_cast<u32>(h.cursor), dst, len, &got);
        if (st != duetos::fs::duetfs::kStatusOk)
            return u64(-1);
        // Bytes past the cached size prove the file grew elsewhere: keep the
        // cached size (seek-from-end / fstat, see HandleSize) at least that.
        if (h.cursor + got > h.duetfs_size_bytes)
            h.duetfs_size_bytes = h.cursor + got;
        return DeliverRegularRead(operation, h, dst, user_dst, static_cast<u64>(got));
    }

    if (h.kind == Process::FsBackingKind::Ntfs)
    {
        const ntfs::Volume* vol = ntfs::NtfsVolumeByHandle(h.ntfs_block_handle);
        if (vol == nullptr)
            return u64(-1);
        u64 got = 0;
        u64 live_size = 0;
        // Fails when the file was deleted, or its record reused, since the open.
        if (!ntfs::NtfsReadByReference(*vol, h.ntfs_mft_ref, h.ntfs_sequence, h.cursor, dst, len, &got, &live_size))
            return u64(-1);
        h.ntfs_size_bytes = live_size;
        return DeliverRegularRead(operation, h, dst, user_dst, got);
    }

    if (h.kind == Process::FsBackingKind::Exfat)
    {
        const i64 got = exfat::ExfatReadPathPinned(h.vfs_volume, h.vfs_generation, h.ramvol_path, h.cursor, dst, len);
        if (got < 0)
            return u64(-1); // volume unmounted or replaced since the open, or I/O error
        return DeliverRegularRead(operation, h, dst, user_dst, static_cast<u64>(got));
    }

    // Fat32 backing — stream through the offset-aware reader so
    // we can resume from any cursor without staging the whole file.
    const fat32::Volume* vol = fat32::Fat32Volume(h.fat32_volume_idx);
    if (vol == nullptr)
        return u64(-1);
    const Fat32RoutePin read_pin{h.expected_block_gen, h.expected_mount_incarnation};
    i64 got = -1;
    {
        Fat32RoutePinGuard pin_guard(vol, read_pin);
        if (!pin_guard.Valid() || !RefreshFat32HandleEntry(vol, h))
            return u64(-1);
        got = fat32::Fat32ReadAt(vol, &h.fat32_entry, h.cursor, dst, len);
    }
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
// current end of file: no zero-filled holes); the handle cursor is neither
// used nor moved.
bool FileWriteKindRequiresFsWriteCap(::duetos::core::Process::FsBackingKind kind)
{
    using Kind = ::duetos::core::Process::FsBackingKind;
    switch (kind)
    {
    case Kind::Pipe:
    case Kind::DevPts:
        return false;
    case Kind::None:
    case Kind::Reserved:
    case Kind::Ramfs:
    case Kind::Fat32:
    case Kind::DuetFs:
    case Kind::Ntfs:
    case Kind::RamVol:
    case Kind::Exfat:
        return true;
    }
    return true;
}

static u64 WriteForProcessImpl(::duetos::core::Process* proc, u64 handle, const void* src, u64 len, const u64* position,
                               bool enforce_fs_write_cap = false, const ::duetos::ipc::PipeMark* start = nullptr)
{
    using ::duetos::core::Process;
    if (proc == nullptr || src == nullptr)
        return u64(-1);
    if (position != nullptr && IsStreamHandle(proc, handle))
        return u64(-1);
    HandleOperation operation(proc, handle, start);
    if (!operation.IsValid())
        return u64(-1);
    Process::Win32FileHandle h = operation.Snapshot();
    if (!Win32FileAccessAllows(h.granted_access, kWin32FileNeedWrite))
        return u64(-1); // handle not opened for write (S5)
    // The account whose data folder this row lies in has left the desktop. Not
    // a sandbox denial: a program that goes on saving would be killed for it.
    if (::duetos::core::ProcessWriteRowLapsed(proc, h.granted_access))
        return u64(-1);
    // A process with a write grant writes through rows of that grant only,
    // whichever entry it came in by: its positional writes pass the central
    // gate without kCapFsWrite.
    const bool may_write =
        ::duetos::core::ProcessWritesLimitedToGrants(proc)
            ? (h.granted_access & ::duetos::core::kPathGrantWriteRow) != 0
            : (!enforce_fs_write_cap || ::duetos::core::ProcessHasCap(proc, ::duetos::core::kCapFsWrite));
    if (FileWriteKindRequiresFsWriteCap(h.kind) && !may_write)
    {
        ::duetos::core::RecordSandboxDenial(::duetos::core::kCapFsWrite);
        return u64(-1);
    }
    if (len == 0)
        return 0;
    // Positional writes (`position != nullptr`, SYS_FILE_WRITE_AT) starting
    // past the live EOF are refused so there are no zero-filled holes (owner
    // decision 2026-12-13, pinned by test-positional-file-io-contract.py).
    // Sequential cursor writes after SetFilePointerEx past EOF zero-extend
    // safely inside each backend's write/extend path against its live size.
    if (position != nullptr)
    {
        // Pipes and pseudo-terminals have no position.
        if (h.kind == Process::FsBackingKind::Pipe || h.kind == Process::FsBackingKind::DevPts)
            return u64(-1);
        if (*position > HandleSize(h))
            return u64(-1);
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
        const i64 wrote =
            ::duetos::ipc::PipeWriteKernel(h.pipe_pool_idx, static_cast<const u8*>(src), len, operation.PipeStart());
        if (wrote < 0)
            return u64(-1);
        return static_cast<u64>(wrote);
    }
    if (h.kind == Process::FsBackingKind::DevPts)
    {
        // Pseudo-terminal stream: never blocks. A short count or 0 means the
        // peer ring is full (retry); u64(-1) is hangup or a dead endpoint.
        return ::duetos::drivers::tty::DevPtsNativeWrite(DevPtsHandleOf(h), static_cast<const u8*>(src), len);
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

    if (h.kind == Process::FsBackingKind::Ramfs || h.kind == Process::FsBackingKind::Exfat)
        return u64(-1); // ramfs is .rodata, exFAT handles are read-only

    // Mass-overwrite guard: the new state goes into the row with the commit
    // of a write that landed, the counts after it.
    using GuardState = Process::Win32FileHandle::GuardState;
    const GuardState guard_before = h.guard_state;
    if (guard_before == GuardState::Existing)
        h.guard_state = GuardState::ExistingCounted;
    const auto note_change = [proc, guard_before](u64 bytes)
    {
        using ::duetos::core::FsChange;
        if (guard_before == GuardState::Existing)
            ::duetos::core::RecordFsChange(proc, FsChange::ExistingFile, 1);
        ::duetos::core::RecordFsChange(
            proc, guard_before == GuardState::Fresh ? FsChange::NewData : FsChange::Overwrite, bytes);
    };

    const ::duetos::fs::quota::QuotaHookResize quota_file(
        h.kind == Process::FsBackingKind::Fat32 || h.kind == Process::FsBackingKind::RamVol,
        {h.kind == Process::FsBackingKind::Fat32 ? ::duetos::fs::quota::QuotaHookBackend::Fat32
                                                 : ::duetos::fs::quota::QuotaHookBackend::RamVol,
         h.kind == Process::FsBackingKind::Fat32 ? h.fat32_volume_idx : 0u, nullptr},
        [&h] { return HandleSize(h); });
    const u64 quota_end = (len > u64(-1) - h.cursor) ? u64(-1) : h.cursor + len;
    ::duetos::fs::quota::QuotaHookReservation growth(quota_file.Target(), 0u, quota_file.Old(),
                                                     quota_file.GrownTo(quota_end));
    if (!growth.Ok())
        return u64(-1); // over the disk quota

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
        growth.KeepUpTo(h.cursor + static_cast<u64>(wrote));
        // Keep Linux file mmaps of the same file coherent (page cache): by
        // the node the write reached, never by re-resolving the path.
        PageCacheNoteBackingWrite(BackingIdentityOf(Process::kLinuxFdBackingRamVol, 0, ram_node, 0), h.ramvol_path,
                                  h.cursor, src, static_cast<u64>(wrote));
        h.cursor += static_cast<u64>(wrote);
        if (!operation.CommitMutable(h))
            return u64(-1);
        PublishHandleModify(h);
        note_change(static_cast<u64>(wrote));
        return static_cast<u64>(wrote);
    }

    if (h.kind == Process::FsBackingKind::DuetFs)
    {
        const auto dev = DuetFsDeviceFor(h.duetfs_block_handle, h.expected_block_gen);
        if (dev.read == nullptr || !DuetFsHandleNodeIsLive(h))
            return u64(-1); // unavailable device or reused node id: never write it
        // DuetFS files end at kMaxFileBytes (u32 on-disk size): a cursor at
        // or past 4 GiB narrowed to u32 would write at cursor - 4 GiB.
        if (h.cursor > duetos::fs::duetfs::kMaxFileBytes || len > duetos::fs::duetfs::kMaxFileBytes - h.cursor)
            return u64(-1);
        // Positional writes never create a zero-filled hole past live EOF
        // (owner decision 2026-12-13). duetfs_write_at_no_hole verifies
        // offset <= node.size_bytes and performs the write under the same
        // DuetFS metadata lock hold, closing the check-then-write race against
        // a concurrent truncate.
        usize wrote = 0;
        const u32 st =
            (position != nullptr)
                ? duetfs_write_at_no_hole(&dev, h.duetfs_node_id, static_cast<u32>(h.cursor), src, len, &wrote)
                : duetfs_write_at(&dev, h.duetfs_node_id, static_cast<u32>(h.cursor), src, len, &wrote);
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
        note_change(static_cast<u64>(wrote));
        return static_cast<u64>(wrote);
    }

    if (h.kind == Process::FsBackingKind::Ntfs)
    {
        ntfs::Volume* vol = ntfs::NtfsVolumeByHandleMutable(h.ntfs_block_handle);
        // The size feeds the positional write below. Which file the record
        // holds is checked again by the driver, under the lock of the write.
        u64 live_size = 0;
        if (vol == nullptr || !ntfs::NtfsVolumeIsWritable(vol) ||
            !ResolveNtfsFileSize(*vol, h.ntfs_mft_ref, h.ntfs_sequence, &live_size))
            return u64(-1);
        // Never pre-extend with NtfsTruncateFile(cursor): that sets the size
        // from a value read before the call, so a grow through another handle
        // in between would be cut back to the cursor. For sequential writes
        // NtfsWriteFile extends and zero-fills a gap past live EOF under the
        // driver lock; for positional writes NtfsWriteFileNoHole checks
        // offset <= live EOF and writes atomically under NtfsGuard so a
        // concurrent truncate cannot open a zero-filled hole.
        u64 wrote = 0;
        // The size NtfsWriteFile read under the driver lock, before it
        // changed anything. `live_size` above was read before that lock, so
        // a grow through another handle in between would make it claim this
        // write extends the file when it only overwrites.
        u64 size_before = live_size;
        const auto wr =
            (position != nullptr)
                ? ntfs::NtfsWriteFileNoHole(*vol, h.ntfs_mft_ref, h.cursor, src, len, &wrote, h.ntfs_sequence)
                : ntfs::NtfsWriteFile(*vol, h.ntfs_mft_ref, h.cursor, src, len, &wrote, &size_before, h.ntfs_sequence);
        if (!wr)
            return u64(-1);
        // Cached pages past the old end must read as zeros (bytes a mapping
        // stored there never became file data). Decided from the under-lock
        // size, so an overwrite never shrinks the cached size. GAP: the note
        // itself runs after the driver lock is dropped, so a grow through
        // another handle landing between the write and this note can still be
        // zeroed in the page cache (never on disk) — revisit when the page
        // cache gains a grow-only size note (FAT32's size_before has the same
        // window).
        if (position == nullptr && h.cursor > size_before)
            PageCacheNoteBackingTruncate(HandleNtfsIdentity(h), nullptr, h.cursor);
        PageCacheNoteBackingWrite(HandleNtfsIdentity(h), nullptr, h.cursor, src, wrote);
        h.cursor += wrote;
        h.ntfs_size_bytes = (h.cursor > size_before) ? h.cursor : size_before;
        if (!operation.CommitMutable(h))
            return u64(-1);
        note_change(wrote);
        return wrote;
    }

    const fat32::Volume* vol = fat32::Fat32Volume(h.fat32_volume_idx);
    if (vol == nullptr)
        return u64(-1);
    Fat32RoutePin write_pin{h.expected_block_gen, (h.expected_mount_incarnation != 0u)
                                                      ? h.expected_mount_incarnation
                                                      : h.fat32_entry.mount_incarnation};
    if (!write_pin.IsPinned())
    {
        const u64 live_inc = fat32::Fat32VolumeMountIncarnation(vol);
        if (live_inc == 0u)
            return u64(-1);
        write_pin.expected_incarnation = live_inc;
    }

    if (h.fat32_entry.slot_pos != 0)
    {
        // Identified file: hold Fat32RoutePinGuard continuously across
        // RefreshFat32HandleEntry and Fat32WriteAtSlot so a volume swap cannot
        // slip between validation and mutation, then release before page-cache
        // / handle commit hooks.
        constexpr u64 kSizeUnknown = ~u64(0);
        u64 size_before = kSizeUnknown;
        fat32::DirEntry after{};
        i64 wrote = -1;
        {
            Fat32RoutePinGuard pin_guard(vol, write_pin);
            if (!pin_guard.Valid() || !RefreshFat32HandleEntry(vol, h))
                return u64(-1); // the path names another file now: never write it
            // Overflow-safe: if `h.cursor + len` wraps u64 the write would be
            // mis-classified. The cursor is bounded by FAT32's 4 GiB file-size cap,
            // but `len` is the user-supplied count and can be u64-max.
            if (len > (u64(-1) - h.cursor))
                return u64(-1);
            wrote = fat32::Fat32WriteAtSlot(vol, h.fat32_entry.slot_pos, h.fat32_entry.slot_gen, h.cursor, src, len,
                                            (position != nullptr) ? fat32::Fat32SlotWriteMode::ExtendNoHole
                                                                  : fat32::Fat32SlotWriteMode::ExtendWithHole,
                                            &size_before, &after);
        }
        if (wrote < 0)
        {
            // Fat32WriteAtSlot takes the zero gap back when the append fails. The
            // file is longer only if the disk refused that shrink as well: zero
            // cached pages past the old EOF anyway. Harmless if it did not grow
            // (those pages are past EOF).
            if (size_before != kSizeUnknown && h.cursor > size_before)
                PageCacheNoteBackingTruncate(BackingIdentityFat32(h.fat32_volume_idx, h.fat32_entry), h.fat32_path,
                                             h.cursor);
            return u64(-1);
        }
        growth.KeepUpTo(h.cursor + u64(wrote));
        if (h.cursor > size_before)
            PageCacheNoteBackingTruncate(BackingIdentityFat32(h.fat32_volume_idx, h.fat32_entry), h.fat32_path,
                                         h.cursor);
        const u64 write_at = h.cursor;
        CopyDirEntry(h.fat32_entry, after);
        PageCacheNoteBackingWrite(BackingIdentityFat32(h.fat32_volume_idx, h.fat32_entry), h.fat32_path, write_at, src,
                                  u64(wrote));
        h.cursor += u64(wrote);
        if (!operation.CommitMutable(h))
            return u64(-1);
        PublishHandleModify(h);
        note_change(u64(wrote));
        return u64(wrote);
    }

    // Legacy handle without a slot identity: path-addressed, never extends
    // past EOF by a hole. Hold Fat32RoutePinGuard continuously across
    // RefreshFat32HandleEntry and the FAT32 write/lookup mutation, then
    // release the volume lock before page-cache/commit/fswatch publication.
    enum class LegacyWriteBranch : u8
    {
        InPlace,
        CappedInPlace,
        Growing,
    };
    LegacyWriteBranch branch = LegacyWriteBranch::Growing;
    i64 wrote = -1;
    u64 write_at = 0;
    {
        Fat32RoutePinGuard pin_guard(vol, write_pin);
        if (!pin_guard.Valid() || !RefreshFat32HandleEntry(vol, h))
            return u64(-1); // the path names another file now: never write it
        if (len > (u64(-1) - h.cursor))
            return u64(-1);
        if (h.cursor > h.fat32_entry.size_bytes)
            return u64(-1);
        const u64 size = h.fat32_entry.size_bytes;
        const u64 end = h.cursor + len;
        write_at = h.cursor;
        if (end <= size)
        {
            branch = LegacyWriteBranch::InPlace;
            wrote = fat32::Fat32WriteInPlace(vol, &h.fat32_entry, h.cursor, src, len);
        }
        else if (h.fat32_path[0] == '\0')
        {
            if (h.cursor >= size)
                return u64(-1);
            branch = LegacyWriteBranch::CappedInPlace;
            const u64 take = size - h.cursor;
            wrote = fat32::Fat32WriteInPlace(vol, &h.fat32_entry, h.cursor, src, take);
        }
        else
        {
            branch = LegacyWriteBranch::Growing;
            wrote = fat32::Fat32WriteAtPath(vol, h.fat32_path, h.cursor, src, len);
            if (wrote >= 0)
            {
                // Refresh the cached DirEntry size while still holding the
                // volume pin so a follow-up SeekForProcess(SEEK_END) sees the
                // post-grow size on this exact volume.
                fat32::DirEntry refreshed;
                if (fat32::Fat32LookupPath(vol, h.fat32_path, &refreshed))
                {
                    CopyDirEntry(h.fat32_entry, refreshed);
                }
            }
        }
    }
    if (wrote < 0)
        return u64(-1);
    growth.KeepUpTo(write_at + u64(wrote));
    if (branch == LegacyWriteBranch::InPlace)
    {
        PageCacheNoteBackingWrite(BackingIdentityFat32(h.fat32_volume_idx, h.fat32_entry), h.fat32_path, write_at, src,
                                  u64(wrote));
        h.cursor += u64(wrote);
        if (!operation.CommitMutable(h))
            return u64(-1);
        PublishHandleModify(h);
        note_change(u64(wrote));
        return u64(wrote);
    }
    if (branch == LegacyWriteBranch::CappedInPlace)
    {
        PageCacheNoteBackingWrite(BackingIdentityFat32(h.fat32_volume_idx, h.fat32_entry), h.fat32_path, write_at, src,
                                  u64(wrote));
        h.cursor += u64(wrote);
        if (!operation.CommitMutable(h))
            return u64(-1);
        PublishHandleModify(h);
        note_change(u64(wrote));
        return u64(wrote);
    }
    // Identity is the directory slot + generation (unchanged by growth).
    h.cursor += u64(wrote);
    PageCacheNoteBackingWrite(BackingIdentityFat32(h.fat32_volume_idx, h.fat32_entry), h.fat32_path, write_at, src,
                              u64(wrote));
    if (!operation.CommitMutable(h))
        return u64(-1);
    PublishHandleModify(h);
    note_change(u64(wrote));
    return u64(wrote);
}

u64 WriteForProcess(::duetos::core::Process* proc, u64 handle, const void* src, u64 len)
{
    return WriteForProcessImpl(proc, handle, src, len, nullptr, /*enforce_fs_write_cap=*/false);
}

u64 WriteForProcessSyscall(::duetos::core::Process* proc, u64 handle, const void* src, u64 len,
                           const ::duetos::ipc::PipeMark& start)
{
    return WriteForProcessImpl(proc, handle, src, len, nullptr, /*enforce_fs_write_cap=*/true, &start);
}

u64 WriteAtForProcess(::duetos::core::Process* proc, u64 handle, const void* src, u64 len, u64 position)
{
    return WriteForProcessImpl(proc, handle, src, len, &position, /*enforce_fs_write_cap=*/false);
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
    if (::duetos::core::ProcessWritesLimitedToGrants(proc) &&
        (h.granted_access & ::duetos::core::kPathGrantWriteRow) == 0)
        return u64(-1); // not a file of the write grant (WriteForProcessImpl)
    if (::duetos::core::ProcessWriteRowLapsed(proc, h.granted_access))
        return u64(-1);

    if (h.is_canary)
    {
        ::duetos::security::CanaryTrip("<by-handle>", "truncate-existing");
        return u64(-1);
    }

    // Mass-overwrite guard: a cut costs the file, unless its content came from
    // this handle or an earlier write or cut has counted it; cut to nothing,
    // there is only new data to come.
    const u64 size_before = HandleSize(h);
    const auto note_cut = [proc, &h, size_before](u64 target)
    {
        using GuardState = Process::Win32FileHandle::GuardState;
        if (h.guard_state == GuardState::Existing && target < size_before)
        {
            ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::ExistingFile, 1);
            h.guard_state = GuardState::ExistingCounted;
        }
        if (target == 0)
            h.guard_state = GuardState::Fresh;
    };

    if (h.kind == Process::FsBackingKind::Ntfs)
    {
        ntfs::Volume* vol = ntfs::NtfsVolumeByHandleMutable(h.ntfs_block_handle);
        if (vol == nullptr || !ntfs::NtfsVolumeIsWritable(vol))
            return u64(-1);
        const u64 target_size = (new_size < 0) ? h.cursor : static_cast<u64>(new_size);
        if (!ntfs::NtfsTruncateFile(*vol, h.ntfs_mft_ref, target_size, h.ntfs_sequence))
            return u64(-1);
        PageCacheNoteBackingTruncate(HandleNtfsIdentity(h), nullptr, target_size);
        h.ntfs_size_bytes = target_size;
        note_cut(target_size);
        if (!operation.CommitMutable(h))
            return u64(-1);
        return 0;
    }

    if (h.kind == Process::FsBackingKind::RamVol)
    {
        if (IsKernelPrivateRamVolPath(h.ramvol_path))
            return u64(-1);
        const u64 target_size = (new_size < 0) ? h.cursor : static_cast<u64>(new_size);
        // Shrinks free frames, grows zero-fill against the quota; a sealed
        // file refuses. Noted by the node the truncate reached, as writes are.
        const ::duetos::fs::quota::QuotaHookResize quota_file(
            h.kind == Process::FsBackingKind::Fat32 || h.kind == Process::FsBackingKind::RamVol,
            {h.kind == Process::FsBackingKind::Fat32 ? ::duetos::fs::quota::QuotaHookBackend::Fat32
                                                     : ::duetos::fs::quota::QuotaHookBackend::RamVol,
             h.kind == Process::FsBackingKind::Fat32 ? h.fat32_volume_idx : 0u, nullptr},
            [&h] { return HandleSize(h); });
        ::duetos::fs::quota::QuotaHookReservation growth(quota_file.Target(), 0u, quota_file.Old(),
                                                         quota_file.GrownTo(target_size));
        duetos::u64 ram_node = 0;
        if (!growth.Ok() || !duetos::fs::RamVolTruncate(h.ramvol_path, target_size, &ram_node))
            return u64(-1);
        growth.Keep();
        quota_file.ShrunkTo(target_size);
        PageCacheNoteBackingTruncate(BackingIdentityOf(Process::kLinuxFdBackingRamVol, 0, ram_node, 0), h.ramvol_path,
                                     target_size);
        note_cut(target_size);
        if (!operation.CommitMutable(h))
            return u64(-1);
        PublishHandleModify(h);
        return 0;
    }

    if (h.kind == Process::FsBackingKind::DuetFs)
    {
        if (!DuetFsHandleNodeIsLive(h))
            return u64(-1); // node id reused by another file: never resize it
        const u64 target_size = (new_size < 0) ? h.cursor : static_cast<u64>(new_size);
        // DuetFS sizes end at kMaxFileBytes (u32): never narrow a larger one.
        if (target_size > duetos::fs::duetfs::kMaxFileBytes)
            return u64(-1);
        const auto dev = DuetFsDeviceFor(h.duetfs_block_handle, h.expected_block_gen);
        if (dev.read == nullptr ||
            duetfs_truncate(&dev, h.duetfs_node_id, static_cast<u32>(target_size)) != duetos::fs::duetfs::kStatusOk)
            return u64(-1);
        PageCacheNoteBackingTruncate(HandleDuetFsIdentity(h), nullptr, target_size);
        h.duetfs_size_bytes = target_size;
        note_cut(target_size);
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
    Fat32RoutePin trunc_pin{h.expected_block_gen, (h.expected_mount_incarnation != 0u)
                                                      ? h.expected_mount_incarnation
                                                      : h.fat32_entry.mount_incarnation};
    if (!trunc_pin.IsPinned())
    {
        const u64 live_inc = fat32::Fat32VolumeMountIncarnation(vol);
        if (live_inc == 0u)
            return u64(-1);
        trunc_pin.expected_incarnation = live_inc;
    }
    const ::duetos::fs::quota::QuotaHookResize quota_file(
        h.kind == Process::FsBackingKind::Fat32 || h.kind == Process::FsBackingKind::RamVol,
        {h.kind == Process::FsBackingKind::Fat32 ? ::duetos::fs::quota::QuotaHookBackend::Fat32
                                                 : ::duetos::fs::quota::QuotaHookBackend::RamVol,
         h.kind == Process::FsBackingKind::Fat32 ? h.fat32_volume_idx : 0u, nullptr},
        [&h] { return HandleSize(h); });
    ::duetos::fs::quota::QuotaHookReservation growth(quota_file.Target(), 0u, quota_file.Old(),
                                                     quota_file.GrownTo(target_size));
    if (!growth.Ok())
        return u64(-1); // over the disk quota
    BackingFileIdentity before{};
    fat32::DirEntry refreshed{};
    {
        Fat32RoutePinGuard pin_guard(vol, trunc_pin);
        if (!pin_guard.Valid() || !RefreshFat32HandleEntry(vol, h))
            return u64(-1); // the path names another file now: never truncate it
        // Pre-truncate identity: a shrink to 0 frees the chain and retires the
        // slot generation; the cached pages of the old generation are zeroed.
        before = BackingIdentityFat32(h.fat32_volume_idx, h.fat32_entry);
        // Resolve + truncate by identity under one volume-lock hold: the handle's
        // own file even if renamed since, never a file that took its path.
        if (fat32::Fat32TruncateAtSlot(vol, h.fat32_entry.slot_pos, h.fat32_entry.slot_gen, target_size) < 0 ||
            !fat32::Fat32EntryAtSlot(vol, h.fat32_entry.slot_pos, h.fat32_entry.slot_gen, &refreshed))
            return u64(-1);
    }
    growth.Keep();
    quota_file.ShrunkTo(target_size);
    PageCacheNoteBackingTruncate(before, h.fat32_path, target_size);

    // This handle follows the file to its (possibly new) slot generation.
    if (refreshed.slot_pos == h.fat32_entry.slot_pos)
        CopyDirEntry(h.fat32_entry, refreshed);
    else
        h.fat32_entry.size_bytes = static_cast<u32>(target_size);
    note_cut(target_size);

    if (!operation.CommitMutable(h))
        return u64(-1);
    PublishHandleModify(h);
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
    Fat32RoutePin disk_pin{};
    u32 duet_handle = 0;
    u32 duet_expected_gen = 0;
    char duet_sub[kPathMax];
    bool duet_read_only = false;
    if (ParseDuetFsPathForOp(proc, path, false, &duet_handle, duet_sub, nullptr, &duet_expected_gen, &duet_read_only))
    {
        if (duet_read_only)
            return u64(-1);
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
        const auto dev = DuetFsDeviceFor(duet_handle, duet_expected_gen);
        if (dev.read == nullptr)
            return u64(-1);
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
        dh.expected_block_gen = duet_expected_gen;
        dh.expected_mount_incarnation = 0;
        dh.duetfs_block_handle = duet_handle;
        dh.duetfs_node_id = new_id;
        dh.duetfs_generation = duetos::fs::duetfs::DuetFsNodeGeneration(duet_handle, new_id);
        dh.duetfs_size_bytes = init_len;
        dh.cursor = 0;
        dh.guard_state = Process::Win32FileHandle::GuardState::Fresh;
        dh.is_canary = CheckOrNoteCanaryDuetNode(duet_handle, new_id, dh.duetfs_generation,
                                                 ::duetos::security::CanaryMatchesPath(duet_sub));
        (void)CopyPathInto(dh.fat32_path, nullptr);
        const u64 handle = reservation.Publish(dh);
        if (handle == u64(-1))
        {
            (void)DuetFsUnlinkPathTracked(&dev, duet_handle, reinterpret_cast<const u8*>(duet_sub), sub_len + 1);
            return u64(-1);
        }
        if (init_len > 0)
            ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::NewData, init_len);
        return handle;
    }
    u32 ntfs_handle = 0;
    char ntfs_sub[kPathMax];
    bool ntfs_read_only = false;
    if (ParseNtfsPath(proc, path, &ntfs_handle, ntfs_sub, &ntfs_read_only))
    {
        if (ntfs_read_only)
            return u64(-1);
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

        // The sequence goes with the record into every later call: another
        // process can delete the new file, and the record can be reused, at
        // any point before the handle is published.
        u64 child_ref = 0;
        u16 child_sequence = 0;
        if (!ntfs::NtfsCreateFile(*vol, ntfs_sub, false, &child_ref, &child_sequence))
            return u64(-1);

        if (init_len > 0 && init_bytes != nullptr)
        {
            u64 wrote = 0;
            if (!ntfs::NtfsWriteFile(*vol, child_ref, 0, init_bytes, init_len, &wrote, nullptr, child_sequence) ||
                wrote != init_len)
            {
                (void)ntfs::NtfsDeleteFile(*vol, ntfs_sub, child_ref, child_sequence);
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
        nh.ntfs_sequence = child_sequence;
        nh.ntfs_size_bytes = init_len;
        nh.cursor = 0;
        nh.guard_state = Process::Win32FileHandle::GuardState::Fresh;
        nh.is_canary = ::duetos::security::CanaryMatchesPath(ntfs_sub);
        (void)CopyPathInto(nh.fat32_path, nullptr);
        const u64 handle = reservation.Publish(nh);
        if (handle == u64(-1))
        {
            (void)ntfs::NtfsDeleteFile(*vol, ntfs_sub, child_ref, child_sequence);
            return u64(-1);
        }
        if (init_len > 0)
            ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::NewData, init_len);
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Ntfs, ntfs_handle), ntfs_sub,
                                             ::duetos::fs::FsWatchMask::kCreate);
        return handle;
    }
    char rv_abs[kPathMax];
    bool rv_read_only = false;
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs), &rv_read_only))
    {
        if (rv_read_only)
            return u64(-1);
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
        // SYS_FILE_CREATE is create-new (kernel32 CreateFile unlinks first
        // for CREATE_ALWAYS), like the NTFS and DuetFS arms above.
        // RamVolCreateExclusive refuses any existing name (and any name
        // created concurrently) in one RamVol lock hold, and returns the id of
        // the node this call created so init-write or publish rollback never
        // touches a file this call did not create.
        duetos::u64 created_node = 0;
        if (duetos::fs::RamVolCreateExclusive(rv_abs, &created_node) != duetos::fs::RamVolCreateStatus::Created)
            return u64(-1);
        // Roll back only the node this call created, never whatever holds
        // the name by now.
        auto rollback_create = [&]()
        {
            if (created_node != 0 && duetos::fs::RamVolNodeIdOf(rv_abs) == created_node)
                (void)duetos::fs::RamVolUnlink(rv_abs);
        };
        if (created_node == 0)
            return u64(-1);
        if (init_len > 0 && init_bytes != nullptr)
        {
            ::duetos::fs::quota::QuotaHookReservation blocks(
                {::duetos::fs::quota::QuotaHookBackend::RamVol, 0u, nullptr}, 0u, 0u, init_len);
            duetos::u64 ram_node = 0;
            const i64 wrote = blocks.Ok() ? duetos::fs::RamVolWrite(rv_abs, 0, init_bytes, init_len, &ram_node) : -1;
            if (wrote < 0 || static_cast<u64>(wrote) != init_len || ram_node != created_node)
            {
                rollback_create();
                return u64(-1);
            }
            blocks.Keep();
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
        rh.guard_state = Process::Win32FileHandle::GuardState::Fresh;
        rh.is_canary = ::duetos::security::CanaryMatchesPath(rv_abs);
        (void)CopyPathInto(rh.fat32_path, nullptr);
        const u64 handle = reservation.Publish(rh);
        if (handle == u64(-1))
        {
            rollback_create();
            return u64(-1);
        }
        if (init_len > 0)
            ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::NewData, init_len);
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::RamVol, 0), rv_abs,
                                             ::duetos::fs::FsWatchMask::kCreate);
        return handle;
    }
    bool disk_read_only = false;
    if (!ParseDiskPath(proc, path, &disk_idx, disk_rest, &disk_pin, &disk_read_only))
    {
        SerialWrite("[fs/route] create: ramfs path rejected (read-only) \"");
        SerialWrite(path);
        SerialWrite("\"\n");
        return u64(-1);
    }
    if (disk_read_only)
        return u64(-1);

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

    fat32::DirEntry entry;
    ZeroDirEntry(entry);
    Fat32RoutePin create_pin = disk_pin;
    if (!create_pin.IsPinned())
    {
        const u64 live_inc = fat32::Fat32VolumeMountIncarnation(vol);
        if (live_inc == 0u)
            return u64(-1);
        create_pin.expected_incarnation = live_inc;
    }
    {
        Fat32RoutePinGuard pin_guard(vol, create_pin);
        if (!pin_guard.Valid())
            return u64(-1);
        ::duetos::fs::quota::QuotaHookReservation blocks(
            {::duetos::fs::quota::QuotaHookBackend::Fat32, disk_idx, nullptr}, 0u, 0u, init_len);
        const i64 created = blocks.Ok() ? fat32::Fat32CreateAtPath(vol, disk_rest, init_bytes, init_len) : -1;
        if (created >= 0)
            blocks.Keep();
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
    }

    h.kind = Process::FsBackingKind::Fat32;
    h.ramfs_node = nullptr;
    h.fat32_volume_idx = disk_idx;
    h.expected_block_gen = create_pin.expected_block_gen;
    h.expected_mount_incarnation =
        (create_pin.expected_incarnation != 0u) ? create_pin.expected_incarnation : entry.mount_incarnation;
    CopyDirEntry(h.fat32_entry, entry);
    h.cursor = 0;
    // The create-path canary check ran above, before the plant —
    // any create that landed here got a clean verdict, so the
    // handle's is_canary is false. Stash it explicitly so the
    // write path doesn't read uninitialized state.
    h.is_canary = false;
    h.guard_state = Process::Win32FileHandle::GuardState::Fresh;
    if (::duetos::core::ProcessWritesLimitedToGrants(proc))
        h.granted_access = ::duetos::core::kPathGrantWriteRow; // disk_read_only was false: inside the write grant
    (void)CopyPathInto(h.fat32_path, disk_rest);
    // Mass-overwrite guard. Counts the create's init_bytes
    // payload toward the calling process's window: a typical
    // encrypt-loop is "create new file with encrypted contents"
    // followed by unlink-of-original. As new data it only trips
    // together with the unlinks.
    if (init_len > 0)
        ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::NewData, init_len);
    ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Fat32, disk_idx), disk_rest,
                                         ::duetos::fs::FsWatchMask::kCreate);
    const u64 handle = reservation.Publish(h);
    if (handle == u64(-1))
    {
        const Fat32RoutePin rollback_pin{h.expected_block_gen, h.expected_mount_incarnation};
        Fat32RoutePinGuard pin_guard(vol, rollback_pin);
        if (pin_guard.Valid() && entry.slot_pos != 0u)
        {
            fat32::DirEntry live_check{};
            // Resolve by path (never Fat32EntryAtSlot, which follows renames)
            // so a rename + replacement file at `disk_rest` is never deleted.
            const bool same_file =
                fat32::Fat32LookupPath(vol, disk_rest, &live_check) && live_check.slot_pos == entry.slot_pos &&
                live_check.slot_gen == entry.slot_gen &&
                (entry.mount_incarnation == 0u || live_check.mount_incarnation == entry.mount_incarnation);
            if (same_file)
                (void)fat32::Fat32DeleteAtPath(vol, disk_rest);
        }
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
    // A pipe is a non-seeking device: its I/O ignores the cursor. Report
    // position 0 and leave the handle alone, as before the past-EOF change.
    if (IsStreamHandle(proc, handle))
        return 0;
    HandleOperation operation(proc, handle);
    if (!operation.IsValid())
        return u64(-1);
    Process::Win32FileHandle h = operation.Snapshot();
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
        base = HandleSize(h); // live size, not this handle's cached one
        break;
    default:
        return u64(-1);
    }
    u64 target = 0;
    if (!ComputeSeekPosition(base, offset, &target))
        return u64(-1); // negative / overflowing result: cursor unchanged
    h.cursor = target;
    if (!operation.CommitMutable(h))
        return u64(-1);
    return h.cursor;
}

u64 FstatForProcess(::duetos::core::Process* proc, u64 handle, u64* out_size)
{
    using ::duetos::core::Process;
    if (proc == nullptr || out_size == nullptr)
        return u64(-1);
    if (IsStreamHandle(proc, handle))
    {
        *out_size = 0;
        return 0;
    }
    HandleOperation operation(proc, handle);
    if (!operation.IsValid())
        return u64(-1);
    Process::Win32FileHandle h = operation.Snapshot(); // HandleSize refreshes a copy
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
    case Process::FsBackingKind::Exfat:
        key.volume = h.vfs_volume;
        key.id = h.vfs_generation;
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
        // Server end of a named pipe: remove the exact registry entry and give
        // back its listener hold, which is neither a reader nor a writer. A
        // connected client keeps the reference of its own session. Client ends
        // and anonymous pipes keep slot == -1 and skip this hook.
        if (detached.named_pipe_registry_slot >= 0)
            ::duetos::ipc::NamedPipeOnServerClose(detached.named_pipe_registry_slot, detached.named_pipe_registry_gen);
    }
    if (detached.kind == Process::FsBackingKind::DevPts)
        ::duetos::drivers::tty::DevPtsNativeClose(DevPtsHandleOf(detached));
    return 0;
}

i64 DevPtsIoctlForProcess(::duetos::core::Process* proc, u64 handle, u32 request, void* arg, u64 arg_len)
{
    using ::duetos::core::Process;
    if (proc == nullptr)
        return ::duetos::drivers::tty::kDevPtsErrBadf;
    HandleOperation operation(proc, handle);
    if (!operation.IsValid())
        return ::duetos::drivers::tty::kDevPtsErrBadf;
    const Process::Win32FileHandle& h = operation.Snapshot();
    if (h.kind != Process::FsBackingKind::DevPts)
        return ::duetos::drivers::tty::kDevPtsErrNotty;
    return ::duetos::drivers::tty::DevPtsNativeIoctl(DevPtsHandleOf(h), request, arg, static_cast<usize>(arg_len));
}

bool StreamStateForProcess(::duetos::core::Process* proc, u64 handle, u8* peek, u32 peek_cap, HandleStreamState* out)
{
    using Kind = ::duetos::core::Process::FsBackingKind;
    if (out == nullptr)
        return false;
    u32 pipe = 0;
    bool write_end = false;
    const Kind kind = LiveRowKind(proc, handle, &pipe, &write_end);
    if (kind == Kind::None)
        return false;
    *out = {};
    if (kind == Kind::DevPts)
        out->kind = HandleStreamState::Kind::Terminal;
    if (kind != Kind::Pipe)
        return true;

    ::duetos::ipc::PipeEndState state{};
    const bool seen =
        ::duetos::ipc::PipePeek(pipe, write_end, write_end ? nullptr : peek, write_end ? 0 : peek_cap, &state);
    // Nothing held the pipe during the look. A row that is still live has held
    // it all the time. If the handle is closed by now, the slot may have been
    // another pipe's already, and those bytes are not for this program.
    if (!seen || LiveRowKind(proc, handle) != Kind::Pipe)
        return false;
    out->kind = HandleStreamState::Kind::Pipe;
    out->pipe_write_end = write_end;
    out->pipe_other_gone = state.other_gone;
    out->pipe_available = write_end ? 0 : state.available;
    out->pipe_copied = state.copied;
    return true;
}

bool NamedPipeDisconnectForProcess(::duetos::core::Process* proc, u64 handle)
{
    using ::duetos::core::Process;
    if (proc == nullptr)
        return false;
    HandleOperation operation(proc, handle);
    if (!operation.IsValid())
        return false;
    const Process::Win32FileHandle& h = operation.Snapshot();
    return h.kind == Process::FsBackingKind::Pipe && h.named_pipe_registry_slot >= 0 &&
           ::duetos::ipc::NamedPipeDisconnect(h.named_pipe_registry_slot, h.named_pipe_registry_gen);
}

::duetos::ipc::PipeMark PipeCallStart(::duetos::core::Process* proc, u64 handle)
{
    u32 pipe = 0;
    const bool is_pipe = LiveRowKind(proc, handle, &pipe) == ::duetos::core::Process::FsBackingKind::Pipe;
    return is_pipe ? ::duetos::ipc::PipeMarkNow(pipe) : ::duetos::ipc::PipeMark{};
}

i64 PipeFlushForProcess(::duetos::core::Process* proc, u64 handle)
{
    using ::duetos::core::Process;
    if (proc == nullptr)
        return -1;
    HandleOperation operation(proc, handle);
    if (!operation.IsValid())
        return -1;
    const Process::Win32FileHandle& h = operation.Snapshot();
    if (h.kind != Process::FsBackingKind::Pipe || !h.pipe_is_write_end)
        return 0;
    return ::duetos::ipc::PipeFlush(h.pipe_pool_idx, operation.PipeStart());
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
        source.kind == Process::FsBackingKind::Ntfs || source.kind == Process::FsBackingKind::RamVol ||
        source.kind == Process::FsBackingKind::Exfat)
    {
        valid = true;
    }
    // A pseudo-terminal row owns one devpts reference: take the child's now.
    // The source slot's operation mutex is held, so the endpoint cannot be
    // closed underneath this retain.
    const bool devpts_retained = source.kind == Process::FsBackingKind::DevPts &&
                                 ::duetos::drivers::tty::DevPtsNativeDup(DevPtsHandleOf(source));
    if (devpts_retained)
        valid = true;

    if (!valid)
    {
        ::duetos::core::ProcessAbortWin32FileHandle(child, child_reservation);
        return 0;
    }

    // The child starts at the parent's file position (Windows: an inherited
    // handle names the same file object, so a child writing to a log the
    // parent already wrote to appends instead of overwriting from 0).
    // GAP: the position is copied, not shared — later moves by either side
    // are private (Windows shares one FILE_OBJECT offset) — revisit with a
    // kernel-owned, refcounted open-file object behind Win32FileHandle.
    // Named-pipe registry ownership stays exclusively with the original
    // server handle; the child owns only one ordinary pipe end.
    candidate.named_pipe_registry_slot = -1;
    candidate.named_pipe_registry_gen = 0;
    // The row writes on the parent's grant: only a child with the same grants
    // may keep that.
    if (!::duetos::core::PathGrantTablesEqual(parent->path_grants, child->path_grants))
        candidate.granted_access &= ~::duetos::core::kPathGrantWriteRow;

    u64 child_handle = 0;
    if (!::duetos::core::ProcessPublishWin32FileHandle(child, child_reservation, candidate, &child_handle))
    {
        ::duetos::core::ProcessAbortWin32FileHandle(child, child_reservation);
        if (devpts_retained)
            ::duetos::drivers::tty::DevPtsNativeClose(DevPtsHandleOf(candidate));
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
    u32 duet_expected_gen = 0;
    char duet_sub[kPathMax];
    char duet_expanded[kPathMax];
    bool duet_read_only = false;
    if (ParseDuetFsPathForOp(proc, path, false, &duet_handle, duet_sub, &duet_expanded, &duet_expected_gen,
                             &duet_read_only))
    {
        if (duet_read_only)
            return false;
        if (::duetos::security::CanaryCheck(duet_sub, "unlink"))
            return false;
        if (::duetos::security::PersistenceCheck(duet_sub, "unlink"))
            return false;
        const VfsNode resolved = VfsResolveForProcess(proc, duet_expanded, kPathMax);
        if (DuetFsResolvedMatchesPin(resolved, duet_handle, duet_expected_gen) &&
            CheckOrNoteCanaryDuetNode(duet_handle, resolved.duetfs_node_id,
                                      duetos::fs::duetfs::DuetFsNodeGeneration(duet_handle, resolved.duetfs_node_id),
                                      false))
        {
            ::duetos::security::CanaryTrip(duet_sub, "unlink");
            return false;
        }
        const auto dev = DuetFsDeviceFor(duet_handle, duet_expected_gen);
        const u64 sub_len = PathLen(duet_sub);
        if (dev.read == nullptr || DuetFsUnlinkPathTracked(&dev, duet_handle, reinterpret_cast<const u8*>(duet_sub),
                                                           sub_len + 1) != duetos::fs::duetfs::kStatusOk)
        {
            return false;
        }
        ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::ExistingFile, 1);
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::DuetFs, duet_handle), duet_sub,
                                             ::duetos::fs::FsWatchMask::kDelete);
        return true;
    }
    u32 ntfs_handle = 0;
    char ntfs_sub[kPathMax];
    bool ntfs_read_only = false;
    if (ParseNtfsPath(proc, path, &ntfs_handle, ntfs_sub, &ntfs_read_only))
    {
        if (ntfs_read_only)
            return false;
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
        ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::ExistingFile, 1);
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Ntfs, ntfs_handle), ntfs_sub,
                                             ::duetos::fs::FsWatchMask::kDelete);
        return true;
    }
    char rv_abs[kPathMax];
    bool rv_read_only = false;
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs), &rv_read_only))
    {
        if (rv_read_only)
            return false;
        if (::duetos::security::CanaryCheck(rv_abs, "unlink"))
            return false;
        if (::duetos::security::PersistenceCheck(rv_abs, "unlink"))
            return false;
        if (!duetos::fs::RamVolUnlink(rv_abs))
            return false;
        ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::ExistingFile, 1);
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::RamVol, 0), rv_abs,
                                             ::duetos::fs::FsWatchMask::kDelete);
        return true;
    }
    u32 idx = 0;
    char rest[kPathMax];
    Fat32RoutePin pin{};
    bool disk_read_only = false;
    if (!ParseDiskPath(proc, path, &idx, rest, &pin, &disk_read_only) || disk_read_only)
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
    Win32Fat32MutateResult deleted = Win32Fat32MutateResult::Failed;
    {
        Fat32RoutePinGuard pin_guard(v, pin);
        if (!pin_guard.Valid())
            return false;
        fat32::DirEntry entry;
        ZeroDirEntry(entry);
        if (!fat32::Fat32LookupPath(v, rest, &entry) || (entry.attributes & 0x10) != 0)
            return false; // DeleteFile is for files, as on NTFS above
        deleted = Win32Fat32DeleteChecked(v, rest);
    }
    if (deleted != Win32Fat32MutateResult::Ok)
    {
        if (out_sharing_violation != nullptr)
            *out_sharing_violation = deleted == Win32Fat32MutateResult::SharingViolation;
        return false;
    }
    ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::ExistingFile, 1);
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
            const u32 perm = node.duetfs_mode_known
                                 ? node.duetfs_mode
                                 : duetfs::DuetFsNodeModeOr(node.duetfs_block_handle, node.duetfs_node_id,
                                                            duetfs::kModeDefaultFile, node.expected_block_generation);
            *out_read_only = (perm & kOwnerWrite) == 0;
        }
        return true;
    }

    // Legacy pre-mount `/disk/<idx>/...` compatibility fallback (strictly
    // disabled for custom VfsNode roots).
    u32 idx = 0;
    char rest[kPathMax];
    Fat32RoutePin pin{};
    if (ParseDiskPath(proc, path, &idx, rest, &pin))
    {
        const fat32::Volume* v = fat32::Fat32Volume(idx);
        if (v == nullptr)
            return false;
        fat32::DirEntry e;
        {
            Fat32RoutePinGuard pin_guard(v, pin);
            if (!pin_guard.Valid() || !fat32::Fat32LookupPath(v, rest, &e))
                return false;
        }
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
    ::duetos::fs::FsWatchPublishRename(volume, src, dst);
}
} // namespace

bool RenameForProcess(::duetos::core::Process* proc, const char* src, const char* dst, bool* out_sharing_violation)
{
    if (out_sharing_violation != nullptr)
        *out_sharing_violation = false;
    if (proc == nullptr || src == nullptr || dst == nullptr || src[0] == '\0' || dst[0] == '\0')
        return false;
    // For the mass-overwrite guard; the backends do not say what they replaced.
    const bool replaces = StatPathForProcess(proc, dst, nullptr, nullptr, nullptr);
    u32 duet_src_h = 0;
    u32 duet_dst_h = 0;
    u32 duet_src_gen = 0;
    u32 duet_dst_gen = 0;
    char duet_src_sub[kPathMax];
    char duet_dst_sub[kPathMax];
    char duet_src_exp[kPathMax];
    bool duet_src_ro = false;
    bool duet_dst_ro = false;
    if (ParseDuetFsPathForOp(proc, src, false, &duet_src_h, duet_src_sub, &duet_src_exp, &duet_src_gen, &duet_src_ro) &&
        ParseDuetFsPathForOp(proc, dst, false, &duet_dst_h, duet_dst_sub, nullptr, &duet_dst_gen, &duet_dst_ro))
    {
        if (duet_src_ro || duet_dst_ro || !AllowRenameEndpoints(duet_src_sub, duet_dst_sub) ||
            duet_src_h != duet_dst_h || duet_src_gen != duet_dst_gen)
            return false;
        const VfsNode src_resolved = VfsResolveForProcess(proc, duet_src_exp, kPathMax);
        if (DuetFsResolvedMatchesPin(src_resolved, duet_src_h, duet_src_gen) &&
            CheckOrNoteCanaryDuetNode(duet_src_h, src_resolved.duetfs_node_id,
                                      duetos::fs::duetfs::DuetFsNodeGeneration(duet_src_h, src_resolved.duetfs_node_id),
                                      false))
        {
            ::duetos::security::CanaryTrip(duet_src_sub, "rename-src");
            return false;
        }
        const auto dev = DuetFsDeviceFor(duet_src_h, duet_src_gen);
        const u64 s_len = PathLen(duet_src_sub);
        const u64 d_len = PathLen(duet_dst_sub);
        const u32 st = (dev.read == nullptr)
                           ? 1u
                           : DuetFsRenameTracked(&dev, duet_src_h, reinterpret_cast<const u8*>(duet_src_sub), s_len + 1,
                                                 reinterpret_cast<const u8*>(duet_dst_sub), d_len + 1);
        if (st != duetos::fs::duetfs::kStatusOk)
            return false;
        if (replaces)
            ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::ExistingFile, 1);
        PublishRenameWatch(WatchVolume(VfsBackend::DuetFs, duet_src_h), duet_src_sub, duet_dst_sub);
        return true;
    }
    char rv_src[kPathMax];
    char rv_dst[kPathMax];
    bool rv_src_ro = false;
    bool rv_dst_ro = false;
    if (ParseRamVolPath(proc, src, rv_src, sizeof(rv_src), &rv_src_ro) &&
        ParseRamVolPath(proc, dst, rv_dst, sizeof(rv_dst), &rv_dst_ro))
    {
        if (rv_src_ro || rv_dst_ro || !AllowRenameEndpoints(rv_src, rv_dst) ||
            !duetos::fs::RamVolRename(rv_src, rv_dst))
            return false;
        if (replaces)
            ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::ExistingFile, 1);
        PublishRenameWatch(WatchVolume(VfsBackend::RamVol, 0), rv_src, rv_dst);
        return true;
    }
    u32 ntfs_src_h = 0;
    u32 ntfs_dst_h = 0;
    char ntfs_src_sub[kPathMax];
    char ntfs_dst_sub[kPathMax];
    bool ntfs_src_ro = false;
    bool ntfs_dst_ro = false;
    if (ParseNtfsPath(proc, src, &ntfs_src_h, ntfs_src_sub, &ntfs_src_ro) &&
        ParseNtfsPath(proc, dst, &ntfs_dst_h, ntfs_dst_sub, &ntfs_dst_ro))
    {
        if (ntfs_src_ro || ntfs_dst_ro || !AllowRenameEndpoints(ntfs_src_sub, ntfs_dst_sub) || ntfs_src_h != ntfs_dst_h)
            return false;
        ntfs::Volume* vol = ntfs::NtfsVolumeByHandleMutable(ntfs_src_h);
        if (vol == nullptr || !ntfs::NtfsVolumeIsWritable(vol))
            return false;
        if (!ntfs::NtfsRename(*vol, ntfs_src_sub, ntfs_dst_sub))
            return false;
        if (replaces)
            ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::ExistingFile, 1);
        PublishRenameWatch(WatchVolume(VfsBackend::Ntfs, ntfs_src_h), ntfs_src_sub, ntfs_dst_sub);
        return true;
    }
    u32 src_idx = 0;
    u32 dst_idx = 0;
    Fat32RoutePin src_pin{};
    Fat32RoutePin dst_pin{};
    char src_rest[kPathMax];
    char dst_rest[kPathMax];
    bool src_ro = false;
    bool dst_ro = false;
    if (!ParseDiskPath(proc, src, &src_idx, src_rest, &src_pin, &src_ro))
        return false;
    if (!ParseDiskPath(proc, dst, &dst_idx, dst_rest, &dst_pin, &dst_ro))
        return false;
    if (src_ro || dst_ro || !AllowRenameEndpoints(src_rest, dst_rest) || src_idx != dst_idx ||
        !src_pin.Matches(dst_pin))
        return false; // cross-volume rename not supported in v0
    const fat32::Volume* v = fat32::Fat32Volume(src_idx);
    if (v == nullptr)
        return false;
    // Win32 sharing on the source and on a replaced destination; open
    // handles on the source follow the move (FAT32 forward table).
    Win32Fat32MutateResult moved = Win32Fat32MutateResult::Failed;
    {
        Fat32RoutePinGuard pin_guard(v, src_pin);
        if (!pin_guard.Valid())
            return false;
        moved = Win32Fat32RenameChecked(v, src_rest, dst_rest);
    }
    if (moved != Win32Fat32MutateResult::Ok)
    {
        if (out_sharing_violation != nullptr)
            *out_sharing_violation = moved == Win32Fat32MutateResult::SharingViolation;
        return false;
    }
    if (replaces)
        ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::ExistingFile, 1);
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
    u32 duet_expected_gen = 0;
    char duet_sub[kPathMax];
    bool duet_read_only = false;
    if (ParseDuetFsPathForOp(proc, path, false, &duet_handle, duet_sub, nullptr, &duet_expected_gen, &duet_read_only))
    {
        if (duet_read_only)
            return false;
        if (::duetos::security::CanaryCheck(duet_sub, "mkdir") ||
            ::duetos::security::PersistenceCheck(duet_sub, "mkdir"))
            return false;
        const auto dev = DuetFsDeviceFor(duet_handle, duet_expected_gen);
        u32 new_id = 0;
        const u64 sub_len = PathLen(duet_sub);
        const u32 st = (dev.read == nullptr) ? 1u
                                             : duetfs_create_path(&dev, reinterpret_cast<const u8*>(duet_sub),
                                                                  sub_len + 1, duetos::fs::duetfs::kKindDir, &new_id);
        if (st != duetos::fs::duetfs::kStatusOk)
            return false;
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::DuetFs, duet_handle), duet_sub,
                                             ::duetos::fs::FsWatchMask::kCreate | ::duetos::fs::FsWatchMask::kIsDir);
        return true;
    }
    u32 ntfs_handle = 0;
    char ntfs_sub[kPathMax];
    bool ntfs_read_only = false;
    if (ParseNtfsPath(proc, path, &ntfs_handle, ntfs_sub, &ntfs_read_only))
    {
        if (ntfs_read_only)
            return false;
        if (::duetos::security::CanaryCheck(ntfs_sub, "mkdir") ||
            ::duetos::security::PersistenceCheck(ntfs_sub, "mkdir"))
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
    bool rv_read_only = false;
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs), &rv_read_only))
    {
        if (rv_read_only)
            return false;
        if (::duetos::security::CanaryCheck(rv_abs, "mkdir") || ::duetos::security::PersistenceCheck(rv_abs, "mkdir"))
            return false;
        if (!duetos::fs::RamVolMkdir(rv_abs))
            return false;
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::RamVol, 0), rv_abs,
                                             ::duetos::fs::FsWatchMask::kCreate | ::duetos::fs::FsWatchMask::kIsDir);
        return true;
    }
    u32 disk_idx = 0;
    char disk_rest[kPathMax];
    Fat32RoutePin disk_pin{};
    bool disk_read_only = false;
    if (!ParseDiskPath(proc, path, &disk_idx, disk_rest, &disk_pin, &disk_read_only) || disk_read_only)
        return false;
    if (::duetos::security::CanaryCheck(disk_rest, "mkdir") || ::duetos::security::PersistenceCheck(disk_rest, "mkdir"))
        return false;
    const fat32::Volume* vol = fat32::Fat32Volume(disk_idx);
    if (vol == nullptr)
        return false;
    bool mkdir_ok = false;
    {
        Fat32RoutePinGuard pin_guard(vol, disk_pin);
        if (pin_guard.Valid())
            mkdir_ok = fat32::Fat32MkdirAtPath(vol, disk_rest);
    }
    if (!mkdir_ok)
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
    u32 duet_expected_gen = 0;
    char duet_sub[kPathMax];
    bool duet_read_only = false;
    if (ParseDuetFsPathForOp(proc, path, false, &duet_handle, duet_sub, nullptr, &duet_expected_gen, &duet_read_only))
    {
        if (duet_read_only)
            return false;
        if (::duetos::security::CanaryCheck(duet_sub, "rmdir") ||
            ::duetos::security::PersistenceCheck(duet_sub, "rmdir"))
            return false;
        const auto dev = DuetFsDeviceFor(duet_handle, duet_expected_gen);
        const u64 sub_len = PathLen(duet_sub);
        // DuetFS unlink takes files too: rmdir must refuse everything but a directory.
        duetos::fs::duetfs::LookupResult node{};
        if (dev.read == nullptr ||
            duetfs_lookup(&dev, reinterpret_cast<const u8*>(duet_sub), sub_len + 1, &node) !=
                duetos::fs::duetfs::kStatusOk ||
            node.kind != duetos::fs::duetfs::kKindDir ||
            DuetFsUnlinkPathTracked(&dev, duet_handle, reinterpret_cast<const u8*>(duet_sub), sub_len + 1) !=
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
    bool ntfs_read_only = false;
    if (ParseNtfsPath(proc, path, &ntfs_handle, ntfs_sub, &ntfs_read_only))
    {
        if (ntfs_read_only)
            return false;
        if (::duetos::security::CanaryCheck(ntfs_sub, "rmdir") ||
            ::duetos::security::PersistenceCheck(ntfs_sub, "rmdir"))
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
    bool rv_read_only = false;
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs), &rv_read_only))
    {
        if (rv_read_only)
            return false;
        if (::duetos::security::CanaryCheck(rv_abs, "rmdir") || ::duetos::security::PersistenceCheck(rv_abs, "rmdir"))
            return false;
        if (!duetos::fs::RamVolRmdir(rv_abs))
            return false;
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::RamVol, 0), rv_abs,
                                             ::duetos::fs::FsWatchMask::kDelete | ::duetos::fs::FsWatchMask::kIsDir);
        return true;
    }
    u32 disk_idx = 0;
    char disk_rest[kPathMax];
    Fat32RoutePin disk_pin{};
    bool disk_read_only = false;
    if (!ParseDiskPath(proc, path, &disk_idx, disk_rest, &disk_pin, &disk_read_only) || disk_read_only)
        return false;
    if (::duetos::security::CanaryCheck(disk_rest, "rmdir") || ::duetos::security::PersistenceCheck(disk_rest, "rmdir"))
        return false;
    const fat32::Volume* vol = fat32::Fat32Volume(disk_idx);
    if (vol == nullptr)
        return false;
    bool rmdir_ok = false;
    {
        Fat32RoutePinGuard pin_guard(vol, disk_pin);
        if (pin_guard.Valid())
            rmdir_ok = fat32::Fat32RmdirAtPath(vol, disk_rest);
    }
    if (!rmdir_ok)
        return false;
    ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Fat32, disk_idx), disk_rest,
                                         ::duetos::fs::FsWatchMask::kDelete | ::duetos::fs::FsWatchMask::kIsDir);
    return true;
}

ModeUpdateStatus UpdateModeBitsForProcess(::duetos::core::Process* proc, const char* path, u32 clear_bits, u32 set_bits)
{
    if (proc == nullptr || path == nullptr || path[0] == '\0')
        return ModeUpdateStatus::Invalid;
    if (!win32attr::ModeMasksValid(clear_bits, set_bits))
        return ModeUpdateStatus::Invalid;
    u32 duet_handle = 0;
    u32 duet_expected_gen = 0;
    char duet_sub[kPathMax];
    bool duet_read_only = false;
    if (ParseDuetFsPathForOp(proc, path, true, &duet_handle, duet_sub, nullptr, &duet_expected_gen, &duet_read_only))
    {
        // A read-only mapping of a DuetFS subtree must not have its metadata
        // changed (the Linux chmod twin returns EROFS for the same case).
        if (duet_read_only)
            return ModeUpdateStatus::Denied;
        if (::duetos::security::CanaryCheck(duet_sub, "set-mode") ||
            ::duetos::security::PersistenceCheck(duet_sub, "set-mode"))
            return ModeUpdateStatus::Denied;
        const auto dev = DuetFsDeviceFor(duet_handle, duet_expected_gen);
        if (dev.read == nullptr)
            return ModeUpdateStatus::IoError;
        // duet_sub is symlink-free (expanded above inside the caller's root).
        // duetfs_update_mode_path follows no symlink, so a component swapped
        // for one since then is kStatusSymlinkLoop instead of being followed
        // from the volume root, outside the caller's root.
        const u32 st = duetfs_update_mode_path(&dev, reinterpret_cast<const u8*>(duet_sub), PathLen(duet_sub) + 1,
                                               clear_bits, set_bits);
        if (st == duetos::fs::duetfs::kStatusOk)
        {
            ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::DuetFs, duet_handle), duet_sub,
                                                 ::duetos::fs::FsWatchMask::kAttrib);
            return ModeUpdateStatus::Ok;
        }
        if (st == duetos::fs::duetfs::kStatusNotFound)
            return ModeUpdateStatus::NotFound;
        if (st == duetos::fs::duetfs::kStatusReadOnly || st == duetos::fs::duetfs::kStatusSymlinkLoop)
            return ModeUpdateStatus::Denied;
        if (st == duetos::fs::duetfs::kStatusInvalid)
            return ModeUpdateStatus::Invalid;
        return ModeUpdateStatus::IoError;
    }
    // GAP: FAT32 ATTR_READ_ONLY dirent write - revisit with FAT32 in-place metadata writes.
    // No other backend stores a mode; a missing path is still NotFound.
    u64 size = 0;
    bool is_dir = false;
    if (!StatPathForProcess(proc, path, &size, &is_dir))
        return ModeUpdateStatus::NotFound;
    return ModeUpdateStatus::NotSupported;
}

bool TruncateForProcess(::duetos::core::Process* proc, const char* path, u64 new_size)
{
    if (proc == nullptr || path == nullptr || path[0] == '\0')
        return false;
    // Mass-overwrite guard: a cut costs the file.
    u64 size_before = 0;
    const bool cuts = StatPathForProcess(proc, path, &size_before, nullptr, nullptr) && new_size < size_before;
    u32 duet_handle = 0;
    u32 duet_expected_gen = 0;
    char duet_sub[kPathMax];
    char duet_expanded[kPathMax];
    bool duet_read_only = false;
    if (ParseDuetFsPathForOp(proc, path, true, &duet_handle, duet_sub, &duet_expanded, &duet_expected_gen,
                             &duet_read_only))
    {
        if (duet_read_only)
            return false;
        if (::duetos::security::CanaryCheck(duet_sub, "truncate"))
            return false;
        if (::duetos::security::PersistenceCheck(duet_sub, "truncate"))
            return false;
        const VfsNode resolved = VfsResolveForProcess(proc, duet_expanded, kPathMax);
        if (!DuetFsResolvedMatchesPin(resolved, duet_handle, duet_expected_gen) ||
            resolved.duetfs_kind != duetos::fs::duetfs::kKindFile)
        {
            return false;
        }
        const u64 node_gen = duetos::fs::duetfs::DuetFsNodeGeneration(duet_handle, resolved.duetfs_node_id);
        if (CheckOrNoteCanaryDuetNode(duet_handle, resolved.duetfs_node_id, node_gen, false))
        {
            ::duetos::security::CanaryTrip(duet_sub, "truncate");
            return false;
        }
        // DuetFS sizes end at kMaxFileBytes (u32): narrowing 4 GiB would
        // truncate to 0.
        if (new_size > duetos::fs::duetfs::kMaxFileBytes)
            return false;
        const auto dev = DuetFsDeviceFor(duet_handle, duet_expected_gen);
        if (dev.read == nullptr ||
            duetfs_truncate(&dev, resolved.duetfs_node_id, static_cast<u32>(new_size)) != duetos::fs::duetfs::kStatusOk)
            return false;
        PageCacheNoteBackingTruncate(BackingIdentityOf(::duetos::core::Process::kLinuxFdBackingDuetFs, duet_handle,
                                                       resolved.duetfs_node_id, node_gen, duet_expected_gen),
                                     nullptr, new_size);
        if (cuts)
            ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::ExistingFile, 1);
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::DuetFs, duet_handle), duet_sub,
                                             ::duetos::fs::FsWatchMask::kModify);
        return true;
    }
    u32 ntfs_handle = 0;
    char ntfs_sub[kPathMax];
    bool ntfs_read_only = false;
    if (ParseNtfsPath(proc, path, &ntfs_handle, ntfs_sub, &ntfs_read_only))
    {
        if (ntfs_read_only)
            return false;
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
        if (!static_cast<bool>(ntfs::NtfsTruncateFile(*vol, entry.mft_reference, new_size, entry.sequence)))
            return false;
        PageCacheNoteBackingTruncate(
            BackingIdentityNtfs(ntfs_handle, NtfsFullMftReference(entry.mft_reference, entry.sequence)), nullptr,
            new_size);
        if (cuts)
            ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::ExistingFile, 1);
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Ntfs, ntfs_handle), ntfs_sub,
                                             ::duetos::fs::FsWatchMask::kModify);
        return true;
    }
    char rv_abs[kPathMax];
    bool rv_read_only = false;
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs), &rv_read_only))
    {
        if (rv_read_only)
            return false;
        if (::duetos::security::CanaryCheck(rv_abs, "truncate"))
            return false;
        if (::duetos::security::PersistenceCheck(rv_abs, "truncate"))
            return false;
        const ::duetos::fs::quota::QuotaHookResize quota_file(
            true, {::duetos::fs::quota::QuotaHookBackend::RamVol, 0u, nullptr},
            [&rv_abs]
            {
                duetos::u64 size = 0;
                return duetos::fs::RamVolStat(rv_abs, &size, nullptr, nullptr) ? size : duetos::u64(0);
            });
        ::duetos::fs::quota::QuotaHookReservation growth(quota_file.Target(), 0u, quota_file.Old(),
                                                         quota_file.GrownTo(new_size));
        duetos::u64 ram_node = 0;
        if (!growth.Ok() || !duetos::fs::RamVolTruncate(rv_abs, new_size, &ram_node))
            return false;
        growth.Keep();
        quota_file.ShrunkTo(new_size);
        PageCacheNoteBackingTruncate(BackingIdentityOf(::duetos::core::Process::kLinuxFdBackingRamVol, 0, ram_node, 0),
                                     rv_abs, new_size);
        if (cuts)
            ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::ExistingFile, 1);
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::RamVol, 0), rv_abs,
                                             ::duetos::fs::FsWatchMask::kModify);
        return true;
    }
    u32 disk_idx = 0;
    char disk_rest[kPathMax];
    Fat32RoutePin disk_pin{};
    bool disk_read_only = false;
    if (!ParseDiskPath(proc, path, &disk_idx, disk_rest, &disk_pin, &disk_read_only) || disk_read_only)
        return false;
    if (::duetos::security::CanaryCheck(disk_rest, "truncate"))
        return false;
    if (::duetos::security::PersistenceCheck(disk_rest, "truncate"))
        return false;
    const fat32::Volume* vol = fat32::Fat32Volume(disk_idx);
    if (vol == nullptr)
        return false;
    const ::duetos::fs::quota::QuotaHookResize quota_file(
        true, {::duetos::fs::quota::QuotaHookBackend::Fat32, disk_idx, nullptr},
        [vol, &disk_rest]
        {
            fat32::DirEntry now{};
            return fat32::Fat32LookupPath(vol, disk_rest, &now) ? static_cast<duetos::u64>(now.size_bytes)
                                                                : duetos::u64(0);
        });
    ::duetos::fs::quota::QuotaHookReservation growth(quota_file.Target(), 0u, quota_file.Old(),
                                                     quota_file.GrownTo(new_size));
    if (!growth.Ok())
        return false; // over the disk quota
    // Identity captured under the same volume-lock hold as the truncate.
    fat32::DirEntry before{};
    bool trunc_ok = false;
    {
        Fat32RoutePinGuard pin_guard(vol, disk_pin);
        if (!pin_guard.Valid())
            return false;
        trunc_ok = (fat32::Fat32TruncateChecked(vol, disk_rest, 0, 0, new_size, &before, nullptr) ==
                    fat32::Fat32CheckedStatus::Ok);
    }
    if (!trunc_ok)
        return false;
    growth.Keep();
    quota_file.ShrunkTo(new_size);
    PageCacheNoteBackingTruncate(BackingIdentityFat32(disk_idx, before), disk_rest, new_size);
    if (cuts)
        ::duetos::core::RecordFsChange(proc, ::duetos::core::FsChange::ExistingFile, 1);
    ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::Fat32, disk_idx), disk_rest,
                                         ::duetos::fs::FsWatchMask::kModify);
    return true;
}

bool SymlinkForProcess(::duetos::core::Process* proc, const char* path, const char* target)
{
    if (proc == nullptr || path == nullptr || target == nullptr || path[0] == '\0' || target[0] == '\0')
        return false;
    char rv_abs[kPathMax];
    bool rv_read_only = false;
    if (ParseRamVolPath(proc, path, rv_abs, sizeof(rv_abs), &rv_read_only))
    {
        if (rv_read_only)
            return false;
        if (::duetos::security::CanaryCheck(rv_abs, "symlink") ||
            ::duetos::security::PersistenceCheck(rv_abs, "symlink"))
            return false;
        if (!duetos::fs::RamVolSymlink(rv_abs, target))
            return false;
        ::duetos::fs::FsWatchPublishOnVolume(WatchVolume(VfsBackend::RamVol, 0), rv_abs,
                                             ::duetos::fs::FsWatchMask::kCreate);
        return true;
    }
    u32 duet_handle = 0;
    u32 duet_expected_gen = 0;
    char duet_sub[kPathMax];
    bool duet_read_only = false;
    if (!ParseDuetFsPathForOp(proc, path, false, &duet_handle, duet_sub, nullptr, &duet_expected_gen,
                              &duet_read_only) ||
        duet_read_only)
        return false;
    if (::duetos::security::CanaryCheck(duet_sub, "symlink") ||
        ::duetos::security::PersistenceCheck(duet_sub, "symlink"))
        return false;
    const auto dev = DuetFsDeviceFor(duet_handle, duet_expected_gen);
    u32 new_id = 0;
    const u64 sub_len = PathLen(duet_sub);
    const u64 tgt_len = PathLen(target);
    const u32 st = (dev.read == nullptr)
                       ? 1u
                       : duetfs_create_symlink(&dev, reinterpret_cast<const u8*>(duet_sub), sub_len + 1,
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
    u32 e_gen = 0;
    u32 n_gen = 0;
    char e_sub[kPathMax];
    char n_sub[kPathMax];
    char e_exp[kPathMax];
    bool e_ro = false;
    bool n_ro = false;
    if (!ParseDuetFsPathForOp(proc, existing_path, false, &e_handle, e_sub, &e_exp, &e_gen, &e_ro) ||
        !ParseDuetFsPathForOp(proc, new_path, false, &n_handle, n_sub, nullptr, &n_gen, &n_ro))
        return false;
    if (e_ro || n_ro || e_handle != n_handle || e_gen != n_gen)
        return false; // read-only or cross-volume link unsupported
    if (::duetos::security::CanaryCheck(e_sub, "link-src") || ::duetos::security::CanaryCheck(n_sub, "link-dst") ||
        ::duetos::security::PersistenceCheck(e_sub, "link-src") ||
        ::duetos::security::PersistenceCheck(n_sub, "link-dst"))
        return false;
    const VfsNode e_resolved = VfsResolveForProcess(proc, e_exp, kPathMax);
    if (DuetFsResolvedMatchesPin(e_resolved, e_handle, e_gen) &&
        CheckOrNoteCanaryDuetNode(e_handle, e_resolved.duetfs_node_id,
                                  duetos::fs::duetfs::DuetFsNodeGeneration(e_handle, e_resolved.duetfs_node_id), false))
    {
        ::duetos::security::CanaryTrip(e_sub, "link-src");
        return false;
    }
    const auto dev = DuetFsDeviceFor(e_handle, e_gen);
    if (dev.read == nullptr)
        return false;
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
    u32 duet_expected_gen = 0;
    char duet_sub[kPathMax];
    char duet_expanded[kPathMax];
    if (!ParseDuetFsPathForOp(proc, path, false, &duet_handle, duet_sub, &duet_expanded, &duet_expected_gen))
        return u64(-1);
    const VfsNode resolved = VfsResolveForProcess(proc, duet_expanded, kPathMax);
    if (!DuetFsResolvedMatchesPin(resolved, duet_handle, duet_expected_gen) ||
        resolved.duetfs_kind != duetos::fs::duetfs::kKindSymlink)
        return u64(-1);
    const auto dev = DuetFsDeviceFor(duet_handle, duet_expected_gen);
    if (dev.read == nullptr)
        return u64(-1);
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

namespace
{

// FAT32 handle semantics on the existing file `path` (`vol_path` on `vol`),
// through four handles opened at the same size:
//  - B24: after B appends, C's seek-from-end and A's fstat see the live size,
//    and A, parked at the old EOF, reads the appended bytes;
//  - B2: a positional write by D inside the live file but past D's cached
//    size never shrinks the file;
//  - B25: a seek past EOF then a plain write lands at the cursor, and the gap
//    reads as zeros.
// Every check runs and reports on its own; returns the number that failed.
// Restores the file to its starting size.
u32 Fat32HandleSemanticsFailures(::duetos::core::Process& p, const char* path, const fat32::Volume* vol,
                                 const char* vol_path)
{
    using arch::SerialWrite;
    u32 failures = 0;
    auto check = [&](bool ok, const char* what, u64 code)
    {
        if (ok)
            return;
        ++failures;
        SerialWrite("[fs/route-selftest] FAIL (fat32 ");
        SerialWrite(what);
        SerialWrite(")\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x4F00u | code);
    };
    auto live_size = [&]() -> u64
    {
        fat32::DirEntry e{};
        return fat32::Fat32LookupPath(vol, vol_path, &e) ? e.size_bytes : ~0ULL;
    };

    const u64 base = live_size();
    const u64 a = OpenForProcess(&p, path, Win32FileAccessLegacy());
    const u64 b = OpenForProcess(&p, path, Win32FileAccessLegacy());
    const u64 c = OpenForProcess(&p, path, Win32FileAccessLegacy());
    const u64 d = OpenForProcess(&p, path, Win32FileAccessLegacy());
    const bool opened = base != ~0ULL && a != u64(-1) && b != u64(-1) && c != u64(-1) && d != u64(-1);
    check(opened, "semantics open", 1);

    if (opened)
    {
        // B24: one append through B; A, C and D still cache `base`.
        constexpr char kTail[] = "+tail";
        constexpr u64 kTailLen = sizeof(kTail) - 1;
        const bool a_parked = SeekForProcess(&p, a, 0, 2) == base;
        const bool appended =
            SeekForProcess(&p, b, 0, 2) == base && WriteForProcess(&p, b, kTail, kTailLen) == kTailLen;
        check(appended && SeekForProcess(&p, c, -static_cast<i64>(kTailLen), 2) == base,
              "seek-from-end uses the live size", 2);
        u64 a_size = 0;
        check(appended && FstatForProcess(&p, a, &a_size) == 0 && a_size == base + kTailLen,
              "fstat returns the live size", 3);
        char tail[8] = {};
        check(a_parked && appended && ReadForProcess(&p, a, tail, sizeof(tail)) == kTailLen && tail[0] == '+' &&
                  tail[4] == 'l',
              "reader at EOF sees another handle's append", 4);

        // B2: D writes at base+2 (inside the live file, past D's cached size).
        // Verified straight from the volume, independent of the handle code.
        char mid[4] = {};
        fat32::DirEntry e{};
        check(appended && WriteAtForProcess(&p, d, "!", 1, base + 2) == 1 &&
                  fat32::Fat32LookupPath(vol, vol_path, &e) && e.size_bytes == base + kTailLen &&
                  fat32::Fat32ReadAt(vol, &e, base + 2, mid, 3) == 3 && mid[0] == '!' && mid[2] == 'l',
              "positional write past a stale size shrank the file", 5);

        // Positional write starting past live EOF is refused (no holes).
        check(appended && WriteAtForProcess(&p, d, "X", 1, base + kTailLen + 4) == u64(-1) &&
                  live_size() == base + kTailLen,
              "positional write past live EOF refused", 8);

        // B25: B seeks kGap bytes past the live EOF and writes one byte.
        constexpr u64 kGap = 7;
        const u64 old_end = base + kTailLen;
        char gap[kGap + 1];
        for (u64 i = 0; i < sizeof(gap); ++i)
            gap[i] = 'q';
        bool gap_zero = true;
        const bool landed = SeekForProcess(&p, b, static_cast<i64>(old_end + kGap), 0) == old_end + kGap &&
                            WriteForProcess(&p, b, "Z", 1) == 1 && live_size() == old_end + kGap + 1 &&
                            SeekForProcess(&p, c, static_cast<i64>(old_end), 0) == old_end &&
                            ReadForProcess(&p, c, gap, sizeof(gap)) == sizeof(gap) && gap[kGap] == 'Z';
        for (u64 i = 0; i < kGap; ++i)
            gap_zero = gap_zero && gap[i] == 0;
        check(landed && gap_zero, "seek past EOF then write", 6);
    }

    const u64 handles[] = {a, b, c, d};
    for (const u64 h : handles)
    {
        if (h != u64(-1))
            CloseForProcess(&p, h);
    }
    if (base != ~0ULL)
        check(fat32::Fat32TruncateAtPath(vol, vol_path, base) == static_cast<i64>(base), "restore size", 7);
    return failures;
}

} // namespace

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
    // SetFilePointerEx arithmetic: past EOF is legal, below 0 or past
    // INT64_MAX fails; no extreme input may wrap.
    {
        const u64 kPosMax = static_cast<u64>(kI64Max);
        u64 pos = 0;
        const bool ok = ComputeSeekPosition(10, 90, &pos) && pos == 100 && ComputeSeekPosition(100, -100, &pos) &&
                        pos == 0 && ComputeSeekPosition(0, kI64Max, &pos) && pos == kPosMax &&
                        ComputeSeekPosition(kPosMax, -kI64Max, &pos) && pos == 0 &&
                        !ComputeSeekPosition(0, kI64Min, &pos) && !ComputeSeekPosition(50, kI64Min, &pos) &&
                        !ComputeSeekPosition(100, -101, &pos) && !ComputeSeekPosition(50, kI64Max, &pos) &&
                        !ComputeSeekPosition(kPosMax, kI64Min, &pos) && !ComputeSeekPosition(kU64Max, -1, &pos) &&
                        !ComputeSeekPosition(kU64Max, kI64Min, &pos);
        if (!ok)
            ::duetos::core::Panic("fs/route", "Seek arithmetic extreme-value regression");
    }

    if (fat32::Fat32VolumeCount() == 0)
    {
        SerialWrite("[fs/route-selftest] SKIP (no fat32 volumes registered)\n");
        return;
    }

    // Synthesise a thin Process so we can exercise the per-process
    // handle table without dragging the spawn pipeline in. Only the
    // fields the routing layer reads are populated.
    static Process s_test_proc = {};
    s_test_proc.pid = 0xFEEDU;
    const ::duetos::core::ScopedSelfTestAuthorization s_test_proc_authorization(s_test_proc);
    s_test_proc.root = RamfsTrustedRoot();
    for (u32 i = 0; i < Process::kWin32HandleCap; ++i)
    {
        s_test_proc.win32_handles[i].kind = Process::FsBackingKind::None;
        s_test_proc.win32_handles[i].ramfs_node = nullptr;
        s_test_proc.win32_handles[i].fat32_volume_idx = 0;
        s_test_proc.win32_handles[i].cursor = 0;
    }

    // Multi-handle EOF semantics (B2 / B24 / B25) on HELLO.TXT. Unlike the
    // phases below this runs under emulation too: it is a dozen small
    // transfers, and the only route-level coverage of the FAT32 extend path
    // and live-size refresh a QEMU boot gets. It restores the file's size.
    if (!::duetos::core::BootNoDiskWrite())
    {
        if (Fat32HandleSemanticsFailures(s_test_proc, "/disk/0/HELLO.TXT", fat32::Fat32Volume(0), "/HELLO.TXT") != 0)
            return; // each failed check printed its own FAIL line + fired a probe
        SerialWrite("[fs/route-selftest] fat32 handle semantics PASS (live size, positional write past a stale "
                    "size, seek past EOF + zero gap)\n");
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

namespace
{

// Handle semantics on the RamVol file `path` (holding `body`, `body_len`
// bytes): create-new over an existing name (B22), live size across handles
// (B24), seeks past EOF / below 0 (B25), SetEndOfFile (B26) and the inherited
// file position (B27). Every check runs and reports on its own; returns the
// number that failed. Leaves the file truncated to 10 bytes.
u32 RamVolFdHandleSemanticsFailures(::duetos::core::Process& p, const char* path, const char* body, u64 body_len)
{
    using arch::SerialWrite;
    using ::duetos::core::Process;
    u32 failures = 0;
    auto check = [&](bool ok, const char* what, u64 code)
    {
        if (ok)
            return;
        ++failures;
        SerialWrite("[fs/route-ramvol-selftest] FAIL (");
        SerialWrite(what);
        SerialWrite(")\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x4E00u | code);
    };

    // B22: SYS_FILE_CREATE is create-new; the existing file stays intact.
    const u64 dup = CreateForProcess(&p, path, "X", 1);
    if (dup != u64(-1))
        CloseForProcess(&p, dup);
    u64 sz = 0;
    char first = 0;
    check(dup == u64(-1) && duetos::fs::RamVolStat(path, &sz, nullptr, nullptr) && sz == body_len &&
              duetos::fs::RamVolRead(path, 0, &first, 1) == 1 && first == body[0],
          "create-new over an existing file", 1);

    const u64 r = OpenForProcess(&p, path, Win32FileAccessLegacy());
    const u64 w = OpenForProcess(&p, path, Win32FileAccessLegacy());
    if (r == u64(-1) || w == u64(-1))
    {
        check(false, "semantics open", 2);
        if (r != u64(-1))
            CloseForProcess(&p, r);
        if (w != u64(-1))
            CloseForProcess(&p, w);
        return failures;
    }

    // B24: a reader parked at EOF sees bytes appended through another handle.
    const bool r_at_end = SeekForProcess(&p, r, 0, 2) == body_len;
    const bool appended = SeekForProcess(&p, w, 0, 2) == body_len && WriteForProcess(&p, w, "+tail", 5) == 5;
    char tail[8] = {};
    check(r_at_end && appended && ReadForProcess(&p, r, tail, sizeof(tail)) == 5 && tail[0] == '+' && tail[4] == 'l',
          "reader sees another handle's append", 3);

    // B25: a seek past EOF lands there; the next write zero-fills the gap.
    // Positional write starting past live EOF is still refused (no holes).
    const u64 grown = body_len + 5;
    check(WriteAtForProcess(&p, w, "X", 1, grown + 4) == u64(-1) &&
              duetos::fs::RamVolStat(path, &sz, nullptr, nullptr) && sz == grown,
          "positional write past live EOF refused", 8);
    char gap = 'q';
    u64 now = 0;
    check(SeekForProcess(&p, w, static_cast<i64>(grown + 20), 0) == grown + 20 && WriteForProcess(&p, w, "Z", 1) == 1 &&
              FstatForProcess(&p, w, &now) == 0 && now == grown + 21 &&
              duetos::fs::RamVolRead(path, grown + 3, &gap, 1) == 1 && gap == 0,
          "seek past EOF then write", 4);
    // ...and a seek below 0 fails, leaving the cursor where it was.
    check(SeekForProcess(&p, w, 0, 0) == 0 && SeekForProcess(&p, w, 7, 0) == 7 &&
              SeekForProcess(&p, w, -8, 1) == u64(-1) && SeekForProcess(&p, w, 0, 1) == 7,
          "negative seek fails, cursor kept", 5);

    // B26: SetEndOfFile (new_size -1 = the cursor) resizes a RamVol file.
    check(SeekForProcess(&p, w, 10, 0) == 10 && TruncateForProcess(&p, w, -1) == 0 &&
              duetos::fs::RamVolStat(path, &sz, nullptr, nullptr) && sz == 10,
          "SetEndOfFile on RamVol", 6);

    // B27: an inherited handle starts at the parent's file position.
    static Process child = {};
    child.pid = 0xFEEDFU;
    child.root = RamfsTrustedRoot();
    for (u32 i = 0; i < Process::kWin32HandleCap; ++i)
    {
        child.win32_handles[i].kind = Process::FsBackingKind::None;
        child.win32_handles[i].ramfs_node = nullptr;
        child.win32_handles[i].fat32_volume_idx = 0;
        child.win32_handles[i].cursor = 0;
    }
    const bool parent_at_4 = SeekForProcess(&p, r, 4, 0) == 4;
    const u64 inherited = DuplicateForChild(&p, r, &child);
    check(parent_at_4 && inherited != 0 && SeekForProcess(&child, inherited, 0, 1) == 4,
          "inherited handle keeps the file position", 7);
    if (inherited != 0)
        CloseForProcess(&child, inherited);

    // A duplicate inside one process outlives the handle it came from.
    const u64 own = DuplicateForChild(&p, w, &p);
    CloseForProcess(&p, w);
    check(own != 0 && own != w && WriteAtForProcess(&p, w, "N", 1, 0) == u64(-1) &&
              WriteAtForProcess(&p, own, "M", 1, 0) == 1 && duetos::fs::RamVolRead(path, 0, &first, 1) == 1 &&
              first == 'M',
          "own duplicate outlives its source", 9);
    if (own != 0)
        CloseForProcess(&p, own);
    check(DuplicateForChild(&p, w, &p) == 0, "closed handle does not duplicate", 10);

    CloseForProcess(&p, r);
    CloseForProcess(&p, w);
    return failures;
}

// B26 on DuetFS: SetEndOfFile through a /duetfs handle shrinks the file to the
// cursor and grows it with a zero-filled tail, and fstat follows. Prints its
// own PASS / SKIP / FAIL lines and removes its file.
void DuetFsSetEndOfFileSelfTest(::duetos::core::Process& p)
{
    using arch::SerialWrite;
    if (VfsMountFind("/duetfs") == nullptr)
    {
        SerialWrite("[fs/route-duetfs-selftest] SKIP (/duetfs not mounted)\n");
        return;
    }
    u32 failures = 0;
    auto check = [&](bool ok, const char* what, u64 code)
    {
        if (ok)
            return;
        ++failures;
        SerialWrite("[fs/route-duetfs-selftest] FAIL (");
        SerialWrite(what);
        SerialWrite(")\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x4D00u | code);
    };

    constexpr const char* kPath = "/duetfs/RTSIZE.BIN";
    constexpr char kSeed[] = "duetfs-seed";
    const u64 h = CreateForProcess(&p, kPath, kSeed, sizeof(kSeed) - 1);
    check(h != u64(-1), "create", 1);
    if (h != u64(-1))
    {
        u64 sz = 0;
        u64 fsz = 0;
        bool is_dir = true;
        check(SeekForProcess(&p, h, 4, 0) == 4 && TruncateForProcess(&p, h, -1) == 0 &&
                  StatPathForProcess(&p, kPath, &sz, &is_dir) && !is_dir && sz == 4 &&
                  FstatForProcess(&p, h, &fsz) == 0 && fsz == 4,
              "SetEndOfFile shrinks to the cursor", 2);
        char buf[16];
        for (u64 i = 0; i < sizeof(buf); ++i)
            buf[i] = 'q';
        check(TruncateForProcess(&p, h, 12) == 0 && StatPathForProcess(&p, kPath, &sz, nullptr) && sz == 12 &&
                  FstatForProcess(&p, h, &fsz) == 0 && fsz == 12 && SeekForProcess(&p, h, 0, 0) == 0 &&
                  ReadForProcess(&p, h, buf, sizeof(buf)) == 12 && buf[0] == 'd' && buf[3] == 't' && buf[4] == 0 &&
                  buf[11] == 0,
              "SetEndOfFile grows with a zero tail", 3);

        // Shrink through a second handle while `h` still caches size 12, then
        // verify a positional write via `h` between the shrunk live EOF (4)
        // and the stale cached size (12) is refused (no zero-filled hole),
        // while a positional write at live EOF (4) succeeds.
        const u64 h2 = OpenForProcess(&p, kPath, Win32FileAccessLegacy());
        check(h2 != u64(-1), "open second handle", 5);
        if (h2 != u64(-1))
        {
            check(TruncateForProcess(&p, h2, 4) == 0 && StatPathForProcess(&p, kPath, &sz, nullptr) && sz == 4,
                  "second handle shrinks to 4", 6);
            check(WriteAtForProcess(&p, h, "X", 1, 8) == u64(-1) && StatPathForProcess(&p, kPath, &sz, nullptr) &&
                      sz == 4 && FstatForProcess(&p, h, &fsz) == 0 && fsz == 4,
                  "positional write past shrunk live EOF refused", 7);
            check(WriteAtForProcess(&p, h, "!", 1, 4) == 1 && StatPathForProcess(&p, kPath, &sz, nullptr) && sz == 5,
                  "positional write at live EOF succeeds", 8);
            CloseForProcess(&p, h2);
        }

        CloseForProcess(&p, h);
        check(UnlinkForProcess(&p, kPath), "cleanup unlink", 4);
    }
    if (failures == 0)
        SerialWrite("[fs/route-duetfs-selftest] PASS (SetEndOfFile shrink to cursor + zero-filled grow)\n");
}

// SYS_FILE_SET_MODE routing (Win32 SetFileAttributes READONLY) on a real
// /duetfs file: the masked update returns Ok and reads back through the same
// stat SYS_FILE_QUERY_ATTRIBUTES uses, a read-only mapping of the same volume
// is Denied and changes nothing, and the non-DuetFS / missing / bad-mask
// statuses hold. `ramvol_path` is an existing RamVol file. Prints its own
// PASS / SKIP / FAIL lines and removes its file and mount.
void DuetFsSetModeSelfTest(::duetos::core::Process& p, const char* ramvol_path)
{
    using arch::SerialWrite;
    const MountEntry* boot = VfsMountFind("/duetfs");
    if (boot == nullptr)
    {
        SerialWrite("[fs/route-setmode-selftest] SKIP (/duetfs not mounted)\n");
        return;
    }
    u32 failures = 0;
    auto check = [&](bool ok, const char* what, u64 code)
    {
        if (ok)
            return;
        ++failures;
        SerialWrite("[fs/route-setmode-selftest] FAIL (");
        SerialWrite(what);
        SerialWrite(")\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x4C00u | code);
    };
    // READONLY as Win32 sees it, or -1 when the path does not stat.
    auto read_only = [&](const char* path) -> int
    {
        bool ro = false;
        bool is_dir = true;
        if (!StatPathForProcess(&p, path, nullptr, &is_dir, &ro) || is_dir)
            return -1;
        return ro ? 1 : 0;
    };

    constexpr const char* kPath = "/duetfs/RTMODE.BIN";
    constexpr const char* kRoMount = "/rtmode-ro";
    constexpr const char* kRoPath = "/rtmode-ro/RTMODE.BIN";
    constexpr u32 kAllWrite = win32attr::kModeAllWrite;
    constexpr u32 kOwnerWrite = win32attr::kModeOwnerWrite;
    const u64 h = CreateForProcess(&p, kPath, "m", 1);
    check(h != u64(-1), "create", 1);
    if (h != u64(-1))
    {
        CloseForProcess(&p, h);
        check(read_only(kPath) == 0, "new file is not READONLY", 2);
        check(UpdateModeBitsForProcess(&p, kPath, kAllWrite, 0) == ModeUpdateStatus::Ok && read_only(kPath) == 1,
              "set READONLY returns Ok and reads back", 3);
        check(UpdateModeBitsForProcess(&p, kPath, 0, kOwnerWrite) == ModeUpdateStatus::Ok && read_only(kPath) == 0,
              "clear READONLY returns Ok and reads back", 4);

        // The same volume through a read-only mapping: Denied, nothing stored.
        const MountId ro_mount = VfsMountReadOnly(kRoMount, FsType::DuetFs, boot->block_handle);
        check(ro_mount != kInvalidMountId, "read-only mount", 5);
        if (ro_mount != kInvalidMountId)
        {
            check(read_only(kRoPath) == 0, "file visible through the read-only mapping", 6);
            check(UpdateModeBitsForProcess(&p, kRoPath, kAllWrite, 0) == ModeUpdateStatus::Denied &&
                      read_only(kPath) == 0,
                  "read-only mapping is Denied and stores nothing", 7);
            check(VfsUmount(ro_mount), "read-only umount", 8);
        }

        check(UpdateModeBitsForProcess(&p, kPath, 0, 04000) == ModeUpdateStatus::Invalid &&
                  UpdateModeBitsForProcess(&p, kPath, kOwnerWrite, kOwnerWrite) == ModeUpdateStatus::Invalid &&
                  read_only(kPath) == 0,
              "setuid bit and overlapping masks are Invalid", 9);
        check(UpdateModeBitsForProcess(&p, "/duetfs/RTMODE.MISSING", kAllWrite, 0) == ModeUpdateStatus::NotFound,
              "missing DuetFS file is NotFound", 10);
        check(UpdateModeBitsForProcess(&p, ramvol_path, kAllWrite, 0) == ModeUpdateStatus::NotSupported,
              "RamVol file is NotSupported", 11);
        check(UnlinkForProcess(&p, kPath), "cleanup unlink", 12);
    }
    if (failures == 0)
        SerialWrite("[fs/route-setmode-selftest] PASS (DuetFS READONLY set + readback + clear, read-only mapping "
                    "Denied)\n");
}

} // namespace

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
    const ::duetos::core::ScopedSelfTestAuthorization p_authorization(p);
    p.root = RamfsTrustedRoot();
    for (u32 i = 0; i < Process::kWin32HandleCap; ++i)
    {
        p.win32_handles[i].kind = Process::FsBackingKind::None;
        p.win32_handles[i].ramfs_node = nullptr;
        p.win32_handles[i].fat32_volume_idx = 0;
        p.win32_handles[i].cursor = 0;
    }

    // Share this test process (one static ~73 KB Process instead of three).
    DuetFsSetEndOfFileSelfTest(p);
    DuetFsSetModeSelfTest(p, "/run/fdtest");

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

    if (RamVolFdHandleSemanticsFailures(p, "/run/fdtest", msg, mlen) != 0)
    {
        (void)duetos::fs::RamVolUnlink("/run/fdtest");
        return;
    }

    (void)duetos::fs::RamVolUnlink("/run/fdtest");
    SerialWrite("[fs/route-ramvol-selftest] PASS (incl. create-new, live size, seek past EOF, SetEndOfFile, "
                "inherited position)\n");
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
    const ::duetos::core::ScopedSelfTestAuthorization p_authorization(p);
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

    // Three handles on one file, B and C opened at size 13, then A appends.
    // B24: B reads what A appended. B2: a positional write by C past C's
    // old idea of EOF (but inside the live file) never shrinks the file A
    // grew. Both checks run and report before the panic.
    const u64 bh = OpenForProcess(&p, "/mnt/ntfs-rw-selftest/rdir/a.txt", Win32FileAccessLegacy());
    const u64 chh = OpenForProcess(&p, "/mnt/ntfs-rw-selftest/rdir/a.txt", Win32FileAccessLegacy());
    if (bh == u64(-1) || chh == u64(-1))
    {
        CloseForProcess(&p, wh);
        return fail("rw-second-open");
    }
    static constexpr char kGrow[] = "-grown-by-wh"; // file becomes 25 bytes
    const u64 kGrowLen = sizeof(kGrow) - 1;
    const bool grew = SeekForProcess(&p, bh, static_cast<i64>(kSeedLen), 0) == kSeedLen &&
                      SeekForProcess(&p, wh, 0, 2) == kSeedLen && WriteForProcess(&p, wh, kGrow, kGrowLen) == kGrowLen;
    char grown_buf[16]{};
    const bool b_read_append = grew && ReadForProcess(&p, bh, grown_buf, sizeof(grown_buf)) == kGrowLen &&
                               grown_buf[0] == '-' && grown_buf[kGrowLen - 1] == 'h';
    if (!b_read_append)
        SerialWrite("[fs/route-ntfs-selftest] FAIL (rw-reader-sees-append)\n");
    char tail_buf[8]{};
    const bool c_write_kept_size =
        grew && WriteAtForProcess(&p, chh, "!", 1, kSeedLen + 7) == 1 &&
        StatPathForProcess(&p, "/mnt/ntfs-rw-selftest/rdir/a.txt", &sz, nullptr) && sz == kSeedLen + kGrowLen &&
        SeekForProcess(&p, wh, static_cast<i64>(kSeedLen + 7), 0) == kSeedLen + 7 &&
        ReadForProcess(&p, wh, tail_buf, sizeof(tail_buf)) == 5 && tail_buf[0] == '!' && tail_buf[4] == 'h';
    if (!c_write_kept_size)
        SerialWrite("[fs/route-ntfs-selftest] FAIL (rw-positional-write-shrank-file)\n");
    const bool c_past_eof_refused = grew && WriteAtForProcess(&p, chh, "X", 1, kSeedLen + kGrowLen + 4) == u64(-1) &&
                                    StatPathForProcess(&p, "/mnt/ntfs-rw-selftest/rdir/a.txt", &sz, nullptr) &&
                                    sz == kSeedLen + kGrowLen;
    if (!c_past_eof_refused)
        SerialWrite("[fs/route-ntfs-selftest] FAIL (rw-positional-write-past-eof-accepted)\n");
    CloseForProcess(&p, bh);
    CloseForProcess(&p, chh);
    if (!b_read_append || !c_write_kept_size || !c_past_eof_refused)
    {
        CloseForProcess(&p, wh);
        return fail("rw-multi-handle");
    }
    if (TruncateForProcess(&p, wh, static_cast<i64>(kSeedLen)) != 0)
    {
        CloseForProcess(&p, wh);
        return fail("rw-restore-truncate");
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
