// Hosted ASan + UBSan tests, wave-2 lane w2j: Linux FS mutations in
// kernel/subsystems/linux/syscall_fs_mut.cpp over the real RamVol
// (kernel/fs/tmpfs.cpp compiled verbatim) plus recording DuetFS / FAT32 fakes.
//
//   B3  renameat2: RENAME_EXCHANGE (and any unknown flag) used to fall into
//       the replacing rename and destroy the destination. Now: unknown flags
//       and invalid combinations are EINVAL, RamVol swaps atomically,
//       DuetFS / FAT32 refuse EXCHANGE with EINVAL, NOREPLACE never
//       overwrites (RamVol under its lock, DuetFS through the one-call
//       duetfs_rename_noreplace, FAT32 through the guarded veto).
//   B1  truncate(path, >= 4 GiB) narrowed the length to u32 (4 GiB -> 0).
//   Review of 8e7b7d9c: each RamVol rename refusal has its own errno;
//       EXCHANGE on DuetFS / FAT32 with a missing name is ENOENT; a FAT32
//       directory created after the NOREPLACE pre-check is EEXIST; a write
//       crossing the 4 GiB - 1 limit is shortened, not refused; a DuetFS
//       truncate the file cannot hold is EFBIG / ENOSPC (truncate + ftruncate).
//   fs_watch: unlink / mkdir / rmdir / rename events carry their volume, so
//       a watch on one volume never fires for the same relative path on
//       another (FAT32 events also gained their leading '/').
//   fu-modes review: mkdir on a read-only DuetFS mapping (/dr) or device
//       fails in Linux's filename_create order (ENOENT / ENOTDIR from the
//       parent walk, then EEXIST, then EROFS) instead of creating the
//       directory; a parent that is a file is ENOTDIR, not EIO.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/fs_watch.h"
#include "fs/page_cache_identity.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "proc/process.h"
#include "security/canary.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/fs_modify_notify.h"
#include "subsystems/linux/linux_file_mmap.h"
#include "fs/file_times.h"
#include "subsystems/linux/linux_stat_times.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"
#include "util/nospec.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace
{
std::vector<std::string> g_times_set_paths;
} // namespace

// L10: the timestamp overlay and the vDSO realtime clock as recording fakes (the stat / write / open
// handlers under test stamp and read them; the real store is covered by test_linux_stat_times_l10).
namespace duetos::fs::file_times
{
bool Set(const FileTimesKey& key, const FileTimes&, const FileTimes&)
{
    g_times_set_paths.emplace_back(key.path);
    return true;
}
bool Get(const FileTimesKey&, FileTimes*)
{
    return false;
}
void Forget(const FileTimesKey&) {}
bool Replace(const FileTimesKey&, const FileTimes&)
{
    return true;
}
void Rename(const FileTimesKey&, const FileTimesKey&, bool, u64) {}
} // namespace duetos::fs::file_times

namespace duetos::subsystems::linux::internal
{
u64 LinuxRealtimeVdsoNowNs()
{
    return 1700000000ULL * 1000000000ULL;
}
} // namespace duetos::subsystems::linux::internal

using namespace duetos;

// ---------------------------------------------------------------- kernel fakes

namespace
{
bool g_spin_held = false;
std::map<u64, void*> g_frames;
u64 g_next_frame = 0x100000;

struct WatchEvent
{
    fs::FsWatchVolume volume;
    std::string path;
    u32 mask;
};
std::vector<WatchEvent> g_events;

struct FakeNode
{
    bool dir = false;
    u64 slot = 0;
    u64 size = 0;
    u32 mode = 0; // stored permission bits (duetfs_create_path_mode), 0 = default
};
using FakeTree = std::map<std::string, FakeNode>;
FakeTree g_duet[3]; // DuetFS block handles 1 and 2
FakeTree g_fat[2];  // FAT32 volume indices 0 and 1
u64 g_next_slot = 100;
u32 g_duet_tracked_renames = 0;
bool g_duet_device_ro = false; // DuetFS devices refuse writes
// FAT32: the next lookup of this leaf misses once, as if the file were
// created right after the caller's existence pre-check.
std::string g_fat_hide_once;

fs::fat32::Volume g_fat_volumes[2] = {};
core::Process g_proc{};
core::CapSet g_caps{};

// DoFtruncate fakes: one open regular fd (fd 3) whose backing the test sets.
core::Process::LinuxFd g_fd3{};
u32 g_fd_committed_size = 0;
bool g_fd_committed = false;
// fd 3's OFD status flags (open(2) access mode in the low two bits).
u32 g_fd3_status_flags = 2; // O_RDWR
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_spin_held = true;
    return IrqFlags{0};
}
core::Result<IrqFlags> SpinLockTryAcquire(SpinLock&)
{
    if (g_spin_held)
        return core::Err{core::ErrorCode::Deadlock}; // single "CPU": nested
    g_spin_held = true;
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_spin_held = false;
}
} // namespace duetos::sync

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
const char* FindBootCmdline(uptr)
{
    return nullptr;
}
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCap(const Process* p, Cap cap)
{
    return p != nullptr && CapSetHas(g_caps, cap);
}
u64 RecordSandboxDenial(Cap)
{
    return 1;
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
bool LinuxFdAcquire(Process*, u32 fd, u8, LinuxFdAcquired* acquired)
{
    if (fd != 3)
        return false;
    *acquired = LinuxFdAcquired{};
    acquired->snapshot = g_fd3;
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired*) {}
bool LinuxFdIoGuardEnter(const LinuxFdAcquired*, LinuxFdIoGuard*)
{
    return true;
}
void LinuxFdIoGuardExit(LinuxFdIoGuard*) {}
bool LinuxFdIoGuardGetStatusFlags(const LinuxFdIoGuard*, u32* flags_out)
{
    *flags_out = g_fd3_status_flags;
    return true;
}
bool LinuxFdRefreshRetainedRegular(const LinuxFdAcquired* acquired, const LinuxFdIoGuard*, Process::LinuxFd* out)
{
    *out = acquired->snapshot;
    return true;
}
bool LinuxFdCommitRegularMetadataAcquired(Process*, u32, const LinuxFdAcquired*, const LinuxFdIoGuard*,
                                          const LinuxFdRegularMetadataCommit* commit)
{
    g_fd_committed = commit->update_size;
    g_fd_committed_size = commit->size;
    return true;
}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
// What the mass-overwrite guard was told (proc/authorization_context.h FsChange).
struct FsChanges
{
    u64 overwritten = 0;
    u64 fresh = 0;
    u64 files = 0;
};
FsChanges g_changes;
void RecordFsChange(Process*, FsChange kind, u64 amount)
{
    (kind == FsChange::ExistingFile ? g_changes.files
     : kind == FsChange::NewData    ? g_changes.fresh
                                    : g_changes.overwritten) += amount;
}
} // namespace duetos::core

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::calloc(1, static_cast<std::size_t>(bytes));
}
void KFree(void* p)
{
    std::free(p);
}
core::Result<PhysAddr> AllocateFrame()
{
    void* page = std::calloc(1, kPageSize);
    const u64 phys = g_next_frame;
    g_next_frame += kPageSize;
    g_frames[phys] = page;
    return PhysAddr{phys};
}
core::Result<PhysAddr> AllocateUserFrame()
{
    return AllocateFrame();
}
void FreeFrame(PhysAddr frame)
{
    auto it = g_frames.find(frame);
    if (it != g_frames.end())
    {
        std::free(it->second);
        g_frames.erase(it);
    }
}
u64 FreeFramesCount()
{
    return 1u << 20;
}
void* PhysToVirt(PhysAddr phys)
{
    auto it = g_frames.find(phys);
    return it == g_frames.end() ? nullptr : it->second;
}
void PageCacheNoteFileTruncate(const PageCacheFileIdentity&, u64) {}
} // namespace duetos::mm

namespace duetos::security
{
bool CanaryCheck(const char*, const char*)
{
    return false;
}
bool PersistenceCheck(const char*, const char*)
{
    return false;
}
void CanaryTrip(const char*, const char*) {}
} // namespace duetos::security

namespace duetos::fs
{
void FsWatchPublishOnVolume(FsWatchVolume volume, const char* path, u32 mask)
{
    g_events.push_back(WatchEvent{volume, path, mask});
}
u32 FsWatchNewCookie()
{
    static u32 next = 0;
    return ++next;
}
// PublishLinuxFdModify (DoFtruncate) maps a DuetFS fd path back to its volume;
// these tests drive no such ftruncate. Only FAT32 volume 0 and an exFAT mount
// are in the fake mount table; /nowhere/ is under no mount.
bool VfsMapPathForProcess(const core::Process*, const char* path, u64, VfsBackendTarget* out)
{
    *out = VfsBackendTarget{};
    if (std::strncmp(path, "/ex/", 4) == 0)
        out->backend = VfsBackend::Exfat;
    else if (std::strncmp(path, "/fa/", 4) == 0)
        out->backend = VfsBackend::Fat32;
    else if (std::strncmp(path, "/nowhere/", 9) == 0)
        out->backend = VfsBackend::Ramfs;
    else
        return false;
    return true;
}
bool VfsQuotaIsEnforced(VfsBackend, u32)
{
    return false;
}
bool VfsQuotaLockForWrite(VfsBackend, u32, VfsQuotaWriteState* out_state)
{
    if (out_state != nullptr)
        *out_state = VfsQuotaWriteState{};
    return false;
}
i64 VfsQuotaReserveLocked(const core::Process*, u64, u64, VfsQuotaWriteState*)
{
    return 0;
}
i64 VfsQuotaFinishWrite(VfsQuotaWriteState*, bool, u64, u64)
{
    return 0;
}
// Legacy path-only publisher (the pre-fix sites used it): no volume.
void FsWatchPublish(const char* path, u32 mask)
{
    g_events.push_back(WatchEvent{FsWatchVolume{kFsWatchBackendUnknown, 0}, path, mask});
}
} // namespace duetos::fs

// The RamVol under test, verbatim.
#include "../../kernel/fs/tmpfs.cpp"

// ------------------------------------------------- DuetFS / FAT32 fakes

namespace
{
i32 FakeBlockRead(void*, u32, u8*)
{
    return 0;
}

FakeTree& DuetTree(const fs::duetfs::Device* dev)
{
    return g_duet[reinterpret_cast<uptr>(dev->cookie)];
}

std::string DuetPath(const u8* p)
{
    return std::string(reinterpret_cast<const char*>(p));
}

// FAT32 calls take the leaf without its leading '/'; the fake keys on it.
FakeTree& FatTree(const fs::fat32::Volume* v)
{
    return g_fat[(v == &g_fat_volumes[1]) ? 1 : 0];
}

bool HasChildren(const FakeTree& t, const std::string& dir)
{
    const std::string prefix = dir + "/";
    for (const auto& kv : t)
        if (kv.first.compare(0, prefix.size(), prefix) == 0)
            return true;
    return false;
}

void FakeRename(FakeTree& t, const std::string& from, const std::string& to)
{
    FakeNode n = t[from];
    t.erase(from);
    t[to] = n;
}
} // namespace

namespace duetos::fs::duetfs
{
Device DeviceForMountHandle(u32 block_handle)
{
    if (block_handle != 1 && block_handle != 2)
        return Device{nullptr, 0, 1, nullptr, nullptr, nullptr};
    return Device{reinterpret_cast<void*>(static_cast<uptr>(block_handle)),
                  64,
                  g_duet_device_ro ? 1u : 0u,
                  &FakeBlockRead,
                  nullptr,
                  nullptr};
}
Device DeviceForMountHandleForGeneration(u32 block_handle, u32 expected_generation)
{
    if (block_handle != kBootHandleSentinel && expected_generation == 0u)
        return Device{nullptr, 0, 1, nullptr, nullptr, nullptr};
    return DeviceForMountHandle(block_handle);
}
u64 DuetFsNodeGeneration(u32, u32)
{
    return 0;
}
u32 DuetFsUnlinkPathTracked(const Device* dev, u32, const u8* path, usize)
{
    FakeTree& t = DuetTree(dev);
    const std::string p = DuetPath(path);
    auto it = t.find(p);
    if (it == t.end())
        return kStatusNotFound;
    if (it->second.dir && HasChildren(t, p))
        return kStatusDirNotEmpty;
    t.erase(it);
    return kStatusOk;
}
u32 DuetFsRenameTracked(const Device* dev, u32, const u8* old_path, usize, const u8* new_path, usize)
{
    ++g_duet_tracked_renames;
    FakeTree& t = DuetTree(dev);
    if (t.find(DuetPath(old_path)) == t.end())
        return kStatusNotFound;
    FakeRename(t, DuetPath(old_path), DuetPath(new_path)); // replacing rename
    return kStatusOk;
}
extern "C" u32 duetfs_lookup(const Device* dev, const u8* path, usize, LookupResult* out)
{
    FakeTree& t = DuetTree(dev);
    auto it = t.find(DuetPath(path));
    if (it == t.end())
        return kStatusNotFound;
    out->kind = it->second.dir ? kKindDir : kKindFile;
    out->node_id = static_cast<u32>(it->second.slot);
    out->size_bytes = static_cast<u32>(it->second.size);
    out->child_count = 0;
    out->mode = it->second.mode;
    return kStatusOk;
}
// No symlinks on the fake volume; its root "/" is an implicit directory.
extern "C" u32 duetfs_lookup_follow(const Device* dev, const u8* path, usize path_max, LookupResult* out)
{
    if (DuetPath(path) == "/")
    {
        *out = LookupResult{kKindDir, 0, 0, 0, 0755};
        return kStatusOk;
    }
    return duetfs_lookup(dev, path, path_max, out);
}
extern "C" u32 duetfs_create_path(const Device* dev, const u8* path, usize, u32 kind, u32* out_node_id)
{
    FakeTree& t = DuetTree(dev);
    const std::string p = DuetPath(path);
    if (t.count(p) != 0)
        return kStatusNameExists;
    t[p] = FakeNode{kind == kKindDir, g_next_slot++, 0};
    *out_node_id = static_cast<u32>(t[p].slot);
    return kStatusOk;
}
extern "C" u32 duetfs_create_path_mode(const Device* dev, const u8* path, usize, u32 kind, u32 mode, u32* out_node_id)
{
    if ((mode & ~kModePermMask) != 0)
        return kStatusInvalid;
    if (dev->read_only != 0)
        return kStatusReadOnly;
    FakeTree& t = DuetTree(dev);
    const std::string p = DuetPath(path);
    if (t.count(p) != 0)
        return kStatusNameExists;
    const std::string parent = p.substr(0, p.rfind('/'));
    if (!parent.empty())
    {
        auto pit = t.find(parent);
        if (pit == t.end())
            return kStatusNotFound;
        if (!pit->second.dir)
            return kStatusNotADir;
    }
    t[p] = FakeNode{kind == kKindDir, g_next_slot++, 0, mode};
    *out_node_id = static_cast<u32>(t[p].slot);
    return kStatusOk;
}
extern "C" u32 duetfs_rename_noreplace(const Device* dev, const u8* old_path, usize, const u8* new_path, usize)
{
    FakeTree& t = DuetTree(dev);
    if (t.find(DuetPath(old_path)) == t.end())
        return kStatusNotFound;
    if (t.find(DuetPath(new_path)) != t.end())
        return kStatusNameExists;
    FakeRename(t, DuetPath(old_path), DuetPath(new_path));
    return kStatusOk;
}
extern "C" u32 duetfs_node_size(const Device* dev, u32 node_id, u32* out_size_bytes)
{
    for (const auto& kv : DuetTree(dev))
        if (kv.second.slot == node_id)
        {
            if (out_size_bytes != nullptr)
                *out_size_bytes = static_cast<u32>(kv.second.size);
            return kStatusOk;
        }
    return kStatusNotFound;
}
extern "C" u32 duetfs_truncate(const Device* dev, u32 node_id, u32 new_size)
{
    // Sizes the fake volume cannot hold: per-file extent table full from
    // 2 GiB, volume full from 1 GiB. Anything smaller fits.
    if (new_size >= 0x80000000u)
        return kStatusNoSpaceExtents;
    if (new_size >= 0x40000000u)
        return kStatusNoSpaceData;
    for (auto& kv : DuetTree(dev))
        if (kv.second.slot == node_id)
        {
            kv.second.size = new_size;
            return kStatusOk;
        }
    return kStatusNotFound;
}
} // namespace duetos::fs::duetfs

namespace duetos::fs::fat32
{
u32 Fat32VolumeCount()
{
    return 2;
}
const Volume* Fat32Volume(u32 index)
{
    return index < 2 ? &g_fat_volumes[index] : nullptr;
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return false;
}
bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out)
{
    if (!g_fat_hide_once.empty() && g_fat_hide_once == path)
    {
        g_fat_hide_once.clear();
        return false;
    }
    FakeTree& t = FatTree(v);
    auto it = t.find(path);
    if (it == t.end())
        return false;
    *out = DirEntry{};
    out->attributes = it->second.dir ? 0x10 : 0x20;
    out->slot_pos = it->second.slot;
    out->slot_gen = 1;
    out->size_bytes = static_cast<u32>(it->second.size);
    return true;
}
bool Fat32DeleteAtPath(const Volume* v, const char* path)
{
    FakeTree& t = FatTree(v);
    auto it = t.find(path);
    if (it == t.end() || it->second.dir)
        return false; // a file delete never removes a directory
    t.erase(it);
    return true;
}
bool Fat32MkdirAtPath(const Volume* v, const char* path)
{
    FatTree(v)[path] = FakeNode{true, g_next_slot++, 0};
    return true;
}
bool Fat32RmdirAtPath(const Volume* v, const char* path)
{
    FakeTree& t = FatTree(v);
    if (HasChildren(t, path))
        return false;
    return t.erase(path) != 0;
}
bool Fat32RenameAtPathOverwrite(const Volume* v, const char* src_path, const char* dst_path)
{
    FakeTree& t = FatTree(v);
    if (t.find(src_path) == t.end())
        return false;
    auto dst = t.find(dst_path);
    if (dst != t.end() && dst->second.dir && dst_path != std::string(src_path))
        return false; // the overwrite rename never replaces a directory
    FakeRename(t, src_path, dst_path);
    return true;
}
Fat32GuardedStatus Fat32RenameAtPathOverwriteIf(const Volume* v, const char* src_path, const char* dst_path,
                                                Fat32MutationAllowFn allow, void* ctx)
{
    DirEntry s{};
    const bool src_ok = Fat32LookupPath(v, src_path, &s);
    if (src_ok && (s.attributes & 0x10) == 0 && !allow(v, s, ctx))
        return Fat32GuardedStatus::Vetoed;
    DirEntry d{};
    if (Fat32LookupPath(v, dst_path, &d) && (d.attributes & 0x10) == 0 && d.slot_pos != s.slot_pos && !allow(v, d, ctx))
        return Fat32GuardedStatus::Vetoed;
    return Fat32RenameAtPathOverwrite(v, src_path, dst_path) ? Fat32GuardedStatus::Ok : Fat32GuardedStatus::Failed;
}
Fat32CheckedStatus Fat32TruncateChecked(const Volume* v, const char* path, u64, u64, u64 new_size, DirEntry* before,
                                        DirEntry*)
{
    if (!Fat32LookupPath(v, path, before))
        return Fat32CheckedStatus::Stale;
    FatTree(v)[path].size = new_size;
    return Fat32CheckedStatus::Ok;
}
i64 Fat32TruncateAtSlot(const Volume*, u64, u64, u64)
{
    return 0;
}
bool Fat32EntryAtSlot(const Volume*, u64, u64, DirEntry* out)
{
    *out = DirEntry{};
    return true;
}
} // namespace duetos::fs::fat32

namespace duetos::subsystems::linux
{
bool LinuxCgroupIsPath(const char*)
{
    return false;
}
i64 LinuxCgroupMkdir(core::Process*, const char*)
{
    return -1;
}
i64 LinuxCgroupRmdir(core::Process*, const char*)
{
    return -1;
}
} // namespace duetos::subsystems::linux

// ------------------------------------------- production code under test

namespace duetos::subsystems::linux::internal
{
namespace
{
// syscall_fs_mut.cpp's renameat2 flag constants (file-local there).
[[maybe_unused]] constexpr u64 kRenameNoreplace = 0x1;
[[maybe_unused]] constexpr u64 kRenameExchange = 0x2;
[[maybe_unused]] constexpr u64 kRenameWhiteout = 0x4;
[[maybe_unused]] constexpr i64 kRenameEBUSY = -16;
// ...and its open(2) access-mode constants (DoFtruncate).
[[maybe_unused]] constexpr u32 kOAccmode = 0x3;
[[maybe_unused]] constexpr u32 kORdonly = 0x0;

// DoFtruncate's memfd hook: no fd in this test is a memfd.
i64 TryFtruncateMemfd(core::Process*, u32, u64)
{
    return 1;
}

// Path mapping fakes: /tmp, /run -> RamVol; /da, /db -> DuetFS handles 1, 2;
// /fa, /fb -> FAT32 volumes 0, 1. Same out-parameter contracts as the
// production resolvers.
bool HasPrefix(const char* s, const char* prefix)
{
    return std::strncmp(s, prefix, std::strlen(prefix)) == 0;
}

void CopyOut(char (&dst)[256], const char* src)
{
    std::strncpy(dst, src, sizeof(dst) - 1);
    dst[sizeof(dst) - 1] = '\0';
}

bool ResolveRamVolForMutation(const core::Process*, const char* canon, char (&out_abs)[256], bool* out_private_denied)
{
    *out_private_denied = false;
    if (!HasPrefix(canon, "/tmp/") && !HasPrefix(canon, "/run/"))
        return false;
    CopyOut(out_abs, canon);
    return true;
}

// /dr is DuetFS handle 1 again, through a read-only mapping.
bool ResolveDuetFsForMutation(const core::Process*, const char* canon, u32* out_handle, char (&out_sub)[256],
                              bool* out_read_only = nullptr, u32* out_block_gen = nullptr)
{
    if (!HasPrefix(canon, "/da/") && !HasPrefix(canon, "/db/") && !HasPrefix(canon, "/dr/"))
        return false;
    *out_handle = (canon[2] == 'b') ? 2 : 1;
    if (out_read_only != nullptr)
        *out_read_only = canon[2] == 'r';
    if (out_block_gen != nullptr)
        *out_block_gen = 1u;
    CopyOut(out_sub, canon + 3); // "/rest"
    return true;
}

const fs::fat32::Volume* ResolveFat32ForMutation(const core::Process*, const char* canon, char (&out_leaf)[256],
                                                 i64* out_err)
{
    *out_err = HasPrefix(canon, "/ex/") ? kEROFS : kENOENT;
    if (!HasPrefix(canon, "/fa/") && !HasPrefix(canon, "/fb/"))
        return nullptr;
    CopyOut(out_leaf, canon + 4); // "rest", no leading '/'
    return &g_fat_volumes[(canon[2] == 'a') ? 0 : 1];
}

// Mount-gate fakes (the real rules: test_linux_mount_gate_rofs).
bool LinuxPathsOnSameMount(const core::Process*, const char* a, const char* b)
{
    // "/x..." up to the second slash is the mount point here.
    return std::string(a, std::strcspn(a + 1, "/")) == std::string(b, std::strcspn(b + 1, "/"));
}
i64 RefusalAfterLookup(core::Process*, const char*, i64 err, i64, i64)
{
    return err;
}

#include "w2j_require_fs_write.inc"
#include "w2j_mut_path_len.inc"
#include "w2j_copy_mut_path.inc"
#include "w2j_fat32_volume_index_of.inc"
#include "w2j_publish_ramvol.inc"
#include "w2j_publish_duetfs.inc"
#include "w2j_publish_fat32.inc"
#include "w2j_truncate_length_error.inc"
#include "w2j_duetfs_truncate_errno.inc"
#include "w2j_unlink_canonical.inc"
#include "w2j_mkdir_canonical.inc"
#include "w2j_rmdir_canonical.inc"
#include "w2j_fat32_noreplace_allow.inc"
#include "w2j_rename_flags_error.inc"
#include "w2j_rename_canonical.inc"
#include "w2j_regular_write_clamp.inc"
} // namespace
#include "w2j_ro_create_error.inc"

i64 CopyAndCanonicalizeLinuxPath(core::Process*, u64 user_path, char (&out)[256], bool)
{
    CopyOut(out, reinterpret_cast<const char*>(user_path));
    return 0;
}

void LinuxPageCacheNoteTruncate(const core::Process::LinuxFd&, u64) {}

#include "w2j_do_truncate.inc"
#include "w2j_do_ftruncate.inc"
} // namespace duetos::subsystems::linux::internal

// ------------------------------------------------------------------ tests

namespace
{
using namespace duetos::subsystems::linux::internal;

constexpr u32 kBackendFat32 = static_cast<u32>(fs::VfsBackend::Fat32);
constexpr u32 kBackendDuetFs = static_cast<u32>(fs::VfsBackend::DuetFs);
constexpr u32 kBackendRamVol = static_cast<u32>(fs::VfsBackend::RamVol);

void Reset()
{
    for (auto& t : g_duet)
        t.clear();
    for (auto& t : g_fat)
        t.clear();
    g_events.clear();
    g_times_set_paths.clear();
    g_duet_tracked_renames = 0;
    g_duet_device_ro = false;
    g_caps = core::CapSetEmpty();
    core::CapSetAdd(g_caps, core::kCapFsWrite);
}

void PutRam(const char* path, const char* text)
{
    (void)fs::RamVolUnlink(path);
    EXPECT_EQ(fs::RamVolWrite(path, 0, text, std::strlen(text)), static_cast<i64>(std::strlen(text)));
}

std::string ReadRam(const char* path)
{
    char buf[64] = {};
    const i64 n = fs::RamVolRead(path, 0, buf, sizeof(buf) - 1);
    return n < 0 ? std::string("<missing>") : std::string(buf, static_cast<std::size_t>(n));
}

i64 Rename(const char* from, const char* to, u64 flags)
{
    return RenameCanonical(&g_proc, from, to, flags);
}

// inotify's matching rule (inotify.cpp InotifyPublish): an event reaches a
// watch only on the watch's own volume; volume-less events match on path.
bool WatchSees(fs::FsWatchVolume watch_volume, const char* watch_path, const WatchEvent& ev)
{
    const bool same_volume = ev.volume.backend == watch_volume.backend && ev.volume.handle == watch_volume.handle;
    if (ev.volume.backend != fs::kFsWatchBackendUnknown && !same_volume)
        return false;
    return ev.path == watch_path;
}

void TestRenameFlagGate()
{
    Reset();
    PutRam("/tmp/a", "AAA");
    PutRam("/tmp/b", "BBB");
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", 0x8), kEINVAL); // unknown bit
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", kRenameExchange | kRenameNoreplace), kEINVAL);
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", kRenameExchange | kRenameWhiteout), kEINVAL);
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", kRenameWhiteout), kEINVAL);
    EXPECT_EQ(ReadRam("/tmp/a"), std::string("AAA"));
    EXPECT_EQ(ReadRam("/tmp/b"), std::string("BBB"));
    EXPECT_TRUE(g_events.empty());
}

void TestRamVolExchange()
{
    Reset();
    PutRam("/tmp/a", "AAA");
    PutRam("/tmp/b", "BBB");
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", kRenameExchange), 0);
    EXPECT_EQ(ReadRam("/tmp/a"), std::string("BBB"));
    EXPECT_EQ(ReadRam("/tmp/b"), std::string("AAA"));
    EXPECT_EQ(g_events.size(), static_cast<std::size_t>(4)); // a move each way
    // B50: each rename (one move each way) pairs its two halves with one cookie.
    if (g_events.size() == 4)
    {
        EXPECT_TRUE(g_events[0].volume.cookie != 0u);
        EXPECT_EQ(g_events[0].volume.cookie, g_events[1].volume.cookie);
        EXPECT_TRUE(g_events[2].volume.cookie != 0u);
        EXPECT_EQ(g_events[2].volume.cookie, g_events[3].volume.cookie);
        EXPECT_TRUE(g_events[0].volume.cookie != g_events[2].volume.cookie);
    }

    // Across directories, then back.
    EXPECT_TRUE(fs::RamVolMkdir("/tmp/d"));
    PutRam("/tmp/d/c", "CCC");
    EXPECT_EQ(Rename("/tmp/a", "/tmp/d/c", kRenameExchange), 0);
    EXPECT_EQ(ReadRam("/tmp/d/c"), std::string("BBB"));
    EXPECT_EQ(ReadRam("/tmp/a"), std::string("CCC"));

    // Missing destination: ENOENT, nothing moves.
    EXPECT_EQ(Rename("/tmp/a", "/tmp/nope", kRenameExchange), kENOENT);
    EXPECT_EQ(ReadRam("/tmp/a"), std::string("CCC"));
    // A directory cannot trade places with something inside it.
    EXPECT_EQ(Rename("/tmp/d", "/tmp/d/c", kRenameExchange), kEINVAL);
    EXPECT_EQ(ReadRam("/tmp/d/c"), std::string("BBB"));
    // Same file: success, no change.
    EXPECT_EQ(Rename("/tmp/b", "/tmp/b", kRenameExchange), 0);
    EXPECT_EQ(ReadRam("/tmp/b"), std::string("AAA"));

    // Plain rename keeps replacing the target.
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", 0), 0);
    EXPECT_EQ(ReadRam("/tmp/b"), std::string("CCC"));
    EXPECT_EQ(ReadRam("/tmp/a"), std::string("<missing>"));
    (void)fs::RamVolUnlink("/tmp/b");
    (void)fs::RamVolUnlink("/tmp/d/c");
    (void)fs::RamVolRmdir("/tmp/d");
}

void TestRamVolNoReplace()
{
    Reset();
    PutRam("/tmp/a", "AAA");
    PutRam("/tmp/b", "BBB");
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", kRenameNoreplace), kEEXIST);
    EXPECT_EQ(Rename("/tmp/a", "/tmp/a", kRenameNoreplace), kEEXIST);
    EXPECT_EQ(ReadRam("/tmp/b"), std::string("BBB"));
    EXPECT_EQ(Rename("/tmp/a", "/tmp/c", kRenameNoreplace), 0);
    EXPECT_EQ(ReadRam("/tmp/c"), std::string("AAA"));
    EXPECT_EQ(Rename("/tmp/missing", "/tmp/z", kRenameNoreplace), kENOENT);
    (void)fs::RamVolUnlink("/tmp/b");
    (void)fs::RamVolUnlink("/tmp/c");
}

void TestDuetFsFlags()
{
    Reset();
    g_duet[1]["/a"] = FakeNode{false, 1, 3};
    g_duet[1]["/b"] = FakeNode{false, 2, 3};
    EXPECT_EQ(Rename("/da/a", "/da/b", kRenameExchange), kEINVAL);
    EXPECT_EQ(g_duet[1]["/a"].slot, 1ull);
    EXPECT_EQ(g_duet[1]["/b"].slot, 2ull);
    EXPECT_EQ(g_duet_tracked_renames, 0u);
    EXPECT_EQ(Rename("/da/a", "/da/b", kRenameNoreplace), kEEXIST);
    EXPECT_EQ(g_duet[1]["/b"].slot, 2ull);
    EXPECT_EQ(Rename("/da/a", "/da/c", kRenameNoreplace), 0);
    EXPECT_EQ(g_duet[1].count("/a"), static_cast<std::size_t>(0));
    EXPECT_EQ(g_duet[1]["/c"].slot, 1ull);
    EXPECT_EQ(g_duet_tracked_renames, 0u); // NOREPLACE replaces nothing
    EXPECT_EQ(Rename("/da/c", "/da/b", 0), 0);
    EXPECT_EQ(g_duet_tracked_renames, 1u);
    EXPECT_EQ(g_duet[1]["/b"].slot, 1ull);
}

void TestFat32Flags()
{
    Reset();
    g_fat[0]["a"] = FakeNode{false, 11, 0};
    g_fat[0]["b"] = FakeNode{false, 12, 0};
    EXPECT_EQ(Rename("/fa/a", "/fa/b", kRenameExchange), kEINVAL);
    EXPECT_EQ(g_fat[0]["a"].slot, 11ull);
    EXPECT_EQ(g_fat[0]["b"].slot, 12ull);
    EXPECT_EQ(Rename("/fa/a", "/fa/b", kRenameNoreplace), kEEXIST);
    EXPECT_EQ(g_fat[0]["b"].slot, 12ull);
    EXPECT_EQ(Rename("/fa/a", "/fa/c", kRenameNoreplace), 0);
    EXPECT_EQ(g_fat[0]["c"].slot, 11ull);
    EXPECT_EQ(g_fat[0].count("a"), static_cast<std::size_t>(0));

    // The target appears after the pre-check: the guarded rename's veto
    // still refuses to replace it.
    g_fat_hide_once = "b";
    EXPECT_EQ(Rename("/fa/c", "/fa/b", kRenameNoreplace), kEEXIST);
    EXPECT_EQ(g_fat[0]["b"].slot, 12ull);
    EXPECT_EQ(g_fat[0]["c"].slot, 11ull);
    g_fat_hide_once.clear();
}

void TestTruncateLengthNotNarrowed()
{
    Reset();
    g_duet[1]["/f"] = FakeNode{false, 7, 10};
    const char* path = "/da/f";
    const u64 user_path = reinterpret_cast<u64>(path);
    EXPECT_EQ(DoTruncate(user_path, 1ull << 32), kEFBIG);
    EXPECT_EQ(g_duet[1]["/f"].size, 10ull);
    EXPECT_EQ(DoTruncate(user_path, (1ull << 32) + 4), kEFBIG);
    EXPECT_EQ(g_duet[1]["/f"].size, 10ull);
    EXPECT_EQ(DoTruncate(user_path, ~0ull), kEINVAL); // length -1
    EXPECT_EQ(g_duet[1]["/f"].size, 10ull);
    EXPECT_EQ(DoTruncate(user_path, 4096), 0);
    EXPECT_EQ(g_duet[1]["/f"].size, 4096ull);
}

// B1, write side (syscall_io.cpp), Linux generic_write_check_limits: a
// write starting at / past the backend's file limit is EFBIG (false); one
// crossing it is shortened to end at the limit; an offset past the limit
// must not wrap `max_end - offset` into a pass.
bool Clamp(u64 offset, u64 len, u64* out_len, u64 max_end = 0xFFFFFFFFull)
{
    *out_len = len;
    return LinuxRegularWriteClamp(offset, out_len, max_end);
}

void TestWriteRangeClamp()
{
    u64 n = 0;
    EXPECT_TRUE(Clamp(0, 4096, &n));
    EXPECT_EQ(n, 4096ull);
    EXPECT_TRUE(Clamp(0xFFFFFFFFull - 4096, 4096, &n));
    EXPECT_EQ(n, 4096ull);
    EXPECT_TRUE(Clamp(0xFFFFFFFFull, 0, &n));
    EXPECT_EQ(n, 0ull);
    // Crossing the limit: a short write up to it.
    EXPECT_TRUE(Clamp(0xFFFFFFFFull - 4095, 4096, &n));
    EXPECT_EQ(n, 4095ull);
    EXPECT_TRUE(Clamp(0xFFFFFFFFull - 1, 4096, &n));
    EXPECT_EQ(n, 1ull);
    // At / past the limit: EFBIG.
    EXPECT_FALSE(Clamp(0xFFFFFFFFull, 1, &n));
    EXPECT_FALSE(Clamp(1ull << 32, 1, &n));
    EXPECT_FALSE(Clamp((1ull << 32) + 7, 4096, &n));
    EXPECT_FALSE(Clamp(~0ull, 4096, &n));

    // An explicit lower ceiling follows the same rule.
    EXPECT_TRUE(Clamp(1000, 4096, &n, 1100));
    EXPECT_EQ(n, 100ull);
    EXPECT_FALSE(Clamp(1100, 1, &n, 1100));
    EXPECT_FALSE(Clamp(1101, 0, &n, 1100));
    // DuetFS shares the u32 ceiling: a 4 KiB write at 5 MiB passes whole.
    static_assert(fs::duetfs::kMaxFileBytes == 0xFFFFFFFFu);
    EXPECT_TRUE(Clamp(5ull << 20, 4096, &n));
    EXPECT_EQ(n, 4096ull);
}

// Every RamVol rename refusal carries Linux's errno, not a blanket EINVAL.
void TestRamVolRenameErrnos()
{
    Reset();
    EXPECT_TRUE(fs::RamVolMkdir("/tmp/d1"));
    EXPECT_TRUE(fs::RamVolMkdir("/tmp/d2"));
    PutRam("/tmp/d2/inner", "I");
    PutRam("/tmp/f", "F");
    EXPECT_EQ(Rename("/tmp/d1", "/tmp/d2", 0), kENOTEMPTY);  // dir over non-empty dir
    EXPECT_EQ(Rename("/tmp/f", "/tmp/d1", 0), kEISDIR);      // file over dir
    EXPECT_EQ(Rename("/tmp/d1", "/tmp/f", 0), kENOTDIR);     // dir over file
    EXPECT_EQ(Rename("/tmp/d2", "/tmp/d2/sub", 0), kEINVAL); // dir into itself
    EXPECT_EQ(Rename("/tmp/nope", "/tmp/x", 0), kENOENT);    // missing source
    EXPECT_EQ(Rename("/tmp/f", "/tmp/nodir/x", 0), kENOENT); // missing dst parent
    EXPECT_EQ(ReadRam("/tmp/f"), std::string("F"));
    EXPECT_EQ(ReadRam("/tmp/d2/inner"), std::string("I"));

    // Sealed (immutable) source or target: EPERM, as Linux for an immutable inode.
    PutRam("/tmp/s", "S");
    EXPECT_TRUE(fs::RamVolSeal("/tmp/s"));
    EXPECT_EQ(Rename("/tmp/s", "/tmp/s2", 0), kEPERM);
    EXPECT_EQ(Rename("/tmp/f", "/tmp/s", 0), kEPERM);
    EXPECT_EQ(Rename("/tmp/f", "/tmp/s", kRenameExchange), kEPERM);
    EXPECT_EQ(ReadRam("/tmp/s"), std::string("S"));
    EXPECT_EQ(ReadRam("/tmp/f"), std::string("F"));

    // The RamVol root is its mount point: Busy (EBUSY), either side.
    EXPECT_EQ(fs::RamVolRenameEx("/", "/tmp/r", fs::RamVolRenameMode::Replace), fs::RamVolRenameStatus::Busy);
    EXPECT_EQ(fs::RamVolRenameEx("/tmp/f", "/", fs::RamVolRenameMode::Exchange), fs::RamVolRenameStatus::Busy);
    EXPECT_TRUE(g_events.empty());

    // A dir over an EMPTY dir still replaces it.
    EXPECT_EQ(Rename("/tmp/d2", "/tmp/d1", 0), 0);
    EXPECT_EQ(ReadRam("/tmp/d1/inner"), std::string("I"));
    (void)fs::RamVolUnlink("/tmp/d1/inner");
    (void)fs::RamVolRmdir("/tmp/d1");
    (void)fs::RamVolUnlink("/tmp/f");
}

// EXCHANGE on a backend without it: a missing name is ENOENT (Linux resolves
// both names first); only an existing pair reaches the EINVAL GAP.
void TestExchangeMissingNameIsEnoent()
{
    Reset();
    g_duet[1]["/a"] = FakeNode{false, 1, 3};
    EXPECT_EQ(Rename("/da/missing", "/da/a", kRenameExchange), kENOENT);
    EXPECT_EQ(Rename("/da/a", "/da/missing", kRenameExchange), kENOENT);
    g_fat[0]["a"] = FakeNode{false, 11, 0};
    EXPECT_EQ(Rename("/fa/missing", "/fa/a", kRenameExchange), kENOENT);
    EXPECT_EQ(Rename("/fa/a", "/fa/missing", kRenameExchange), kENOENT);
    EXPECT_EQ(g_duet[1]["/a"].slot, 1ull);
    EXPECT_EQ(g_fat[0]["a"].slot, 11ull);
}

// d-linux-files: two different mounted file systems are EXDEV, the code mv and
// shutil.move wait for before they copy and delete. It was EINVAL.
void TestRenameAcrossMountsIsExdev()
{
    constexpr i64 kExdev = -18;
    Reset();
    PutRam("/tmp/x", "X");
    g_duet[1]["/x"] = FakeNode{false, 1, 3};
    g_fat[0]["x"] = FakeNode{false, 11, 0};
    EXPECT_EQ(Rename("/tmp/x", "/fa/y", 0), kExdev);
    EXPECT_EQ(Rename("/fa/x", "/tmp/y", 0), kExdev);
    EXPECT_EQ(Rename("/tmp/x", "/da/y", 0), kExdev);
    EXPECT_EQ(Rename("/da/x", "/fa/y", 0), kExdev);
    EXPECT_EQ(Rename("/da/x", "/db/y", 0), kExdev); // two DuetFS volumes
    EXPECT_EQ(Rename("/fa/x", "/fb/y", 0), kExdev); // two FAT32 volumes
    EXPECT_EQ(Rename("/fa/x", "/fb/y", kRenameNoreplace), kExdev);
    EXPECT_EQ(Rename("/fa/x", "/ex/y", 0), kExdev); // a mount rename cannot write to
    EXPECT_EQ(Rename("/ex/x", "/fa/y", 0), kExdev);
    EXPECT_EQ(Rename("/fa/x", "/nowhere/y", 0), kENOENT);
    // Linux compares the mounts before it looks the source up.
    EXPECT_EQ(Rename("/tmp/missing", "/fa/y", 0), kExdev);
    // Bad flags are still judged first.
    EXPECT_EQ(Rename("/tmp/x", "/fa/y", 0x8), kEINVAL);
    // Nothing moved.
    EXPECT_EQ(g_duet[1]["/x"].slot, 1ull);
    EXPECT_EQ(g_fat[0]["x"].slot, 11ull);
    EXPECT_EQ(g_fat[1].count("y"), static_cast<std::size_t>(0));
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/tmp/x"), 0);
}

// FAT32 NOREPLACE: a DIRECTORY created at the target after the pre-check
// makes the rename fail; that is EEXIST, not EIO.
void TestFat32NoReplaceLateDirectory()
{
    Reset();
    g_fat[0]["c"] = FakeNode{false, 11, 0};
    g_fat[0]["d"] = FakeNode{true, 13, 0};
    g_fat_hide_once = "d";
    EXPECT_EQ(Rename("/fa/c", "/fa/d", kRenameNoreplace), kEEXIST);
    EXPECT_EQ(g_fat[0]["c"].slot, 11ull);
    EXPECT_TRUE(g_fat[0]["d"].dir);
    g_fat_hide_once.clear();
}

// DuetFS truncate: past the u32 format limit EFBIG (never narrowed); a size
// the extent table cannot hold EFBIG; a full volume ENOSPC; never EIO. A
// size far past one 4 MiB transfer works when it fits.
void TestDuetFsTruncateErrnos()
{
    Reset();
    g_duet[1]["/f"] = FakeNode{false, 7, 10};
    const char* path = "/da/f";
    const u64 user_path = reinterpret_cast<u64>(path);
    EXPECT_EQ(DoTruncate(user_path, 0x100000000ull), kEFBIG); // past u32::MAX
    EXPECT_EQ(DoTruncate(user_path, 0x80000000ull), kEFBIG);  // extent table full
    EXPECT_EQ(DoTruncate(user_path, 0x40000000ull), kENOSPC); // volume full
    EXPECT_EQ(g_duet[1]["/f"].size, 10ull);
    EXPECT_EQ(DoTruncate(user_path, 100ull << 20), 0); // 100 MiB fits
    EXPECT_EQ(g_duet[1]["/f"].size, 100ull << 20);
}

// ftruncate(fd): the same length gate and the same DuetFS errnos, and the
// committed OFD size is the new length.
void TestDoFtruncate()
{
    Reset();
    g_duet[1]["/f"] = FakeNode{false, 7, 10};
    g_fd3 = core::Process::LinuxFd{};
    g_fd3.state = 2;
    g_fd3.vfs_backing = core::Process::kLinuxFdBackingDuetFs;
    g_fd3.vfs_volume = 1;
    g_fd3.vfs_block_gen = 1;
    g_fd3.first_cluster = 7;
    g_fd3.vfs_generation = 0;
    g_fd3_status_flags = 2; // O_RDWR
    g_fd_committed = false;
    EXPECT_EQ(DoFtruncate(3, 1ull << 32), kEFBIG);
    EXPECT_EQ(DoFtruncate(3, ~0ull), kEINVAL);
    EXPECT_EQ(DoFtruncate(3, 0x80000000ull), kEFBIG);
    EXPECT_EQ(DoFtruncate(3, 0x40000000ull), kENOSPC);
    EXPECT_EQ(g_duet[1]["/f"].size, 10ull);
    EXPECT_FALSE(g_fd_committed);
    EXPECT_EQ(DoFtruncate(3, 100ull << 20), 0); // 100 MiB fits
    EXPECT_EQ(g_duet[1]["/f"].size, 100ull << 20);
    EXPECT_TRUE(g_fd_committed);
    EXPECT_EQ(g_fd_committed_size, 100u << 20);
    EXPECT_EQ(DoFtruncate(4, 0), kEBADF);

    // A description opened O_RDONLY cannot truncate (Linux: EINVAL, no
    // FMODE_WRITE); the file keeps its size. O_WRONLY can.
    g_fd3_status_flags = 0; // O_RDONLY
    g_fd_committed = false;
    EXPECT_EQ(DoFtruncate(3, 5), kEINVAL);
    EXPECT_EQ(g_duet[1]["/f"].size, 100ull << 20);
    EXPECT_FALSE(g_fd_committed);
    g_fd3_status_flags = 1; // O_WRONLY
    EXPECT_EQ(DoFtruncate(3, 5), 0);
    EXPECT_EQ(g_duet[1]["/f"].size, 5ull);
    g_fd3_status_flags = 2;

    // L10 r4 B1: production-shaped FAT32 fd (`path` is volume-relative with no
    // leading '/', `times_path` is canonical) MUST stamp `times_path`, and a
    // custom-root RamVol fd (`path` backend-translated, `times_path` jailed
    // canonical) MUST stamp `times_path` rather than `path`.
    g_times_set_paths.clear();
    g_fd3 = core::Process::LinuxFd{};
    g_fd3.state = 2;
    g_fd3.vfs_backing = core::Process::kLinuxFdBackingFat32;
    g_fd3.vfs_volume = 0;
    g_fd3.vfs_object = 1;
    g_fd3.vfs_generation = 1;
    std::strncpy(g_fd3.path, "F.TXT", sizeof(g_fd3.path) - 1);
    std::strncpy(g_fd3.times_path, "/fat/F.TXT", sizeof(g_fd3.times_path) - 1);
    EXPECT_EQ(DoFtruncate(3, 4), 0);
    EXPECT_EQ(g_times_set_paths.size(), 1u);
    if (!g_times_set_paths.empty())
        EXPECT_TRUE(g_times_set_paths.back() == "/fat/F.TXT");

    PutRam("/tmp/ftrunc_ram", "abcdef");
    g_times_set_paths.clear();
    g_fd3 = core::Process::LinuxFd{};
    g_fd3.state = 2;
    g_fd3.vfs_backing = core::Process::kLinuxFdBackingRamVol;
    g_fd3.vfs_object = fs::RamVolNodeIdOf("/tmp/ftrunc_ram");
    std::strncpy(g_fd3.path, "/tmp/ftrunc_ram", sizeof(g_fd3.path) - 1);
    std::strncpy(g_fd3.times_path, "/r.txt", sizeof(g_fd3.times_path) - 1);
    EXPECT_EQ(DoFtruncate(3, 2), 0);
    EXPECT_EQ(g_times_set_paths.size(), 1u);
    if (!g_times_set_paths.empty())
        EXPECT_TRUE(g_times_set_paths.back() == "/r.txt");
    (void)fs::RamVolUnlink("/tmp/ftrunc_ram");
}
} // namespace

namespace
{
// Every event of one mutation on volume A: seen by the watch on A, never by
// the watch on B for the same volume-relative path.
void ExpectScoped(fs::FsWatchVolume a, fs::FsWatchVolume b, const char* watch_path)
{
    bool seen_any = false;
    for (const WatchEvent& ev : g_events)
    {
        if (ev.path != watch_path)
            continue;
        seen_any = true;
        EXPECT_TRUE(WatchSees(a, watch_path, ev));
        EXPECT_FALSE(WatchSees(b, watch_path, ev));
    }
    EXPECT_TRUE(seen_any);
}

void TestWatchVolumeScopingDuetFs()
{
    const fs::FsWatchVolume va{kBackendDuetFs, 1};
    const fs::FsWatchVolume vb{kBackendDuetFs, 2};
    Reset();
    g_duet[1]["/x"] = FakeNode{false, 1, 0};
    g_duet[2]["/x"] = FakeNode{false, 2, 0};
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/da/x"), 0);
    ExpectScoped(va, vb, "/x");

    Reset();
    EXPECT_EQ(MkdirCanonical(&g_proc, "/da/d", 0777), 0);
    ExpectScoped(va, vb, "/d");
    g_events.clear();
    EXPECT_EQ(RmdirCanonical(&g_proc, "/da/d"), 0);
    ExpectScoped(va, vb, "/d");

    Reset();
    g_duet[1]["/x"] = FakeNode{false, 1, 0};
    EXPECT_EQ(Rename("/da/x", "/da/y", 0), 0);
    ExpectScoped(va, vb, "/x");
    ExpectScoped(va, vb, "/y");
}

// DuetFS stores the mkdir mode (owner decision 2026-12-13): the requested
// mode masked by S_IRWXUGO | S_ISVTX (mkdir drops setuid / setgid) and by
// the umask (022), written by the create call itself.
void TestMkdirStoresDuetFsMode()
{
    Reset();
    EXPECT_EQ(MkdirCanonical(&g_proc, "/da/m777", 0777), 0);
    EXPECT_EQ(MkdirCanonical(&g_proc, "/da/m700", 0700), 0);
    EXPECT_EQ(MkdirCanonical(&g_proc, "/da/msticky", 07777), 0);
    EXPECT_EQ(MkdirCanonical(&g_proc, "/da/mtyped", 040750), 0);
    EXPECT_EQ(g_duet[1]["/m777"].mode, 0755u);
    EXPECT_EQ(g_duet[1]["/m700"].mode, 0700u);
    EXPECT_EQ(g_duet[1]["/msticky"].mode, 01755u);
    EXPECT_EQ(g_duet[1]["/mtyped"].mode, 0750u);
    EXPECT_TRUE(g_duet[1]["/m777"].dir);
    EXPECT_EQ(MkdirCanonical(&g_proc, "/da/m700", 0700), kEEXIST);
}

// fu-modes review: mkdir on a read-only DuetFS mapping or device fails in
// Linux's filename_create order -- the parent walk (ENOENT / ENOTDIR), then
// EEXIST for an existing name, then EROFS -- and creates nothing (it used to
// create the directory through a read-only mapping). A parent that is a
// regular file is ENOTDIR on a writable mapping too (was EIO).
void TestMkdirReadOnlyAndNotDirErrnos()
{
    Reset();
    g_duet[1]["/dir"] = FakeNode{true, 1, 0};
    g_duet[1]["/file"] = FakeNode{false, 2, 0};
    EXPECT_EQ(MkdirCanonical(&g_proc, "/dr/dir", 0755), kEEXIST);
    EXPECT_EQ(MkdirCanonical(&g_proc, "/dr/file", 0755), kEEXIST);
    EXPECT_EQ(MkdirCanonical(&g_proc, "/dr/missing/x", 0755), kENOENT);
    EXPECT_EQ(MkdirCanonical(&g_proc, "/dr/file/x", 0755), kENOTDIR);
    EXPECT_EQ(MkdirCanonical(&g_proc, "/dr/new", 0755), kEROFS);
    EXPECT_EQ(MkdirCanonical(&g_proc, "/dr/dir/new", 0755), kEROFS);
    g_duet_device_ro = true;
    EXPECT_EQ(MkdirCanonical(&g_proc, "/da/dir", 0755), kEEXIST);
    EXPECT_EQ(MkdirCanonical(&g_proc, "/da/new", 0755), kEROFS);
    g_duet_device_ro = false;
    EXPECT_EQ(g_duet[1].count("/new") + g_duet[1].count("/dir/new") + g_duet[1].count("/missing/x"), 0u);
    EXPECT_EQ(g_events.size(), 0u);
    // Writable mapping, parent is a file: ENOTDIR (was EIO).
    EXPECT_EQ(MkdirCanonical(&g_proc, "/da/file/x", 0755), kENOTDIR);
    EXPECT_EQ(MkdirCanonical(&g_proc, "/da/missing/x", 0755), kENOENT);
    EXPECT_EQ(MkdirCanonical(&g_proc, "/da/dir/new", 0750), 0);
    EXPECT_EQ(g_duet[1]["/dir/new"].mode, 0750u);
}

void TestWatchVolumeScopingFat32()
{
    const fs::FsWatchVolume va{kBackendFat32, 0};
    const fs::FsWatchVolume vb{kBackendFat32, 1};
    Reset();
    g_fat[0]["x"] = FakeNode{false, 21, 0};
    g_fat[1]["x"] = FakeNode{false, 22, 0};
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/fa/x"), 0);
    ExpectScoped(va, vb, "/x"); // watch keys carry the leading '/'

    Reset();
    EXPECT_EQ(MkdirCanonical(&g_proc, "/fa/d", 0777), 0);
    ExpectScoped(va, vb, "/d");
    g_events.clear();
    // unlink(2) refuses a directory by name and says why.
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/fa/d"), kEISDIR);
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/fa/none"), kENOENT);
    EXPECT_EQ(g_events.size(), 0u);
    EXPECT_EQ(RmdirCanonical(&g_proc, "/fa/d"), 0);
    ExpectScoped(va, vb, "/d");

    Reset();
    g_fat[0]["x"] = FakeNode{false, 21, 0};
    EXPECT_EQ(Rename("/fa/x", "/fa/y", 0), 0);
    ExpectScoped(va, vb, "/x");
    ExpectScoped(va, vb, "/y");
}

// unlink(2) of a FAT32 directory is EISDIR, empty or not, and removes nothing.
void TestUnlinkFat32DirectoryIsEisdir()
{
    Reset();
    g_fat[0]["d"] = FakeNode{true, 31, 0};
    g_fat[0]["e"] = FakeNode{true, 32, 0};
    g_fat[0]["d/x"] = FakeNode{false, 33, 0};
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/fa/d"), kEISDIR);
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/fa/e"), kEISDIR);
    EXPECT_EQ(g_fat[0].size(), 3u);
    EXPECT_EQ(g_events.size(), 0u);
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/fa/missing"), kENOENT);
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/fa/d/x"), 0);
}

void TestWatchVolumeScopingRamVol()
{
    // A DuetFS volume mounted with a "/tmp" directory must not see RamVol's
    // /tmp events.
    const fs::FsWatchVolume vram{kBackendRamVol, 0};
    const fs::FsWatchVolume vduet{kBackendDuetFs, 1};
    Reset();
    PutRam("/tmp/x", "X");
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/tmp/x"), 0);
    ExpectScoped(vram, vduet, "/tmp/x");
}

void ExpectChanges(const char* what, u64 overwritten, u64 fresh, u64 files)
{
    const core::FsChanges c = core::g_changes;
    core::g_changes = {};
    if (c.overwritten != overwritten || c.fresh != fresh || c.files != files)
        std::printf("%s: overwritten %llu, new %llu, files %llu\n", what,
                    static_cast<unsigned long long>(c.overwritten), static_cast<unsigned long long>(c.fresh),
                    static_cast<unsigned long long>(c.files));
    EXPECT_EQ(c.overwritten, overwritten);
    EXPECT_EQ(c.fresh, fresh);
    EXPECT_EQ(c.files, files);
}

// The mass-overwrite guard hears of every file whose old content is gone, and
// of nothing else.
void TestGuardCountsDestroyedFiles()
{
    const auto truncate = [](const char* path, u64 length) { return DoTruncate(reinterpret_cast<u64>(path), length); };
    for (const char* root : {"/tmp/", "/da/", "/fa/"})
    {
        Reset();
        core::g_changes = {};
        const std::string a = std::string(root) + "a";
        const std::string b = std::string(root) + "b";
        const std::string c = std::string(root) + "c";
        PutRam("/tmp/a", "0123456789");
        PutRam("/tmp/b", "0123456789");
        g_duet[1]["/a"] = FakeNode{false, 21, 10};
        g_duet[1]["/b"] = FakeNode{false, 22, 10};
        g_fat[0]["a"] = FakeNode{false, 31, 10};
        g_fat[0]["b"] = FakeNode{false, 32, 10};

        EXPECT_EQ(truncate(a.c_str(), 10), 0);
        EXPECT_EQ(truncate(a.c_str(), 11), 0);
        ExpectChanges("same length and longer", 0, 0, 0);
        EXPECT_EQ(truncate(a.c_str(), 10), 0);
        ExpectChanges("one byte shorter", 0, 0, 1);
        EXPECT_EQ(truncate(a.c_str(), 0), 0);
        ExpectChanges("to nothing", 0, 0, 1);

        EXPECT_EQ(Rename(a.c_str(), b.c_str(), kRenameNoreplace), kEEXIST);
        EXPECT_EQ(Rename(a.c_str(), c.c_str(), kRenameNoreplace), 0);
        EXPECT_EQ(Rename(c.c_str(), a.c_str(), 0), 0);
        ExpectChanges("rename to a free name", 0, 0, 0);
        EXPECT_EQ(Rename(a.c_str(), b.c_str(), 0), 0);
        ExpectChanges("rename over a file", 0, 0, 1);

        EXPECT_EQ(UnlinkCanonical(&g_proc, b.c_str()), 0);
        ExpectChanges("unlink", 0, 0, 1);
        EXPECT_EQ(UnlinkCanonical(&g_proc, b.c_str()), kENOENT);
        ExpectChanges("unlink of a missing name", 0, 0, 0);
    }

    // An exchange keeps both files.
    PutRam("/tmp/a", "AAA");
    PutRam("/tmp/b", "BBB");
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", kRenameExchange), 0);
    ExpectChanges("exchange", 0, 0, 0);

    // ftruncate: every descriptor that may cut was counted when it was opened
    // for writing (LinuxFdNoteOpenForGuard), or its file was empty then. One
    // file must not count twice, or once per cut.
    g_fd3 = core::Process::LinuxFd{};
    g_fd3.state = 2;
    g_fd3.vfs_backing = core::Process::kLinuxFdBackingRamVol;
    g_fd3.vfs_object = fs::RamVolNodeIdOf("/tmp/a");
    g_fd3.size = 3;
    std::strncpy(g_fd3.path, "/tmp/a", sizeof(g_fd3.path) - 1);
    g_fd3_status_flags = 2;
    EXPECT_EQ(DoFtruncate(3, 3), 0);
    ExpectChanges("ftruncate to the same length", 0, 0, 0);
    EXPECT_EQ(DoFtruncate(3, 2), 0);
    EXPECT_EQ(DoFtruncate(3, 1), 0);
    ExpectChanges("ftruncate of a file counted at open", 0, 0, 0);
    g_fd3.flags = core::Process::kLinuxFdFlagFreshFile;
    EXPECT_EQ(DoFtruncate(3, 0), 0);
    ExpectChanges("ftruncate of a new file", 0, 0, 0);
    (void)fs::RamVolUnlink("/tmp/a");
    (void)fs::RamVolUnlink("/tmp/b");
}
} // namespace

int main()
{
    fs::RamVolInit(0);
    TestRenameFlagGate();
    TestRamVolExchange();
    TestRamVolNoReplace();
    TestDuetFsFlags();
    TestFat32Flags();
    TestTruncateLengthNotNarrowed();
    TestWriteRangeClamp();
    TestRamVolRenameErrnos();
    TestExchangeMissingNameIsEnoent();
    TestFat32NoReplaceLateDirectory();
    TestRenameAcrossMountsIsExdev();
    TestDuetFsTruncateErrnos();
    TestDoFtruncate();
    TestWatchVolumeScopingDuetFs();
    TestWatchVolumeScopingFat32();
    TestWatchVolumeScopingRamVol();
    TestUnlinkFat32DirectoryIsEisdir();
    TestMkdirStoresDuetFsMode();
    TestMkdirReadOnlyAndNotDirErrnos();
    TestGuardCountsDestroyedFiles();
    // The sealed /tmp/s cannot be unlinked; release every frame still backing
    // a RamVol file so LeakSanitizer sees a clean exit.
    for (auto& kv : g_frames)
        std::free(kv.second);
    g_frames.clear();
    return duetos_host_test::finish_main("w2j_rename_fswatch");
}
