// Deep-pass wave 3 lane w3u-bc (triage group C, Linux file I/O). Compiled
// verbatim from kernel/subsystems/linux/syscall_io.cpp via host_kernel_function:
//   WriteRegularAcquired (+ LinuxRegularWriteClamp, LinuxDuetFsLiveSize,
//   FinishRegularIo / FinishRegularWrite)     B19: O_APPEND race, DuetFS live end
//   WriteMemfdAcquired                         B19 on a memfd
//   WriteIovecRegular / DoWritev               U18: one guard per writev unit
//   PwritevLoop / PreadvLoop / PwritevAppend /
//   DoPreadv2 / DoPwritev2                     B31: RWF_* flags, offset -1
//   WritevGathers                              U18 on a memfd; cgroup per element
//   LinuxFsyncAcquired / LinuxFsyncFd / LinuxFsyncDirectory /
//   LinuxFlushFat32Volume / LinuxFlushDuetFsVolume /
//   DoFsync / DoSyncFileRange                  U3: real flush, EINVAL on pipes,
//                                              directories, kCapFsWrite gate
//   DoLseek                                    SEEK_END live size (DuetFS, FAT32)
//   DoSendfile                                 B29 / B30
// The fd table, backends, flushes, pipes and the scheduler mutex are
// recording fakes.
//
// The append race is modelled by a competitor: another Linux appender that
// runs inside the size-probe window (the fake RamVolStat / MemfdSize) unless
// the append section is held, in which case it waits for MutexUnlock, as a
// second task blocked on g_linux_append_mutex would.

#include "host_test_helper.h"

#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "fs/file_times.h"
#include "fs/file_route.h"
#include "fs/fs_watch.h"
#include "fs/mount.h"
#include "fs/page_cache_identity.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/linux_exit_work.h"
#include "security/canary.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "subsystems/linux/fs_modify_notify.h"
#include "subsystems/linux/linux_append_section.h"
#include "subsystems/linux/linux_file_mmap.h"
#include "subsystems/linux/linux_stat_times.h"
#include "subsystems/linux/linux_tty_gate.h"
#include "subsystems/linux/syscall_internal.h"
#include "util/nospec.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace
{
using duetos::u32;
using duetos::u64;
using duetos::u8;

struct FakeFd
{
    u8 state = 0;
    u8 flags = 0;
    u8 backing = 0;
    u32 volume = 0;
    u32 block_gen = 0;
    u32 first_cluster = 0;
    u64 vfs_object = 0;
    u64 vfs_generation = 0;
    u32 size = 0; // OFD size mirror
    u32 status_flags = 0;
    u64 offset = 0; // OFD file position
    const char* path = "";
};

duetos::core::Process g_proc{};
FakeFd g_fds[16];
int g_fat_writes = 0; // writes that reached a FAT32 volume
std::string g_ram;    // the RamVol file
std::string g_duet;   // the DuetFS file
std::string g_memfd;  // the memfd
std::string g_in;     // sendfile input file
std::string g_pipe;   // pipe contents
std::string g_out;    // sendfile regular output file
u64 g_pipe_cap = 0;   // pipe capacity
u32 g_ram_writes = 0; // RamVolWrite calls
u32 g_duet_last_off = 0;
u32 g_readv_calls = 0;
u32 g_sync_calls = 0; // DoSync (the old sync_file_range path)
u32 g_fat_syncs = 0;  // Fat32SyncStatus calls
u32 g_fat_unlocked_syncs = 0;
bool g_fat_lock_held = false;
bool g_fat_lock_busy = false;
bool g_fat_forget_on_lock = false;
bool g_fat_slot_present = true;
u32 g_block_flushes = 0;
u32 g_last_flush_handle = 0;
duetos::i32 g_flush_rc = 0;
bool g_fs_write_cap = true; // ProcessHasCap(kCapFsWrite)
// VfsMapPathForProcess result: the path's backend, volume handle, mount mode.
bool g_map_ok = true;
duetos::fs::VfsBackend g_map_backend = duetos::fs::VfsBackend::DuetFs;
struct WatchEvent
{
    duetos::u32 backend;
    duetos::u32 handle;
    std::string path;
    duetos::u32 mask;
};
std::vector<WatchEvent> g_watch_events;
u32 g_map_handle = 3;
bool g_map_read_only = false;
duetos::u64 g_duet_generation = 0; // DuetFsNodeGeneration (the fd records 0)
u32 g_duet_node = 9;               // node the DuetFS lookup names
u32 g_duet_kind = duetos::fs::duetfs::kKindFile;
bool g_fat_entry_ok = false; // Fat32EntryAtSlot finds the fd's incarnation
u32 g_fat_live_size = 0;     // ...with this live size
u32 g_memfd_writes = 0;      // MemfdWrite calls
u32 g_cgroup_writes = 0;     // write(2) calls on a cgroup file
bool g_append_held = false;
u32 g_append_locks = 0;
std::string* g_race_target = nullptr; // armed competitor's file
bool g_competitor_pending = false;
duetos::fs::fat32::Volume g_fat_volume{};

bool g_fat_lookup_ok = false; // Fat32LookupPath finds an 8-byte file at every path
std::string g_fat_write_path; // the last path written or created by name
bool g_disk0_visible = true;  // the caller sees /disk/0

void Competitor()
{
    *g_race_target += "BBBB";
    g_race_target = nullptr;
}

// The size-probe window: an armed competitor appends now, or after the
// append section is released if it is held.
void RaceWindow()
{
    if (g_race_target == nullptr)
        return;
    if (g_append_held)
        g_competitor_pending = true;
    else
        Competitor();
}

// Bounded C-string copy (no strncpy / strcpy: MSVC C4996 under /W4 /WX).
void CopyCString(char* dst, std::size_t cap, const char* src)
{
    std::size_t i = 0;
    for (; i + 1 < cap && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}

void WriteAt(std::string* file, u64 off, const void* src, u64 len)
{
    if (file->size() < off + len)
        file->resize(static_cast<std::size_t>(off + len), '\0');
    std::memcpy(&(*file)[static_cast<std::size_t>(off)], src, static_cast<std::size_t>(len));
}
} // namespace

// L10: the timestamp overlay as a recording fake (the real store is
// kernel/fs/file_times.cpp, covered by test_linux_stat_times_l10), and the
// vDSO-coherent realtime clock FinishRegularWrite stamps from.
namespace
{
struct FakeTimeRow
{
    duetos::fs::file_times::FileTimesKey key;
    duetos::fs::file_times::FileTimes times;
};
std::vector<FakeTimeRow> g_time_rows;
duetos::u64 g_vdso_now_ns = 0;

bool FakeKeyEq(const duetos::fs::file_times::FileTimesKey& a, const duetos::fs::file_times::FileTimesKey& b)
{
    return a.kind == b.kind && a.volume == b.volume && a.id == b.id && std::strcmp(a.path, b.path) == 0;
}
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::fs::file_times
{
bool Set(const FileTimesKey& key, const FileTimes& in, const FileTimes& base)
{
    for (FakeTimeRow& r : g_time_rows)
    {
        if (FakeKeyEq(r.key, key))
        {
            if (in.creation != kKeep)
                r.times.creation = in.creation;
            if (in.last_access != kKeep)
                r.times.last_access = in.last_access;
            if (in.last_write != kKeep)
                r.times.last_write = in.last_write;
            return true;
        }
    }
    FakeTimeRow row{key, base};
    if (in.creation != kKeep)
        row.times.creation = in.creation;
    if (in.last_access != kKeep)
        row.times.last_access = in.last_access;
    if (in.last_write != kKeep)
        row.times.last_write = in.last_write;
    g_time_rows.push_back(row);
    return true;
}
bool Get(const FileTimesKey& key, FileTimes* out)
{
    for (const FakeTimeRow& r : g_time_rows)
    {
        if (FakeKeyEq(r.key, key))
        {
            *out = r.times;
            return true;
        }
    }
    return false;
}
void Forget(const FileTimesKey&) {}
bool Replace(const FileTimesKey& key, const FileTimes& all)
{
    return Set(key, all, all);
}
void Rename(const FileTimesKey&, const FileTimesKey&, bool, u64) {}
} // namespace duetos::fs::file_times

namespace duetos::subsystems::linux::internal
{
u64 LinuxRealtimeVdsoNowNs()
{
    return g_vdso_now_ns;
}
} // namespace duetos::subsystems::linux::internal

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCap(const Process*, Cap cap)
{
    return cap != kCapFsWrite || g_fs_write_cap;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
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
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
namespace
{
void FillSnapshot(u32 fd, Process::LinuxFd* out)
{
    *out = Process::LinuxFd{};
    const FakeFd& f = g_fds[fd];
    out->state = f.state;
    out->flags = f.flags;
    out->vfs_backing = f.backing;
    out->vfs_volume = f.volume;
    out->vfs_block_gen = f.block_gen;
    out->first_cluster = f.first_cluster;
    out->vfs_object = f.vfs_object;
    out->vfs_generation = f.vfs_generation;
    out->size = f.size;
    out->offset = f.offset;
    out->ofd = static_cast<u16>(fd + 1);
    CopyCString(out->path, sizeof(out->path), f.path);
}
} // namespace
bool LinuxFdAcquire(Process* p, u32 fd, u8, LinuxFdAcquired* acquired)
{
    if (p == nullptr || fd >= 16 || g_fds[fd].state == 0 || acquired == nullptr)
        return false;
    *acquired = LinuxFdAcquired{};
    FillSnapshot(fd, &acquired->snapshot);
    acquired->owns_ofd_ref = true;
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired* acquired)
{
    if (acquired != nullptr)
        *acquired = LinuxFdAcquired{};
}
bool LinuxFdRefreshAcquired(Process*, u32 fd, const LinuxFdAcquired*, const LinuxFdIoGuard*, Process::LinuxFd* out)
{
    FillSnapshot(fd, out);
    return true;
}
bool LinuxFdIoGuardEnter(const LinuxFdAcquired* acquired, LinuxFdIoGuard* guard)
{
    guard->ofd = acquired->snapshot.ofd;
    guard->held = true;
    return guard->ofd != 0;
}
void LinuxFdIoGuardExit(LinuxFdIoGuard* guard)
{
    guard->held = false;
}
bool LinuxFdIoGuardGetStatusFlags(const LinuxFdIoGuard* guard, u32* flags_out)
{
    *flags_out = g_fds[guard->ofd - 1].status_flags;
    return true;
}
bool LinuxFdIoGuardGetOffset(const LinuxFdIoGuard* guard, u64* offset_out)
{
    *offset_out = g_fds[guard->ofd - 1].offset;
    return true;
}
bool LinuxFdIoGuardSetOffset(LinuxFdIoGuard* guard, u64 offset)
{
    g_fds[guard->ofd - 1].offset = offset;
    return true;
}
bool LinuxFdCommitRegularMetadataAcquired(Process*, u32 fd, const LinuxFdAcquired*, LinuxFdIoGuard*,
                                          const LinuxFdRegularMetadataCommit* commit)
{
    if (commit->update_size)
        g_fds[fd].size = commit->size;
    return true;
}
} // namespace duetos::core

namespace duetos::mm
{
bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    if (kernel_dst == nullptr || user_src == nullptr)
        return false;
    std::memcpy(kernel_dst, user_src, static_cast<std::size_t>(len));
    return true;
}
bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (user_dst == nullptr || kernel_src == nullptr)
        return false;
    std::memcpy(user_dst, kernel_src, static_cast<std::size_t>(len));
    return true;
}
void PageCacheNoteFileWrite(const PageCacheFileIdentity&, u64, const void*, u64) {}
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::sched
{
bool SchedCurrentTaskKillPending()
{
    return false;
}
void SchedYield() {}
void MutexLock(Mutex* m)
{
    if (m == &subsystems::linux::internal::g_linux_append_mutex)
    {
        g_append_held = true;
        ++g_append_locks;
    }
}
void MutexUnlock(Mutex* m)
{
    if (m != &subsystems::linux::internal::g_linux_append_mutex)
        return;
    g_append_held = false;
    if (g_competitor_pending)
    {
        g_competitor_pending = false;
        Competitor();
    }
}
} // namespace duetos::sched

namespace duetos::security
{
void CanaryTrip(const char*, const char*) {}
bool CanaryCheck(const char*, const char*)
{
    return false;
}
bool PersistenceCheck(const char*, const char*)
{
    return false;
}
} // namespace duetos::security

namespace duetos::fs
{
bool RamVolStat(const char*, u64* size_out, bool* is_dir_out, bool* sealed_out)
{
    const u64 seen = g_ram.size();
    RaceWindow(); // another appender may run between this probe and the write
    *size_out = seen;
    *is_dir_out = false;
    *sealed_out = false;
    return true;
}
bool RamVolStatNode(u64 node_id, u64* size_out, bool* is_dir_out, bool* sealed_out, u32* mode_out)
{
    if (node_id == 0)
        return false;
    const u64 seen = g_ram.size();
    RaceWindow(); // another appender may run between this probe and the write
    if (size_out != nullptr)
        *size_out = seen;
    if (is_dir_out != nullptr)
        *is_dir_out = false;
    if (sealed_out != nullptr)
        *sealed_out = false;
    if (mode_out != nullptr)
        *mode_out = 0644u;
    return true;
}
i64 RamVolWrite(const char*, u64 offset, const void* buf, u64 len, u64* node_out)
{
    ++g_ram_writes;
    WriteAt(&g_ram, offset, buf, len);
    if (node_out != nullptr)
        *node_out = 7;
    return static_cast<i64>(len);
}
i64 RamVolWriteFileNode(u64 node_id, u64 offset, const void* buf, u64 len, bool append, u64* end_out, u64* old_size_out)
{
    if (node_id == 0)
        return kRamVolNodeGone;
    ++g_ram_writes;
    if (old_size_out != nullptr)
        *old_size_out = g_ram.size();
    const u64 write_off = append ? g_ram.size() : offset;
    WriteAt(&g_ram, write_off, buf, len);
    if (end_out != nullptr)
        *end_out = write_off + len;
    return static_cast<i64>(len);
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
bool VfsFormatDiskMountPoint(u32 idx, char* dst, u64 dst_cap)
{
    return std::snprintf(dst, static_cast<std::size_t>(dst_cap), "/disk/%u", idx) > 0;
}
bool VfsMountVisibleFromRoot(const RamfsNode*, const char*)
{
    return g_disk0_visible;
}
const MountEntry* VfsMountResolve(const char*, const char**)
{
    return nullptr;
}
// fs_watch publisher stub: records what the write path reports (IN_MODIFY).
void FsWatchPublishOnVolume(FsWatchVolume volume, const char* path, u32 mask)
{
    g_watch_events.push_back(WatchEvent{volume.backend, volume.handle, path, mask});
}
bool VfsMapPathForProcess(const core::Process*, const char*, u64, VfsBackendTarget* out)
{
    *out = VfsBackendTarget{};
    if (!g_map_ok)
        return false;
    out->backend = g_map_backend;
    out->handle = g_map_handle;
    if (g_map_backend == VfsBackend::DuetFs && g_map_handle != duetfs::kBootHandleSentinel)
        out->expected_block_generation = 1u;
    out->read_only = g_map_read_only;
    CopyCString(out->backend_path, sizeof(out->backend_path), "/f");
    return true;
}
} // namespace duetos::fs

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    return g_fat_slot_present ? &g_fat_volume : nullptr;
}
Fat32SyncResult Fat32SyncStatus(const Volume*)
{
    ++g_fat_syncs;
    if (!g_fat_lock_held)
        ++g_fat_unlocked_syncs;
    return (g_flush_rc < 0) ? Fat32SyncResult::Failed : Fat32SyncResult::Durable;
}
bool Fat32BeginBestEffortForVolume(const Volume*, u64)
{
    if (g_fat_lock_busy)
        return false;
    if (g_fat_forget_on_lock)
        g_fat_slot_present = false;
    g_fat_lock_held = true;
    return true;
}
void Fat32EndBestEffortForVolume(const Volume*)
{
    g_fat_lock_held = false;
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return false;
}
bool Fat32EntryAtSlot(const Volume*, u64, u64, DirEntry* out)
{
    if (!g_fat_entry_ok)
        return false;
    *out = DirEntry{};
    out->size_bytes = g_fat_live_size;
    return true;
}
bool Fat32LookupPath(const Volume*, const char*, DirEntry* out)
{
    if (!g_fat_lookup_ok)
        return false;
    *out = DirEntry{};
    out->size_bytes = 8;
    return true;
}
bool Fat32SameFileAtSlots(const Volume*, u64, u64, u64, u64)
{
    return false;
}
i64 Fat32ReadAt(const Volume*, const DirEntry*, u64, void* out, u64 len)
{
    std::memset(out, 0x5A, static_cast<std::size_t>(len));
    return static_cast<i64>(len);
}
i64 Fat32WriteAtSlot(const Volume*, u64, u64, u64, const void*, u64, Fat32SlotWriteMode, u64*, DirEntry*)
{
    ++g_fat_writes; // the descriptors here have no slot, so they are written by path
    return -1;
}
i64 Fat32WriteAtPath(const Volume*, const char* path, u64, const void*, u64 len)
{
    ++g_fat_writes;
    g_fat_write_path = path;
    return static_cast<i64>(len);
}
i64 Fat32WriteInPlace(const Volume*, const DirEntry*, u64, const void*, u64)
{
    ++g_fat_writes;
    return -1;
}
i64 Fat32CreateAtPath(const Volume*, const char* path, const void*, u64 len)
{
    if (!g_fat_lookup_ok)
        return -1;
    ++g_fat_writes;
    g_fat_write_path = path;
    return static_cast<i64>(len);
}
i64 Fat32AppendAtPath(const Volume*, const char*, const void*, u64)
{
    ++g_fat_writes;
    return -1;
}
i64 Fat32AppendAtSlot(const Volume*, u64, u64, const void*, u64)
{
    return -1;
}
} // namespace duetos::fs::fat32

namespace duetos::fs::duetfs
{
namespace
{
i32 FakeBlockRead(void*, u32, u8*)
{
    return 0;
}
} // namespace
Device DeviceForMountHandle(u32)
{
    Device dev{};
    dev.read = &FakeBlockRead;
    return dev;
}
Device DeviceForMountHandleForGeneration(u32 block_handle, u32 expected_generation)
{
    if (block_handle != kBootHandleSentinel && expected_generation == 0u)
        return Device{};
    return DeviceForMountHandle(block_handle);
}
u64 DuetFsNodeGeneration(u32, u32)
{
    return g_duet_generation;
}
extern "C" u32 duetfs_lookup(const Device*, const u8*, usize, LookupResult* out)
{
    out->kind = g_duet_kind;
    out->node_id = g_duet_node;
    out->size_bytes = static_cast<u32>(g_duet.size());
    out->child_count = 0;
    return kStatusOk;
}
extern "C" u32 duetfs_node_size(const Device*, u32, u32* out_size_bytes)
{
    if (out_size_bytes != nullptr)
        *out_size_bytes = static_cast<u32>(g_duet.size());
    return kStatusOk;
}
extern "C" u32 duetfs_write_at(const Device*, u32, u32 offset, const void* src, usize src_max, usize* out_written)
{
    g_duet_last_off = offset;
    WriteAt(&g_duet, offset, src, src_max);
    *out_written = src_max;
    return kStatusOk;
}
} // namespace duetos::fs::duetfs

namespace duetos::drivers::storage
{
i32 BlockDeviceFlush(u32 handle)
{
    ++g_block_flushes;
    g_last_flush_handle = handle;
    return g_flush_rc;
}
i32 BlockDeviceFlushForGeneration(u32 handle, u32 expected_generation)
{
    if (expected_generation == 0u)
        return -1;
    return BlockDeviceFlush(handle);
}
} // namespace duetos::drivers::storage

namespace duetos::subsystems::linux
{
i64 LinuxDevPtsWriteRaw(u8, drivers::tty::DevPtsHandle, const u8*, u64)
{
    return 0;
}
drivers::tty::DevPtsHandle LinuxDevPtsDecodeHandle(const core::Process::LinuxFd&)
{
    return drivers::tty::DevPtsHandle{};
}
i64 LinuxDevPtsWrite(const core::Process::LinuxFd&, u64, u64)
{
    return 0;
}
i64 LinuxCgroupWriteKernel(const core::Process*, const core::Process::LinuxFd&, const char*, usize)
{
    return 0;
}
i64 LinuxCgroupWrite(core::Process*, const core::Process::LinuxFd&, u64, u64)
{
    return 0;
}
bool LinuxCgroupHasActiveIoRules()
{
    return false;
}
} // namespace duetos::subsystems::linux

namespace duetos::subsystems::linux::internal
{
sched::Mutex g_linux_append_mutex{};

bool LinuxTtySerialWriteAllowed(const core::Process*)
{
    return true;
}
void LinuxPageCacheNoteWrite(const core::Process::LinuxFd&, u64, const void*, u64) {}
i64 LinuxWriteVirtualFile(core::Process*, const core::Process::LinuxFd&, const void*, u64 len)
{
    return static_cast<i64>(len);
}
i64 DoSync()
{
    ++g_sync_calls;
    return 0;
}
i64 DoReadv(u64, u64, u64)
{
    ++g_readv_calls;
    return 0;
}
i64 DoPread64(u64, u64, u64, i64)
{
    return 0;
}
u64 MemfdSize(u32)
{
    const u64 seen = g_memfd.size();
    RaceWindow();
    return seen;
}
i64 MemfdWrite(u32, u64 offset, const void* src, u64 len)
{
    ++g_memfd_writes;
    WriteAt(&g_memfd, offset, src, len);
    return static_cast<i64>(len);
}

namespace
{
// syscall_io.cpp's file-local constants and types (same values).
[[maybe_unused]] constexpr u64 kLinuxIoMax = 4096;
[[maybe_unused]] constexpr u32 kOAccmode = 0x3;
[[maybe_unused]] constexpr u32 kOWronly = 0x1;
[[maybe_unused]] constexpr u32 kOAppend = 0x400;
[[maybe_unused]] constexpr u64 kLinuxMaxFileEnd = 0xFFFFFFFFull;
[[maybe_unused]] constexpr u64 kIovMax = 1024;
[[maybe_unused]] constexpr i64 kSignedI64Max = static_cast<i64>(~u64(0) >> 1);
[[maybe_unused]] constexpr u64 kRwfHipri = 0x01;
[[maybe_unused]] constexpr u64 kRwfDsync = 0x02;
[[maybe_unused]] constexpr u64 kRwfSync = 0x04;
[[maybe_unused]] constexpr u64 kRwfAppend = 0x10;
[[maybe_unused]] constexpr u64 kRwfAccepted = kRwfHipri | kRwfDsync | kRwfSync | kRwfAppend;
struct UserIovec
{
    u64 base;
    u64 len;
};

struct CgroupIoReconciler
{
    u64 actual = 0;
};

i64 EnforceCgroupIoThrottle(const core::Process*, const core::Process::LinuxFd&, bool, u64, CgroupIoReconciler*)
{
    return 0;
}

#include "lfio_finish_io.inc"
#include "lfio_finish_write.inc"
#include "lfio_write_clamp.inc"
#include "lfio_duetfs_live_size.inc"
#include "lfio_write_regular.inc"
#include "lfio_write_memfd.inc"

// sendfile's input reader: a non-positioned read advances the position by
// the bytes read, as ReadRegularAcquired does.
[[maybe_unused]] i64 SendfileReadRegular(core::Process*, u64 fd, u8* dst, u64 len, bool positioned, u64 position)
{
    if (fd >= 16 || g_fds[fd].state != 2)
        return kEINVAL;
    const u64 pos = positioned ? position : g_fds[fd].offset;
    if (pos >= g_in.size())
        return 0;
    u64 n = g_in.size() - pos;
    if (n > len)
        n = len;
    std::memcpy(dst, g_in.data() + pos, static_cast<std::size_t>(n));
    if (!positioned)
        g_fds[fd].offset += n;
    return static_cast<i64>(n);
}
[[maybe_unused]] bool SendfileOutIsReservedTty(core::Process*, u64)
{
    return false;
}
// Output: a bounded pipe (state 4) or a regular file (state 2).
[[maybe_unused]] i64 SendfileWriteChunk(core::Process*, u64 fd, const u8* src, u64 len)
{
    if (fd >= 16)
        return kEBADF;
    if (g_fds[fd].state == 2)
    {
        g_out.append(reinterpret_cast<const char*>(src), static_cast<std::size_t>(len));
        return static_cast<i64>(len);
    }
    if (g_fds[fd].state != 4)
        return kEBADF;
    u64 n = g_pipe_cap - g_pipe.size();
    if (n == 0)
        return kEAGAIN;
    if (n > len)
        n = len;
    g_pipe.append(reinterpret_cast<const char*>(src), static_cast<std::size_t>(n));
    return static_cast<i64>(n);
}
} // namespace

// The real lseek: sendfile's NULL-offset input position and SEEK_END.
#include "lfio_do_lseek.inc"

// write(2): a regular file goes through the real WriteRegularAcquired, a
// pipe write end appends to the fake pipe, a cgroup file counts the call.
i64 DoWrite(u64 fd, u64 user_buf, u64 len)
{
    if (fd >= 16 || g_fds[fd].state == 0)
        return kEBADF;
    if (g_fds[fd].state == 4)
    {
        g_pipe.append(reinterpret_cast<const char*>(user_buf), static_cast<std::size_t>(len));
        return static_cast<i64>(len);
    }
    if (g_fds[fd].state == 2 && g_fds[fd].backing == core::Process::kLinuxFdBackingCgroup)
    {
        ++g_cgroup_writes;
        return static_cast<i64>(len);
    }
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(&g_proc, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    return WriteRegularAcquired(&g_proc, static_cast<u32>(fd), &acquired, user_buf, len, false, 0);
}
i64 DoPwrite64(u64 fd, u64 user_buf, u64 len, i64 offset)
{
    if (fd >= 16 || g_fds[fd].state != 2)
        return kESPIPE;
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(&g_proc, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    return WriteRegularAcquired(&g_proc, static_cast<u32>(fd), &acquired, user_buf, len, true,
                                static_cast<u64>(offset));
}

namespace
{
#include "lfio_writev_gathers.inc"
#include "lfio_write_iovec_regular.inc"
} // namespace
#include "lfio_do_writev.inc"
namespace
{
#include "lfio_flush_fat32_volume.inc"
#include "lfio_flush_duetfs_volume.inc"
#include "lfio_fsync_directory.inc"
#include "lfio_fsync_acquired.inc"
#include "lfio_fsync_fd.inc"
} // namespace
#include "lfio_do_fsync.inc"
#include "lfio_do_fdatasync.inc"
namespace
{
#include "lfio_validate_iovec_total.inc"
#include "lfio_preadv_loop.inc"
#include "lfio_pwritev_loop.inc"
#include "lfio_pwritev_append.inc"
} // namespace
#include "lfio_do_preadv2.inc"
#include "lfio_do_pwritev2.inc"
bool LinuxWaitInterrupted(core::Process*)
{
    return false;
}
#include "lfio_do_sendfile.inc"
#include "lfio_do_sync_file_range.inc"
#include "lfio_do_copy_file_range.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos;
using namespace duetos::subsystems::linux::internal;

constexpr u32 kOWronlyAppend = 0x401;
constexpr u32 kORdwr = 0x2;

void Reset()
{
    for (FakeFd& f : g_fds)
        f = FakeFd{};
    g_ram.clear();
    g_duet.clear();
    g_memfd.clear();
    g_in.clear();
    g_pipe.clear();
    g_out.clear();
    g_pipe_cap = 0;
    g_ram_writes = 0;
    g_duet_last_off = 0;
    g_readv_calls = 0;
    g_sync_calls = 0;
    g_fat_syncs = 0;
    g_fat_unlocked_syncs = 0;
    g_fat_lock_held = false;
    g_fat_lock_busy = false;
    g_fat_forget_on_lock = false;
    g_fat_slot_present = true;
    g_block_flushes = 0;
    g_last_flush_handle = 0;
    g_flush_rc = 0;
    g_fs_write_cap = true;
    g_map_ok = true;
    g_map_backend = fs::VfsBackend::DuetFs;
    g_map_handle = 3;
    g_map_read_only = false;
    g_duet_generation = 0;
    g_duet_node = 9;
    g_duet_kind = fs::duetfs::kKindFile;
    g_fat_entry_ok = false;
    g_fat_live_size = 0;
    g_fat_lookup_ok = false;
    g_fat_write_path.clear();
    g_disk0_visible = true;
    g_memfd_writes = 0;
    g_cgroup_writes = 0;
    g_append_held = false;
    g_append_locks = 0;
    g_race_target = nullptr;
    g_competitor_pending = false;
}

u64 Addr(const void* p)
{
    return reinterpret_cast<u64>(p);
}

void OpenRamVol(u32 fd, u32 flags)
{
    g_fds[fd].state = 2;
    g_fds[fd].backing = core::Process::kLinuxFdBackingRamVol;
    g_fds[fd].vfs_object = 7;
    g_fds[fd].status_flags = flags;
    g_fds[fd].path = "/tmp/log";
}

// A DuetFS file on block handle 3, node 9; `size_mirror` is this
// description's (possibly stale) size mirror.
void OpenDuetFs(u32 fd, u32 flags, u32 size_mirror)
{
    g_fds[fd].state = 2;
    g_fds[fd].backing = core::Process::kLinuxFdBackingDuetFs;
    g_fds[fd].volume = 3;
    g_fds[fd].block_gen = 1;
    g_fds[fd].first_cluster = 9;
    g_fds[fd].size = size_mirror;
    g_fds[fd].status_flags = flags;
    g_fds[fd].path = "/mnt/f";
}

// Lane d-rofs: a descriptor on a tier the Linux ABI cannot write (ext4, NTFS,
// exFAT) never writes, whatever its access mode says. open(path, 3) used to give
// one with access mode 3, and write() then took its volume index and first
// cluster for ones on a FAT32 volume: for exFAT volume 0 the system disk.
void TestWriteToReadOnlyTierNeverReachesFat32()
{
    for (const u8 backing :
         {core::Process::kLinuxFdBackingExt4, core::Process::kLinuxFdBackingNtfs, core::Process::kLinuxFdBackingExfat})
    {
        for (const u32 mode : {0x1u, 0x2u, 0x3u})
        {
            Reset();
            g_fat_writes = 0;
            g_fds[3].state = 2;
            g_fds[3].backing = backing;
            g_fds[3].first_cluster = 5;
            g_fds[3].size = 2; // two bytes in place, the rest an append
            g_fds[3].status_flags = mode;
            g_fds[3].path = "/f";
            EXPECT_EQ(DoWrite(3, Addr("AAAA"), 4), kEROFS);
            g_fds[3].size = 0;
            EXPECT_EQ(DoWrite(3, Addr("AAAA"), 4), kEROFS);
            EXPECT_EQ(g_fat_writes, 0);
        }
    }
}

// One end of a copy_file_range: a file on `backing`, volume `volume`.
struct CopyEnd
{
    u8 backing;
    u32 volume;
    u32 status_flags;
    u8 flags = 0;
};

i64 CopyRange(const CopyEnd& in, const CopyEnd& out)
{
    const bool visible = g_disk0_visible;
    Reset();
    g_disk0_visible = visible;
    g_fat_writes = 0;
    g_fat_lookup_ok = true; // the same names exist on every FAT32 volume
    const CopyEnd* const ends[] = {&in, &out};
    for (u32 i = 0; i < 2; ++i)
    {
        FakeFd& f = g_fds[3 + i];
        f.state = 2;
        f.backing = ends[i]->backing;
        f.volume = ends[i]->volume;
        f.status_flags = ends[i]->status_flags;
        f.flags = ends[i]->flags;
        f.size = 8;
        f.path = i == 0 ? "HELLO.TXT" : "docs/a.txt";
    }
    return DoCopyFileRange(3, 0, 4, 0, 4, 0);
}

// Lane d-rofs: copy_file_range works on one FAT32 volume, so only two
// descriptors on the same volume may reach it. It took every regular descriptor: an
// O_RDONLY one on an exFAT mount had the same-named file on the system disk
// written, and the call reported success.
void TestCopyFileRangeStaysOnItsVolume()
{
    using P = core::Process;
    constexpr u32 kRd = 0;
    constexpr u32 kWr = 1;
    constexpr i64 kExdev = -18;
    const CopyEnd fat_in{P::kLinuxFdBackingFat32, 0, kRd};
    const CopyEnd fat_out{P::kLinuxFdBackingFat32, 0, kWr};
    const struct
    {
        const char* what;
        CopyEnd in;
        CopyEnd out;
        i64 want;
    } cases[] = {
        {"to exFAT, read-only fd", fat_in, {P::kLinuxFdBackingExfat, 0, kRd}, kEBADF},
        {"to exFAT", fat_in, {P::kLinuxFdBackingExfat, 0, kORdwr}, kExdev},
        {"to ext4", fat_in, {P::kLinuxFdBackingExt4, 0, kWr}, kExdev},
        {"to NTFS", fat_in, {P::kLinuxFdBackingNtfs, 0, kWr}, kExdev},
        {"to DuetFS", fat_in, {P::kLinuxFdBackingDuetFs, 3, kWr}, kExdev},
        {"to RamVol", fat_in, {P::kLinuxFdBackingRamVol, 0, kWr}, kExdev},
        {"to FAT32 volume 1", fat_in, {P::kLinuxFdBackingFat32, 1, kWr}, kExdev},
        {"from exFAT", {P::kLinuxFdBackingExfat, 0, kRd}, fat_out, kExdev},
        {"from DuetFS", {P::kLinuxFdBackingDuetFs, 3, kRd}, fat_out, kExdev},
        {"from FAT32 volume 1", {P::kLinuxFdBackingFat32, 1, kRd}, fat_out, kExdev},
        {"to a read-only fd", fat_in, {P::kLinuxFdBackingFat32, 0, kRd}, kEBADF},
        {"to an append fd", fat_in, {P::kLinuxFdBackingFat32, 0, kOWronlyAppend}, kEBADF},
        {"from a write-only fd", {P::kLinuxFdBackingFat32, 0, kWr}, fat_out, kEBADF},
    };
    for (const auto& c : cases)
    {
        const i64 rc = CopyRange(c.in, c.out);
        if (rc != c.want || g_fat_writes != 0)
            std::printf("copy_file_range %s: rc %lld, FAT32 writes %d (%s)\n", c.what, static_cast<long long>(rc),
                        g_fat_writes, g_fat_write_path.c_str());
        EXPECT_EQ(rc, c.want);
        EXPECT_EQ(g_fat_writes, 0);
    }

    // Two files of one volume are copied, on the system disk and on another.
    EXPECT_EQ(CopyRange(fat_in, fat_out), 4);
    EXPECT_EQ(g_fat_writes, 1);
    EXPECT_STREQ(g_fat_write_path.c_str(), "docs/a.txt");
    EXPECT_EQ(CopyRange({P::kLinuxFdBackingFat32, 1, kRd}, {P::kLinuxFdBackingFat32, 1, kWr}), 4);
    EXPECT_EQ(g_fat_writes, 1);

    // Without /disk/0 there is no copy on it; files elsewhere still say EXDEV,
    // on which callers use read and write.
    g_disk0_visible = false;
    EXPECT_EQ(CopyRange(fat_in, fat_out), kEACCES);
    EXPECT_EQ(CopyRange({P::kLinuxFdBackingDuetFs, 3, kRd}, {P::kLinuxFdBackingDuetFs, 3, kWr}), kExdev);
    EXPECT_EQ(g_fat_writes, 0);
    g_disk0_visible = true;
}

// B19: another description's append lands inside our size-probe window.
// Before the fix the probe and the positioned write were separate steps and
// the second record overwrote the first.
void TestAppendRaceRamVol()
{
    Reset();
    OpenRamVol(3, kOWronlyAppend);
    OpenRamVol(4, kOWronlyAppend);
    g_race_target = &g_ram;
    EXPECT_EQ(DoWrite(3, Addr("AAAA"), 4), 4);
    EXPECT_EQ(g_ram.size(), static_cast<std::size_t>(8));
    EXPECT_TRUE(g_ram.find("AAAA") != std::string::npos);
    EXPECT_TRUE(g_ram.find("BBBB") != std::string::npos);
    EXPECT_EQ(g_fds[3].offset, 4ull);
    EXPECT_FALSE(g_append_held);
    EXPECT_EQ(g_append_locks, 1u);

    // A non-append write never takes the section.
    Reset();
    OpenRamVol(5, kORdwr);
    EXPECT_EQ(DoWrite(5, Addr("Z"), 1), 1);
    EXPECT_EQ(g_append_locks, 0u);
}

// S16: a successful write publishes one kModify on the file's own volume, keyed
// by the backend path inotify watches use; a failed (zero-byte) write publishes
// nothing.
void TestWritePublishesModify()
{
    Reset();
    g_watch_events.clear();
    OpenRamVol(3, kORdwr);
    EXPECT_EQ(DoWrite(3, Addr("ab"), 2), 2);
    EXPECT_EQ(g_watch_events.size(), static_cast<std::size_t>(1));
    if (g_watch_events.size() == 1)
    {
        EXPECT_EQ(g_watch_events[0].backend, static_cast<duetos::u32>(fs::VfsBackend::RamVol));
        EXPECT_STREQ(g_watch_events[0].path.c_str(), "/tmp/log");
        EXPECT_EQ(g_watch_events[0].mask, fs::FsWatchMask::kModify);
    }

    Reset();
    g_watch_events.clear();
    g_map_backend = fs::VfsBackend::DuetFs;
    g_map_handle = 3;
    OpenDuetFs(3, kORdwr, 0);
    EXPECT_EQ(DoWrite(3, Addr("cd"), 2), 2);
    EXPECT_EQ(g_watch_events.size(), static_cast<std::size_t>(1));
    if (g_watch_events.size() == 1)
    {
        EXPECT_EQ(g_watch_events[0].backend, static_cast<duetos::u32>(fs::VfsBackend::DuetFs));
        EXPECT_EQ(g_watch_events[0].handle, 3u);
        EXPECT_STREQ(g_watch_events[0].path.c_str(), "/f");
    }

    // FAT32 fds store the leaf without a leading '/'; inotify keys FAT32
    // watches with the '/', so the publish must add it (root leaf and nested).
    const char* const fat_leaves[] = {"F.TXT", "SUB/F.TXT"};
    const char* const fat_keys[] = {"/F.TXT", "/SUB/F.TXT"};
    for (int i = 0; i < 2; ++i)
    {
        Reset();
        g_watch_events.clear();
        core::Process::LinuxFd snap{};
        snap.state = 2;
        snap.vfs_backing = core::Process::kLinuxFdBackingFat32;
        snap.vfs_volume = 2;
        std::strncpy(snap.path, fat_leaves[i], sizeof(snap.path) - 1);
        PublishLinuxFdModify(&g_proc, snap);
        EXPECT_EQ(g_watch_events.size(), static_cast<std::size_t>(1));
        if (g_watch_events.size() == 1)
        {
            EXPECT_EQ(g_watch_events[0].backend, static_cast<duetos::u32>(fs::VfsBackend::Fat32));
            EXPECT_EQ(g_watch_events[0].handle, 2u);
            EXPECT_STREQ(g_watch_events[0].path.c_str(), fat_keys[i]);
        }
    }

    // A zero-length write changes nothing and publishes nothing.
    Reset();
    g_watch_events.clear();
    OpenRamVol(3, kORdwr);
    EXPECT_EQ(DoWrite(3, Addr(""), 0), 0);
    EXPECT_EQ(g_watch_events.size(), static_cast<std::size_t>(0));
}

// B19 class: a DuetFS O_APPEND write goes to the live end, not this
// description's size mirror (stale after another description grew the file).
void TestAppendDuetFsLiveEnd()
{
    Reset();
    g_duet = "hello";
    OpenDuetFs(3, kOWronlyAppend, 0);
    EXPECT_EQ(DoWrite(3, Addr("XY"), 2), 2);
    EXPECT_EQ(g_duet, std::string("helloXY"));
    EXPECT_EQ(g_duet_last_off, 5u);
    EXPECT_EQ(g_fds[3].offset, 7ull);
    EXPECT_EQ(g_fds[3].size, 7u);
}

// LinuxDuetFsLiveSize accepts the live size only while the fd's path still
// names the fd's node incarnation on the fd's volume. Every other answer
// falls back to the size mirror (2 here), never to another file's size.
void TestDuetFsLiveSizeFallbacks()
{
    struct Case
    {
        const char* what;
        void (*arm)();
    };
    const Case cases[] = {
        {"path maps to another volume", [] { g_map_handle = 4; }},
        {"path maps to another backend", [] { g_map_backend = fs::VfsBackend::Fat32; }},
        {"path no longer maps", [] { g_map_ok = false; }},
        {"path names another node", [] { g_duet_node = 10; }},
        {"path names a directory", [] { g_duet_kind = fs::duetfs::kKindDir; }},
    };
    for (const Case& c : cases)
    {
        Reset();
        g_duet = "hello";
        OpenDuetFs(3, kOWronlyAppend, 2);
        c.arm();
        EXPECT_EQ(DoWrite(3, Addr("XY"), 2), 2);
        EXPECT_EQ(g_duet_last_off, 2u);
        EXPECT_EQ(g_duet, std::string("heXYo"));
    }

    // A retired node incarnation is never written (its id may name another
    // file now); SEEK_END below covers the live-size half of that check.
    Reset();
    g_duet = "hello";
    OpenDuetFs(3, kOWronlyAppend, 2);
    g_duet_generation = 5;
    EXPECT_EQ(DoWrite(3, Addr("XY"), 2), kEIO);
    EXPECT_EQ(g_duet, std::string("hello"));
}

// SEEK_END reads the live end of a DuetFS or FAT32 file, not the fd's size
// mirror, and falls back to the mirror when the live lookup fails.
void TestSeekEndLiveSize()
{
    Reset();
    g_duet = "hello";
    OpenDuetFs(3, kORdwr, 2);
    EXPECT_EQ(DoLseek(3, 0, 2), 5);
    EXPECT_EQ(DoLseek(3, -1, 2), 4);
    g_map_handle = 4; // the path now names a file on another volume
    EXPECT_EQ(DoLseek(3, 0, 2), 2);
    g_map_handle = 3;
    g_duet_generation = 5; // the fd's node was deleted and reused
    EXPECT_EQ(DoLseek(3, 0, 2), 2);

    // FAT32: the live slot entry; the mirror when the slot is gone or the fd
    // has no slot identity.
    Reset();
    g_fds[4].state = 2;
    g_fds[4].backing = core::Process::kLinuxFdBackingFat32;
    g_fds[4].vfs_object = 64;
    g_fds[4].size = 3;
    g_fat_entry_ok = true;
    g_fat_live_size = 11;
    EXPECT_EQ(DoLseek(4, 0, 2), 11);
    EXPECT_EQ(g_fds[4].offset, 11ull);
    g_fat_entry_ok = false;
    EXPECT_EQ(DoLseek(4, 0, 2), 3);
    g_fat_entry_ok = true;
    g_fds[4].vfs_object = 0;
    EXPECT_EQ(DoLseek(4, 0, 2), 3);
}

// B19 on a memfd (shared across processes by fd passing / fork).
void TestAppendRaceMemfd()
{
    Reset();
    g_fds[3].state = 14;
    g_fds[3].status_flags = kOWronlyAppend;
    g_race_target = &g_memfd;
    core::LinuxFdAcquired acquired{};
    EXPECT_TRUE(core::LinuxFdAcquire(&g_proc, 3, 0, &acquired));
    EXPECT_EQ(WriteMemfdAcquired(&acquired, Addr("AAAA"), 4, false, 0), 4);
    EXPECT_EQ(g_memfd.size(), static_cast<std::size_t>(8));
    EXPECT_TRUE(g_memfd.find("AAAA") != std::string::npos);
    EXPECT_TRUE(g_memfd.find("BBBB") != std::string::npos);
}

// U18: a writev of small elements reaches the file as ONE backend write
// (one OFD guard hold); pipes keep the per-element path.
void TestWritevOneUnit()
{
    Reset();
    OpenRamVol(3, kORdwr);
    const UserIovec iov[3] = {{Addr("ab"), 2}, {Addr("cd"), 2}, {Addr("ef"), 2}};
    EXPECT_EQ(DoWritev(3, Addr(iov), 3), 6);
    EXPECT_EQ(g_ram, std::string("abcdef"));
    EXPECT_EQ(g_ram_writes, 1u);
    EXPECT_EQ(g_fds[3].offset, 6ull);

    Reset();
    g_fds[4].state = 4;
    EXPECT_EQ(DoWritev(4, Addr(iov), 3), 6);
    EXPECT_EQ(g_pipe, std::string("abcdef"));

    // Longer than one unit: committed in kLinuxIoMax units, nothing lost.
    Reset();
    OpenRamVol(3, kORdwr);
    static char big[5000];
    std::memset(big, 'q', sizeof(big));
    const UserIovec two[2] = {{Addr(big), 3000}, {Addr(big + 3000), 2000}};
    EXPECT_EQ(DoWritev(3, Addr(two), 2), 5000);
    EXPECT_EQ(g_ram_writes, 2u);
    EXPECT_EQ(g_ram.size(), static_cast<std::size_t>(5000));
    EXPECT_EQ(DoWritev(9, Addr(two), 2), kEBADF);
}

// U18 on a memfd: the vector is one MemfdWrite under one append section, so
// another appender cannot land between its elements.
void TestWritevMemfdOneUnit()
{
    Reset();
    g_fds[3].state = 14;
    g_fds[3].status_flags = kOWronlyAppend;
    g_race_target = &g_memfd;
    const UserIovec iov[2] = {{Addr("Ax"), 2}, {Addr("Ay"), 2}};
    EXPECT_EQ(DoWritev(3, Addr(iov), 2), 4);
    EXPECT_EQ(g_memfd_writes, 1u);
    EXPECT_EQ(g_append_locks, 1u);
    EXPECT_TRUE(g_memfd.find("AxAy") != std::string::npos);
    EXPECT_TRUE(g_memfd.find("BBBB") != std::string::npos);

    // pwritev2 RWF_APPEND on a memfd: the same single unit, at the live end.
    Reset();
    g_memfd = "abc";
    g_fds[3].state = 14;
    g_fds[3].status_flags = kORdwr;
    EXPECT_EQ(DoPwritev2(3, Addr(iov), 2, 0, kRwfAppend), 4);
    EXPECT_EQ(g_memfd, std::string("abcAxAy"));
    EXPECT_EQ(g_memfd_writes, 1u);
    EXPECT_EQ(g_fds[3].offset, 0ull);
}

// A cgroup control file takes one command per write: writev goes element by
// element, never one gathered unit.
void TestWritevCgroupPerElement()
{
    Reset();
    g_fds[3].state = 2;
    g_fds[3].backing = core::Process::kLinuxFdBackingCgroup;
    const UserIovec iov[3] = {{Addr("ab"), 2}, {Addr("cd"), 2}, {Addr("ef"), 2}};
    EXPECT_EQ(DoWritev(3, Addr(iov), 3), 6);
    EXPECT_EQ(g_cgroup_writes, 3u);
}

// B31: pwritev2 / preadv2 honour their flags and offset -1.
void TestPwritev2Flags()
{
    Reset();
    g_ram = "abc";
    OpenRamVol(3, kORdwr);
    g_fds[3].offset = 1;
    const UserIovec v{Addr("XY"), 2};
    // RWF_APPEND at an explicit offset: appended; the position is unchanged.
    EXPECT_EQ(DoPwritev2(3, Addr(&v), 1, 0, kRwfAppend), 2);
    EXPECT_EQ(g_ram, std::string("abcXY"));
    EXPECT_EQ(g_fds[3].offset, 1ull);
    // RWF_APPEND with offset -1: appended, the position moves to the new end.
    EXPECT_EQ(DoPwritev2(3, Addr(&v), 1, -1, kRwfAppend), 2);
    EXPECT_EQ(g_ram, std::string("abcXYXY"));
    EXPECT_EQ(g_fds[3].offset, 7ull);
    // Offset -1 without flags: the current position, which advances.
    g_fds[3].offset = 0;
    EXPECT_EQ(DoPwritev2(3, Addr(&v), 1, -1, 0), 2);
    EXPECT_EQ(g_ram, std::string("XYcXYXY"));
    EXPECT_EQ(g_fds[3].offset, 2ull);
    // A plain positioned pwritev2 is unchanged.
    EXPECT_EQ(DoPwritev2(3, Addr(&v), 1, 5, kRwfHipri), 2);
    EXPECT_EQ(g_ram, std::string("XYcXYXY"));
    EXPECT_EQ(g_fds[3].offset, 2ull);

    // Unsupported or unknown flags are refused, nothing written.
    const std::string before = g_ram;
    EXPECT_EQ(DoPwritev2(3, Addr(&v), 1, 0, 0x08), kEOPNOTSUPP); // RWF_NOWAIT
    EXPECT_EQ(DoPwritev2(3, Addr(&v), 1, 0, 0x20), kEOPNOTSUPP); // RWF_NOAPPEND
    EXPECT_EQ(DoPwritev2(3, Addr(&v), 1, 0, 0x100), kEOPNOTSUPP);
    EXPECT_EQ(g_ram, before);
    EXPECT_EQ(DoPwritev2(3, Addr(&v), 1, -2, 0), kEINVAL);
    EXPECT_EQ(DoPreadv2(3, Addr(&v), 1, 0, 0x100), kEOPNOTSUPP);
    EXPECT_EQ(DoPreadv2(3, Addr(&v), 1, -1, 0), 0);
    EXPECT_EQ(g_readv_calls, 1u);

    // A pipe has no end of file: ESPIPE at an explicit offset, written with -1.
    g_fds[4].state = 4;
    EXPECT_EQ(DoPwritev2(4, Addr(&v), 1, 0, kRwfAppend), kESPIPE);
    EXPECT_EQ(DoPwritev2(4, Addr(&v), 1, -1, kRwfAppend), 2);
    EXPECT_EQ(g_pipe, std::string("XY"));
}

// B31: RWF_DSYNC / RWF_SYNC flush before returning; a flush error is returned.
void TestPwritev2Dsync()
{
    Reset();
    OpenDuetFs(3, kORdwr, 0);
    const UserIovec v{Addr("XY"), 2};
    EXPECT_EQ(DoPwritev2(3, Addr(&v), 1, 0, kRwfDsync), 2);
    EXPECT_EQ(g_block_flushes, 1u);
    EXPECT_EQ(g_last_flush_handle, 3u);
    g_flush_rc = -5;
    EXPECT_EQ(DoPwritev2(3, Addr(&v), 1, 0, kRwfSync), kEIO);
    g_flush_rc = 0;
    g_fds[4].state = 4; // a pipe ignores the flag
    EXPECT_EQ(DoPwritev2(4, Addr(&v), 1, -1, kRwfDsync), 2);
}

// U3: fsync flushes the backend and refuses fds that have no fsync.
void TestFsync()
{
    Reset();
    g_fds[3].state = 4; // pipe write end
    g_fds[4].state = 6; // socket
    g_fds[5].state = 2; // /dev/null
    g_fds[5].backing = core::Process::kLinuxFdBackingVirtualDev;
    g_fds[6].state = 2; // FAT32 file
    g_fds[6].backing = core::Process::kLinuxFdBackingFat32;
    OpenDuetFs(7, kORdwr, 0);
    OpenDuetFs(8, kORdwr, 0);
    g_fds[8].volume = fs::duetfs::kBootHandleSentinel; // the RAM boot volume
    g_fds[8].block_gen = 0;
    OpenRamVol(9, kORdwr);
    g_fds[10].state = 11; // directory
    EXPECT_EQ(DoFsync(3), kEINVAL);
    EXPECT_EQ(DoFsync(4), kEINVAL);
    EXPECT_EQ(DoFsync(5), kEINVAL);
    EXPECT_EQ(DoFsync(6), 0);
    EXPECT_EQ(g_fat_syncs, 1u);
    EXPECT_EQ(DoFsync(7), 0);
    EXPECT_EQ(g_block_flushes, 1u);
    EXPECT_EQ(g_last_flush_handle, 3u);
    EXPECT_EQ(DoFsync(8), 0);
    EXPECT_EQ(g_block_flushes, 1u);
    EXPECT_EQ(DoFsync(9), 0);
    EXPECT_EQ(DoFsync(10), 0);
    EXPECT_EQ(DoFsync(12), kEBADF);
    EXPECT_EQ(DoFdatasync(6), 0);
    EXPECT_EQ(g_fat_syncs, 2u);
    g_flush_rc = drivers::storage::kBlockFlushUnsupported; // no barrier: not an error
    EXPECT_EQ(DoFsync(7), 0);
    g_flush_rc = -5;
    EXPECT_EQ(DoFsync(7), kEIO);
    EXPECT_EQ(DoFsync(6), kEIO);
    g_flush_rc = 0;

    // sync_file_range: ESPIPE on a pipe, EINVAL on bad flags / range, a
    // WRITE request flushes, a wait-only one does not; never the DoSync stub.
    g_fat_syncs = 0;
    g_fat_unlocked_syncs = 0;
    g_fat_lock_held = false;
    g_fat_lock_busy = false;
    g_fat_forget_on_lock = false;
    g_fat_slot_present = true;
    EXPECT_EQ(DoSyncFileRange(3, 0, 0, 2), kESPIPE);
    EXPECT_EQ(DoSyncFileRange(6, 0, 0, 8), kEINVAL);
    EXPECT_EQ(DoSyncFileRange(6, ~0ull, 1, 2), kEINVAL);
    EXPECT_EQ(DoSyncFileRange(6, 0, 4096, 2 | 4), 0);
    EXPECT_EQ(g_fat_syncs, 1u);
    EXPECT_EQ(DoSyncFileRange(6, 0, 0, 1), 0);
    EXPECT_EQ(g_fat_syncs, 1u);
    EXPECT_EQ(DoSyncFileRange(12, 0, 0, 2), kEBADF);
    EXPECT_EQ(g_sync_calls, 0u);
}

// ext4, NTFS and exFAT fds are read-only through the Linux ABI: fsync has
// nothing to flush and must not issue a device flush.
void TestFsyncReadOnlyBackends()
{
    Reset();
    g_fds[3].state = 2;
    g_fds[3].backing = core::Process::kLinuxFdBackingExt4;
    g_fds[4].state = 2;
    g_fds[4].backing = core::Process::kLinuxFdBackingNtfs;
    g_fds[5].state = 2;
    g_fds[5].backing = core::Process::kLinuxFdBackingExfat;
    for (u64 fd = 3; fd <= 5; ++fd)
    {
        EXPECT_EQ(DoFsync(fd), 0);
        EXPECT_EQ(DoSyncFileRange(fd, 0, 0, 2), 0);
    }
    EXPECT_EQ(g_block_flushes, 0u);
    EXPECT_EQ(g_fat_syncs, 0u);
}

// fsync on a directory fd flushes the volume its path maps to: the rename
// it is meant to make durable sits in that device's cache.
void TestFsyncDirectory()
{
    Reset();
    g_fds[3].state = 11;
    g_fds[3].path = "/mnt/dir";
    g_map_backend = fs::VfsBackend::Fat32;
    g_map_handle = 2;
    EXPECT_EQ(DoFsync(3), 0);
    EXPECT_EQ(g_fat_syncs, 1u);
    EXPECT_EQ(g_block_flushes, 0u);
    g_flush_rc = -5;
    EXPECT_EQ(DoFsync(3), kEIO);
    g_flush_rc = 0;

    g_map_backend = fs::VfsBackend::DuetFs;
    g_map_handle = 6;
    EXPECT_EQ(DoFsync(3), 0);
    EXPECT_EQ(g_block_flushes, 1u);
    EXPECT_EQ(g_last_flush_handle, 6u);
    EXPECT_EQ(DoSyncFileRange(3, 0, 0, 2), 0);
    EXPECT_EQ(g_block_flushes, 2u);
    g_flush_rc = -5;
    EXPECT_EQ(DoFsync(3), kEIO);
    g_flush_rc = 0;

    // Nothing volatile, or nothing written here: 0 without a flush.
    const u32 flushes = g_block_flushes;
    const u32 fat_syncs = g_fat_syncs;
    g_map_handle = fs::duetfs::kBootHandleSentinel; // the RAM boot volume
    EXPECT_EQ(DoFsync(3), 0);
    g_map_handle = 6;
    g_map_read_only = true;
    EXPECT_EQ(DoFsync(3), 0);
    g_map_read_only = false;
    g_map_backend = fs::VfsBackend::RamVol;
    EXPECT_EQ(DoFsync(3), 0);
    g_map_backend = fs::VfsBackend::Ext4;
    EXPECT_EQ(DoFsync(3), 0);
    g_map_ok = false; // removed while open
    EXPECT_EQ(DoFsync(3), 0);
    EXPECT_EQ(g_block_flushes, flushes);
    EXPECT_EQ(g_fat_syncs, fat_syncs);
}

// A caller without kCapFsWrite cannot have written anything, and must not be
// able to issue device flushes a native process cannot: 0, no flush. A fd
// with no fsync is still EINVAL.
void TestFsyncNeedsFsWrite()
{
    Reset();
    g_fs_write_cap = false;
    g_fds[3].state = 2;
    g_fds[3].backing = core::Process::kLinuxFdBackingFat32;
    OpenDuetFs(4, kORdwr, 0);
    g_fds[5].state = 11;
    g_fds[6].state = 4;
    EXPECT_EQ(DoFsync(3), 0);
    EXPECT_EQ(DoFsync(4), 0);
    EXPECT_EQ(DoFsync(5), 0);
    EXPECT_EQ(DoSyncFileRange(4, 0, 0, 2), 0);
    EXPECT_EQ(DoFsync(6), kEINVAL);
    EXPECT_EQ(g_block_flushes, 0u);
    EXPECT_EQ(g_fat_syncs, 0u);

    g_fs_write_cap = true;
    EXPECT_EQ(DoFsync(4), 0);
    EXPECT_EQ(g_block_flushes, 1u);
}

// B29: sendfile with a NULL offset moves the input position by the bytes the
// output accepted. It used to move it by the bytes read, before the write,
// so the tail a full pipe refused was skipped on the retry.
void TestSendfileCursorShortWrite()
{
    Reset();
    g_in = "abc";
    g_fds[3].state = 2; // input file
    g_fds[4].state = 4; // pipe with room for 2 bytes
    g_pipe_cap = 2;
    EXPECT_EQ(DoSendfile(4, 3, 0, 3), 2);
    EXPECT_EQ(g_fds[3].offset, 2ull);
    g_pipe.clear();
    g_pipe_cap = 8;
    EXPECT_EQ(DoSendfile(4, 3, 0, 3), 1);
    EXPECT_EQ(g_pipe, std::string("c"));
    EXPECT_EQ(g_fds[3].offset, 3ull);

    // An explicit offset is updated instead; the file position is untouched.
    Reset();
    g_in = "abc";
    g_fds[3].state = 2;
    g_fds[6].state = 2;
    i64 off = 1;
    EXPECT_EQ(DoSendfile(6, 3, Addr(&off), 3), 2);
    EXPECT_EQ(g_out, std::string("bc"));
    EXPECT_EQ(off, 3);
    EXPECT_EQ(g_fds[3].offset, 0ull);
}

// B30: descriptors are judged by what they are, not by number.
void TestSendfileByKindNotNumber()
{
    Reset();
    g_in = "abc";
    g_fds[0].state = 2; // a file dup2'd onto fd 0, as in_fd
    g_fds[6].state = 2;
    EXPECT_EQ(DoSendfile(6, 0, 0, 3), 3);
    EXPECT_EQ(g_out, std::string("abc"));

    Reset();
    g_in = "abc";
    g_fds[5].state = 2;
    g_fds[0].state = 2; // a file dup2'd onto fd 0, as out_fd
    EXPECT_EQ(DoSendfile(0, 5, 0, 3), 3);
    EXPECT_EQ(g_out, std::string("abc"));

    // The reserved tty is still no input file.
    Reset();
    g_in = "abc";
    g_fds[1].state = 1;
    g_fds[6].state = 2;
    EXPECT_EQ(DoSendfile(6, 1, 0, 3), kEINVAL);
    EXPECT_EQ(DoSendfile(6, 16, 0, 3), kEBADF);
}

// L10 (stat-no-timestamps): a successful regular write stamps mtime / ctime
// = now under the file's canonical path; a zero-byte write stamps nothing;
// a FAT32 fd (volume-relative path) and a virtual /dev fd are never keyed.
void TestWriteStampsMtime()
{
    // 2023-11-14T22:13:20.000000500Z as a FILETIME.
    constexpr duetos::u64 kNowNs = 1700000000ULL * 1000000000ULL + 500ULL;
    constexpr duetos::u64 kNowFt = (1700000000ULL + 11644473600ULL) * 10000000ULL + 5ULL;
    g_vdso_now_ns = kNowNs;

    Reset();
    g_time_rows.clear();
    OpenRamVol(3, kORdwr);
    EXPECT_EQ(DoWrite(3, Addr(""), 0), 0);
    EXPECT_EQ(g_time_rows.size(), static_cast<std::size_t>(0));
    EXPECT_EQ(DoWrite(3, Addr("ab"), 2), 2);
    EXPECT_EQ(g_time_rows.size(), static_cast<std::size_t>(1));
    if (g_time_rows.size() == 1)
    {
        EXPECT_EQ(g_time_rows[0].key.kind, fs::file_times::kKindLinuxPath);
        EXPECT_STREQ(g_time_rows[0].key.path, "/tmp/log");
        EXPECT_EQ(g_time_rows[0].times.last_write, kNowFt);
        EXPECT_EQ(g_time_rows[0].times.creation, kNowFt); // ctime
    }

    Reset();
    g_time_rows.clear();
    g_map_backend = fs::VfsBackend::DuetFs;
    g_map_handle = 3;
    OpenDuetFs(3, kORdwr, 0);
    EXPECT_EQ(DoWrite(3, Addr("cd"), 2), 2);
    EXPECT_EQ(g_time_rows.size(), static_cast<std::size_t>(1));
    if (g_time_rows.size() == 1)
        EXPECT_STREQ(g_time_rows[0].key.path, "/mnt/f");

    // FAT32 fds carry a leaf, not a canonical path.
    Reset();
    g_time_rows.clear();
    {
        core::Process::LinuxFd snap{};
        snap.state = 2;
        snap.vfs_backing = core::Process::kLinuxFdBackingFat32;
        std::strncpy(snap.path, "F.TXT", sizeof(snap.path) - 1);
        core::LinuxFdAcquired acq{};
        acq.snapshot = snap;
        core::LinuxFdIoGuard guard{};
        EXPECT_EQ(FinishRegularWrite(&g_proc, &guard, &acq, 3, 3), 3);
        EXPECT_EQ(g_time_rows.size(), static_cast<std::size_t>(0));
        snap.vfs_backing = core::Process::kLinuxFdBackingVirtualDev;
        std::strncpy(snap.path, "/dev/null", sizeof(snap.path) - 1);
        acq.snapshot = snap;
        EXPECT_EQ(FinishRegularWrite(&g_proc, &guard, &acq, 3, 3), 3);
        EXPECT_EQ(g_time_rows.size(), static_cast<std::size_t>(0));
    }
}

} // namespace

namespace
{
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

// The descriptor says whether its file was empty at open; the write path and
// copy_file_range tell the mass-overwrite guard which of the two it is.
void TestGuardSeesFreshDescriptors()
{
    using P = core::Process;
    for (const u8 flags : {u8{0}, P::kLinuxFdFlagFreshFile, u8(P::kLinuxFdFlagFreshFile | P::kLinuxFdFlagCloexec)})
    {
        const bool fresh = (flags & P::kLinuxFdFlagFreshFile) != 0;
        Reset();
        core::g_changes = {};
        OpenRamVol(3, kORdwr);
        g_fds[3].flags = flags;
        EXPECT_EQ(DoWrite(3, Addr("abcd"), 4), 4);
        EXPECT_EQ(DoWrite(3, Addr(""), 0), 0);
        ExpectChanges("write", fresh ? 0 : 4, fresh ? 4 : 0, 0);
        EXPECT_EQ(CopyRange({P::kLinuxFdBackingFat32, 0, 0}, {P::kLinuxFdBackingFat32, 0, 1, flags}), 4);
        ExpectChanges("copy_file_range", fresh ? 0 : 4, fresh ? 4 : 0, 0);
    }
}
} // namespace

int main()
{
    TestGuardSeesFreshDescriptors();
    TestWriteToReadOnlyTierNeverReachesFat32();
    TestCopyFileRangeStaysOnItsVolume();
    TestWritePublishesModify();
    TestWriteStampsMtime();
    TestAppendRaceRamVol();
    TestAppendDuetFsLiveEnd();
    TestDuetFsLiveSizeFallbacks();
    TestSeekEndLiveSize();
    TestAppendRaceMemfd();
    TestWritevOneUnit();
    TestWritevMemfdOneUnit();
    TestWritevCgroupPerElement();
    TestPwritev2Flags();
    TestPwritev2Dsync();
    TestFsync();
    TestFsyncReadOnlyBackends();
    TestFsyncDirectory();
    TestFsyncNeedsFsWrite();
    // Held patch w3u-bh: LinuxFlushFat32Volume acquires the volume lock and
    // re-checks the slot before flushing (matches DoSync teardown safety).
    {
        Reset();
        EXPECT_EQ(LinuxFlushFat32Volume(0), 0);
        EXPECT_EQ(g_fat_syncs, 1u);
        EXPECT_EQ(g_fat_unlocked_syncs, 0u);
        EXPECT_FALSE(g_fat_lock_held);

        Reset();
        g_fat_forget_on_lock = true;
        EXPECT_EQ(LinuxFlushFat32Volume(0), kEIO);
        EXPECT_EQ(g_fat_syncs, 0u);
        EXPECT_FALSE(g_fat_lock_held);

        Reset();
        g_fat_lock_busy = true;
        EXPECT_EQ(LinuxFlushFat32Volume(0), kEIO);
        EXPECT_EQ(g_fat_syncs, 0u);
        EXPECT_FALSE(g_fat_lock_held);
    }
    TestSendfileCursorShortWrite();
    TestSendfileByKindNotNumber();
    return duetos_host_test::finish_main("linux_file_io_w3ubc");
}
