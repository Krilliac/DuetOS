// Host regression test for LG-ramvol-vfs-quota:
//   - S12: RamVol RamNode + symlink-target quota charging, refund, total-node
//          cap, and per-directory child cap (incl. rename/exchange accounting).
//   - S17 / B21: RamVol shrink zeroes retained partial last frame so regrow or
//          write-past-EOF never leaks stale tail bytes.
//   - B10: Open Linux RamVol fds address their pinned node id across rename,
//          recreate, O_APPEND, lseek(SEEK_END), fstat, fchmod, ftruncate, and
//          fallocate; unlinked-then-recreated names fail closed (-ENOENT).
//   - B49 / U9: Real QuotaBridge + quota.cpp enforced through
//          VfsQuotaIsEnforced / VfsQuotaLockForWrite / VfsQuotaReserveLocked /
//          VfsQuotaFinishWrite on live Linux WriteRegularAcquired (RamVol,
//          DuetFS, FAT32), OpenCanonicalPath(O_TRUNC), DoTruncate (RamVol),
//          DoFallocate, and DoFtruncate (incl. -EDQUOT, abort rollback,
//          shrink refund, commit error logging, concurrent dual-fd
//          ftruncate(0), concurrent O_APPEND vs pwrite, DuetFS node-size
//          fail-closed, and retired pinned FAT32 slot fail-closed).
//   - TSan concurrency stress over RamVol create/write/node-I/O/rename/unlink.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/file_times.h"
#include "fs/fs_watch.h"
#include "fs/mount.h"
#include "fs/ntfs.h"
#include "fs/page_cache_identity.h"
#include "fs/quota.h"
#include "fs/quota_bridge.h"
#include "fs/quota_policy.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "proc/credentials.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/canary.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "subsystems/linux/fs_modify_notify.h"
#include "subsystems/linux/linux_append_section.h"
#include "subsystems/linux/linux_file_mmap.h"
#include "subsystems/linux/linux_stat_times.h"
#include "subsystems/linux/linux_tty_gate.h"
#include "subsystems/linux/linux_fd_claim.h"
#include "subsystems/linux/linux_file_id.h"
#include "subsystems/linux/syscall_internal.h"
#include "time/tick.h"
#include "util/nospec.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace duetos;

namespace
{
std::mutex g_frames_mu;
std::map<u64, std::unique_ptr<u8[]>> g_frames;
u64 g_next_frame = 0x200000;

struct FakeLock
{
    std::mutex m;
    std::atomic<std::thread::id> owner{};
};
std::mutex g_lock_mu;
std::map<const void*, std::unique_ptr<FakeLock>> g_locks;

FakeLock& LockOf(const void* key)
{
    std::lock_guard<std::mutex> g(g_lock_mu);
    auto& slot = g_locks[key];
    if (!slot)
        slot = std::make_unique<FakeLock>();
    return *slot;
}

core::Process g_proc{};
core::Process::LinuxFd g_fds[16]{};
u32 g_fd_status_flags[16]{};
u64 g_fd_offsets[16]{};
u32 g_prepared_status_flags = 0u;
u32 g_test_uid = 1000u;
u64 g_now_tick = 100u;

// Fake DuetFS and FAT32 volumes for B49/U9 tests.
std::string g_duet_file;
bool g_duet_fail_write = false;
bool g_duet_fail_node_size = false;
fs::fat32::Volume g_fat_vol{};
std::string g_fat_file;
bool g_fat_fail_append = false;
bool g_fat_retire_slot = false;
bool g_fat_absent = false; // lookups by path miss, and a create is over quota
std::atomic<u32> g_fat_lookup_calls{0};
std::atomic<u32> g_fat_trunc_path_calls{0};
std::atomic<u32> g_fat_trunc_slot_calls{0};
std::atomic<u32> g_fat_trunc_checked_calls{0};
std::atomic<u32> g_quota_warn_logs{0};

void ResetFds()
{
    for (int i = 0; i < 16; ++i)
    {
        g_fds[i] = core::Process::LinuxFd{};
        g_fd_status_flags[i] = 0;
        g_fd_offsets[i] = 0;
    }
}

void ResetQuotaWorld()
{
    fs::quota::QuotaBridgeResetAll();
    (void)fs::quota::QuotaRemoveVolume(101u);
    (void)fs::quota::QuotaRemoveVolume(102u);
    (void)fs::quota::QuotaRemoveVolume(103u);
    g_duet_file.clear();
    g_duet_fail_write = false;
    g_duet_fail_node_size = false;
    g_fat_file.clear();
    g_fat_fail_append = false;
    g_fat_retire_slot = false;
    g_fat_lookup_calls.store(0);
    g_fat_trunc_path_calls.store(0);
    g_fat_trunc_slot_calls.store(0);
    g_fat_trunc_checked_calls.store(0);
    g_quota_warn_logs.store(0);
}

void CopyStr(char* dst, u64 cap, const char* src)
{
    if (cap == 0)
        return;
    u64 i = 0;
    while (src != nullptr && src[i] != '\0' && i + 1 < cap)
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

void WriteStrAt(std::string* s, u64 off, const void* buf, u64 len)
{
    if (off + len > s->size())
        s->resize(static_cast<std::size_t>(off + len), '\0');
    if (len > 0)
        std::memcpy(s->data() + off, buf, static_cast<std::size_t>(len));
}

u64 RamUsed()
{
    u64 used = 0;
    fs::RamVolStats(&used, nullptr);
    return used;
}

u64 RamQuota()
{
    u64 quota = 0;
    fs::RamVolStats(nullptr, &quota);
    return quota;
}

} // namespace

// ---------------------------------------------------------------------------
// Kernel runtime fakes
// ---------------------------------------------------------------------------

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    FakeLock& l = LockOf(&lock);
    l.m.lock();
    l.owner.store(std::this_thread::get_id());
    return IrqFlags{0};
}
core::Result<IrqFlags> SpinLockTryAcquire(SpinLock& lock)
{
    FakeLock& l = LockOf(&lock);
    if (l.owner.load() == std::this_thread::get_id())
        return core::Err{core::ErrorCode::Deadlock};
    if (!l.m.try_lock())
        return core::Err{core::ErrorCode::Busy};
    l.owner.store(std::this_thread::get_id());
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    FakeLock& l = LockOf(&lock);
    l.owner.store(std::thread::id{});
    l.m.unlock();
}
} // namespace duetos::sync

namespace duetos::sched
{
void MutexLock(Mutex* m)
{
    LockOf(m).m.lock();
}
void MutexUnlock(Mutex* m)
{
    LockOf(m).m.unlock();
}
} // namespace duetos::sched

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::time
{
u64 TickCount()
{
    return g_now_tick;
}
} // namespace duetos::time

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "PANIC %s: %s\n", sub, msg);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64)
{
    std::fprintf(stderr, "PANIC %s: %s\n", sub, msg);
    std::abort();
}
const char* FindBootCmdline(uptr)
{
    return "ramfs-mib=1";
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char* sub, const char*, u64, const char*, u32)
{
    if (sub != nullptr && std::strcmp(sub, "fs/vfs") == 0)
        g_quota_warn_logs.fetch_add(1u);
}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCustomVfsRoot(const Process*)
{
    return false;
}
bool ProcessHasCap(const Process*, Cap)
{
    return true;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
void RecordFsWrite(Process*, u64) {}
void RandomFillBytes(void* dst, u64 len)
{
    std::memset(dst, 0, static_cast<std::size_t>(len));
}
bool CredentialInspectExact(CredentialKey, CredentialSnapshot* out)
{
    if (out == nullptr)
        return false;
    *out = CredentialSnapshot{};
    out->security.fs_uid = g_test_uid;
    return true;
}
bool LinuxFdAcquire(Process*, u32 fd, u8, LinuxFdAcquired* out)
{
    if (fd >= 16 || g_fds[fd].state == 0)
        return false;
    *out = LinuxFdAcquired{};
    out->snapshot = g_fds[fd];
    out->snapshot.ofd = static_cast<u16>(fd + 1u);
    out->snapshot.offset = g_fd_offsets[fd];
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired*) {}
bool LinuxFdIoGuardEnter(const LinuxFdAcquired* acq, LinuxFdIoGuard* guard)
{
    if (acq == nullptr || guard == nullptr || acq->snapshot.ofd == 0 || acq->snapshot.ofd > 16)
        return false;
    *guard = LinuxFdIoGuard{};
    guard->ofd = acq->snapshot.ofd;
    guard->held = true;
    return true;
}
void LinuxFdIoGuardExit(LinuxFdIoGuard* guard)
{
    if (guard != nullptr)
        guard->held = false;
}
bool LinuxFdIoGuardGetStatusFlags(const LinuxFdIoGuard* guard, u32* out)
{
    if (guard == nullptr || !guard->held || guard->ofd == 0 || guard->ofd > 16 || out == nullptr)
        return false;
    *out = g_fd_status_flags[guard->ofd - 1u];
    return true;
}
bool LinuxFdIoGuardGetOffset(const LinuxFdIoGuard* guard, u64* out)
{
    if (guard == nullptr || !guard->held || guard->ofd == 0 || guard->ofd > 16 || out == nullptr)
        return false;
    *out = g_fd_offsets[guard->ofd - 1u];
    return true;
}
bool LinuxFdIoGuardSetOffset(LinuxFdIoGuard* guard, u64 off)
{
    if (guard == nullptr || !guard->held || guard->ofd == 0 || guard->ofd > 16)
        return false;
    const u32 fd = static_cast<u32>(guard->ofd - 1u);
    g_fd_offsets[fd] = off;
    g_fds[fd].offset = off;
    return true;
}
bool LinuxFdRefreshAcquired(Process*, u32 fd, LinuxFdAcquired* acq, LinuxFdIoGuard* guard, Process::LinuxFd* out)
{
    if (fd >= 16 || guard == nullptr || !guard->held || g_fds[fd].state == 0 || out == nullptr)
        return false;
    *out = g_fds[fd];
    out->ofd = static_cast<u16>(fd + 1u);
    out->offset = g_fd_offsets[fd];
    if (acq != nullptr)
        acq->snapshot = *out;
    return true;
}
bool LinuxFdRefreshRetainedRegular(LinuxFdAcquired* acq, LinuxFdIoGuard* guard, Process::LinuxFd* out)
{
    if (acq == nullptr || acq->snapshot.ofd == 0 || acq->snapshot.ofd > 16)
        return false;
    return LinuxFdRefreshAcquired(&g_proc, static_cast<u32>(acq->snapshot.ofd - 1u), acq, guard, out);
}
bool LinuxFdCommitRegularMetadataAcquired(Process*, u32 fd, LinuxFdAcquired*, LinuxFdIoGuard*,
                                          const LinuxFdRegularMetadataCommit* c)
{
    if (fd >= 16 || c == nullptr)
        return false;
    if (c->update_size)
        g_fds[fd].size = c->size;
    if (c->update_first_cluster)
        g_fds[fd].first_cluster = c->first_cluster;
    if (c->update_identity)
    {
        g_fds[fd].vfs_object = c->vfs_object;
        g_fds[fd].vfs_generation = c->vfs_generation;
    }
    return true;
}
bool LinuxFdPrepare(LinuxFdPrepared* prepared, const Process::LinuxFd& payload, ipc::KObject*, u32 status_flags)
{
    if (prepared == nullptr)
        return false;
    *prepared = LinuxFdPrepared{};
    prepared->snapshot = payload;
    g_prepared_status_flags = status_flags;
    return true;
}
void LinuxFdPreparedRelease(LinuxFdPrepared*) {}
LinuxFdReserveStatus LinuxFdReserve(Process*, LinuxFdPrepared* prepared, u8, u32, u32 status_flags)
{
    *prepared = LinuxFdPrepared{};
    g_prepared_status_flags = status_flags;
    for (u32 fd = 3; fd < 16; ++fd)
    {
        if (g_fds[fd].state == 0)
            return LinuxFdReserveStatus::Ok;
    }
    return LinuxFdReserveStatus::NoSlot;
}
bool LinuxFdReservedSetFile(LinuxFdPrepared* prepared, const Process::LinuxFd& payload)
{
    prepared->snapshot = payload;
    return true;
}
i32 LinuxFdDuplicateLowest(Process*, u32, u32, bool)
{
    return -1;
}
i32 LinuxFdBindLowest(Process*, u32, LinuxFdPrepared* prepared, bool, LinuxFdAcquired*)
{
    for (u32 fd = 3; fd < 16; ++fd)
    {
        if (g_fds[fd].state == 0)
        {
            g_fds[fd] = prepared->snapshot;
            g_fds[fd].ofd = static_cast<u16>(fd + 1u);
            g_fd_status_flags[fd] = g_prepared_status_flags;
            g_fd_offsets[fd] = 0;
            return static_cast<i32>(fd);
        }
    }
    return -1;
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
    std::lock_guard<std::mutex> g(g_frames_mu);
    const u64 pa = g_next_frame;
    g_next_frame += kPageSize;
    g_frames[pa] = std::make_unique<u8[]>(kPageSize);
    return PhysAddr{pa};
}
core::Result<PhysAddr> AllocateUserFrame()
{
    return AllocateFrame();
}
void FreeFrame(PhysAddr frame)
{
    std::lock_guard<std::mutex> g(g_frames_mu);
    g_frames.erase(frame);
}
u64 FreeFramesCount()
{
    return 1u << 20;
}
void* PhysToVirt(PhysAddr phys)
{
    std::lock_guard<std::mutex> g(g_frames_mu);
    auto it = g_frames.find(phys & ~(kPageSize - 1));
    return it == g_frames.end() ? nullptr : it->second.get() + (phys & (kPageSize - 1));
}
bool CopyFromUser(void* dst, const void* src, u64 n)
{
    if (dst == nullptr || src == nullptr)
        return false;
    std::memcpy(dst, src, static_cast<std::size_t>(n));
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 n)
{
    if (dst == nullptr || src == nullptr)
        return false;
    std::memcpy(dst, src, static_cast<std::size_t>(n));
    return true;
}
void PageCacheNoteFileWrite(const PageCacheFileIdentity&, u64, const void*, u64) {}
void PageCacheNoteFileTruncate(const PageCacheFileIdentity&, u64) {}
} // namespace duetos::mm

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::security
{
bool CanaryCheck(const char*, const char*)
{
    return false;
}
bool CanaryMatchesPath(const char*)
{
    return false;
}
void CanaryTrip(const char*, const char*) {}
bool PersistenceCheck(const char*, const char*)
{
    return false;
}
} // namespace duetos::security

namespace duetos::fs
{
void FsWatchPublishOnVolume(FsWatchVolume, const char*, u32) {}
bool VfsNodeIsValid(const VfsNode& n)
{
    return n.backend != VfsBackend::Invalid;
}
bool VfsNodeIsDir(const VfsNode&)
{
    return false;
}
bool RamfsIsDir(const RamfsNode*)
{
    return false;
}
u64 RamfsFileSize(const RamfsNode*)
{
    return 0;
}
u64 VfsNodeSize(const VfsNode&)
{
    return 0;
}
bool VfsHasGlobalRootOverride()
{
    return false;
}
bool VfsMapPathForProcess(const core::Process*, const char* path, u64, VfsBackendTarget* out)
{
    if (path == nullptr || out == nullptr)
        return false;
    *out = VfsBackendTarget{};
    if (std::strncmp(path, "/tmp/", 5) == 0 || std::strcmp(path, "/tmp") == 0 || std::strncmp(path, "/run/", 5) == 0 ||
        std::strcmp(path, "/run") == 0)
    {
        out->backend = VfsBackend::RamVol;
        CopyStr(out->backend_path, sizeof(out->backend_path), path);
        return true;
    }
    return false;
}
VfsNode VfsResolveForProcess(const core::Process*, const char*, u64)
{
    return VfsNode{};
}
const RamfsNode* RamfsTrustedRoot()
{
    return nullptr;
}
bool RamfsNodeRequiresDiagCap(const RamfsNode*)
{
    return false;
}
u64 RamfsCopyFileBytes(const RamfsNode*, u64, void*, u64)
{
    return 0;
}

namespace file_times
{
bool Set(const FileTimesKey&, const FileTimes&, const FileTimes&)
{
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
} // namespace file_times

namespace duetfs
{
static i32 FakeRead(void*, u32, u8*)
{
    return 0;
}
Device DeviceForMountHandleForGeneration(u32 handle, u32)
{
    Device d{};
    if (handle == 1u)
        d.read = &FakeRead;
    return d;
}
u64 DuetFsNodeGeneration(u32, u32)
{
    return 1u;
}
u32 DuetFsNodeModeOr(u32, u32, u32 fallback, u32)
{
    return fallback;
}
extern "C" u32 duetfs_read_file(const Device*, u32, u32, void*, usize, usize* out_copied)
{
    *out_copied = 0;
    return kStatusOk;
}
extern "C" u32 duetfs_read_at(const Device*, u32, u32, void*, usize, usize* out_copied)
{
    *out_copied = 0;
    return kStatusOk;
}
extern "C" u32 duetfs_node_size(const Device*, u32, u32* out_size_bytes)
{
    if (g_duet_fail_node_size)
        return kStatusIo;
    if (out_size_bytes != nullptr)
        *out_size_bytes = static_cast<u32>(g_duet_file.size());
    return kStatusOk;
}
extern "C" u32 duetfs_write_at(const Device*, u32, u32 offset, const void* src, usize src_max, usize* out_written)
{
    if (g_duet_fail_write)
        return kStatusIo;
    WriteStrAt(&g_duet_file, offset, src, src_max);
    *out_written = src_max;
    return kStatusOk;
}
extern "C" u32 duetfs_truncate(const Device*, u32, u32 new_size)
{
    g_duet_file.resize(new_size, '\0');
    return kStatusOk;
}
u32 DuetFsGrowTracked(const Device* dev, u32 mount_handle, u32 node_id, u64 generation, u32 min_size, u32* out_old_size,
                      u32* out_new_size)
{
    if (out_old_size != nullptr)
        *out_old_size = 0;
    if (out_new_size != nullptr)
        *out_new_size = 0;
    if (DuetFsNodeGeneration(mount_handle, node_id) != generation)
        return kStatusIo;
    u32 live_sz = 0;
    u32 st = duetfs_node_size(dev, node_id, &live_sz);
    if (st != kStatusOk)
        return st;
    if (out_old_size != nullptr)
        *out_old_size = live_sz;
    if (min_size > live_sz)
    {
        st = duetfs_truncate(dev, node_id, min_size);
        if (st == kStatusOk && out_new_size != nullptr)
            *out_new_size = min_size;
        return st;
    }
    if (out_new_size != nullptr)
        *out_new_size = live_sz;
    return kStatusOk;
}
extern "C" u32 duetfs_lookup(const Device*, const u8*, usize, LookupResult* out)
{
    out->kind = kKindFile;
    out->node_id = 9;
    out->size_bytes = static_cast<u32>(g_duet_file.size());
    return kStatusOk;
}
} // namespace duetfs

namespace fat32
{
const Volume* Fat32Volume(u32 idx)
{
    return idx == 0u ? &g_fat_vol : nullptr;
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return false;
}
bool Fat32LookupPath(const Volume*, const char*, DirEntry* out)
{
    g_fat_lookup_calls.fetch_add(1u);
    if (out == nullptr || g_fat_absent)
        return false;
    *out = DirEntry{};
    out->first_cluster = 5u;
    out->size_bytes = static_cast<u32>(g_fat_file.size());
    return true;
}
bool Fat32EntryAtSlot(const Volume*, u64, u64, DirEntry* out)
{
    if (g_fat_retire_slot)
        return false;
    if (out == nullptr)
        return false;
    *out = DirEntry{};
    out->first_cluster = 5u;
    out->size_bytes = static_cast<u32>(g_fat_file.size());
    return true;
}
u64 Fat32VolumeMountIncarnation(const Volume*)
{
    return 1u;
}
Fat32PinnedVolumeGuard::Fat32PinnedVolumeGuard(const Volume*, u32, u32, u64) : m_slot(0), m_owns(false), m_valid(true)
{
}
Fat32PinnedVolumeGuard::~Fat32PinnedVolumeGuard() {}
Fat32CreateStatus Fat32CreateEmptyAtPath(const Volume*, const char*, DirEntry*)
{
    return g_fat_absent ? Fat32CreateStatus::OverQuota : Fat32CreateStatus::Exists;
}
bool Fat32CurrentEntryAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, DirEntry* out)
{
    return Fat32EntryAtSlot(v, slot_pos, slot_gen, out);
}
i64 Fat32WriteInPlace(const Volume*, const DirEntry*, u64 offset, const void* src, u64 len)
{
    WriteStrAt(&g_fat_file, offset, src, len);
    return static_cast<i64>(len);
}
i64 Fat32AppendAtPath(const Volume*, const char*, const void* src, u64 len)
{
    if (g_fat_fail_append)
        return -1;
    WriteStrAt(&g_fat_file, g_fat_file.size(), src, len);
    return static_cast<i64>(len);
}
i64 Fat32AppendAtSlot(const Volume*, u64, u64, const void* src, u64 len)
{
    if (g_fat_fail_append)
        return -1;
    WriteStrAt(&g_fat_file, g_fat_file.size(), src, len);
    return static_cast<i64>(len);
}
i64 Fat32TruncateAtPath(const Volume*, const char*, u64 new_size)
{
    g_fat_trunc_path_calls.fetch_add(1u);
    g_fat_file.resize(static_cast<std::size_t>(new_size), '\0');
    return 0;
}
i64 Fat32TruncateAtSlot(const Volume*, u64, u64, u64 new_size)
{
    g_fat_trunc_slot_calls.fetch_add(1u);
    g_fat_file.resize(static_cast<std::size_t>(new_size), '\0');
    return 0;
}
Fat32CheckedStatus Fat32TruncateChecked(const Volume*, const char*, u64, u64, u64 new_size, DirEntry*, DirEntry*)
{
    g_fat_trunc_checked_calls.fetch_add(1u);
    g_fat_file.resize(static_cast<std::size_t>(new_size), '\0');
    return Fat32CheckedStatus::Ok;
}
i64 Fat32ReadAtOffset(const Volume*, const DirEntry*, u64, void*, u64)
{
    return 0;
}
i64 Fat32ReadAt(const Volume*, const DirEntry*, u64, void*, u64)
{
    return 0;
}
} // namespace fat32

namespace ext4
{
const Volume* Ext4VolumeByHandle(u32)
{
    return nullptr;
}
core::Result<void> Ext4ReadInode(const Volume&, u32, InodeInfo*)
{
    return core::Err{core::ErrorCode::NotFound};
}
core::Result<void> Ext4ReadFile(const Volume&, const InodeInfo&, u64, void*, u64, u64*)
{
    return core::Err{core::ErrorCode::IoError};
}
} // namespace ext4

namespace ntfs
{
const Volume* NtfsVolumeByHandle(u32)
{
    return nullptr;
}
core::Result<void> NtfsReadMftRecord(const Volume&, u64, u8*)
{
    return core::Err{core::ErrorCode::IoError};
}
core::Result<void> NtfsResolveData(const Volume&, const u8*, DataLocation*)
{
    return core::Err{core::ErrorCode::NotFound};
}
core::Result<void> NtfsReadFile(const Volume&, const u8*, const DataLocation&, u64, void*, u64, u64*)
{
    return core::Err{core::ErrorCode::IoError};
}
} // namespace ntfs

namespace exfat
{
u32 g_exfat_pinned_calls = 0;
u32 g_exfat_unpinned_calls = 0;
u32 g_exfat_pinned_index = 0;
u64 g_exfat_pinned_epoch = 0;
char g_exfat_pinned_path[128] = {};
u64 g_exfat_pinned_offset = 0;
u64 g_exfat_pinned_len = 0;
i64 g_exfat_pinned_rc = 0;

const Volume* ExfatVolumeByIndex(u32)
{
    ++g_exfat_unpinned_calls;
    return nullptr;
}
u64 ExfatVolumeEpoch(u32)
{
    ++g_exfat_unpinned_calls;
    return 0;
}
bool ExfatFindByPath(const Volume*, const char*, DirEntry*)
{
    ++g_exfat_unpinned_calls;
    return false;
}
i64 ExfatReadAt(const Volume*, const DirEntry*, u64, void*, u64)
{
    ++g_exfat_unpinned_calls;
    return -1;
}
i64 ExfatReadPathPinned(u32 index, u64 expected_epoch, const char* rel_path, u64 offset, void* out, u64 len)
{
    ++g_exfat_pinned_calls;
    g_exfat_pinned_index = index;
    g_exfat_pinned_epoch = expected_epoch;
    g_exfat_pinned_path[0] = '\0';
    if (rel_path != nullptr)
    {
        usize i = 0;
        for (; i + 1 < sizeof(g_exfat_pinned_path) && rel_path[i] != '\0'; ++i)
            g_exfat_pinned_path[i] = rel_path[i];
        g_exfat_pinned_path[i] = '\0';
    }
    g_exfat_pinned_offset = offset;
    g_exfat_pinned_len = len;
    if (g_exfat_pinned_rc > 0 && out != nullptr)
    {
        const u64 n = static_cast<u64>(g_exfat_pinned_rc) < len ? static_cast<u64>(g_exfat_pinned_rc) : len;
        std::memset(out, 'X', static_cast<usize>(n));
    }
    return g_exfat_pinned_rc;
}
} // namespace exfat

namespace
{
constexpr u32 kVfsQuotaLockBuckets = 16u;
constinit sched::Mutex g_vfs_quota_locks[kVfsQuotaLockBuckets] = {};
} // namespace

// Real VFS quota helpers extracted verbatim from kernel/fs/vfs.cpp.
#include "rvq_vfs_quota_enforced.inc"
#include "rvq_vfs_quota_lock.inc"
#include "rvq_vfs_quota_reserve.inc"
#include "rvq_vfs_quota_finish.inc"
} // namespace duetos::fs

// Real RamVol (kernel/fs/tmpfs.cpp) verbatim.
#include "../../kernel/fs/tmpfs.cpp"

// The quota policy's kernel services.
namespace
{
bool g_system_write_active = false; // some task is inside a SystemFileWriteScope
} // namespace
namespace duetos::fs::quota
{
u32 QuotaPolicyCallerUid()
{
    return g_test_uid;
}
u64 QuotaPolicyNow()
{
    return 100u;
}
u64 QuotaPolicyWallSeconds()
{
    return 1800000000u;
}
u32 QuotaPolicyFat32Index(const void*)
{
    return 0u;
}
bool QuotaPolicySystemWrite(const void*)
{
    return g_system_write_active;
}
u64 QuotaPolicyOrphanBlocks(u32, u32)
{
    return 0u;
}
} // namespace duetos::fs::quota

namespace duetos::subsystems::linux
{
bool LinuxCgroupHasActiveIoRules()
{
    return false;
}
i64 LinuxCgroupWriteKernel(const core::Process*, const core::Process::LinuxFd&, const char*, u64)
{
    return -1;
}
i64 LinuxCgroupWrite(core::Process*, const core::Process::LinuxFd&, u64, u64)
{
    return -1;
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
void LinuxPageCacheNoteTruncate(const core::Process::LinuxFd&, u64) {}
i64 LinuxCgroupReadKernel(const core::Process::LinuxFd&, u64, void*, u64)
{
    return 0;
}
i64 LinuxWriteVirtualFile(core::Process*, const core::Process::LinuxFd&, const void*, u64 len)
{
    return static_cast<i64>(len);
}
const char* StripFatPrefix(const char* p)
{
    return p;
}
u64 RenderVirtualProcBytes(core::Process*, u8, char*, u64)
{
    return 0;
}
u64 DevRdev(u8)
{
    return 0;
}
u64 MemfdSize(u32)
{
    return 0;
}
u64 LinuxRealtimeVdsoNowNs()
{
    return 1700000000ULL * 1000000000ULL;
}
i64 OpenDirSnapshotFd(core::Process*, const fs::VfsNode*, const char*, u64)
{
    return 12;
}
i64 OpenOnFat32Volume(core::Process*, u8, u64, const char*, const char*, u64)
{
    return -1;
}
i64 LinuxDuetFsOpenCreate(core::Process*, const fs::VfsBackendTarget&, u64, u64, fs::VfsNode*)
{
    return -1;
}
void CopyCStringBounded(char* dst, u64 cap, const char* src)
{
    CopyStr(dst, cap, src);
}
i64 BindSimpleRegularFd(core::Process* p, const core::Process::LinuxFd& payload, u64 flags)
{
    core::LinuxFdPrepared prep{};
    if (!core::LinuxFdPrepare(&prep, payload, nullptr, static_cast<u32>(flags & 0xFFFFu)))
        return kENOMEM;
    const i32 fd = core::LinuxFdBindLowest(p, 3, &prep, false, nullptr);
    return fd < 0 ? kEMFILE : fd;
}
i64 TryFtruncateMemfd(core::Process*, u32, u64)
{
    return 1;
}
bool RequireFsWrite(core::Process*)
{
    return true;
}
i64 LinuxTruncateLengthError(u64 length)
{
    return (length > 0xFFFFFFFFull) ? kEFBIG : 0;
}
i64 DuetFsTruncateErrno(u32)
{
    return kEIO;
}
i64 DuetFsChmodFd(core::Process*, const core::Process::LinuxFd&, u64)
{
    return kEOPNOTSUPP;
}
void PublishRamVolEvent(const char*, u32) {}
void PublishDuetFsEvent(u32, const char*, u32) {}
void PublishFat32Event(const fs::fat32::Volume*, const char*, u32) {}
u32 Fat32VolumeIndexOf(const fs::fat32::Volume*)
{
    return 0u;
}
u64 MutPathLen(const char* s)
{
    return s != nullptr ? std::strlen(s) : 0u;
}
i64 CopyAndCanonicalizeLinuxPath(core::Process*, u64 user_path, char (&out)[256], bool)
{
    const char* s = reinterpret_cast<const char*>(user_path);
    if (s == nullptr)
        return kEFAULT;
    CopyStr(out, 256u, s);
    return 0;
}
bool ResolveRamVolForMutation(core::Process*, const char* canon, char* rv_abs, bool* denied)
{
    if (denied != nullptr)
        *denied = false;
    if (canon != nullptr && (std::strncmp(canon, "/tmp/", 5) == 0 || std::strcmp(canon, "/tmp") == 0 ||
                             std::strncmp(canon, "/run/", 5) == 0 || std::strcmp(canon, "/run") == 0))
    {
        CopyStr(rv_abs, 256u, canon);
        return true;
    }
    return false;
}
bool ResolveDuetFsForMutation(core::Process*, const char*, u32*, char*, bool*, u32*)
{
    return false;
}
i64 RefusalAfterLookup(core::Process*, const char*, i64 err, i64, i64)
{
    return err;
}
const fs::fat32::Volume* ResolveFat32ForMutation(core::Process*, const char* canon, char* leaf, i64* out_err)
{
    *out_err = kENOENT;
    if (std::strncmp(canon, "/disk/0/", 8) != 0)
        return nullptr;
    std::strcpy(leaf, canon + 8);
    return &g_fat_vol;
}
i64 RamVolChmodErrno(const char* path, u64 mode)
{
    if (!fs::RamVolChmod(path, static_cast<u32>(mode)))
        return fs::RamVolMode(path, nullptr) ? kEPERM : kENOENT;
    return 0;
}
bool LinuxDevPtsIsPath(const char*)
{
    return false;
}
i64 LinuxDevPtsFstatRaw(u8, drivers::tty::DevPtsHandle, u8*)
{
    return kENOENT;
}
drivers::tty::DevPtsHandle LinuxDevPtsDecodeHandle(const core::Process::LinuxFd&)
{
    return drivers::tty::DevPtsHandle{};
}
i64 LinuxDevPtsWriteRaw(u8, drivers::tty::DevPtsHandle, const u8*, u64)
{
    return kENODEV;
}
i64 LinuxDevPtsWrite(const core::Process::LinuxFd&, u64, u64)
{
    return kENODEV;
}
i64 LinuxDevPtsOpen(core::Process*, const char*, u64)
{
    return kENOENT;
}
bool LinuxCgroupIsPath(const char*)
{
    return false;
}
i64 LinuxCgroupFstatToBuf(const core::Process::LinuxFd&, u8*)
{
    return kENOENT;
}
i64 LinuxCgroupOpen(core::Process*, const char*, u64)
{
    return kENOENT;
}
i64 StatCanonicalPathUntimed(core::Process*, const char*, bool, u8*)
{
    return kENOENT;
}
bool LinuxDuetFsLiveSize(const core::Process*, const core::Process::LinuxFd&, u64* size_out)
{
    if (size_out != nullptr)
        *size_out = g_duet_file.size();
    return true;
}

namespace
{
[[maybe_unused]] constexpr u64 kLinuxIoMax = 4096;
[[maybe_unused]] constexpr u32 kOAccmode = 0x3;
[[maybe_unused]] constexpr u32 kORdonly = 0x0;
[[maybe_unused]] constexpr u32 kOWronly = 0x1;
[[maybe_unused]] constexpr u32 kOAppend = 0x400;
[[maybe_unused]] constexpr u64 kLinuxMaxFileEnd = 0xFFFFFFFFull;
[[maybe_unused]] constexpr u64 kO_ACCMODE = 0x3;
[[maybe_unused]] constexpr u64 kO_WRONLY = 0x1;
[[maybe_unused]] constexpr u64 kO_RDWR = 0x2;
[[maybe_unused]] constexpr u64 kO_CREAT = 0x40;
[[maybe_unused]] constexpr u64 kO_EXCL = 0x80;
[[maybe_unused]] constexpr u64 kO_TRUNC = 0x200;
[[maybe_unused]] constexpr u64 kO_DIRECTORY = 0x10000;
[[maybe_unused]] constexpr u64 kFallocFlKeepSize = 0x01;
[[maybe_unused]] constexpr u64 kFallocFlPunchHole = 0x02;
[[maybe_unused]] constexpr u8 kDevNull = 1;
[[maybe_unused]] constexpr u8 kDevZero = 2;
[[maybe_unused]] constexpr u8 kDevUrandom = 3;
[[maybe_unused]] constexpr u8 kDevRandom = 4;
[[maybe_unused]] constexpr u8 kDevTty = 5;
[[maybe_unused]] constexpr u64 kO_CLOEXEC = 0x80000;
void PutStatU64(u8* out_144, u64 off, u64 v)
{
    for (u64 i = 0; i < 8; ++i)
        out_144[off + i] = static_cast<u8>(v >> (i * 8));
}
void PutStatU32(u8* out_144, u64 off, u32 v)
{
    for (u64 i = 0; i < 4; ++i)
        out_144[off + i] = static_cast<u8>(v >> (i * 8));
}
bool StrEq(const char* a, const char* b)
{
    return a != nullptr && b != nullptr && std::strcmp(a, b) == 0;
}
u8 MatchVirtualDev(const char*)
{
    return 0;
}
u8 MatchVirtualProcFile(const core::Process*, const char*)
{
    return 0;
}
bool MatchProcFdIndex(const core::Process*, const char*, u32*)
{
    return false;
}
bool RequireFsRead(const core::Process*)
{
    return true;
}
bool LinuxFat32MountVisible(const core::Process*)
{
    return false;
}
i64 LinuxFat32FallbackError(const core::Process*, const char*)
{
    return kENOENT;
}
i64 StatFat32Path(u8, u64, const char*, u8*)
{
    return kENOENT;
}
i64 LinuxUnroutedMutationError(const fs::VfsBackendTarget&)
{
    return 0;
}
i64 ChmodCanonical(core::Process*, const char*, u64, bool)
{
    return kEOPNOTSUPP;
}
bool ModelessFatFd(const core::Process*, const core::Process::LinuxFd&, bool*)
{
    return false;
}
bool ReadOnlyTierFd(const core::Process*, const core::Process::LinuxFd&)
{
    return false;
}
u32 StatModeOf(const u8* st)
{
    u32 m = 0;
    std::memcpy(&m, st + 24, sizeof(m));
    return m;
}
i64 ChmodUnstoredError(u32, u64)
{
    return kEPERM;
}
void FillStatFromEntry(const fs::fat32::DirEntry&, u8*, u32 = 0u) {}
struct CgroupIoReconciler
{
    u64 actual = 0;
};
i64 EnforceCgroupIoThrottle(const core::Process*, const core::Process::LinuxFd&, bool, u64, CgroupIoReconciler*)
{
    return 0;
}
#include "rvq_finish_io.inc"
#include "rvq_finish_write.inc"
#include "rvq_write_clamp.inc"
#include "rvq_fill_stat_raw.inc"
#include "rvq_dir_fd_stat.inc"
#include "rvq_fill_stat_snap_untimed.inc"
} // namespace

// Only a directory descriptor asks; none is opened here.
i64 LinuxStatCanonicalPath(core::Process*, const char*, bool, u8*)
{
    return kENOENT;
}
#include "rvq_fill_stat_snap.inc"
#include "rvq_read_backing.inc"
#include "rvq_status_flags.inc"
#include "rvq_open_canon.inc"
#include "rvq_open_fat32_once.inc"
#include "rvq_write_regular.inc"
#include "rvq_do_lseek.inc"
#include "rvq_do_fallocate.inc"
#include "rvq_do_truncate.inc"
#include "rvq_do_ftruncate.inc"
#include "rvq_do_fchmod.inc"

} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos::subsystems::linux::internal;

i64 WriteFd(u32 fd, const void* buf, u64 len)
{
    core::LinuxFdAcquired acq{};
    if (!core::LinuxFdAcquire(&g_proc, fd, 2, &acq))
        return kEBADF;
    return WriteRegularAcquired(&g_proc, fd, &acq, reinterpret_cast<u64>(buf), len, false, 0, buf);
}

i64 PwriteFd(u32 fd, const void* buf, u64 len, u64 off)
{
    core::LinuxFdAcquired acq{};
    if (!core::LinuxFdAcquire(&g_proc, fd, 2, &acq))
        return kEBADF;
    return WriteRegularAcquired(&g_proc, fd, &acq, reinterpret_cast<u64>(buf), len, true, off, buf);
}

i64 ReadFd(u32 fd, void* buf, u64 len, u64 off)
{
    return LinuxReadRegularVfsBytes(&g_proc, g_fds[fd], off, buf, len);
}

// ---------------------------------------------------------------------------
// S12: RamNode + symlink target quota accounting and node/dir caps
// ---------------------------------------------------------------------------
void TestS12NodeQuotaAndCaps()
{
    const u64 base_used = RamUsed();
    const u64 quota = RamQuota();
    EXPECT_EQ(quota, 1024ull * 1024ull);

    EXPECT_TRUE(fs::RamVolCreate("/tmp/s12_empty"));
    const u64 after_file = RamUsed();
    EXPECT_EQ(after_file - base_used, fs::kRamVolNodeQuotaBytes);

    EXPECT_TRUE(fs::RamVolMkdir("/tmp/s12_dir"));
    EXPECT_EQ(RamUsed() - base_used, 2 * fs::kRamVolNodeQuotaBytes);

    const char* target = "/tmp/s12_target_payload_1234567890";
    const u64 tlen = std::strlen(target);
    EXPECT_TRUE(fs::RamVolSymlink("/tmp/s12_link", target));
    EXPECT_EQ(RamUsed() - base_used, 3 * fs::kRamVolNodeQuotaBytes + tlen + 1);

    EXPECT_TRUE(fs::RamVolUnlink("/tmp/s12_link"));
    EXPECT_TRUE(fs::RamVolRmdir("/tmp/s12_dir"));
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/s12_empty"));
    EXPECT_EQ(RamUsed(), base_used);

    // Exhaust byte quota with one big file leaving 4 KiB (16 * 256 B).
    const u64 big_size = quota - fs::kRamVolFrameBytes;
    EXPECT_TRUE(fs::RamVolCreate("/tmp/s12_big"));
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/s12_big", big_size));
    // 1 big node (256 B) + 255 frames leaves 4096 - 256 = 3840 B = 15 empty nodes.
    const u64 rem = quota - RamUsed();
    const u64 max_empty = rem / fs::kRamVolNodeQuotaBytes;
    EXPECT_EQ(max_empty, 15ull);
    for (u64 i = 0; i < max_empty; ++i)
    {
        const std::string p = "/tmp/s12_q" + std::to_string(i);
        EXPECT_TRUE(fs::RamVolCreate(p.c_str()));
    }
    EXPECT_FALSE(fs::RamVolCreate("/tmp/s12_overflow"));
    EXPECT_TRUE(fs::RamVolCreateExclusive("/tmp/s12_overflow_ex", nullptr) == fs::RamVolCreateStatus::NoMemory);
    EXPECT_FALSE(fs::RamVolSymlink("/tmp/s12_overflow_sym", "/x"));
    for (u64 i = 0; i < max_empty; ++i)
    {
        const std::string p = "/tmp/s12_q" + std::to_string(i);
        EXPECT_TRUE(fs::RamVolUnlink(p.c_str()));
    }
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/s12_big"));
    EXPECT_EQ(RamUsed(), base_used);

    // Per-directory child cap (kRamVolMaxDirChildren = 1024), rename transfer, and exchange.
    EXPECT_TRUE(fs::RamVolMkdir("/tmp/s12_full"));
    EXPECT_TRUE(fs::RamVolMkdir("/tmp/s12_other"));
    for (u32 i = 0; i < fs::kRamVolMaxDirChildren; ++i)
    {
        const std::string p = "/tmp/s12_full/f" + std::to_string(i);
        EXPECT_TRUE(fs::RamVolCreate(p.c_str()));
    }
    EXPECT_FALSE(fs::RamVolCreate("/tmp/s12_full/extra"));
    EXPECT_TRUE(fs::RamVolCreate("/tmp/s12_other/move_me"));
    EXPECT_EQ(static_cast<u32>(
                  fs::RamVolRenameEx("/tmp/s12_other/move_me", "/tmp/s12_full/extra", fs::RamVolRenameMode::Replace)),
              static_cast<u32>(fs::RamVolRenameStatus::NoSpace));
    // Exchange keeps both dirs at the same child count and must succeed.
    EXPECT_EQ(static_cast<u32>(
                  fs::RamVolRenameEx("/tmp/s12_other/move_me", "/tmp/s12_full/f0", fs::RamVolRenameMode::Exchange)),
              static_cast<u32>(fs::RamVolRenameStatus::Ok));
    // Moving one out frees one slot in /tmp/s12_full.
    EXPECT_TRUE(fs::RamVolRename("/tmp/s12_full/f0", "/tmp/s12_other/out"));
    EXPECT_TRUE(fs::RamVolCreate("/tmp/s12_full/extra"));
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/s12_full/extra"));
    for (u32 i = 1; i < fs::kRamVolMaxDirChildren; ++i)
    {
        const std::string p = "/tmp/s12_full/f" + std::to_string(i);
        EXPECT_TRUE(fs::RamVolUnlink(p.c_str()));
    }
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/s12_other/move_me"));
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/s12_other/out"));
    EXPECT_TRUE(fs::RamVolRmdir("/tmp/s12_full"));
    EXPECT_TRUE(fs::RamVolRmdir("/tmp/s12_other"));
    EXPECT_EQ(RamUsed(), base_used);
}

// ---------------------------------------------------------------------------
// S17 / B21: shrink zeroes retained partial last frame
// ---------------------------------------------------------------------------
void TestS17ShrinkZeroesPartialTail()
{
    const char secret[] = "SECRET123456";
    EXPECT_EQ(fs::RamVolWrite("/tmp/s17_a", 0, secret, 12), 12);
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/s17_a", 2));
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/s17_a", 12));
    char back[12] = {};
    EXPECT_EQ(fs::RamVolRead("/tmp/s17_a", 0, back, 12), 12);
    EXPECT_EQ(back[0], 'S');
    EXPECT_EQ(back[1], 'E');
    for (int i = 2; i < 12; ++i)
        EXPECT_EQ(back[i], '\0');

    // Write past EOF after shrink.
    EXPECT_EQ(fs::RamVolWrite("/tmp/s17_a", 0, secret, 6), 6);
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/s17_a", 1));
    EXPECT_EQ(fs::RamVolWrite("/tmp/s17_a", 5, "X", 1), 1);
    EXPECT_EQ(fs::RamVolRead("/tmp/s17_a", 0, back, 6), 6);
    EXPECT_EQ(back[0], 'S');
    for (int i = 1; i < 5; ++i)
        EXPECT_EQ(back[i], '\0');
    EXPECT_EQ(back[5], 'X');
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/s17_a"));

    // Multi-frame partial shrink (no whole frames dropped) and multi-frame drop.
    std::vector<u8> big(9000u, 0x5Au);
    EXPECT_EQ(fs::RamVolWrite("/tmp/s17_b", 0, big.data(), 5000u), 5000);
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/s17_b", 4100u));
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/s17_b", 5000u));
    std::vector<u8> readback(9000u, 0xFFu);
    EXPECT_EQ(fs::RamVolRead("/tmp/s17_b", 0, readback.data(), 5000u), 5000);
    for (usize i = 0; i < 4100u; ++i)
        EXPECT_EQ(readback[i], 0x5Au);
    for (usize i = 4100u; i < 5000u; ++i)
        EXPECT_EQ(readback[i], 0x00u);

    EXPECT_EQ(fs::RamVolWrite("/tmp/s17_b", 0, big.data(), 9000u), 9000);
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/s17_b", 4100u));
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/s17_b", 9000u));
    std::fill(readback.begin(), readback.end(), 0xFFu);
    EXPECT_EQ(fs::RamVolRead("/tmp/s17_b", 0, readback.data(), 9000u), 9000);
    for (usize i = 0; i < 4100u; ++i)
        EXPECT_EQ(readback[i], 0x5Au);
    for (usize i = 4100u; i < 9000u; ++i)
        EXPECT_EQ(readback[i], 0x00u);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/s17_b"));
}

// ---------------------------------------------------------------------------
// B10: Open Linux RamVol fds stay pinned to their node id across rename/recreate
// ---------------------------------------------------------------------------
void TestB10NodePinnedRamVolFds()
{
    ResetFds();
    ResetQuotaWorld();

    const i64 fd_i = OpenCanonicalPath(&g_proc, "/tmp/b10_a", 0x40u | 0x2u, true, 0644);
    EXPECT_TRUE(fd_i >= 3);
    const u32 fd = static_cast<u32>(fd_i);
    EXPECT_NE(g_fds[fd].vfs_object, 0ull);
    EXPECT_EQ(WriteFd(fd, "OLD_DATA", 8), 8);

    // Rename original away and create a brand-new file at the original path.
    EXPECT_TRUE(fs::RamVolRename("/tmp/b10_a", "/tmp/b10_b"));
    EXPECT_EQ(fs::RamVolWrite("/tmp/b10_a", 0, "NEW_FILE", 8), 8);

    // Write / read / fstat / lseek / fchmod / ftruncate / fallocate via old fd
    // must hit /tmp/b10_b and leave /tmp/b10_a untouched.
    EXPECT_EQ(PwriteFd(fd, "XYZ", 3, 0), 3);
    char a_buf[16] = {};
    char b_buf[16] = {};
    EXPECT_EQ(fs::RamVolRead("/tmp/b10_a", 0, a_buf, 16), 8);
    EXPECT_EQ(std::memcmp(a_buf, "NEW_FILE", 8), 0);
    EXPECT_EQ(fs::RamVolRead("/tmp/b10_b", 0, b_buf, 16), 8);
    EXPECT_EQ(std::memcmp(b_buf, "XYZ_DATA", 8), 0);

    char fd_buf[16] = {};
    EXPECT_EQ(ReadFd(fd, fd_buf, 16, 0), 8);
    EXPECT_EQ(std::memcmp(fd_buf, "XYZ_DATA", 8), 0);

    // O_APPEND appends to /tmp/b10_b, not /tmp/b10_a.
    g_fd_status_flags[fd] |= kOAppend;
    EXPECT_EQ(WriteFd(fd, "!", 1), 1);
    EXPECT_EQ(DoLseek(fd, 0, 2), 9);
    EXPECT_EQ(fs::RamVolRead("/tmp/b10_b", 0, b_buf, 16), 9);
    EXPECT_EQ(std::memcmp(b_buf, "XYZ_DATA!", 9), 0);

    u8 st[144] = {};
    EXPECT_TRUE(LinuxFillStatFromSnapshot(&g_proc, g_fds[fd], st));
    u64 st_ino = 0;
    u64 st_size = 0;
    std::memcpy(&st_ino, st + 8, 8);
    std::memcpy(&st_size, st + 48, 8);
    EXPECT_EQ(st_ino, g_fds[fd].vfs_object);
    EXPECT_EQ(st_size, 9ull);

    EXPECT_EQ(DoFchmod(fd, 0600), 0);
    u32 mode_a = 0, mode_b = 0;
    EXPECT_TRUE(fs::RamVolMode("/tmp/b10_a", &mode_a));
    EXPECT_TRUE(fs::RamVolMode("/tmp/b10_b", &mode_b));
    EXPECT_EQ(mode_a, 0644u);
    EXPECT_EQ(mode_b, 0600u);

    EXPECT_EQ(DoFtruncate(fd, 3), 0);
    u64 sz_a = 0, sz_b = 0;
    EXPECT_TRUE(fs::RamVolStat("/tmp/b10_a", &sz_a, nullptr, nullptr));
    EXPECT_TRUE(fs::RamVolStat("/tmp/b10_b", &sz_b, nullptr, nullptr));
    EXPECT_EQ(sz_a, 8ull);
    EXPECT_EQ(sz_b, 3ull);

    EXPECT_EQ(DoFallocate(fd, 0, 0, 6), 0);
    EXPECT_TRUE(fs::RamVolStat("/tmp/b10_a", &sz_a, nullptr, nullptr));
    EXPECT_TRUE(fs::RamVolStat("/tmp/b10_b", &sz_b, nullptr, nullptr));
    EXPECT_EQ(sz_a, 8ull);
    EXPECT_EQ(sz_b, 6ull);

    // Unlink + recreate while open: the fd keeps its file (POSIX) and never
    // touches THIRD. The reference is the one LinuxFdPrepare takes (faked here;
    // the real one is under test in linux_open_unlinked_tmp).
    const u64 node = g_fds[fd].vfs_object;
    EXPECT_TRUE(fs::RamVolNodeAcquireById(node));
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/b10_b"));
    EXPECT_EQ(fs::RamVolWrite("/tmp/b10_b", 0, "THIRD", 5), 5);
    EXPECT_EQ(PwriteFd(fd, "Q", 1, 0), 1);
    EXPECT_EQ(ReadFd(fd, fd_buf, 16, 0), 6);
    EXPECT_EQ(fd_buf[0], 'Q');
    EXPECT_EQ(DoFtruncate(fd, 2), 0);
    EXPECT_TRUE(LinuxFillStatFromSnapshot(&g_proc, g_fds[fd], st));
    std::memcpy(&st_size, st + 48, 8);
    EXPECT_EQ(st_size, 2ull);

    // The last reference gone: the id is retired and every call fails closed.
    fs::RamVolNodeRelease(node);
    EXPECT_EQ(ReadFd(fd, fd_buf, 16, 0), kENOENT);
    EXPECT_EQ(PwriteFd(fd, "ZZ", 2, 0), kENOENT);
    EXPECT_EQ(DoFtruncate(fd, 1), kENOENT);
    EXPECT_EQ(DoFchmod(fd, 0777), kENOENT);
    EXPECT_EQ(DoFallocate(fd, 0, 0, 10), kENOENT);
    EXPECT_FALSE(LinuxFillStatFromSnapshot(&g_proc, g_fds[fd], st));
    char third[16] = {};
    EXPECT_EQ(fs::RamVolRead("/tmp/b10_b", 0, third, 16), 5);
    EXPECT_EQ(std::memcmp(third, "THIRD", 5), 0);

    EXPECT_TRUE(fs::RamVolUnlink("/tmp/b10_a"));
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/b10_b"));
}

// ---------------------------------------------------------------------------
// B49 / U9: QuotaBridge enforcement on live Linux write / fallocate / ftruncate
// ---------------------------------------------------------------------------
void TestB49QuotaEnforcement()
{
    ResetFds();
    ResetQuotaWorld();

    g_test_uid = 1000u;
    EXPECT_EQ(fs::quota::QuotaInitVolume(101u, 100u, 100u, 60u, 60u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaSetLimit(101u, 1000u, 0u, 2u, 0u, 0u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaBridgeRegisterMount(fs::VfsBackend::RamVol, 0u, 101u, 4096u, true, "/tmp"),
              fs::quota::QuotaStatus::Ok);

    const i64 fd_i = OpenCanonicalPath(&g_proc, "/tmp/b49_ram", 0x40u | 0x2u, true, 0644);
    EXPECT_TRUE(fd_i >= 3);
    const u32 fd = static_cast<u32>(fd_i);

    std::vector<u8> page(4096u, 0x41u);
    EXPECT_EQ(WriteFd(fd, page.data(), 4096u), 4096);
    EXPECT_EQ(WriteFd(fd, page.data(), 4096u), 4096);

    fs::quota::QuotaEntry e{};
    EXPECT_EQ(fs::quota::QuotaQuery(101u, 1000u, &e), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 2ull);

    // 1 byte over the 2-block hard limit must fail with -EDQUOT (-122).
    EXPECT_EQ(WriteFd(fd, "Z", 1), -122);
    u64 sz = 0;
    EXPECT_TRUE(fs::RamVolStat("/tmp/b49_ram", &sz, nullptr, nullptr));
    EXPECT_EQ(sz, 8192ull);
    EXPECT_EQ(fs::quota::QuotaQuery(101u, 1000u, &e), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 2ull);

    // fallocate and ftruncate growth past quota also fail with -EDQUOT.
    EXPECT_EQ(DoFallocate(fd, 0, 0, 12288u), -122);
    EXPECT_EQ(DoFtruncate(fd, 12288u), -122);
    EXPECT_TRUE(fs::RamVolStat("/tmp/b49_ram", &sz, nullptr, nullptr));
    EXPECT_EQ(sz, 8192ull);

    // ftruncate shrink releases 1 block, then growth back to 8192 succeeds.
    EXPECT_EQ(DoFtruncate(fd, 4096u), 0);
    EXPECT_EQ(fs::quota::QuotaQuery(101u, 1000u, &e), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 1ull);
    EXPECT_EQ(PwriteFd(fd, page.data(), 4096u, 4096u), 4096);
    EXPECT_EQ(fs::quota::QuotaQuery(101u, 1000u, &e), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 2ull);

    // DuetFS enforcement + abort rollback on I/O failure.
    EXPECT_EQ(fs::quota::QuotaInitVolume(102u, 100u, 100u, 60u, 60u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaSetLimit(102u, 1000u, 0u, 2u, 0u, 0u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaBridgeRegisterMount(fs::VfsBackend::DuetFs, 1u, 102u, 4096u, true, "/duet"),
              fs::quota::QuotaStatus::Ok);
    g_fds[5] = core::Process::LinuxFd{};
    g_fds[5].state = 2;
    g_fds[5].vfs_backing = core::Process::kLinuxFdBackingDuetFs;
    g_fds[5].vfs_volume = 1u;
    g_fds[5].vfs_block_gen = 1u;
    g_fds[5].first_cluster = 9u;
    g_fds[5].vfs_generation = 1u;
    g_fd_status_flags[5] = 2u;
    EXPECT_EQ(WriteFd(5, page.data(), 4096u), 4096);
    g_duet_fail_write = true;
    EXPECT_EQ(WriteFd(5, page.data(), 4096u), kEIO);
    EXPECT_EQ(fs::quota::QuotaQuery(102u, 1000u, &e), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 1ull); // aborted cleanly
    g_duet_fail_write = false;
    EXPECT_EQ(WriteFd(5, page.data(), 4096u), 4096);
    EXPECT_EQ(WriteFd(5, "Z", 1), -122);

    // FAT32 enforcement + abort rollback on append failure.
    EXPECT_EQ(fs::quota::QuotaInitVolume(103u, 100u, 100u, 60u, 60u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaSetLimit(103u, 1000u, 0u, 2u, 0u, 0u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaBridgeRegisterMount(fs::VfsBackend::Fat32, 0u, 103u, 4096u, true, "/disk/0"),
              fs::quota::QuotaStatus::Ok);
    g_fds[6] = core::Process::LinuxFd{};
    g_fds[6].state = 2;
    g_fds[6].vfs_backing = core::Process::kLinuxFdBackingFat32;
    g_fds[6].vfs_volume = 0u;
    CopyStr(g_fds[6].path, sizeof(g_fds[6].path), "/F.TXT");
    g_fd_status_flags[6] = 2u;
    EXPECT_EQ(WriteFd(6, page.data(), 4096u), 4096);
    g_fat_fail_append = true;
    EXPECT_EQ(WriteFd(6, page.data(), 4096u), kEIO);
    EXPECT_EQ(fs::quota::QuotaQuery(103u, 1000u, &e), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 1ull);
    g_fat_fail_append = false;
    EXPECT_EQ(WriteFd(6, page.data(), 4096u), 4096);
    EXPECT_EQ(WriteFd(6, "Z", 1), -122);

    // Unbound volume allows writing past old limit.
    EXPECT_EQ(fs::quota::QuotaBridgeUnregisterVolume(101u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(PwriteFd(fd, "Z", 1, 8192u), 1);

    EXPECT_TRUE(fs::RamVolUnlink("/tmp/b49_ram"));
    ResetQuotaWorld();
}

// ---------------------------------------------------------------------------
// Fix Cycle 1 regression tests
// ---------------------------------------------------------------------------

void TestFc1OpenTruncAndDoTruncateQuotaRelease()
{
    ResetFds();
    ResetQuotaWorld();

    g_test_uid = 1000u;
    EXPECT_EQ(fs::quota::QuotaInitVolume(101u, 100u, 100u, 60u, 60u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaSetLimit(101u, 1000u, 0u, 4u, 0u, 0u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaBridgeRegisterMount(fs::VfsBackend::RamVol, 0u, 101u, 4096u, true, "/tmp"),
              fs::quota::QuotaStatus::Ok);

    std::vector<u8> page(4096u, 0x33u);
    const i64 fd_i = OpenCanonicalPath(&g_proc, "/tmp/fc1_trunc", 0x40u | 0x2u, true, 0644);
    EXPECT_TRUE(fd_i >= 3);
    const u32 fd = static_cast<u32>(fd_i);
    EXPECT_EQ(WriteFd(fd, page.data(), 4096u), 4096);
    EXPECT_EQ(WriteFd(fd, page.data(), 4096u), 4096);

    fs::quota::QuotaEntry e{};
    EXPECT_EQ(fs::quota::QuotaQuery(101u, 1000u, &e), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 2ull);

    // Reopening with O_TRUNC must release the 2 blocks (no permanent quota leak).
    const i64 fd_trunc = OpenCanonicalPath(&g_proc, "/tmp/fc1_trunc", 0x200u | 0x1u, true, 0);
    EXPECT_TRUE(fd_trunc >= 3);
    EXPECT_EQ(fs::quota::QuotaQuery(101u, 1000u, &e), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 0ull);
    u64 sz = 99u;
    EXPECT_TRUE(fs::RamVolStat("/tmp/fc1_trunc", &sz, nullptr, nullptr));
    EXPECT_EQ(sz, 0ull);

    // Grow again and shrink through DoTruncate(path, 0): must release blocks and
    // enforce -EDQUOT on DoTruncate growth past hard limit.
    EXPECT_EQ(PwriteFd(fd, page.data(), 4096u, 0u), 4096);
    EXPECT_EQ(fs::quota::QuotaQuery(101u, 1000u, &e), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 1ull);
    EXPECT_EQ(DoTruncate(reinterpret_cast<u64>("/tmp/fc1_trunc"), 20480u), -122);
    EXPECT_EQ(DoTruncate(reinterpret_cast<u64>("/tmp/fc1_trunc"), 0u), 0);
    EXPECT_EQ(fs::quota::QuotaQuery(101u, 1000u, &e), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 0ull);
    EXPECT_EQ(DoTruncate(reinterpret_cast<u64>("/tmp"), 0u), kEISDIR);
    EXPECT_EQ(DoTruncate(reinterpret_cast<u64>("/tmp/no_such_fc1"), 0u), kENOENT);

    EXPECT_TRUE(fs::RamVolUnlink("/tmp/fc1_trunc"));
    ResetQuotaWorld();
}

void TestFc1ConcurrentDualFdFtruncateNoDoubleRefund()
{
    ResetFds();
    ResetQuotaWorld();

    g_test_uid = 1000u;
    EXPECT_EQ(fs::quota::QuotaInitVolume(101u, 100u, 100u, 60u, 60u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaSetLimit(101u, 1000u, 0u, 10u, 0u, 0u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaBridgeRegisterMount(fs::VfsBackend::RamVol, 0u, 101u, 4096u, true, "/tmp"),
              fs::quota::QuotaStatus::Ok);

    std::vector<u8> page(4096u, 0x22u);
    const i64 keep_fd_i = OpenCanonicalPath(&g_proc, "/tmp/fc1_keep", 0x40u | 0x2u, true, 0644);
    EXPECT_TRUE(keep_fd_i >= 3);
    const u32 keep_fd = static_cast<u32>(keep_fd_i);
    EXPECT_EQ(WriteFd(keep_fd, page.data(), 4096u), 4096);
    EXPECT_EQ(WriteFd(keep_fd, page.data(), 4096u), 4096);

    for (int iter = 0; iter < 40; ++iter)
    {
        const i64 fd_a_i = OpenCanonicalPath(&g_proc, "/tmp/fc1_victim", 0x40u | 0x2u, true, 0644);
        EXPECT_TRUE(fd_a_i >= 3);
        const u32 fd_a = static_cast<u32>(fd_a_i);
        EXPECT_EQ(WriteFd(fd_a, page.data(), 4096u), 4096);
        EXPECT_EQ(WriteFd(fd_a, page.data(), 4096u), 4096);

        // Pin a second independent fd slot to the same RamVol node.
        const u32 fd_b = 10u;
        g_fds[fd_b] = g_fds[fd_a];
        g_fds[fd_b].ofd = static_cast<u16>(fd_b + 1u);
        g_fd_status_flags[fd_b] = 2u;
        g_fd_offsets[fd_b] = 0u;

        fs::quota::QuotaEntry e{};
        EXPECT_EQ(fs::quota::QuotaQuery(101u, 1000u, &e), fs::quota::QuotaStatus::Ok);
        EXPECT_EQ(e.blocks_used, 4ull);

        i64 rc_a = -999;
        i64 rc_b = -999;
        std::thread ta([&] { rc_a = DoFtruncate(fd_a, 0u); });
        std::thread tb([&] { rc_b = DoFtruncate(fd_b, 0u); });
        ta.join();
        tb.join();

        EXPECT_EQ(rc_a, 0);
        EXPECT_EQ(rc_b, 0);
        EXPECT_EQ(fs::quota::QuotaQuery(101u, 1000u, &e), fs::quota::QuotaStatus::Ok);
        EXPECT_EQ(e.blocks_used, 2ull); // /tmp/fc1_keep untouched; zero double-refund.

        g_fds[fd_a] = core::Process::LinuxFd{};
        g_fds[fd_b] = core::Process::LinuxFd{};
        EXPECT_TRUE(fs::RamVolUnlink("/tmp/fc1_victim"));
    }

    EXPECT_TRUE(fs::RamVolUnlink("/tmp/fc1_keep"));
    ResetQuotaWorld();
}

void TestFc1ConcurrentAppendVsPwriteQuotaExact()
{
    ResetFds();
    ResetQuotaWorld();

    g_test_uid = 1000u;
    std::vector<u8> page(4096u, 0x55u);
    const u64 limits[2] = {3ull, 2ull};
    for (u64 hard_blocks : limits)
    {
        for (int iter = 0; iter < 25; ++iter)
        {
            ResetFds();
            ResetQuotaWorld();
            EXPECT_EQ(fs::quota::QuotaInitVolume(101u, 100u, 100u, 60u, 60u), fs::quota::QuotaStatus::Ok);
            EXPECT_EQ(fs::quota::QuotaSetLimit(101u, 1000u, 0u, hard_blocks, 0u, 0u), fs::quota::QuotaStatus::Ok);
            EXPECT_EQ(fs::quota::QuotaBridgeRegisterMount(fs::VfsBackend::RamVol, 0u, 101u, 4096u, true, "/tmp"),
                      fs::quota::QuotaStatus::Ok);

            const i64 fd_a_i = OpenCanonicalPath(&g_proc, "/tmp/fc1_race", 0x40u | 0x2u, true, 0644);
            EXPECT_TRUE(fd_a_i >= 3);
            const u32 fd_a = static_cast<u32>(fd_a_i);
            const u32 fd_b = 11u;
            g_fds[fd_b] = g_fds[fd_a];
            g_fds[fd_b].ofd = static_cast<u16>(fd_b + 1u);
            g_fd_status_flags[fd_a] = 2u | kOAppend;
            g_fd_status_flags[fd_b] = 2u;
            g_fd_offsets[fd_a] = 0u;
            g_fd_offsets[fd_b] = 0u;

            i64 append_rc[3] = {};
            i64 pwrite_rc[3] = {};
            std::thread ta(
                [&]
                {
                    for (int k = 0; k < 3; ++k)
                        append_rc[k] = WriteFd(fd_a, page.data(), 4096u);
                });
            std::thread tb(
                [&]
                {
                    for (int k = 0; k < 3; ++k)
                        pwrite_rc[k] = PwriteFd(fd_b, page.data(), 4096u, static_cast<u64>(k) * 4096u);
                });
            ta.join();
            tb.join();

            for (int k = 0; k < 3; ++k)
            {
                EXPECT_TRUE(append_rc[k] == 4096 || append_rc[k] == -122);
                EXPECT_TRUE(pwrite_rc[k] == 4096 || pwrite_rc[k] == -122);
            }

            u64 sz = 0;
            EXPECT_TRUE(fs::RamVolStat("/tmp/fc1_race", &sz, nullptr, nullptr));
            const u64 expected_blocks = fs::quota::QuotaBytesToBlocks(sz, 4096u);
            fs::quota::QuotaEntry e{};
            EXPECT_EQ(fs::quota::QuotaQuery(101u, 1000u, &e), fs::quota::QuotaStatus::Ok);
            EXPECT_TRUE(e.blocks_used <= hard_blocks);
            EXPECT_EQ(e.blocks_used, expected_blocks);
            EXPECT_TRUE(fs::RamVolUnlink("/tmp/fc1_race"));
        }
    }
    ResetQuotaWorld();
}

u64 ChargedBlocks(u32 uid)
{
    fs::quota::QuotaEntry e{};
    (void)fs::quota::QuotaQuery(101u, uid, &e);
    return e.blocks_used;
}

u64 VolumeBlocks()
{
    fs::quota::QuotaVolume v{};
    EXPECT_EQ(fs::quota::QuotaQueryVolume(101u, &v), fs::quota::QuotaStatus::Ok);
    return v.used_blocks;
}

void BindRamVolQuota(u64 hard_blocks)
{
    EXPECT_EQ(fs::quota::QuotaInitVolume(101u, 100u, 100u, 60u, 60u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaSetLimit(101u, 1000u, 0u, hard_blocks, 0u, 0u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaBridgeRegisterMount(fs::VfsBackend::RamVol, 0u, 101u, 4096u, true, "/tmp"),
              fs::quota::QuotaStatus::Ok);
}

u32 OpenWithBlocks(const char* path, u32 blocks)
{
    const i64 fd = OpenCanonicalPath(&g_proc, path, 0x40u | 0x2u, true, 0644);
    EXPECT_TRUE(fd >= 3);
    std::vector<u8> page(4096u, 0x44u);
    for (u32 i = 0; i < blocks; ++i)
        EXPECT_EQ(PwriteFd(static_cast<u32>(fd), page.data(), 4096u, i * 4096ull), 4096);
    return static_cast<u32>(fd);
}

// A file older than the quota was never charged. Shrinking it refunds what the
// uid has charged, no more: it must not stay stuck at the hard limit.
void TestShrinkFileOlderThanQuota()
{
    std::vector<u8> page(4096u, 0x66u);
    for (int mode = 0; mode < 3; ++mode) // ftruncate, truncate(path), O_TRUNC
    {
        ResetFds();
        ResetQuotaWorld();
        g_test_uid = 1000u;
        const u32 fd = OpenWithBlocks("/tmp/q_old", 12u);
        BindRamVolQuota(10u);
        for (u32 i = 12u; i < 22u; ++i)
            EXPECT_EQ(PwriteFd(fd, page.data(), 4096u, i * 4096ull), 4096);
        EXPECT_EQ(ChargedBlocks(1000u), 10ull);
        EXPECT_EQ(PwriteFd(fd, page.data(), 4096u, 22u * 4096ull), -122);

        if (mode == 0)
            EXPECT_EQ(DoFtruncate(fd, 0u), 0);
        else if (mode == 1)
            EXPECT_EQ(DoTruncate(reinterpret_cast<u64>("/tmp/q_old"), 0u), 0);
        else
            EXPECT_TRUE(OpenCanonicalPath(&g_proc, "/tmp/q_old", 0x200u | 0x1u, true, 0) >= 3);

        EXPECT_EQ(ChargedBlocks(1000u), 0ull);
        EXPECT_EQ(VolumeBlocks(), 0ull);
        EXPECT_EQ(PwriteFd(fd, page.data(), 4096u, 0u), 4096);
        EXPECT_EQ(ChargedBlocks(1000u), 1ull);
        EXPECT_TRUE(fs::RamVolUnlink("/tmp/q_old"));
    }

    // Partial shrinks: 3 old + 2 charged blocks, down to 4, then down to 1.
    ResetFds();
    ResetQuotaWorld();
    const u32 part = OpenWithBlocks("/tmp/q_part", 3u);
    BindRamVolQuota(10u);
    for (u32 i = 3u; i < 5u; ++i)
        EXPECT_EQ(PwriteFd(part, page.data(), 4096u, i * 4096ull), 4096);
    EXPECT_EQ(DoFtruncate(part, 4u * 4096u), 0);
    EXPECT_EQ(ChargedBlocks(1000u), 1ull);
    EXPECT_EQ(DoFtruncate(part, 4096u), 0);
    EXPECT_EQ(ChargedBlocks(1000u), 0ull);
    EXPECT_EQ(VolumeBlocks(), 0ull);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/q_part"));

    // Everything charged: exactly the shrunk blocks come back.
    const u32 plain = OpenWithBlocks("/tmp/q_plain", 4u);
    EXPECT_EQ(DoFtruncate(plain, 4096u), 0);
    EXPECT_EQ(ChargedBlocks(1000u), 1ull);
    EXPECT_EQ(VolumeBlocks(), 1ull);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/q_plain"));

    // Two uids on one file: the one who truncates gets back only its own charge.
    ResetFds();
    ResetQuotaWorld();
    BindRamVolQuota(10u);
    const u32 both = OpenWithBlocks("/tmp/q_both", 3u);
    g_test_uid = 1001u;
    EXPECT_EQ(PwriteFd(both, page.data(), 4096u, 3u * 4096ull), 4096);
    EXPECT_EQ(DoFtruncate(both, 0u), 0);
    EXPECT_EQ(ChargedBlocks(1001u), 0ull);
    EXPECT_EQ(ChargedBlocks(1000u), 3ull);
    EXPECT_EQ(VolumeBlocks(), 3ull);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/q_both"));

    // A uid with no entry has nothing to get back, and that is not an error.
    const u32 none = OpenWithBlocks("/tmp/q_none", 0u);
    g_test_uid = 1000u;
    EXPECT_EQ(PwriteFd(none, page.data(), 4096u, 0u), 4096);
    g_test_uid = 1002u;
    g_quota_warn_logs.store(0u);
    EXPECT_EQ(DoFtruncate(none, 0u), 0);
    EXPECT_EQ(g_quota_warn_logs.load(), 0u);
    EXPECT_EQ(ChargedBlocks(1000u), 4ull);
    EXPECT_EQ(VolumeBlocks(), 4ull);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/q_none"));
    g_test_uid = 1000u;
    ResetQuotaWorld();
}

// Two shrinks of uncharged data at once, without the VFS write lock around the
// commit: together they may refund no more than the uid has charged.
void TestParallelShrinksStopAtZero()
{
    ResetQuotaWorld();
    for (int iter = 0; iter < 200; ++iter)
    {
        ResetQuotaWorld();
        BindRamVolQuota(10u);
        EXPECT_EQ(fs::quota::QuotaCharge(101u, 1000u, 3u, 0u, 1u), fs::quota::QuotaStatus::Ok);
        EXPECT_EQ(fs::quota::QuotaCharge(101u, 1001u, 5u, 0u, 1u), fs::quota::QuotaStatus::Ok);
        fs::quota::QuotaStatus st[2] = {};
        auto shrink = [&st](int k)
        {
            fs::quota::QuotaReservation res{};
            st[k] = fs::quota::QuotaPreWrite(101u, 1000u, 8192u, 0u, 4096u, 1u, &res);
            if (st[k] == fs::quota::QuotaStatus::Ok)
                st[k] = fs::quota::QuotaCommitWrite(&res, 0u, 8192u, 4096u, 1u);
        };
        std::thread ta(shrink, 0);
        std::thread tb(shrink, 1);
        ta.join();
        tb.join();
        EXPECT_EQ(st[0], fs::quota::QuotaStatus::Ok);
        EXPECT_EQ(st[1], fs::quota::QuotaStatus::Ok);
        EXPECT_EQ(ChargedBlocks(1000u), 0ull);
        EXPECT_EQ(VolumeBlocks(), 5ull);
    }
    ResetQuotaWorld();
}

void TestFc1CommitErrorLoggedAndReturned()
{
    ResetFds();
    ResetQuotaWorld();

    g_test_uid = 1000u;
    EXPECT_EQ(fs::quota::QuotaInitVolume(101u, 100u, 100u, 60u, 60u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaSetLimit(101u, 1000u, 0u, 10u, 0u, 0u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaBridgeRegisterMount(fs::VfsBackend::RamVol, 0u, 101u, 4096u, true, "/tmp"),
              fs::quota::QuotaStatus::Ok);

    fs::VfsQuotaWriteState st{};
    EXPECT_TRUE(fs::VfsQuotaLockForWrite(fs::VfsBackend::RamVol, 0u, &st));
    EXPECT_TRUE(st.lock_held);
    EXPECT_EQ(fs::VfsQuotaReserveLocked(&g_proc, 0u, 4096u, &st), 0);
    EXPECT_TRUE(st.active);
    g_quota_warn_logs.store(0u);
    // 100 blocks written against a reservation of one: the late charge passes the limit.
    const i64 rc = fs::VfsQuotaFinishWrite(&st, true, 4096ull * 100ull, 0u);
    EXPECT_TRUE(rc < 0);
    EXPECT_FALSE(st.lock_held);
    EXPECT_FALSE(st.active);
    EXPECT_TRUE(g_quota_warn_logs.load() >= 1u);

    ResetQuotaWorld();
}

// A kernel task has no Process: the VFS write guard neither charges nor
// refuses it, even with uid 0 at its limit.
void TestKernelCallerNotCharged()
{
    ResetQuotaWorld();
    EXPECT_EQ(fs::quota::QuotaInitVolume(101u, 100u, 100u, 60u, 60u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaSetLimit(101u, 0u, 0u, 1u, 0u, 0u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaBridgeRegisterMount(fs::VfsBackend::RamVol, 0u, 101u, 4096u, true, "/tmp"),
              fs::quota::QuotaStatus::Ok);
    fs::VfsQuotaWriteState st{};
    EXPECT_TRUE(fs::VfsQuotaLockForWrite(fs::VfsBackend::RamVol, 0u, &st));
    EXPECT_EQ(fs::VfsQuotaReserveLocked(nullptr, 0u, 8192u, &st), 0);
    EXPECT_FALSE(st.active);
    (void)fs::VfsQuotaFinishWrite(&st, true, 8192u, 0u);
    fs::quota::QuotaEntry e{};
    EXPECT_EQ(fs::quota::QuotaQuery(101u, 0u, &e), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 0u);
    ResetQuotaWorld();
}

void TestFc1Fat32RetiredPinnedSlotFailsClosed()
{
    ResetFds();
    ResetQuotaWorld();

    g_test_uid = 1000u;
    EXPECT_EQ(fs::quota::QuotaInitVolume(103u, 100u, 100u, 60u, 60u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaSetLimit(103u, 1000u, 0u, 4u, 0u, 0u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaBridgeRegisterMount(fs::VfsBackend::Fat32, 0u, 103u, 4096u, true, "/disk/0"),
              fs::quota::QuotaStatus::Ok);

    g_fat_file = "REPLACED";
    g_fds[6] = core::Process::LinuxFd{};
    g_fds[6].state = 2;
    g_fds[6].vfs_backing = core::Process::kLinuxFdBackingFat32;
    g_fds[6].vfs_volume = 0u;
    g_fds[6].vfs_object = 77u;
    g_fds[6].vfs_generation = 1u;
    g_fds[6].size = 8u;
    CopyStr(g_fds[6].path, sizeof(g_fds[6].path), "/F.TXT");
    g_fd_status_flags[6] = 2u;

    g_fat_retire_slot = true;
    g_fat_lookup_calls.store(0);
    g_fat_trunc_path_calls.store(0);
    g_fat_trunc_slot_calls.store(0);
    g_fat_trunc_checked_calls.store(0);

    EXPECT_EQ(DoFallocate(6, 0, 0, 8192u), kENOENT);
    EXPECT_EQ(g_fat_lookup_calls.load(), 0u);
    EXPECT_EQ(g_fat_trunc_path_calls.load(), 0u);
    EXPECT_EQ(g_fat_trunc_slot_calls.load(), 0u);
    EXPECT_EQ(g_fat_file, std::string("REPLACED"));

    EXPECT_EQ(DoFtruncate(6, 0u), kENOENT);
    EXPECT_EQ(g_fat_lookup_calls.load(), 0u);
    EXPECT_EQ(g_fat_trunc_checked_calls.load(), 0u);
    EXPECT_EQ(g_fat_file, std::string("REPLACED"));

    EXPECT_EQ(DoFtruncate(6, 8192u), kENOENT);
    EXPECT_EQ(g_fat_lookup_calls.load(), 0u);
    EXPECT_EQ(g_fat_file, std::string("REPLACED"));

    // Unpinned fd (vfs_object == 0) is allowed to resolve by path.
    g_fds[6].vfs_object = 0u;
    EXPECT_EQ(DoFallocate(6, 0, 0, 4096u), 0);
    EXPECT_TRUE(g_fat_lookup_calls.load() >= 1u);
    EXPECT_EQ(g_fat_trunc_path_calls.load(), 1u);

    ResetQuotaWorld();
}

void TestFc1SingleLockStatCreateAndDuetNodeSizeFailClosed()
{
    ResetFds();
    ResetQuotaWorld();

    // IMPORTANT #1: RamVolCreate and RamVolStatWithNode return matching node id.
    u64 created_id = 0;
    EXPECT_TRUE(fs::RamVolCreate("/tmp/fc1_single", &created_id));
    EXPECT_NE(created_id, 0ull);
    u64 sz = 123u;
    bool is_dir = true;
    bool sealed = true;
    u64 stat_id = 0;
    EXPECT_TRUE(fs::RamVolStatWithNode("/tmp/fc1_single", &sz, &is_dir, &sealed, &stat_id));
    EXPECT_EQ(stat_id, created_id);
    EXPECT_EQ(sz, 0ull);
    EXPECT_FALSE(is_dir);
    u64 dir_id = 999u;
    EXPECT_TRUE(fs::RamVolStatWithNode("/tmp", &sz, &is_dir, &sealed, &dir_id));
    EXPECT_TRUE(is_dir);
    EXPECT_EQ(dir_id, 0ull);
    u64 miss_id = 999u;
    EXPECT_FALSE(fs::RamVolStatWithNode("/tmp/fc1_missing", &sz, &is_dir, &sealed, &miss_id));
    EXPECT_EQ(miss_id, 0ull);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/fc1_single"));

    // IMPORTANT #2: DuetFS duetfs_node_size failure fails closed with -EIO under enforced quota.
    g_test_uid = 1000u;
    EXPECT_EQ(fs::quota::QuotaInitVolume(102u, 100u, 100u, 60u, 60u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaSetLimit(102u, 1000u, 0u, 4u, 0u, 0u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaBridgeRegisterMount(fs::VfsBackend::DuetFs, 1u, 102u, 4096u, true, "/duet"),
              fs::quota::QuotaStatus::Ok);

    g_duet_file.assign(4096u, 'A');
    g_fds[5] = core::Process::LinuxFd{};
    g_fds[5].state = 2;
    g_fds[5].vfs_backing = core::Process::kLinuxFdBackingDuetFs;
    g_fds[5].vfs_volume = 1u;
    g_fds[5].vfs_block_gen = 1u;
    g_fds[5].first_cluster = 9u;
    g_fds[5].vfs_generation = 1u;
    g_fds[5].size = 4096u;
    g_fd_status_flags[5] = 2u;

    g_duet_fail_node_size = true;
    EXPECT_EQ(WriteFd(5, "X", 1), kEIO);
    EXPECT_EQ(DoFtruncate(5, 0u), kEIO);
    EXPECT_EQ(g_duet_file.size(), 4096u);

    g_duet_fail_node_size = false;
    EXPECT_EQ(DoFtruncate(5, 0u), 0);
    EXPECT_EQ(g_duet_file.size(), 0u);

    ResetQuotaWorld();
}

void TestFc2Fat32EmptyFileQuota()
{
    ResetFds();
    ResetQuotaWorld();

    g_test_uid = 1000u;
    EXPECT_EQ(fs::quota::QuotaInitVolume(103u, 100u, 100u, 60u, 60u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaSetLimit(103u, 1000u, 0u, 1u, 0u, 0u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(fs::quota::QuotaBridgeRegisterMount(fs::VfsBackend::Fat32, 0u, 103u, 4096u, true, "/disk/0"),
              fs::quota::QuotaStatus::Ok);

    g_fat_file.clear();
    g_fat_lookup_calls.store(0);
    g_fds[6] = core::Process::LinuxFd{};
    g_fds[6].state = 2;
    g_fds[6].vfs_backing = core::Process::kLinuxFdBackingFat32;
    g_fds[6].vfs_volume = 0u;
    g_fds[6].vfs_object = 0x40u; // the slot open(O_CREAT) made
    g_fds[6].vfs_generation = 1u;
    g_fds[6].size = 0u;
    CopyStr(g_fds[6].path, sizeof(g_fds[6].path), "/NEW.TXT");
    g_fd_status_flags[6] = 2u;

    // Over-quota first write (1 block already used on a 1-block hard limit) must
    // reject with -EDQUOT and leave the file empty.
    EXPECT_EQ(fs::quota::QuotaCharge(103u, 1000u, 1u, 0u, g_now_tick), fs::quota::QuotaStatus::Ok);
    std::vector<u8> page(4096u, 0x66u);
    EXPECT_EQ(WriteFd(6, page.data(), page.size()), -122);
    EXPECT_TRUE(g_fat_file.empty());
    fs::quota::QuotaEntry e{};
    EXPECT_EQ(fs::quota::QuotaQuery(103u, 1000u, &e), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 1ull);

    // Release the occupied block: within-quota first write must fill the file
    // and charge exact blocks (1 block).
    EXPECT_EQ(fs::quota::QuotaRelease(103u, 1000u, 1u, 0u), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(WriteFd(6, page.data(), page.size()), 4096);
    EXPECT_EQ(g_fat_file.size(), 4096u);
    EXPECT_EQ(fs::quota::QuotaQuery(103u, 1000u, &e), fs::quota::QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 1ull);

    ResetQuotaWorld();
}

// ---------------------------------------------------------------------------
// TSan stress: concurrent RamVol create/node-I/O/rename/shrink/unlink
// ---------------------------------------------------------------------------
void TestConcurrentRamVolNodeAndQuotaStress()
{
    const u64 base_used = RamUsed();
    constexpr int kThreads = 4;
    constexpr int kIters = 120;
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [t]
            {
                const std::string a = "/tmp/tsan_a_" + std::to_string(t);
                const std::string b = "/tmp/tsan_b_" + std::to_string(t);
                for (int i = 0; i < kIters; ++i)
                {
                    u64 id = 0;
                    if (fs::RamVolCreateExclusive(a.c_str(), &id) != fs::RamVolCreateStatus::Created)
                        continue;
                    EXPECT_EQ(fs::RamVolWriteFileNode(id, 0, "ABCDEF", 6, false, nullptr), 6);
                    EXPECT_TRUE(fs::RamVolRename(a.c_str(), b.c_str()));
                    u64 end = 0;
                    EXPECT_EQ(fs::RamVolWriteFileNode(id, 0, "!", 1, true, &end), 1);
                    EXPECT_EQ(end, 7ull);
                    EXPECT_TRUE(fs::RamVolTruncateNode(id, 2));
                    EXPECT_TRUE(fs::RamVolTruncateNode(id, 7));
                    char buf[7] = {};
                    EXPECT_EQ(fs::RamVolReadNode(nullptr, id, 0, buf, 7), 7);
                    EXPECT_EQ(buf[0], 'A');
                    EXPECT_EQ(buf[1], 'B');
                    EXPECT_EQ(buf[6], '\0');
                    EXPECT_TRUE(fs::RamVolUnlink(b.c_str()));
                }
            });
    }
    for (std::thread& th : threads)
        th.join();
    EXPECT_EQ(RamUsed(), base_used);
}

// Out of descriptors, open(2) neither creates nor empties a /tmp file.
void TestNoDescriptorLeavesTmp()
{
    using namespace subsystems::linux::internal;
    constexpr u64 kLock = 0x40u | 0x80u | 0x1u; // O_CREAT | O_EXCL | O_WRONLY
    constexpr i64 kNoFile = -24;
    ResetFds();
    EXPECT_EQ(fs::RamVolWrite("/tmp/nofd_keep", 0, "keep", 4), 4);
    for (u32 fd = 3; fd < 16; ++fd)
        g_fds[fd].state = 1;
    u64 size = 0;
    EXPECT_EQ(OpenCanonicalPath(&g_proc, "/tmp/nofd.lock", kLock, true, 0644), kNoFile);
    EXPECT_FALSE(fs::RamVolStat("/tmp/nofd.lock", &size, nullptr, nullptr));
    EXPECT_EQ(OpenCanonicalPath(&g_proc, "/tmp/nofd_keep", 0x200u | 0x1u, true, 0), kNoFile);
    EXPECT_TRUE(fs::RamVolStat("/tmp/nofd_keep", &size, nullptr, nullptr));
    EXPECT_EQ(size, 4ull);
    g_fds[15] = core::Process::LinuxFd{};
    EXPECT_EQ(OpenCanonicalPath(&g_proc, "/tmp/nofd.lock", kLock, true, 0644), 15);
    ResetFds();
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/nofd.lock"));
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/nofd_keep"));
}

void TestDualS22ExfatReadPathPinned()
{
    using namespace subsystems::linux::internal;
    fs::exfat::g_exfat_pinned_calls = 0;
    fs::exfat::g_exfat_unpinned_calls = 0;
    fs::exfat::g_exfat_pinned_index = 0;
    fs::exfat::g_exfat_pinned_epoch = 0;
    fs::exfat::g_exfat_pinned_path[0] = '\0';
    fs::exfat::g_exfat_pinned_offset = 0;
    fs::exfat::g_exfat_pinned_len = 0;
    fs::exfat::g_exfat_pinned_rc = 3;

    core::Process::LinuxFd snap{};
    snap.state = 2;
    snap.vfs_backing = core::Process::kLinuxFdBackingExfat;
    snap.vfs_volume = 2;
    snap.vfs_generation = 0x123456789ull;
    std::strcpy(snap.path, "/SUB/FILE.TXT");

    u8 buf[8] = {};
    const i64 ok_rc = LinuxReadRegularVfsBytes(nullptr, snap, 7, buf, 3);
    EXPECT_EQ(ok_rc, 3);
    EXPECT_EQ(fs::exfat::g_exfat_pinned_calls, 1u);
    EXPECT_EQ(fs::exfat::g_exfat_unpinned_calls, 0u);
    EXPECT_EQ(fs::exfat::g_exfat_pinned_index, 2u);
    EXPECT_EQ(fs::exfat::g_exfat_pinned_epoch, 0x123456789ull);
    EXPECT_STREQ(fs::exfat::g_exfat_pinned_path, "/SUB/FILE.TXT");
    EXPECT_EQ(fs::exfat::g_exfat_pinned_offset, 7ull);
    EXPECT_EQ(fs::exfat::g_exfat_pinned_len, 3ull);
    EXPECT_EQ(buf[0], 'X');

    fs::exfat::g_exfat_pinned_rc = -1;
    EXPECT_EQ(LinuxReadRegularVfsBytes(nullptr, snap, 0, buf, 3), kEIO);
    EXPECT_EQ(fs::exfat::g_exfat_pinned_calls, 2u);
    EXPECT_EQ(fs::exfat::g_exfat_unpinned_calls, 0u);
}

// truncate(2) on FAT32 while another task is inside a system-file write (the
// quota file's own flush, say): that write's exemption is not the caller's.
void TestTruncateDuringSystemWrite()
{
    namespace q = fs::quota;
    ResetQuotaWorld();
    g_test_uid = 1000u;
    EXPECT_EQ(q::QuotaPolicyEnable("/disk/0"), q::QuotaPolicyStatus::Ok);
    q::QuotaPolicyOnMount("/disk/0", fs::FsType::Fat32, 0u, 1u);
    EXPECT_EQ(q::QuotaPolicySetLimit("/disk/0", 1000u, 0u, 8192u, 0u, 0u), q::QuotaPolicyStatus::Ok);
    const auto used = []() -> u64
    {
        q::QuotaPolicyMount m{};
        EXPECT_TRUE(q::QuotaPolicyGet(0u, &m));
        return m.users[0].blocks_used;
    };
    g_system_write_active = true;
    const u64 path = reinterpret_cast<u64>("/disk/0/qs");
    EXPECT_EQ(DoTruncate(path, 8192u), 0);
    EXPECT_EQ(used(), 2u);
    EXPECT_EQ(DoTruncate(path, 8193u), -122);
    EXPECT_EQ(g_fat_file.size(), std::size_t{8192});
    EXPECT_EQ(DoTruncate(path, 0u), 0);
    EXPECT_EQ(used(), 0u);
    g_system_write_active = false;
    q::QuotaPolicyResetAll();
    q::g_quota_hooks = nullptr;
    ResetQuotaWorld();
}

// LG-13: the backend mutators report creates and deletes to the quota hooks.
struct QuotaTally
{
    long long files = 0;
    long long freed_bytes = 0;
    bool refuse = false;
};
QuotaTally g_tally;

bool TallyActive(const duetos::fs::quota::QuotaHookTarget&)
{
    return true;
}
bool TallyCharge(const duetos::fs::quota::QuotaHookTarget&, duetos::u32 inodes, duetos::u64, duetos::u64, duetos::u32*)
{
    if (g_tally.refuse)
        return false;
    g_tally.files += inodes;
    return true;
}
void TallyRelease(const duetos::fs::quota::QuotaHookTarget&, duetos::u32, duetos::u32 inodes, duetos::u64 old_bytes,
                  duetos::u64 new_bytes)
{
    g_tally.files -= inodes;
    g_tally.freed_bytes += static_cast<long long>(old_bytes - new_bytes);
}
constexpr duetos::fs::quota::QuotaHookTable kTallyTable = {&TallyActive, &TallyCharge, &TallyRelease};

void TestRamVolQuotaHooks()
{
    g_tally = QuotaTally{};
    fs::quota::g_quota_hooks = &kTallyTable;
    const char data[100] = {};

    EXPECT_TRUE(fs::RamVolMkdir("/tmp/qh"));
    EXPECT_EQ(fs::RamVolWrite("/tmp/qh/a", 0, data, 100u), 100);
    EXPECT_EQ(fs::RamVolWrite("/tmp/qh/b", 0, data, 40u), 40);
    EXPECT_EQ(g_tally.files, 3);
    // A rename over a file frees the replaced one.
    EXPECT_TRUE(fs::RamVolRename("/tmp/qh/b", "/tmp/qh/a"));
    EXPECT_EQ(g_tally.files, 2);
    EXPECT_EQ(g_tally.freed_bytes, 100);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/qh/a"));
    EXPECT_TRUE(fs::RamVolRmdir("/tmp/qh"));
    EXPECT_EQ(g_tally.files, 0);
    EXPECT_EQ(g_tally.freed_bytes, 140);
    // A symlink is charged a file and no blocks, so removing one frees none.
    EXPECT_TRUE(fs::RamVolSymlink("/tmp/qh-link", "/tmp/a-rather-long-target-name"));
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/qh-link"));
    EXPECT_EQ(g_tally.files, 0);
    EXPECT_EQ(g_tally.freed_bytes, 140);
    g_tally.refuse = true;
    EXPECT_FALSE(fs::RamVolMkdir("/tmp/qh2"));
    EXPECT_FALSE(fs::RamVolCreate("/tmp/c", nullptr));
    EXPECT_FALSE(fs::RamVolStat("/tmp/c", nullptr, nullptr, nullptr));

    // truncate(2) by path on FAT32 is refused over quota before it touches the
    // volume, and refunds what a shrink frees.
    ResetQuotaWorld();
    g_fat_file.assign(10u, 'x');
    EXPECT_EQ(DoTruncate(reinterpret_cast<u64>("/disk/0/qh"), 8192u), -122);
    EXPECT_EQ(g_fat_trunc_checked_calls.load(), 0u);
    g_tally = QuotaTally{};
    EXPECT_EQ(DoTruncate(reinterpret_cast<u64>("/disk/0/qh"), 0u), 0);
    EXPECT_EQ(g_tally.freed_bytes, 10);

    // open(O_TRUNC) on FAT32 frees the file's blocks.
    g_fat_file.assign(10u, 'x');
    g_tally = QuotaTally{};
    bool retry = false;
    EXPECT_TRUE(OpenOnFat32VolumeOnce(&g_proc, 0u, 0u, "qh", "/disk/0/qh", kO_WRONLY | kO_TRUNC, &retry) >= 0);
    EXPECT_FALSE(retry);
    EXPECT_EQ(g_tally.freed_bytes, 10);

    // open(O_CREAT) says EDQUOT when the driver refuses the new file.
    g_fat_absent = true;
    EXPECT_EQ(OpenOnFat32VolumeOnce(&g_proc, 0u, 0u, "qn", "/disk/0/qn", kO_WRONLY | kO_CREAT, &retry), -122);
    EXPECT_FALSE(retry);
    g_fat_absent = false;

    fs::quota::g_quota_hooks = nullptr;
}

} // namespace

int main()
{
    fs::RamVolInit(0);
    TestS12NodeQuotaAndCaps();
    TestS17ShrinkZeroesPartialTail();
    TestB10NodePinnedRamVolFds();
    TestB49QuotaEnforcement();
    TestFc1OpenTruncAndDoTruncateQuotaRelease();
    TestFc1ConcurrentDualFdFtruncateNoDoubleRefund();
    TestFc1ConcurrentAppendVsPwriteQuotaExact();
    TestFc1CommitErrorLoggedAndReturned();
    TestShrinkFileOlderThanQuota();
    TestParallelShrinksStopAtZero();
    TestFc1Fat32RetiredPinnedSlotFailsClosed();
    TestFc1SingleLockStatCreateAndDuetNodeSizeFailClosed();
    TestFc2Fat32EmptyFileQuota();
    TestConcurrentRamVolNodeAndQuotaStress();
    TestNoDescriptorLeavesTmp();
    TestDualS22ExfatReadPathPinned();
    TestRamVolQuotaHooks();
    TestTruncateDuringSystemWrite();
    TestKernelCallerNotCharged();
    return duetos_host_test::finish_main("ramvol_vfs_quota_lg");
}
