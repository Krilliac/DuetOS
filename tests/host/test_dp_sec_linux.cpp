// Deep Pass FIX-dp-sec-core-diag host regressions (Linux subsystem):
//   - gm:s40:03: DoCachestat writes exact 40 bytes (struct cachestat), validates
//                fd, flags == 0, and CopyFromUser(user_range).
//   - gm:s40:04: DoKeyctl(KEYCTL_READ) rejects "logon" keys with -EACCES.
//   - gm:s40:01: DoFanotifyMark requires kCapFsRead, canonicalizes (dirfd, path)
//                via VfsMapPathForProcess, and isolates events/PIDs by volume & jail.
//   - gm:s40:05: FileCtxWrite uses DuetFsWriteInPlaceTracked under g_tracked_unlink_lock.
//   - gm:s41:00: DoFallocate whitelists RamVol/Fat32/DuetFs, queries live size
//                (never shrinks), checks Fat32VolumeIsReadOnly & PersistenceCheck,
//                and grows a just-created empty file.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/fs_watch.h"
#include "fs/page_cache_identity.h"
#include "fs/quota_bridge.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "ipc/kfile.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/page_cache.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/canary.h"
#include "subsystems/linux/fanotify.h"
#include "subsystems/linux/inotify.h"
#include "subsystems/linux/linux_file_mmap.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"
#include "util/nospec.h"
#include "util/result.h"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace duetos;

namespace
{

core::Process g_proc{};
core::Process* g_cur_proc = &g_proc;
u64 g_proc_caps = ~0ULL;
bool g_jailed = false;

core::Process::LinuxFd g_fds[16] = {};
u32 g_fd_status_flags[16] = {};
u32 g_next_kfile_idx = 0;
ipc::KFile g_kfiles[16] = {};

// Captured published fs_watch sink for end-to-end InotifyPublish -> FanotifyPublishFromInotify.
fs::FsWatchVolumeSinkFn g_vol_sink = nullptr;

// Tracking counters for FileCtxWrite / DoFallocate / PersistenceCheck.
bool g_persistence_deny = false;
bool g_fat_ro = false;
bool g_fat_exists = true;
u32 g_fat_live_size = 0;
u32 g_fat_trunc_slot_calls = 0;
u32 g_fat_trunc_path_calls = 0;
u64 g_fat_last_trunc_size = 0;
fs::fat32::Volume g_fat_vol{};

u32 g_duet_live_size = 0;
u64 g_duet_gen = 1;
u32 g_duet_raw_write_in_place_calls = 0;
u32 g_duet_tracked_write_in_place_calls = 0;
u32 g_duet_grow_tracked_calls = 0;
u32 g_duet_raw_trunc_calls = 0;

bool g_fail_user_copy_from = false;
const void* g_bad_user_ptr = nullptr;

void ResetAll()
{
    g_proc = core::Process{};
    g_proc.pid = 500;
    g_cur_proc = &g_proc;
    g_proc_caps = ~0ULL;
    g_jailed = false;
    for (int i = 0; i < 16; ++i)
    {
        g_fds[i] = core::Process::LinuxFd{};
        g_fd_status_flags[i] = 2u; // O_RDWR
    }
    g_next_kfile_idx = 0;
    g_persistence_deny = false;
    g_fat_ro = false;
    g_fat_exists = true;
    g_fat_live_size = 0;
    g_fat_trunc_slot_calls = 0;
    g_fat_trunc_path_calls = 0;
    g_fat_last_trunc_size = 0;
    g_duet_live_size = 0;
    g_duet_gen = 1;
    g_duet_raw_write_in_place_calls = 0;
    g_duet_tracked_write_in_place_calls = 0;
    g_duet_grow_tracked_calls = 0;
    g_duet_raw_trunc_calls = 0;
    g_fail_user_copy_from = false;
    g_bad_user_ptr = nullptr;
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

} // namespace

// Every byte the code under test sends to COM1 or hands to the kernel log.
std::string g_log_sink;

namespace duetos::arch
{
void SerialWrite(const char* text)
{
    g_log_sink += text;
}
void SerialWriteHex(u64)
{
    g_log_sink += "<hex>";
}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char* message, const char*, u32)
{
    g_log_sink += message;
}
void LogWithValue(LogLevel, const char*, const char* message, u64, const char*, u32)
{
    g_log_sink += message;
}
void LogWithString(LogLevel, const char*, const char* message, const char* label, const char* text, const char*, u32)
{
    g_log_sink += message;
    g_log_sink += label;
    g_log_sink += text;
}
Process* CurrentProcess()
{
    return g_cur_proc;
}
bool ProcessHasCap(const Process*, Cap c)
{
    return (g_proc_caps & (1ULL << static_cast<u32>(c))) != 0;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}

u32 g_prepared_status_flags = 0;

bool LinuxFdAcquire(Process*, u32 fd, u8 expected_state, LinuxFdAcquired* out)
{
    if (fd >= 16 || g_fds[fd].state == 0)
        return false;
    if (expected_state != 0 && g_fds[fd].state != expected_state)
        return false;
    *out = LinuxFdAcquired{};
    out->snapshot = g_fds[fd];
    out->snapshot.ofd = static_cast<u16>(fd + 1);
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired*) {}
bool LinuxFdPrepare(LinuxFdPrepared* out, const Process::LinuxFd& payload, ipc::KObject*, u32 status_flags)
{
    *out = LinuxFdPrepared{};
    out->snapshot = payload;
    g_prepared_status_flags = status_flags;
    return true;
}
void LinuxFdPreparedRelease(LinuxFdPrepared*) {}
i32 LinuxFdBindLowest(Process*, u32 min_fd, LinuxFdPrepared* prepared, bool, LinuxFdAcquired*)
{
    for (u32 fd = min_fd; fd < 16; ++fd)
    {
        if (g_fds[fd].state == 0)
        {
            g_fds[fd] = prepared->snapshot;
            g_fd_status_flags[fd] = g_prepared_status_flags;
            return static_cast<i32>(fd);
        }
    }
    return -1;
}
bool LinuxFdIoGuardEnter(LinuxFdAcquired* acq, LinuxFdIoGuard* guard)
{
    *guard = LinuxFdIoGuard{};
    guard->ofd = acq->snapshot.ofd;
    guard->held = true;
    return true;
}
void LinuxFdIoGuardExit(LinuxFdIoGuard* guard)
{
    guard->held = false;
}
bool LinuxFdRefreshAcquired(Process*, u32 fd, const LinuxFdAcquired*, const LinuxFdIoGuard*, Process::LinuxFd* out)
{
    if (fd >= 16 || g_fds[fd].state == 0)
        return false;
    *out = g_fds[fd];
    return true;
}
bool LinuxFdIoGuardGetStatusFlags(const LinuxFdIoGuard* guard, u32* out)
{
    if (guard == nullptr || guard->ofd == 0 || guard->ofd > 16)
        return false;
    *out = g_fd_status_flags[guard->ofd - 1];
    return true;
}
bool LinuxFdCommitRegularMetadataAcquired(Process*, u32 fd, const LinuxFdAcquired*, const LinuxFdIoGuard*,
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
} // namespace duetos::core

namespace duetos::ipc
{
core::Result<KFile*> KFileCreate(KFileKind kind, u32 pool_index, KFilePoolRelease, void*, u32)
{
    if (g_next_kfile_idx >= 16)
        return core::Err{core::ErrorCode::OutOfMemory};
    KFile* f = &g_kfiles[g_next_kfile_idx++];
    *f = KFile{};
    f->kind = kind;
    f->pool_index = pool_index;
    return f;
}
void KObjectRelease(KObject*) {}
} // namespace duetos::ipc

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* p)
{
    std::free(p);
}
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    if (dst == nullptr || src == nullptr || g_fail_user_copy_from || src == g_bad_user_ptr)
        return false;
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    if (dst == nullptr || src == nullptr || dst == g_bad_user_ptr)
        return false;
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
UserStringCopyResult CopyUserCString(char* dst, u64 cap, const void* src)
{
    if (dst == nullptr || cap == 0 || src == nullptr || src == g_bad_user_ptr)
        return {UserStringCopyStatus::BadArgument, 0};
    const char* s = static_cast<const char*>(src);
    u64 i = 0;
    for (; i + 1 < cap && s[i] != '\0'; ++i)
        dst[i] = s[i];
    if (s[i] != '\0')
        return {UserStringCopyStatus::NoTerminator, 0};
    dst[i] = '\0';
    return {UserStringCopyStatus::Ok, i};
}
void PageCacheNoteFileTruncate(const PageCacheFileIdentity&, u64) {}
} // namespace duetos::mm

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::sched
{
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
WaitQueueBlockResult WaitQueueBlockTimeoutCancellable(WaitQueue*, u64)
{
    return WaitQueueBlockResult::Woken;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedCancellable(WaitQueue*, const u64*, u64)
{
    return WaitQueueBlockResult::Woken;
}
} // namespace duetos::sched

namespace duetos::security
{
void CanaryTrip(const char*, const char*) {}
bool PersistenceCheck(const char*, const char*)
{
    return g_persistence_deny;
}
} // namespace duetos::security

namespace duetos::fs
{
bool FsWatchRegisterVolumeSink(FsWatchVolumeSinkFn fn)
{
    g_vol_sink = fn;
    return true;
}
bool VfsMapPathForProcess(const core::Process*, const char* canon, u64, VfsBackendTarget* out)
{
    if (canon == nullptr || out == nullptr)
        return false;
    *out = VfsBackendTarget{};
    if (g_jailed)
    {
        // Jailed process sees /secret mapped to backend /jail/secret on RamVol(0).
        out->backend = VfsBackend::RamVol;
        out->handle = 0;
        std::string mapped = std::string("/jail") + canon;
        CopyStr(out->backend_path, sizeof(out->backend_path), mapped.c_str());
        return true;
    }
    if (std::strncmp(canon, "/disk/0/", 8) == 0 || std::strcmp(canon, "/disk/0") == 0)
    {
        out->backend = VfsBackend::Fat32;
        out->handle = 0;
        const char* rel = (canon[7] == '\0') ? "/" : (canon + 7);
        CopyStr(out->backend_path, sizeof(out->backend_path), rel);
        return true;
    }
    out->backend = VfsBackend::RamVol;
    out->handle = 0;
    CopyStr(out->backend_path, sizeof(out->backend_path), canon);
    return true;
}
VfsNode VfsResolveForProcess(const core::Process*, const char* canon, u64)
{
    VfsNode n{};
    if (canon != nullptr && canon[0] == '/')
        n.backend = VfsBackend::RamVol;
    return n;
}
bool VfsNodeIsValid(const VfsNode& n)
{
    return n.backend != VfsBackend::Invalid;
}

bool VfsQuotaLockForWrite(VfsBackend, u32, VfsQuotaWriteState*)
{
    return false; // deliberately no quota registered: tests FAT32 live-size path!
}
i64 VfsQuotaReserveLocked(const core::Process*, u64, u64, VfsQuotaWriteState*)
{
    return 0;
}
i64 VfsQuotaFinishWrite(VfsQuotaWriteState*, bool, u64, u64)
{
    return 0;
}
void PageCacheNoteBackingTruncate(const mm::PageCacheFileIdentity&, const char*, u64) {}

bool RamVolStatNode(u64, u64*, bool*, bool*, u32*)
{
    return false;
}
bool RamVolTruncateNode(u64, u64, i64*, u64*)
{
    return false;
}
i64 RamVolWriteNode(const char*, u64, u64, const void*, u64)
{
    return -1;
}

namespace fat32
{
const Volume* Fat32Volume(u32 idx)
{
    return idx == 0 ? &g_fat_vol : nullptr;
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return g_fat_ro;
}
bool Fat32EntryAtSlot(const Volume*, u64 slot_pos, u64, DirEntry* out)
{
    if (!g_fat_exists || slot_pos == 0)
        return false;
    *out = DirEntry{};
    out->size_bytes = g_fat_live_size;
    out->slot_pos = slot_pos;
    out->slot_gen = 1;
    return true;
}
bool Fat32LookupPath(const Volume*, const char*, DirEntry* out)
{
    if (!g_fat_exists)
        return false;
    *out = DirEntry{};
    out->size_bytes = g_fat_live_size;
    out->slot_pos = 55;
    out->slot_gen = 1;
    return true;
}
i64 Fat32TruncateAtSlot(const Volume*, u64, u64, u64 new_size)
{
    ++g_fat_trunc_slot_calls;
    if (g_fat_ro)
        return -1;
    g_fat_live_size = static_cast<u32>(new_size);
    g_fat_last_trunc_size = new_size;
    return 0;
}
i64 Fat32TruncateAtPath(const Volume*, const char*, u64 new_size)
{
    ++g_fat_trunc_path_calls;
    if (g_fat_ro)
        return -1;
    g_fat_live_size = static_cast<u32>(new_size);
    g_fat_last_trunc_size = new_size;
    return 0;
}
i64 Fat32WriteAtSlot(const Volume*, u64, u64, u64, const void*, u64, Fat32SlotWriteMode, u64*, DirEntry*)
{
    return -1;
}
i64 Fat32WriteInPlace(const Volume*, const DirEntry*, u64, const void*, u64)
{
    return -1;
}
} // namespace fat32

namespace duetfs
{
static i32 FakeRead(void*, u32, u8*)
{
    return 0;
}
static i32 FakeWrite(void*, u32, const u8*)
{
    return 0;
}
Device DeviceForMountHandleForGeneration(u32 handle, u32)
{
    Device d{};
    if (handle == 1u)
    {
        d.read = &FakeRead;
        d.write = &FakeWrite;
    }
    return d;
}
u64 DuetFsNodeGeneration(u32, u32)
{
    return g_duet_gen;
}
extern "C" u32 duetfs_node_size(const Device*, u32, u32* out_size)
{
    if (out_size != nullptr)
        *out_size = g_duet_live_size;
    return kStatusOk;
}
extern "C" u32 duetfs_truncate(const Device*, u32, u32 new_size)
{
    ++g_duet_raw_trunc_calls;
    g_duet_live_size = new_size;
    return kStatusOk;
}
extern "C" u32 duetfs_write_in_place(const Device*, u32, u32, const void*, usize len, usize* written_out)
{
    ++g_duet_raw_write_in_place_calls;
    if (written_out != nullptr)
        *written_out = len;
    return kStatusOk;
}
u32 DuetFsWriteInPlaceTracked(const Device* dev, u32 mount_handle, u32 node_id, u64 generation, u32 offset,
                              const void* src, usize len, usize* written_out)
{
    ++g_duet_tracked_write_in_place_calls;
    if (DuetFsNodeGeneration(mount_handle, node_id) != generation)
    {
        if (written_out != nullptr)
            *written_out = 0;
        return kStatusIo;
    }
    return duetfs_write_in_place(dev, node_id, offset, src, len, written_out);
}
u32 DuetFsGrowTracked(const Device* dev, u32 mount_handle, u32 node_id, u64 generation, u32 want_end, u32* old_size_out,
                      u32* new_size_out)
{
    ++g_duet_grow_tracked_calls;
    if (old_size_out != nullptr)
        *old_size_out = 0;
    if (new_size_out != nullptr)
        *new_size_out = 0;
    if (DuetFsNodeGeneration(mount_handle, node_id) != generation)
        return kStatusIo;
    u32 cur = 0;
    if (duetfs_node_size(dev, node_id, &cur) != kStatusOk)
        return kStatusIo;
    if (old_size_out != nullptr)
        *old_size_out = cur;
    if (want_end <= cur)
    {
        if (new_size_out != nullptr)
            *new_size_out = cur;
        return kStatusOk;
    }
    const u32 st = duetfs_truncate(dev, node_id, want_end);
    if (st == kStatusOk && new_size_out != nullptr)
        *new_size_out = want_end;
    return st;
}
} // namespace duetfs
} // namespace duetos::fs

namespace duetos::subsystems::linux::internal
{
void LinuxPollEventWake() {}
void LinuxPageCacheNoteTruncate(const core::Process::LinuxFd&, u64) {}
void LinuxPageCacheNoteWrite(const core::Process::LinuxFd&, u64, const void*, u64) {}
i64 CopyAndCanonicalizeLinuxPath(core::Process*, u64 user_path, char (&out)[256], bool)
{
    if (user_path == 0)
        return kEFAULT;
    const char* s = reinterpret_cast<const char*>(user_path);
    if (s[0] != '/')
        return kEINVAL;
    CopyStr(out, sizeof(out), s);
    return 0;
}
i64 CopyAndCanonicalizeLinuxPathAt(core::Process* p, i64 dirfd, u64 user_path, char (&out)[256], bool follow)
{
    if (user_path == 0)
        return kEFAULT;
    const char* s = reinterpret_cast<const char*>(user_path);
    if (s[0] == '/')
        return CopyAndCanonicalizeLinuxPath(p, user_path, out, follow);
    if (dirfd == kAtFdCwd)
    {
        std::string full = std::string("/") + s;
        CopyStr(out, sizeof(out), full.c_str());
        return 0;
    }
    if (dirfd < 0 || dirfd >= 16 || g_fds[dirfd].state != 11)
        return kEBADF;
    std::string full = std::string(g_fds[dirfd].path) + "/" + s;
    CopyStr(out, sizeof(out), full.c_str());
    return 0;
}

namespace
{
struct FileCtx
{
    core::Process::LinuxFd snap;
};
bool DuetFsDevice(const core::Process::LinuxFd& snap, fs::duetfs::Device* out)
{
    *out = fs::duetfs::DeviceForMountHandleForGeneration(snap.vfs_volume, snap.vfs_block_gen);
    return out->read != nullptr;
}
bool LiveFat32Entry(const FileCtx*, const fs::fat32::Volume*, u64, fs::fat32::DirEntry*)
{
    return false;
}
constexpr u32 kOAccmode = 3u;
i64 FinishRegularIo(core::LinuxFdIoGuard* guard, core::LinuxFdAcquired* acq, i64 rc)
{
    core::LinuxFdIoGuardExit(guard);
    core::LinuxFdAcquiredRelease(acq);
    return rc;
}
i64 FinishRegularWrite(core::Process*, core::LinuxFdIoGuard* guard, core::LinuxFdAcquired* acq, u64, i64 rc)
{
    return FinishRegularIo(guard, acq, rc);
}

#include "dp_sec_linux_file_ctx_write.inc"
} // namespace

#include "dp_sec_linux_do_fallocate.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{

using namespace duetos::subsystems::linux::internal;

// gm:s40:03 -- DoCachestat writes exact 40 bytes (ASan catches 48-byte overflow!),
// validates fd, flags == 0, and CopyFromUser(user_range).
void TestGmS4003CachestatSizeAndValidation()
{
    ResetAll();
    g_fds[3].state = 2;
    g_fds[3].vfs_backing = core::Process::kLinuxFdBackingRamVol;

    u64 range[2] = {0, 4096};
    // Exact 40-byte heap allocation: ASan immediately traps an 8-byte OOB write!
    auto* cstat = static_cast<u8*>(std::malloc(40));
    std::memset(cstat, 0xCC, 40);

    // Invalid fd -> -EBADF.
    EXPECT_EQ(DoCachestat(9, reinterpret_cast<u64>(range), reinterpret_cast<u64>(cstat), 0), kEBADF);
    // Non-zero flags -> -EINVAL.
    EXPECT_EQ(DoCachestat(3, reinterpret_cast<u64>(range), reinterpret_cast<u64>(cstat), 1), kEINVAL);
    // Faulting user_range -> -EFAULT.
    g_bad_user_ptr = range;
    EXPECT_EQ(DoCachestat(3, reinterpret_cast<u64>(range), reinterpret_cast<u64>(cstat), 0), kEFAULT);
    g_bad_user_ptr = nullptr;
    // Valid call fills exact 40 bytes with zeros.
    EXPECT_EQ(DoCachestat(3, reinterpret_cast<u64>(range), reinterpret_cast<u64>(cstat), 0), 0);
    for (int i = 0; i < 40; ++i)
        EXPECT_EQ(cstat[i], 0u);
    std::free(cstat);
}

// gm:s40:04 -- KEYCTL_READ must reject "logon" keys with -EACCES.
void TestGmS4004KeyringLogonReadDenied()
{
    ResetAll();
    LinuxKeyringReleaseProcess(g_proc.pid);

    const char* secret = "TOPSECRET";
    const i64 logon_id = DoAddKey(reinterpret_cast<u64>("logon"), reinterpret_cast<u64>("svc:cred"),
                                  reinterpret_cast<u64>(secret), 9, 0);
    EXPECT_TRUE(logon_id > 0);

    char out[32] = {};
    std::memset(out, 0x5A, sizeof(out));
    const i64 rc = DoKeyctl(11 /*KEYCTL_READ*/, static_cast<u64>(logon_id), reinterpret_cast<u64>(out), sizeof(out), 0);
    EXPECT_EQ(rc, kEACCES);
    EXPECT_EQ(static_cast<u8>(out[0]), 0x5Au);

    // Control: "user" key remains readable.
    const i64 user_id = DoAddKey(reinterpret_cast<u64>("user"), reinterpret_cast<u64>("svc:pub"),
                                 reinterpret_cast<u64>("PUBLIC"), 6, 0);
    EXPECT_TRUE(user_id > 0);
    std::memset(out, 0, sizeof(out));
    EXPECT_EQ(DoKeyctl(11, static_cast<u64>(user_id), reinterpret_cast<u64>(out), sizeof(out), 0), 6);
    EXPECT_EQ(std::memcmp(out, "PUBLIC", 6), 0);

    LinuxKeyringReleaseProcess(g_proc.pid);
}

// cve-reaudit keyring-desc-forges-kernel-log -- add_key needs no capability,
// so nothing the caller chose (type, description) may reach COM1 or the log:
// a newline in it starts a line that reads like the kernel's own.
void TestKeyringTextNeverReachesTheLog()
{
    ResetAll();
    LinuxKeyringReleaseProcess(g_proc.pid);
    g_log_sink.clear();

    const char* forged = "x\n[E] kernel: forged\x1b[2J";
    const i64 id = DoAddKey(reinterpret_cast<u64>("user"), reinterpret_cast<u64>(forged), reinterpret_cast<u64>(""), 0,
                            static_cast<u64>(-2));
    EXPECT_TRUE(id > 0);
    EXPECT_TRUE(g_log_sink.find("forged") == std::string::npos);
    EXPECT_TRUE(g_log_sink.find('\n') == std::string::npos);
    EXPECT_TRUE(g_log_sink.find('\x1b') == std::string::npos);

    // The name of a write-only logon key says what the secret is for.
    const i64 logon = DoAddKey(reinterpret_cast<u64>("logon"), reinterpret_cast<u64>("vpn:alice@example"),
                               reinterpret_cast<u64>("pw"), 2, 0);
    EXPECT_TRUE(logon > 0);
    EXPECT_TRUE(g_log_sink.find("alice") == std::string::npos);

    // The longest description that fits (63 bytes), every byte a control character.
    char longest[64];
    std::memset(longest, '\r', sizeof(longest) - 1);
    longest[sizeof(longest) - 1] = '\0';
    EXPECT_TRUE(DoAddKey(reinterpret_cast<u64>("user"), reinterpret_cast<u64>(longest), 0, 0, 0) > 0);
    EXPECT_TRUE(g_log_sink.find('\r') == std::string::npos);

    // An empty description, and a refused type, print nothing of theirs either.
    EXPECT_TRUE(DoAddKey(reinterpret_cast<u64>("user"), reinterpret_cast<u64>(""), 0, 0, 0) > 0);
    EXPECT_TRUE(DoAddKey(reinterpret_cast<u64>("evil\ntype"), reinterpret_cast<u64>("d"), 0, 0, 0) < 0);
    EXPECT_TRUE(g_log_sink.find("evil") == std::string::npos);
    EXPECT_TRUE(g_log_sink.find('\n') == std::string::npos);

    // The keys are there all the same.
    char out[8] = {};
    EXPECT_EQ(DoKeyctl(11 /*KEYCTL_READ*/, static_cast<u64>(logon), reinterpret_cast<u64>(out), sizeof(out), 0),
              kEACCES);
    LinuxKeyringReleaseProcess(g_proc.pid);
}

// gm:s40:01 -- fanotify requires kCapFsRead, canonicalizes (dirfd, path), and
// isolates events + publisher_pid across volumes and jailed roots.
void TestGmS4001FanotifyVolumeAndJailIsolation()
{
    ResetAll();
    InotifyFsWatchInit();
    EXPECT_TRUE(g_vol_sink != nullptr);

    // 1. kCapDebug WITHOUT kCapFsRead must fail DoFanotifyMark with -EACCES.
    g_proc_caps = (1ULL << static_cast<u32>(core::kCapDebug));
    const i64 ffd = DoFanotifyInit(0, 0);
    EXPECT_TRUE(ffd >= 3);
    EXPECT_EQ(DoFanotifyMark(static_cast<u64>(ffd), 0x01 /*ADD*/, 0x02 /*MODIFY*/, static_cast<u64>(kAtFdCwd),
                             reinterpret_cast<u64>("/disk/0/data")),
              kEACCES);

    // 2. With kCapFsRead + kCapDebug, mark /disk/0/data (Fat32 vol 0 -> backend "/data").
    g_proc_caps = (1ULL << static_cast<u32>(core::kCapDebug)) | (1ULL << static_cast<u32>(core::kCapFsRead));
    EXPECT_EQ(DoFanotifyMark(static_cast<u64>(ffd), 0x01, 0x02, static_cast<u64>(kAtFdCwd),
                             reinterpret_cast<u64>("/disk/0/data")),
              0);

    // Publish event on DIFFERENT volume (RamVol vol 0, backend "/data") from foreign PID 999.
    core::Process pub{};
    pub.pid = 999;
    g_cur_proc = &pub;
    g_vol_sink(fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::RamVol), 0}, "/data", fs::FsWatchMask::kModify);

    // Watcher must see ZERO events (nonblocking -> -EAGAIN), never leaking PID 999!
    g_cur_proc = &g_proc;
    u8 evbuf[64] = {};
    const u32 fan_idx = g_fds[ffd].first_cluster;
    EXPECT_EQ(FanotifyRead(fan_idx, reinterpret_cast<u64>(evbuf), sizeof(evbuf), /*nonblocking=*/true), kEAGAIN);

    // Publish on MATCHING volume (Fat32 vol 0, backend "/data") -> delivered!
    g_cur_proc = &pub;
    g_vol_sink(fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::Fat32), 0}, "/data", fs::FsWatchMask::kModify);
    g_cur_proc = &g_proc;
    EXPECT_EQ(FanotifyRead(fan_idx, reinterpret_cast<u64>(evbuf), sizeof(evbuf), /*nonblocking=*/true), 24);

    // 3. Jailed process marks "/secret" (mapped to "/jail/secret" on RamVol 0).
    //    Host mutation at "/secret" on RamVol 0 MUST NOT deliver to jailed watcher.
    g_jailed = true;
    EXPECT_EQ(DoFanotifyMark(static_cast<u64>(ffd), 0x80 /*FLUSH*/, 0, static_cast<u64>(kAtFdCwd), 0), 0);
    EXPECT_EQ(
        DoFanotifyMark(static_cast<u64>(ffd), 0x01, 0x02, static_cast<u64>(kAtFdCwd), reinterpret_cast<u64>("/secret")),
        0);
    g_cur_proc = &pub;
    g_vol_sink(fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::RamVol), 0}, "/secret", fs::FsWatchMask::kModify);
    g_cur_proc = &g_proc;
    EXPECT_EQ(FanotifyRead(fan_idx, reinterpret_cast<u64>(evbuf), sizeof(evbuf), /*nonblocking=*/true), kEAGAIN);

    // 4. Relative path with dirfd resolves against dirfd (not ignored!).
    g_jailed = false;
    g_fds[8].state = 11; // dirfd
    CopyStr(g_fds[8].path, sizeof(g_fds[8].path), "/disk/0");
    EXPECT_EQ(DoFanotifyMark(static_cast<u64>(ffd), 0x80, 0, static_cast<u64>(kAtFdCwd), 0), 0);
    EXPECT_EQ(DoFanotifyMark(static_cast<u64>(ffd), 0x01, 0x02, 8, reinterpret_cast<u64>("relfile")), 0);
    g_cur_proc = &pub;
    g_vol_sink(fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::Fat32), 0}, "/relfile", fs::FsWatchMask::kModify);
    g_cur_proc = &g_proc;
    EXPECT_EQ(FanotifyRead(fan_idx, reinterpret_cast<u64>(evbuf), sizeof(evbuf), /*nonblocking=*/true), 24);

    FanotifyRelease(fan_idx);
}

// gm:s40:05 -- FileCtxWrite must use DuetFsWriteInPlaceTracked (atomic gen check + write).
void TestGmS4005DuetFsMmapWritebackUsesTrackedWrapper()
{
    ResetAll();
    FileCtx ctx{};
    ctx.snap.state = 2;
    ctx.snap.vfs_backing = core::Process::kLinuxFdBackingDuetFs;
    ctx.snap.vfs_volume = 1;
    ctx.snap.vfs_block_gen = 1;
    ctx.snap.first_cluster = 7;
    ctx.snap.vfs_generation = 1;
    g_duet_gen = 1;

    const u8 data[16] = {1, 2, 3, 4};
    EXPECT_EQ(FileCtxWrite(&ctx, 0, data, sizeof(data), 4096), 16);
    EXPECT_EQ(g_duet_tracked_write_in_place_calls, 1u);
}

// gm:s41:00 -- DoFallocate explicit backend dispatch, live size, RO, PersistenceCheck, empty file.
void TestGmS4100FallocateBackendsAndLiveSize()
{
    ResetAll();

    // 1. Unsupported regular backend (Ext4) MUST return -EOPNOTSUPP with 0 FAT32 calls!
    g_fds[4].state = 2;
    g_fds[4].vfs_backing = core::Process::kLinuxFdBackingExt4;
    g_fds[4].vfs_volume = 0;
    g_fds[4].size = 10;
    CopyStr(g_fds[4].path, sizeof(g_fds[4].path), "/EXT4.BIN");
    EXPECT_EQ(DoFallocate(4, 0, 0, 4096), kEOPNOTSUPP);
    EXPECT_EQ(g_fat_trunc_path_calls, 0u);
    EXPECT_EQ(g_fat_trunc_slot_calls, 0u);

    // 2. DuetFS fd must dispatch to DuetFS (0 FAT32 calls!) and never shrink live file!
    g_fds[5].state = 2;
    g_fds[5].vfs_backing = core::Process::kLinuxFdBackingDuetFs;
    g_fds[5].vfs_volume = 1;
    g_fds[5].vfs_block_gen = 1;
    g_fds[5].first_cluster = 9;
    g_fds[5].vfs_generation = 1;
    g_fds[5].size = 100; // stale cached size
    g_duet_live_size = 8192;
    EXPECT_EQ(DoFallocate(5, 0, 0, 4096), 0);
    EXPECT_EQ(g_fat_trunc_path_calls, 0u);
    EXPECT_EQ(g_fat_trunc_slot_calls, 0u);
    EXPECT_EQ(g_duet_live_size, 8192u); // MUST NOT shrink!

    EXPECT_EQ(DoFallocate(5, 0, 0, 12288), 0);
    EXPECT_EQ(g_duet_live_size, 12288u);

    // 3. FAT32 with stale cached snapshot.size=100 while live file is 8192 (and NO quota):
    //    fallocate(4096) MUST NOT truncate 8192 down to 4096!
    g_fds[6].state = 2;
    g_fds[6].vfs_backing = core::Process::kLinuxFdBackingFat32;
    g_fds[6].vfs_volume = 0;
    g_fds[6].vfs_object = 55;
    g_fds[6].vfs_generation = 1;
    g_fds[6].size = 100;
    CopyStr(g_fds[6].path, sizeof(g_fds[6].path), "/GROW.BIN");
    g_fat_exists = true;
    g_fat_live_size = 8192;
    EXPECT_EQ(DoFallocate(6, 0, 0, 4096), 0);
    EXPECT_EQ(g_fat_live_size, 8192u);
    EXPECT_EQ(g_fat_trunc_slot_calls, 0u);

    // 4. Read-only FAT32 volume returns -EROFS (not -EIO).
    g_fat_ro = true;
    EXPECT_EQ(DoFallocate(6, 0, 0, 16384), kEROFS);
    g_fat_ro = false;

    // 5. PersistenceCheck denial returns -EACCES.
    g_persistence_deny = true;
    EXPECT_EQ(DoFallocate(6, 0, 0, 16384), kEACCES);
    g_persistence_deny = false;

    // 6. A file open(O_CREAT) just made (empty, no cluster) grows by its slot.
    g_fds[7].state = 2;
    g_fds[7].vfs_backing = core::Process::kLinuxFdBackingFat32;
    g_fds[7].vfs_volume = 0;
    g_fds[7].vfs_object = 56;
    g_fds[7].vfs_generation = 1;
    g_fds[7].size = 0;
    CopyStr(g_fds[7].path, sizeof(g_fds[7].path), "/PEND.BIN");
    g_fat_live_size = 0;
    EXPECT_EQ(DoFallocate(7, 0, 0, 2048), 0);
    EXPECT_EQ(g_fat_trunc_slot_calls, 1u);
    EXPECT_EQ(g_fat_trunc_path_calls, 0u);
    EXPECT_EQ(g_fat_live_size, 2048u);
    EXPECT_EQ(g_fds[7].size, 2048u);
}

} // namespace

int main()
{
    TestGmS4003CachestatSizeAndValidation();
    TestGmS4004KeyringLogonReadDenied();
    TestKeyringTextNeverReachesTheLog();
    TestGmS4001FanotifyVolumeAndJailIsolation();
    TestGmS4005DuetFsMmapWritebackUsesTrackedWrapper();
    TestGmS4100FallocateBackendsAndLiveSize();
    return duetos_host_test::finish_main("dp_sec_linux");
}
