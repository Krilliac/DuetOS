/*
 * Hosted test, deep-pass wave 3 lane w3u-bd (Linux fs-mutation + RamVol).
 * kernel/fs/tmpfs.cpp is compiled verbatim; the Linux metadata handlers of
 * kernel/subsystems/linux/syscall_fs_mut.cpp are extracted verbatim
 * (host_kernel_function in tests/host/CMakeLists.txt).
 *
 *  - B23: a RamVol write / grow that runs out of frames gives back the
 *    frames it took (quota charge unchanged) and never leaves behind a file
 *    it created.
 *  - B22: RamVolCreateExclusive is one lock hold: of racing creators exactly
 *    one gets Created, and an existing name is never adopted.
 *  - B45: chmod / chown / utimensat never report success for a change stat
 *    would contradict. RamVol stores permission bits; every other object
 *    takes only the mode stat reports for it; chown takes only 0 / -1; the
 *    *at() flags and the times arrays are validated as Linux does.
 *  - fu-chmod (owner decision 2026-12-13): FAT32 / exFAT take chmod and
 *    chown as a silent no-op (vfat `quiet`), EROFS on a read-only volume;
 *    DuetFS, the embedded ramfs and the virtual /dev, /proc and cgroup
 *    objects keep the B45 EPERM rule. The backend decision
 *    (ResolveModelessFatForMutation, StatIsFat32Node, ModelessFatFd,
 *    LinuxFat32MountVisible, StripFatPrefix) is extracted verbatim; the
 *    fakes sit at the VFS mount map, the FAT32 lookup and the stat seam,
 *    which reports the real st_dev / st_ino identities.
 *  - fu-modes (owner decision 2026-12-13, supersedes the DuetFS part of
 *    B45): DuetFS stores permission bits. chmod / fchmod / fchmodat(2) on
 *    DuetFS store mode & 07777 (path form through duetfs_set_mode_path, fd
 *    form by node id after the generation check, directory fds by path),
 *    EROFS on a read-only mount or device, IN_ATTRIB published; mknod of a
 *    regular file on DuetFS creates it with mode & ~umask. The DuetFS
 *    decision (ResolveDuetFsForMutation, ResolveDuetFsChmodTarget,
 *    DuetFsChmodPath / Fd, ChmodCanonical, MknodCanonicalAt) is extracted
 *    verbatim; the DuetFS FFI is faked over a node table that stores the
 *    mode word the way the on-disk format does.
 *  - fu-modes review: mknod and open(O_CREAT) (LinuxDuetFsOpenCreate) on a
 *    read-only DuetFS mount or device fail in Linux's order (parent walk,
 *    then EEXIST, then EROFS) and create nothing; fchmod of a removed
 *    directory's fd succeeds, as on Linux.
 *
 * W3UBD_RED_HEAD=1 is the RED build against the pre-fix tmpfs.cpp and
 * syscall_fs_mut.cpp: the tests that need the new RamVol APIs are skipped
 * and the old handlers' extra dependency is faked. FUCHMOD_RED_PREV=1 is
 * the RED build against the first fu-chmod round, whose resolver also
 * looked up ramfs nodes (VfsResolveForProcess, faked under it).
 */

#include "host_test_helper.h"

#include "fs/duetfs.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/file_times.h"
#include "fs/fs_watch.h"
#include "fs/mount.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "security/canary.h"
#include "subsystems/linux/linux_mount_gate.h"
#include "subsystems/linux/linux_stat_times.h"
#include "subsystems/linux/linux_file_id.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"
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
// Fake spinlocks: one real mutex per lock object, with an owner so the
// recursive guard's "already held by me" probe works.
struct FakeLock
{
    std::mutex m;
    std::atomic<std::thread::id> owner{};
};
std::mutex g_lock_table_mu;
std::map<const void*, std::unique_ptr<FakeLock>> g_lock_table;

FakeLock& LockOf(const void* key)
{
    std::lock_guard<std::mutex> g(g_lock_table_mu);
    std::unique_ptr<FakeLock>& slot = g_lock_table[key];
    if (!slot)
        slot = std::make_unique<FakeLock>();
    return *slot;
}

std::mutex g_frames_mu;
std::map<u64, std::unique_ptr<u8[]>> g_frames;
u64 g_next_frame = 0x100000;
// Frames AllocateFrame still hands out before failing; negative = no limit.
long g_frame_budget = -1;

// A user pointer CopyFromUser / the path fake refuse (EFAULT).
constexpr u64 kBadUser = 0x10;

core::Process g_proc{};
bool g_has_fs_write = true;
// The one open Linux fd (fd 3) DoFchmod / DoFchown see.
core::Process::LinuxFd g_fd{};

struct WatchEvent
{
    std::string path;
    u32 mask;
};
std::vector<WatchEvent> g_events;

// DuetFS volume (block handle 1), mounted writable at /duet and read-only at
// /duetro: volume-relative path -> node. `mode_word` follows the on-disk
// format: 0 = never set (the kind's default), else 0x80000000 | perm.
struct DuetNode
{
    bool dir;
    u32 id;
    u32 mode_word;
};
std::map<std::string, DuetNode> g_duet_nodes;
bool g_duet_device_ro = false; // the volume's device refuses writes
u32 g_duet_set_mode_calls = 0; // duetfs_set_mode / duetfs_set_mode_path calls
u32 g_duet_next_id = 20;

u32 DuetPerm(const DuetNode& n)
{
    return (n.mode_word & 0x80000000u) != 0 ? (n.mode_word & 07777u) : (n.dir ? 0755u : 0644u);
}

DuetNode* DuetById(u32 id)
{
    for (auto& kv : g_duet_nodes)
    {
        if (kv.second.id == id)
            return &kv.second;
    }
    return nullptr;
}

i32 FakeDuetRead(void*, u32, u8*)
{
    return 0;
}
// exFAT objects (/mnt/ex read-only, /mnt/exrw writable): path -> is_dir.
std::map<std::string, bool> g_exfat_nodes;
// ext4 and NTFS read-only tier objects: path -> is_dir.
std::map<std::string, bool> g_ext4_nodes;
std::map<std::string, bool> g_ntfs_nodes;

// FAT32 volumes: 0 is the legacy /disk/0 view (/fat/..., /HELLO.TXT), 1 is
// mounted at /mnt/usb (and read-only at /mnt/romount), 2 at /mnt/ro (a
// read-only volume). Entries are keyed by (volume, leaf without '/').
fs::fat32::Volume g_fat_volumes[3]{};
std::map<std::pair<u32, std::string>, fs::fat32::DirEntry> g_fat_entries;
bool g_fat_mount_visible = true;  // /disk/0 visible from the process root
bool g_pivot_ramvol_root = false; // custom/pivoted RamVol root maps "/" -> "/pivot/..."

void AddFatEntry(u32 vol, const char* leaf, bool is_dir, u32 first_cluster)
{
    fs::fat32::DirEntry e{};
    std::strncpy(e.name, leaf, sizeof(e.name) - 1);
    e.attributes = is_dir ? 0x10 : 0x20;
    e.first_cluster = first_cluster;
    g_fat_entries[{vol, leaf}] = e;
}

u64 P(const char* s)
{
    return reinterpret_cast<u64>(s);
}
} // namespace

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

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

// L10: the vDSO-coherent realtime clock the timestamp stamps read.
namespace
{
duetos::u64 g_realtime_ns = 1700000000ULL * 1000000000ULL;
const char* g_cwd_path = "/fat/f";
} // namespace

namespace duetos::subsystems::linux::internal
{
duetos::u64 LinuxRealtimeVdsoNowNs()
{
    return g_realtime_ns;
}
} // namespace duetos::subsystems::linux::internal

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
} // namespace duetos::core

namespace duetos::core
{
const char* FindBootCmdline(uptr)
{
    return nullptr;
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCap(const Process* p, Cap)
{
    return p != nullptr && g_has_fs_write;
}
u64 RecordSandboxDenial(Cap)
{
    return 1;
}
bool ProcessHasCustomVfsRoot(const Process*)
{
    return g_pivot_ramvol_root;
}
bool ProcessSnapshotLinuxCwd(const Process*, LinuxCwdSnapshot* out)
{
    if (out == nullptr)
        return false;
    std::memset(out, 0, sizeof(*out));
    std::strncpy(out->path, g_cwd_path, sizeof(out->path) - 1);
    out->length = static_cast<u32>(std::strlen(out->path));
    return true;
}
bool LinuxFdAcquire(Process*, u32 fd, u8, LinuxFdAcquired* acquired)
{
    if (fd != 3 || g_fd.state == 0)
        return false;
    *acquired = LinuxFdAcquired{};
    acquired->snapshot = g_fd;
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired*) {}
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
    if (g_frame_budget == 0)
        return core::Err{core::ErrorCode::OutOfMemory};
    if (g_frame_budget > 0)
        --g_frame_budget;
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
bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    if (user_src == nullptr || reinterpret_cast<u64>(user_src) == kBadUser)
        return false;
    std::memcpy(kernel_dst, user_src, static_cast<std::size_t>(len));
    return true;
}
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
} // namespace duetos::security

namespace duetos::fs
{
void FsWatchPublishOnVolume(FsWatchVolume, const char* path, u32 mask)
{
    g_events.push_back(WatchEvent{path, mask});
}

// The mount table the tests use; every other path is the root ramfs, as
// the real VfsMapPathForProcess reports it.
bool VfsMapPathForProcess(const core::Process*, const char* path, u64, VfsBackendTarget* out)
{
    struct Mount
    {
        const char* prefix;
        VfsBackend backend;
        u32 handle;
        bool read_only;
    };
    static const Mount kMounts[] = {
        {"/tmp", VfsBackend::RamVol, 0, false},   {"/duet", VfsBackend::DuetFs, 1, false},
        {"/duetro", VfsBackend::DuetFs, 1, true}, {"/mnt/usb", VfsBackend::Fat32, 1, false},
        {"/mnt/ro", VfsBackend::Fat32, 2, false}, {"/mnt/romount", VfsBackend::Fat32, 1, true},
        {"/mnt/ex", VfsBackend::Exfat, 0, true},  {"/mnt/exrw", VfsBackend::Exfat, 0, false},
        {"/mnt/ext4", VfsBackend::Ext4, 0, true}, {"/mnt/ntfs", VfsBackend::Ntfs, 0, true},
    };
    *out = VfsBackendTarget{};
    if (std::strcmp(path, "/tmp/kpriv") == 0)
    {
        out->backend = VfsBackend::RamVol;
        std::strncpy(out->backend_path, "/run/guard-allowed", sizeof(out->backend_path) - 1);
        return true;
    }
    if (g_pivot_ramvol_root)
    {
        out->backend = VfsBackend::RamVol;
        std::string mapped_path = std::string("/pivot") + path;
        std::strncpy(out->backend_path, mapped_path.c_str(), sizeof(out->backend_path) - 1);
        return true;
    }
    for (const Mount& m : kMounts)
    {
        const std::size_t n = std::strlen(m.prefix);
        if (std::strncmp(path, m.prefix, n) != 0 || (path[n] != '\0' && path[n] != '/'))
            continue;
        out->backend = m.backend;
        out->handle = m.handle;
        out->read_only = m.read_only;
        if (m.backend == VfsBackend::DuetFs && m.handle != duetfs::kBootHandleSentinel)
            out->expected_block_generation = 1u;
        const char* rel = (m.backend == VfsBackend::RamVol) ? path : (path[n] == '\0' ? "/" : path + n);
        std::strncpy(out->backend_path, rel, sizeof(out->backend_path) - 1);
        return true;
    }
    out->backend = VfsBackend::Ramfs;
    std::strncpy(out->backend_path, path, sizeof(out->backend_path) - 1);
    return true;
}

bool VfsHasGlobalRootOverride()
{
    return false;
}

bool VfsMountVisibleFromRoot(const RamfsNode*, const char* mount_point)
{
    return g_fat_mount_visible && std::strcmp(mount_point, "/disk/0") == 0;
}

// Unmapped paths in this test lie outside every mount.
bool VfsMountResolveVisibleCopy(const RamfsNode*, const char*, u64, MountEntry*, const char**)
{
    return false;
}

const MountEntry* VfsMountResolve(const char*, const char**)
{
    return nullptr;
}

#ifdef FUCHMOD_RED_PREV
// The previous fu-chmod round's resolver looked for a ramfs node before its
// legacy /disk/0 fallback; the embedded ramfs holds "/" and "/proc/dumps".
VfsNode VfsResolveForProcess(const core::Process*, const char* path, u64)
{
    static const int kRamfsNodeStandIn = 0;
    VfsNode n{};
    if (std::strcmp(path, "/") == 0 || std::strcmp(path, "/proc/dumps") == 0)
    {
        n.backend = VfsBackend::Ramfs;
        n.ramfs = reinterpret_cast<const RamfsNode*>(&kRamfsNodeStandIn);
    }
    return n;
}
#endif
} // namespace duetos::fs

// The DuetFS FFI over g_duet_nodes. Paths are volume-relative.
namespace duetos::fs::duetfs
{
Device DeviceForMountHandle(u32 block_handle)
{
    if (block_handle != 1)
        return Device{nullptr, 0, 1, nullptr, nullptr, nullptr};
    return Device{&g_duet_nodes, 64, g_duet_device_ro ? 1u : 0u, &FakeDuetRead, nullptr, nullptr};
}
Device DeviceForMountHandleForGeneration(u32 block_handle, u32 expected_generation)
{
    if (block_handle != kBootHandleSentinel && expected_generation == 0u)
        return Device{nullptr, 0, 1, nullptr, nullptr, nullptr};
    return DeviceForMountHandle(block_handle);
}
u64 DuetFsNodeGeneration(u32, u32)
{
    return 0; // the fds the tests open carry generation 0 while live
}
extern "C" u32 duetfs_lookup_follow(const Device*, const u8* path, usize, LookupResult* out)
{
    auto it = g_duet_nodes.find(reinterpret_cast<const char*>(path));
    if (it == g_duet_nodes.end())
        return kStatusNotFound;
    out->kind = it->second.dir ? kKindDir : kKindFile;
    out->node_id = it->second.id;
    out->size_bytes = 0;
    out->child_count = 0;
    out->mode = DuetPerm(it->second);
    return kStatusOk;
}
// The volume holds no symlinks, so the lstat-style lookup is the same walk.
extern "C" u32 duetfs_lookup(const Device* dev, const u8* path, usize path_max, LookupResult* out)
{
    return duetfs_lookup_follow(dev, path, path_max, out);
}
u32 FakeSetMode(const Device* dev, DuetNode* node, u32 mode)
{
    ++g_duet_set_mode_calls;
    if (dev->read_only != 0)
        return kStatusReadOnly;
    if ((mode & ~kModePermMask) != 0)
        return kStatusInvalid;
    if (node == nullptr)
        return kStatusNotFound;
    node->mode_word = 0x80000000u | mode;
    return kStatusOk;
}
extern "C" u32 duetfs_set_mode_path(const Device* dev, const u8* path, usize, u32 mode)
{
    auto it = g_duet_nodes.find(reinterpret_cast<const char*>(path));
    return FakeSetMode(dev, it == g_duet_nodes.end() ? nullptr : &it->second, mode);
}
extern "C" u32 duetfs_set_mode(const Device* dev, u32 node_id, u32 mode)
{
    return FakeSetMode(dev, DuetById(node_id), mode);
}
// The generation check and the store are one call in the kernel (under the
// lock every retirement takes); the fake keeps the same contract.
u32 DuetFsSetModeTracked(const Device* dev, u32 mount_handle, u32 node_id, u64 generation, u32 mode)
{
    if (DuetFsNodeGeneration(mount_handle, node_id) != generation)
        return kStatusIo;
    return duetfs_set_mode(dev, node_id, mode);
}
extern "C" u32 duetfs_create_path_mode(const Device* dev, const u8* path, usize, u32 kind, u32 mode, u32* out_node_id)
{
    const std::string p = reinterpret_cast<const char*>(path);
    if (dev->read_only != 0)
        return kStatusReadOnly;
    if ((mode & ~kModePermMask) != 0 || (kind != kKindFile && kind != kKindDir))
        return kStatusInvalid;
    if (g_duet_nodes.count(p) != 0)
        return kStatusNameExists;
    const std::size_t slash = p.rfind('/');
    if (slash != 0 && g_duet_nodes.count(p.substr(0, slash)) == 0)
        return kStatusNotFound;
    g_duet_nodes[p] = DuetNode{kind == kKindDir, g_duet_next_id++, 0x80000000u | mode};
    *out_node_id = g_duet_nodes[p].id;
    return kStatusOk;
}
} // namespace duetos::fs::duetfs

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 index)
{
    return index < 3 ? &g_fat_volumes[index] : nullptr;
}
bool Fat32VolumeIsReadOnly(const Volume* v)
{
    return v == nullptr || v->read_only;
}
bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out)
{
    for (u32 i = 0; i < 3; ++i)
    {
        if (v != &g_fat_volumes[i])
            continue;
        if (std::strcmp(path, "/") == 0)
        {
            *out = DirEntry{};
            out->attributes = 0x10;
            out->first_cluster = v->root_cluster;
            return true;
        }
        auto it = g_fat_entries.find({i, path});
        if (it == g_fat_entries.end())
            return false;
        *out = it->second;
        return true;
    }
    return false;
}
} // namespace duetos::fs::fat32

// The flat tmpfs and RamVol, verbatim.
#include "../../kernel/fs/tmpfs.cpp"

namespace duetos::subsystems::linux::internal
{
// syscall_file.cpp helpers, faked. Paths are kernel strings here.
i64 CopyAndCanonicalizeLinuxPathAt(core::Process*, i64, u64 user_path, char (&out)[256], bool)
{
    if (user_path == 0 || user_path == kBadUser)
        return kEFAULT;
    std::strncpy(out, reinterpret_cast<const char*>(user_path), sizeof(out) - 1);
    out[sizeof(out) - 1] = '\0';
    return 0;
}

#ifdef W3UBD_RED_HEAD
// The pre-fix DoUtime resolved through the cwd-only form.
i64 CopyAndCanonicalizeLinuxPath(core::Process* p, u64 user_path, char (&out)[256], bool follow)
{
    return CopyAndCanonicalizeLinuxPathAt(p, kAtFdCwd, user_path, out, follow);
}
#endif

void PutMode(u8* st, u32 mode)
{
    std::memset(st, 0, 144);
    for (u32 i = 0; i < 4; ++i)
        st[24 + i] = static_cast<u8>(mode >> (i * 8));
}

// st_mode, st_dev and st_ino as syscall_file.cpp FillStatRaw lays them out.
void PutStat(u8* st, u32 mode, u64 dev, u64 ino)
{
    PutMode(st, mode);
    for (u32 i = 0; i < 8; ++i)
    {
        st[i] = static_cast<u8>(dev >> (i * 8));
        st[8 + i] = static_cast<u8>(ino >> (i * 8));
    }
}

// fstat as syscall_file.cpp LinuxFillStatFromSnapshot reports the fd kinds
// the tests open: a FAT32 file 0644 (st_dev 1, st_ino its first cluster), a
// DuetFS file with its node's stored mode (st_dev 5, st_ino its node id), a
// directory 0755 and a pipe end 0600 (st_dev 0).
bool LinuxFillStatFromSnapshot(core::Process*, const core::Process::LinuxFd& snap, u8* st)
{
    if (snap.state == 2 && snap.vfs_backing == core::Process::kLinuxFdBackingRamVol)
    {
        PutStat(st, 0100644u, 3, 0x300);
        return true;
    }
    if (snap.state == 2 && snap.vfs_backing == core::Process::kLinuxFdBackingFat32)
    {
        PutStat(st, 0100644u, 1, snap.first_cluster);
        return true;
    }
    if (snap.state == 2 && snap.vfs_backing == core::Process::kLinuxFdBackingDuetFs)
    {
        // The node's stored mode while the fd still owns the node id
        // (generation 0 here), else the default.
        const DuetNode* node = snap.vfs_generation == 0 ? DuetById(snap.first_cluster) : nullptr;
        PutStat(st, 0100000u | (node != nullptr ? DuetPerm(*node) : 0644u), 5, snap.first_cluster);
        return true;
    }
    if (snap.state == 2 && snap.vfs_backing == core::Process::kLinuxFdBackingExt4)
    {
        PutStat(st, 0100444u, 6, snap.first_cluster);
        return true;
    }
    if (snap.state == 2 && snap.vfs_backing == core::Process::kLinuxFdBackingNtfs)
    {
        PutStat(st, 0100444u, 7, snap.first_cluster);
        return true;
    }
    if (snap.state == 11)
    {
        PutStat(st, 040755u, 0, 0xB000ull + snap.first_cluster);
        return true;
    }
    if (snap.state == 3 || snap.state == 4)
    {
        PutStat(st, 010600u, 0, 0x5000ull + snap.first_cluster);
        return true;
    }
    return false;
}

// FAT32 stat as StatFat32Path.
void PutFatStat(u8* st, u32 mode, const LinuxFileId& id)
{
    PutStat(st, mode, id.dev, id.ino);
}

i64 StatFat32(u32 vol, const char* leaf, u8* st)
{
    const fs::fat32::Volume* v = fs::fat32::Fat32Volume(vol);
    if (v == nullptr)
        return kENOENT;
    if (leaf[0] == '\0' || (leaf[0] == '/' && leaf[1] == '\0'))
    {
        PutFatStat(st, 040755u, LinuxFat32RootId(vol, v->root_cluster));
        return 0;
    }
    fs::fat32::DirEntry e{};
    if (!fs::fat32::Fat32LookupPath(v, leaf, &e))
        return kENOENT;
    PutFatStat(st, (e.attributes & 0x10) ? 040755u : 0100644u, LinuxFat32FileId(vol, e));
    return 0;
}

bool LinuxIsVirtualPath(const core::Process*, const char* canon)
{
    if (canon == nullptr)
        return false;
    return std::strcmp(canon, "/dev/null") == 0 || std::strcmp(canon, "/dev") == 0 ||
           std::strcmp(canon, "/proc/self/fd/3") == 0 || std::strncmp(canon, "/sys/fs/cgroup/", 15) == 0;
}

// LinuxStatCanonicalPath in the real order: the virtual /dev, /proc and
// cgroup objects first (before any mount lookup), then the mapped backends,
// then the embedded ramfs, then the legacy /disk/0 view. Modes and stat
// identities are the real ones: RamVol / FAT32 files 0644 and directories
// 0755, an unfollowed symlink 0777, DuetFS nodes their stored mode (st_dev
// 5, st_ino the node id).
i64 LinuxStatCanonicalPath(core::Process* p, const char* canon, bool follow_final, u8* st)
{
    if (std::strcmp(canon, "/dev/null") == 0)
    {
        PutStat(st, 020666u, 0, 0x101);
        return 0;
    }
    if (std::strcmp(canon, "/dev") == 0)
    {
        PutStat(st, 040755u, 2, 0x280);
        return 0;
    }
    if (std::strcmp(canon, "/proc/self/fd/3") == 0)
    {
        core::LinuxFdAcquired acq{};
        if (!core::LinuxFdAcquire(p, 3, 0, &acq))
            return kENOENT;
        const bool ok = LinuxFillStatFromSnapshot(p, acq.snapshot, st);
        core::LinuxFdAcquiredRelease(&acq);
        return ok ? 0 : kENOENT;
    }
    if (std::strncmp(canon, "/sys/fs/cgroup/", 15) == 0)
    {
        PutStat(st, 040755u, 10, 0x9000);
        return 0;
    }
    if (g_pivot_ramvol_root)
    {
        if (fs::routing::IsKernelPrivateRamVolPath(canon))
            return kEACCES;
        std::string piv = std::string("/pivot") + canon;
        bool is_dir = false;
        if (!fs::RamVolStat(piv.c_str(), nullptr, &is_dir, nullptr))
            return kENOENT;
        PutStat(st, is_dir ? 040755u : 0100644u, 3, 0x300);
        return 0;
    }
    if (std::strncmp(canon, "/tmp/", 5) == 0)
    {
        if (!follow_final && fs::RamVolIsSymlink(canon))
        {
            PutStat(st, 0120777u, 3, 0x310);
            return 0;
        }
        bool is_dir = false;
        if (!fs::RamVolStat(canon, nullptr, &is_dir, nullptr))
            return kENOENT;
        PutStat(st, is_dir ? 040755u : 0100644u, 3, 0x300);
        return 0;
    }
    fs::VfsBackendTarget mapped{};
    if (fs::VfsMapPathForProcess(p, canon, 256, &mapped) && mapped.backend != fs::VfsBackend::Ramfs)
    {
        if (mapped.backend == fs::VfsBackend::Fat32)
            return StatFat32(mapped.handle, mapped.backend_path + 1, st);
        if (mapped.backend == fs::VfsBackend::Ext4 || mapped.backend == fs::VfsBackend::Ntfs)
        {
            const bool is_ext4 = mapped.backend == fs::VfsBackend::Ext4;
            const std::map<std::string, bool>& nodes = is_ext4 ? g_ext4_nodes : g_ntfs_nodes;
            auto it = nodes.find(canon);
            if (it == nodes.end())
                return kENOENT;
            PutStat(st, it->second ? 040755u : 0100444u, is_ext4 ? 6 : 7, 7);
            return 0;
        }
        if (mapped.backend == fs::VfsBackend::DuetFs)
        {
            auto it = g_duet_nodes.find(mapped.backend_path);
            if (it == g_duet_nodes.end())
                return kENOENT;
            PutStat(st, (it->second.dir ? 040000u : 0100000u) | DuetPerm(it->second), 5, it->second.id);
            return 0;
        }
        auto it = g_exfat_nodes.find(canon);
        if (it == g_exfat_nodes.end())
            return kENOENT;
        PutStat(st, it->second ? 040755u : 0100444u, 8, 7);
        return 0;
    }
    if (std::strcmp(canon, "/") == 0 || std::strcmp(canon, "/proc/dumps") == 0)
    {
        PutStat(st, canon[1] == '\0' ? 040755u : 0100555u, 4, 0x400);
        return 0;
    }
    if (!g_fat_mount_visible)
        return kENOENT;
    return StatFat32(0, StripFatPrefix(canon), st);
}

#include "fuchmod_strip_fat_prefix.inc"

namespace
{
// syscall_fs_mut.cpp's file-local constants (same values).
[[maybe_unused]] constexpr u64 kAtSymlinkNofollow = 0x100;
[[maybe_unused]] constexpr u64 kAtEmptyPath = 0x1000;
[[maybe_unused]] constexpr u32 kOwnerUnchanged = 0xFFFFFFFFu;
[[maybe_unused]] constexpr i64 kUtimeNow = (i64{1} << 30) - 1;
[[maybe_unused]] constexpr i64 kUtimeOmit = (i64{1} << 30) - 2;
[[maybe_unused]] constexpr u32 kStatIfmt = 0170000;
[[maybe_unused]] constexpr u32 kStatIflnk = 0120000;

#include "fumodes_mut_path_len.inc"
#include "fumodes_copy_mut_path.inc"
#include "w3ubd_resolve_ramvol_for_mutation.inc"

#include "w3ubd_require_fs_write.inc"
#include "w3ubd_publish_ramvol.inc"
#include "fumodes_resolve_duetfs_for_mutation.inc"
#include "fumodes_publish_duetfs.inc"
#include "w3ubd_stat_mode_of.inc"
#include "w3ubd_chmod_unstored_error.inc"
#include "w3ubd_chown_request_error.inc"
#include "w3ubd_utimens_timespec_error.inc"
#include "w3ubd_utimes_timeval_error.inc"
#include "w3ubd_ramvol_chmod_errno.inc"
#include "fuchmod_stat_u64_at.inc"
#include "fuchmod_stat_is_fat32_node.inc"
#include "fuchmod_resolve_modeless_fat.inc"
#include "fuchmod_modeless_fat_fd.inc"
#include "c6_stat_is_ro_tier.inc"
#include "c6_ro_tier_fd.inc"
#include "fumodes_resolve_duetfs_chmod_target.inc"
#include "fumodes_duetfs_chmod_errno.inc"
#include "fumodes_duetfs_chmod_path.inc"
#include "fumodes_duetfs_chmod_fd.inc"
#include "fumodes_chmod_canonical.inc"
#include "w3ubd_chmod_canonical_at.inc"
#include "fumodes_mknod_canonical_at.inc"
#include "w3ubd_chown_canonical_at.inc"
#include "w3ubd_touch_canonical_at.inc"
#include "l10_touch_fd.inc"

// syscall_file.cpp's open(2) flag constants (file-local there, same values).
[[maybe_unused]] constexpr u64 kO_CREAT = 0x40;
[[maybe_unused]] constexpr u64 kO_DIRECTORY = 0x10000;
#include "fumodes_str_len.inc"
#include "fumodes_duetfs_open_create.inc"
} // namespace
#include "fumodes_ro_create_error.inc"

#include "w3ubd_do_fchmodat.inc"
#include "w3ubd_do_fchmodat2.inc"
#include "w3ubd_do_chmod.inc"
#include "l10_do_umask.inc"
#include "w3ubd_do_fchmod.inc"
#include "w3ubd_do_fchownat.inc"
#include "w3ubd_do_chown.inc"
#include "w3ubd_do_fchown.inc"
#include "w3ubd_do_lchown.inc"
#include "w3ubd_do_utimensat.inc"
#include "w3ubd_do_futimesat.inc"
#include "w3ubd_do_utimes.inc"
#include "w3ubd_do_utime.inc"
#include "fumodes_do_mknod.inc"
#include "fumodes_do_mknodat.inc"

bool TestResolveRamVolForMutation(const core::Process* p, const char* canon, char (&out_abs)[256],
                                  bool* out_private_denied)
{
    return ResolveRamVolForMutation(p, canon, out_abs, out_private_denied);
}
} // namespace duetos::subsystems::linux::internal

// ------------------------------------------------------------------ tests

namespace
{
using namespace duetos::subsystems::linux::internal;

u64 RamUsed()
{
    u64 used = 0;
    fs::RamVolStats(&used, nullptr);
    return used;
}

std::size_t LiveFrames()
{
    std::lock_guard<std::mutex> g(g_frames_mu);
    return g_frames.size();
}

// B23: a grow that runs out of frames part-way gives back the frames it
// took; the file keeps its size and bytes, the quota charge is unchanged.
void TestFailedGrowGivesFramesBack()
{
    EXPECT_EQ(fs::RamVolWrite("/tmp/b23", 0, "abc", 3), 3);
    const u64 used0 = RamUsed();
    const std::size_t frames0 = LiveFrames();
    static u8 big[5 * 4096];
    g_frame_budget = 2; // the write needs 4 more frames; the 3rd fails
    EXPECT_EQ(fs::RamVolWrite("/tmp/b23", 0, big, sizeof(big)), -1);
    EXPECT_EQ(RamUsed(), used0);
    EXPECT_EQ(LiveFrames(), frames0);
    g_frame_budget = 2;
    EXPECT_FALSE(fs::RamVolTruncate("/tmp/b23", sizeof(big)));
    EXPECT_EQ(RamUsed(), used0);
    EXPECT_EQ(LiveFrames(), frames0);
    u64 sz = 0;
    EXPECT_TRUE(fs::RamVolStat("/tmp/b23", &sz, nullptr, nullptr));
    EXPECT_EQ(sz, 3ull);
    char back[3] = {};
    EXPECT_EQ(fs::RamVolRead("/tmp/b23", 0, back, 3), 3);
    EXPECT_EQ(std::memcmp(back, "abc", 3), 0);
    g_frame_budget = -1;
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/b23"));
}

// B23: a write or append that would create its file and then fails leaves
// no (empty) file behind.
void TestFailedCreatingWriteLeavesNoFile()
{
    const u64 used0 = RamUsed();
    g_frame_budget = 0;
    EXPECT_EQ(fs::RamVolWrite("/tmp/b23-new", 0, "x", 1), -1);
    EXPECT_FALSE(fs::RamVolStat("/tmp/b23-new", nullptr, nullptr, nullptr));
    EXPECT_EQ(fs::RamVolAppend("/tmp/b23-app", "x", 1), -1);
    EXPECT_FALSE(fs::RamVolStat("/tmp/b23-app", nullptr, nullptr, nullptr));
    g_frame_budget = -1;
    EXPECT_EQ(RamUsed(), used0);
    // An existing file stays when a write into it fails.
    EXPECT_TRUE(fs::RamVolCreate("/tmp/b23-keep"));
    g_frame_budget = 0;
    EXPECT_EQ(fs::RamVolWrite("/tmp/b23-keep", 0, "x", 1), -1);
    g_frame_budget = -1;
    EXPECT_TRUE(fs::RamVolStat("/tmp/b23-keep", nullptr, nullptr, nullptr));
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/b23-keep"));
}

#ifndef W3UBD_RED_HEAD
// B22: exclusive create never adopts an existing name.
void TestExclusiveCreate()
{
    u64 id = 0;
    EXPECT_TRUE(fs::RamVolCreateExclusive("/tmp/x", &id) == fs::RamVolCreateStatus::Created);
    EXPECT_NE(id, 0ull);
    EXPECT_EQ(fs::RamVolNodeIdOf("/tmp/x"), id);
    EXPECT_EQ(fs::RamVolWrite("/tmp/x", 0, "keep", 4), 4);
    u64 again = 7;
    EXPECT_TRUE(fs::RamVolCreateExclusive("/tmp/x", &again) == fs::RamVolCreateStatus::Exists);
    EXPECT_EQ(again, 0ull);
    u64 sz = 0;
    EXPECT_TRUE(fs::RamVolStat("/tmp/x", &sz, nullptr, nullptr));
    EXPECT_EQ(sz, 4ull); // untouched
    EXPECT_TRUE(fs::RamVolCreateExclusive("/tmp", nullptr) == fs::RamVolCreateStatus::Exists);
    EXPECT_TRUE(fs::RamVolCreateExclusive("/tmp/nodir/x", nullptr) == fs::RamVolCreateStatus::NotFound);
    EXPECT_TRUE(fs::RamVolCreateExclusive("/tmp/x/y", nullptr) == fs::RamVolCreateStatus::NotFound);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/x"));
}

// B22: racing exclusive creators of one name: exactly one Created each time.
void TestExclusiveCreateRace()
{
    constexpr int kThreads = 6;
    constexpr std::size_t kNames = 300;
    std::vector<std::atomic<int>> created(kNames);
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [&]
            {
                for (std::size_t i = 0; i < kNames; ++i)
                {
                    const std::string name = "/tmp/race" + std::to_string(i);
                    if (fs::RamVolCreateExclusive(name.c_str(), nullptr) == fs::RamVolCreateStatus::Created)
                        created[i].fetch_add(1);
                }
            });
    }
    for (std::thread& th : threads)
        th.join();
    int wrong = 0;
    for (std::size_t i = 0; i < kNames; ++i)
    {
        if (created[i].load() != 1)
            ++wrong;
        (void)fs::RamVolUnlink(("/tmp/race" + std::to_string(i)).c_str());
    }
    EXPECT_EQ(wrong, 0);
}

// B45: chmod on RamVol stores the permission bits (path and fd forms),
// publishes IN_ATTRIB, and refuses sealed files and symlinks.
void TestRamVolChmodStores()
{
    g_events.clear();
    EXPECT_TRUE(fs::RamVolCreate("/tmp/m"));
    u32 mode = 0;
    EXPECT_TRUE(fs::RamVolMode("/tmp/m", &mode));
    EXPECT_EQ(mode, 0644u);
    EXPECT_EQ(DoChmod(P("/tmp/m"), 0100755), 0);
    EXPECT_TRUE(fs::RamVolMode("/tmp/m", &mode));
    EXPECT_EQ(mode, 0755u);
    EXPECT_EQ(g_events.size(), 1u);
    if (!g_events.empty())
    {
        EXPECT_STREQ(g_events[0].path.c_str(), "/tmp/m");
        EXPECT_EQ(g_events[0].mask, fs::FsWatchMask::kAttrib);
    }
    // fchmodat has no flags: a stray r10 is ignored.
    EXPECT_EQ(DoFchmodat(kAtFdCwd, P("/tmp/m"), 0600, 0x102), 0);
    EXPECT_TRUE(fs::RamVolMode("/tmp/m", &mode));
    EXPECT_EQ(mode, 0600u);
    // fchmodat2 validates its flags before touching anything.
    EXPECT_EQ(DoFchmodat2(kAtFdCwd, P("/tmp/m"), 0700, 0x2), kEINVAL);
    EXPECT_TRUE(fs::RamVolMode("/tmp/m", &mode));
    EXPECT_EQ(mode, 0600u);
    EXPECT_TRUE(fs::RamVolSymlink("/tmp/l", "/tmp/m"));
    EXPECT_EQ(DoFchmodat2(kAtFdCwd, P("/tmp/l"), 0644, kAtSymlinkNofollow), kEOPNOTSUPP);
    EXPECT_TRUE(fs::RamVolCreate("/tmp/s"));
    EXPECT_TRUE(fs::RamVolSeal("/tmp/s"));
    EXPECT_EQ(DoChmod(P("/tmp/s"), 0600), kEPERM);
    EXPECT_EQ(DoChmod(P("/tmp/none"), 0600), kENOENT);
    EXPECT_TRUE(fs::RamVolCreate("/tmp/kpriv"));
    EXPECT_EQ(DoChmod(P("/tmp/kpriv"), 0600), kEACCES); // kernel-private
    g_has_fs_write = false;
    EXPECT_EQ(DoChmod(P("/tmp/m"), 0644), kEACCES);
    g_has_fs_write = true;
    // fd form: updates RamVol mode AND advances ctime while keeping atime/mtime.
    {
        fs::file_times::FileTimesKey k{};
        EXPECT_TRUE(LinuxFileTimesKey(&g_proc, "/tmp/m", &k));
        const u64 orig_a = LinuxTimespecToFiletime(1500000000, 0);
        const u64 orig_m = LinuxTimespecToFiletime(1510000000, 0);
        const u64 orig_c = LinuxTimespecToFiletime(1520000000, 0);
        EXPECT_TRUE(fs::file_times::Replace(k, fs::file_times::FileTimes{orig_c, orig_a, orig_m}));
        g_fd = core::Process::LinuxFd{};
        g_fd.state = 2;
        g_fd.vfs_backing = core::Process::kLinuxFdBackingRamVol;
        g_fd.vfs_object = fs::RamVolNodeIdOf("/tmp/m");
        std::strcpy(g_fd.path, "/tmp/m");
        std::strcpy(g_fd.times_path, "/tmp/m");
        EXPECT_EQ(DoFchmod(3, 0640), 0);
        EXPECT_TRUE(fs::RamVolMode("/tmp/m", &mode));
        EXPECT_EQ(mode, 0640u);
        fs::file_times::FileTimes after{};
        EXPECT_TRUE(fs::file_times::Get(k, &after));
        EXPECT_EQ(after.last_access, orig_a);
        EXPECT_EQ(after.last_write, orig_m);
        EXPECT_EQ(after.creation, LinuxUnixNsToFiletime(g_realtime_ns));
        LinuxFileTimesForget(&g_proc, "/tmp/m");
    }
    g_fd = core::Process::LinuxFd{};
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/l"));
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/m"));
}
#endif

// st_mode LinuxStatCanonicalPath reports for `path` (0 when it fails).
u32 StatModeAt(const char* path)
{
    u8 st[144];
    return LinuxStatCanonicalPath(&g_proc, path, true, st) == 0 ? StatModeOf(st) : 0u;
}

// Back to the image as mkfs left it: no stored modes, no extra nodes.
void ResetDuetVolume()
{
    g_duet_nodes.clear();
    g_duet_nodes["/"] = DuetNode{true, 0, 0};
    g_duet_nodes["/f"] = DuetNode{false, 7, 0};
    g_duet_nodes["/d"] = DuetNode{true, 8, 0};
    g_duet_device_ro = false;
    g_duet_set_mode_calls = 0;
}

// fu-modes (owner decision 2026-12-13): DuetFS stores permission bits, so
// chmod there stores mode & 07777 and stat reports it. This test used to
// pin B45's rule for DuetFS (only the reported mode succeeds, anything else
// EPERM); every expectation marked "was EPERM" flipped with that decision.
// Objects that store nothing (a pipe here) keep the B45 rule.
void TestDuetFsChmodStores()
{
    ResetDuetVolume();
    g_events.clear();
    // Unchanged: the reported mode (file-type bits ignored) succeeds.
    EXPECT_EQ(DoChmod(P("/duet/f"), 0644), 0);
    EXPECT_EQ(DoChmod(P("/duet/f"), 0100644), 0);
    // Was EPERM: a new mode is stored and stat reports it.
    EXPECT_EQ(DoChmod(P("/duet/f"), 0755), 0); // install -m755, pip scripts
    EXPECT_EQ(StatModeAt("/duet/f"), 0100755u);
    EXPECT_EQ(DoChmod(P("/duet/f"), 0600), 0);
    EXPECT_EQ(StatModeAt("/duet/f"), 0100600u);
    // Was EPERM: setuid / setgid / sticky are stored too.
    EXPECT_EQ(DoFchmodat(kAtFdCwd, P("/duet/f"), 04644, 0), 0);
    EXPECT_EQ(StatModeAt("/duet/f"), 0104644u);
    // The file type never changes: only mode & 07777 reaches the node.
    EXPECT_EQ(DoChmod(P("/duet/f"), 0170755), 0);
    EXPECT_EQ(StatModeAt("/duet/f"), 0100755u);
    // Directories: 0755 unchanged; was EPERM: 0700 and the sticky bit.
    EXPECT_EQ(DoFchmodat2(kAtFdCwd, P("/duet/d"), 0755, 0), 0);
    EXPECT_EQ(DoFchmodat2(kAtFdCwd, P("/duet/d"), 0700, 0), 0);
    EXPECT_EQ(StatModeAt("/duet/d"), 040700u);
    EXPECT_EQ(DoChmod(P("/duet/d"), 01777), 0);
    EXPECT_EQ(StatModeAt("/duet/d"), 041777u);
    EXPECT_EQ(DoChmod(P("/duet/none"), 0644), kENOENT); // unchanged
    // Every store published IN_ATTRIB on the volume-relative path.
    u32 attrib_f = 0;
    u32 attrib_d = 0;
    for (const WatchEvent& e : g_events)
    {
        EXPECT_EQ(e.mask, fs::FsWatchMask::kAttrib);
        attrib_f += e.path == "/f" ? 1u : 0u;
        attrib_d += e.path == "/d" ? 1u : 0u;
    }
    EXPECT_EQ(attrib_f, 6u);
    EXPECT_EQ(attrib_d, 3u);
    // kCapFsWrite is still required; nothing is stored without it.
    g_has_fs_write = false;
    EXPECT_EQ(DoChmod(P("/duet/f"), 0700), kEACCES);
    g_has_fs_write = true;
    EXPECT_EQ(StatModeAt("/duet/f"), 0100755u);
    // New: a read-only mount or a read-only device is EROFS, nothing stored.
    EXPECT_EQ(DoChmod(P("/duetro/f"), 0700), kEROFS);
    g_duet_device_ro = true;
    EXPECT_EQ(DoChmod(P("/duet/f"), 0700), kEROFS);
    g_duet_device_ro = false;
    EXPECT_EQ(StatModeAt("/duet/f"), 0100755u);
    // fd form: the fd names its node by id (st_ino 7).
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 2;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingDuetFs;
    g_fd.vfs_volume = 1;
    g_fd.vfs_block_gen = 1;
    g_fd.first_cluster = 7;
    std::strcpy(g_fd.path, "/duet/f");
    {
        fs::file_times::FileTimesKey k{};
        EXPECT_TRUE(LinuxFileTimesKey(&g_proc, "/duet/f", &k));
        const u64 orig_a = LinuxTimespecToFiletime(1550000000, 0);
        const u64 orig_m = LinuxTimespecToFiletime(1560000000, 0);
        const u64 orig_c = LinuxTimespecToFiletime(1570000000, 0);
        EXPECT_TRUE(fs::file_times::Replace(k, fs::file_times::FileTimes{orig_c, orig_a, orig_m}));
        EXPECT_EQ(DoFchmod(3, 0755), 0); // the reported mode, unchanged
        EXPECT_EQ(DoFchmod(3, 0640), 0); // was EPERM
        fs::file_times::FileTimes after{};
        EXPECT_TRUE(fs::file_times::Get(k, &after));
        EXPECT_EQ(after.last_access, orig_a);
        EXPECT_EQ(after.last_write, orig_m);
        EXPECT_EQ(after.creation, LinuxUnixNsToFiletime(g_realtime_ns));
        LinuxFileTimesForget(&g_proc, "/duet/f");
    }
    EXPECT_EQ(StatModeAt("/duet/f"), 0100640u);
    // A node id the fd no longer owns (file unlinked, id retired) is never
    // touched.
    const u32 calls = g_duet_set_mode_calls;
    g_fd.vfs_generation = 1;
    EXPECT_EQ(DoFchmod(3, 0700), kEIO);
    EXPECT_EQ(g_duet_set_mode_calls, calls);
    EXPECT_EQ(StatModeAt("/duet/f"), 0100640u);
    // Directory fd on DuetFS: judged by its path; was EPERM.
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 11;
    std::strcpy(g_fd.path, "/duet/d");
    EXPECT_EQ(DoFchmod(3, 0711), 0);
    EXPECT_EQ(StatModeAt("/duet/d"), 040711u);
    std::strcpy(g_fd.path, "/duetro/d");
    EXPECT_EQ(DoFchmod(3, 0700), kEROFS);
    // A pipe stores nothing: B45 unchanged (only its reported 0600).
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 3;
    EXPECT_EQ(DoFchmod(3, 0600), 0);
    EXPECT_EQ(DoFchmod(3, 0644), kEPERM);
    g_fd = core::Process::LinuxFd{};
    EXPECT_EQ(DoFchmod(3, 0644), kEBADF);
    EXPECT_EQ(DoFchmod(16, 0644), kEBADF);
    ResetDuetVolume();
}

// fu-modes: mknod of a regular file (type S_IFREG or 0) on DuetFS creates it
// with mode & 07777 & ~umask (022) stored. Special files and other backends
// stay EPERM, as before.
void TestMknodRegularOnDuetFs()
{
    ResetDuetVolume();
    g_events.clear();
    EXPECT_EQ(DoMknod(P("/duet/n1"), 0100666, 0), 0);
    EXPECT_EQ(StatModeAt("/duet/n1"), 0100644u);
    EXPECT_EQ(DoMknodat(kAtFdCwd, P("/duet/n2"), 0751, 0), 0); // type 0 = regular
    EXPECT_EQ(StatModeAt("/duet/n2"), 0100751u);
    EXPECT_EQ(DoMknod(P("/duet/d/n3"), 0104777, 0), 0);
    EXPECT_EQ(StatModeAt("/duet/d/n3"), 0104755u);
    EXPECT_EQ(g_events.size(), 3u);
    if (!g_events.empty())
    {
        EXPECT_STREQ(g_events[0].path.c_str(), "/n1");
        EXPECT_EQ(g_events[0].mask, fs::FsWatchMask::kCreate);
    }
    EXPECT_EQ(DoMknod(P("/duet/n1"), 0100644, 0), kEEXIST);
    EXPECT_EQ(DoMknod(P("/duet/nodir/x"), 0100644, 0), kENOENT);
    EXPECT_EQ(DoMknod(P("/duetro/n4"), 0100644, 0), kEROFS);
    g_duet_device_ro = true;
    EXPECT_EQ(DoMknod(P("/duet/n4"), 0100644, 0), kEROFS);
    g_duet_device_ro = false;
    // FIFO, block device and directory types are refused before any lookup.
    EXPECT_EQ(DoMknod(P("/duet/fifo"), 010644, 0), kEPERM);
    EXPECT_EQ(DoMknodat(kAtFdCwd, P("/duet/blk"), 060660, 0x0801), kEPERM);
    EXPECT_EQ(DoMknod(P("/duet/dir"), 040755, 0), kEPERM);
    // Regular files elsewhere: no mknod path (RamVol, FAT32).
    EXPECT_EQ(DoMknod(P("/tmp/n"), 0100644, 0), kEPERM);
    EXPECT_EQ(DoMknod(P("/fat/n"), 0100644, 0), kEPERM);
    g_has_fs_write = false;
    EXPECT_EQ(DoMknod(P("/duet/n5"), 0100644, 0), kEACCES);
    g_has_fs_write = true;
    EXPECT_EQ(DoMknod(kBadUser, 0100644, 0), kEFAULT);
    EXPECT_EQ(g_duet_nodes.count("/fifo") + g_duet_nodes.count("/blk") + g_duet_nodes.count("/dir") +
                  g_duet_nodes.count("/n4") + g_duet_nodes.count("/n5"),
              0u);
    ResetDuetVolume();
}

// fu-modes review: a create on a read-only DuetFS mapping (/duetro) or a
// read-only device fails as Linux's filename_create (mknod, mkdir) and
// lookup_open (open(O_CREAT)) do: the parent walk's error first, then EEXIST
// for an existing name (mknod; open leaves that to O_EXCL), then EROFS.
// Nothing is created and nothing is published.
void TestDuetFsReadOnlyCreateOrder()
{
    ResetDuetVolume();
    g_events.clear();
    // mknod: an existing name is EEXIST before EROFS (was EROFS).
    EXPECT_EQ(DoMknod(P("/duetro/f"), 0100644, 0), kEEXIST);
    EXPECT_EQ(DoMknod(P("/duetro/d"), 0100644, 0), kEEXIST);
    EXPECT_EQ(DoMknod(P("/duetro/nodir/x"), 0100644, 0), kENOENT);
    EXPECT_EQ(DoMknod(P("/duetro/f/x"), 0100644, 0), kENOTDIR);
    EXPECT_EQ(DoMknod(P("/duetro/new"), 0100644, 0), kEROFS);
    g_duet_device_ro = true;
    EXPECT_EQ(DoMknod(P("/duet/f"), 0100644, 0), kEEXIST);
    EXPECT_EQ(DoMknod(P("/duet/d/x"), 0100644, 0), kEROFS);
    g_duet_device_ro = false;

    // open(O_CREAT) of a name that does not resolve (was: created on the
    // read-only mapping).
    constexpr u64 kOWronly = 1;
    fs::VfsBackendTarget ro{};
    ro.backend = fs::VfsBackend::DuetFs;
    ro.handle = 1;
    ro.expected_block_generation = 1;
    ro.read_only = true;
    fs::VfsNode vnode{};
    std::strcpy(ro.backend_path, "/new");
    EXPECT_EQ(LinuxDuetFsOpenCreate(&g_proc, ro, kO_CREAT | kOWronly, 0644, &vnode), kEROFS);
    std::strcpy(ro.backend_path, "/nodir/x");
    EXPECT_EQ(LinuxDuetFsOpenCreate(&g_proc, ro, kO_CREAT | kOWronly, 0644, &vnode), kENOENT);
    std::strcpy(ro.backend_path, "/f/x");
    EXPECT_EQ(LinuxDuetFsOpenCreate(&g_proc, ro, kO_CREAT | kOWronly, 0644, &vnode), kENOTDIR);
    std::strcpy(ro.backend_path, "/new");
    EXPECT_EQ(LinuxDuetFsOpenCreate(&g_proc, ro, kOWronly, 0644, &vnode), kENOENT); // no O_CREAT
    fs::VfsBackendTarget rw = ro;
    rw.read_only = false;
    g_duet_device_ro = true;
    EXPECT_EQ(LinuxDuetFsOpenCreate(&g_proc, rw, kO_CREAT | kOWronly, 0644, &vnode), kEROFS);
    g_duet_device_ro = false;
    EXPECT_TRUE(vnode.backend != fs::VfsBackend::DuetFs);
    EXPECT_EQ(g_duet_nodes.count("/new") + g_duet_nodes.count("/x") + g_duet_nodes.count("/d/x"), 0u);
    EXPECT_EQ(g_events.size(), 0u);

    // Writable: created with mode & 07777 & ~022, and the vnode carries the
    // mode so the open's later stat needs no second volume open.
    EXPECT_EQ(LinuxDuetFsOpenCreate(&g_proc, rw, kO_CREAT | kOWronly, 04777, &vnode), 0);
    EXPECT_EQ(StatModeAt("/duet/new"), 0104755u);
    EXPECT_TRUE(vnode.backend == fs::VfsBackend::DuetFs);
    EXPECT_TRUE(vnode.duetfs_mode_known);
    EXPECT_EQ(vnode.duetfs_mode, 04755u);
    EXPECT_EQ(vnode.duetfs_node_id, g_duet_nodes["/new"].id);
    EXPECT_EQ(g_events.size(), 1u);
    ResetDuetVolume();
}

// fu-modes review: fchmod of a directory fd whose directory was removed
// succeeds, as on Linux (the inode lives on for the fd); was ENOENT.
void TestFchmodRemovedDirectoryFd()
{
    ResetDuetVolume();
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 11;
    std::strcpy(g_fd.path, "/duet/gone");
    EXPECT_EQ(DoFchmod(3, 0700), 0);
    EXPECT_EQ(g_duet_nodes.count("/gone"), 0u);
    std::strcpy(g_fd.path, "/tmp/gone");
    EXPECT_EQ(DoFchmod(3, 0700), 0);
    g_fd = core::Process::LinuxFd{};
    ResetDuetVolume();
}

// fu-modes: the permission bits the Linux create paths give a node on a
// filesystem that stores modes (open(O_CREAT) / mknod / mkdir): the request
// masked by S_IALLUGO (mkdir: S_IRWXUGO | S_ISVTX) and by umask 022.
void TestCreateModeBits()
{
    constexpr u32 kDef = kLinuxDefaultUmask;
    EXPECT_EQ(LinuxCreateModeBits(0666, false, kDef), 0644u);
    EXPECT_EQ(LinuxCreateModeBits(0767, false, kDef), 0745u);
    EXPECT_EQ(LinuxCreateModeBits(0100644, false, kDef), 0644u);
    EXPECT_EQ(LinuxCreateModeBits(07777, false, kDef), 07755u);
    EXPECT_EQ(LinuxCreateModeBits(07777, true, kDef), 01755u);
    EXPECT_EQ(LinuxCreateModeBits(0700, true, kDef), 0700u);
    EXPECT_EQ(LinuxCreateModeBits(0, false, kDef), 0u);
    EXPECT_EQ(LinuxCreateModeBits(0666, false, 077), 0600u);
    EXPECT_EQ(LinuxCreateModeBits(0777, true, 077), 0700u);
    EXPECT_EQ(kDef, 022u);
}

// umask(2) is per-process and reaches every DuetFS create path.
void TestUmaskAppliesToCreates()
{
    ResetDuetVolume();
    g_events.clear();
    g_proc.linux_umask_raw = 0;
    EXPECT_EQ(LinuxProcessUmask(&g_proc), 022u);
    EXPECT_EQ(LinuxUmaskExchange(&g_proc, 077), 022u);
    EXPECT_EQ(LinuxUmaskExchange(&g_proc, 077), 077u);
    EXPECT_EQ(LinuxUmaskExchange(&g_proc, 0177777), 077u); // only 0777 kept
    EXPECT_EQ(LinuxProcessUmask(&g_proc), 0777u);
    EXPECT_EQ(LinuxUmaskExchange(&g_proc, 077), 0777u);
    EXPECT_EQ(DoUmask(0177), 077); // the syscall handler uses the current process
    EXPECT_EQ(DoUmask(077), 0177);

    EXPECT_EQ(DoMknod(P("/duet/u1"), 0100666, 0), 0);
    EXPECT_EQ(StatModeAt("/duet/u1"), 0100600u);
    // MkdirCanonical (too many resolver dependencies to include here) stores
    // LinuxCreateModeBits(mode, true, LinuxProcessUmask(p)).
    EXPECT_EQ(LinuxCreateModeBits(0777, true, LinuxProcessUmask(&g_proc)), 0700u);

    constexpr u64 kOWronly = 1;
    fs::VfsBackendTarget rw{};
    rw.backend = fs::VfsBackend::DuetFs;
    rw.handle = 1;
    rw.expected_block_generation = 1;
    rw.read_only = false;
    std::strcpy(rw.backend_path, "/u3");
    fs::VfsNode vnode{};
    EXPECT_EQ(LinuxDuetFsOpenCreate(&g_proc, rw, kO_CREAT | kOWronly, 0666, &vnode), 0);
    EXPECT_TRUE(vnode.duetfs_mode_known);
    EXPECT_EQ(vnode.duetfs_mode, 0600u);

    // umask 0: the requested bits survive.
    EXPECT_EQ(LinuxUmaskExchange(&g_proc, 0), 077u);
    EXPECT_EQ(LinuxProcessUmask(&g_proc), 0u);
    EXPECT_EQ(DoMknod(P("/duet/u2"), 0100666, 0), 0);
    EXPECT_EQ(StatModeAt("/duet/u2"), 0100666u);

    g_proc.linux_umask_raw = 0;
    ResetDuetVolume();
}

// A fork child copies the parent's mask, including an explicit 0.
void TestUmaskForkInherit()
{
    core::Process parent{};
    core::Process child{};
    (void)LinuxUmaskExchange(&parent, 077);
    LinuxUmaskInheritForFork(&parent, &child);
    EXPECT_EQ(LinuxProcessUmask(&child), 077u);
    (void)LinuxUmaskExchange(&parent, 002);
    EXPECT_EQ(LinuxProcessUmask(&child), 077u); // a copy, not shared
    (void)LinuxUmaskExchange(&parent, 0);
    core::Process child0{};
    LinuxUmaskInheritForFork(&parent, &child0);
    EXPECT_EQ(LinuxProcessUmask(&child0), 0u); // explicit 0 kept
    core::Process fresh_parent{};
    core::Process child1{};
    LinuxUmaskInheritForFork(&fresh_parent, &child1);
    EXPECT_EQ(LinuxProcessUmask(&child1), 022u);
    LinuxUmaskInheritForFork(nullptr, &child1); // no crash, unchanged
    EXPECT_EQ(LinuxProcessUmask(&child1), 022u);
}

// fu-chmod: FAT32 / exFAT keep no mode or owner, so chmod and chown there
// succeed and change nothing (vfat `quiet`), whatever the request; a
// read-only volume or mount is EROFS; the target must still exist and
// kCapFsWrite is still required. The backend decision is the real
// ResolveModelessFatForMutation: mapped FAT32 / exFAT targets and the
// legacy /disk/0 view.
void TestFatChmodChownQuiet()
{
    // Legacy /disk/0 view: no mount claims the path.
    EXPECT_EQ(DoChmod(P("/fat/f"), 0755), 0); // install -m755
    EXPECT_EQ(DoChmod(P("/fat/f"), 0600), 0);
    EXPECT_EQ(DoChmod(P("/fat/f"), 0644), 0);
    EXPECT_EQ(DoChmod(P("/HELLO.TXT"), 0700), 0); // empty file, no cluster
    EXPECT_EQ(DoFchmodat(kAtFdCwd, P("/fat/f"), 04755, 0), 0);
    EXPECT_EQ(DoFchmodat2(kAtFdCwd, P("/fat/d"), 0700, 0), 0);
    EXPECT_EQ(DoFchmodat2(kAtFdCwd, P("/fat/f"), 0700, 0x2), kEINVAL); // flags still validated
    EXPECT_EQ(DoChmod(P("/fat/none"), 0755), kENOENT);
    EXPECT_EQ(DoChown(P("/fat/f"), 1000, 1000), 0); // tar as root, cp -p
    EXPECT_EQ(DoLchown(P("/fat/f"), 5, 0xFFFFFFFFull), 0);
    EXPECT_EQ(DoFchownat(kAtFdCwd, P("/fat/f"), 1000, 1000, 0x2), kEINVAL);
    EXPECT_EQ(DoChown(P("/fat/none"), 1000, 0), kENOENT);
    g_fat_volumes[0].read_only = true;
    EXPECT_EQ(DoChmod(P("/fat/f"), 0755), kEROFS);
    EXPECT_EQ(DoChmod(P("/fat/f"), 0644), kEROFS);
    EXPECT_EQ(DoChown(P("/fat/f"), 0, 0), kEROFS);
    g_fat_volumes[0].read_only = false;
    // Mapped FAT32: a file, a directory and the mount root of a writable
    // volume; a read-only volume; a read-only mount of a writable volume.
    EXPECT_EQ(DoChmod(P("/mnt/usb/a.txt"), 0755), 0);
    EXPECT_EQ(DoFchmodat2(kAtFdCwd, P("/mnt/usb/sub"), 0700, 0), 0);
    EXPECT_EQ(DoChmod(P("/mnt/usb"), 0700), 0);
    EXPECT_EQ(DoChown(P("/mnt/usb/a.txt"), 1000, 1000), 0);
    EXPECT_EQ(DoChmod(P("/mnt/usb/none"), 0755), kENOENT);
    EXPECT_EQ(DoChmod(P("/mnt/ro/b.txt"), 0755), kEROFS);
    EXPECT_EQ(DoChmod(P("/mnt/ro/b.txt"), 0644), kEROFS);
    EXPECT_EQ(DoChown(P("/mnt/ro/b.txt"), 0, 0), kEROFS);
    EXPECT_EQ(DoChmod(P("/mnt/romount/a.txt"), 0755), kEROFS);
    // exFAT is read-only through the Linux ABI; a writable mapping is quiet.
    EXPECT_EQ(DoChmod(P("/mnt/ex/f"), 0755), kEROFS);
    EXPECT_EQ(DoChown(P("/mnt/ex/f"), 1000, 1000), kEROFS);
    EXPECT_EQ(DoChmod(P("/mnt/exrw/f"), 0755), 0);
    g_has_fs_write = false;
    EXPECT_EQ(DoChmod(P("/fat/f"), 0755), kEACCES);
    EXPECT_EQ(DoChown(P("/fat/f"), 0, 0), kEACCES);
    g_has_fs_write = true;
    // fd form: a FAT32 file on a writable / read-only volume, exFAT.
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 2;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingFat32;
    g_fd.vfs_volume = 0;
    EXPECT_EQ(DoFchmod(3, 0600), 0); // synfs fchmod(SYNFS.TMP, 0600)
    EXPECT_EQ(DoFchmod(3, 0755), 0);
    EXPECT_EQ(DoFchown(3, 1000, 1000), 0);
    g_fd.vfs_volume = 2;
    EXPECT_EQ(DoFchmod(3, 0755), kEROFS);
    EXPECT_EQ(DoFchown(3, 0, 0), kEROFS);
    // A volume that has gone away refuses writes: fat32.h documents
    // Fat32VolumeIsReadOnly(nullptr) as true, which every FAT32 mutator obeys.
    g_fd.vfs_volume = 7;
    EXPECT_EQ(DoFchmod(3, 0644), kEROFS);
    g_fd.vfs_volume = 0;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingExfat;
    EXPECT_EQ(DoFchmod(3, 0755), kEROFS);
    EXPECT_EQ(DoFchown(3, 0, 0), kEROFS);
    // Directory fds, judged by the path they were opened with.
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 11;
    std::strcpy(g_fd.path, "/fat/d");
    EXPECT_EQ(DoFchmod(3, 0700), 0);
    EXPECT_EQ(DoFchown(3, 1000, 1000), 0);
    std::strcpy(g_fd.path, "/mnt/ro");
    EXPECT_EQ(DoFchmod(3, 0700), kEROFS);
    std::strcpy(g_fd.path, "/fat/d");
    g_has_fs_write = false;
    EXPECT_EQ(DoFchmod(3, 0700), kEACCES);
    EXPECT_EQ(DoFchown(3, 0, 0), kEACCES);
    g_has_fs_write = true;
    g_fd = core::Process::LinuxFd{};
}

// fu-chmod review: the quiet rule covers FAT32 / exFAT objects only. The
// virtual objects stat answers before any mount lookup (/dev/null, /dev,
// cgroup files, /proc/self/fd/N links) and the embedded ramfs keep the B45
// rule (only the reported mode; chown only 0 / -1), even where the legacy
// /disk/0 volume holds a file of the same name. DuetFS stores modes since
// fu-modes and is not quiet either.
void TestQuietIsFatOnly()
{
    ResetDuetVolume();
    EXPECT_EQ(DoChmod(P("/dev/null"), 0600), kEPERM); // vol 0 also holds dev/null
    EXPECT_EQ(DoChmod(P("/dev/null"), 0666), 0);
    EXPECT_EQ(DoChown(P("/dev/null"), 1000, 1000), kEPERM);
    EXPECT_EQ(DoChmod(P("/dev"), 0700), kEPERM);
    EXPECT_EQ(DoChmod(P("/dev"), 0755), 0);
    EXPECT_EQ(DoChown(P("/sys/fs/cgroup/x"), 1000, 1000), kEPERM);
    EXPECT_EQ(DoChmod(P("/sys/fs/cgroup/x"), 0700), kEPERM);
    EXPECT_EQ(DoChmod(P("/proc/dumps"), 0600), kEPERM); // ramfs; vol 0 holds proc/dumps too
    EXPECT_EQ(DoChmod(P("/proc/dumps"), 0555), 0);
    // fu-modes: DuetFS stores modes (was EPERM here), but it is never
    // quiet: chown keeps the owner rule.
    EXPECT_EQ(DoChmod(P("/duet/f"), 0755), 0);
    EXPECT_EQ(StatModeAt("/duet/f"), 0100755u);
    EXPECT_EQ(DoChown(P("/duet/f"), 1000, 0), kEPERM);
    // /proc/self/fd/3 naming a FAT32 file (the same cluster as vol 0 "f"),
    // a DuetFS file, a pipe.
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 2;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingFat32;
    g_fd.first_cluster = 10;
    EXPECT_EQ(DoChmod(P("/proc/self/fd/3"), 0755), kEPERM);
    EXPECT_EQ(DoChmod(P("/proc/self/fd/3"), 0644), 0);
    EXPECT_EQ(DoChown(P("/proc/self/fd/3"), 1000, 1000), kEPERM);
    // A /proc/self/fd/N link to a DuetFS file is judged by the mode stat
    // reports for it (GAP in ChmodCanonical): only that mode succeeds.
    g_fd.vfs_backing = core::Process::kLinuxFdBackingDuetFs;
    EXPECT_EQ(DoChmod(P("/proc/self/fd/3"), 0600), kEPERM);
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 3;
    EXPECT_EQ(DoChmod(P("/proc/self/fd/3"), 0644), kEPERM);
    // A directory fd on a virtual directory.
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 11;
    std::strcpy(g_fd.path, "/dev");
    EXPECT_EQ(DoFchmod(3, 0700), kEPERM);
    EXPECT_EQ(DoFchmod(3, 0755), 0);
    EXPECT_EQ(DoFchown(3, 1000, 1000), kEPERM);
    g_fd = core::Process::LinuxFd{};
}

// B45: no owner model: only 0 or "unchanged" (-1) per id; flags validated.
// (DuetFS here; FAT32 / exFAT are quiet, see TestFatChmodChownQuiet.)
void TestChownOnlyReportedOwner()
{
    EXPECT_EQ(DoChown(P("/duet/f"), 0, 0), 0);
    EXPECT_EQ(DoChown(P("/duet/f"), 0xFFFFFFFFull, 0xFFFFFFFFull), 0);
    EXPECT_EQ(DoChown(P("/duet/f"), ~0ull, 0), 0); // uid_t is 32 bits
    EXPECT_EQ(DoChown(P("/duet/f"), 1000, 0xFFFFFFFFull), kEPERM);
    EXPECT_EQ(DoChown(P("/duet/f"), 0, 1000), kEPERM);
    EXPECT_EQ(DoLchown(P("/duet/f"), 1000, 1000), kEPERM);
    EXPECT_EQ(DoLchown(P("/duet/f"), 0, 0), 0);
    EXPECT_EQ(DoChown(P("/duet/none"), 0, 0), kENOENT);
    EXPECT_EQ(DoFchownat(kAtFdCwd, P("/duet/f"), 0, 0, 0x2), kEINVAL);
    EXPECT_EQ(DoFchownat(kAtFdCwd, P("/duet/f"), 0, 0, kAtSymlinkNofollow), 0);
    EXPECT_EQ(DoFchownat(kAtFdCwd, P("/duet/f"), 5, 0, kAtSymlinkNofollow), kEPERM);
    // chown of a RamVol file never touches its stored mode.
    EXPECT_TRUE(fs::RamVolCreate("/tmp/o"));
    EXPECT_EQ(DoChown(P("/tmp/o"), 0, 0), 0);
    EXPECT_EQ(DoChown(P("/tmp/o"), 1, 1), kEPERM);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/o"));
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 2;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingDuetFs;
    EXPECT_EQ(DoFchown(3, 0xFFFFFFFFull, 0), 0);
    EXPECT_EQ(DoFchown(3, 1000, 1000), kEPERM);
    g_has_fs_write = false;
    EXPECT_EQ(DoFchown(3, 0, 0), kEACCES);
    g_has_fs_write = true;
    g_fd = core::Process::LinuxFd{};
    EXPECT_EQ(DoFchown(3, 0, 0), kEBADF);
}

// B45: utimensat / utimes / utime validate flags and the times array the
// way Linux does, before anything is looked up.
void TestUtimensValidates()
{
    i64 ok[4] = {1, 5, 2, kUtimeOmit};
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/f"), P(reinterpret_cast<const char*>(ok)), 0), 0);
    i64 now[4] = {0, kUtimeNow, 0, kUtimeNow};
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/f"), P(reinterpret_cast<const char*>(now)), 0), 0);
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/f"), 0, 0), 0);
    i64 big_nsec[4] = {1, 1000000000, 0, 0};
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/f"), P(reinterpret_cast<const char*>(big_nsec)), 0), kEINVAL);
    i64 neg_nsec[4] = {1, 0, 0, -1};
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/f"), P(reinterpret_cast<const char*>(neg_nsec)), 0), kEINVAL);
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/f"), kBadUser, 0), kEFAULT);
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/f"), 0, 0x4), kEINVAL);
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/none"), 0, 0), kENOENT);
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 2;
    EXPECT_EQ(DoUtimensat(3, 0, 0, 0), 0); // futimens
    EXPECT_EQ(DoUtimensat(3, 0, 0, kAtSymlinkNofollow), kEINVAL);
    g_fd = core::Process::LinuxFd{};
    // utimes / futimesat take timevals: tv_usec in [0, 1e6), no UTIME_*.
    i64 tv_ok[4] = {1, 999999, 2, 0};
    EXPECT_EQ(DoUtimes(P("/fat/f"), P(reinterpret_cast<const char*>(tv_ok))), 0);
    i64 tv_big[4] = {1, 1000000, 2, 0};
    EXPECT_EQ(DoUtimes(P("/fat/f"), P(reinterpret_cast<const char*>(tv_big))), kEINVAL);
    i64 tv_now[4] = {0, kUtimeNow, 0, 0};
    EXPECT_EQ(DoFutimesat(kAtFdCwd, P("/fat/f"), P(reinterpret_cast<const char*>(tv_now))), kEINVAL);
    EXPECT_EQ(DoUtime(P("/fat/f"), kBadUser), kEFAULT);
    EXPECT_EQ(DoUtime(P("/fat/f"), 0), 0);
}
// L10 (stat-no-timestamps): utimensat / utimes / utime / futimens are no longer
// accepted-and-forgotten: the request lands in the overlay stat reads, an
// omitted time keeps its value, ctime becomes now, and the NULL-path forms
// fail in Linux's order.
void TestUtimensatStoresTimes()
{
    namespace ftm = duetos::fs::file_times;
    constexpr u64 kNowNs = 1700000000ULL * 1000000000ULL;
    const u64 now_ft = LinuxUnixNsToFiletime(kNowNs);
    u8 st[144];
    ftm::FileTimes t{};
    auto load = [&](const char* path) -> bool
    {
        std::memset(st, 0, sizeof(st));
        const bool have = LinuxFileTimesApplyToStat(&g_proc, path, st);
        t = LinuxStatGetTimes(st);
        return have;
    };

    i64 both[4] = {1500000000, 5, 1600000000, 7};
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/f"), P(reinterpret_cast<const char*>(both)), 0), 0);
    EXPECT_TRUE(load("/fat/f")); // main: nothing stored
    EXPECT_EQ(t.last_access, LinuxTimespecToFiletime(1500000000, 5));
    EXPECT_EQ(t.last_write, LinuxTimespecToFiletime(1600000000, 7));
    EXPECT_EQ(t.creation, now_ft); // ctime = now, never the requested time

    // UTIME_OMIT keeps the stored value; UTIME_NOW is the clock.
    i64 omit_m[4] = {0, kUtimeNow, 0, kUtimeOmit};
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/f"), P(reinterpret_cast<const char*>(omit_m)), 0), 0);
    EXPECT_TRUE(load("/fat/f"));
    EXPECT_EQ(t.last_access, now_ft);
    EXPECT_EQ(t.last_write, LinuxTimespecToFiletime(1600000000, 7));

    // A NULL array is now for both.
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/f"), 0, 0), 0);
    EXPECT_TRUE(load("/fat/f"));
    EXPECT_EQ(t.last_write, now_ft);

    // A missing file stores nothing.
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/none"), 0, 0), kENOENT);
    EXPECT_FALSE(load("/fat/none"));

    // B5: Production FAT32 regular fd stores volume-relative `path` (no leading
    // '/') and canonical `times_path`; futimens / AT_EMPTY_PATH / futimesat
    // MUST record under the canonical key so stat and fstat agree.
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 2;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingFat32;
    g_fd.vfs_volume = 0;
    std::strncpy(g_fd.path, "g", sizeof(g_fd.path) - 1);
    std::strncpy(g_fd.times_path, "/fat/g", sizeof(g_fd.times_path) - 1);
    i64 fut[4] = {1300000000, 0, 1310000000, 0};
    EXPECT_EQ(DoUtimensat(3, 0, P(reinterpret_cast<const char*>(fut)), 0), 0);
    EXPECT_TRUE(load("/fat/g"));
    EXPECT_EQ(t.last_write, LinuxTimespecToFiletime(1310000000, 0));
    i64 fut2[4] = {1, 0, 1320000000, 0};
    EXPECT_EQ(DoUtimensat(3, P(""), P(reinterpret_cast<const char*>(fut2)), kAtEmptyPath), 0);
    EXPECT_TRUE(load("/fat/g"));
    EXPECT_EQ(t.last_write, LinuxTimespecToFiletime(1320000000, 0));
    // NULL path: AT_FDCWD is a bad address, flags are EINVAL, a bad fd EBADF.
    EXPECT_EQ(DoUtimensat(kAtFdCwd, 0, 0, 0), kEFAULT);
    EXPECT_EQ(DoUtimensat(3, 0, 0, kAtEmptyPath), kEINVAL);
    g_fd = core::Process::LinuxFd{};
    EXPECT_EQ(DoUtimensat(3, 0, 0, 0), kEBADF);

    // Both UTIME_OMIT: succeeds without modifying stored times or ctime, and
    // without requiring path lookup.
    i64 omit_both[4] = {0, kUtimeOmit, 0, kUtimeOmit};
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/none"), P(reinterpret_cast<const char*>(omit_both)), 0), 0);
    EXPECT_FALSE(load("/fat/none"));
    i64 init_ts[4] = {1500000000, 100, 1500000000, 200};
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/f"), P(reinterpret_cast<const char*>(init_ts)), 0), 0);
    EXPECT_TRUE(load("/fat/f"));
    const u64 saved_ctime = t.creation;
    const u64 saved_realtime_ns = g_realtime_ns;
    g_realtime_ns += 5000000000ULL;
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/f"), P(reinterpret_cast<const char*>(omit_both)), 0), 0);
    g_realtime_ns = saved_realtime_ns;
    EXPECT_TRUE(load("/fat/f"));
    EXPECT_EQ(t.creation, saved_ctime);
    // AT_EMPTY_PATH with "" and AT_FDCWD targets CWD (/fat/f in fixture).
    i64 cwd_ts[4] = {1510000000, 0, 1520000000, 0};
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P(""), P(reinterpret_cast<const char*>(cwd_ts)), kAtEmptyPath), 0);
    EXPECT_TRUE(load("/fat/f"));
    EXPECT_EQ(t.last_write, LinuxTimespecToFiletime(1520000000, 0));
    // futimesat(fd, NULL, tv) targets production FAT32 fd directly; AT_FDCWD + NULL is EFAULT.
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 2;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingFat32;
    g_fd.vfs_volume = 0;
    std::strncpy(g_fd.path, "g", sizeof(g_fd.path) - 1);
    std::strncpy(g_fd.times_path, "/fat/g", sizeof(g_fd.times_path) - 1);
    i64 ftv[4] = {1530000000, 0, 1540000000, 0};
    EXPECT_EQ(DoFutimesat(3, 0, P(reinterpret_cast<const char*>(ftv))), 0);
    EXPECT_TRUE(load("/fat/g"));
    EXPECT_EQ(t.last_write, LinuxTimespecToFiletime(1540000000, 0));
    // L10 r4 I3: fchmod on a writable modeless FAT32 fd MUST advance ctime
    // while preserving atime/mtime; read-only FAT32 fchmod returns -EROFS
    // without modifying ctime.
    {
        const u64 prev_atime = t.last_access;
        const u64 prev_mtime = t.last_write;
        const u64 saved_rt = g_realtime_ns;
        g_realtime_ns += 7000000000ULL;
        const u64 expected_ctime = LinuxNowFiletime();
        EXPECT_EQ(DoFchmod(3, 0600), 0);
        EXPECT_TRUE(load("/fat/g"));
        EXPECT_EQ(t.creation, expected_ctime);
        EXPECT_EQ(t.last_access, prev_atime);
        EXPECT_EQ(t.last_write, prev_mtime);
        g_realtime_ns += 3000000000ULL;
        g_fat_volumes[0].read_only = true;
        EXPECT_EQ(DoFchmod(3, 0600), kEROFS);
        g_fat_volumes[0].read_only = false;
        EXPECT_TRUE(load("/fat/g"));
        EXPECT_EQ(t.creation, expected_ctime);
        g_realtime_ns = saved_rt;
    }
    EXPECT_EQ(DoFutimesat(kAtFdCwd, 0, P(reinterpret_cast<const char*>(ftv))), kEFAULT);
    // Read-only FAT32 volume must reject utimensat / futimens with -EROFS.
    g_fat_volumes[0].read_only = true;
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/fat/f"), 0, 0), kEROFS);
    EXPECT_EQ(DoUtimensat(3, 0, 0, 0), kEROFS);
    g_fat_volumes[0].read_only = false;

    // I3: DuetFS device-level read_only (even with writable mapping /duet) MUST
    // reject path, CWD AT_EMPTY_PATH, regular fd, AND directory fd with -EROFS.
    ResetDuetVolume();
    g_duet_device_ro = true;
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P("/duet/f"), 0, 0), kEROFS);
    g_cwd_path = "/duet/d";
    EXPECT_EQ(DoUtimensat(kAtFdCwd, P(""), 0, kAtEmptyPath), kEROFS);
    g_cwd_path = "/fat/f";
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 2;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingDuetFs;
    g_fd.vfs_volume = 1;
    g_fd.vfs_block_gen = 1;
    std::strncpy(g_fd.path, "/duet/f", sizeof(g_fd.path) - 1);
    EXPECT_EQ(DoUtimensat(3, 0, 0, 0), kEROFS);
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 11;
    std::strncpy(g_fd.path, "/duet/d", sizeof(g_fd.path) - 1);
    EXPECT_EQ(DoUtimensat(3, 0, 0, 0), kEROFS);
    // Read-only DuetFS mount (/duetro) directory fd also returns -EROFS.
    g_duet_device_ro = false;
    std::strncpy(g_fd.path, "/duetro/d", sizeof(g_fd.path) - 1);
    EXPECT_EQ(DoUtimensat(3, 0, 0, 0), kEROFS);
    g_fd = core::Process::LinuxFd{};

    // utimes / futimesat (timevals) and utime (whole seconds).
    i64 tv[4] = {1400000000, 250000, 1410000000, 500000};
    EXPECT_EQ(DoUtimes(P("/fat/f"), P(reinterpret_cast<const char*>(tv))), 0);
    EXPECT_TRUE(load("/fat/f"));
    EXPECT_EQ(t.last_access, LinuxTimespecToFiletime(1400000000, 250000000));
    EXPECT_EQ(t.last_write, LinuxTimespecToFiletime(1410000000, 500000000));
    i64 ub[2] = {1200000000, 1210000000};
    EXPECT_EQ(DoUtime(P("/fat/f"), P(reinterpret_cast<const char*>(ub))), 0);
    EXPECT_TRUE(load("/fat/f"));
    EXPECT_EQ(t.last_access, LinuxTimespecToFiletime(1200000000, 0));
    EXPECT_EQ(t.last_write, LinuxTimespecToFiletime(1210000000, 0));

    LinuxFileTimesForget(&g_proc, "/fat/f");
    LinuxFileTimesForget(&g_proc, "/fat/g");
}

// The FAT32 / exFAT / DuetFS objects the metadata tests use. FAT32
// volume 2 is read-only.
// C3: custom/pivoted RamVol root must not map virtual /dev, /proc or
// cgroup paths into RamVol (chmod("/dev/null") -> EPERM, not ENOENT).
void TestPivotedRamVolVirtualPaths()
{
    EXPECT_TRUE(fs::RamVolMkdir("/pivot"));
    EXPECT_TRUE(fs::RamVolMkdir("/pivot/app"));
    EXPECT_TRUE(fs::RamVolCreate("/pivot/app/file"));
    g_pivot_ramvol_root = true;
    char rv_abs[256];
    bool denied = false;
    EXPECT_FALSE(TestResolveRamVolForMutation(&g_proc, "/dev/null", rv_abs, &denied));
    EXPECT_FALSE(TestResolveRamVolForMutation(&g_proc, "/dev", rv_abs, &denied));
    EXPECT_FALSE(TestResolveRamVolForMutation(&g_proc, "/proc/self/fd/3", rv_abs, &denied));
    EXPECT_FALSE(TestResolveRamVolForMutation(&g_proc, "/sys/fs/cgroup/slice", rv_abs, &denied));
    EXPECT_TRUE(TestResolveRamVolForMutation(&g_proc, "/app/file", rv_abs, &denied));
    EXPECT_FALSE(denied);
    EXPECT_EQ(std::strcmp(rv_abs, "/pivot/app/file"), 0);

    EXPECT_EQ(DoChmod(P("/dev/null"), 0600), kEPERM);
    EXPECT_EQ(DoChmod(P("/dev/null"), 0666), 0);
    EXPECT_EQ(DoChmod(P("/dev"), 0700), kEPERM);
    EXPECT_EQ(DoChmod(P("/sys/fs/cgroup/slice"), 0700), kEPERM);
    // Even /proc/self/fd/3 pointing at a RamVol fd (st_dev=3) must not
    // try to chmod "/pivot/proc/self/fd/3" (ENOENT).
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 2;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingRamVol;
    EXPECT_EQ(DoChmod(P("/proc/self/fd/3"), 0600), kEPERM);
    g_fd = core::Process::LinuxFd{};
    // A real pivoted RamVol file still stores modes.
    EXPECT_EQ(DoChmod(P("/app/file"), 0755), 0);
    u32 stored = 0;
    EXPECT_TRUE(fs::RamVolMode("/pivot/app/file", &stored));
    EXPECT_EQ(stored, 0755u);
    g_pivot_ramvol_root = false;
}

// C6: ext4 and NTFS are read-only tiers through the Linux ABI; chmod/chown
// and fchmod/fchown must answer EROFS (even for the reported mode or 0/-1).
void TestReadOnlyTiersReturnErofs()
{
    for (const char* path : {"/mnt/ext4/f", "/mnt/ext4/d", "/mnt/ntfs/f", "/mnt/ntfs/d"})
    {
        const u64 reported = (path[std::strlen(path) - 1] == 'd') ? 0755u : 0444u;
        EXPECT_EQ(DoChmod(P(path), reported), kEROFS);
        EXPECT_EQ(DoChmod(P(path), 0700), kEROFS);
        EXPECT_EQ(DoChown(P(path), 0, 0), kEROFS);
        EXPECT_EQ(DoChown(P(path), kOwnerUnchanged, kOwnerUnchanged), kEROFS);
        EXPECT_EQ(DoChown(P(path), 1000, 1000), kEROFS);
        EXPECT_EQ(DoLchown(P(path), 0, 0), kEROFS);
    }

    // File fds on ext4 and NTFS.
    for (const u8 backing : {core::Process::kLinuxFdBackingExt4, core::Process::kLinuxFdBackingNtfs})
    {
        g_fd = core::Process::LinuxFd{};
        g_fd.state = 2;
        g_fd.vfs_backing = backing;
        g_fd.first_cluster = 42;
        EXPECT_EQ(DoFchmod(3, 0444), kEROFS);
        EXPECT_EQ(DoFchmod(3, 0755), kEROFS);
        EXPECT_EQ(DoFchown(3, 0, 0), kEROFS);
        EXPECT_EQ(DoFchown(3, kOwnerUnchanged, kOwnerUnchanged), kEROFS);
        EXPECT_EQ(DoFchown(3, 1000, 1000), kEROFS);
    }

    // Directory snapshot fds on ext4 and NTFS.
    for (const char* dir : {"/mnt/ext4/d", "/mnt/ntfs/d"})
    {
        g_fd = core::Process::LinuxFd{};
        g_fd.state = 11;
        std::strncpy(g_fd.path, dir, sizeof(g_fd.path) - 1);
        EXPECT_EQ(DoFchmod(3, 0755), kEROFS);
        EXPECT_EQ(DoFchmod(3, 0700), kEROFS);
        EXPECT_EQ(DoFchown(3, 0, 0), kEROFS);
        EXPECT_EQ(DoFchown(3, 1000, 1000), kEROFS);
    }
    g_fd = core::Process::LinuxFd{};
}

void SetUpVolumes()
{
    for (fs::fat32::Volume& v : g_fat_volumes)
        v.root_cluster = 2;
    g_fat_volumes[2].read_only = true;
    AddFatEntry(0, "f", false, 10);
    AddFatEntry(0, "d", true, 11);
    AddFatEntry(0, "HELLO.TXT", false, 0);
    AddFatEntry(0, "dev/null", false, 12);
    AddFatEntry(0, "proc/dumps", false, 13);
    AddFatEntry(1, "a.txt", false, 20);
    AddFatEntry(1, "sub", true, 21);
    AddFatEntry(2, "b.txt", false, 30);
    g_exfat_nodes["/mnt/ex/f"] = false;
    g_exfat_nodes["/mnt/exrw/f"] = false;
    ResetDuetVolume();
    g_ext4_nodes["/mnt/ext4/f"] = false;
    g_ext4_nodes["/mnt/ext4/d"] = true;
    g_ntfs_nodes["/mnt/ntfs/f"] = false;
    g_ntfs_nodes["/mnt/ntfs/d"] = true;
}
} // namespace

int main()
{
    fs::RamVolInit(0);
    SetUpVolumes();
    TestFailedGrowGivesFramesBack();
    TestFailedCreatingWriteLeavesNoFile();
#ifndef W3UBD_RED_HEAD
    TestExclusiveCreate();
    TestExclusiveCreateRace();
    TestRamVolChmodStores();
#endif
    TestDuetFsChmodStores();
    TestMknodRegularOnDuetFs();
    TestDuetFsReadOnlyCreateOrder();
    TestFchmodRemovedDirectoryFd();
    TestCreateModeBits();
    TestUmaskAppliesToCreates();
    TestUmaskForkInherit();
    TestFatChmodChownQuiet();
    TestQuietIsFatOnly();
    TestPivotedRamVolVirtualPaths();
    TestReadOnlyTiersReturnErofs();
    TestChownOnlyReportedOwner();
    TestUtimensValidates();
    TestUtimensatStoresTimes();
    return duetos_host_test::finish_main("w3u_bd_fs_metadata");
}
