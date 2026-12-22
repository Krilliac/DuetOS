/*
 * Hosted test, deep-pass wave 3 held patch w3u-bd (RamVol wiring):
 *   - LinuxStatCanonicalPath and LinuxFillStatFromSnapshot (syscall_file.cpp)
 *     report the permission bits stored by RamVolMode instead of hardcoded
 *     0644 / 0755.
 *   - OpenCanonicalPath (syscall_file.cpp) uses RamVolCreateExclusive for
 *     O_CREAT|O_EXCL so a concurrent creator arriving after RamVolStat returns
 *     -EEXIST (never silently adopting via RamVolCreate).
 *   - CreateForProcess (file_route.cpp) uses RamVolCreateExclusive in one lock
 *     hold (no RamVolStat -> RamVolCreate -> RamVolNodeIdOf TOCTOU).
 */

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/fs_watch.h"
#include "fs/mount.h"
#include "fs/ntfs.h"
#include "fs/page_cache_identity.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "mm/page_cache.h"
#include "proc/process.h"
#include "security/canary.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "fs/file_times.h"
#include "subsystems/linux/linux_stat_times.h"
#include "subsystems/linux/linux_fd_claim.h"
#include "subsystems/linux/linux_file_id.h"
#include "subsystems/linux/syscall_internal.h"
#if __has_include("subsystems/linux/linux_mount_gate.h")
#include "subsystems/linux/linux_mount_gate.h"
#define W3UBD_HAS_MOUNT_GATE 1
#endif

#include <cstring>
#include <string>

// L10: the timestamp overlay and the vDSO realtime clock as no-op fakes (the stat / write / open
// handlers under test stamp and read them; the real store is covered by test_linux_stat_times_l10).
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
} // namespace duetos::fs::file_times

namespace duetos::subsystems::linux::internal
{
u64 LinuxRealtimeVdsoNowNs()
{
    return 1700000000ULL * 1000000000ULL;
}
} // namespace duetos::subsystems::linux::internal

using namespace duetos;

namespace
{

// Controllable RamVol fake state so we can simulate TOCTOU races and stored modes.
bool g_ramvol_exists = false;
bool g_ramvol_is_dir = false;
u64 g_ramvol_size = 0;
u32 g_ramvol_stored_mode = 0644u;
bool g_ramvol_mode_present = true;
bool g_ramvol_is_symlink = false;

fs::RamVolCreateStatus g_excl_status = fs::RamVolCreateStatus::Created;
u64 g_excl_node_id = 0x4242ull;
int g_excl_calls = 0;
int g_non_excl_create_calls = 0;
int g_ramvol_stat_calls = 0;
int g_ramvol_node_id_of_calls = 0;
int g_ramvol_node_refs = 0; // back to 0 after every open(): no reference leaks
int g_ramvol_write_calls = 0;
u64 g_ramvol_write_node_id = 0x4242ull;
// DuetFS-only paths the extracted functions can reach (LinuxDuetFsOpenCreate,
// DuetFsNodeModeOr). Every RamVol test keeps this 0.
int g_unexpected_duetfs_calls = 0;
int g_duet_create_calls = 0;
bool g_no_descriptor = false;
bool g_duet_dev_ro = false;
u32 g_duet_trunc_status = fs::duetfs::kStatusOk;
int g_duet_trunc_calls = 0;

// Lane d-rofs: network shares at /nas (SMB2) and /nfs (NFSv3) and a stale mount
// at /gone and a FAT32 mount `-o ro` at /fatro, over a visible FAT32 volume 0. Off for the RamVol tests above them.
bool g_net_mounts = false;
int g_fat0_calls = 0; // stat / open calls that reached FAT32 volume 0

bool UnderMount(const char* path, const char* point)
{
    const std::size_t n = std::strlen(point);
    return g_net_mounts && path != nullptr && std::strncmp(path, point, n) == 0 && (path[n] == '/' || path[n] == '\0');
}

i32 FakeDuetBlockRead(void*, u32, u8*)
{
    return 0;
}

void ResetFakes()
{
    g_ramvol_exists = false;
    g_ramvol_is_dir = false;
    g_ramvol_size = 0;
    g_ramvol_stored_mode = 0644u;
    g_ramvol_mode_present = true;
    g_ramvol_is_symlink = false;
    g_excl_status = fs::RamVolCreateStatus::Created;
    g_excl_node_id = 0x4242ull;
    g_excl_calls = 0;
    g_non_excl_create_calls = 0;
    g_ramvol_stat_calls = 0;
    g_ramvol_node_id_of_calls = 0;
    g_ramvol_write_calls = 0;
    g_duet_dev_ro = false;
    g_duet_trunc_status = fs::duetfs::kStatusOk;
    g_duet_trunc_calls = 0;
    g_duet_create_calls = 0;
    g_no_descriptor = false;
    g_ramvol_write_node_id = 0x4242ull;
}

u64 ReadStatU64(const u8* stat_144, u32 off)
{
    u64 v = 0;
    for (u32 i = 0; i < 8; ++i)
        v |= static_cast<u64>(stat_144[off + i]) << (i * 8);
    return v;
}

u32 ReadStatMode(const u8* stat_144)
{
    u32 m = 0;
    std::memcpy(&m, stat_144 + 24, sizeof(m));
    return m;
}

} // namespace

// ---------------------------------------------------------------------------
// Kernel fakes shared by extracted syscall_file.cpp and file_route.cpp fns.
// ---------------------------------------------------------------------------

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
bool ProcessHasCap(const Process*, Cap)
{
    return true;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
void RecordFsWrite(Process*, u64) {}
bool ProcessHasCustomVfsRoot(const Process*)
{
    return false;
}
bool LinuxFdAcquire(Process*, u32, u8, LinuxFdAcquired*)
{
    return false;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired*) {}
i32 LinuxFdDuplicateLowest(Process*, u32, u32, bool)
{
    return -1;
}
LinuxFdReserveStatus LinuxFdReserve(Process*, LinuxFdPrepared*, u8, u32, u32)
{
    return g_no_descriptor ? LinuxFdReserveStatus::NoSlot : LinuxFdReserveStatus::Ok;
}
bool LinuxFdReservedSetFile(LinuxFdPrepared*, const Process::LinuxFd&)
{
    return true;
}
void LinuxFdPreparedRelease(LinuxFdPrepared*) {}
i32 LinuxFdBindLowest(Process*, u32, LinuxFdPrepared*, bool, LinuxFdAcquired*)
{
    return 7;
}
} // namespace duetos::core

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

bool RamVolStat(const char*, u64* size_out, bool* is_dir_out, bool* sealed_out)
{
    ++g_ramvol_stat_calls;
    if (!g_ramvol_exists)
        return false;
    if (size_out != nullptr)
        *size_out = g_ramvol_size;
    if (is_dir_out != nullptr)
        *is_dir_out = g_ramvol_is_dir;
    if (sealed_out != nullptr)
        *sealed_out = false;
    return true;
}

bool RamVolMode(const char*, u32* mode_out)
{
    if (!g_ramvol_mode_present || mode_out == nullptr)
        return false;
    *mode_out = g_ramvol_stored_mode;
    return true;
}

bool RamVolLstat(const char*, RamVolNodeInfo* out)
{
    ++g_ramvol_stat_calls;
    if (!g_ramvol_exists)
        return false;
    *out = {g_excl_node_id, g_ramvol_size,
            g_ramvol_mode_present ? g_ramvol_stored_mode : RamVolDefaultMode(g_ramvol_is_dir, false), g_ramvol_is_dir,
            g_ramvol_is_symlink};
    return true;
}

bool RamVolCreate(const char*, u64* node_out)
{
    ++g_non_excl_create_calls;
    if (node_out != nullptr)
        *node_out = g_excl_node_id;
    return true;
}

bool RamVolStatWithNode(const char*, u64* size_out, bool* is_dir_out, bool* sealed_out, u64* node_out)
{
    ++g_ramvol_stat_calls;
    if (!g_ramvol_exists)
    {
        if (node_out != nullptr)
            *node_out = 0;
        return false;
    }
    if (size_out != nullptr)
        *size_out = g_ramvol_size;
    if (is_dir_out != nullptr)
        *is_dir_out = g_ramvol_is_dir;
    if (sealed_out != nullptr)
        *sealed_out = false;
    if (node_out != nullptr)
        *node_out = g_ramvol_is_dir ? 0 : g_excl_node_id;
    return true;
}

RamVolCreateStatus RamVolCreateExclusive(const char*, u64* node_out)
{
    ++g_excl_calls;
    if (g_excl_status == RamVolCreateStatus::Created && node_out != nullptr)
        *node_out = g_excl_node_id;
    return g_excl_status;
}

u64 RamVolNodeIdOf(const char*)
{
    ++g_ramvol_node_id_of_calls;
    return 0x9999ull;
}

bool RamVolUnlink(const char*)
{
    return true;
}

// open() holds the node until the descriptor has its own reference.
bool RamVolNodeAcquireById(u64)
{
    ++g_ramvol_node_refs;
    return true;
}

void RamVolNodeRelease(u64)
{
    --g_ramvol_node_refs;
}

i64 RamVolWrite(const char*, u64, const void*, u64 len, u64* node_out)
{
    ++g_ramvol_write_calls;
    if (node_out != nullptr)
        *node_out = g_ramvol_write_node_id;
    return static_cast<i64>(len);
}

bool RamVolTruncate(const char*, u64, u64* node_out)
{
    if (node_out != nullptr)
        *node_out = g_excl_node_id;
    return true;
}

bool RamVolTruncateNode(u64, u64, i64* err_out, u64* old_size_out)
{
    if (err_out != nullptr)
        *err_out = 0;
    if (old_size_out != nullptr)
        *old_size_out = g_ramvol_size;
    return true;
}

bool RamVolStatNode(u64 node_id, u64* size_out, bool* is_dir_out, bool* sealed_out, u32* mode_out)
{
    if (node_id == 0 || !g_ramvol_exists)
        return false;
    if (size_out != nullptr)
        *size_out = g_ramvol_size;
    if (is_dir_out != nullptr)
        *is_dir_out = g_ramvol_is_dir;
    if (sealed_out != nullptr)
        *sealed_out = false;
    if (mode_out != nullptr)
        *mode_out = g_ramvol_mode_present ? g_ramvol_stored_mode : RamVolDefaultMode(g_ramvol_is_dir, false);
    return true;
}

bool RamVolIsSymlink(const char*)
{
    return g_ramvol_is_symlink;
}

i64 RamVolReadlink(const char*, char*, u64)
{
    return -1;
}

void FsWatchPublishOnVolume(FsWatchVolume, const char*, u32) {}

bool VfsMapPathForProcess(const core::Process*, const char* path, u64, VfsBackendTarget* out)
{
    if (path == nullptr || out == nullptr)
        return false;
    if (UnderMount(path, "/gone"))
        return false;
    if (UnderMount(path, "/nas") || UnderMount(path, "/nfs") || UnderMount(path, "/fatro"))
    {
        const std::size_t cut = UnderMount(path, "/fatro") ? 6 : 4;
        out->backend = UnderMount(path, "/nas")   ? VfsBackend::Smb2
                       : UnderMount(path, "/nfs") ? VfsBackend::Nfs3
                                                  : VfsBackend::Fat32;
        out->read_only = cut == 6;
        std::strncpy(out->backend_path, path[cut] == '\0' ? "/" : path + cut, sizeof(out->backend_path) - 1);
        return true;
    }
    if (UnderMount(path, "/exfat"))
    {
        out->backend = VfsBackend::Exfat;
        out->read_only = true;
        std::strncpy(out->backend_path, path + 6, sizeof(out->backend_path) - 1);
        return true;
    }
    if (std::strncmp(path, "/tmp/", 5) == 0 || std::strcmp(path, "/tmp") == 0)
    {
        out->backend = VfsBackend::RamVol;
        out->handle = 0;
        out->read_only = false;
        std::strncpy(out->backend_path, path, sizeof(out->backend_path) - 1);
        out->backend_path[sizeof(out->backend_path) - 1] = '\0';
        return true;
    }
    if (std::strncmp(path, "/duet/", 6) == 0 || std::strncmp(path, "/duetro/", 8) == 0)
    {
        out->backend = VfsBackend::DuetFs;
        out->handle = 1;
        out->expected_block_generation = 1;
        out->read_only = (std::strncmp(path, "/duetro/", 8) == 0);
        const char* sub = out->read_only ? (path + 7) : (path + 5);
        std::strncpy(out->backend_path, sub, sizeof(out->backend_path) - 1);
        out->backend_path[sizeof(out->backend_path) - 1] = '\0';
        return true;
    }
    return false;
}

VfsNode VfsResolveForProcess(const core::Process*, const char* path, u64)
{
    VfsNode n{};
    if (path != nullptr && std::strcmp(path, "/duet/absent") == 0)
        return n;
    if (UnderMount(path, "/nas") && std::strstr(path, "missing") == nullptr)
    {
        n.backend = VfsBackend::Smb2;
        n.smb2_is_dir = std::strstr(path, ".txt") == nullptr;
        n.smb2_size_bytes = 5;
        std::strncpy(n.backend_path, path[4] == '\0' ? "/" : path + 4, sizeof(n.backend_path) - 1);
        return n;
    }
    if (UnderMount(path, "/nfs") && std::strstr(path, "missing") == nullptr)
    {
        n.backend = VfsBackend::Nfs3;
        n.nfs_is_dir = std::strstr(path, ".txt") == nullptr;
        n.nfs_size_bytes = 5;
        std::strncpy(n.backend_path, path[4] == '\0' ? "/" : path + 4, sizeof(n.backend_path) - 1);
        return n;
    }
    if (UnderMount(path, "/exfat"))
    {
        n.backend = VfsBackend::Exfat;
        return n;
    }
    if (path != nullptr && (std::strncmp(path, "/duet/", 6) == 0 || std::strncmp(path, "/duetro/", 8) == 0))
    {
        n.backend = VfsBackend::DuetFs;
        n.duetfs_block_handle = 1;
        n.expected_block_generation = 1;
        n.duetfs_node_id = 7;
        n.duetfs_kind = duetfs::kKindFile;
        n.duetfs_size_bytes = 64;
    }
    if (path != nullptr && (std::strcmp(path, "/etc/version") == 0 || std::strcmp(path, "/etc/motd") == 0))
    {
        static const RamfsNode node{};
        n.backend = VfsBackend::Ramfs;
        n.ramfs = &node;
    }
    return n;
}

bool VfsNodeIsValid(const VfsNode& n)
{
    return n.backend == VfsBackend::Smb2 || n.backend == VfsBackend::Nfs3 || n.backend == VfsBackend::Exfat;
}
bool VfsNodeIsDir(const VfsNode& n)
{
    return n.smb2_is_dir || n.nfs_is_dir;
}
u64 VfsNodeSize(const VfsNode& n)
{
    return n.backend == VfsBackend::Smb2 ? n.smb2_size_bytes : n.nfs_size_bytes;
}
bool VfsHasGlobalRootOverride()
{
    return false;
}
bool VfsMountVisibleFromRoot(const RamfsNode*, const char*)
{
    return g_net_mounts;
}
bool VfsMountResolveVisibleCopy(const RamfsNode*, const char* path, u64, MountEntry* out, const char** sub)
{
    *sub = "/";
    *out = MountEntry{};
    return UnderMount(path, "/gone") || UnderMount(path, "/nas") || UnderMount(path, "/nfs") ||
           UnderMount(path, "/fatro");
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

bool RamfsNodeRequiresDiagCap(const RamfsNode*)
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

namespace fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
bool Fat32EntryAtSlot(const Volume*, u64, u64, DirEntry*)
{
    return false;
}
bool Fat32CurrentEntryAtSlot(const Volume*, u64, u64, DirEntry*)
{
    return false;
}
i64 Fat32CreateAtPath(const Volume*, const char*, const void*, u64)
{
    return -1;
}
bool Fat32LookupPath(const Volume*, const char*, DirEntry*)
{
    return false;
}
bool Fat32DeleteAtPath(const Volume*, const char*)
{
    return false;
}
u64 Fat32VolumeMountIncarnation(const Volume* v)
{
    return (v != nullptr) ? 1u : 0u;
}
} // namespace fat32

namespace duetfs
{
Device DeviceForMountHandle(u32 handle)
{
    if (handle == 1)
        return Device{nullptr, 64, g_duet_dev_ro ? 1u : 0u, &FakeDuetBlockRead, nullptr, nullptr};
    return Device{};
}
Device DeviceForMountHandleForGeneration(u32 handle, u32 expected_generation)
{
    if (handle != kBootHandleSentinel && expected_generation == 0u)
        return Device{};
    return DeviceForMountHandle(handle);
}
u64 DuetFsNodeGeneration(u32, u32)
{
    return 1;
}
u32 DuetFsUnlinkPathTracked(const Device*, u32, const u8*, usize)
{
    return 0;
}
u32 DuetFsNodeModeOr(u32, u32, u32 fallback, u32)
{
    ++g_unexpected_duetfs_calls;
    return fallback;
}
} // namespace duetfs

namespace ext4
{
const Volume* Ext4VolumeByHandle(u32)
{
    return nullptr;
}
::duetos::core::Result<void> Ext4ReadInode(const Volume&, u32, InodeInfo*)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
}
} // namespace ext4

namespace exfat
{
u64 ExfatVolumeEpoch(u32)
{
    return 1;
}
} // namespace exfat

namespace ntfs
{
Volume* NtfsVolumeByHandleMutable(u32)
{
    return nullptr;
}
bool NtfsVolumeIsWritable(const Volume*)
{
    return false;
}
::duetos::core::Result<void> NtfsCreateFile(Volume&, const char*, bool, u64*)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
}
::duetos::core::Result<void> NtfsWriteFile(Volume&, u64, u64, const void*, u64, u64*, u64*)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
}
::duetos::core::Result<void> NtfsWriteFileNoHole(Volume&, u64, u64, const void*, u64, u64*)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
}
::duetos::core::Result<void> NtfsDeleteFile(Volume&, const char*)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
}
} // namespace ntfs

} // namespace duetos::fs

namespace duetos::mm
{
void PageCacheNoteFileWrite(const PageCacheFileIdentity&, u64, const void*, u64) {}
void PageCacheNoteFileTruncate(const PageCacheFileIdentity&, u64) {}
} // namespace duetos::mm

namespace duetos::fs::duetfs
{
extern "C"
{
    u32 duetfs_readlink(const Device*, u32, void*, usize, usize*)
    {
        return 1;
    }
    u32 duetfs_create_path(const Device*, const u8*, usize, u32, u32*)
    {
        return 1;
    }
    u32 duetfs_write_at(const Device*, u32, u32, const void*, usize, usize*)
    {
        return 1;
    }
    u32 duetfs_write_at_no_hole(const Device*, u32, u32, const void*, usize, usize*)
    {
        return 1;
    }
    u32 duetfs_truncate(const Device*, u32, u32)
    {
        ++g_duet_trunc_calls;
        return g_duet_trunc_status;
    }
}
} // namespace duetos::fs::duetfs

// ---------------------------------------------------------------------------
// Extracted syscall_file.cpp functions (FillStatRaw, LinuxFillStatFromSnapshot,
// LinuxStatCanonicalPath, OpenCanonicalPath).
// ---------------------------------------------------------------------------

namespace duetos::subsystems::linux::internal
{

namespace
{

constexpr u8 kDevTty = 5;

constexpr u64 kO_ACCMODE = 0x3;
constexpr u64 kO_WRONLY = 0x1;
constexpr u64 kO_RDWR = 0x2;
constexpr u64 kO_CREAT = 0x40;
constexpr u64 kO_EXCL = 0x80;
constexpr u64 kO_TRUNC = 0x200;
constexpr u64 kO_DIRECTORY = 0x10000;
constexpr u64 kO_CLOEXEC = 0x80000;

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

u64 DevRdev(u8)
{
    return 0;
}

bool StrEq(const char* a, const char* b)
{
    return a != nullptr && b != nullptr && std::strcmp(a, b) == 0;
}

void CopyCStringBounded(char* dst, u64 cap, const char* src)
{
    if (dst == nullptr || cap == 0)
        return;
    if (src == nullptr)
    {
        dst[0] = '\0';
        return;
    }
    std::strncpy(dst, src, cap - 1);
    dst[cap - 1] = '\0';
}

u8 MatchVirtualDev(const char*)
{
    return 0;
}
const char* MatchProcSelfTail(const core::Process*, const char*)
{
    return nullptr;
}
bool MatchProcFdIndex(const core::Process*, const char*, u32*)
{
    return false;
}
u8 MatchVirtualProcFile(const core::Process*, const char*)
{
    return 0;
}
bool MatchVirtualDir(const core::Process*, const char*)
{
    return false;
}
bool RequireFsRead(const core::Process*)
{
    return true;
}
#ifndef W3UBD_HAS_MOUNT_GATE
bool LinuxFat32MountVisible(const core::Process*)
{
    return g_net_mounts;
}
#endif
i64 StatFat32Path(u8, const char*, u8*)
{
    ++g_fat0_calls;
    return kENOENT;
}
void FillStatFromEntry(const fs::fat32::DirEntry&, u8*, u32 = 0u) {}
i64 OpenOnFat32Volume(core::Process*, u8, const char*, const char*, u64)
{
    ++g_fat0_calls;
    return g_net_mounts ? 5 : kENOENT;
}
i64 OpenDirSnapshotFd(core::Process*, const char*, const char*, u64)
{
    return 9;
}
i64 BindSimpleRegularFd(core::Process*, const core::Process::LinuxFd&, u64)
{
    return g_no_descriptor ? kEMFILE : 7;
}

#include "w3ubd_wire_dir_fd_stat.inc"

} // namespace

const char* StripFatPrefix(const char* p)
{
    return p;
}

u64 MemfdSize(u32)
{
    return 0;
}
bool LinuxDevPtsIsPath(const char*)
{
    return false;
}
i64 LinuxDevPtsStatRaw(const char*, u8*)
{
    return kENOENT;
}
i64 LinuxDevPtsFstatRaw(u8, u32, u8*)
{
    return kENOENT;
}
u32 LinuxDevPtsDecodeHandle(const core::Process::LinuxFd&)
{
    return 0;
}
i64 LinuxDevPtsOpen(core::Process*, const char*, u64)
{
    return kENOENT;
}
bool LinuxCgroupIsPath(const char*)
{
    return false;
}
i64 LinuxCgroupStatToBuf(const char*, u8*)
{
    return kENOENT;
}
i64 LinuxCgroupFstatToBuf(const core::Process::LinuxFd&, u8*)
{
    return kENOENT;
}
i64 LinuxCgroupOpen(core::Process*, const char*, u64)
{
    return kENOENT;
}

// OpenCanonicalPath's DuetFS O_CREAT arm (covered by test_w3u_bd_fs_metadata);
// a RamVol open must never reach it.
i64 LinuxDuetFsOpenCreate(core::Process*, const fs::VfsBackendTarget& mapped, u64, u64, fs::VfsNode* vnode)
{
    if (mapped.backend != fs::VfsBackend::DuetFs)
    {
        ++g_unexpected_duetfs_calls;
        return kEIO;
    }
    ++g_duet_create_calls;
    vnode->backend = fs::VfsBackend::DuetFs;
    vnode->duetfs_block_handle = 1;
    vnode->expected_block_generation = 1;
    vnode->duetfs_node_id = 8;
    vnode->duetfs_kind = fs::duetfs::kKindFile;
    return 0;
}

#include "w3ubd_wire_fill_stat_raw.inc"
#include "w3ubd_wire_fill_stat_snap_untimed.inc"
#include "w3ubd_wire_fill_stat_snap.inc"
#include "w3ubd_wire_stat_canon_untimed.inc"
#include "w3ubd_wire_stat_canon.inc"
#include "w3ubd_wire_status_flags.inc"
#include "w3ubd_wire_open_canon.inc"

} // namespace duetos::subsystems::linux::internal

// ---------------------------------------------------------------------------
// Extracted file_route.cpp CreateForProcess.
// ---------------------------------------------------------------------------

namespace duetos::fs::routing
{

namespace
{

constexpr u64 kPathMax = 256;

FsWatchVolume WatchVolume(VfsBackend backend, u32 handle)
{
    return FsWatchVolume{static_cast<u32>(backend), handle};
}

class HandleReservation final
{
  public:
    explicit HandleReservation(core::Process*) {}
    bool IsValid() const { return true; }
    u64 Publish(const core::Process::Win32FileHandle&) { return 11; }
};

struct Fat32RoutePin
{
    u32 expected_block_gen = 0;
    u64 expected_incarnation = 0;
    bool IsPinned() const { return expected_block_gen != 0u || expected_incarnation != 0u; }
};

class Fat32RoutePinGuard final
{
  public:
    Fat32RoutePinGuard(const fat32::Volume* vol, const Fat32RoutePin&) : m_valid(vol != nullptr) {}
    bool Valid() const { return m_valid; }

  private:
    bool m_valid;
};

bool CheckOrNoteCanaryDuetNode(u32, u32, u64, bool mark_canary)
{
    return mark_canary;
}
bool ParseDuetFsPathForOp(const core::Process*, const char*, bool, u32*, char*, char (*)[kPathMax] = nullptr,
                          u32* = nullptr, bool* = nullptr)
{
    return false;
}
bool ParseNtfsPath(const core::Process*, const char*, u32*, char*, bool* = nullptr)
{
    return false;
}
bool ParseDiskPath(const core::Process*, const char*, u32*, char*, Fat32RoutePin* = nullptr, bool* = nullptr)
{
    return false;
}
bool ParseRamVolPath(const core::Process*, const char* path, char* out, u64 cap, bool* out_read_only = nullptr)
{
    if (out_read_only != nullptr)
        *out_read_only = false;
    if (path == nullptr || out == nullptr || cap == 0)
        return false;
    if (std::strncmp(path, "/run/", 5) == 0 || std::strncmp(path, "/tmp/", 5) == 0)
    {
        std::strncpy(out, path, cap - 1);
        out[cap - 1] = '\0';
        return true;
    }
    return false;
}

duetfs::Device DuetFsDeviceFor(u32, u32 = 0u)
{
    return duetfs::Device{};
}
u64 PathLen(const char* s)
{
    return s != nullptr ? std::strlen(s) : 0;
}
u16 NtfsRecordSequence(const ntfs::Volume&, u64)
{
    return 0;
}
bool CopyPathInto(char (&dst)[core::Process::Win32FileHandle::kFat32PathCap], const char* src)
{
    if (src == nullptr)
    {
        dst[0] = '\0';
        return true;
    }
    std::strncpy(dst, src, sizeof(dst) - 1);
    dst[sizeof(dst) - 1] = '\0';
    return true;
}
void ZeroDirEntry(fat32::DirEntry& e)
{
    std::memset(&e, 0, sizeof(e));
}
void CopyDirEntry(fat32::DirEntry& d, const fat32::DirEntry& s)
{
    d = s;
}

} // namespace

#include "w3ubd_wire_create_for_process.inc"

} // namespace duetos::fs::routing

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

namespace
{

void TestLinuxStatReportsStoredRamVolMode()
{
    core::Process proc{};
    u8 st[144] = {};

    // File with custom mode 0750.
    ResetFakes();
    g_ramvol_exists = true;
    g_ramvol_is_dir = false;
    g_ramvol_size = 123;
    g_ramvol_stored_mode = 0750u;

    EXPECT_EQ(duetos::subsystems::linux::internal::LinuxStatCanonicalPath(&proc, "/tmp/exec.bin", true, st), 0);
    EXPECT_EQ(ReadStatMode(st), 0x8000u | 0750u);

    // fstat (LinuxFillStatFromSnapshot) on RamVol file also reports stored mode.
    core::Process::LinuxFd snap{};
    snap.state = 2;
    snap.vfs_backing = core::Process::kLinuxFdBackingRamVol;
    snap.vfs_object = 0x4242ull;
    std::strcpy(snap.path, "/tmp/exec.bin");
    std::memset(st, 0, sizeof(st));
    EXPECT_TRUE(duetos::subsystems::linux::internal::LinuxFillStatFromSnapshot(&proc, snap, st));
    EXPECT_EQ(ReadStatMode(st), 0x8000u | 0750u);

    // Directory with custom mode 0700.
    ResetFakes();
    g_ramvol_exists = true;
    g_ramvol_is_dir = true;
    g_ramvol_stored_mode = 0700u;

    std::memset(st, 0, sizeof(st));
    EXPECT_EQ(duetos::subsystems::linux::internal::LinuxStatCanonicalPath(&proc, "/tmp/privdir", true, st), 0);
    EXPECT_EQ(ReadStatMode(st), 0x4000u | 0700u);

    std::memset(st, 0, sizeof(st));
    std::strcpy(snap.path, "/tmp/privdir");
    EXPECT_TRUE(duetos::subsystems::linux::internal::LinuxFillStatFromSnapshot(&proc, snap, st));
    EXPECT_EQ(ReadStatMode(st), 0x4000u | 0700u);

    // Fallback when RamVolMode returns false uses RamVolDefaultMode.
    ResetFakes();
    g_ramvol_exists = true;
    g_ramvol_is_dir = false;
    g_ramvol_mode_present = false;
    std::memset(st, 0, sizeof(st));
    EXPECT_EQ(duetos::subsystems::linux::internal::LinuxStatCanonicalPath(&proc, "/tmp/default", true, st), 0);
    EXPECT_EQ(ReadStatMode(st), 0x8000u | 0644u);
}

// d-linux-files: (st_dev, st_ino) names one file, whichever way it is asked.
// Every /tmp file, directory and built-in file reported one constant, so
// `cp a b`, `find`, `tar` and `rm -r` took different files for the same one.
void TestStatInodesNameOneFile()
{
    using duetos::subsystems::linux::internal::LinuxFillStatFromSnapshot;
    using duetos::subsystems::linux::internal::LinuxStatCanonicalPath;
    core::Process proc{};
    u8 st[144] = {};
    u8 st2[144] = {};
    ResetFakes();
    g_ramvol_exists = true;
    g_ramvol_is_dir = false;

    g_excl_node_id = 0x51;
    EXPECT_EQ(LinuxStatCanonicalPath(&proc, "/tmp/a", true, st), 0);
    EXPECT_EQ(ReadStatU64(st, 8), 0x51ull);
    core::Process::LinuxFd snap{};
    snap.state = 2;
    snap.vfs_backing = core::Process::kLinuxFdBackingRamVol;
    snap.vfs_object = 0x51;
    std::strcpy(snap.path, "/tmp/a");
    EXPECT_TRUE(LinuxFillStatFromSnapshot(&proc, snap, st2));
    EXPECT_EQ(ReadStatU64(st2, 8), ReadStatU64(st, 8));
    EXPECT_EQ(ReadStatU64(st2, 0), ReadStatU64(st, 0));

    // Directories and symlinks have their own node ids too; a directory
    // descriptor is the directory it was opened on.
    g_excl_node_id = 0x52;
    g_ramvol_is_dir = true;
    EXPECT_EQ(LinuxStatCanonicalPath(&proc, "/tmp/d", true, st), 0);
    EXPECT_EQ(ReadStatU64(st, 8), 0x52ull);
    snap = {};
    snap.state = 11;
    snap.first_cluster = 3;
    std::strcpy(snap.path, "/tmp/d");
    EXPECT_TRUE(LinuxFillStatFromSnapshot(&proc, snap, st2));
    EXPECT_EQ(ReadStatU64(st2, 8), 0x52ull);
    EXPECT_EQ(ReadStatU64(st2, 0), ReadStatU64(st, 0));
    EXPECT_EQ(ReadStatMode(st2), ReadStatMode(st));
    // Gone since: still a directory, by its snapshot.
    g_ramvol_exists = false;
    EXPECT_TRUE(LinuxFillStatFromSnapshot(&proc, snap, st2));
    EXPECT_EQ(ReadStatMode(st2), 0x4000u | 0755u);
    g_ramvol_exists = true;
    g_ramvol_is_dir = false;
    g_ramvol_is_symlink = true;
    g_excl_node_id = 0x53;
    EXPECT_EQ(LinuxStatCanonicalPath(&proc, "/tmp/l", false, st), 0);
    EXPECT_EQ(ReadStatU64(st, 8), 0x53ull);
    EXPECT_EQ(ReadStatMode(st), 0xA000u | 0777u);

    // Built-in files: by path, the same from stat and fstat.
    EXPECT_EQ(LinuxStatCanonicalPath(&proc, "/etc/version", true, st), 0);
    EXPECT_EQ(LinuxStatCanonicalPath(&proc, "/etc/motd", true, st2), 0);
    EXPECT_TRUE(ReadStatU64(st, 8) != ReadStatU64(st2, 8));
    snap = {};
    snap.state = 2;
    snap.vfs_backing = core::Process::kLinuxFdBackingRamfs;
    std::strcpy(snap.path, "/etc/version");
    EXPECT_TRUE(LinuxFillStatFromSnapshot(&proc, snap, st2));
    EXPECT_EQ(ReadStatU64(st2, 8), ReadStatU64(st, 8));
    ResetFakes();
}

void TestLinuxOpenExclUsesRamVolCreateExclusive()
{
    core::Process proc{};
    constexpr u64 kExclFlags = 0x40u | 0x80u | 0x1u; // O_CREAT | O_EXCL | O_WRONLY

    // TOCTOU race: RamVolStat saw !exists, then another task created the file
    // before our create. RamVolCreateExclusive returns Exists -> must return
    // -EEXIST and must NOT fall back to idempotent RamVolCreate.
    ResetFakes();
    g_ramvol_exists = false;
    g_excl_status = fs::RamVolCreateStatus::Exists;
    EXPECT_EQ(duetos::subsystems::linux::internal::OpenCanonicalPath(&proc, "/tmp/race", kExclFlags, true, 0644),
              duetos::subsystems::linux::internal::kEEXIST);
    EXPECT_EQ(g_excl_calls, 1);
    EXPECT_EQ(g_non_excl_create_calls, 0);

    // Missing parent -> -ENOENT.
    ResetFakes();
    g_excl_status = fs::RamVolCreateStatus::NotFound;
    EXPECT_EQ(duetos::subsystems::linux::internal::OpenCanonicalPath(&proc, "/tmp/missing/f", kExclFlags, true, 0644),
              duetos::subsystems::linux::internal::kENOENT);
    EXPECT_EQ(g_excl_calls, 1);

    // Out of frames / quota -> -ENOMEM.
    ResetFakes();
    g_excl_status = fs::RamVolCreateStatus::NoMemory;
    EXPECT_EQ(duetos::subsystems::linux::internal::OpenCanonicalPath(&proc, "/tmp/full", kExclFlags, true, 0644),
              duetos::subsystems::linux::internal::kENOMEM);
    EXPECT_EQ(g_excl_calls, 1);

    // Success -> fd bound without calling RamVolCreate.
    ResetFakes();
    g_excl_status = fs::RamVolCreateStatus::Created;
    EXPECT_EQ(duetos::subsystems::linux::internal::OpenCanonicalPath(&proc, "/tmp/ok", kExclFlags, true, 0644), 7);
    EXPECT_EQ(g_excl_calls, 1);
    EXPECT_EQ(g_non_excl_create_calls, 0);

    // Non-exclusive O_CREAT still uses RamVolCreate.
    ResetFakes();
    EXPECT_EQ(duetos::subsystems::linux::internal::OpenCanonicalPath(&proc, "/tmp/nonexcl", 0x40u | 0x1u, true, 0644),
              7);
    EXPECT_EQ(g_excl_calls, 0);
    EXPECT_EQ(g_non_excl_create_calls, 1);
}

void TestWin32CreateUsesRamVolCreateExclusive()
{
    core::Process proc{};
    const char payload[] = "hello";

    // TOCTOU race: RamVolStat would say false (and RamVolCreate would adopt),
    // but RamVolCreateExclusive returns Exists -> must fail without calling
    // RamVolStat or RamVolCreate.
    ResetFakes();
    g_ramvol_exists = false;
    g_excl_status = fs::RamVolCreateStatus::Exists;
    EXPECT_EQ(fs::routing::CreateForProcess(&proc, "/run/race.txt", payload, 5), u64(-1));
    EXPECT_EQ(g_excl_calls, 1);
    EXPECT_EQ(g_non_excl_create_calls, 0);
    EXPECT_EQ(g_ramvol_stat_calls, 0);
    EXPECT_EQ(g_ramvol_write_calls, 0);

    // Success: node id comes straight from RamVolCreateExclusive (no separate
    // RamVolNodeIdOf lookup that could observe a swapped node).
    ResetFakes();
    g_excl_status = fs::RamVolCreateStatus::Created;
    g_excl_node_id = 0x4242ull;
    g_ramvol_write_node_id = 0x4242ull;
    EXPECT_EQ(fs::routing::CreateForProcess(&proc, "/run/fresh.txt", payload, 5), 11u);
    EXPECT_EQ(g_excl_calls, 1);
    EXPECT_EQ(g_non_excl_create_calls, 0);
    EXPECT_EQ(g_ramvol_stat_calls, 0);
    EXPECT_EQ(g_ramvol_node_id_of_calls, 0);
    EXPECT_EQ(g_ramvol_write_calls, 1);
}

void TestLinuxOpenDuetFsTruncateReadOnlyErrnos()
{
    core::Process proc{};
    constexpr u64 kTruncFlags = 0x200u | 0x1u; // O_TRUNC | O_WRONLY

    // Read-only mount refuses O_TRUNC with -EROFS before calling duetfs_truncate.
    ResetFakes();
    EXPECT_EQ(duetos::subsystems::linux::internal::OpenCanonicalPath(&proc, "/duetro/f", kTruncFlags, true, 0),
              duetos::subsystems::linux::internal::kEROFS);
    EXPECT_EQ(g_duet_trunc_calls, 0);

    // Read-only block device refuses O_TRUNC with -EROFS.
    ResetFakes();
    g_duet_dev_ro = true;
    EXPECT_EQ(duetos::subsystems::linux::internal::OpenCanonicalPath(&proc, "/duet/f", kTruncFlags, true, 0),
              duetos::subsystems::linux::internal::kEROFS);
    EXPECT_EQ(g_duet_trunc_calls, 0);

    // duetfs_truncate status mapping preserves EROFS / EFBIG / ENOSPC instead of collapsing to EIO.
    ResetFakes();
    g_duet_trunc_status = fs::duetfs::kStatusReadOnly;
    EXPECT_EQ(duetos::subsystems::linux::internal::OpenCanonicalPath(&proc, "/duet/f", kTruncFlags, true, 0),
              duetos::subsystems::linux::internal::kEROFS);
    EXPECT_EQ(g_duet_trunc_calls, 1);

    ResetFakes();
    g_duet_trunc_status = fs::duetfs::kStatusNoSpaceExtents;
    EXPECT_EQ(duetos::subsystems::linux::internal::OpenCanonicalPath(&proc, "/duet/f", kTruncFlags, true, 0),
              duetos::subsystems::linux::internal::kEFBIG);

    ResetFakes();
    g_duet_trunc_status = fs::duetfs::kStatusNoSpaceData;
    EXPECT_EQ(duetos::subsystems::linux::internal::OpenCanonicalPath(&proc, "/duet/f", kTruncFlags, true, 0),
              duetos::subsystems::linux::internal::kENOSPC);

    // Writable mount + writable device + Ok status succeeds.
    ResetFakes();
    g_duet_trunc_status = fs::duetfs::kStatusOk;
    EXPECT_EQ(duetos::subsystems::linux::internal::OpenCanonicalPath(&proc, "/duet/f", kTruncFlags, true, 0), 7);
    EXPECT_EQ(g_duet_trunc_calls, 1);
}

u64 StatField(const u8* stat_144, u32 off)
{
    u64 v = 0;
    std::memcpy(&v, stat_144 + off, sizeof(v));
    return v;
}

// A path under a mounted share is looked up on the share; nothing on it (or on
// a mount whose backing is gone) ever comes from, or is created on, the system
// disk.
void TestLinuxNetworkMounts()
{
    namespace li = duetos::subsystems::linux::internal;
    constexpr u64 kCreate = 0x40u | 0x1u; // O_CREAT | O_WRONLY
    constexpr i64 kFakeDirFd = 9;
    core::Process proc{};
    ResetFakes();
    g_net_mounts = true;
    for (const char* mount : {"/nas", "/nfs"})
    {
        const std::string root = mount;
        g_fat0_calls = 0;
        u8 st_root[144];
        u8 st_dir[144];
        u8 st_file[144];
        EXPECT_EQ(li::LinuxStatCanonicalPath(&proc, root.c_str(), true, st_root), 0);
        EXPECT_EQ(li::LinuxStatCanonicalPath(&proc, (root + "/sub").c_str(), true, st_dir), 0);
        EXPECT_EQ(li::LinuxStatCanonicalPath(&proc, (root + "/a.txt").c_str(), true, st_file), 0);
        EXPECT_EQ(ReadStatMode(st_root) & 0170000u, 0040000u);
        EXPECT_EQ(ReadStatMode(st_file) & 0170000u, 0100000u);
        EXPECT_EQ(StatField(st_file, 48), 5ull);
        // find and rm take one (st_dev, st_ino) seen twice on the way down for a
        // directory loop, so a directory and its parent need different numbers.
        EXPECT_TRUE(StatField(st_root, 8) != StatField(st_dir, 8));
        EXPECT_EQ(li::LinuxStatCanonicalPath(&proc, (root + "/missing").c_str(), true, st_file), li::kENOENT);

        EXPECT_EQ(li::OpenCanonicalPath(&proc, root.c_str(), 0, true, 0), kFakeDirFd);
        EXPECT_EQ(li::OpenCanonicalPath(&proc, (root + "/sub").c_str(), 0x10000u, true, 0), kFakeDirFd);
        EXPECT_EQ(li::OpenCanonicalPath(&proc, (root + "/a.txt").c_str(), 0x10000u, true, 0), li::kENOTDIR);
        EXPECT_EQ(li::OpenCanonicalPath(&proc, (root + "/a.txt").c_str(), 0, true, 0), li::kEOPNOTSUPP);
        EXPECT_EQ(li::OpenCanonicalPath(&proc, (root + "/a.txt").c_str(), kCreate | 0x80u, true, 0), li::kEEXIST);
        EXPECT_EQ(li::OpenCanonicalPath(&proc, (root + "/missing").c_str(), 0, true, 0), li::kENOENT);
        EXPECT_EQ(li::OpenCanonicalPath(&proc, (root + "/missing").c_str(), kCreate, true, 0), li::kEOPNOTSUPP);
        EXPECT_EQ(g_fat0_calls, 0);
    }

    u8 st[144];
    g_fat0_calls = 0;
    EXPECT_EQ(li::LinuxStatCanonicalPath(&proc, "/gone/a.txt", true, st), li::kEIO);
    EXPECT_EQ(li::OpenCanonicalPath(&proc, "/gone/a.txt", kCreate, true, 0), li::kEIO);
    EXPECT_EQ(g_fat0_calls, 0);
    // A read-only FAT32 mount opens for reading only.
    EXPECT_EQ(li::OpenCanonicalPath(&proc, "/fatro/a.txt", 0x1u, true, 0), li::kEROFS);
    EXPECT_EQ(li::OpenCanonicalPath(&proc, "/fatro/a.txt", 0x200u, true, 0), li::kEROFS);
    EXPECT_EQ(g_fat0_calls, 0);
    EXPECT_EQ(li::OpenCanonicalPath(&proc, "/fatro/a.txt", 0, true, 0), 5);
    // Access mode 3 is neither O_WRONLY nor O_RDWR, but write() takes it for one
    // that may write (Linux asks for read and write permission).
    EXPECT_EQ(li::OpenCanonicalPath(&proc, "/fatro/a.txt", 0x3u, true, 0), li::kEROFS);
    EXPECT_EQ(li::OpenCanonicalPath(&proc, "/exfat/a.txt", 0x3u, true, 0), li::kEROFS);
    EXPECT_EQ(li::OpenCanonicalPath(&proc, "/exfat/a.txt", 0x2u, true, 0), li::kEROFS);
    EXPECT_EQ(li::OpenCanonicalPath(&proc, "/exfat/a.txt", 0, true, 0), 7);
    // A DuetFS volume mounted read-only on a writable device: write() does not
    // look at the mount, so open must refuse.
    for (const u64 mode : {0x1u, 0x2u, 0x3u})
        EXPECT_EQ(li::OpenCanonicalPath(&proc, "/duetro/f", mode, true, 0), li::kEROFS);
    EXPECT_EQ(li::OpenCanonicalPath(&proc, "/duetro/f", 0, true, 0), 7);
    EXPECT_EQ(li::OpenCanonicalPath(&proc, "/duet/f", 0x2u, true, 0), 7);
    // A path no mount covers still reaches volume 0.
    g_fat0_calls = 0;
    EXPECT_EQ(li::OpenCanonicalPath(&proc, "/docs/a.txt", kCreate, true, 0), 5);
    (void)li::LinuxStatCanonicalPath(&proc, "/docs/a.txt", true, st);
    EXPECT_EQ(g_fat0_calls, 2);
    g_net_mounts = false;
}

// Out of descriptors, open(2) neither creates nor empties a DuetFS file.
void TestNoDescriptorLeavesDuetFs()
{
    using duetos::subsystems::linux::internal::OpenCanonicalPath;
    core::Process proc{};
    constexpr u64 kLock = 0x40u | 0x80u | 0x1u; // O_CREAT | O_EXCL | O_WRONLY
    ResetFakes();
    g_no_descriptor = true;
    EXPECT_EQ(OpenCanonicalPath(&proc, "/duet/absent", kLock, true, 0644),
              duetos::subsystems::linux::internal::kEMFILE);
    EXPECT_EQ(g_duet_create_calls, 0);
    EXPECT_EQ(OpenCanonicalPath(&proc, "/duet/f", 0x200u | 0x1u, true, 0),
              duetos::subsystems::linux::internal::kEMFILE);
    EXPECT_EQ(g_duet_trunc_calls, 0);
    g_no_descriptor = false;
    EXPECT_EQ(OpenCanonicalPath(&proc, "/duet/absent", kLock, true, 0644), 7);
    EXPECT_EQ(g_duet_create_calls, 1);
}

} // namespace

int main()
{
    TestLinuxNetworkMounts();
    TestNoDescriptorLeavesDuetFs();
    TestLinuxStatReportsStoredRamVolMode();
    TestStatInodesNameOneFile();
    TestLinuxOpenExclUsesRamVolCreateExclusive();
    TestWin32CreateUsesRamVolCreateExclusive();
    TestLinuxOpenDuetFsTruncateReadOnlyErrnos();
    EXPECT_EQ(g_unexpected_duetfs_calls, 0);
    EXPECT_EQ(g_ramvol_node_refs, 0);
    return duetos_host_test::finish_main("w3u_bd_ramvol_wiring");
}
