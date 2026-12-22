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
#include "drivers/storage/block.h"
#include "fs/dir_snapshot.h"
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
#include "ipc/kfile.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/page_cache.h"
#include "net/nfs.h"
#include "net/smb2.h"
#include "proc/process.h"
#include "security/canary.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "fs/file_times.h"
#include "subsystems/linux/linux_stat_times.h"
#include "subsystems/linux/syscall_internal.h"

#include <cstdlib>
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

fs::RamVolCreateStatus g_excl_status = fs::RamVolCreateStatus::Created;
u64 g_excl_node_id = 0x4242ull;
int g_excl_calls = 0;
int g_non_excl_create_calls = 0;
int g_ramvol_stat_calls = 0;
int g_ramvol_node_id_of_calls = 0;
int g_ramvol_write_calls = 0;
u64 g_ramvol_write_node_id = 0x4242ull;
// DuetFS-only paths the extracted functions can reach (LinuxDuetFsOpenCreate,
// DuetFsNodeModeOr). Every RamVol test keeps this 0.
int g_unexpected_duetfs_calls = 0;
u64 g_volume_mount = 5;                     // of the volume in FAT32 / exFAT slot 1
u32 g_fat_root = 2;                         // first cluster of its root directory
bool g_replace_fat_after_next_call = false; // the next FAT32 call is the last one that sees mount 5
int g_fat_truncates = 0;
bool g_duet_dev_ro = false;
u32 g_duet_trunc_status = fs::duetfs::kStatusOk;
int g_duet_trunc_calls = 0;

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
    g_ramvol_write_node_id = 0x4242ull;
}

u32 ReadStatMode(const u8* stat_144)
{
    u32 m = 0;
    std::memcpy(&m, stat_144 + 24, sizeof(m));
    return m;
}

u64 ReadStatIno(const u8* stat_144)
{
    u64 ino = 0;
    std::memcpy(&ino, stat_144 + 8, sizeof(ino));
    return ino;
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
bool LinuxFdAcquire(Process*, u32, u8, LinuxFdAcquired*)
{
    return false;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired*) {}
Process::LinuxFd g_bound_fd{};
bool LinuxFdPrepare(LinuxFdPrepared*, const Process::LinuxFd& payload, ipc::KObject*, u32)
{
    g_bound_fd = payload;
    return true;
}
void LinuxFdPreparedRelease(LinuxFdPrepared*) {}
i32 LinuxFdBindLowest(Process*, u32, LinuxFdPrepared*, bool, LinuxFdAcquired*)
{
    return 9;
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
bool ProcessHasCustomVfsRoot(const Process*)
{
    return false;
}
i32 LinuxFdDuplicateLowest(Process*, u32, u32, bool)
{
    return -1;
}
} // namespace duetos::core

namespace duetos::ipc
{
KFile g_dir_kfile{};
core::Result<KFile*> KFileCreateWithOwner(KFileKind, u32, KFileProcessRelease, core::Process*, void*, u32)
{
    return &g_dir_kfile;
}
void KObjectRelease(KObject*) {}
} // namespace duetos::ipc

namespace duetos::mm
{
bool g_no_memory = false;
void* KMalloc(u64 bytes)
{
    return g_no_memory ? nullptr : std::malloc(bytes);
}
void KFree(void* p)
{
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::drivers::storage
{
bool BlockDeviceIsAlive(u32)
{
    return true;
}
u32 BlockDeviceGeneration(u32)
{
    return 1;
}
} // namespace duetos::drivers::storage

namespace duetos::net
{
const smb2::Smb2MountInfo* smb2::Smb2GetMount(u32)
{
    return nullptr;
}
const nfs::NfsMountInfo* nfs::NfsGetMount(u32)
{
    return nullptr;
}
} // namespace duetos::net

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

bool VfsHasGlobalRootOverride()
{
    return false;
}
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
    return false;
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
    // Mounted as 5; g_volume_mount says what is in the slot by now.
    const bool on_fat = path != nullptr && std::strncmp(path, "/mnt/fat/", 9) == 0;
    if (on_fat || (path != nullptr && std::strncmp(path, "/mnt/exf/", 9) == 0))
    {
        out->backend = on_fat ? VfsBackend::Fat32 : VfsBackend::Exfat;
        out->handle = 1;
        out->expected_mount_incarnation = 5;
        std::strncpy(out->backend_path, path + 8, sizeof(out->backend_path) - 1);
        return true;
    }
    return false;
}

VfsNode VfsResolveForProcess(const core::Process*, const char* path, u64)
{
    VfsNode n{};
    if (path != nullptr && std::strncmp(path, "/mnt/exf/", 9) == 0)
    {
        n.backend = VfsBackend::Exfat;
        n.exfat_volume_idx = 1;
        n.exfat_entry.first_cluster = 4;
        n.expected_mount_incarnation = g_volume_mount;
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
    return n;
}

bool VfsNodeIsValid(const VfsNode& n)
{
    return n.backend != VfsBackend::Invalid;
}
bool VfsNodeIsDir(const VfsNode& n)
{
    return n.backend == VfsBackend::Fat32 && (n.fat32_entry.attributes & 0x10u) != 0u;
}
u64 VfsNodeSize(const VfsNode&)
{
    return 0;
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
Volume g_volume = {};
void FatCallDone()
{
    if (!g_replace_fat_after_next_call)
        return;
    g_replace_fat_after_next_call = false;
    g_volume_mount = 6;
    g_fat_root = 77;
    g_volume.root_cluster = g_fat_root;
}
const Volume* Fat32Volume(u32 index)
{
    g_volume.root_cluster = g_fat_root;
    return index == 1u ? &g_volume : nullptr;
}
bool Fat32VolumeMatchesIdentity(const Volume* v, u32, u32, u64 expected_incarnation)
{
    const bool same = v != nullptr && expected_incarnation == g_volume_mount;
    FatCallDone();
    return same;
}
Fat32PinnedVolumeGuard::Fat32PinnedVolumeGuard(const Volume* v, u32, u32, u64 expected_incarnation)
    : m_slot(1), m_owns(false), m_valid(v != nullptr && expected_incarnation == g_volume_mount)
{
}
Fat32PinnedVolumeGuard::~Fat32PinnedVolumeGuard() {}
// A directory of either disk holds one entry, named after the disk's mount.
bool Fat32ListDirByClusterChecked(const Volume*, u32, DirEntry* out, u32 cap, u32* out_count)
{
    if (cap == 0u)
        return false;
    out[0] = DirEntry{};
    std::strcpy(out[0].name, g_volume_mount == 5u ? "DISK5" : "DISK6");
    *out_count = 1;
    return true;
}
i64 Fat32ListDirWindowAtSlot(const Volume*, u32, u64, u64, u64, DirEntry*, u32, u64*, bool*)
{
    return -1;
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return false;
}
Fat32CheckedStatus Fat32TruncateChecked(const Volume*, const char*, u64, u64, u64, DirEntry*, DirEntry* after)
{
    ++g_fat_truncates;
    *after = DirEntry{};
    return Fat32CheckedStatus::Ok;
}
bool Fat32EntryAtSlot(const Volume* v, u64 slot_pos, u64, DirEntry* out)
{
    return slot_pos == 96u && Fat32LookupPath(v, "DIR", out);
}
i64 Fat32CreateAtPath(const Volume*, const char*, const void*, u64)
{
    return -1;
}
// Every disk that was ever in slot 1 has the file F and the directory DIR.
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    while (*path == '/')
        ++path;
    const bool root = *path == '\0';
    const bool dir = std::strcmp(path, "DIR") == 0;
    *out = DirEntry{};
    out->attributes = (root || dir) ? 0x10 : 0x20;
    out->first_cluster = root ? g_fat_root : (dir ? 3u : 9u);
    out->size_bytes = (root || dir) ? 0u : 3u;
    out->slot_pos = root ? 0u : (dir ? 96u : 64u);
    out->slot_gen = root ? 0u : 2u;
    out->mount_incarnation = g_volume_mount;
    FatCallDone();
    return root || dir || std::strcmp(path, "F") == 0;
}
bool Fat32DeleteAtPath(const Volume*, const char*)
{
    return false;
}
u64 Fat32VolumeMountIncarnation(const Volume* v)
{
    const u64 mount = (v != nullptr) ? g_volume_mount : 0u;
    FatCallDone();
    return mount;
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

// Backends of dir_snapshot.cpp that no test here lists.
void RamVolReaddir(const char*, RamVolEnumCb, void*) {}
const RamfsNode* RamfsWritableDir()
{
    return nullptr;
}
bool RamfsSnapshotWritableDir(RamfsDirEntrySnapshot*, u32, u32*)
{
    return false;
}
i32 VfsListDir(const VfsNode&, VfsDirEntry*, u32)
{
    return -1;
}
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
    return core::Err{core::ErrorCode::IoError};
}
core::Result<void> NtfsEnumerateDir(const Volume&, u64, DirEntry*, u32, u32*)
{
    return core::Err{core::ErrorCode::IoError};
}
} // namespace ntfs
namespace ext4
{
core::Result<void> Ext4ListDir(const Volume&, const InodeInfo&, Ext4DirEntry*, u32, u32*)
{
    return core::Err{core::ErrorCode::IoError};
}
} // namespace ext4
namespace exfat
{
bool ExfatVolumeInfo(u32, u64, VolumeInfo*)
{
    return false;
}
i32 ExfatListDirPinned(u32, u64, const char*, DirEntry*, u32)
{
    return -1;
}
} // namespace exfat

bool VfsMountVisibleFromRoot(const RamfsNode*, const char*)
{
    return true;
}
const MountEntry* VfsMountFind(const char*)
{
    return nullptr;
}
bool VfsFormatDiskMountPoint(u32 idx, char* dst, u64 dst_cap)
{
    std::snprintf(dst, dst_cap, "/disk/%u", idx);
    return true;
}
bool VfsMountResolveVisibleCopy(const RamfsNode*, const char*, u64, MountEntry*, const char**)
{
    return false;
}
bool VfsGetGlobalRootOverride(VfsNode*, bool*)
{
    return false;
}
const RamfsNode* RamfsTrustedRoot()
{
    return nullptr;
}
static bool FillTargetFromMount(const MountEntry*, const char*, VfsBackendTarget*)
{
    return false;
}
#include "w3ubd_wire_map_path_from_node.inc"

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
    u32 duetfs_readdir(const Device*, u32, u32, DirEntry*, usize, usize*)
    {
        return 1;
    }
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
bool LinuxFat32MountVisible(const core::Process*)
{
    return false;
}
void FillStatFromEntry(const fs::fat32::DirEntry&, u8*, u32 = 0u) {}
u64 Fat32StDevForVolume(u32 vol_idx)
{
    return vol_idx + 1u;
}
constexpr u32 LinuxOpenStatusFlags(u64)
{
    return 0;
}
#include "w3ubd_wire_dirfd_release.inc"
#include "w3ubd_wire_open_dir_fd.inc"
i64 BindSimpleRegularFd(core::Process*, const core::Process::LinuxFd& payload, u64)
{
    core::g_bound_fd = payload;
    return 7;
}

#include "w3ubd_wire_dir_fd_perm.inc"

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
i64 LinuxDuetFsOpenCreate(core::Process*, const fs::VfsBackendTarget&, u64, u64, fs::VfsNode*)
{
    ++g_unexpected_duetfs_calls;
    return kEIO;
}

#include "w3ubd_wire_fill_stat_raw.inc"
#include "w3ubd_wire_stat_fat32.inc"
#include "w3ubd_wire_open_fat32_once.inc"
#include "w3ubd_wire_open_fat32.inc"
#include "w3ubd_wire_fill_stat_snap_untimed.inc"
#include "w3ubd_wire_fill_stat_snap.inc"
#include "w3ubd_wire_stat_canon_untimed.inc"
#include "w3ubd_wire_stat_canon.inc"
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

} // namespace

// The volume a path maps to is replaced before the open / stat reads it.
void TestLinuxOpenVolumeReplaced()
{
    using namespace duetos::subsystems::linux::internal;
    constexpr u64 kCreateTrunc = 0x40u | 0x200u | 0x1u; // O_CREAT | O_TRUNC | O_WRONLY
    core::Process proc{};
    u8 st[144] = {};
    ResetFakes();
    g_fat_truncates = 0;
    g_volume_mount = 5;
    EXPECT_EQ(LinuxStatCanonicalPath(&proc, "/mnt/fat/F", true, st), 0);
    EXPECT_EQ(LinuxStatCanonicalPath(&proc, "/mnt/fat/", true, st), 0);
    EXPECT_EQ(OpenCanonicalPath(&proc, "/mnt/fat/F", 0, true, 0), 7);
    EXPECT_EQ(OpenCanonicalPath(&proc, "/mnt/fat/F", kCreateTrunc, true, 0), 7);
    EXPECT_EQ(OpenCanonicalPath(&proc, "/mnt/fat/NEW", kCreateTrunc, true, 0), 7);
    EXPECT_EQ(OpenCanonicalPath(&proc, "/mnt/exf/F", 0, true, 0), 7);
    EXPECT_EQ(core::g_bound_fd.vfs_generation, 5u);
    EXPECT_EQ(g_fat_truncates, 1);

    g_volume_mount = 6;
    EXPECT_EQ(LinuxStatCanonicalPath(&proc, "/mnt/fat/F", true, st), kENOENT);
    EXPECT_EQ(LinuxStatCanonicalPath(&proc, "/mnt/fat/", true, st), kENOENT);
    EXPECT_EQ(OpenCanonicalPath(&proc, "/mnt/fat/F", 0, true, 0), kENOENT);
    EXPECT_EQ(OpenCanonicalPath(&proc, "/mnt/fat/F", kCreateTrunc, true, 0), kENOENT);
    EXPECT_EQ(OpenCanonicalPath(&proc, "/mnt/fat/NEW", kCreateTrunc, true, 0), kENOENT);
    EXPECT_EQ(OpenCanonicalPath(&proc, "/mnt/exf/F", 0, true, 0), kEIO);
    EXPECT_EQ(g_fat_truncates, 1);
}

// Names the first entry of the directory `path` opens to, or "".
const char* FirstNameIn(core::Process& proc, const char* path, i64* out_rc)
{
    static char name[16];
    *out_rc = duetos::subsystems::linux::internal::OpenCanonicalPath(&proc, path, 0, true, 0);
    if (*out_rc != 9)
        return "";
    const u32 slot = static_cast<u32>(core::g_bound_fd.first_cluster);
    const auto* entries = static_cast<const fs::fat32::DirEntry*>(proc.win32_dirs[slot].entries);
    std::strncpy(name, entries[0].name, sizeof(name) - 1);
    fs::DirSnapshotClose(&proc, slot);
    return name;
}

// The volume is replaced in the middle of an open / stat: after the call that
// found the directory, before the listing.
void TestLinuxOpenDirVolumeReplaced()
{
    using namespace duetos::subsystems::linux::internal;
    core::Process proc{};
    u8 st[144] = {};
    ResetFakes();
    for (const char* path : {"/mnt/fat/DIR", "/mnt/fat/"})
    {
        i64 rc = 0;
        g_volume_mount = 5;
        g_fat_root = 2;
        EXPECT_STREQ(FirstNameIn(proc, path, &rc), "DISK5");
        EXPECT_EQ(rc, 9);
        g_replace_fat_after_next_call = true;
        EXPECT_STREQ(FirstNameIn(proc, path, &rc), "");
        EXPECT_EQ(rc, kENOENT);
        EXPECT_EQ(g_volume_mount, 6u);
    }

    // No memory on a volume that is still there keeps its own error.
    g_volume_mount = 5;
    mm::g_no_memory = true;
    EXPECT_EQ(OpenCanonicalPath(&proc, "/mnt/fat/DIR", 0, true, 0), kENOMEM);
    mm::g_no_memory = false;

    // An open without a mapped mount (the /fat fallback) takes the mount from
    // the entry it finds.
    g_replace_fat_after_next_call = true;
    EXPECT_EQ(OpenOnFat32Volume(&proc, 1, 0, "DIR", "/fat/DIR", 0), kENOENT);
    EXPECT_EQ(OpenOnFat32Volume(&proc, 1, 0, "DIR", "/fat/DIR", 0), 9);
    fs::DirSnapshotClose(&proc, static_cast<u32>(core::g_bound_fd.first_cluster));

    // So does a node that carries no pin of its own.
    fs::VfsNode node{};
    node.backend = fs::VfsBackend::Fat32;
    node.fat32_volume_idx = 1;
    g_volume_mount = 5;
    EXPECT_TRUE(fs::fat32::Fat32LookupPath(fs::fat32::Fat32Volume(1), "/", &node.fat32_entry));
    fs::fat32::DirEntry* entries = nullptr;
    u32 count = 0;
    EXPECT_EQ(fs::DirSnapshotCollectNode(node, entries, count), fs::kDirSnapshotOk);
    fs::DirSnapshotFreeEntries(entries);
    entries = nullptr;
    g_volume_mount = 6;
    EXPECT_EQ(fs::DirSnapshotCollectNode(node, entries, count), fs::kDirSnapshotFailed);
    fs::DirSnapshotFreeEntries(entries);

    // stat of the mount point: this disk's root cluster or an error.
    g_volume_mount = 5;
    g_fat_root = 2;
    g_replace_fat_after_next_call = true;
    if (LinuxStatCanonicalPath(&proc, "/mnt/fat/", true, st) == 0)
        EXPECT_EQ(ReadStatIno(st), 2u);
    EXPECT_EQ(g_volume_mount, 6u);
}

// A directory of the old disk (first cluster 77) is not the root of the new
// one, whose root directory starts at cluster 77.
void TestMapPathFromNodeVolumeReplaced()
{
    fs::VfsNode root{};
    root.backend = fs::VfsBackend::Fat32;
    root.fat32_volume_idx = 1;
    root.fat32_entry.attributes = 0x10;
    root.fat32_entry.first_cluster = 2;
    root.expected_mount_incarnation = 5;
    fs::VfsBackendTarget target{};
    g_volume_mount = 5;
    g_fat_root = 2;
    EXPECT_TRUE(fs::VfsMapPathFromNode(root, "F", 8, &target));
    EXPECT_STREQ(target.backend_path, "/F");
    root.fat32_entry.first_cluster = 77;
    EXPECT_FALSE(fs::VfsMapPathFromNode(root, "F", 8, &target));
    g_replace_fat_after_next_call = true;
    EXPECT_FALSE(fs::VfsMapPathFromNode(root, "F", 8, &target));
    EXPECT_EQ(g_volume_mount, 6u);
}

int main()
{
    TestLinuxStatReportsStoredRamVolMode();
    TestLinuxOpenExclUsesRamVolCreateExclusive();
    TestWin32CreateUsesRamVolCreateExclusive();
    TestLinuxOpenDuetFsTruncateReadOnlyErrnos();
    TestLinuxOpenVolumeReplaced();
    TestLinuxOpenDirVolumeReplaced();
    TestMapPathFromNodeVolumeReplaced();
    EXPECT_EQ(g_unexpected_duetfs_calls, 0);
    return duetos_host_test::finish_main("w3u_bd_ramvol_wiring");
}
