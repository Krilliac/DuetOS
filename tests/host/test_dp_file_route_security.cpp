/*
 * Hosted security regression tests for FIX-dp-fat32-ntfs-route (file_route
 * surface, extracting real functions verbatim from kernel/fs/file_route.cpp):
 *   - gm:s23:00: Every mutating operation and OpenForProcess honors
 *     VfsBackendTarget::read_only across DuetFS, NTFS, FAT32, and RamVol mounts.
 *   - gm:s23:01: LinkForProcess, SymlinkForProcess, MkdirForProcess, and
 *     RmdirForProcess enforce CanaryCheck and PersistenceCheck; DuetFS canary
 *     status is tracked by (block_handle, node_id, generation) so hard-linked
 *     aliases cannot bypass h.is_canary.
 *   - gm:s23:02: OpenForProcess and CreateForProcess stamp is_canary via
 *     CanaryMatchesPath for RamVol handles instead of hardcoding false.
 */

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/tty/devpts_native.h"
#include "fs/disk_path_policy.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/exfat.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/file_times.h"
#include "fs/fs_watch.h"
#include "fs/mount.h"
#include "fs/ntfs.h"
#include "fs/page_cache_identity.h"
#include "fs/quota.h"
#include "fs/quota_bridge.h"
#include "fs/quota_hooks.h"
#include "fs/quota_policy.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "fs/win32_attrs.h"
#include "fs/win32_fat32_holds.h"
#include "fs/win32_file_access.h"
#include "ipc/pipe_pool.h"
#include "mm/kheap.h"
#include "mm/page_cache.h"
#include "proc/process.h"
#include "security/canary.h"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace duetos;

namespace
{

struct MockState
{
    int backend_mutations = 0;
    int canary_check_calls = 0;
    int canary_trip_calls = 0;
    int persistence_check_calls = 0;
    bool canary_check_enforces = true;
    u32 duet_open_node_id = 100u;
    u64 duet_open_node_gen = 1u;
    u64 exfat_epoch = 7u;
    u32 exfat_index = 0u; // volume the last lookup or read named
    core::Process::Win32FileHandle child_row{};
    core::Process::Win32FileHandle table[16] = {};
    bool table_used[16] = {};
    u64 next_handle = 1u;
    u64 file_size = 64u;   // what every fake size lookup reports
    i64 write_result = -2; // -2: all of it, -1: failure, else a short count
    bool rename_target_exists = true;
    // The one NTFS record: the sequence it has at the moment the driver runs,
    // which may differ from the one it had when the route looked.
    u16 ntfs_live_sequence = 1u;
};

MockState g_mock{};
fs::fat32::Volume g_fake_fat32{};
fs::ntfs::Volume g_fake_ntfs{};

void ResetMock()
{
    g_mock = MockState{};
    std::memset(&g_fake_fat32, 0, sizeof(g_fake_fat32));
    g_fake_fat32.mount_incarnation = 1u;
    std::memset(&g_fake_ntfs, 0, sizeof(g_fake_ntfs));
    g_fake_ntfs.mft_record_size = 1024u;
}

bool StrContainsCI(const char* haystack, const char* needle)
{
    if (haystack == nullptr || needle == nullptr)
        return false;
    const std::size_t nlen = std::strlen(needle);
    if (nlen == 0)
        return true;
    const std::size_t hlen = std::strlen(haystack);
    if (nlen > hlen)
        return false;
    for (std::size_t i = 0; i + nlen <= hlen; ++i)
    {
        bool ok = true;
        for (std::size_t j = 0; j < nlen; ++j)
        {
            char a = haystack[i + j];
            char b = needle[j];
            if (a >= 'a' && a <= 'z')
                a = static_cast<char>(a - 32);
            if (b >= 'a' && b <= 'z')
                b = static_cast<char>(b - 32);
            if (a != b)
            {
                ok = false;
                break;
            }
        }
        if (ok)
            return true;
    }
    return false;
}

i32 FakeDuetRead(void*, u32, u8*)
{
    return 0;
}

i64 FakeWrite(u64 len)
{
    ++g_mock.backend_mutations;
    return (g_mock.write_result == -2) ? static_cast<i64>(len) : g_mock.write_result;
}

} // namespace

// ---------------------------------------------------------------------------
// Minimal kernel shims for extracted file_route.cpp functions
// ---------------------------------------------------------------------------

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

// The quota engine and bridge report to the probe table.
namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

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
bool ProbeUserWriteRange(const void*, u64)
{
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
void PageCacheNoteFileWrite(const PageCacheFileIdentity&, u64, const void*, u64) {}
void PageCacheNoteFileTruncate(const PageCacheFileIdentity&, u64) {}
} // namespace duetos::mm

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::core
{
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
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
bool ProcessReserveWin32FileHandle(Process*, Process::Win32FileReservation*)
{
    return true;
}
bool ProcessPublishWin32FileHandle(Process*, const Process::Win32FileReservation&,
                                   const Process::Win32FileHandle& candidate, u64* handle_out)
{
    g_mock.child_row = candidate;
    *handle_out = 0x1100u;
    return true;
}
void ProcessAbortWin32FileHandle(Process*, const Process::Win32FileReservation&) {}
bool ProcessDetachWin32FileHandle(Process*, u64, Process::Win32FileHandle*)
{
    return true;
}
} // namespace duetos::core

namespace duetos::security
{
bool CanaryMatchesPath(const char* p)
{
    return StrContainsCI(p, "WALLET.DAT");
}
bool CanaryCheck(const char* p, const char*)
{
    ++g_mock.canary_check_calls;
    if (CanaryMatchesPath(p) && g_mock.canary_check_enforces)
    {
        ++g_mock.canary_trip_calls;
        return true;
    }
    return false;
}
void CanaryTrip(const char*, const char*)
{
    ++g_mock.canary_trip_calls;
}
bool PersistenceCheck(const char* p, const char*)
{
    ++g_mock.persistence_check_calls;
    return StrContainsCI(p, "/etc/init.d/");
}
} // namespace duetos::security

namespace duetos::drivers::tty
{
DevPtsNativePathKind DevPtsNativeMatchPath(const char*, u32*)
{
    return DevPtsNativePathKind::None;
}
u64 DevPtsNativeRead(DevPtsHandle, u8*, u64)
{
    return u64(-1);
}
bool DevPtsNativeDup(DevPtsHandle)
{
    return false;
}
void DevPtsNativeClose(DevPtsHandle) {}
u64 DevPtsNativeWrite(DevPtsHandle, const u8*, u64)
{
    return u64(-1);
}
} // namespace duetos::drivers::tty

namespace duetos::ipc
{
i64 PipeReadKernel(u32, u8*, u64, const PipeMark&)
{
    return -1;
}
i64 PipeWriteKernel(u32, const u8*, u64, const PipeMark&)
{
    return -1;
}
} // namespace duetos::ipc

namespace duetos::fs::file_times
{
bool Get(const FileTimesKey&, FileTimes*)
{
    return false;
}
u64 FatDateTimeToFiletime(u16, u16)
{
    return 0;
}
} // namespace duetos::fs::file_times

namespace duetos::fs
{

void FsWatchPublishOnVolume(FsWatchVolume, const char*, u32) {}
void FsWatchPublishRename(FsWatchVolume, const char*, const char*) {}

bool VfsFormatDiskMountPoint(u32, char* out, u64 cap)
{
    if (out != nullptr && cap > 0)
        out[0] = '\0';
    return false;
}
bool VfsMountVisibleFromRoot(const RamfsNode*, const char*)
{
    return true;
}
u64 RamfsFileSize(const RamfsNode*)
{
    return 0;
}
const MountEntry* VfsMountFind(const char*)
{
    return nullptr;
}
bool VfsResolvePathFollowingSymlinksForProcess(const core::Process*, const char*, const char* path, char* out,
                                               u64 out_cap, bool, u32, bool* loop)
{
    if (loop != nullptr)
        *loop = false;
    if (path == nullptr || out == nullptr || out_cap == 0)
        return false;
    std::strncpy(out, path, static_cast<std::size_t>(out_cap - 1));
    out[out_cap - 1] = '\0';
    return true;
}

static bool MapPrefix(const char* path, const char* prefix, VfsBackend backend, u32 handle, bool ro,
                      VfsBackendTarget* out)
{
    const std::size_t plen = std::strlen(prefix);
    if (std::strncmp(path, prefix, plen) != 0)
        return false;
    if (path[plen] != '\0' && path[plen] != '/')
        return false;
    out->backend = backend;
    out->handle = handle;
    out->read_only = ro;
    out->expected_block_generation = 1u;
    out->expected_mount_incarnation = 1u;
    out->custom_root = false;
    const char* rest = (path[plen] == '\0') ? "/" : (path + plen);
    std::strncpy(out->backend_path, rest, sizeof(out->backend_path) - 1);
    out->backend_path[sizeof(out->backend_path) - 1] = '\0';
    return true;
}

bool VfsMapPathForProcess(const core::Process*, const char* path, u64, VfsBackendTarget* out)
{
    if (path == nullptr || out == nullptr)
        return false;
    std::memset(out, 0, sizeof(*out));
    if (MapPrefix(path, "/ro-duet", VfsBackend::DuetFs, 1u, true, out))
        return true;
    if (MapPrefix(path, "/rw-duet", VfsBackend::DuetFs, 1u, false, out))
        return true;
    if (MapPrefix(path, "/ro-fat", VfsBackend::Fat32, 0u, true, out))
        return true;
    if (MapPrefix(path, "/rw-fat", VfsBackend::Fat32, 0u, false, out))
        return true;
    if (MapPrefix(path, "/ro-ntfs", VfsBackend::Ntfs, 2u, true, out))
        return true;
    if (MapPrefix(path, "/rw-ntfs", VfsBackend::Ntfs, 2u, false, out))
        return true;
    if (MapPrefix(path, "/disk/exfat0", VfsBackend::Exfat, 3u, true, out))
        return true;
    if (MapPrefix(path, "/ro-rv", VfsBackend::RamVol, 0u, true, out))
        return true;
    if (MapPrefix(path, "/rw-rv", VfsBackend::RamVol, 0u, false, out))
        return true;
    if (MapPrefix(path, "/tmp", VfsBackend::RamVol, 0u, false, out))
    {
        std::strncpy(out->backend_path, path, sizeof(out->backend_path) - 1);
        out->backend_path[sizeof(out->backend_path) - 1] = '\0';
        return true;
    }
    return false;
}

VfsNode VfsResolveForProcess(const core::Process* proc, const char* path, u64 cap)
{
    VfsNode n{};
    VfsBackendTarget t{};
    if (!VfsMapPathForProcess(proc, path, cap, &t))
        return n;
    n.backend = t.backend;
    n.duetfs_block_handle = t.handle;
    n.expected_block_generation = t.expected_block_generation;
    if (t.backend == VfsBackend::DuetFs)
    {
        const bool is_dir = (std::strcmp(t.backend_path, "/") == 0 || std::strcmp(t.backend_path, "/dir") == 0);
        n.duetfs_kind = is_dir ? duetfs::kKindDir : duetfs::kKindFile;
        n.duetfs_node_id = is_dir ? 1u : g_mock.duet_open_node_id;
        n.duetfs_size_bytes = static_cast<u32>(g_mock.file_size);
    }
    return n;
}

bool RamfsNodeRequiresDiagCap(const RamfsNode*)
{
    return false;
}
bool VfsNodeIsValid(const VfsNode& n)
{
    return n.backend != VfsBackend::Invalid;
}
bool VfsNodeIsDir(const VfsNode& n)
{
    return n.backend == VfsBackend::DuetFs && n.duetfs_kind == duetfs::kKindDir;
}

bool RamVolStat(const char*, u64* sz, bool* is_dir, bool* sealed)
{
    if (sz != nullptr)
        *sz = g_mock.file_size;
    if (is_dir != nullptr)
        *is_dir = false;
    if (sealed != nullptr)
        *sealed = false;
    return true;
}
RamVolCreateStatus RamVolCreateExclusive(const char*, u64* node_out)
{
    ++g_mock.backend_mutations;
    if (node_out != nullptr)
        *node_out = 77u;
    return RamVolCreateStatus::Created;
}
u64 RamVolNodeIdOf(const char*)
{
    return 77u;
}
bool RamVolUnlink(const char*)
{
    ++g_mock.backend_mutations;
    return true;
}
i64 RamVolWrite(const char*, u64, const void*, u64 len, u64* node_out)
{
    if (node_out != nullptr)
        *node_out = 77u;
    return FakeWrite(len);
}
bool RamVolTruncate(const char*, u64, u64* node_out)
{
    ++g_mock.backend_mutations;
    if (node_out != nullptr)
        *node_out = 77u;
    return true;
}
bool RamVolRename(const char*, const char*)
{
    ++g_mock.backend_mutations;
    return true;
}
bool RamVolMkdir(const char*)
{
    ++g_mock.backend_mutations;
    return true;
}
bool RamVolRmdir(const char*)
{
    ++g_mock.backend_mutations;
    return true;
}
bool RamVolSymlink(const char*, const char*)
{
    ++g_mock.backend_mutations;
    return true;
}

Win32Fat32MutateResult Win32Fat32DeleteChecked(const fat32::Volume*, const char*)
{
    ++g_mock.backend_mutations;
    return Win32Fat32MutateResult::Ok;
}
Win32Fat32MutateResult Win32Fat32RenameChecked(const fat32::Volume*, const char*, const char*)
{
    ++g_mock.backend_mutations;
    return Win32Fat32MutateResult::Ok;
}

namespace duetfs
{
Device DeviceForMountHandleForGeneration(u32, u32)
{
    Device d{};
    d.read = &FakeDuetRead;
    return d;
}
u64 DuetFsNodeGeneration(u32, u32)
{
    return g_mock.duet_open_node_gen;
}
u32 DuetFsUnlinkPathTracked(const Device*, u32, const u8*, usize)
{
    ++g_mock.backend_mutations;
    return kStatusOk;
}
u32 DuetFsRenameTracked(const Device*, u32, const u8*, usize, const u8*, usize)
{
    ++g_mock.backend_mutations;
    return kStatusOk;
}
} // namespace duetfs

// One exFAT volume in slot 3 holding /A.TXT ("exfat bytes") and /dir.
constexpr char kExfatBody[] = "exfat bytes";
constexpr u64 kExfatBodyLen = sizeof(kExfatBody) - 1;

namespace exfat
{
u64 ExfatVolumeEpoch(u32 index)
{
    return index == 3u ? g_mock.exfat_epoch : 0u;
}
bool ExfatFindByPathPinned(u32 index, u64 epoch, const char* rel, DirEntry* out)
{
    g_mock.exfat_index = index;
    if (index != 3u || epoch == 0u || epoch != g_mock.exfat_epoch)
        return false;
    *out = DirEntry{};
    if (std::strcmp(rel, "/dir") == 0 || std::strcmp(rel, "/") == 0)
    {
        out->attributes = kAttrDirectory;
        return true;
    }
    out->size_bytes = kExfatBodyLen;
    return std::strcmp(rel, "/A.TXT") == 0 || std::strcmp(rel, "/WALLET.DAT") == 0;
}
i64 ExfatReadPathPinned(u32 index, u64 epoch, const char* rel, u64 offset, void* out, u64 len)
{
    DirEntry e{};
    if (!ExfatFindByPathPinned(index, epoch, rel, &e))
        return -1;
    if (offset >= kExfatBodyLen)
        return 0;
    const u64 take = len < kExfatBodyLen - offset ? len : kExfatBodyLen - offset;
    std::memcpy(out, kExfatBody + offset, static_cast<std::size_t>(take));
    return static_cast<i64>(take);
}
} // namespace exfat

// Backends of the read path no test here reads from.
u64 RamfsCopyFileBytes(const RamfsNode*, u64, void*, u64)
{
    return 0;
}
i64 RamVolRead(const char*, u64, void*, u64)
{
    return -1;
}
i64 fat32::Fat32ReadAt(const Volume*, const DirEntry*, u64, void*, u64)
{
    return -1;
}

namespace ntfs
{
// The driver's own check, made under its lock.
bool NamesLiveRecord(u32 expected)
{
    return expected == g_mock.ntfs_live_sequence;
}
core::Result<void> NtfsReadByReference(const Volume&, u64, u32 expected, u64 offset, void*, u64 len, u64* got,
                                       u64* size)
{
    if (!NamesLiveRecord(expected))
        return core::Err{core::ErrorCode::NotFound};
    constexpr u64 kSize = 64u;
    if (got != nullptr)
        *got = (offset >= kSize) ? 0u : ((len < kSize - offset) ? len : kSize - offset);
    if (size != nullptr)
        *size = kSize;
    return {};
}
const Volume* NtfsVolumeByHandle(u32)
{
    return &g_fake_ntfs;
}
Volume* NtfsVolumeByHandleMutable(u32)
{
    return &g_fake_ntfs;
}
bool NtfsVolumeIsWritable(const Volume*)
{
    return true;
}
core::Result<void> NtfsLookupPath(const Volume&, const char*, DirEntry* out)
{
    if (out != nullptr)
    {
        std::memset(out, 0, sizeof(*out));
        out->mft_reference = 24u;
        out->sequence = 1u;
        out->is_directory = false;
    }
    return {};
}
core::Result<void> NtfsCreateFile(Volume&, const char*, bool, u64* out_ref, u16* out_sequence)
{
    ++g_mock.backend_mutations;
    if (out_ref != nullptr)
        *out_ref = 25u;
    if (out_sequence != nullptr)
        *out_sequence = 1u;
    return {};
}
core::Result<void> NtfsWriteFile(Volume&, u64, u64, const void*, u64 len, u64* out_w, u64* out_sb, u32 expected)
{
    if (!NamesLiveRecord(expected))
        return core::Err{core::ErrorCode::NotFound};
    ++g_mock.backend_mutations;
    if (out_w != nullptr)
        *out_w = len;
    if (out_sb != nullptr)
        *out_sb = 64u;
    return {};
}
core::Result<void> NtfsWriteFileNoHole(Volume&, u64, u64, const void*, u64 len, u64* out_w, u32 expected)
{
    if (!NamesLiveRecord(expected))
        return core::Err{core::ErrorCode::NotFound};
    ++g_mock.backend_mutations;
    if (out_w != nullptr)
        *out_w = len;
    return {};
}
core::Result<void> NtfsTruncateFile(Volume&, u64, u64, u32 expected)
{
    if (!NamesLiveRecord(expected))
        return core::Err{core::ErrorCode::NotFound};
    ++g_mock.backend_mutations;
    return {};
}
core::Result<void> NtfsDeleteFile(Volume&, const char*, u64 only_record, u16 only_sequence)
{
    if (only_record != 0 && !NamesLiveRecord(only_sequence))
        return core::Err{core::ErrorCode::NotFound};
    ++g_mock.backend_mutations;
    return {};
}
core::Result<void> NtfsRename(Volume&, const char*, const char*)
{
    ++g_mock.backend_mutations;
    return {};
}
} // namespace ntfs

namespace fat32
{
const Volume* Fat32Volume(u32)
{
    return &g_fake_fat32;
}
u64 Fat32VolumeMountIncarnation(const Volume*)
{
    return 1u;
}
Fat32PinnedVolumeGuard::Fat32PinnedVolumeGuard(const Volume* v, u32, u32, u64)
    : m_slot(0), m_owns(false), m_valid(v != nullptr)
{
}
Fat32PinnedVolumeGuard::~Fat32PinnedVolumeGuard() {}
bool Fat32LookupPath(const Volume*, const char*, DirEntry* out)
{
    if (out != nullptr)
    {
        std::memset(out, 0, sizeof(*out));
        out->slot_pos = 4096u;
        out->slot_gen = 1u;
        out->size_bytes = static_cast<u32>(g_mock.file_size);
        out->mount_incarnation = 1u;
    }
    return true;
}
bool Fat32EntryAtSlot(const Volume*, u64 pos, u64 gen, DirEntry* out)
{
    if (out != nullptr)
    {
        std::memset(out, 0, sizeof(*out));
        out->slot_pos = pos;
        out->slot_gen = gen;
        out->size_bytes = 64u;
        out->mount_incarnation = 1u;
    }
    return true;
}
bool Fat32EntryMatchesLiveVolume(const Volume*, const DirEntry&)
{
    return true;
}
i64 Fat32CreateAtPath(const Volume*, const char*, const void*, u64 len)
{
    return FakeWrite(len);
}
bool Fat32DeleteAtPath(const Volume*, const char*)
{
    ++g_mock.backend_mutations;
    return true;
}
bool Fat32MkdirAtPath(const Volume*, const char*)
{
    ++g_mock.backend_mutations;
    return true;
}
bool Fat32RmdirAtPath(const Volume*, const char*)
{
    ++g_mock.backend_mutations;
    return true;
}
i64 Fat32WriteAtSlot(const Volume*, u64, u64, u64, const void*, u64 len, Fat32SlotWriteMode, u64* sb, DirEntry* after)
{
    if (sb != nullptr)
        *sb = g_mock.file_size;
    if (after != nullptr)
    {
        std::memset(after, 0, sizeof(*after));
        after->slot_pos = 4096u;
        after->slot_gen = 1u;
        after->size_bytes = static_cast<u32>(g_mock.file_size);
    }
    return FakeWrite(len);
}
i64 Fat32WriteInPlace(const Volume*, const DirEntry*, u64, const void*, u64 len)
{
    return FakeWrite(len);
}
i64 Fat32WriteAtPath(const Volume*, const char*, u64, const void*, u64 len)
{
    return FakeWrite(len);
}
i64 Fat32TruncateAtSlot(const Volume*, u64, u64, u64 new_size)
{
    ++g_mock.backend_mutations;
    return static_cast<i64>(new_size);
}
Fat32CheckedStatus Fat32TruncateChecked(const Volume*, const char*, u64, u64, u64, DirEntry*, DirEntry*)
{
    ++g_mock.backend_mutations;
    return Fat32CheckedStatus::Ok;
}
} // namespace fat32

} // namespace duetos::fs

extern "C"
{
    // A path ending in ".txt" names a regular file, everything else a directory.
    u32 duetfs_lookup(const duetos::fs::duetfs::Device*, const u8* path, usize, duetos::fs::duetfs::LookupResult* out)
    {
        const char* p = reinterpret_cast<const char*>(path);
        const usize n = std::strlen(p);
        *out = {};
        out->kind = (n > 4 && std::strcmp(p + n - 4, ".txt") == 0) ? duetos::fs::duetfs::kKindFile
                                                                   : duetos::fs::duetfs::kKindDir;
        return duetos::fs::duetfs::kStatusOk;
    }
    u32 duetfs_create_path(const duetos::fs::duetfs::Device*, const u8*, usize, u32, u32* out_id)
    {
        ++g_mock.backend_mutations;
        if (out_id != nullptr)
            *out_id = 55u;
        return duetos::fs::duetfs::kStatusOk;
    }
    u32 duetfs_read_file(const duetos::fs::duetfs::Device*, u32, u32, void*, usize, usize*)
    {
        return duetos::fs::duetfs::kStatusIo;
    }
    u32 duetfs_node_size(const duetos::fs::duetfs::Device*, u32, u32*)
    {
        return duetos::fs::duetfs::kStatusIo;
    }
    u32 duetfs_write_at(const duetos::fs::duetfs::Device*, u32, u32, const void*, usize len, usize* wrote)
    {
        ++g_mock.backend_mutations;
        if (wrote != nullptr)
            *wrote = len;
        return duetos::fs::duetfs::kStatusOk;
    }
    u32 duetfs_write_at_no_hole(const duetos::fs::duetfs::Device*, u32, u32, const void*, usize len, usize* wrote)
    {
        ++g_mock.backend_mutations;
        if (wrote != nullptr)
            *wrote = len;
        return duetos::fs::duetfs::kStatusOk;
    }
    u32 duetfs_truncate(const duetos::fs::duetfs::Device*, u32, u32)
    {
        ++g_mock.backend_mutations;
        return duetos::fs::duetfs::kStatusOk;
    }
    u32 duetfs_create_symlink(const duetos::fs::duetfs::Device*, const u8*, usize, const u8*, usize, u32* out_id)
    {
        ++g_mock.backend_mutations;
        if (out_id != nullptr)
            *out_id = 56u;
        return duetos::fs::duetfs::kStatusOk;
    }
    u32 duetfs_link(const duetos::fs::duetfs::Device*, const u8*, usize, const u8*, usize)
    {
        ++g_mock.backend_mutations;
        return duetos::fs::duetfs::kStatusOk;
    }
} // extern "C"

// The disk quota policy's kernel services (fs/quota_policy.h).
namespace duetos::fs::quota
{
u32 QuotaPolicyCallerUid()
{
    return 1000u;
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
    return false;
}
u64 QuotaPolicyOrphanBlocks(u32, u32)
{
    return 0u;
}
} // namespace duetos::fs::quota

// ---------------------------------------------------------------------------
// Extracted verbatim functions from kernel/fs/file_route.cpp
// ---------------------------------------------------------------------------

namespace duetos::fs::routing
{

namespace
{

constexpr u64 kPathMax = 256;

bool CopyCStringCap(char* dst, u64 dst_cap, const char* src)
{
    if (dst == nullptr || dst_cap == 0 || src == nullptr)
        return false;
    u64 i = 0;
    while (src[i] != '\0' && i + 1 < dst_cap)
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
    return src[i] == '\0';
}

bool CopyPathInto(char (&dst)[core::Process::Win32FileHandle::kFat32PathCap], const char* src)
{
    if (src == nullptr)
    {
        dst[0] = '\0';
        return true;
    }
    return CopyCStringCap(dst, sizeof(dst), src);
}

void ZeroDirEntry(fat32::DirEntry& e)
{
    std::memset(&e, 0, sizeof(e));
}
void CopyDirEntry(fat32::DirEntry& d, const fat32::DirEntry& s)
{
    d = s;
}

struct Fat32RoutePin
{
    u32 expected_block_gen = 0;
    u64 expected_incarnation = 0;
    bool IsPinned() const { return expected_incarnation != 0u || expected_block_gen != 0u; }
    bool Matches(const Fat32RoutePin& o) const
    {
        return expected_block_gen == o.expected_block_gen && expected_incarnation == o.expected_incarnation;
    }
};

class Fat32RoutePinGuard final
{
  public:
    Fat32RoutePinGuard(const fat32::Volume* vol, const Fat32RoutePin&) : m_valid(vol != nullptr) {}
    bool Valid() const { return m_valid; }

  private:
    bool m_valid;
};

FsWatchVolume WatchVolume(VfsBackend backend, u32 handle)
{
    return FsWatchVolume{static_cast<u32>(backend), handle};
}

void PublishHandleModify(const core::Process::Win32FileHandle&) {}
void PublishRenameWatch(FsWatchVolume, const char*, const char*) {}

duetfs::Device DuetFsDeviceFor(u32 h, u32 g = 0u)
{
    return duetfs::DeviceForMountHandleForGeneration(h, g);
}

u64 PathLen(const char* p)
{
    return p != nullptr ? std::strlen(p) : 0;
}

bool DuetFsHandleNodeIsLive(const core::Process::Win32FileHandle&)
{
    return true;
}
BackingFileIdentity HandleNtfsIdentity(const core::Process::Win32FileHandle& h)
{
    return BackingIdentityNtfs(h.ntfs_block_handle, NtfsFullMftReference(h.ntfs_mft_ref, h.ntfs_sequence));
}
BackingFileIdentity HandleDuetFsIdentity(const core::Process::Win32FileHandle& h)
{
    return BackingIdentityOf(core::Process::kLinuxFdBackingDuetFs, h.duetfs_block_handle, h.duetfs_node_id,
                             h.duetfs_generation, h.expected_block_gen);
}
bool RefreshFat32HandleEntry(const fat32::Volume*, core::Process::Win32FileHandle&)
{
    return true;
}
bool ResolveNtfsFileSize(const ntfs::Volume&, u64, u16, u64* out)
{
    if (out != nullptr)
        *out = g_mock.file_size;
    return true;
}
u64 HandleSize(const core::Process::Win32FileHandle&)
{
    return g_mock.file_size;
}

drivers::tty::DevPtsHandle DevPtsHandleOf(const core::Process::Win32FileHandle&)
{
    return drivers::tty::kInvalidDevPtsHandle;
}
u64 OpenDevPtsForProcess(core::Process*, const char*, u32, u32)
{
    return u64(-1);
}

class HandleReservation final
{
  public:
    explicit HandleReservation(core::Process*) {}
    bool IsValid() const { return g_mock.next_handle < 16u; }
    u64 Publish(const core::Process::Win32FileHandle& h)
    {
        const u64 slot = g_mock.next_handle++;
        if (slot >= 16u)
            return u64(-1);
        g_mock.table[slot] = h;
        g_mock.table_used[slot] = true;
        return slot;
    }
};

class HandleOperation final
{
  public:
    HandleOperation(core::Process*, u64 handle, const ipc::PipeMark* = nullptr) : m_slot(handle) {}
    ipc::PipeMark PipeStart() const { return {}; }
    bool IsValid() const { return m_slot < 16u && g_mock.table_used[m_slot]; }
    const core::Process::Win32FileHandle& Snapshot() const { return g_mock.table[m_slot]; }
    void KeepCursor() { m_keep = true; }
    bool TransferPipeRetainToTable() { return false; }
    bool CommitMutable(const core::Process::Win32FileHandle& updated)
    {
        if (!IsValid())
            return false;
        const u64 old_cur = g_mock.table[m_slot].cursor;
        g_mock.table[m_slot] = updated;
        if (m_keep)
            g_mock.table[m_slot].cursor = old_cur;
        return true;
    }

  private:
    u64 m_slot = 0;
    bool m_keep = false;
};

bool IsStreamHandle(core::Process*, u64 slot)
{
    using Kind = core::Process::FsBackingKind;
    return slot < 16u && g_mock.table_used[slot] &&
           (g_mock.table[slot].kind == Kind::Pipe || g_mock.table[slot].kind == Kind::DevPts);
}

#include "dpfr_ro_access_helper.inc"
#include "dpfr_canary_node_helpers.inc"
#include "dpfr_parse_disk_path.inc"
#include "dpfr_parse_duetfs_path.inc"
#include "dpfr_duetfs_matches_pin.inc"
#include "dpfr_parse_ramvol_path.inc"
#include "dpfr_parse_ntfs_path.inc"
#include "dpfr_parse_exfat_path.inc"
#include "dpfr_is_live_file_kind.inc"
#include "dpfr_deliver_regular_read.inc"
#define HandleSize RealHandleSize
#include "dpfr_handle_size.inc"
#undef HandleSize
#include "dpfr_allow_rename_endpoints.inc"

} // namespace

bool StatPathForProcess(core::Process*, const char*, u64* size, bool*, bool*)
{
    if (size != nullptr)
        *size = g_mock.file_size;
    return g_mock.rename_target_exists;
}

#include "dpfr_open_for_process.inc"
#include "dpfr_read_for_process_impl.inc"
#include "dpfr_read_for_process.inc"
#include "dpfr_duplicate_for_child.inc"
#include "dpfr_file_write_cap_kind.inc"
#include "dpfr_write_for_process_impl.inc"
#include "dpfr_write_for_process.inc"
#include "dpfr_write_at_for_process.inc"
#include "dpfr_truncate_handle.inc"
#include "dpfr_create_for_process.inc"
#include "dpfr_file_times.inc"
#include "dpfr_unlink_for_process.inc"
#include "dpfr_rename_for_process.inc"
#include "dpfr_mkdir_for_process.inc"
#include "dpfr_rmdir_for_process.inc"
#include "dpfr_truncate_path.inc"
#include "dpfr_symlink_for_process.inc"
#include "dpfr_link_for_process.inc"

} // namespace duetos::fs::routing

namespace
{

using namespace duetos::fs;
using namespace duetos::fs::routing;

// ---------------------------------------------------------------------------
// 1. gm:s23:00 -- Read-only mounts refuse all mutations + write opens/handles
// ---------------------------------------------------------------------------
void TestReadOnlyMountEnforcement()
{
    ResetMock();
    core::Process proc{};
    const u8 data[4] = {'T', 'E', 'S', 'T'};

    // Path-based mutators on every RO mount must fail with 0 backend mutations.
    const char* ro_paths[] = {"/ro-duet/f.txt", "/ro-fat/f.txt", "/ro-ntfs/f.txt", "/ro-rv/f.txt",
                              "/disk/exfat0/A.TXT"};
    for (const char* p : ro_paths)
    {
        g_mock.backend_mutations = 0;
        EXPECT_EQ(CreateForProcess(&proc, p, data, sizeof(data)), u64(-1));
        EXPECT_FALSE(UnlinkForProcess(&proc, p, nullptr));
        EXPECT_FALSE(MkdirForProcess(&proc, p));
        EXPECT_FALSE(RmdirForProcess(&proc, p));
        EXPECT_FALSE(TruncateForProcess(&proc, p, 4u));
        EXPECT_EQ(g_mock.backend_mutations, 0);
    }

    // Rename involving RO mount (RO->RO, RO->RW, RW->RO) must fail with 0 mutations.
    g_mock.backend_mutations = 0;
    EXPECT_FALSE(RenameForProcess(&proc, "/ro-duet/a", "/ro-duet/b", nullptr));
    EXPECT_FALSE(RenameForProcess(&proc, "/ro-duet/a", "/rw-duet/b", nullptr));
    EXPECT_FALSE(RenameForProcess(&proc, "/rw-duet/a", "/ro-duet/b", nullptr));
    EXPECT_FALSE(RenameForProcess(&proc, "/ro-fat/a", "/ro-fat/b", nullptr));
    EXPECT_FALSE(RenameForProcess(&proc, "/ro-ntfs/a", "/ro-ntfs/b", nullptr));
    EXPECT_FALSE(RenameForProcess(&proc, "/ro-rv/a", "/ro-rv/b", nullptr));
    EXPECT_FALSE(RenameForProcess(&proc, "/ro-rv/a", "/rw-rv/b", nullptr));
    EXPECT_FALSE(RenameForProcess(&proc, "/rw-rv/a", "/ro-rv/b", nullptr));
    EXPECT_FALSE(SymlinkForProcess(&proc, "/ro-duet/sym", "/x"));
    EXPECT_FALSE(SymlinkForProcess(&proc, "/ro-rv/sym", "/x"));
    EXPECT_FALSE(LinkForProcess(&proc, "/ro-duet/a", "/ro-duet/b"));
    EXPECT_FALSE(LinkForProcess(&proc, "/rw-duet/a", "/ro-duet/b"));
    EXPECT_FALSE(LinkForProcess(&proc, "/ro-duet/a", "/rw-duet/b"));
    EXPECT_EQ(g_mock.backend_mutations, 0);

    // OpenForProcess on RO mounts: write-only open refused; legacy open succeeds
    // for reads but refuses Write, WriteAt, Truncate(handle), and SetFileTime.
    for (const char* p : ro_paths)
    {
        g_mock.backend_mutations = 0;
        const u64 wo = OpenForProcess(&proc, p, Win32FileAccessNormalize(kGenericWrite), 0);
        EXPECT_EQ(wo, u64(-1));

        const u64 h = OpenForProcess(&proc, p, Win32FileAccessLegacy(), 0);
        EXPECT_TRUE(h != u64(-1));
        if (h != u64(-1))
        {
            EXPECT_EQ(WriteForProcess(&proc, h, data, sizeof(data)), u64(-1));
            EXPECT_EQ(WriteAtForProcess(&proc, h, data, sizeof(data), 0u), u64(-1));
            EXPECT_EQ(TruncateForProcess(&proc, h, 0), u64(-1));
            file_times::FileTimesKey fk{};
            file_times::FileTimes ft{};
            EXPECT_FALSE(FileTimesForProcess(&proc, h, &fk, &ft, kWin32FileNeedSetTimes));
            EXPECT_TRUE(FileTimesForProcess(&proc, h, &fk, &ft, kWin32FileNeedRead));
        }
        EXPECT_EQ(g_mock.backend_mutations, 0);
    }

    // Positive check: RW mounts still allow mutations.
    EXPECT_TRUE(MkdirForProcess(&proc, "/rw-duet/okdir"));
    EXPECT_TRUE(MkdirForProcess(&proc, "/rw-fat/okdir"));
    EXPECT_TRUE(g_mock.backend_mutations >= 2);
}

// ---------------------------------------------------------------------------
// 2. gm:s23:01 -- Canary/Persistence gates on Link/Symlink/Mkdir/Rmdir + inode
// ---------------------------------------------------------------------------
void TestCanaryPersistenceAndHardlinkBypassBlocked()
{
    ResetMock();
    core::Process proc{};

    // LinkForProcess must enforce CanaryCheck and PersistenceCheck on both endpoints.
    g_mock.backend_mutations = 0;
    EXPECT_FALSE(LinkForProcess(&proc, "/rw-duet/WALLET.DAT", "/rw-duet/benign.txt"));
    EXPECT_FALSE(LinkForProcess(&proc, "/rw-duet/benign.txt", "/rw-duet/WALLET.DAT"));
    EXPECT_FALSE(LinkForProcess(&proc, "/rw-duet/etc/init.d/evil", "/rw-duet/benign.txt"));
    EXPECT_FALSE(LinkForProcess(&proc, "/rw-duet/benign.txt", "/rw-duet/etc/init.d/evil"));
    EXPECT_EQ(g_mock.backend_mutations, 0);

    // SymlinkForProcess must enforce both checks on DuetFS and RamVol.
    EXPECT_FALSE(SymlinkForProcess(&proc, "/rw-duet/WALLET.DAT", "/x"));
    EXPECT_FALSE(SymlinkForProcess(&proc, "/rw-duet/etc/init.d/evil", "/x"));
    EXPECT_FALSE(SymlinkForProcess(&proc, "/rw-rv/etc/init.d/evil", "/x"));
    EXPECT_EQ(g_mock.backend_mutations, 0);

    // MkdirForProcess must enforce both checks on DuetFS, FAT32, NTFS, RamVol.
    EXPECT_FALSE(MkdirForProcess(&proc, "/rw-duet/WALLET.DAT"));
    EXPECT_FALSE(MkdirForProcess(&proc, "/rw-duet/etc/init.d/evil"));
    EXPECT_FALSE(MkdirForProcess(&proc, "/rw-fat/WALLET.DAT"));
    EXPECT_FALSE(MkdirForProcess(&proc, "/rw-fat/etc/init.d/evil"));
    EXPECT_FALSE(MkdirForProcess(&proc, "/rw-ntfs/etc/init.d/evil"));
    EXPECT_FALSE(MkdirForProcess(&proc, "/rw-rv/etc/init.d/evil"));
    EXPECT_EQ(g_mock.backend_mutations, 0);

    // RmdirForProcess must enforce PersistenceCheck on all 4 backends.
    EXPECT_FALSE(RmdirForProcess(&proc, "/rw-duet/etc/init.d/evil"));
    EXPECT_FALSE(RmdirForProcess(&proc, "/rw-fat/etc/init.d/evil"));
    EXPECT_FALSE(RmdirForProcess(&proc, "/rw-ntfs/etc/init.d/evil"));
    EXPECT_FALSE(RmdirForProcess(&proc, "/rw-rv/etc/init.d/evil"));
    EXPECT_EQ(g_mock.backend_mutations, 0);

    // Inode-based canary tracking for DuetFS: open canary path (node 42, gen 7),
    // then open pre-existing hard-link alias resolving to SAME node 42, gen 7.
    // Alias handle MUST carry is_canary == true and refuse write/truncate!
    g_mock.duet_open_node_id = 42u;
    g_mock.duet_open_node_gen = 7u;
    const u64 h_canary = OpenForProcess(&proc, "/rw-duet/WALLET.DAT", Win32FileAccessLegacy(), 0);
    EXPECT_TRUE(h_canary != u64(-1));
    EXPECT_TRUE(g_mock.table[h_canary].is_canary);

    const u64 h_alias = OpenForProcess(&proc, "/rw-duet/benign_alias.txt", Win32FileAccessLegacy(), 0);
    EXPECT_TRUE(h_alias != u64(-1));
    EXPECT_TRUE(g_mock.table[h_alias].is_canary);
    const u8 b[2] = {'X', 'Y'};
    g_mock.backend_mutations = 0;
    const int trips_before = g_mock.canary_trip_calls;
    EXPECT_EQ(WriteForProcess(&proc, h_alias, b, sizeof(b)), u64(-1));
    EXPECT_EQ(TruncateForProcess(&proc, h_alias, 0), u64(-1));
    EXPECT_TRUE(g_mock.canary_trip_calls >= trips_before + 2);
    EXPECT_EQ(g_mock.backend_mutations, 0);
}

// ---------------------------------------------------------------------------
// 3. gm:s23:02 -- RamVol OpenForProcess & CreateForProcess stamp is_canary
// ---------------------------------------------------------------------------
void TestRamVolHandleStampsCanary()
{
    ResetMock();
    core::Process proc{};
    const u8 data[4] = {'E', 'V', 'I', 'L'};

    const u64 h = OpenForProcess(&proc, "/tmp/WALLET.DAT", Win32FileAccessLegacy(), 0);
    EXPECT_TRUE(h != u64(-1));
    EXPECT_TRUE(g_mock.table[h].is_canary);

    g_mock.backend_mutations = 0;
    const int trips_before = g_mock.canary_trip_calls;
    EXPECT_EQ(WriteForProcess(&proc, h, data, sizeof(data)), u64(-1));
    EXPECT_EQ(TruncateForProcess(&proc, h, 0), u64(-1));
    EXPECT_TRUE(g_mock.canary_trip_calls >= trips_before + 2);
    EXPECT_EQ(g_mock.backend_mutations, 0);

    // Even if CanaryCheck is in Advisory mode during CreateForProcess, the
    // returned RamVol handle must still stamp is_canary == true.
    g_mock.canary_check_enforces = false;
    const u64 hc = CreateForProcess(&proc, "/tmp/WALLET.DAT", data, sizeof(data));
    EXPECT_TRUE(hc != u64(-1));
    EXPECT_TRUE(g_mock.table[hc].is_canary);
}

// ---------------------------------------------------------------------------
// 4. d-rofs -- a Win32 program opens and reads a file on an exFAT mount
// ---------------------------------------------------------------------------
void TestExfatOpenAndRead()
{
    ResetMock();
    core::Process proc{};
    char buf[32] = {};

    const u32 read_access = Win32FileAccessNormalize(kGenericRead);
    const u64 h = OpenForProcess(&proc, "/disk/exfat0/A.TXT", read_access, 0);
    EXPECT_TRUE(h != u64(-1));
    if (h != u64(-1))
    {
        EXPECT_EQ(ReadForProcess(&proc, h, buf, 6), 6u);
        EXPECT_EQ(ReadForProcess(&proc, h, buf + 6, sizeof(buf) - 6), kExfatBodyLen - 6);
        EXPECT_EQ(std::string(buf), std::string(kExfatBody));
        EXPECT_EQ(ReadForProcess(&proc, h, buf, sizeof(buf)), 0u); // end of file
        EXPECT_EQ(g_mock.exfat_index, 3u);

        core::Process::Win32FileHandle& row = g_mock.table[h];
        EXPECT_TRUE(IsLiveFileKind(row.kind));
        EXPECT_TRUE(FileWriteKindRequiresFsWriteCap(row.kind));
        EXPECT_EQ(RealHandleSize(row), kExfatBodyLen);
        // Even an untracked row (granted access 0) cannot write or resize.
        const u32 granted = row.granted_access;
        row.granted_access = 0;
        g_mock.backend_mutations = 0;
        EXPECT_EQ(WriteForProcess(&proc, h, buf, 4), u64(-1));
        EXPECT_EQ(TruncateForProcess(&proc, h, 0), u64(-1));
        EXPECT_EQ(g_mock.backend_mutations, 0);
        row.granted_access = granted;

        // A child inherits the open file with its position.
        core::Process child{};
        EXPECT_EQ(DuplicateForChild(&proc, h, &child), 0x1100u);
        EXPECT_TRUE(g_mock.child_row.kind == row.kind);
        EXPECT_EQ(g_mock.child_row.cursor, kExfatBodyLen);

        // The volume was replaced: the old handle reads nothing from the new one.
        row.cursor = 0;
        g_mock.exfat_epoch = 8u;
        EXPECT_EQ(ReadForProcess(&proc, h, buf, sizeof(buf)), u64(-1));
        g_mock.exfat_epoch = 7u;
    }

    EXPECT_EQ(OpenForProcess(&proc, "/disk/exfat0/A.TXT", Win32FileAccessNormalize(kGenericWrite), 0), u64(-1));
    EXPECT_EQ(OpenForProcess(&proc, "/disk/exfat0/NONE.TXT", read_access, 0), u64(-1));
    EXPECT_EQ(OpenForProcess(&proc, "/disk/exfat0/dir", read_access, 0), u64(-1));
    EXPECT_EQ(OpenForProcess(&proc, "/disk/exfat0", read_access, 0), u64(-1));
    const u64 canary = OpenForProcess(&proc, "/disk/exfat0/WALLET.DAT", read_access, 0);
    EXPECT_TRUE(canary != u64(-1) && g_mock.table[canary].is_canary);
}

// ---------------------------------------------------------------------------
// 5. The Win32 routes charge disk quota for what they grow and refund what
//    they free, on FAT32 and RamVol.
// ---------------------------------------------------------------------------
namespace q = duetos::fs::quota;

u64 BlocksUsedOn(const char* mount_point)
{
    q::QuotaPolicyMount m{};
    for (u32 i = 0; q::QuotaPolicyGet(i, &m); ++i)
    {
        if (std::strcmp(m.mount_point, mount_point) == 0)
            return m.users[0].blocks_used;
    }
    return ~0ull;
}

void TestRoutesApplyQuota()
{
    struct Volume
    {
        const char* mount_point;
        duetos::fs::FsType type;
        const char* file;
    };
    const Volume volumes[] = {{"/rw-fat", duetos::fs::FsType::Fat32, "/rw-fat/q.bin"},
                              {"/tmp", duetos::fs::FsType::RamVol, "/tmp/q.bin"}};
    static u8 data[1u << 20] = {};

    q::QuotaPolicyResetAll();
    q::QuotaBridgeResetAll();
    q::QuotaResetAll();
    for (const Volume& v : volumes)
    {
        EXPECT_EQ(q::QuotaPolicyEnable(v.mount_point), q::QuotaPolicyStatus::Ok);
        q::QuotaPolicyOnMount(v.mount_point, v.type, 0u, 1u);
        // Four blocks.
        EXPECT_EQ(q::QuotaPolicySetLimit(v.mount_point, 1000u, 0u, 16384u, 0u, 0u), q::QuotaPolicyStatus::Ok);
    }

    for (const Volume& v : volumes)
    {
        ResetMock();
        core::Process proc{};
        g_mock.file_size = 0u;
        const u64 h = OpenForProcess(&proc, v.file, Win32FileAccessLegacy(), 0);
        EXPECT_TRUE(h != u64(-1));

        // A write charges what it grows the file by.
        EXPECT_EQ(WriteForProcess(&proc, h, data, 8192u), 8192u);
        EXPECT_EQ(BlocksUsedOn(v.mount_point), 2u);
        // A short write keeps only what was written; a failed one, nothing.
        g_mock.file_size = 8192u;
        g_mock.write_result = 100;
        EXPECT_EQ(WriteForProcess(&proc, h, data, 8192u), 100u);
        EXPECT_EQ(BlocksUsedOn(v.mount_point), 3u);
        g_mock.file_size = 8292u;
        g_mock.write_result = -1;
        EXPECT_EQ(WriteForProcess(&proc, h, data, 8192u), u64(-1));
        EXPECT_EQ(BlocksUsedOn(v.mount_point), 3u);
        // Past the limit nothing reaches the volume.
        g_mock.write_result = -2;
        g_mock.backend_mutations = 0;
        EXPECT_EQ(WriteForProcess(&proc, h, data, sizeof(data)), u64(-1));
        EXPECT_EQ(g_mock.backend_mutations, 0);

        // Truncate by handle: growth is charged, a shrink refunded.
        g_mock.file_size = 12288u;
        EXPECT_EQ(TruncateForProcess(&proc, h, 16384), 0u);
        EXPECT_EQ(BlocksUsedOn(v.mount_point), 4u);
        g_mock.file_size = 16384u;
        g_mock.backend_mutations = 0;
        EXPECT_EQ(TruncateForProcess(&proc, h, 1 << 20), u64(-1));
        EXPECT_EQ(g_mock.backend_mutations, 0);
        EXPECT_EQ(TruncateForProcess(&proc, h, 0), 0u);
        EXPECT_EQ(BlocksUsedOn(v.mount_point), 0u);

        // Truncate by path does the same.
        g_mock.file_size = 0u;
        EXPECT_TRUE(TruncateForProcess(&proc, v.file, 8192u));
        EXPECT_EQ(BlocksUsedOn(v.mount_point), 2u);
        g_mock.file_size = 8192u;
        g_mock.backend_mutations = 0;
        EXPECT_FALSE(TruncateForProcess(&proc, v.file, 1u << 20));
        EXPECT_EQ(g_mock.backend_mutations, 0);
        EXPECT_TRUE(TruncateForProcess(&proc, v.file, 0u));
        EXPECT_EQ(BlocksUsedOn(v.mount_point), 0u);

        // Create with contents.
        EXPECT_TRUE(CreateForProcess(&proc, v.file, data, 8192u) != u64(-1));
        EXPECT_EQ(BlocksUsedOn(v.mount_point), 2u);
        g_mock.write_result = -1;
        EXPECT_EQ(CreateForProcess(&proc, v.file, data, 4096u), u64(-1));
        EXPECT_EQ(BlocksUsedOn(v.mount_point), 2u);
        g_mock.write_result = -2;
        g_mock.backend_mutations = 0;
        EXPECT_EQ(CreateForProcess(&proc, v.file, data, 16384u), u64(-1));
        EXPECT_EQ(BlocksUsedOn(v.mount_point), 2u);
    }
    q::QuotaPolicyResetAll();
    q::g_quota_hooks = nullptr;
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

// ---------------------------------------------------------------------------
// 6. RemoveDirectory must never delete a regular file
// ---------------------------------------------------------------------------
void TestRmdirRefusesRegularFile()
{
    ResetMock();
    core::Process proc{};
    g_mock.backend_mutations = 0;
    EXPECT_FALSE(RmdirForProcess(&proc, "/rw-duet/notes.txt"));
    EXPECT_EQ(g_mock.backend_mutations, 0);
    EXPECT_TRUE(RmdirForProcess(&proc, "/rw-duet/emptydir"));
    EXPECT_EQ(g_mock.backend_mutations, 1);
}

// ---------------------------------------------------------------------------
// 7. The mass-overwrite guard is told new data from destroyed files
// ---------------------------------------------------------------------------
void TestGuardSeesNewDataAndDestroyedFiles()
{
    const u8 data[8] = {};
    for (const char* root : {"/rw-duet", "/rw-fat", "/rw-ntfs", "/rw-rv"})
    {
        ResetMock();
        core::g_changes = {};
        core::Process proc{};
        const std::string file = std::string(root) + "/f.txt";
        const std::string other = std::string(root) + "/g.txt";

        // A new file: all of it is new data, however much is rewritten.
        const u64 made = CreateForProcess(&proc, file.c_str(), data, 4);
        EXPECT_TRUE(made != u64(-1));
        EXPECT_EQ(WriteForProcess(&proc, made, data, 8), 8u);
        EXPECT_EQ(WriteAtForProcess(&proc, made, data, 8, 0), 8u);
        ExpectChanges("write to a new file", 0, 20, 0);
        EXPECT_EQ(TruncateForProcess(&proc, made, i64(10)), 0u);
        ExpectChanges("cut a new file", 0, 0, 0);

        // An existing file: one file, once per handle, and each byte.
        const u64 old = OpenForProcess(&proc, file.c_str(), Win32FileAccessLegacy(), 0);
        EXPECT_TRUE(old != u64(-1));
        ExpectChanges("open", 0, 0, 0);
        EXPECT_EQ(WriteForProcess(&proc, old, data, 0), 0u);
        EXPECT_EQ(WriteForProcess(&proc, old, data, 8), 8u);
        EXPECT_EQ(WriteAtForProcess(&proc, old, data, 8, 0), 8u);
        ExpectChanges("write in place", 16, 0, 1);

        // Longer or the same length destroys nothing; shorter does. Cut to
        // nothing, the handle has an empty file to fill.
        const u64 cut = OpenForProcess(&proc, file.c_str(), Win32FileAccessLegacy(), 0);
        EXPECT_EQ(TruncateForProcess(&proc, cut, i64(65)), 0u);
        EXPECT_EQ(TruncateForProcess(&proc, cut, i64(64)), 0u);
        ExpectChanges("grow", 0, 0, 0);
        EXPECT_EQ(TruncateForProcess(&proc, cut, i64(63)), 0u);
        ExpectChanges("cut by one byte", 0, 0, 1);
        EXPECT_EQ(TruncateForProcess(&proc, cut, i64(0)), 0u);
        EXPECT_EQ(WriteForProcess(&proc, cut, data, 8), 8u);
        ExpectChanges("cut to nothing and refill", 0, 8, 0); // counted above

        // By name.
        EXPECT_TRUE(UnlinkForProcess(&proc, file.c_str(), nullptr));
        ExpectChanges("delete", 0, 0, 1);
        EXPECT_TRUE(TruncateForProcess(&proc, file.c_str(), u64(0)));
        ExpectChanges("truncate by path", 0, 0, 1);
        EXPECT_TRUE(RenameForProcess(&proc, file.c_str(), other.c_str(), nullptr));
        ExpectChanges("rename over a file", 0, 0, 1);
        g_mock.rename_target_exists = false;
        EXPECT_TRUE(RenameForProcess(&proc, file.c_str(), other.c_str(), nullptr));
        ExpectChanges("rename to a free name", 0, 0, 0);
    }

    // A write that failed is not a change, and does not use up the handle's
    // first one.
    ResetMock();
    core::Process proc{};
    const u64 h = OpenForProcess(&proc, "/rw-fat/f.txt", Win32FileAccessLegacy(), 0);
    g_mock.write_result = -1;
    EXPECT_EQ(WriteForProcess(&proc, h, data, 8), u64(-1));
    ExpectChanges("failed write", 0, 0, 0);
    g_mock.write_result = -2;
    EXPECT_EQ(WriteForProcess(&proc, h, data, 8), 8u);
    ExpectChanges("write after a failed one", 8, 0, 1);
    EXPECT_FALSE(UnlinkForProcess(&proc, "/ro-fat/f.txt", nullptr));
    ExpectChanges("refused delete", 0, 0, 0);
}

// kernel32 CreateFileA/W makes a new file with SYS_FILE_CREATE, closes that
// handle and opens the empty file again: the program writes through the second
// handle. A file is judged by its size at open, whoever made it. (The close
// has no part in it and is not done here.)
void TestGuardJudgesAFileByItsSizeAtOpen()
{
    const u8 data[8] = {};
    for (const char* root : {"/rw-duet", "/rw-fat", "/rw-ntfs", "/rw-rv"})
    {
        const std::string file = std::string(root) + "/new.txt";
        for (const u64 size : {u64(0), u64(1)})
        {
            ResetMock();
            core::g_changes = {};
            core::Process proc{};
            g_mock.file_size = 0;
            const u64 made = CreateForProcess(&proc, file.c_str(), nullptr, 0);
            EXPECT_TRUE(made != u64(-1));
            g_mock.file_size = size;
            const u64 again = OpenForProcess(&proc, file.c_str(), Win32FileAccessLegacy(), 0);
            EXPECT_TRUE(again != u64(-1));
            EXPECT_EQ(WriteForProcess(&proc, again, data, 8), 8u);
            // Grown by that write, the file still has only this handle's bytes.
            g_mock.file_size = 8;
            EXPECT_EQ(WriteAtForProcess(&proc, again, data, 8, 0), 8u);
            const std::string what = file + (size == 0 ? " opened empty" : " opened with one byte");
            ExpectChanges(what.c_str(), size == 0 ? 0 : 16, size == 0 ? 16 : 0, size);
            // Cutting it: the handle's own bytes, or the file already counted.
            EXPECT_EQ(TruncateForProcess(&proc, again, i64(4)), 0u);
            ExpectChanges(what.c_str(), 0, 0, 0);
        }
    }
}

// One handle destroys one file, however often it cuts and writes it.
void TestGuardCountsAFileOncePerHandle()
{
    const u8 data[8] = {};
    for (const char* root : {"/rw-duet", "/rw-fat", "/rw-ntfs", "/rw-rv"})
    {
        ResetMock();
        core::g_changes = {};
        core::Process proc{};
        const std::string file = std::string(root) + "/log.txt";
        const u64 h = OpenForProcess(&proc, file.c_str(), Win32FileAccessLegacy(), 0);
        EXPECT_TRUE(h != u64(-1));
        for (u64 size = 64; size > 1; --size)
        {
            g_mock.file_size = size;
            EXPECT_EQ(TruncateForProcess(&proc, h, i64(size - 1)), 0u);
        }
        ExpectChanges("63 cuts of one file", 0, 0, 1);
        EXPECT_EQ(WriteForProcess(&proc, h, data, 8), 8u);
        ExpectChanges("a write after the cuts", 8, 0, 0);
        EXPECT_EQ(TruncateForProcess(&proc, h, i64(0)), 0u);
        ExpectChanges("the cut to nothing", 0, 0, 0);
        g_mock.file_size = 0;
        EXPECT_EQ(WriteForProcess(&proc, h, data, 8), 8u);
        ExpectChanges("the refill", 0, 8, 0);

        // A second handle is a second change of the file.
        g_mock.file_size = 64;
        const u64 other = OpenForProcess(&proc, file.c_str(), Win32FileAccessLegacy(), 0);
        EXPECT_EQ(TruncateForProcess(&proc, other, i64(63)), 0u);
        ExpectChanges("a cut through a new handle", 0, 0, 1);
    }
}

// ---------------------------------------------------------------------------
// 8. The NTFS record behind a handle is given to another file after the route
//    looked at it and before the driver runs. The route names the incarnation
//    in the driver call, so nothing reaches the other file.
// ---------------------------------------------------------------------------
void TestNtfsRouteNamesTheIncarnation()
{
    ResetMock();
    core::Process proc{};
    u8 data[4] = {'T', 'E', 'S', 'T'};
    const u64 h = OpenForProcess(&proc, "/rw-ntfs/f.txt", Win32FileAccessLegacy(), 0);
    EXPECT_TRUE(h != u64(-1));
    if (h == u64(-1))
        return;
    EXPECT_EQ(ReadForProcess(&proc, h, data, sizeof(data)), sizeof(data));
    EXPECT_EQ(WriteForProcess(&proc, h, data, sizeof(data)), sizeof(data));
    EXPECT_EQ(WriteAtForProcess(&proc, h, data, sizeof(data), 0u), sizeof(data));
    EXPECT_EQ(TruncateForProcess(&proc, h, 8), 0u);
    EXPECT_TRUE(TruncateForProcess(&proc, "/rw-ntfs/f.txt", 8u));

    g_mock.ntfs_live_sequence = 2u;
    g_mock.backend_mutations = 0;
    g_mock.table[h].cursor = 0;
    EXPECT_EQ(ReadForProcess(&proc, h, data, sizeof(data)), u64(-1));
    EXPECT_EQ(WriteForProcess(&proc, h, data, sizeof(data)), u64(-1));
    EXPECT_EQ(WriteAtForProcess(&proc, h, data, sizeof(data), 0u), u64(-1));
    EXPECT_EQ(TruncateForProcess(&proc, h, 8), u64(-1));
    EXPECT_FALSE(TruncateForProcess(&proc, "/rw-ntfs/f.txt", 8u));
    EXPECT_EQ(g_mock.backend_mutations, 0);

    // Create with contents: the new file is gone before its bytes are written.
    // Only the create itself reached the volume, neither the write nor the
    // clean-up touched the file that has the record now.
    EXPECT_EQ(CreateForProcess(&proc, "/rw-ntfs/g.txt", data, sizeof(data)), u64(-1));
    EXPECT_EQ(g_mock.backend_mutations, 1);
    g_mock.ntfs_live_sequence = 1u;
    const u64 made = CreateForProcess(&proc, "/rw-ntfs/g.txt", data, sizeof(data));
    EXPECT_TRUE(made != u64(-1));
    if (made != u64(-1))
        EXPECT_EQ(g_mock.table[made].ntfs_sequence, 1u);
}

} // namespace

int main(int argc, char** argv)
{
    const char* only = (argc > 1) ? argv[1] : nullptr;
    auto want = [&](const char* name) -> bool { return only == nullptr || std::strcmp(only, name) == 0; };

    if (want("ro_mount_enforcement"))
        TestReadOnlyMountEnforcement();
    if (want("canary_persistence_and_hardlink"))
        TestCanaryPersistenceAndHardlinkBypassBlocked();
    if (want("ramvol_canary_handle"))
        TestRamVolHandleStampsCanary();
    if (want("exfat_open_and_read"))
        TestExfatOpenAndRead();
    if (want("guard_new_data_and_destroyed_files"))
        TestGuardSeesNewDataAndDestroyedFiles();
    if (want("guard_judges_file_size_at_open"))
        TestGuardJudgesAFileByItsSizeAtOpen();
    if (want("guard_counts_file_once_per_handle"))
        TestGuardCountsAFileOncePerHandle();
    if (want("routes_apply_quota"))
        TestRoutesApplyQuota();
    if (want("rmdir_refuses_file"))
        TestRmdirRefusesRegularFile();
    if (want("ntfs_route_names_incarnation"))
        TestNtfsRouteNamesTheIncarnation();

    return duetos_host_test::finish_main("dp_file_route_security");
}
