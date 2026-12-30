#pragma once

// Shims behind test_app_path_grants.cpp: an in-memory FAT32 tree plus the
// kernel symbols the functions lifted out of fs/vfs.cpp, fs/file_route.cpp,
// syscall/cap_gate.cpp and proc/user_launch.cpp need. Only the FAT32 model
// has behaviour; the other backends answer "nothing here", because the point
// of the test is which FAT32 path a sandboxed process may reach.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "drivers/tty/devpts_native.h"
#include "fs/disk_path_policy.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/exfat.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/fs_watch.h"
#include "fs/mount.h"
#include "fs/ntfs.h"
#include "fs/page_cache_identity.h"
#include "fs/quota_hooks.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "fs/win32_attrs.h"
#include "fs/win32_fat32_holds.h"
#include "fs/win32_file_access.h"
#include "ipc/pipe_pool.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/page_cache.h"
#include "net/nfs.h"
#include "net/smb2.h"
#include "proc/process.h"
#include "security/canary.h"
#include "security/cap_audit.h"
#include "syscall/cap_gate.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <string>

using namespace duetos;

namespace model
{

struct Node
{
    bool dir = false;
    std::string data;
    u64 slot = 0;
};

inline std::map<std::string, Node> g_tree; // canonical upper-case path -> node ("/" is implicit)
inline u64 g_next_slot = 4096;
inline u64 g_incarnation = 7;
inline fs::fat32::Volume g_volume{};
inline fs::RamfsNode g_trusted_root{};
inline fs::RamfsNode g_sandbox_root{};
inline core::CapSet g_caps{};
inline core::Process::Win32FileHandle g_rows[16] = {};
inline bool g_row_used[16] = {};
inline u32 g_denials = 0;                         // RecordSandboxDenial calls
inline bool g_tmp_graft = false;                  // the sandbox root shows the /tmp mount
inline bool g_disk_graft = false;                 // the sandbox root shows /disk/0
inline u32 g_pins = 0;                            // Fat32PinnedVolumeGuard objects alive
inline u32 g_unpinned_mkdirs = 0;                 // folders made while a remount could slip in
inline std::map<u64, std::string> g_user_strings; // AddressSpaceWriteUserMemory: address -> bytes

// FAT32 name rules that matter here: split on '/', ".." refused, compare
// without case. Empty string = not a path the driver resolves.
inline std::string Key(const char* path)
{
    std::string out;
    std::string comp;
    for (const char* p = path;; ++p)
    {
        if (*p == '/' || *p == '\0')
        {
            if (comp == "..")
                return {};
            if (!comp.empty() && comp != ".")
                out += "/" + comp;
            comp.clear();
            if (*p == '\0')
                break;
            continue;
        }
        const char c = *p;
        comp += (c >= 'a' && c <= 'z') ? static_cast<char>(c - 32) : c;
    }
    return out.empty() ? "/" : out;
}

inline std::string Parent(const std::string& key)
{
    const std::size_t cut = key.find_last_of('/');
    return cut == 0 ? "/" : key.substr(0, cut);
}

inline Node* Find(const char* path)
{
    const auto it = g_tree.find(Key(path));
    return it == g_tree.end() ? nullptr : &it->second;
}

inline bool IsDir(const std::string& key)
{
    const auto it = g_tree.find(key);
    return key == "/" || (it != g_tree.end() && it->second.dir);
}

inline bool Add(const char* path, bool dir, const std::string& data = {})
{
    const std::string key = Key(path);
    if (key.empty() || key == "/" || g_tree.count(key) != 0 || !IsDir(Parent(key)))
        return false;
    g_tree[key] = Node{dir, data, g_next_slot++};
    return true;
}

inline Node* BySlot(u64 slot)
{
    for (auto& kv : g_tree)
        if (kv.second.slot == slot)
            return &kv.second;
    return nullptr;
}

inline void FillEntry(const Node& n, fs::fat32::DirEntry* out)
{
    std::memset(out, 0, sizeof(*out));
    out->attributes = n.dir ? 0x10 : 0x20;
    out->size_bytes = static_cast<u32>(n.data.size());
    out->slot_pos = n.slot;
    out->slot_gen = 1;
    out->mount_incarnation = g_incarnation;
}

} // namespace model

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

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::mm
{
bool AddressSpaceWriteUserMemory(AddressSpace*, u64 user_va, const void* src, u64 len)
{
    model::g_user_strings[user_va] = std::string(static_cast<const char*>(src), len);
    return true;
}
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* p)
{
    std::free(p);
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
bool ProcessSnapshotVfsRoot(const Process* proc, fs::VfsNode* out_node, bool* out_has_custom,
                            const fs::RamfsNode** out_ramfs)
{
    if (proc == nullptr || proc->root == nullptr)
        return false;
    if (out_has_custom != nullptr)
        *out_has_custom = false;
    if (out_node != nullptr)
        *out_node = fs::VfsNodeFromRamfs(proc->root);
    if (out_ramfs != nullptr)
        *out_ramfs = proc->root;
    return true;
}
bool ProcessHasCustomVfsRoot(const Process*)
{
    return false;
}
CapSet ProcessCapsSnapshot(const Process* proc)
{
    return proc != nullptr ? model::g_caps : CapSetEmpty();
}
ProcessLifecycleState ProcessLifecycleLoad(const Process*)
{
    return ProcessLifecycleState::Private;
}
bool ProcessHasCap(const Process* proc, Cap cap)
{
    return CapSetHas(ProcessCapsSnapshot(proc), cap);
}
u64 RecordSandboxDenial(Cap)
{
    ++model::g_denials;
    return 0;
}
void RecordFsChange(Process*, FsChange, u64) {}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::security
{
bool CanaryMatchesPath(const char*)
{
    return false;
}
bool CanaryCheck(const char*, const char*)
{
    return false;
}
void CanaryTrip(const char*, const char*) {}
bool PersistenceCheck(const char*, const char*)
{
    return false;
}
void CapAuditTrace(const CapAuditEvent&) {}
} // namespace duetos::security

namespace duetos::drivers::tty
{
DevPtsNativePathKind DevPtsNativeMatchPath(const char*, u32*)
{
    return DevPtsNativePathKind::None;
}
u64 DevPtsNativeWrite(DevPtsHandle, const u8*, u64)
{
    return u64(-1);
}
} // namespace duetos::drivers::tty

namespace duetos::ipc
{
i64 PipeWriteKernel(u32, const u8*, u64, const PipeMark&)
{
    return -1;
}
} // namespace duetos::ipc


namespace duetos::fs
{

const RamfsNode* RamfsTrustedRoot()
{
    return &model::g_trusted_root;
}
const RamfsNode* RamfsSandboxRoot()
{
    return &model::g_sandbox_root;
}
const RamfsNode* VfsLookup(const RamfsNode*, const char*, u64)
{
    return nullptr; // the test asks for nothing inside either ramfs tree
}
void FsWatchPublishOnVolume(FsWatchVolume, const char*, u32) {}
void FsWatchPublishRename(FsWatchVolume, const char*, const char*) {}
bool VfsFormatDiskMountPoint(u32 idx, char* out, u64 cap)
{
    return std::snprintf(out, static_cast<std::size_t>(cap), "/disk/%u", idx) > 0;
}
// The real sandbox tree holds /welcome.txt and no mount-point directory; a test
// can graft /tmp into it.
bool VfsMountVisibleFromRoot(const RamfsNode* root, const char* mount_point)
{
    return root == RamfsTrustedRoot() || (model::g_tmp_graft && std::strcmp(mount_point, "/tmp") == 0) ||
           (model::g_disk_graft && std::strcmp(mount_point, "/disk/0") == 0);
}
u64 RamfsFileSize(const RamfsNode*)
{
    return 0;
}
bool RamfsNodeRequiresDiagCap(const RamfsNode*)
{
    return false;
}

// Four mounts: the FAT32 volume, a DuetFS volume (which has symlinks), the RAM
// volume and an exFAT volume.
inline MountEntry g_mounts[4] = {};
const MountEntry* VfsMountFind(const char* point)
{
    for (const MountEntry& m : g_mounts)
        if (m.in_use && std::strcmp(m.mount_point, point) == 0)
            return &m;
    return nullptr;
}
bool VfsMountResolveVisibleCopy(const RamfsNode* root, const char* path, u64 path_max, MountEntry* out,
                                const char** sub)
{
    if (VfsPathHasTraversal(path, path_max))
        return false;
    for (const MountEntry& m : g_mounts)
    {
        const std::size_t n = std::strlen(m.mount_point);
        if (!m.in_use || !VfsMountVisibleFromRoot(root, m.mount_point) || std::strncmp(path, m.mount_point, n) != 0 ||
            (path[n] != '\0' && path[n] != '/'))
            continue;
        *out = m;
        *sub = path[n] == '\0' ? "/" : path + n;
        return true;
    }
    return false;
}
bool VfsMountLookupEntry(const MountEntry& me, const char* subpath, void* out_node)
{
    auto* out = static_cast<VfsNode*>(out_node);
    if (me.fs_type != FsType::Fat32)
        return false;
    const std::string key = model::Key(subpath);
    const model::Node* n = model::Find(subpath);
    if (key.empty() || (n == nullptr && key != "/"))
        return false;
    *out = VfsNode{};
    out->backend = VfsBackend::Fat32;
    out->fat32_volume_idx = me.block_handle;
    out->expected_mount_incarnation = model::g_incarnation;
    model::FillEntry(n != nullptr ? *n : model::Node{true, {}, 0}, &out->fat32_entry);
    return VfsJoinSubtreePath("/", subpath, 256, out->backend_path, sizeof(out->backend_path));
}
bool VfsNodeIsValid(const VfsNode& n)
{
    return n.backend != VfsBackend::Invalid;
}
bool VfsNodeIsDir(const VfsNode& n)
{
    return n.backend == VfsBackend::Fat32 && (n.fat32_entry.attributes & 0x10) != 0;
}
u64 VfsNodeSize(const VfsNode& n)
{
    return n.fat32_entry.size_bytes;
}
bool VfsGetGlobalRootOverride(VfsNode*, bool*)
{
    return false;
}
VfsNode VfsResolveFromNode(const VfsNode&, const char*, u64)
{
    return VfsNode{};
}
bool VfsMapPathFromNode(const VfsNode&, const char*, u64, VfsBackendTarget*)
{
    return false;
}
bool VfsResolvePathFollowingSymlinksForProcess(const core::Process*, const char*, const char* path, char* out,
                                               u64 out_cap, bool, u32, bool* loop)
{
    if (loop != nullptr)
        *loop = false;
    // /duetfs/link is a symlink to a file on the FAT32 volume.
    const std::string expanded = std::strcmp(path, "/duetfs/link") == 0 ? "/disk/0/SECRET/KEYS.TXT" : path;
    std::snprintf(out, static_cast<std::size_t>(out_cap), "%s", expanded.c_str());
    return true;
}

bool RamVolStat(const char*, u64* sz, bool* is_dir, bool* sealed)
{
    if (sz != nullptr)
        *sz = 64u;
    if (is_dir != nullptr)
        *is_dir = false;
    if (sealed != nullptr)
        *sealed = false;
    return true;
}
RamVolCreateStatus RamVolCreateExclusive(const char*, u64* node_out)
{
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
    return true;
}
i64 RamVolWrite(const char*, u64, const void*, u64 len, u64* node_out)
{
    if (node_out != nullptr)
        *node_out = 77u;
    return static_cast<i64>(len);
}
bool RamVolTruncate(const char*, u64, u64* node_out)
{
    if (node_out != nullptr)
        *node_out = 77u;
    return true;
}
bool RamVolRename(const char*, const char*)
{
    return true;
}
bool RamVolMkdir(const char*)
{
    return true;
}
bool RamVolRmdir(const char*)
{
    return true;
}
bool RamVolSymlink(const char*, const char*)
{
    return true;
}


Win32Fat32MutateResult Win32Fat32DeleteChecked(const fat32::Volume*, const char* path)
{
    // Deletes a folder too: the route must not count on the driver's own refusal
    // (test_fat32_lfn_mkdir.cpp covers that one).
    if (model::Find(path) == nullptr)
        return Win32Fat32MutateResult::Failed;
    model::g_tree.erase(model::Key(path));
    return Win32Fat32MutateResult::Ok;
}
Win32Fat32MutateResult Win32Fat32RenameChecked(const fat32::Volume*, const char* src, const char* dst)
{
    const model::Node* n = model::Find(src);
    if (n == nullptr || !model::IsDir(model::Parent(model::Key(dst))))
        return Win32Fat32MutateResult::Failed;
    const model::Node moved = *n;
    model::g_tree.erase(model::Key(src));
    model::g_tree[model::Key(dst)] = moved;
    return Win32Fat32MutateResult::Ok;
}

namespace duetfs
{
Device DeviceForMountHandleForGeneration(u32, u32)
{
    Device d{};

    return d;
}
u32 DuetFsNodeModeOr(u32, u32, u32 fallback, u32)
{
    return fallback;
}
u64 DuetFsNodeGeneration(u32, u32)
{
    return 1;
}
u32 DuetFsUnlinkPathTracked(const Device*, u32, const u8*, usize)
{
    return kStatusOk;
}
u32 DuetFsRenameTracked(const Device*, u32, const u8*, usize, const u8*, usize)
{
    return kStatusOk;
}
} // namespace duetfs

namespace exfat
{
u64 ExfatVolumeEpoch(u32)
{
    return 1;
}
// Every path names a file: a route that lets a process get this far opens it.
bool ExfatFindByPathPinned(u32, u64, const char*, DirEntry* out)
{
    std::memset(out, 0, sizeof(*out));
    out->size_bytes = 64u;
    return true;
}
} // namespace exfat

namespace ntfs
{
// Every record here has sequence 1; the driver refuses a call that names
// another one.
constexpr u16 kLiveSequence = 1u;
core::Result<void> CheckSequence(u32 expected)
{
    if (expected != kLiveSequence)
        return core::Err{core::ErrorCode::NotFound};
    return {};
}
const Volume* NtfsVolumeByHandle(u32)
{
    return nullptr;
}
Volume* NtfsVolumeByHandleMutable(u32)
{
    return nullptr;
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
        out->sequence = kLiveSequence;
        out->is_directory = false;
    }
    return {};
}
core::Result<void> NtfsCreateFile(Volume&, const char*, bool, u64* out_ref, u16* out_sequence)
{
    if (out_ref != nullptr)
        *out_ref = 25u;
    if (out_sequence != nullptr)
        *out_sequence = kLiveSequence;
    return {};
}
core::Result<void> NtfsWriteFile(Volume&, u64, u64, const void*, u64 len, u64* out_w, u64* out_sb, u32 expected)
{
    RESULT_TRY(CheckSequence(expected));
    if (out_w != nullptr)
        *out_w = len;
    if (out_sb != nullptr)
        *out_sb = 64u;
    return {};
}
core::Result<void> NtfsWriteFileNoHole(Volume&, u64, u64, const void*, u64 len, u64* out_w, u32 expected)
{
    RESULT_TRY(CheckSequence(expected));
    if (out_w != nullptr)
        *out_w = len;
    return {};
}
core::Result<void> NtfsTruncateFile(Volume&, u64, u64, u32 expected)
{
    return CheckSequence(expected);
}
core::Result<void> NtfsDeleteFile(Volume&, const char*, u64 only_record, u16 only_sequence)
{
    if (only_record != 0)
        return CheckSequence(only_sequence);
    return {};
}
core::Result<void> NtfsRename(Volume&, const char*, const char*)
{
    return {};
}
} // namespace ntfs


namespace fat32
{
const Volume* Fat32Volume(u32 idx)
{
    return idx == 0 ? &model::g_volume : nullptr;
}
u64 Fat32VolumeMountIncarnation(const Volume* v)
{
    return v != nullptr ? model::g_incarnation : 0;
}
bool Fat32VolumeMatchesIdentity(const Volume* v, u32, u32, u64 inc)
{
    return v != nullptr && inc == model::g_incarnation;
}
Fat32PinnedVolumeGuard::Fat32PinnedVolumeGuard(const Volume* v, u32, u32, u64)
    : m_slot(0), m_owns(false), m_valid(v != nullptr)
{
    ++model::g_pins;
}
Fat32PinnedVolumeGuard::~Fat32PinnedVolumeGuard()
{
    --model::g_pins;
}
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    const model::Node* n = model::Find(path);
    if (n == nullptr)
        return false;
    model::FillEntry(*n, out);
    return true;
}
bool Fat32EntryAtSlot(const Volume*, u64 pos, u64, DirEntry* out)
{
    const model::Node* n = model::BySlot(pos);
    if (n == nullptr)
        return false;
    model::FillEntry(*n, out);
    return true;
}
bool Fat32EntryMatchesLiveVolume(const Volume*, const DirEntry&)
{
    return true;
}
i64 Fat32CreateAtPath(const Volume*, const char* path, const void* bytes, u64 len)
{
    const std::string data = len > 0 ? std::string(static_cast<const char*>(bytes), len) : std::string();
    return model::Add(path, false, data) ? static_cast<i64>(len) : -1;
}
bool Fat32DeleteAtPath(const Volume*, const char* path)
{
    return model::g_tree.erase(model::Key(path)) != 0;
}
bool Fat32MkdirAtPath(const Volume*, const char* path)
{
    model::g_unpinned_mkdirs += (model::g_pins == 0) ? 1u : 0u;
    return model::Add(path, true);
}
bool Fat32RmdirAtPath(const Volume*, const char* path)
{
    const std::string key = model::Key(path);
    if (key == "/" || !model::IsDir(key))
        return false;
    const auto below = model::g_tree.lower_bound(key + "/");
    if (below != model::g_tree.end() && below->first.compare(0, key.size() + 1, key + "/") == 0)
        return false; // not empty
    return model::g_tree.erase(key) != 0;
}
i64 Fat32WriteAtSlot(const Volume*, u64 pos, u64, u64 at, const void* src, u64 len, Fat32SlotWriteMode, u64* before,
                     DirEntry* after)
{
    model::Node* n = model::BySlot(pos);
    if (n == nullptr)
        return -1;
    *before = n->data.size();
    if (n->data.size() < at + len)
        n->data.resize(at + len);
    std::memcpy(n->data.data() + at, src, len);
    model::FillEntry(*n, after);
    return static_cast<i64>(len);
}
i64 Fat32WriteInPlace(const Volume*, const DirEntry*, u64, const void*, u64)
{
    return -1;
}
i64 Fat32WriteAtPath(const Volume*, const char*, u64, const void*, u64)
{
    return -1;
}
i64 Fat32TruncateAtSlot(const Volume*, u64 pos, u64, u64 new_size)
{
    model::Node* n = model::BySlot(pos);
    if (n == nullptr)
        return -1;
    n->data.resize(new_size);
    return static_cast<i64>(new_size);
}
} // namespace fat32

} // namespace duetos::fs

extern "C"
{
    u32 duetfs_create_path(const duetos::fs::duetfs::Device*, const u8*, usize, u32, u32* out_id)
    {
        if (out_id != nullptr)
            *out_id = 55u;
        return duetos::fs::duetfs::kStatusOk;
    }
    u32 duetfs_lookup(const duetos::fs::duetfs::Device*, const u8*, usize, duetos::fs::duetfs::LookupResult* out)
    {
        *out = {};
        out->kind = duetos::fs::duetfs::kKindDir;
        return duetos::fs::duetfs::kStatusOk;
    }
    u32 duetfs_write_at(const duetos::fs::duetfs::Device*, u32, u32, const void*, usize len, usize* wrote)
    {
        if (wrote != nullptr)
            *wrote = len;
        return duetos::fs::duetfs::kStatusOk;
    }
    u32 duetfs_write_at_no_hole(const duetos::fs::duetfs::Device*, u32, u32, const void*, usize len, usize* wrote)
    {
        if (wrote != nullptr)
            *wrote = len;
        return duetos::fs::duetfs::kStatusOk;
    }
    u32 duetfs_truncate(const duetos::fs::duetfs::Device*, u32, u32)
    {
        return duetos::fs::duetfs::kStatusOk;
    }
    u32 duetfs_create_symlink(const duetos::fs::duetfs::Device*, const u8*, usize, const u8*, usize, u32* out_id)
    {
        if (out_id != nullptr)
            *out_id = 56u;
        return duetos::fs::duetfs::kStatusOk;
    }
    u32 duetfs_link(const duetos::fs::duetfs::Device*, const u8*, usize, const u8*, usize)
    {
        return duetos::fs::duetfs::kStatusOk;
    }
} // extern "C"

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
        *out = 64u;
    return true;
}
u64 HandleSize(const core::Process::Win32FileHandle& h)
{
    const model::Node* n = model::BySlot(h.fat32_entry.slot_pos);
    return n != nullptr ? n->data.size() : 0;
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
    bool IsValid() const { return true; }
    u64 Publish(const core::Process::Win32FileHandle& h)
    {
        for (u64 slot = 1; slot < 16u; ++slot)
        {
            if (model::g_row_used[slot])
                continue;
            model::g_rows[slot] = h;
            model::g_row_used[slot] = true;
            return slot;
        }
        return u64(-1);
    }
};

bool IsStreamHandle(core::Process*, u64 slot)
{
    using Kind = core::Process::FsBackingKind;
    return slot < 16u && model::g_row_used[slot] &&
           (model::g_rows[slot].kind == Kind::Pipe || model::g_rows[slot].kind == Kind::DevPts);
}

class HandleOperation final
{
  public:
    HandleOperation(core::Process*, u64 handle, const ipc::PipeMark* = nullptr) : m_slot(handle) {}
    const ipc::PipeMark& PipeStart() const { return m_pipe_start; }
    bool IsValid() const { return m_slot < 16u && model::g_row_used[m_slot]; }
    const core::Process::Win32FileHandle& Snapshot() const { return model::g_rows[m_slot]; }
    void KeepCursor() { m_keep = true; }
    bool TransferPipeRetainToTable() { return true; }
    bool CommitMutable(const core::Process::Win32FileHandle& updated)
    {
        if (!IsValid())
            return false;
        const u64 old_cur = model::g_rows[m_slot].cursor;
        model::g_rows[m_slot] = updated;
        if (m_keep)
            model::g_rows[m_slot].cursor = old_cur;
        return true;
    }

  private:
    ipc::PipeMark m_pipe_start{};
    u64 m_slot = 0;
    bool m_keep = false;
};

} // namespace
} // namespace duetos::fs::routing
