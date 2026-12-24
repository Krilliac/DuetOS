// A path is resolved, then the volume behind it is unmounted (`mount -u`) and
// another one mounted into the same registry slot, then the resolved node is
// read. The read has to fail: it must not return the other disk's bytes.
//
// Shipped code: exfat.cpp and its Rust parser on two RAM disks, the mount
// table and the exFAT lookups of mount.cpp, the program reader of spawn.cpp,
// ReadFileToBuf of shell_fsio.cpp and the directory listing of
// dir_snapshot.cpp. The remount runs inside KMalloc or right after VfsResolve,
// where another task can get in between.

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
#include "fs/fat32.h"
#include "fs/mount.h"
#include "fs/ntfs.h"
#include "fs/quota_policy.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "net/nfs.h"
#include "net/smb2.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/string.h"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

extern "C" void rust_eh_personality() {}

namespace
{
using namespace duetos;

constexpr u32 kFileBytes = 1500;
std::vector<u8> g_disks[2];
std::function<void()> g_between;                         // runs once, at the next KMalloc or VfsResolve
u32 g_duet_generation = 1;                               // of the disk behind the DuetFS handle
bool g_resolve_duet = false;                             // VfsResolve finds a DuetFS file, not the exFAT one
fs::VfsBackend g_resolve_rofs = fs::VfsBackend::Invalid; // Ext4 / Ntfs: 4-byte files on that disk
bool g_swap_in_read = false;                             // the next read finds another disk in the slot
fs::ext4::Volume g_ext4{};
fs::ntfs::Volume g_ntfs{};

// Another disk is probed into the ext4 / NTFS slot.
void SwapRofs()
{
    ++g_ext4.block_generation;
    ++g_ntfs.block_generation;
}

core::Result<void> RofsRead(void* out, u64 len, u64* got)
{
    if (g_swap_in_read)
    {
        g_swap_in_read = false;
        SwapRofs();
    }
    *got = len < 4 ? len : 4;
    std::memcpy(out, "text", static_cast<std::size_t>(*got));
    return {};
}

void RunBetween()
{
    if (!g_between)
        return;
    const std::function<void()> fn = std::move(g_between);
    g_between = nullptr;
    fn();
}
} // namespace

namespace duetos::drivers::storage
{
u32 BlockDeviceCount()
{
    return 2;
}
const char* BlockDeviceName(u32)
{
    return "ram";
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return handle < 2u ? 512u : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return handle < 2u ? g_disks[handle].size() / 512u : 0u;
}
bool BlockDeviceIsAlive(u32 handle)
{
    return handle < 2u;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return handle < 2u;
}
u32 BlockDeviceGeneration(u32 handle)
{
    return handle < 2u ? 1u : 0u;
}
i32 BlockDeviceReadForGeneration(u32 handle, u32 expected, u64 lba, u32 count, void* buf)
{
    if (expected == 0u || expected != BlockDeviceGeneration(handle) || lba + count > BlockDeviceSectorCount(handle))
        return -1;
    std::memcpy(buf, g_disks[handle].data() + lba * 512u, count * 512u);
    return 0;
}
i32 BlockDeviceWriteForGeneration(u32, u32, u64, u32, const void*)
{
    return -1;
}
i32 BlockDeviceFlushForGeneration(u32, u32)
{
    return -1;
}
bool BlockOwnedRegionAddForGeneration(u32, u32, u64, u64, const char*)
{
    return true;
}
} // namespace duetos::drivers::storage

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
const char* ErrorCodeName(ErrorCode)
{
    return "err";
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
std::mutex g_exfat_lock; // exFAT has the only mutex here
Task* CurrentTask()
{
    thread_local int token = 0;
    return reinterpret_cast<Task*>(&token);
}
void MutexLock(Mutex* m)
{
    g_exfat_lock.lock();
    __atomic_store_n(&m->owner, CurrentTask(), __ATOMIC_RELEASE);
}
void MutexUnlock(Mutex* m)
{
    __atomic_store_n(&m->owner, static_cast<Task*>(nullptr), __ATOMIC_RELEASE);
    g_exfat_lock.unlock();
}
} // namespace duetos::sched

namespace duetos::sync
{
std::mutex g_mount_lock; // the mount table has the only spinlock here
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_mount_lock.lock();
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_mount_lock.unlock();
}
} // namespace duetos::sync

namespace duetos::util
{
char Utf16CpToSafeAscii(u32 cp)
{
    return (cp >= 0x20u && cp <= 0x7Eu) ? static_cast<char>(cp) : '?';
}
} // namespace duetos::util

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    RunBetween();
    return std::malloc(bytes);
}
void* KMallocReclaim(u64 bytes) // mm/reclaim.cpp: no cache to give memory back here
{
    return KMalloc(bytes);
}
void KFree(void* p)
{
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::net
{
namespace smb2
{
bool Smb2MountReadOnly(u32, bool*)
{
    return false;
}
} // namespace smb2
namespace nfs
{
const NfsMountInfo* NfsGetMount(u32)
{
    return nullptr;
}
} // namespace nfs
} // namespace duetos::net

namespace duetos::fs::quota
{
void QuotaPolicyOnMount(const char*, FsType, u32, u32) {}
void QuotaPolicyOnUmount(const char*, u32) {}
} // namespace duetos::fs::quota

// Every backend but exFAT: a volume that is not there.
namespace duetos::fs
{
bool RamVolStat(const char*, u64*, bool*, bool*)
{
    return false;
}
i64 RamVolRead(const char*, u64, void*, u64)
{
    return -1;
}
bool TmpFsReadCopy(const char*, char*, u32, u32*)
{
    return false;
}
bool RamfsIsDir(const RamfsNode*)
{
    return false;
}
const RamfsNode* RamfsTrustedRoot()
{
    return nullptr;
}
namespace fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
u64 Fat32VolumeMountIncarnation(const Volume*)
{
    return 0;
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return true;
}
bool Fat32VolumeMatchesIdentity(const Volume*, u32, u32, u64)
{
    return false;
}
i64 Fat32ReadFile(const Volume*, const DirEntry*, void*, u64)
{
    return -1;
}
bool Fat32ReadFileStream(const Volume*, const DirEntry*, ReadChunkCb, void*)
{
    return false;
}
} // namespace fat32
namespace ext4
{
const Volume* Ext4VolumeByHandle(u32)
{
    return g_resolve_rofs == VfsBackend::Ext4 ? &g_ext4 : nullptr;
}
bool Ext4IsWritable(const Volume&)
{
    return false;
}
core::Result<void> Ext4ReadInode(const Volume&, u32 inode, InodeInfo* out)
{
    out->mode = inode == 2u ? kInodeModeDir : 0x8000u; // 2 is the root, any other one a file
    out->size_bytes = 4;
    return {};
}
core::Result<void> Ext4FindInDir(const Volume&, const InodeInfo&, const char*, Ext4DirEntry* out)
{
    out->inode = 12;
    out->file_type = 1;
    return {};
}
core::Result<void> Ext4ReadFile(const Volume&, const InodeInfo&, u64, void* out, u64 len, u64* got)
{
    return RofsRead(out, len, got);
}
} // namespace ext4
namespace ntfs
{
const Volume* NtfsVolumeByHandle(u32)
{
    return g_resolve_rofs == VfsBackend::Ntfs ? &g_ntfs : nullptr;
}
core::Result<void> NtfsReadMftRecord(const Volume&, u64, u8*)
{
    return {};
}
core::Result<void> NtfsResolveData(const Volume&, const u8*, DataLocation* out)
{
    out->valid = true;
    out->size_bytes = 4;
    return {};
}
core::Result<void> NtfsLookupPath(const Volume&, const char* path, DirEntry* out)
{
    out->mft_reference = path[1] == '\0' ? kMftRecordRoot : 40u;
    out->is_directory = path[1] == '\0';
    return {};
}
core::Result<void> NtfsFindInDir(const Volume&, u64, const char*, DirEntry* out)
{
    out->mft_reference = 40;
    out->is_directory = false;
    return {};
}
core::Result<void> NtfsReadFile(const Volume&, const u8*, const DataLocation&, u64, void* out, u64 len, u64* got)
{
    return RofsRead(out, len, got);
}
} // namespace ntfs
namespace duetfs
{
// Every disk that was ever behind the handle holds a 4-byte node 7.
Device DeviceForMountHandle(u32)
{
    Device dev{};
    dev.read = [](void*, u32, u8*) -> i32 { return 0; };
    return dev;
}
Device DeviceForMountHandleForGeneration(u32 handle, u32 generation)
{
    return generation == g_duet_generation ? DeviceForMountHandle(handle) : Device{};
}
} // namespace duetfs
} // namespace duetos::fs
extern "C" u32 duetos::fs::duetfs::duetfs_read_file(const Device* dev, u32, u32 offset, void* dst, usize dst_max,
                                                    usize* out_copied)
{
    if (dev->read == nullptr)
        return 1;
    *out_copied = offset < 4u ? (dst_max < 4u - offset ? dst_max : 4u - offset) : 0u;
    std::memset(dst, 'D', *out_copied);
    return kStatusOk;
}

namespace duetos::fs
{
#include "vrr_node_is_valid.inc"
#include "vrr_node_is_dir.inc"
#include "vrr_node_is_file.inc"
#include "vrr_node_size.inc"

namespace
{
sync::SpinLock g_mount_table_lock = {};
MountEntry g_mounts[kMaxMounts] = {};
u32 g_mount_count = 0;
u32 g_mount_seq = 1;
using core::StrEqual;

#include "vrr_str_copy.inc"
bool ValidMountPoint(const char* p)
{
    return p != nullptr && p[0] == '/';
}
#include "vrr_mount_pinned.inc"
#include "vrr_backend_path.inc"
#include "vrr_exfat_lookup_pinned.inc"
#include "vrr_exfat_lookup.inc"
#include "vrr_exfat_lookup_from_node.inc"
constinit VfsBackendOps g_exfat_ops = {&ExfatLookup, &ExfatLookupFromNode};
#include "vrr_reset_node.inc"
#include "vrr_copy_bounded.inc"
#include "vrr_ext4_lookup_from_inode.inc"
#include "vrr_ext4_lookup.inc"
#include "vrr_ext4_lookup_from_node.inc"
#include "vrr_ntfs_node_size.inc"
#include "vrr_ntfs_lookup.inc"
#include "vrr_ntfs_lookup_from_node.inc"
bool Fat32LookupPinned(u32, u32, u64, const char*, void*)
{
    return false;
}
bool DuetFsLookupPinned(u32, u32, const char*, void*)
{
    return false;
}
} // namespace
const VfsBackendOps* VfsBackendForFsType(FsType t)
{
    return t == FsType::Exfat ? &g_exfat_ops : nullptr;
}
const MountEntry* VfsMountFind(const char*)
{
    return nullptr;
}
#include "vrr_mount_foreign.inc"
#include "vrr_umount.inc"
#include "vrr_lookup_entry.inc"

namespace
{
#include "vrr_copy_snapshot_name.inc"
#include "vrr_clamp_snapshot_size.inc"
#include "vrr_snapshot_exfat.inc"
} // namespace

// The one mount: its entry is copied out of the table first, like
// VfsMountResolveVisibleCopy does.
MountId g_mounted = kInvalidMountId;
VfsNode DuetNode()
{
    VfsNode n{};
    n.backend = VfsBackend::DuetFs;
    n.duetfs_block_handle = 5;
    n.duetfs_node_id = 7;
    n.duetfs_kind = 1;
    n.duetfs_size_bytes = 4;
    n.expected_block_generation = 1;
    return n;
}
MountEntry EntryCopy()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_table_lock);
    const MountEntry me = g_mounts[g_mounted];
    sync::SpinLockRelease(g_mount_table_lock, flags);
    return me;
}
VfsNode VfsResolve(const RamfsNode*, const char* path, u64)
{
    if (g_resolve_duet)
        return DuetNode();
    VfsNode out{};
    if (g_resolve_rofs != VfsBackend::Invalid)
    {
        const auto lookup = g_resolve_rofs == VfsBackend::Ext4 ? &Ext4Lookup : &NtfsLookup;
        if (!lookup(1u, path, &out))
            out.backend = VfsBackend::Invalid;
        RunBetween();
        return out;
    }
    if (!VfsMountLookupEntry(EntryCopy(), path, &out))
        out.backend = VfsBackend::Invalid;
    RunBetween();
    return out;
}
} // namespace duetos::fs

namespace duetos::core
{
namespace
{
#include "vrr_read_resolved.inc"
}
namespace shell::internal
{
const char* TmpLeaf(const char*)
{
    return nullptr;
}
const char* DiskAliasPath(const char* path, char*, u32)
{
    return path;
}
#include "vrr_read_file_to_buf.inc"
} // namespace shell::internal
} // namespace duetos::core

namespace
{
using namespace duetos::fs;

void Put16(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
}
void Put32(u8* p, u32 v)
{
    Put16(p, v);
    Put16(p + 2, v >> 16);
}

// A foreign exFAT disk, 512-byte sectors and clusters: FAT at 24, heap at 25,
// bitmap in cluster 2, root in 3, PROG.EXE (1500 bytes of `fill`) in 4..6.
// Two disks differ in nothing but the content of the file.
void MakeDisk(u32 handle, char fill)
{
    std::vector<u8>& d = g_disks[handle];
    d.assign((25u + 32u) * 512u, 0);
    u8* b = d.data();
    std::memcpy(b + 3, "EXFAT   ", 8);
    Put32(b + 0x48, 25u + 32u);
    Put32(b + 0x50, 24u);
    Put32(b + 0x54, 1u);
    Put32(b + 0x58, 25u);
    Put32(b + 0x5C, 32u);
    Put32(b + 0x60, 3u);
    Put32(b + 0x64, 0x1000u + handle);
    b[0x6C] = 9;
    b[0x6E] = 1;
    b[510] = 0x55;
    b[511] = 0xAA;
    u32 sum = 0;
    for (u32 i = 0; i < 11u * 512u; ++i)
    {
        if (i != 106u && i != 107u && i != 112u)
            sum = ((sum << 31) | (sum >> 1)) + b[i];
    }
    for (u32 off = 0; off < 512u; off += 4u)
        Put32(b + 11u * 512u + off, sum);
    u8* fat = b + 24u * 512u;
    Put32(fat, 0xFFFFFFF8u);
    for (u32 c = 1; c < 7u; ++c)
        Put32(fat + c * 4u, (c == 4u || c == 5u) ? c + 1u : 0xFFFFFFFFu);
    b[25u * 512u] = 0x1F;
    u8* root = b + 26u * 512u;
    root[0] = 0x81;
    Put32(root + 0x14, 2u);
    Put32(root + 0x18, 4u);
    u8* set = root + 32u;
    set[0] = exfat::kDirEntryFile;
    set[1] = 2;
    set[4] = 0x20;
    set[32] = exfat::kDirEntryStreamExt;
    set[33] = 1;
    set[35] = 8;
    Put32(set + 32 + 0x08, kFileBytes);
    Put32(set + 32 + 0x14, 4u);
    Put32(set + 32 + 0x18, kFileBytes);
    set[64] = exfat::kDirEntryFileName;
    for (u32 i = 0; i < 8u; ++i)
        set[66u + i * 2u] = static_cast<u8>("PROG.EXE"[i]);
    Put16(set + 2, exfat::ExfatComputeSetChecksum(set, 3u));
    std::memset(b + 27u * 512u, fill, kFileBytes);
}

u32 g_slot = 0;
void Mount(u32 handle)
{
    g_mounted = VfsMountForeignExfatReadOnly("/mnt/x", handle, &g_slot);
    EXPECT_TRUE(g_mounted != kInvalidMountId);
}
// `mount -u` as Detach (shell_netfs_mount.cpp) does it.
void Unmount()
{
    EXPECT_TRUE(VfsUmount(g_mounted));
    EXPECT_TRUE(exfat::ExfatReleaseForeignVolume(g_slot, exfat::ExfatVolumeEpoch(g_slot)));
}
void Remount(u32 handle)
{
    const u32 old_slot = g_slot;
    Unmount();
    Mount(handle);
    EXPECT_EQ(g_slot, old_slot);
}

// Program reader (execve, SpawnPeFile, shell exec).
void ProgramRead()
{
    Mount(0);
    const VfsNode node = VfsResolve(nullptr, "/PROG.EXE", 64);
    EXPECT_TRUE(VfsNodeIsFile(node));
    u8* buf = nullptr;
    u64 len = 0;
    EXPECT_TRUE(core::ReadResolvedVfsFile(node, &buf, &len, 1u << 20));
    EXPECT_TRUE(len == kFileBytes && buf[0] == 'A' && buf[kFileBytes - 1u] == 'A');
    std::free(buf);

    buf = nullptr;
    g_between = [] { Remount(1); };
    const bool ok = core::ReadResolvedVfsFile(node, &buf, &len, 1u << 20);
    if (ok)
        std::printf("program read after the remount: '%c' (its own are 'A')\n", buf[0]);
    EXPECT_FALSE(ok);
    std::free(ok ? buf : nullptr);

    // The same disk mounted again is a new mount: the old node stays dead, a
    // fresh one reads.
    Remount(0);
    EXPECT_FALSE(core::ReadResolvedVfsFile(node, &buf, &len, 1u << 20));
    EXPECT_TRUE(core::ReadResolvedVfsFile(VfsResolve(nullptr, "/PROG.EXE", 64), &buf, &len, 1u << 20));
    std::free(buf);
    Unmount();
}

// `cat` and the other shell commands.
void ShellRead()
{
    using core::shell::internal::ReadFileToBuf;
    Mount(0);
    char buf[2048] = {};
    EXPECT_EQ(ReadFileToBuf("/PROG.EXE", buf, sizeof(buf)), kFileBytes);
    EXPECT_EQ(buf[0], 'A');
    std::memset(buf, 0, sizeof(buf));
    g_between = [] { Remount(1); };
    EXPECT_EQ(ReadFileToBuf("/PROG.EXE", buf, sizeof(buf)), static_cast<u32>(-1));
    EXPECT_EQ(buf[0], 0);
    Unmount();
}

// A directory node (also a process's jail root, which lives long).
void DirectoryNode()
{
    Mount(0);
    const VfsNode root = VfsResolve(nullptr, "/", 64);
    EXPECT_TRUE(VfsNodeIsDir(root));
    EXPECT_EQ(root.exfat_entry.first_cluster, 3u);
    VfsNode child{};
    EXPECT_TRUE(ExfatLookupFromNode(&root, "PROG.EXE", 64, &child));
    u8* buf = nullptr;
    u64 len = 0;
    EXPECT_TRUE(core::ReadResolvedVfsFile(child, &buf, &len, 1u << 20));
    std::free(buf);
    fat32::DirEntry* entries = nullptr;
    u32 count = 0;
    EXPECT_EQ(SnapshotExfat(root, 8, entries, count), 0);
    EXPECT_EQ(count, 1u);
    std::free(entries);

    entries = nullptr;
    g_between = [] { Remount(1); };
    EXPECT_EQ(SnapshotExfat(root, 8, entries, count), -1);
    std::free(entries);
    EXPECT_FALSE(ExfatLookupFromNode(&root, "PROG.EXE", 64, &child));
    EXPECT_FALSE(ExfatLookupFromNode(&root, "/", 64, &child));
    Unmount();
}

// The entry was copied from the mount table before the unmount.
void StaleMountEntry()
{
    Mount(0);
    const MountEntry me = EntryCopy();
    VfsNode node{};
    EXPECT_TRUE(VfsMountLookupEntry(me, "/PROG.EXE", &node));
    Remount(1);
    EXPECT_FALSE(VfsMountLookupEntry(me, "/PROG.EXE", &node));
    EXPECT_FALSE(VfsMountLookupEntry(me, "/", &node));
    Unmount();
    EXPECT_FALSE(VfsMountLookupEntry(me, "/", &node));
}

// The disk behind a DuetFS handle was replaced: node 7 of the new one is
// another file.
void DuetFsDeviceReplaced()
{
    using core::shell::internal::ReadFileToBuf;
    g_resolve_duet = true;
    u8* buf = nullptr;
    u64 len = 0;
    char text[8] = {};
    EXPECT_TRUE(core::ReadResolvedVfsFile(DuetNode(), &buf, &len, 64));
    std::free(buf);
    EXPECT_EQ(ReadFileToBuf("/F", text, sizeof(text)), 4u);
    g_duet_generation = 2;
    EXPECT_FALSE(core::ReadResolvedVfsFile(DuetNode(), &buf, &len, 64));
    EXPECT_EQ(ReadFileToBuf("/F", text, sizeof(text)), static_cast<u32>(-1));
    g_duet_generation = 1;
    g_resolve_duet = false;
}

// head, grep, wc, cp, hexdump... on ext4 and NTFS: the stick is swapped after
// the file's metadata was read.
void RofsReplacedDuringRead()
{
    using core::shell::internal::ReadFileToBuf;
    char text[8] = {};
    for (const VfsBackend backend : {VfsBackend::Ext4, VfsBackend::Ntfs})
    {
        g_resolve_rofs = backend;
        EXPECT_EQ(ReadFileToBuf("/F", text, sizeof(text)), 4u);
        g_swap_in_read = true;
        EXPECT_EQ(ReadFileToBuf("/F", text, sizeof(text)), static_cast<u32>(-1));
    }
    g_resolve_rofs = VfsBackend::Invalid;
}

// The same between the lookup and the read, and with a node that is kept (a
// process's jail root): the inode or MFT number belongs to the first disk.
void RofsReplacedAfterLookup()
{
    using core::shell::internal::ReadFileToBuf;
    char text[8] = {};
    u8* buf = nullptr;
    u64 len = 0;
    for (const VfsBackend backend : {VfsBackend::Ext4, VfsBackend::Ntfs})
    {
        g_resolve_rofs = backend;
        g_between = &SwapRofs;
        EXPECT_EQ(ReadFileToBuf("/F", text, sizeof(text)), static_cast<u32>(-1));
        EXPECT_FALSE(static_cast<bool>(g_between));
        EXPECT_EQ(ReadFileToBuf("/F", text, sizeof(text)), 4u); // the file of the disk that is there now

        const VfsNode root = VfsResolve(nullptr, "/", 64);
        EXPECT_TRUE(VfsNodeIsDir(root));
        const auto from_node = backend == VfsBackend::Ext4 ? &Ext4LookupFromNode : &NtfsLookupFromNode;
        VfsNode child{};
        EXPECT_TRUE(from_node(&root, "F", 64, &child));
        EXPECT_TRUE(core::ReadResolvedVfsFile(child, &buf, &len, 64));
        EXPECT_EQ(len, 4u);
        std::free(buf);
        g_between = &SwapRofs; // at the program reader's first allocation
        EXPECT_FALSE(core::ReadResolvedVfsFile(child, &buf, &len, 64));
        EXPECT_TRUE(!from_node(&root, "F", 64, &child) || !core::ReadResolvedVfsFile(child, &buf, &len, 64));
    }
    g_between = nullptr;
    g_resolve_rofs = VfsBackend::Invalid;
}

// Lookups on one CPU, unmount and mount on another (ThreadSanitizer).
void LookupDuringRemount()
{
    Mount(0);
    MountEntry unpinned = EntryCopy(); // no pin: every mount in the slot may answer
    unpinned.expected_mount_incarnation = 0;
    std::atomic<bool> stop{false};
    std::atomic<u32> started{0};
    u32 found = 0;
    u32 bad_root = 0;
    std::thread reader(
        [&]
        {
            while (!stop.load(std::memory_order_relaxed))
            {
                VfsNode n{};
                if (VfsMountLookupEntry(unpinned, "/", &n))
                {
                    ++found;
                    bad_root += n.exfat_entry.first_cluster != 3u ? 1u : 0u;
                }
                VfsNode c{};
                if (n.backend == VfsBackend::Exfat)
                    (void)ExfatLookupFromNode(&n, "PROG.EXE", 64, &c);
                started.store(1, std::memory_order_relaxed);
            }
        });
    while (started.load(std::memory_order_relaxed) == 0u)
        std::this_thread::yield();
    for (u32 i = 0; i < 2000u; ++i)
        Remount(i & 1u);
    stop.store(true, std::memory_order_relaxed);
    reader.join();
    EXPECT_TRUE(found > 0u);
    EXPECT_EQ(bad_root, 0u);
    Unmount();
}
} // namespace

int main()
{
    MakeDisk(0, 'A');
    MakeDisk(1, 'B');
    ProgramRead();
    ShellRead();
    DirectoryNode();
    StaleMountEntry();
    DuetFsDeviceReplaced();
    g_ntfs.mft_record_size = 1024;
    RofsReplacedDuringRead();
    RofsReplacedAfterLookup();
    LookupDuringRemount();
    return ::duetos_host_test::finish_main("vfs_remount_read");
}
