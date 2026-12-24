// Hosted ASan + UBSan test, lane d-rofs: a Linux path under a mount belongs to
// that mount. unlink / mkdir / rmdir / rename / truncate used to fall through to
// FAT32 volume 0 (the system disk) for every backend they have no arm for (SMB2,
// NFSv3, exFAT, ext4, NTFS) and for a mount whose backing went stale, so
// `mkdir -p /nas/backup` made a local directory and reported success.
//
// The functions are syscall_fs_mut.cpp verbatim, the real Resolve*ForMutation
// helpers included; the mount table and the FAT32 volume are fakes.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/file_times.h"
#include "fs/fs_watch.h"
#include "fs/mount.h"
#include "fs/page_cache_identity.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "security/canary.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/linux_stat_times.h"
#include "subsystems/linux/syscall_internal.h"
#if __has_include("subsystems/linux/linux_mount_gate.h")
#include "subsystems/linux/linux_mount_gate.h"
#endif

#include <cstdio>
#include <cstring>
#include <map>
#include <string>

using namespace duetos;

namespace
{
enum class Covered
{
    None, // no mount entry covers the path
    Mapped,
    Stale, // an entry covers it, but its backing no longer matches
};

struct FakeMount
{
    const char* point;
    fs::FsType type;
    fs::VfsBackend backend;
    bool read_only; // of the mount entry
    Covered state;
    u32 handle = 0; // FAT32 volume index or DuetFS block handle
};

FakeMount g_mounts_fake[] = {
    {"/smb", fs::FsType::Smb2, fs::VfsBackend::Smb2, false, Covered::Mapped},
    {"/smbro", fs::FsType::Smb2, fs::VfsBackend::Smb2, true, Covered::Mapped},
    {"/nfs", fs::FsType::Nfs3, fs::VfsBackend::Nfs3, false, Covered::Mapped},
    {"/exfat", fs::FsType::Exfat, fs::VfsBackend::Exfat, true, Covered::Mapped},
    {"/ext4", fs::FsType::Ext4, fs::VfsBackend::Ext4, false, Covered::Mapped},
    {"/ntfs", fs::FsType::Ntfs, fs::VfsBackend::Ntfs, false, Covered::Mapped},
    {"/gone", fs::FsType::Fat32, fs::VfsBackend::Fat32, false, Covered::Stale},
    {"/fatro", fs::FsType::Fat32, fs::VfsBackend::Fat32, true, Covered::Mapped},
    {"/disk/0", fs::FsType::Fat32, fs::VfsBackend::Fat32, false, Covered::Mapped},
    {"/usb", fs::FsType::Fat32, fs::VfsBackend::Fat32, false, Covered::Mapped, 1},
    {"/duetro", fs::FsType::DuetFs, fs::VfsBackend::DuetFs, true, Covered::Mapped, 3},
    {"/duet", fs::FsType::DuetFs, fs::VfsBackend::DuetFs, false, Covered::Mapped, 4},
    {"/tmp", fs::FsType::RamVol, fs::VfsBackend::RamVol, false, Covered::Mapped},
    {"/run", fs::FsType::RamVol, fs::VfsBackend::RamVol, false, Covered::Mapped},
};

const FakeMount* FindMount(const char* path, const char** sub)
{
    for (const FakeMount& m : g_mounts_fake)
    {
        const std::size_t n = std::strlen(m.point);
        if (std::strncmp(path, m.point, n) == 0 && (path[n] == '/' || path[n] == '\0'))
        {
            *sub = path[n] == '\0' ? "/" : path + n;
            return &m;
        }
    }
    return nullptr;
}

std::map<std::string, bool> g_fat; // volume 0: path without leading '/' -> is directory
int g_fat_mutations = 0;
int g_duet_mutations = 0;
int g_ram_mutations = 0;
fs::fat32::Volume g_volumes[2]{};
core::Process g_proc{};
bool g_remote_exists = false; // what stat says about a path on a mount
std::string g_cwd = "/";
} // namespace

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
bool ProcessHasCap(const Process*, Cap)
{
    return true;
}
void RecordFsChange(Process*, FsChange, u64) {}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
bool ProcessHasCustomVfsRoot(const Process*)
{
    return false;
}
} // namespace duetos::core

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
bool VfsHasGlobalRootOverride()
{
    return false;
}
bool VfsMountVisibleFromRoot(const RamfsNode*, const char*)
{
    return true;
}
bool VfsMountResolveVisibleCopy(const RamfsNode*, const char* path, u64, MountEntry* out, const char** out_sub)
{
    const char* sub = nullptr;
    const FakeMount* m = FindMount(path, &sub);
    if (m == nullptr)
        return false;
    *out = MountEntry{};
    out->in_use = true;
    out->fs_type = m->type;
    out->read_only = m->read_only;
    out->mount_seq = static_cast<u32>(m - g_mounts_fake) + 1;
    std::strncpy(out->mount_point, m->point, sizeof(out->mount_point) - 1);
    if (out_sub != nullptr)
        *out_sub = sub;
    return true;
}
const MountEntry* VfsMountResolve(const char*, const char**)
{
    return nullptr;
}
bool VfsMapPathForProcess(const core::Process*, const char* path, u64, VfsBackendTarget* out)
{
    *out = VfsBackendTarget{};
    const char* sub = path;
    const FakeMount* m = FindMount(path, &sub);
    if (m != nullptr && m->state == Covered::Stale)
        return false;
    out->backend = m != nullptr ? m->backend : VfsBackend::Ramfs;
    out->read_only = m != nullptr ? m->read_only : true;
    out->handle = m != nullptr ? m->handle : 0;
    out->expected_block_generation = 1;
    std::strncpy(out->backend_path, sub, sizeof(out->backend_path) - 1);
    return true;
}
void FsWatchPublishOnVolume(FsWatchVolume, const char*, u32) {}
u32 FsWatchNewCookie()
{
    return 1;
}
// RamVol (/tmp, /run) is only an endpoint of a rename.
bool RamVolStat(const char*, u64*, bool*, bool*)
{
    return false;
}
bool RamVolUnlink(const char*)
{
    return false;
}
bool RamVolMkdir(const char*)
{
    return false;
}
bool RamVolRmdir(const char*)
{
    return false;
}
bool RamVolSymlink(const char*, const char*)
{
    ++g_ram_mutations;
    return true;
}
bool RamVolStatWithNode(const char*, u64*, bool*, bool*, u64*)
{
    return false;
}
bool RamVolTruncateNode(u64, u64, i64*, u64*)
{
    return false;
}
RamVolRenameStatus RamVolRenameEx(const char*, const char*, RamVolRenameMode)
{
    ++g_ram_mutations;
    return RamVolRenameStatus::Ok;
}

bool VfsQuotaLockForWrite(VfsBackend, u32, VfsQuotaWriteState* out_state)
{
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
} // namespace duetos::fs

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

namespace duetos::mm
{
UserStringCopyResult CopyUserCString(char* dst, u64 cap, const void* src)
{
    std::strncpy(dst, static_cast<const char*>(src), cap - 1);
    dst[cap - 1] = '\0';
    return UserStringCopyResult{UserStringCopyStatus::Ok, std::strlen(dst)};
}
void PageCacheNoteFileTruncate(const PageCacheFileIdentity&, u64) {}
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, len);
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, len);
    return true;
}
} // namespace duetos::mm

namespace duetos::fs::duetfs
{
i32 FakeRead(void*, u32, u8*)
{
    return 0;
}
Device DeviceForMountHandle(u32)
{
    return Device{nullptr, 64, 0u, &FakeRead, nullptr, nullptr};
}
Device DeviceForMountHandleForGeneration(u32 handle, u32)
{
    return DeviceForMountHandle(handle);
}
u64 DuetFsNodeGeneration(u32, u32)
{
    return 1;
}
u32 DuetFsUnlinkPathTracked(const Device*, u32, const u8*, usize)
{
    ++g_duet_mutations;
    return kStatusOk;
}
u32 DuetFsRenameTracked(const Device*, u32, const u8*, usize, const u8*, usize)
{
    ++g_duet_mutations;
    return kStatusOk;
}
extern "C" u32 duetfs_lookup(const Device*, const u8* path, usize, LookupResult* out)
{
    *out = LookupResult{};
    if (std::strstr(reinterpret_cast<const char*>(path), "new") != nullptr)
        return kStatusNotFound;
    if (std::strcmp(reinterpret_cast<const char*>(path), "/") == 0)
    {
        out->kind = kKindDir;
        return kStatusOk;
    }
    out->node_id = 7;
    out->kind = std::strstr(reinterpret_cast<const char*>(path), "dir") != nullptr ? kKindDir : kKindFile;
    return kStatusOk;
}
extern "C" u32 duetfs_lookup_follow(const Device* dev, const u8* path, usize n, LookupResult* out)
{
    return duetfs_lookup(dev, path, n, out);
}
extern "C" u32 duetfs_create_path_mode(const Device*, const u8*, usize, u32, u32, u32*)
{
    ++g_duet_mutations;
    return kStatusOk;
}
extern "C" u32 duetfs_create_symlink(const Device*, const u8*, usize, const u8*, usize, u32*)
{
    ++g_duet_mutations;
    return kStatusOk;
}
extern "C" u32 duetfs_rename_noreplace(const Device*, const u8*, usize, const u8*, usize)
{
    ++g_duet_mutations;
    return kStatusOk;
}
extern "C" u32 duetfs_truncate(const Device*, u32, u32)
{
    ++g_duet_mutations;
    return kStatusOk;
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
    return index < 2 ? &g_volumes[index] : nullptr;
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return false;
}
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    const auto it = g_fat.find(path);
    if (it == g_fat.end())
        return false;
    *out = DirEntry{};
    out->attributes = it->second ? 0x10 : 0x20;
    out->slot_pos = 1;
    out->slot_gen = 1;
    return true;
}
bool Fat32DeleteAtPath(const Volume*, const char* path)
{
    ++g_fat_mutations;
    return g_fat.erase(path) != 0;
}
bool Fat32MkdirAtPath(const Volume*, const char* path)
{
    ++g_fat_mutations;
    g_fat[path] = true;
    return true;
}
bool Fat32RmdirAtPath(const Volume*, const char* path)
{
    ++g_fat_mutations;
    return g_fat.erase(path) != 0;
}
bool Fat32RenameAtPathOverwrite(const Volume*, const char* from, const char* to)
{
    ++g_fat_mutations;
    const auto it = g_fat.find(from);
    if (it == g_fat.end())
        return false;
    const bool dir = it->second;
    g_fat.erase(it);
    g_fat[to] = dir;
    return true;
}
Fat32GuardedStatus Fat32RenameAtPathOverwriteIf(const Volume* v, const char* from, const char* to, Fat32MutationAllowFn,
                                                void*)
{
    return Fat32RenameAtPathOverwrite(v, from, to) ? Fat32GuardedStatus::Ok : Fat32GuardedStatus::Failed;
}
Fat32CheckedStatus Fat32TruncateChecked(const Volume*, const char* path, u64, u64, u64, DirEntry*, DirEntry*)
{
    if (g_fat.find(path) == g_fat.end())
        return Fat32CheckedStatus::Stale;
    ++g_fat_mutations;
    return Fat32CheckedStatus::Ok;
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

namespace duetos::subsystems::linux::internal
{
u64 LinuxRealtimeVdsoNowNs()
{
    return 1;
}
bool LinuxIsVirtualPath(const core::Process*, const char*)
{
    return false;
}
i64 LinuxStatCanonicalPath(core::Process*, const char* canon, bool, u8* out)
{
    const char* sub = nullptr;
    std::memset(out, 0, 144);
    return (FindMount(canon, &sub) != nullptr && g_remote_exists) ? 0 : kENOENT;
}
// Joined to the cwd and with single slashes, as the real one does.
i64 CopyAndCanonicalizeLinuxPath(core::Process*, u64 user_path, char (&out)[256], bool)
{
    std::string path = reinterpret_cast<const char*>(user_path);
    if (path.empty() || path[0] != '/')
        path = g_cwd + "/" + path;
    for (std::size_t at = path.find("//"); at != std::string::npos; at = path.find("//"))
        path.erase(at, 1);
    std::strncpy(out, path.c_str(), sizeof(out) - 1);
    out[sizeof(out) - 1] = '\0';
    return 0;
}
i64 CopyAndCanonicalizeLinuxPathAt(core::Process* p, i64, u64 user_path, char (&out)[256], bool follow)
{
    return CopyAndCanonicalizeLinuxPath(p, user_path, out, follow);
}
#include "lmg_strip_fat_prefix.inc"

namespace
{
// syscall_fs_mut.cpp's file-local renameat2 constants.
constexpr u64 kRenameNoreplace = 0x1;
constexpr u64 kRenameExchange = 0x2;
constexpr u64 kRenameWhiteout = 0x4;
constexpr i64 kRenameEBUSY = -16;

#include "lmg_require_fs_write.inc"
#include "lmg_fat32_mount_visible.inc"
#include "lmg_mut_path_len.inc"
#include "lmg_copy_mut_path.inc"
#include "lmg_resolve_ramvol.inc"
#include "lmg_resolve_duetfs.inc"
#include "lmg_fat32_volume_index_of.inc"
#include "lmg_publish_ramvol.inc"
#include "lmg_publish_duetfs.inc"
#include "lmg_publish_fat32.inc"
#include "lmg_resolve_fat32.inc"
#include "lmg_refusal_after_lookup.inc"
#include "lmg_truncate_length_error.inc"
#include "lmg_duetfs_truncate_errno.inc"
#include "lmg_unlink.inc"
#include "lmg_mkdir.inc"
#include "lmg_rmdir.inc"
#include "lmg_noreplace_allow.inc"
#include "lmg_rename_flags_error.inc"
#include "lmg_rename.inc"
} // namespace
#include "lmg_ro_create_error.inc"
#include "lmg_do_truncate.inc"
#include "lmg_do_symlinkat.inc"
#include "lmg_do_name_to_handle_at.inc"
} // namespace duetos::subsystems::linux::internal

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
} // namespace duetos::core

namespace
{
using namespace duetos::subsystems::linux::internal;
constexpr i64 kExdev = -18;

// The system disk holds a same-named file and directory under every mount
// point (the mount hides them), plus docs/a.txt on its own.
void Reset()
{
    g_fat.clear();
    for (const FakeMount& m : g_mounts_fake)
    {
        const std::string base = m.point + 1;
        g_fat[base] = true;
        g_fat[base + "/a.txt"] = false;
        g_fat[base + "/dir"] = true;
    }
    g_fat["docs"] = true;
    g_fat["docs/a.txt"] = false;
    g_fat_mutations = 0;
    g_duet_mutations = 0;
    g_ram_mutations = 0;
    g_remote_exists = false;
}

i64 Truncate(const std::string& path)
{
    return DoTruncate(reinterpret_cast<u64>(path.c_str()), 0);
}

i64 Symlink(const std::string& path)
{
    return DoSymlinkat(reinterpret_cast<u64>("target"), -100, reinterpret_cast<u64>(path.c_str()));
}

// Every mutator refuses, with `err` (truncate and mkdir look the name up first).
void CheckRefused(const char* mount, i64 err)
{
    Reset();
    const std::string file = std::string(mount) + "/a.txt";
    const std::string dir = std::string(mount) + "/dir";
    const std::string fresh = std::string(mount) + "/new";
    g_remote_exists = true;
    EXPECT_EQ(UnlinkCanonical(&g_proc, file.c_str()), err);
    EXPECT_EQ(RmdirCanonical(&g_proc, dir.c_str()), err);
    EXPECT_EQ(RenameCanonical(&g_proc, file.c_str(), fresh.c_str(), 0), err);
    EXPECT_EQ(Truncate(file), err);
    g_remote_exists = false;
    EXPECT_EQ(MkdirCanonical(&g_proc, fresh.c_str(), 0755), err);
    EXPECT_EQ(g_fat_mutations, 0);
    EXPECT_EQ(g_fat.count(std::string(mount + 1) + "/a.txt"), std::size_t{1});
    EXPECT_EQ(g_fat.count(std::string(mount + 1) + "/new"), std::size_t{0});
}

void TestMountsNeverReachVolumeZero()
{
    CheckRefused("/smb", kEOPNOTSUPP);
    CheckRefused("/nfs", kEOPNOTSUPP);
    CheckRefused("/smbro", kEROFS);
    CheckRefused("/exfat", kEROFS);
    CheckRefused("/ext4", kEROFS);
    CheckRefused("/ntfs", kEROFS);
    CheckRefused("/gone", kEIO);
    CheckRefused("/fatro", kEROFS);
}

// `mkdir -p /smb/backup`: the mount point exists, so mkdir(/smb) is EEXIST
// (mkdir -p goes on), and no local `smb` directory appears.
void TestMkdirOfAnExistingName()
{
    Reset();
    g_fat.clear();
    g_remote_exists = true;
    EXPECT_EQ(MkdirCanonical(&g_proc, "/smb", 0755), kEEXIST);
    EXPECT_EQ(MkdirCanonical(&g_proc, "/exfat/dir", 0755), kEEXIST);
    EXPECT_TRUE(g_fat.empty());
}

void TestTruncateOfAMissingName()
{
    Reset();
    EXPECT_EQ(Truncate("/smb/missing"), kENOENT);
    EXPECT_EQ(Truncate("/exfat/missing"), kENOENT);
}

void TestRenameAcrossMounts()
{
    Reset();
    EXPECT_EQ(RenameCanonical(&g_proc, "/docs/a.txt", "/smb/a.txt", 0), kExdev);
    EXPECT_EQ(RenameCanonical(&g_proc, "/smb/a.txt", "/docs/b.txt", 0), kExdev);
    EXPECT_EQ(RenameCanonical(&g_proc, "/smb/a.txt", "/nfs/a.txt", 0), kExdev);
    EXPECT_EQ(RenameCanonical(&g_proc, "/exfat/a.txt", "/disk/0/b.txt", 0), kExdev);
    EXPECT_EQ(g_fat_mutations, 0);
}

// `mv` copies and deletes only on EXDEV, so every pair of different mounts
// answers that, also /tmp and /run, two mounts on RamVol; "" is the system disk.
void TestRenameBetweenEveryPairOfMounts()
{
    Reset();
    const char* const roots[] = {"",       "/tmp", "/run", "/duet",  "/duetro", "/usb",
                                 "/fatro", "/smb", "/nfs", "/exfat", "/gone"};
    for (const char* from : roots)
    {
        for (const char* to : roots)
        {
            if (from == to)
                continue;
            const i64 rc = RenameCanonical(&g_proc, (std::string(from) + "/a.txt").c_str(),
                                           (std::string(to) + "/b.txt").c_str(), 0);
            if (rc != kExdev)
                std::printf("rename %s/a.txt -> %s/b.txt: %lld\n", from, to, static_cast<long long>(rc));
            EXPECT_EQ(rc, kExdev);
        }
    }
    EXPECT_EQ(g_fat_mutations + g_duet_mutations + g_ram_mutations, 0);
    EXPECT_EQ(RenameCanonical(&g_proc, "/run/a.txt", "/run/b.txt", 0), 0);
    EXPECT_EQ(g_ram_mutations, 1);
}

i64 NameToHandle(const char* path)
{
    u32 handle[4] = {8, 0, 0, 0}; // handle_bytes, handle_type, f_handle
    return DoNameToHandleAt(static_cast<u64>(static_cast<i64>(-100)), reinterpret_cast<u64>(path),
                            reinterpret_cast<u64>(handle), 0, 0);
}

// Handles name files on the system disk. A path under a mount has none, however
// it is written, and a relative one starts at the cwd, not at the volume's root.
void TestNameToHandleOfAPathOnAMount()
{
    Reset();
    g_fat["a.txt"] = false; // the system disk's own /a.txt
    EXPECT_EQ(NameToHandle("/docs/a.txt"), 0);
    EXPECT_EQ(NameToHandle("a.txt"), 0);
    EXPECT_EQ(NameToHandle("/smb/a.txt"), kEOPNOTSUPP);
    EXPECT_EQ(NameToHandle("//smb/a.txt"), kEOPNOTSUPP);
    EXPECT_EQ(NameToHandle("smb/a.txt"), kEOPNOTSUPP);
    g_cwd = "/smb";
    EXPECT_EQ(NameToHandle("a.txt"), kEOPNOTSUPP);
    EXPECT_EQ(NameToHandle("/docs/a.txt"), 0);
    g_cwd = "/docs";
    EXPECT_EQ(NameToHandle("a.txt"), 0);
    EXPECT_EQ(NameToHandle("docs/a.txt"), kENOENT);
    g_cwd = "/";
}

// A DuetFS volume mounted `-o ro` on a writable device.
void TestReadOnlyDuetFsMount()
{
    Reset();
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/duetro/a.txt"), kEROFS);
    EXPECT_EQ(RmdirCanonical(&g_proc, "/duetro/dir"), kEROFS);
    EXPECT_EQ(RenameCanonical(&g_proc, "/duetro/a.txt", "/duetro/b.txt", 0), kEROFS);
    EXPECT_EQ(Truncate("/duetro/a.txt"), kEROFS);
    EXPECT_EQ(Symlink("/duetro/new"), kEROFS);
    // As for mkdir, the name is looked up first.
    EXPECT_EQ(Symlink("/duetro/a.txt"), kEEXIST);
    EXPECT_EQ(Symlink("/duetro/newdir/x"), kENOENT);
    EXPECT_EQ(g_duet_mutations, 0);
    EXPECT_EQ(g_fat_mutations, 0);
    EXPECT_EQ(Symlink("/duet/new"), 0);
    EXPECT_EQ(g_duet_mutations, 1);
}

// Unmounted paths, /fat/... and /disk/0/... keep reaching volume 0.
void TestVolumeZeroStillReachable()
{
    Reset();
    EXPECT_EQ(MkdirCanonical(&g_proc, "/docs/new", 0755), 0);
    EXPECT_EQ(RmdirCanonical(&g_proc, "/docs/new"), 0);
    EXPECT_EQ(Truncate("/docs/a.txt"), 0);
    EXPECT_EQ(RenameCanonical(&g_proc, "/docs/a.txt", "/fat/docs/b.txt", 0), 0);
    EXPECT_EQ(RenameCanonical(&g_proc, "/docs/b.txt", "/disk/0/docs/c.txt", 0), 0);
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/docs/c.txt"), 0);
    EXPECT_EQ(g_fat.count("docs/c.txt"), std::size_t{0});
    EXPECT_EQ(g_fat_mutations, 6);
    // "/smbx" only shares a prefix with the mount "/smb".
    EXPECT_EQ(MkdirCanonical(&g_proc, "/smbx", 0755), 0);
    EXPECT_EQ(g_fat.count("smbx"), std::size_t{1});
}
} // namespace

int main()
{
    TestMountsNeverReachVolumeZero();
    TestMkdirOfAnExistingName();
    TestTruncateOfAMissingName();
    TestRenameAcrossMounts();
    TestRenameBetweenEveryPairOfMounts();
    TestNameToHandleOfAPathOnAMount();
    TestReadOnlyDuetFsMount();
    TestVolumeZeroStillReachable();
    return duetos_host_test::finish_main("linux_mount_gate_rofs");
}
