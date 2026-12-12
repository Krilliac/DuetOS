// Hosted ASan + UBSan tests, wave-2 lane w2j: Linux FS mutations in
// kernel/subsystems/linux/syscall_fs_mut.cpp over the real RamVol
// (kernel/fs/tmpfs.cpp compiled verbatim) plus recording DuetFS / FAT32 fakes.
//
//   B3  renameat2: RENAME_EXCHANGE (and any unknown flag) used to fall into
//       the replacing rename and destroy the destination. Now: unknown flags
//       and invalid combinations are EINVAL, RamVol swaps atomically,
//       DuetFS / FAT32 refuse EXCHANGE with EINVAL, NOREPLACE never
//       overwrites (RamVol under its lock, DuetFS through the one-call
//       duetfs_rename_noreplace, FAT32 through the guarded veto).
//   B1  truncate(path, >= 4 GiB) narrowed the length to u32 (4 GiB -> 0).
//   fs_watch: unlink / mkdir / rmdir / rename events carry their volume, so
//       a watch on one volume never fires for the same relative path on
//       another (FAT32 events also gained their leading '/').

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "fs/fs_watch.h"
#include "fs/page_cache_identity.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "proc/process.h"
#include "security/canary.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

using namespace duetos;

// ---------------------------------------------------------------- kernel fakes

namespace
{
bool g_spin_held = false;
std::map<u64, void*> g_frames;
u64 g_next_frame = 0x100000;

struct WatchEvent
{
    fs::FsWatchVolume volume;
    std::string path;
    u32 mask;
};
std::vector<WatchEvent> g_events;

struct FakeNode
{
    bool dir = false;
    u64 slot = 0;
    u64 size = 0;
};
using FakeTree = std::map<std::string, FakeNode>;
FakeTree g_duet[3]; // DuetFS block handles 1 and 2
FakeTree g_fat[2];  // FAT32 volume indices 0 and 1
u64 g_next_slot = 100;
u32 g_duet_tracked_renames = 0;
// FAT32: the next lookup of this leaf misses once, as if the file were
// created right after the caller's existence pre-check.
std::string g_fat_hide_once;

fs::fat32::Volume g_fat_volumes[2] = {};
core::Process g_proc{};
core::CapSet g_caps{};
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_spin_held = true;
    return IrqFlags{0};
}
core::Result<IrqFlags> SpinLockTryAcquire(SpinLock&)
{
    if (g_spin_held)
        return core::Err{core::ErrorCode::Deadlock}; // single "CPU": nested
    g_spin_held = true;
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_spin_held = false;
}
} // namespace duetos::sync

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
const char* FindBootCmdline(uptr)
{
    return nullptr;
}
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCap(const Process* p, Cap cap)
{
    return p != nullptr && CapSetHas(g_caps, cap);
}
u64 RecordSandboxDenial(Cap)
{
    return 1;
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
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
    void* page = std::calloc(1, kPageSize);
    const u64 phys = g_next_frame;
    g_next_frame += kPageSize;
    g_frames[phys] = page;
    return PhysAddr{phys};
}
void FreeFrame(PhysAddr frame)
{
    auto it = g_frames.find(frame);
    if (it != g_frames.end())
    {
        std::free(it->second);
        g_frames.erase(it);
    }
}
u64 FreeFramesCount()
{
    return 1u << 20;
}
void* PhysToVirt(PhysAddr phys)
{
    auto it = g_frames.find(phys);
    return it == g_frames.end() ? nullptr : it->second;
}
void PageCacheNoteFileTruncate(const PageCacheFileIdentity&, u64) {}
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
void FsWatchPublishOnVolume(FsWatchVolume volume, const char* path, u32 mask)
{
    g_events.push_back(WatchEvent{volume, path, mask});
}
// Legacy path-only publisher (the pre-fix sites used it): no volume.
void FsWatchPublish(const char* path, u32 mask)
{
    g_events.push_back(WatchEvent{FsWatchVolume{kFsWatchBackendUnknown, 0}, path, mask});
}
} // namespace duetos::fs

// The RamVol under test, verbatim.
#include "../../kernel/fs/tmpfs.cpp"

// ------------------------------------------------- DuetFS / FAT32 fakes

namespace
{
i32 FakeBlockRead(void*, u32, u8*)
{
    return 0;
}

FakeTree& DuetTree(const fs::duetfs::Device* dev)
{
    return g_duet[reinterpret_cast<uptr>(dev->cookie)];
}

std::string DuetPath(const u8* p)
{
    return std::string(reinterpret_cast<const char*>(p));
}

// FAT32 calls take the leaf without its leading '/'; the fake keys on it.
FakeTree& FatTree(const fs::fat32::Volume* v)
{
    return g_fat[(v == &g_fat_volumes[1]) ? 1 : 0];
}

bool HasChildren(const FakeTree& t, const std::string& dir)
{
    const std::string prefix = dir + "/";
    for (const auto& kv : t)
        if (kv.first.compare(0, prefix.size(), prefix) == 0)
            return true;
    return false;
}

void FakeRename(FakeTree& t, const std::string& from, const std::string& to)
{
    FakeNode n = t[from];
    t.erase(from);
    t[to] = n;
}
} // namespace

namespace duetos::fs::duetfs
{
Device DeviceForMountHandle(u32 block_handle)
{
    if (block_handle != 1 && block_handle != 2)
        return Device{nullptr, 0, 1, nullptr, nullptr};
    return Device{reinterpret_cast<void*>(static_cast<uptr>(block_handle)), 64, 0, &FakeBlockRead, nullptr};
}
u64 DuetFsNodeGeneration(u32, u32)
{
    return 0;
}
u32 DuetFsUnlinkPathTracked(const Device* dev, u32, const u8* path, usize)
{
    FakeTree& t = DuetTree(dev);
    const std::string p = DuetPath(path);
    auto it = t.find(p);
    if (it == t.end())
        return kStatusNotFound;
    if (it->second.dir && HasChildren(t, p))
        return kStatusDirNotEmpty;
    t.erase(it);
    return kStatusOk;
}
u32 DuetFsRenameTracked(const Device* dev, u32, const u8* old_path, usize, const u8* new_path, usize)
{
    ++g_duet_tracked_renames;
    FakeTree& t = DuetTree(dev);
    if (t.find(DuetPath(old_path)) == t.end())
        return kStatusNotFound;
    FakeRename(t, DuetPath(old_path), DuetPath(new_path)); // replacing rename
    return kStatusOk;
}
extern "C" u32 duetfs_lookup(const Device* dev, const u8* path, usize, LookupResult* out)
{
    FakeTree& t = DuetTree(dev);
    auto it = t.find(DuetPath(path));
    if (it == t.end())
        return kStatusNotFound;
    out->kind = it->second.dir ? kKindDir : kKindFile;
    out->node_id = static_cast<u32>(it->second.slot);
    out->size_bytes = static_cast<u32>(it->second.size);
    out->child_count = 0;
    return kStatusOk;
}
extern "C" u32 duetfs_create_path(const Device* dev, const u8* path, usize, u32 kind, u32* out_node_id)
{
    FakeTree& t = DuetTree(dev);
    const std::string p = DuetPath(path);
    if (t.count(p) != 0)
        return kStatusNameExists;
    t[p] = FakeNode{kind == kKindDir, g_next_slot++, 0};
    *out_node_id = static_cast<u32>(t[p].slot);
    return kStatusOk;
}
extern "C" u32 duetfs_rename_noreplace(const Device* dev, const u8* old_path, usize, const u8* new_path, usize)
{
    FakeTree& t = DuetTree(dev);
    if (t.find(DuetPath(old_path)) == t.end())
        return kStatusNotFound;
    if (t.find(DuetPath(new_path)) != t.end())
        return kStatusNameExists;
    FakeRename(t, DuetPath(old_path), DuetPath(new_path));
    return kStatusOk;
}
extern "C" u32 duetfs_truncate(const Device* dev, u32 node_id, u32 new_size)
{
    for (auto& kv : DuetTree(dev))
        if (kv.second.slot == node_id)
        {
            kv.second.size = new_size;
            return kStatusOk;
        }
    return kStatusNotFound;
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
    return index < 2 ? &g_fat_volumes[index] : nullptr;
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return false;
}
bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out)
{
    if (!g_fat_hide_once.empty() && g_fat_hide_once == path)
    {
        g_fat_hide_once.clear();
        return false;
    }
    FakeTree& t = FatTree(v);
    auto it = t.find(path);
    if (it == t.end())
        return false;
    *out = DirEntry{};
    out->attributes = it->second.dir ? 0x10 : 0x20;
    out->slot_pos = it->second.slot;
    out->slot_gen = 1;
    return true;
}
bool Fat32DeleteAtPath(const Volume* v, const char* path)
{
    return FatTree(v).erase(path) != 0;
}
bool Fat32MkdirAtPath(const Volume* v, const char* path)
{
    FatTree(v)[path] = FakeNode{true, g_next_slot++, 0};
    return true;
}
bool Fat32RmdirAtPath(const Volume* v, const char* path)
{
    FakeTree& t = FatTree(v);
    if (HasChildren(t, path))
        return false;
    return t.erase(path) != 0;
}
bool Fat32RenameAtPathOverwrite(const Volume* v, const char* src_path, const char* dst_path)
{
    FakeTree& t = FatTree(v);
    if (t.find(src_path) == t.end())
        return false;
    FakeRename(t, src_path, dst_path);
    return true;
}
Fat32GuardedStatus Fat32RenameAtPathOverwriteIf(const Volume* v, const char* src_path, const char* dst_path,
                                                Fat32MutationAllowFn allow, void* ctx)
{
    DirEntry s{};
    const bool src_ok = Fat32LookupPath(v, src_path, &s);
    if (src_ok && (s.attributes & 0x10) == 0 && !allow(v, s, ctx))
        return Fat32GuardedStatus::Vetoed;
    DirEntry d{};
    if (Fat32LookupPath(v, dst_path, &d) && (d.attributes & 0x10) == 0 && d.slot_pos != s.slot_pos && !allow(v, d, ctx))
        return Fat32GuardedStatus::Vetoed;
    return Fat32RenameAtPathOverwrite(v, src_path, dst_path) ? Fat32GuardedStatus::Ok : Fat32GuardedStatus::Failed;
}
Fat32CheckedStatus Fat32TruncateChecked(const Volume*, const char*, u64, u64, u64, DirEntry*, DirEntry*)
{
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

// ------------------------------------------- production code under test

namespace duetos::subsystems::linux::internal
{
namespace
{
// syscall_fs_mut.cpp's renameat2 flag constants (file-local there).
[[maybe_unused]] constexpr u64 kRenameNoreplace = 0x1;
[[maybe_unused]] constexpr u64 kRenameExchange = 0x2;
[[maybe_unused]] constexpr u64 kRenameWhiteout = 0x4;

// Path mapping fakes: /tmp, /run -> RamVol; /da, /db -> DuetFS handles 1, 2;
// /fa, /fb -> FAT32 volumes 0, 1. Same out-parameter contracts as the
// production resolvers.
bool HasPrefix(const char* s, const char* prefix)
{
    return std::strncmp(s, prefix, std::strlen(prefix)) == 0;
}

void CopyOut(char (&dst)[256], const char* src)
{
    std::strncpy(dst, src, sizeof(dst) - 1);
    dst[sizeof(dst) - 1] = '\0';
}

bool ResolveRamVolForMutation(const core::Process*, const char* canon, char (&out_abs)[256], bool* out_private_denied)
{
    *out_private_denied = false;
    if (!HasPrefix(canon, "/tmp/") && !HasPrefix(canon, "/run/"))
        return false;
    CopyOut(out_abs, canon);
    return true;
}

bool ResolveDuetFsForMutation(const core::Process*, const char* canon, u32* out_handle, char (&out_sub)[256])
{
    if (!HasPrefix(canon, "/da/") && !HasPrefix(canon, "/db/"))
        return false;
    *out_handle = (canon[2] == 'a') ? 1 : 2;
    CopyOut(out_sub, canon + 3); // "/rest"
    return true;
}

const fs::fat32::Volume* ResolveFat32ForMutation(const core::Process*, const char* canon, char (&out_leaf)[256])
{
    if (!HasPrefix(canon, "/fa/") && !HasPrefix(canon, "/fb/"))
        return nullptr;
    CopyOut(out_leaf, canon + 4); // "rest", no leading '/'
    return &g_fat_volumes[(canon[2] == 'a') ? 0 : 1];
}

#include "w2j_require_fs_write.inc"
#include "w2j_mut_path_len.inc"
#include "w2j_fat32_volume_index_of.inc"
#include "w2j_publish_ramvol.inc"
#include "w2j_publish_duetfs.inc"
#include "w2j_publish_fat32.inc"
#include "w2j_truncate_length_error.inc"
#include "w2j_unlink_canonical.inc"
#include "w2j_mkdir_canonical.inc"
#include "w2j_rmdir_canonical.inc"
#include "w2j_fat32_noreplace_allow.inc"
#include "w2j_rename_flags_error.inc"
#include "w2j_rename_canonical.inc"
#include "w2j_regular_write_fits.inc"
} // namespace

i64 CopyAndCanonicalizeLinuxPath(core::Process*, u64 user_path, char (&out)[256], bool)
{
    CopyOut(out, reinterpret_cast<const char*>(user_path));
    return 0;
}

#include "w2j_do_truncate.inc"
} // namespace duetos::subsystems::linux::internal

// ------------------------------------------------------------------ tests

namespace
{
using namespace duetos::subsystems::linux::internal;

constexpr u32 kBackendFat32 = static_cast<u32>(fs::VfsBackend::Fat32);
constexpr u32 kBackendDuetFs = static_cast<u32>(fs::VfsBackend::DuetFs);
constexpr u32 kBackendRamVol = static_cast<u32>(fs::VfsBackend::RamVol);

void Reset()
{
    for (auto& t : g_duet)
        t.clear();
    for (auto& t : g_fat)
        t.clear();
    g_events.clear();
    g_duet_tracked_renames = 0;
    g_caps = core::CapSetEmpty();
    core::CapSetAdd(g_caps, core::kCapFsWrite);
}

void PutRam(const char* path, const char* text)
{
    (void)fs::RamVolUnlink(path);
    EXPECT_EQ(fs::RamVolWrite(path, 0, text, std::strlen(text)), static_cast<i64>(std::strlen(text)));
}

std::string ReadRam(const char* path)
{
    char buf[64] = {};
    const i64 n = fs::RamVolRead(path, 0, buf, sizeof(buf) - 1);
    return n < 0 ? std::string("<missing>") : std::string(buf, static_cast<std::size_t>(n));
}

i64 Rename(const char* from, const char* to, u64 flags)
{
    return RenameCanonical(&g_proc, from, to, flags);
}

// inotify's matching rule (inotify.cpp InotifyPublish): an event reaches a
// watch only on the watch's own volume; volume-less events match on path.
bool WatchSees(fs::FsWatchVolume watch_volume, const char* watch_path, const WatchEvent& ev)
{
    const bool same_volume = ev.volume.backend == watch_volume.backend && ev.volume.handle == watch_volume.handle;
    if (ev.volume.backend != fs::kFsWatchBackendUnknown && !same_volume)
        return false;
    return ev.path == watch_path;
}

void TestRenameFlagGate()
{
    Reset();
    PutRam("/tmp/a", "AAA");
    PutRam("/tmp/b", "BBB");
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", 0x8), kEINVAL); // unknown bit
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", kRenameExchange | kRenameNoreplace), kEINVAL);
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", kRenameExchange | kRenameWhiteout), kEINVAL);
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", kRenameWhiteout), kEINVAL);
    EXPECT_EQ(ReadRam("/tmp/a"), std::string("AAA"));
    EXPECT_EQ(ReadRam("/tmp/b"), std::string("BBB"));
    EXPECT_TRUE(g_events.empty());
}

void TestRamVolExchange()
{
    Reset();
    PutRam("/tmp/a", "AAA");
    PutRam("/tmp/b", "BBB");
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", kRenameExchange), 0);
    EXPECT_EQ(ReadRam("/tmp/a"), std::string("BBB"));
    EXPECT_EQ(ReadRam("/tmp/b"), std::string("AAA"));
    EXPECT_EQ(g_events.size(), static_cast<std::size_t>(4)); // a move each way

    // Across directories, then back.
    EXPECT_TRUE(fs::RamVolMkdir("/tmp/d"));
    PutRam("/tmp/d/c", "CCC");
    EXPECT_EQ(Rename("/tmp/a", "/tmp/d/c", kRenameExchange), 0);
    EXPECT_EQ(ReadRam("/tmp/d/c"), std::string("BBB"));
    EXPECT_EQ(ReadRam("/tmp/a"), std::string("CCC"));

    // Missing destination: ENOENT, nothing moves.
    EXPECT_EQ(Rename("/tmp/a", "/tmp/nope", kRenameExchange), kENOENT);
    EXPECT_EQ(ReadRam("/tmp/a"), std::string("CCC"));
    // A directory cannot trade places with something inside it.
    EXPECT_EQ(Rename("/tmp/d", "/tmp/d/c", kRenameExchange), kEINVAL);
    EXPECT_EQ(ReadRam("/tmp/d/c"), std::string("BBB"));
    // Same file: success, no change.
    EXPECT_EQ(Rename("/tmp/b", "/tmp/b", kRenameExchange), 0);
    EXPECT_EQ(ReadRam("/tmp/b"), std::string("AAA"));

    // Plain rename keeps replacing the target.
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", 0), 0);
    EXPECT_EQ(ReadRam("/tmp/b"), std::string("CCC"));
    EXPECT_EQ(ReadRam("/tmp/a"), std::string("<missing>"));
    (void)fs::RamVolUnlink("/tmp/b");
    (void)fs::RamVolUnlink("/tmp/d/c");
    (void)fs::RamVolRmdir("/tmp/d");
}

void TestRamVolNoReplace()
{
    Reset();
    PutRam("/tmp/a", "AAA");
    PutRam("/tmp/b", "BBB");
    EXPECT_EQ(Rename("/tmp/a", "/tmp/b", kRenameNoreplace), kEEXIST);
    EXPECT_EQ(Rename("/tmp/a", "/tmp/a", kRenameNoreplace), kEEXIST);
    EXPECT_EQ(ReadRam("/tmp/b"), std::string("BBB"));
    EXPECT_EQ(Rename("/tmp/a", "/tmp/c", kRenameNoreplace), 0);
    EXPECT_EQ(ReadRam("/tmp/c"), std::string("AAA"));
    EXPECT_EQ(Rename("/tmp/missing", "/tmp/z", kRenameNoreplace), kENOENT);
    (void)fs::RamVolUnlink("/tmp/b");
    (void)fs::RamVolUnlink("/tmp/c");
}

void TestDuetFsFlags()
{
    Reset();
    g_duet[1]["/a"] = FakeNode{false, 1, 3};
    g_duet[1]["/b"] = FakeNode{false, 2, 3};
    EXPECT_EQ(Rename("/da/a", "/da/b", kRenameExchange), kEINVAL);
    EXPECT_EQ(g_duet[1]["/a"].slot, 1ull);
    EXPECT_EQ(g_duet[1]["/b"].slot, 2ull);
    EXPECT_EQ(g_duet_tracked_renames, 0u);
    EXPECT_EQ(Rename("/da/a", "/da/b", kRenameNoreplace), kEEXIST);
    EXPECT_EQ(g_duet[1]["/b"].slot, 2ull);
    EXPECT_EQ(Rename("/da/a", "/da/c", kRenameNoreplace), 0);
    EXPECT_EQ(g_duet[1].count("/a"), static_cast<std::size_t>(0));
    EXPECT_EQ(g_duet[1]["/c"].slot, 1ull);
    EXPECT_EQ(g_duet_tracked_renames, 0u); // NOREPLACE replaces nothing
    EXPECT_EQ(Rename("/da/c", "/da/b", 0), 0);
    EXPECT_EQ(g_duet_tracked_renames, 1u);
    EXPECT_EQ(g_duet[1]["/b"].slot, 1ull);
}

void TestFat32Flags()
{
    Reset();
    g_fat[0]["a"] = FakeNode{false, 11, 0};
    g_fat[0]["b"] = FakeNode{false, 12, 0};
    EXPECT_EQ(Rename("/fa/a", "/fa/b", kRenameExchange), kEINVAL);
    EXPECT_EQ(g_fat[0]["a"].slot, 11ull);
    EXPECT_EQ(g_fat[0]["b"].slot, 12ull);
    EXPECT_EQ(Rename("/fa/a", "/fa/b", kRenameNoreplace), kEEXIST);
    EXPECT_EQ(g_fat[0]["b"].slot, 12ull);
    EXPECT_EQ(Rename("/fa/a", "/fa/c", kRenameNoreplace), 0);
    EXPECT_EQ(g_fat[0]["c"].slot, 11ull);
    EXPECT_EQ(g_fat[0].count("a"), static_cast<std::size_t>(0));

    // The target appears after the pre-check: the guarded rename's veto
    // still refuses to replace it.
    g_fat_hide_once = "b";
    EXPECT_EQ(Rename("/fa/c", "/fa/b", kRenameNoreplace), kEEXIST);
    EXPECT_EQ(g_fat[0]["b"].slot, 12ull);
    EXPECT_EQ(g_fat[0]["c"].slot, 11ull);
    g_fat_hide_once.clear();
}

void TestTruncateLengthNotNarrowed()
{
    Reset();
    g_duet[1]["/f"] = FakeNode{false, 7, 10};
    const char* path = "/da/f";
    const u64 user_path = reinterpret_cast<u64>(path);
    EXPECT_EQ(DoTruncate(user_path, 1ull << 32), kEFBIG);
    EXPECT_EQ(g_duet[1]["/f"].size, 10ull);
    EXPECT_EQ(DoTruncate(user_path, (1ull << 32) + 4), kEFBIG);
    EXPECT_EQ(g_duet[1]["/f"].size, 10ull);
    EXPECT_EQ(DoTruncate(user_path, ~0ull), kEINVAL); // length -1
    EXPECT_EQ(g_duet[1]["/f"].size, 10ull);
    EXPECT_EQ(DoTruncate(user_path, 4096), 0);
    EXPECT_EQ(g_duet[1]["/f"].size, 4096ull);
}

// B1, write side (syscall_io.cpp): a write ending past 4 GiB - 1 is EFBIG;
// an offset at / past 4 GiB must not wrap `kMax - offset` into a pass.
void TestWriteRangeFits()
{
    EXPECT_TRUE(LinuxRegularWriteFits(0, 4096));
    EXPECT_TRUE(LinuxRegularWriteFits(0xFFFFFFFFull - 4096, 4096));
    EXPECT_TRUE(LinuxRegularWriteFits(0xFFFFFFFFull, 0));
    EXPECT_FALSE(LinuxRegularWriteFits(0xFFFFFFFFull - 4095, 4096));
    EXPECT_FALSE(LinuxRegularWriteFits(1ull << 32, 1));
    EXPECT_FALSE(LinuxRegularWriteFits((1ull << 32) + 7, 4096));
    EXPECT_FALSE(LinuxRegularWriteFits(~0ull, 4096));
}
} // namespace

namespace
{
// Every event of one mutation on volume A: seen by the watch on A, never by
// the watch on B for the same volume-relative path.
void ExpectScoped(fs::FsWatchVolume a, fs::FsWatchVolume b, const char* watch_path)
{
    bool seen_any = false;
    for (const WatchEvent& ev : g_events)
    {
        if (ev.path != watch_path)
            continue;
        seen_any = true;
        EXPECT_TRUE(WatchSees(a, watch_path, ev));
        EXPECT_FALSE(WatchSees(b, watch_path, ev));
    }
    EXPECT_TRUE(seen_any);
}

void TestWatchVolumeScopingDuetFs()
{
    const fs::FsWatchVolume va{kBackendDuetFs, 1};
    const fs::FsWatchVolume vb{kBackendDuetFs, 2};
    Reset();
    g_duet[1]["/x"] = FakeNode{false, 1, 0};
    g_duet[2]["/x"] = FakeNode{false, 2, 0};
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/da/x"), 0);
    ExpectScoped(va, vb, "/x");

    Reset();
    EXPECT_EQ(MkdirCanonical(&g_proc, "/da/d"), 0);
    ExpectScoped(va, vb, "/d");
    g_events.clear();
    EXPECT_EQ(RmdirCanonical(&g_proc, "/da/d"), 0);
    ExpectScoped(va, vb, "/d");

    Reset();
    g_duet[1]["/x"] = FakeNode{false, 1, 0};
    EXPECT_EQ(Rename("/da/x", "/da/y", 0), 0);
    ExpectScoped(va, vb, "/x");
    ExpectScoped(va, vb, "/y");
}

void TestWatchVolumeScopingFat32()
{
    const fs::FsWatchVolume va{kBackendFat32, 0};
    const fs::FsWatchVolume vb{kBackendFat32, 1};
    Reset();
    g_fat[0]["x"] = FakeNode{false, 21, 0};
    g_fat[1]["x"] = FakeNode{false, 22, 0};
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/fa/x"), 0);
    ExpectScoped(va, vb, "/x"); // watch keys carry the leading '/'

    Reset();
    EXPECT_EQ(MkdirCanonical(&g_proc, "/fa/d"), 0);
    ExpectScoped(va, vb, "/d");
    g_events.clear();
    EXPECT_EQ(RmdirCanonical(&g_proc, "/fa/d"), 0);
    ExpectScoped(va, vb, "/d");

    Reset();
    g_fat[0]["x"] = FakeNode{false, 21, 0};
    EXPECT_EQ(Rename("/fa/x", "/fa/y", 0), 0);
    ExpectScoped(va, vb, "/x");
    ExpectScoped(va, vb, "/y");
}

void TestWatchVolumeScopingRamVol()
{
    // A DuetFS volume mounted with a "/tmp" directory must not see RamVol's
    // /tmp events.
    const fs::FsWatchVolume vram{kBackendRamVol, 0};
    const fs::FsWatchVolume vduet{kBackendDuetFs, 1};
    Reset();
    PutRam("/tmp/x", "X");
    EXPECT_EQ(UnlinkCanonical(&g_proc, "/tmp/x"), 0);
    ExpectScoped(vram, vduet, "/tmp/x");
}
} // namespace

int main()
{
    fs::RamVolInit(0);
    TestRenameFlagGate();
    TestRamVolExchange();
    TestRamVolNoReplace();
    TestDuetFsFlags();
    TestFat32Flags();
    TestTruncateLengthNotNarrowed();
    TestWriteRangeFits();
    TestWatchVolumeScopingDuetFs();
    TestWatchVolumeScopingFat32();
    TestWatchVolumeScopingRamVol();
    return duetos_host_test::finish_main("w2j_rename_fswatch");
}
