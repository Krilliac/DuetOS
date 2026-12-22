// d-linux-files: copy_file_range(2) works on the files its descriptors name.
// The real DoCopyFileRange (kernel/subsystems/linux/extra_syscalls.cpp) over an
// fd table and two fake FAT32 volumes. Before the fix it always used FAT32
// volume 0 and the fd's path, so a copy whose files were elsewhere could land
// on, or read from, another disk; it ignored the access modes; and it answered
// EIO, for which no caller falls back to read + write.

#include "host_test_helper.h"

#include "fs/fat32.h"
#include "fs/page_cache_identity.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/canary.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/linux_file_locks.h"
#include "subsystems/linux/linux_file_mmap.h"
#include "subsystems/linux/syscall_internal.h"
#include "util/nospec.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <string>

namespace
{
using namespace duetos;
using LinuxFd = core::Process::LinuxFd;

constexpr u32 kRdonly = 0;
constexpr u32 kWronly = 1;
constexpr u32 kRdwr = 2;
constexpr u32 kAppend = 0x400;

struct FakeFile
{
    u64 slot = 0;
    std::string data;
};
using FakeDisk = std::map<std::string, FakeFile>;

core::Process g_proc{};
fs::fat32::Volume g_volumes[2] = {};
FakeDisk g_disk[2];
u32 g_reads[2] = {};
u32 g_writes[2] = {}; // creates included
LinuxFd g_fds[16] = {};
u32 g_status[16] = {};
u64 g_offset[16] = {};
u32 g_live_refs = 0;
bool g_disk0_visible = true;
u32 g_kill_after_writes = 0;
u32 g_noted_volume = 99; // volume of the last page-cache note
u64 g_noted_bytes = 0;
u32 g_quota_volume = 99;

u32 IndexOf(const fs::fat32::Volume* v)
{
    return v == &g_volumes[1] ? 1 : 0;
}
FakeFile* BySlot(u32 vol, u64 slot)
{
    for (auto& entry : g_disk[vol])
        if (entry.second.slot == slot)
            return &entry.second;
    return nullptr;
}
void Describe(const FakeFile& f, fs::fat32::DirEntry* out)
{
    *out = fs::fat32::DirEntry{};
    out->slot_pos = f.slot;
    out->slot_gen = 1;
    out->first_cluster = static_cast<u32>(f.slot);
    out->size_bytes = static_cast<u32>(f.data.size());
}
i64 Put(u32 vol, FakeFile* f, u64 offset, const void* buf, u64 len, bool hole)
{
    if (f == nullptr || (offset > f->data.size() && !hole))
        return -1;
    ++g_writes[vol];
    if (f->data.size() < offset + len)
        f->data.resize(static_cast<std::size_t>(offset + len), '\0');
    std::memcpy(&f->data[static_cast<std::size_t>(offset)], buf, static_cast<std::size_t>(len));
    return static_cast<i64>(len);
}
} // namespace

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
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
bool LinuxFdAcquire(Process*, u32 fd, u8, LinuxFdAcquired* out)
{
    if (fd >= 16 || g_fds[fd].state == 0)
        return false;
    *out = LinuxFdAcquired{};
    out->snapshot = g_fds[fd];
    ++g_live_refs;
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired* acquired)
{
    *acquired = LinuxFdAcquired{};
    --g_live_refs;
}
bool LinuxFdRefreshAcquired(Process*, u32 fd, const LinuxFdAcquired*, const LinuxFdIoGuard*, Process::LinuxFd* out)
{
    *out = g_fds[fd];
    return true;
}
bool LinuxFdIoGuardEnter(const LinuxFdAcquired* acquired, LinuxFdIoGuard* guard)
{
    *guard = LinuxFdIoGuard{};
    guard->ofd = acquired->snapshot.ofd;
    ++g_live_refs;
    return true;
}
void LinuxFdIoGuardExit(LinuxFdIoGuard* guard)
{
    *guard = LinuxFdIoGuard{};
    --g_live_refs;
}
bool LinuxFdIoGuardGetOffset(const LinuxFdIoGuard* guard, u64* out)
{
    *out = g_offset[guard->ofd];
    return true;
}
bool LinuxFdIoGuardSetOffset(LinuxFdIoGuard* guard, u64 offset)
{
    g_offset[guard->ofd] = offset;
    return true;
}
bool LinuxFdIoGuardGetStatusFlags(const LinuxFdIoGuard* guard, u32* out)
{
    *out = g_status[guard->ofd];
    return true;
}
bool LinuxFdCommitRegularMetadataAcquired(Process*, u32 fd, const LinuxFdAcquired*, const LinuxFdIoGuard*,
                                          const LinuxFdRegularMetadataCommit* commit)
{
    if (commit->update_size)
        g_fds[fd].size = commit->size;
    if (commit->update_first_cluster)
        g_fds[fd].first_cluster = commit->first_cluster;
    return true;
}
} // namespace duetos::core

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::sched
{
bool SchedCurrentTaskKillPending()
{
    return g_kill_after_writes != 0 && g_writes[0] + g_writes[1] >= g_kill_after_writes;
}
void SchedYield() {}
} // namespace duetos::sched

namespace duetos::security
{
void CanaryTrip(const char*, const char*) {}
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
bool VfsMountVisibleFromRoot(const RamfsNode*, const char*)
{
    return g_disk0_visible;
}
bool VfsQuotaLockForWrite(VfsBackend, u32 handle, VfsQuotaWriteState* out_state)
{
    g_quota_volume = handle;
    out_state->lock_held = true;
    return true;
}
i64 VfsQuotaReserveLocked(const core::Process*, u64, u64, VfsQuotaWriteState*)
{
    return 0;
}
i64 VfsQuotaFinishWrite(VfsQuotaWriteState* state, bool, u64, u64)
{
    state->lock_held = false;
    return 0;
}
} // namespace duetos::fs

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 index)
{
    return index < 2 ? &g_volumes[index] : nullptr;
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return false;
}
bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out)
{
    const auto it = g_disk[IndexOf(v)].find(path);
    if (it == g_disk[IndexOf(v)].end())
        return false;
    Describe(it->second, out);
    return true;
}
bool Fat32EntryAtSlot(const Volume* v, u64 slot_pos, u64, DirEntry* out)
{
    const FakeFile* f = BySlot(IndexOf(v), slot_pos);
    if (f == nullptr)
        return false;
    Describe(*f, out);
    return true;
}
i64 Fat32ReadAt(const Volume* v, const DirEntry* e, u64 offset, void* out, u64 max)
{
    ++g_reads[IndexOf(v)];
    const FakeFile* f = BySlot(IndexOf(v), e->slot_pos);
    if (f == nullptr || offset >= f->data.size())
        return f == nullptr ? -1 : 0;
    const std::string part = f->data.substr(static_cast<std::size_t>(offset), static_cast<std::size_t>(max));
    std::memcpy(out, part.data(), part.size());
    return static_cast<i64>(part.size());
}
i64 Fat32WriteAtPath(const Volume* v, const char* path, u64 offset, const void* buf, u64 len)
{
    const auto it = g_disk[IndexOf(v)].find(path);
    return Put(IndexOf(v), it == g_disk[IndexOf(v)].end() ? nullptr : &it->second, offset, buf, len, false);
}
i64 Fat32WriteAtSlot(const Volume* v, u64 slot_pos, u64, u64 offset, const void* buf, u64 len, Fat32SlotWriteMode mode,
                     u64*, DirEntry* out_after)
{
    FakeFile* f = BySlot(IndexOf(v), slot_pos);
    const i64 put = Put(IndexOf(v), f, offset, buf, len, mode == Fat32SlotWriteMode::ExtendWithHole);
    if (put >= 0 && out_after != nullptr)
        Describe(*f, out_after);
    return put;
}
i64 Fat32CreateAtPath(const Volume* v, const char* path, const void* buf, u64 len)
{
    const u32 vol = IndexOf(v);
    ++g_writes[vol];
    g_disk[vol][path] = FakeFile{900, std::string(static_cast<const char*>(buf), static_cast<std::size_t>(len))};
    return static_cast<i64>(len);
}
} // namespace duetos::fs::fat32

namespace duetos::subsystems::linux::internal
{
bool LinuxWaitInterrupted(core::Process*)
{
    return false;
}
void LinuxFileLocksRekeyFat32(u32, const char*, u64, u64) {}
void LinuxPageCacheNoteWrite(const core::Process::LinuxFd& snap, u64, const void*, u64 len)
{
    g_noted_volume = snap.vfs_volume;
    g_noted_bytes += len;
}
void PublishLinuxFdModify(const core::Process*, const core::Process::LinuxFd&) {}
#include "lcfr_do_copy_file_range.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos::subsystems::linux::internal;
constexpr i64 kExdev = -18;

void Reset()
{
    for (u32 v = 0; v < 2; ++v)
    {
        g_disk[v].clear();
        g_reads[v] = 0;
        g_writes[v] = 0;
    }
    for (u32 i = 0; i < 16; ++i)
    {
        g_fds[i] = LinuxFd{};
        g_status[i] = kRdwr;
        g_offset[i] = 0;
    }
    g_disk0_visible = true;
    g_kill_after_writes = 0;
    g_noted_volume = 99;
    g_noted_bytes = 0;
    g_quota_volume = 99;
}

LinuxFd& Open(u32 fd, u8 backing, u32 volume, const char* path, u32 status)
{
    LinuxFd& f = g_fds[fd];
    f = LinuxFd{};
    f.state = 2;
    f.ofd = static_cast<u16>(fd);
    f.vfs_backing = backing;
    f.vfs_volume = volume;
    std::strncpy(f.path, path, sizeof(f.path) - 1);
    g_status[fd] = status;
    if (backing == core::Process::kLinuxFdBackingFat32)
    {
        const auto it = g_disk[volume].find(path);
        if (it != g_disk[volume].end())
        {
            f.vfs_object = it->second.slot;
            f.vfs_generation = 1;
            f.size = static_cast<u32>(it->second.data.size());
        }
    }
    return f;
}

constexpr u8 kFat = core::Process::kLinuxFdBackingFat32;

void TestAccessModes()
{
    Reset();
    g_disk[0]["IN"] = FakeFile{11, "abc"};
    g_disk[0]["OUT"] = FakeFile{12, "zzz"};
    Open(3, kFat, 0, "IN", kRdonly);
    Open(4, kFat, 0, "OUT", kRdonly);
    EXPECT_EQ(DoCopyFileRange(3, 0, 4, 0, 3, 0), kEBADF); // output is read-only
    g_status[4] = kWronly | kAppend;
    EXPECT_EQ(DoCopyFileRange(3, 0, 4, 0, 3, 0), kEBADF); // O_APPEND output
    g_status[4] = kWronly;
    g_status[3] = kWronly;
    EXPECT_EQ(DoCopyFileRange(3, 0, 4, 0, 3, 0), kEBADF); // input is write-only
    EXPECT_EQ(g_disk[0]["OUT"].data, std::string("zzz"));
    EXPECT_EQ(g_reads[0], 0u);
    g_status[3] = kRdonly;
    EXPECT_EQ(DoCopyFileRange(3, 0, 4, 0, 3, 0), 3);
    EXPECT_EQ(g_disk[0]["OUT"].data, std::string("abc"));
    EXPECT_EQ(g_live_refs, 0u);
}

// An output that was only just created on volume 1 used to be created and
// filled on volume 0, and the call reported success.
void TestOutputOnAnotherVolume()
{
    Reset();
    g_disk[0]["IN"] = FakeFile{11, "abc"};
    Open(3, kFat, 0, "IN", kRdonly);
    Open(4, kFat, 1, "NEW", kWronly).flags = core::Process::kLinuxFdFlagPendingCreate;
    EXPECT_EQ(DoCopyFileRange(3, 0, 4, 0, 3, 0), kExdev);
    EXPECT_EQ(g_disk[0].count("NEW"), static_cast<std::size_t>(0));
    EXPECT_EQ(g_writes[0] + g_writes[1], 0u);
    g_disk[1]["NEW"] = FakeFile{21, ""};
    Open(4, kFat, 1, "NEW", kWronly);
    EXPECT_EQ(DoCopyFileRange(3, 0, 4, 0, 3, 0), kExdev);
    EXPECT_EQ(g_live_refs, 0u);
}

// Both files on volume 1, in a namespace that does not show /disk/0.
void TestSecondVolume()
{
    Reset();
    g_disk0_visible = false;
    g_disk[0]["IN"] = FakeFile{11, "wrong"};
    g_disk[0]["OUT"] = FakeFile{12, "keep"};
    g_disk[1]["IN"] = FakeFile{21, "right"};
    g_disk[1]["OUT"] = FakeFile{22, ""};
    Open(3, kFat, 1, "IN", kRdonly);
    Open(4, kFat, 1, "OUT", kWronly);
    EXPECT_EQ(DoCopyFileRange(3, 0, 4, 0, 100, 0), 5);
    EXPECT_EQ(g_disk[1]["OUT"].data, std::string("right"));
    EXPECT_EQ(g_disk[0]["OUT"].data, std::string("keep"));
    EXPECT_EQ(g_offset[3], 5ull);
    EXPECT_EQ(g_offset[4], 5ull);
    EXPECT_EQ(g_fds[4].size, 5u);
    EXPECT_EQ(g_quota_volume, 1u);
    // Mappings of the output see the new bytes, as after write(2).
    EXPECT_EQ(g_noted_volume, 1u);
    EXPECT_EQ(g_noted_bytes, 5ull);
}

// The descriptor names a file, not a path: a rename does not redirect it.
void TestRenamedOutput()
{
    Reset();
    g_disk[0]["IN"] = FakeFile{11, "abc"};
    g_disk[0]["OUT"] = FakeFile{12, ""};
    Open(3, kFat, 0, "IN", kRdonly);
    Open(4, kFat, 0, "OUT", kWronly);
    g_disk[0]["MOVED"] = g_disk[0]["OUT"];
    g_disk[0]["OUT"] = FakeFile{13, "other"};
    EXPECT_EQ(DoCopyFileRange(3, 0, 4, 0, 3, 0), 3);
    EXPECT_EQ(g_disk[0]["MOVED"].data, std::string("abc"));
    EXPECT_EQ(g_disk[0]["OUT"].data, std::string("other"));
}

void TestOtherBackends()
{
    Reset();
    // A built-in file whose path also exists on FAT32 volume 0.
    g_disk[0]["/etc/motd"] = FakeFile{11, "not this file"};
    g_disk[0]["OUT"] = FakeFile{12, ""};
    Open(3, core::Process::kLinuxFdBackingRamfs, 0, "/etc/motd", kRdonly);
    Open(4, kFat, 0, "OUT", kWronly);
    EXPECT_EQ(DoCopyFileRange(3, 0, 4, 0, 5, 0), kExdev);
    EXPECT_EQ(g_reads[0], 0u);
    EXPECT_EQ(g_disk[0]["OUT"].data, std::string());
    // /tmp to /tmp: the caller copies by hand.
    Open(3, core::Process::kLinuxFdBackingRamVol, 0, "/tmp/a", kRdonly).vfs_object = 5;
    Open(4, core::Process::kLinuxFdBackingRamVol, 0, "/tmp/b", kWronly).vfs_object = 6;
    EXPECT_EQ(DoCopyFileRange(3, 0, 4, 0, 5, 0), kExdev);
    EXPECT_EQ(g_live_refs, 0u);
}

void TestKillEndsTheCopy()
{
    Reset();
    g_disk[0]["IN"] = FakeFile{11, std::string(10 * 4096, 'x')};
    g_disk[0]["OUT"] = FakeFile{12, ""};
    Open(3, kFat, 0, "IN", kRdonly);
    Open(4, kFat, 0, "OUT", kWronly);
    g_kill_after_writes = 3;
    EXPECT_EQ(DoCopyFileRange(3, 0, 4, 0, 10 * 4096, 0), 3 * 4096);
    EXPECT_EQ(g_offset[3], 3ull * 4096);
    EXPECT_EQ(g_offset[4], 3ull * 4096);
}

// Overlapping ranges of one file, destination behind the source start: copied
// tail first, past the old end.
void TestOverlapGrowsTheFile()
{
    Reset();
    std::string text;
    for (u32 i = 0; i < 3 * 4096; ++i)
        text += static_cast<char>('a' + (i / 7) % 26);
    g_disk[0]["F"] = FakeFile{11, text};
    Open(3, kFat, 0, "F", kRdonly);
    Open(4, kFat, 0, "F", kWronly);
    i64 to = 100;
    EXPECT_EQ(DoCopyFileRange(3, 0, 4, reinterpret_cast<u64>(&to), 3 * 4096, 0), 3 * 4096);
    EXPECT_TRUE(g_disk[0]["F"].data == text.substr(0, 100) + text);
    EXPECT_EQ(to, 100 + 3 * 4096);
}
} // namespace

int main()
{
    TestAccessModes();
    TestOutputOnAnotherVolume();
    TestSecondVolume();
    TestRenamedOutput();
    TestOtherBackends();
    TestKillEndsTheCopy();
    TestOverlapGrowsTheFile();
    return duetos_host_test::finish_main("linux_copy_file_range");
}
