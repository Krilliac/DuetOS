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
 *
 * W3UBD_RED_HEAD=1 is the RED build against the pre-fix tmpfs.cpp and
 * syscall_fs_mut.cpp: the tests that need the new RamVol APIs are skipped
 * and the old handlers' extra dependency is faked.
 */

#include "host_test_helper.h"

#include "fs/file_route.h"
#include "fs/fs_watch.h"
#include "fs/tmpfs.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "security/canary.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"
#include "util/nospec.h"

#include <atomic>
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

// A backend without permission storage, mounted at /fat: path -> is_dir.
std::map<std::string, bool> g_fat_nodes;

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
} // namespace duetos::fs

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

// Modes as the real LinuxStatCanonicalPath reports them: RamVol and /fat
// files 0644, directories 0755, an unfollowed symlink 0777.
i64 LinuxStatCanonicalPath(core::Process*, const char* canon, bool follow_final, u8* st)
{
    if (std::strncmp(canon, "/tmp/", 5) == 0)
    {
        if (!follow_final && fs::RamVolIsSymlink(canon))
        {
            PutMode(st, 0120777);
            return 0;
        }
        bool is_dir = false;
        if (!fs::RamVolStat(canon, nullptr, &is_dir, nullptr))
            return kENOENT;
        PutMode(st, is_dir ? 040755u : 0100644u);
        return 0;
    }
    auto it = g_fat_nodes.find(canon);
    if (it == g_fat_nodes.end())
        return kENOENT;
    PutMode(st, it->second ? 040755u : 0100644u);
    return 0;
}

// fstat modes for the fd kinds the tests open: a FAT32 file 0644, a pipe
// end 0600 (as syscall_file.cpp LinuxFillStatFromSnapshot).
bool LinuxFillStatFromSnapshot(core::Process*, const core::Process::LinuxFd& snap, u8* st)
{
    if (snap.state == 2 && snap.vfs_backing == core::Process::kLinuxFdBackingFat32)
    {
        PutMode(st, 0100644u);
        return true;
    }
    if (snap.state == 3 || snap.state == 4)
    {
        PutMode(st, 010600u);
        return true;
    }
    return false;
}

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

// /tmp is RamVol; /tmp/kpriv is a kernel-private RamVol path.
bool ResolveRamVolForMutation(const core::Process*, const char* canon, char (&out_abs)[256], bool* out_private_denied)
{
    *out_private_denied = false;
    if (std::strncmp(canon, "/tmp/", 5) != 0)
        return false;
    if (std::strcmp(canon, "/tmp/kpriv") == 0)
    {
        *out_private_denied = true;
        return true;
    }
    std::strncpy(out_abs, canon, sizeof(out_abs) - 1);
    out_abs[sizeof(out_abs) - 1] = '\0';
    return true;
}

#include "w3ubd_require_fs_write.inc"
#include "w3ubd_publish_ramvol.inc"
#include "w3ubd_stat_mode_of.inc"
#include "w3ubd_chmod_unstored_error.inc"
#include "w3ubd_chown_request_error.inc"
#include "w3ubd_utimens_timespec_error.inc"
#include "w3ubd_utimes_timeval_error.inc"
#include "w3ubd_ramvol_chmod_errno.inc"
#include "w3ubd_chmod_canonical_at.inc"
#include "w3ubd_chown_canonical_at.inc"
#include "w3ubd_touch_canonical_at.inc"
} // namespace

#include "w3ubd_do_fchmodat.inc"
#include "w3ubd_do_fchmodat2.inc"
#include "w3ubd_do_chmod.inc"
#include "w3ubd_do_fchmod.inc"
#include "w3ubd_do_fchownat.inc"
#include "w3ubd_do_chown.inc"
#include "w3ubd_do_fchown.inc"
#include "w3ubd_do_lchown.inc"
#include "w3ubd_do_utimensat.inc"
#include "w3ubd_do_futimesat.inc"
#include "w3ubd_do_utimes.inc"
#include "w3ubd_do_utime.inc"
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
    // fd form.
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 2;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingRamVol;
    std::strcpy(g_fd.path, "/tmp/m");
    EXPECT_EQ(DoFchmod(3, 0640), 0);
    EXPECT_TRUE(fs::RamVolMode("/tmp/m", &mode));
    EXPECT_EQ(mode, 0640u);
    g_fd = core::Process::LinuxFd{};
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/l"));
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/m"));
}
#endif

// B45: a backend that stores no permission bits takes only the mode stat
// reports (the file-type bits are ignored); anything else is EPERM.
void TestUnstoredChmodRefusesChanges()
{
    g_fat_nodes["/fat/f"] = false;
    g_fat_nodes["/fat/d"] = true;
    EXPECT_EQ(DoChmod(P("/fat/f"), 0644), 0);
    EXPECT_EQ(DoChmod(P("/fat/f"), 0100644), 0);
    EXPECT_EQ(DoChmod(P("/fat/f"), 0600), kEPERM);
    EXPECT_EQ(DoChmod(P("/fat/f"), 0755), kEPERM);
    EXPECT_EQ(DoFchmodat(kAtFdCwd, P("/fat/f"), 04644, 0), kEPERM);
    EXPECT_EQ(DoFchmodat2(kAtFdCwd, P("/fat/d"), 0755, 0), 0);
    EXPECT_EQ(DoFchmodat2(kAtFdCwd, P("/fat/d"), 0700, 0), kEPERM);
    EXPECT_EQ(DoChmod(P("/fat/none"), 0644), kENOENT);
    // fd form: the fstat mode of the object.
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 2;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingFat32;
    EXPECT_EQ(DoFchmod(3, 0644), 0);
    EXPECT_EQ(DoFchmod(3, 0600), kEPERM);
    g_fd.state = 3; // pipe read end, reported 0600
    EXPECT_EQ(DoFchmod(3, 0600), 0);
    EXPECT_EQ(DoFchmod(3, 0644), kEPERM);
    g_fd = core::Process::LinuxFd{};
    EXPECT_EQ(DoFchmod(3, 0644), kEBADF);
    EXPECT_EQ(DoFchmod(16, 0644), kEBADF);
}

// B45: no owner model: only 0 or "unchanged" (-1) per id; flags validated.
void TestChownOnlyReportedOwner()
{
    g_fat_nodes["/fat/f"] = false;
    EXPECT_EQ(DoChown(P("/fat/f"), 0, 0), 0);
    EXPECT_EQ(DoChown(P("/fat/f"), 0xFFFFFFFFull, 0xFFFFFFFFull), 0);
    EXPECT_EQ(DoChown(P("/fat/f"), ~0ull, 0), 0); // uid_t is 32 bits
    EXPECT_EQ(DoChown(P("/fat/f"), 1000, 0xFFFFFFFFull), kEPERM);
    EXPECT_EQ(DoChown(P("/fat/f"), 0, 1000), kEPERM);
    EXPECT_EQ(DoLchown(P("/fat/f"), 1000, 1000), kEPERM);
    EXPECT_EQ(DoLchown(P("/fat/f"), 0, 0), 0);
    EXPECT_EQ(DoChown(P("/fat/none"), 0, 0), kENOENT);
    EXPECT_EQ(DoFchownat(kAtFdCwd, P("/fat/f"), 0, 0, 0x2), kEINVAL);
    EXPECT_EQ(DoFchownat(kAtFdCwd, P("/fat/f"), 0, 0, kAtSymlinkNofollow), 0);
    EXPECT_EQ(DoFchownat(kAtFdCwd, P("/fat/f"), 5, 0, kAtSymlinkNofollow), kEPERM);
    // chown of a RamVol file never touches its stored mode.
    EXPECT_TRUE(fs::RamVolCreate("/tmp/o"));
    EXPECT_EQ(DoChown(P("/tmp/o"), 0, 0), 0);
    EXPECT_EQ(DoChown(P("/tmp/o"), 1, 1), kEPERM);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/o"));
    g_fd = core::Process::LinuxFd{};
    g_fd.state = 2;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingFat32;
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
    g_fat_nodes["/fat/f"] = false;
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
} // namespace

int main()
{
    fs::RamVolInit(0);
    TestFailedGrowGivesFramesBack();
    TestFailedCreatingWriteLeavesNoFile();
#ifndef W3UBD_RED_HEAD
    TestExclusiveCreate();
    TestExclusiveCreateRace();
    TestRamVolChmodStores();
#endif
    TestUnstoredChmodRefusesChanges();
    TestChownOnlyReportedOwner();
    TestUtimensValidates();
    return duetos_host_test::finish_main("w3u_bd_fs_metadata");
}
