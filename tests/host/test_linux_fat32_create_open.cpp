// d-linux-files: open(O_CREAT) makes a FAT32 file exist at once, as on Linux.
// It only marked the descriptor "create on first write": an empty file never
// appeared, two O_EXCL opens both succeeded (so lock files did not lock), and
// a missing parent directory was reported by write(2) instead of open(2).
//
// Real code: the FAT32 driver over a RAM disk, the Linux open path
// OpenOnFat32Volume / OpenOnFat32VolumeOnce of syscall_file.cpp, and the
// descriptor table and description pool of process.cpp.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/file_times.h"
#include "fs/fs_watch.h"
#include "fs/locks.h"
#include "fs/page_cache_identity.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "proc/linux_ofd_pool.h"
#include "proc/process.h"
#include "security/canary.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "subsystems/linux/fs_modify_notify.h"
#include "subsystems/linux/linux_fd_claim.h"
#include "subsystems/linux/linux_file_id.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace
{
using namespace duetos;
constexpr u32 kSectorBytes = 512;
constexpr u64 kSectors = 70000; // just over the FAT32 minimum of 65525 clusters
std::vector<u8> g_disk;
bool g_write_fails = false;

core::Process g_proc{};
core::Process::LinuxFd g_bound{}; // payload of the last descriptor bound
u32 g_binds = 0;
bool g_can_write = true;
u32 g_create_events = 0;
std::string g_create_path;
u32 g_create_volume = 99;
u32 g_time_creates = 0;
void (*g_between_lookup_and_create)() = nullptr;
void (*g_during_next_write)() = nullptr; // another task, while the driver writes
} // namespace

namespace duetos::drivers::storage
{
u32 BlockDeviceCount()
{
    return 1;
}
u32 BlockDeviceSectorSize(u32)
{
    return kSectorBytes;
}
u64 BlockDeviceSectorCount(u32)
{
    return kSectors;
}
u32 BlockDeviceGeneration(u32)
{
    return 1;
}
bool BlockDeviceIsAlive(u32)
{
    return true;
}
bool BlockDeviceIsRamBacked(u32)
{
    return false;
}
bool BlockDeviceIsWritable(u32)
{
    return true;
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}
i32 BlockDeviceRead(u32, u64 lba, u32 count, void* buf)
{
    if (lba > kSectors || count > kSectors - lba)
        return -1;
    std::memcpy(buf, &g_disk[static_cast<std::size_t>(lba) * kSectorBytes], std::size_t{count} * kSectorBytes);
    return 0;
}
i32 BlockDeviceWrite(u32, u64 lba, u32 count, const void* buf)
{
    if (g_during_next_write != nullptr)
    {
        void (*const hook)() = g_during_next_write;
        g_during_next_write = nullptr;
        hook();
    }
    if (g_write_fails || lba > kSectors || count > kSectors - lba)
        return -1;
    std::memcpy(&g_disk[static_cast<std::size_t>(lba) * kSectorBytes], buf, std::size_t{count} * kSectorBytes);
    return 0;
}
i32 BlockDeviceFlush(u32)
{
    return 0;
}
bool BlockDeviceSupportsDiscard(u32)
{
    return false;
}
i32 BlockDeviceDiscard(u32, u64, u32)
{
    return 0;
}
} // namespace duetos::drivers::storage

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
void PageCacheNoteFileTruncate(const PageCacheFileIdentity&, u64) {}
} // namespace duetos::mm

namespace duetos::core
{
Process* CurrentProcess()
{
    return nullptr;
}
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWithString(LogLevel, LogArea, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
bool ProcessHasCap(const Process*, Cap cap)
{
    return cap != kCapFsWrite || g_can_write;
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
// Runs after the lookup and before the create: the window another task has.
bool CanaryCheck(const char*, const char*)
{
    if (g_between_lookup_and_create != nullptr)
    {
        void (*const hook)() = g_between_lookup_and_create;
        g_between_lookup_and_create = nullptr;
        hook();
    }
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

namespace duetos::fs::file_times
{
u64 FatDateTimeToFiletime(u16, u16)
{
    return 0;
}
} // namespace duetos::fs::file_times

namespace duetos::fs
{
bool VfsHasGlobalRootOverride()
{
    return false;
}
bool VfsMapPathForProcess(const core::Process*, const char*, u64, VfsBackendTarget*)
{
    return false;
}
void FsWatchPublishOnVolume(FsWatchVolume volume, const char* path, u32 mask)
{
    if ((mask & FsWatchMask::kCreate) == 0)
        return;
    ++g_create_events;
    g_create_path = path;
    g_create_volume = volume.handle;
    // The watcher can open the file it is told about.
    fat32::DirEntry e{};
    EXPECT_TRUE(fat32::Fat32LookupPath(fat32::Fat32Volume(volume.handle), path, &e));
}

// Backends the real code names and this test never opens.
bool RamVolNodeAcquireById(u64)
{
    return false;
}
void RamVolNodeRelease(u64) {}
namespace locks
{
void ReleaseFlockOwner(u64) {}
} // namespace locks
bool RamVolStatNode(u64, u64*, bool*, bool*, u32*)
{
    return false;
}
namespace duetfs
{
u64 DuetFsNodeGeneration(u32, u32)
{
    return 0;
}
u32 DuetFsNodeModeOr(u32, u32, u32 fallback, u32)
{
    return fallback;
}
} // namespace duetfs
} // namespace duetos::fs

namespace duetos::ipc
{
u32 KObjectRefcount(const KObject*)
{
    return 1;
}
void KObjectRelease(KObject*) {}
core::Result<Handle> HandleTableInsert(HandleTable&, KObject*, u64)
{
    return core::Err{core::ErrorCode::OutOfMemory};
}
core::Result<KObject*> HandleTableDetach(HandleTable&, Handle, KObjectType, u64)
{
    return core::Err{core::ErrorCode::NotFound};
}
} // namespace duetos::ipc

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
void SpinLockAssertHeld(const SpinLock&) {}
} // namespace duetos::sync

namespace duetos::subsystems::linux
{
namespace internal
{
void EpollForgetDescription(u64) {}
} // namespace internal
bool LinuxDevPtsIsFd(const core::Process::LinuxFd&)
{
    return false;
}
drivers::tty::DevPtsHandle LinuxDevPtsDecodeHandle(const core::Process::LinuxFd&)
{
    return {};
}
i64 LinuxDevPtsFstatRaw(u8, drivers::tty::DevPtsHandle, u8*)
{
    return -1;
}
i64 LinuxCgroupFstatToBuf(const core::Process::LinuxFd&, u8*)
{
    return -1;
}
namespace internal
{
u64 MemfdSize(u32)
{
    return 0;
}
} // namespace internal
} // namespace duetos::subsystems::linux

// The descriptor table and the description pool, as in process.cpp. KFile
// descriptors never occur here.
namespace duetos::core
{
void LinuxFdAcquiredRelease(LinuxFdAcquired*) {}
namespace
{
constexpr u32 kLinuxFdHardCap = 16;
constexpr u32 kOfdPoolCap = 20;
using linux_ofd::OpenFileDescription;
OpenFileDescription g_ofd_pool[kOfdPoolCap] = {};
sync::SpinLock g_ofd_lock{};
u64 g_ofd_next_lock_gen = 1;
u64 LinuxFdRightsForKFile(const ipc::KObject*)
{
    return 0;
}
bool LinuxFdKFileAllowedInProcess(const ipc::KObject*, const Process*)
{
    return true;
}
bool LinuxFdRetainPreparedIdentity(const LinuxFdPrepared*, LinuxFdAcquired*)
{
    return false;
}
#include "lfco_effective_max.inc"
#include "lfco_ofd_alloc.inc"
#include "lfco_next_generation.inc"
#include "lfco_clear_snapshot.inc"
constexpr u32 kLinuxFdFirstOpen = 3;
#include "lfco_slot_free.inc"
#include "lfco_slot_unpromised.inc"
#include "lfco_find_lowest.inc"
#include "lfco_release_ofd.inc"
#include "lfco_receipt_valid.inc"
#include "lfco_consume_prepared.inc"
#include "lfco_unreserve.inc"
#include "lfco_publish.inc"
} // namespace
#include "lfco_prepare.inc"
#include "lfco_prepared_release.inc"
#include "lfco_reserve.inc"
#include "lfco_reserved_set_file.inc"
#include "lfco_bind_lowest.inc"
} // namespace duetos::core

namespace duetos::subsystems::linux::internal
{
namespace
{
constexpr u64 kO_ACCMODE = 0x3;
constexpr u64 kO_WRONLY = 0x1;
constexpr u64 kO_RDWR = 0x2;
constexpr u64 kO_CREAT = 0x40;
constexpr u64 kO_EXCL = 0x80;
constexpr u64 kO_TRUNC = 0x200;
constexpr u64 kO_DIRECTORY = 0x10000;
constexpr u64 kO_CLOEXEC = 0x80000;
#include "lfco_status_flags.inc"

u64 LinuxNowFiletime()
{
    return 1;
}
void LinuxFileTimesNoteCreate(const core::Process*, const char*, u64)
{
    ++g_time_creates;
}
void LinuxFileTimesNoteWrite(const core::Process*, const char*, u64) {}
void CopyCStringBounded(char* dst, u64 cap, const char* src)
{
    std::strncpy(dst, src, static_cast<std::size_t>(cap) - 1);
    dst[cap - 1] = '\0';
}
i64 OpenDirSnapshotFd(core::Process*, const fs::VfsNode*, const char*, u64)
{
    return 77;
}
void PutStatU64(u8* out_144, u64 off, u64 v)
{
    std::memcpy(out_144 + off, &v, sizeof(v));
}
void PutStatU32(u8* out_144, u64 off, u32 v)
{
    std::memcpy(out_144 + off, &v, sizeof(v));
}
void LinuxStatPutTimes(u8*, const fs::file_times::FileTimes&) {}
#include "lfco_fill_stat_raw.inc"
#include "lfco_fill_stat_entry.inc"
#include "lfco_stat_path.inc"
constexpr u8 kDevTty = 5;
u64 DevRdev(u8)
{
    return 0;
}
bool LinuxDirFdStat(core::Process*, const char*, u8*)
{
    return false;
}
#include "lfco_fstat.inc"
#include "lfco_open_once.inc"
#include "lfco_open.inc"
} // namespace
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos::subsystems::linux::internal;
using fs::fat32::DirEntry;
using fs::fat32::Volume;

constexpr u32 kSmallClusters = 128;
u32 g_vol = 99;
const Volume* V()
{
    return fs::fat32::Fat32Volume(g_vol);
}

void CloseFd(u32 fd)
{
    core::Process::LinuxFd& slot = g_proc.linux_fds[fd];
    const u16 ofd = slot.ofd;
    const u32 generation = slot.generation;
    slot = {};
    slot.kf_handle = ipc::kHandleInvalid;
    slot.generation = generation;
    core::LinuxFdReleaseOfd(ofd);
}

// Open, keep what the descriptor names in g_bound, and close it again.
i64 Open(const char* leaf, u64 flags)
{
    g_bound = {};
    const i64 fd = OpenOnFat32Volume(&g_proc, static_cast<u8>(g_vol), 0u, leaf, leaf, flags);
    if (fd >= 3)
    {
        ++g_binds;
        g_bound = g_proc.linux_fds[fd];
        CloseFd(static_cast<u32>(fd));
    }
    return fd;
}

void ExpectBoundTo(const char* path)
{
    DirEntry e{};
    EXPECT_TRUE(fs::fat32::Fat32LookupPath(V(), path, &e));
    EXPECT_EQ(e.size_bytes, 0u);
    EXPECT_TRUE(e.slot_pos != 0);
    EXPECT_EQ(g_bound.vfs_object, e.slot_pos);
    EXPECT_EQ(g_bound.vfs_generation, e.slot_gen);
    // No canary, and marked as having no old content exactly while it is empty.
    EXPECT_EQ(g_bound.flags, e.size_bytes == 0 ? core::Process::kLinuxFdFlagFreshFile : 0);
}

void TestCreateExistsAtOnce()
{
    g_create_events = 0;
    g_time_creates = 0;
    EXPECT_TRUE(Open("NEW.TXT", kO_CREAT | kO_EXCL | kO_WRONLY) >= 3);
    ExpectBoundTo("NEW.TXT");
    EXPECT_EQ(g_create_events, 1u);
    EXPECT_EQ(g_create_volume, g_vol);
    EXPECT_TRUE(g_create_path == "/NEW.TXT");
    EXPECT_EQ(g_time_creates, 1u);

    // The second O_EXCL loses; a plain O_CREAT opens the same file.
    EXPECT_EQ(Open("NEW.TXT", kO_CREAT | kO_EXCL | kO_WRONLY), -17);
    EXPECT_TRUE(Open("NEW.TXT", kO_CREAT | kO_RDWR) >= 3);
    ExpectBoundTo("NEW.TXT");
    EXPECT_EQ(g_create_events, 1u);

    // The descriptor's identity takes the first write.
    EXPECT_EQ(fs::fat32::Fat32AppendAtSlot(V(), g_bound.vfs_object, g_bound.vfs_generation, "abc", 3), 3);

    // Long names and subdirectories.
    EXPECT_TRUE(fs::fat32::Fat32MkdirAtPath(V(), "SUB"));
    EXPECT_TRUE(Open("SUB/a long name.lock", kO_CREAT | kO_EXCL | kO_WRONLY) >= 3);
    ExpectBoundTo("SUB/a long name.lock");
    EXPECT_TRUE(g_create_path == "/SUB/a long name.lock");
}

void TestErrorsAtOpen()
{
    const u32 binds = g_binds;
    EXPECT_EQ(Open("nodir/x", kO_CREAT | kO_WRONLY), -2);
    EXPECT_EQ(Open("absent.txt", kO_WRONLY), -2);
    EXPECT_EQ(Open("bad*name", kO_CREAT | kO_WRONLY), -22);
    // Refused before anything is created.
    EXPECT_EQ(Open("NODIR.TXT", kO_CREAT | kO_DIRECTORY), -20);
    g_can_write = false;
    EXPECT_EQ(Open("NOCAP.TXT", kO_CREAT | kO_WRONLY), -13);
    g_can_write = true;
    g_write_fails = true;
    EXPECT_EQ(Open("IOERR.TXT", kO_CREAT | kO_WRONLY), -5);
    g_write_fails = false;
    EXPECT_EQ(g_binds, binds);
    DirEntry e{};
    EXPECT_FALSE(fs::fat32::Fat32LookupPath(V(), "NODIR.TXT", &e));
    EXPECT_FALSE(fs::fat32::Fat32LookupPath(V(), "NOCAP.TXT", &e));
}

void CreateRaceFile()
{
    EXPECT_EQ(fs::fat32::Fat32CreateAtPath(V(), "RACE.TXT", "xyz", 3), 3);
}

void TestAnotherTaskCreatesFirst()
{
    g_between_lookup_and_create = CreateRaceFile;
    EXPECT_EQ(Open("RACE.TXT", kO_CREAT | kO_EXCL | kO_WRONLY), -17);

    EXPECT_TRUE(fs::fat32::Fat32DeleteAtPath(V(), "RACE.TXT"));
    g_between_lookup_and_create = CreateRaceFile;
    EXPECT_TRUE(Open("RACE.TXT", kO_CREAT | kO_WRONLY) >= 3);
    EXPECT_EQ(g_bound.size, 3u); // the other task's file, untouched
    EXPECT_TRUE(g_bound.vfs_object != 0);
}

u64 InodeOf(const char* path)
{
    u8 st[144] = {};
    EXPECT_EQ(StatFat32Path(static_cast<u8>(g_vol), 0u, path, st), 0);
    u64 ino = 0;
    std::memcpy(&ino, st + 8, sizeof(ino));
    return ino;
}

// st_ino was the first cluster: 0 for every empty file, and another number
// once the file had data.
void TestInodeNumbers()
{
    EXPECT_EQ(fs::fat32::Fat32CreateAtPath(V(), "INO1.TXT", "", 0), 0);
    EXPECT_EQ(fs::fat32::Fat32CreateAtPath(V(), "INO2.TXT", "", 0), 0);
    EXPECT_TRUE(fs::fat32::Fat32MkdirAtPath(V(), "INODIR"));
    const u64 one = InodeOf("INO1.TXT");
    const u64 two = InodeOf("INO2.TXT");
    const u64 dir = InodeOf("INODIR");
    const u64 root = InodeOf("");
    EXPECT_TRUE(one != 0 && two != 0);
    EXPECT_TRUE(one != two && one != dir && one != root && two != dir && two != root && dir != root);
    EXPECT_EQ(fs::fat32::Fat32AppendAtPath(V(), "INO1.TXT", "abc", 3), 3);
    EXPECT_EQ(InodeOf("INO1.TXT"), one);
}

struct FileNumber
{
    u64 dev;
    u64 ino;
    bool operator==(const FileNumber&) const = default;
};

FileNumber NumberIn(const u8* st)
{
    FileNumber n{};
    std::memcpy(&n.dev, st, sizeof(n.dev));
    std::memcpy(&n.ino, st + 8, sizeof(n.ino));
    EXPECT_TRUE(n.ino != 0);
    return n;
}

FileNumber NumberOf(const char* path)
{
    u8 st[144] = {};
    EXPECT_EQ(StatFat32Path(static_cast<u8>(g_vol), 0u, path, st), 0);
    return NumberIn(st);
}

FileNumber NumberOf(const core::Process::LinuxFd& fd)
{
    u8 st[144] = {};
    EXPECT_TRUE(FillStatFromSnapshotUntimed(&g_proc, fd, st));
    return NumberIn(st);
}

// The open descriptions the FAT32 driver asks about: what keeps a renamed or
// unlinked file reachable.
std::vector<core::Process::LinuxFd> g_held;
bool HeldByTest(u64 slot_pos, u64 slot_gen)
{
    for (const core::Process::LinuxFd& fd : g_held)
    {
        if (fd.vfs_object == slot_pos && fd.vfs_generation == slot_gen)
            return true;
    }
    return false;
}

core::Process::LinuxFd OpenHeld(const char* leaf, u64 flags)
{
    EXPECT_TRUE(Open(leaf, flags) >= 3);
    g_held.push_back(g_bound);
    return g_bound;
}

bool SameFile(const core::Process::LinuxFd& a, const core::Process::LinuxFd& b)
{
    return fs::fat32::Fat32SameFileAtSlots(V(), a.vfs_object, a.vfs_generation, b.vfs_object, b.vfs_generation);
}

// A freed directory slot is handed out again at once, so the slot alone names
// two files: `tail -F` and Python's WatchedFileHandler compare fstat(fd) with
// stat(path) after a rotation and would keep using the old file.
void TestInodeFollowsTheOpenFile()
{
    constexpr u64 kNew = kO_CREAT | kO_EXCL | kO_RDWR;
    EXPECT_TRUE(fs::fat32::Fat32RegisterIdentityProbe(&HeldByTest));

    // Rotation: rename, then a new file under the old name.
    const core::Process::LinuxFd log = OpenHeld("A.LOG", kNew);
    EXPECT_TRUE(NumberOf(log) == NumberOf("A.LOG"));
    EXPECT_TRUE(fs::fat32::Fat32RenameAtPath(V(), "A.LOG", "A.OLD"));
    EXPECT_TRUE(NumberOf(log) == NumberOf("A.OLD"));
    const core::Process::LinuxFd next = OpenHeld("A.LOG", kNew);
    EXPECT_FALSE(NumberOf(log) == NumberOf("A.LOG"));
    EXPECT_TRUE(NumberOf(next) == NumberOf("A.LOG"));

    // A second rename, and a descriptor opened between the two.
    const core::Process::LinuxFd old = OpenHeld("A.OLD", kO_RDWR);
    EXPECT_TRUE(fs::fat32::Fat32RenameAtPath(V(), "A.OLD", "A.OLDER"));
    EXPECT_TRUE(NumberOf(log) == NumberOf("A.OLDER"));
    EXPECT_TRUE(NumberOf(old) == NumberOf("A.OLDER"));
    // Two identities, one file: what copy_file_range must see as an overlap.
    EXPECT_FALSE(log.vfs_object == old.vfs_object && log.vfs_generation == old.vfs_generation);
    EXPECT_TRUE(SameFile(log, old));
    EXPECT_TRUE(SameFile(old, log));
    EXPECT_TRUE(SameFile(log, log));
    EXPECT_FALSE(SameFile(log, next));
    EXPECT_FALSE(SameFile(old, next));

    // Unlinked: both keep the number it had; nobody else gets it.
    const FileNumber before = NumberOf("A.OLDER");
    EXPECT_TRUE(fs::fat32::Fat32DeleteAtPath(V(), "A.OLDER"));
    EXPECT_TRUE(NumberOf(log) == before);
    EXPECT_TRUE(NumberOf(old) == before);
    EXPECT_TRUE(SameFile(log, old));
    EXPECT_EQ(fs::fat32::Fat32CreateAtPath(V(), "A.OLDER", "", 0), 0);
    EXPECT_FALSE(NumberOf(log) == NumberOf("A.OLDER"));
    const core::Process::LinuxFd reborn = OpenHeld("A.OLDER", kO_RDWR);
    EXPECT_FALSE(SameFile(log, reborn));
    EXPECT_FALSE(SameFile(old, reborn));

    // Unlink, then a new file under the same name.
    const core::Process::LinuxFd gone = OpenHeld("B.LOG", kNew);
    EXPECT_TRUE(fs::fat32::Fat32DeleteAtPath(V(), "B.LOG"));
    EXPECT_EQ(fs::fat32::Fat32CreateAtPath(V(), "B.LOG", "", 0), 0);
    EXPECT_FALSE(NumberOf(gone) == NumberOf("B.LOG"));

    // Replaced by a rename over it (how editors save).
    const core::Process::LinuxFd replaced = OpenHeld("C.TXT", kNew);
    const core::Process::LinuxFd saved = OpenHeld("C.TMP", kNew);
    EXPECT_TRUE(fs::fat32::Fat32RenameAtPathOverwrite(V(), "C.TMP", "C.TXT"));
    EXPECT_FALSE(NumberOf(replaced) == NumberOf("C.TXT"));
    EXPECT_TRUE(NumberOf(saved) == NumberOf("C.TXT"));

    g_held.clear();
    fs::fat32::Fat32ReapUnreferenced(V());
    EXPECT_FALSE(SameFile(log, old)); // gone: names no file
}

// Another task of the same program (same table) or of another one opens a file.
i32 SiblingOpens()
{
    core::Process::LinuxFd payload{};
    payload.state = 2;
    payload.vfs_backing = core::Process::kLinuxFdBackingRamfs;
    core::LinuxFdPrepared prepared{};
    if (!core::LinuxFdPrepare(&prepared, payload, nullptr, 0))
        return -1;
    const i32 fd = core::LinuxFdBindLowest(&g_proc, 3, &prepared, false);
    if (fd < 0)
        core::LinuxFdPreparedRelease(&prepared);
    return fd;
}
void SiblingTakesTheLastSlot()
{
    (void)SiblingOpens();
}

bool g_pool_taken[core::kOfdPoolCap] = {};
void TakeThePool()
{
    for (u32 i = 0; i < core::kOfdPoolCap; ++i)
    {
        if (core::g_ofd_pool[i].refcount == 0)
        {
            core::g_ofd_pool[i].refcount = 1;
            g_pool_taken[i] = true;
        }
    }
}
void GiveBackThePool()
{
    for (u32 i = 0; i < core::kOfdPoolCap; ++i)
    {
        if (g_pool_taken[i])
            core::g_ofd_pool[i].refcount = 0;
        g_pool_taken[i] = false;
    }
}
u32 DescriptionsInUse()
{
    u32 n = 0;
    for (const core::linux_ofd::OpenFileDescription& d : core::g_ofd_pool)
        n += d.refcount != 0 ? 1 : 0;
    return n;
}

// An open that fails changes nothing: a program out of descriptors must not
// leave a lock file behind that no one holds, nor empty the file it could not
// open. Linux takes the descriptor before it looks at the path.
void TestNoDescriptorLeavesTheDisk()
{
    constexpr i64 kNoFile = -24;    // EMFILE
    constexpr i64 kTableFull = -23; // ENFILE
    constexpr u64 kLock = kO_CREAT | kO_EXCL | kO_WRONLY;
    EXPECT_EQ(DescriptionsInUse(), 0u);
    EXPECT_EQ(fs::fat32::Fat32CreateAtPath(V(), "KEEP.TXT", "keep", 4), 4);
    g_create_events = 0;
    DirEntry e{};

    // The table is full.
    i32 last = -1;
    for (i32 fd = SiblingOpens(); fd >= 0; fd = SiblingOpens())
        last = fd;
    EXPECT_EQ(last, 15);
    EXPECT_EQ(Open("X.LCK", kLock), kNoFile);
    EXPECT_FALSE(fs::fat32::Fat32LookupPath(V(), "X.LCK", &e));
    EXPECT_EQ(g_create_events, 0u);
    EXPECT_EQ(Open("KEEP.TXT", kO_WRONLY | kO_TRUNC), kNoFile);
    EXPECT_TRUE(fs::fat32::Fat32LookupPath(V(), "KEEP.TXT", &e) && e.size_bytes == 4);
    CloseFd(15);
    EXPECT_TRUE(Open("X.LCK", kLock) >= 3); // the retry gets the lock

    // One slot is left, and another thread wants it while the file is made.
    g_during_next_write = SiblingTakesTheLastSlot;
    EXPECT_TRUE(Open("Y.LCK", kLock) >= 3);
    EXPECT_TRUE(g_during_next_write == nullptr);
    if (g_proc.linux_fds[15].state != 0)
        CloseFd(15);
    // RLIMIT_NOFILE is lowered meanwhile: the descriptor was given already.
    g_during_next_write = [] { g_proc.linux_rlimit_nofile_cur = 8; };
    EXPECT_EQ(Open("W.LCK", kLock), 15);
    g_proc.linux_rlimit_nofile_cur = 16;
    // Nothing stays promised: the slot is there for anyone.
    EXPECT_EQ(g_proc.linux_fd_reserved, 0u);
    EXPECT_EQ(SiblingOpens(), 15);
    for (u32 fd = 3; fd < 16; ++fd)
        CloseFd(fd);

    // The kernel-wide pool is full.
    TakeThePool();
    EXPECT_EQ(Open("Z.LCK", kLock), kTableFull);
    EXPECT_FALSE(fs::fat32::Fat32LookupPath(V(), "Z.LCK", &e));
    EXPECT_EQ(Open("KEEP.TXT", kO_WRONLY | kO_TRUNC), kTableFull);
    EXPECT_TRUE(fs::fat32::Fat32LookupPath(V(), "KEEP.TXT", &e) && e.size_bytes == 4);
    GiveBackThePool();
    g_during_next_write = TakeThePool;
    EXPECT_TRUE(Open("Z.LCK", kLock) >= 3);
    EXPECT_TRUE(g_during_next_write == nullptr);
    GiveBackThePool();

    // A failed create gives both back.
    EXPECT_EQ(Open("nodir/x", kLock), -2);
    EXPECT_EQ(DescriptionsInUse(), 0u);
    EXPECT_EQ(g_proc.linux_fd_reserved, 0u);
}

// A write past the end that fails, because the gap fits on the disk and the
// data does not, leaves the file as it was. So does growing it by too much.
void TestFailedGrowthLeavesTheFile()
{
    using fs::fat32::Fat32SlotWriteMode;
    constexpr u64 kFree = u64{kSmallClusters} * kSectorBytes; // one sector per cluster
    EXPECT_TRUE(fs::fat32::Fat32DeleteAtPath(V(), "SMALL.BIN"));
    EXPECT_EQ(fs::fat32::Fat32CreateAtPath(V(), "HOLE.BIN", "abcde", 5), 5);
    DirEntry f{};
    EXPECT_TRUE(fs::fat32::Fat32LookupPath(V(), "HOLE.BIN", &f));
    const auto size_now = [&]
    {
        DirEntry live{};
        EXPECT_TRUE(fs::fat32::Fat32EntryAtSlot(V(), f.slot_pos, f.slot_gen, &live));
        return live.size_bytes;
    };
    const std::vector<u8> data(kSectorBytes, 0x5A);
    EXPECT_EQ(fs::fat32::Fat32WriteAtSlot(V(), f.slot_pos, f.slot_gen, kFree, data.data(), data.size(),
                                          Fat32SlotWriteMode::ExtendWithHole, nullptr, nullptr),
              -1);
    EXPECT_EQ(size_now(), 5u);
    EXPECT_EQ(fs::fat32::Fat32TruncateAtSlot(V(), f.slot_pos, f.slot_gen, kFree + 1), -1);
    EXPECT_EQ(size_now(), 5u);
    // The clusters of the gap are free again: the largest write that fits does.
    EXPECT_EQ(fs::fat32::Fat32WriteAtSlot(V(), f.slot_pos, f.slot_gen, kFree - kSectorBytes, data.data(), data.size(),
                                          Fat32SlotWriteMode::ExtendWithHole, nullptr, nullptr),
              static_cast<i64>(kSectorBytes));
    EXPECT_EQ(size_now(), static_cast<u32>(kFree));
}

// A directory that cannot grow on a full volume is ENOSPC, not EIO.
void TestFullVolume()
{
    const std::vector<u8> small(kSmallClusters * kSectorBytes, 0x5A);
    EXPECT_EQ(fs::fat32::Fat32CreateAtPath(V(), "SMALL.BIN", small.data(), small.size()),
              static_cast<i64>(small.size()));
    std::vector<u8> chunk(4u * 1024 * 1024, 0x5A);
    for (u32 n = 0;; ++n)
    {
        const std::string name = "BIG" + std::to_string(n);
        if (fs::fat32::Fat32CreateAtPath(V(), name.c_str(), chunk.data(), chunk.size()) >= 0)
            continue;
        if (chunk.size() == kSectorBytes)
            break;
        chunk.resize(chunk.size() / 2);
    }
    i64 rc = 3;
    for (u32 n = 0; rc >= 3 && n < 4096; ++n)
        rc = Open(("E" + std::to_string(n)).c_str(), kO_CREAT | kO_WRONLY);
    EXPECT_EQ(rc, -28);
}
} // namespace

int main()
{
    g_proc.linux_rlimit_nofile_cur = 16;
    for (u32 fd = 0; fd < 16; ++fd)
    {
        g_proc.linux_fds[fd].state = fd < 3 ? 1 : 0;
        g_proc.linux_fds[fd].generation = 1;
        g_proc.linux_fds[fd].kf_handle = ipc::kHandleInvalid;
    }
    g_disk.assign(static_cast<std::size_t>(kSectors) * kSectorBytes, 0);
    EXPECT_TRUE(fs::fat32::Fat32Format(0, kSectors));
    EXPECT_TRUE(fs::fat32::Fat32Probe(0, &g_vol));
    TestCreateExistsAtOnce();
    TestErrorsAtOpen();
    TestAnotherTaskCreatesFirst();
    TestInodeNumbers();
    TestInodeFollowsTheOpenFile();
    TestNoDescriptorLeavesTheDisk();
    TestFullVolume();
    TestFailedGrowthLeavesTheFile();
    return duetos_host_test::finish_main("linux_fat32_create_open");
}
