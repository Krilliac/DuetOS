// d-linux-files: open(O_CREAT) makes a FAT32 file exist at once, as on Linux.
// It only marked the descriptor "create on first write": an empty file never
// appeared, two O_EXCL opens both succeeded (so lock files did not lock), and
// a missing parent directory was reported by write(2) instead of open(2).
//
// Real code: the FAT32 driver over a RAM disk, and the Linux open path
// OpenOnFat32Volume / OpenOnFat32VolumeOnce of syscall_file.cpp.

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
#include "fs/page_cache_identity.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "proc/process.h"
#include "security/canary.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "subsystems/linux/fs_modify_notify.h"
#include "subsystems/linux/linux_file_id.h"
#include "subsystems/linux/syscall_internal.h"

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

// Backends the real fstat switch names and this test never opens.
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

namespace duetos::subsystems::linux
{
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
void BuildFat32DirSnapshotPath(u8, const char*, char* out, u64)
{
    out[0] = '\0';
}
i64 OpenDirSnapshotFd(core::Process*, const char*, const char*, u64)
{
    return 77;
}
i64 BindSimpleRegularFd(core::Process*, const core::Process::LinuxFd& payload, u64)
{
    g_bound = payload;
    return 3 + static_cast<i64>(g_binds++);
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

u32 g_vol = 99;
const Volume* V()
{
    return fs::fat32::Fat32Volume(g_vol);
}

i64 Open(const char* leaf, u64 flags)
{
    g_bound = {};
    return OpenOnFat32Volume(&g_proc, static_cast<u8>(g_vol), leaf, leaf, flags);
}

void ExpectBoundTo(const char* path)
{
    DirEntry e{};
    EXPECT_TRUE(fs::fat32::Fat32LookupPath(V(), path, &e));
    EXPECT_EQ(e.size_bytes, 0u);
    EXPECT_TRUE(e.slot_pos != 0);
    EXPECT_EQ(g_bound.vfs_object, e.slot_pos);
    EXPECT_EQ(g_bound.vfs_generation, e.slot_gen);
    EXPECT_EQ(g_bound.flags, 0);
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
    EXPECT_EQ(StatFat32Path(static_cast<u8>(g_vol), path, st), 0);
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
    EXPECT_EQ(StatFat32Path(static_cast<u8>(g_vol), path, st), 0);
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

// A directory that cannot grow on a full volume is ENOSPC, not EIO.
void TestFullVolume()
{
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
    g_disk.assign(static_cast<std::size_t>(kSectors) * kSectorBytes, 0);
    EXPECT_TRUE(fs::fat32::Fat32Format(0, kSectors));
    EXPECT_TRUE(fs::fat32::Fat32Probe(0, &g_vol));
    TestCreateExistsAtOnce();
    TestErrorsAtOpen();
    TestAnotherTaskCreatesFirst();
    TestInodeNumbers();
    TestInodeFollowsTheOpenFile();
    TestFullVolume();
    return duetos_host_test::finish_main("linux_fat32_create_open");
}
