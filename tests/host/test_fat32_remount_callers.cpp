// A FAT32 entry is on the screen or was just looked up, then its volume is
// replaced by another one in the same registry slot, then the entry is used:
// launching a program from Files and `ls` / `find` in the shell. Each has to
// refuse; none may start or show what the other disk holds.
//
// Shipped code: MaybeLaunchFat32Entry (files.cpp), SpawnPeFromFat32
// (spawn.cpp), VfsLsDir and FindFat32Mount (shell_filesystem.cpp). The FAT32
// driver is a fake with one slot whose contents follow g_mount.

#if __has_include("apps/desktop_launch.h")
#include "apps/desktop_launch.h"
#endif
#include "apps/files_path.h"
#include "apps/user_scope.h"
#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "drivers/video/console.h"
#include "drivers/video/notify.h"
#include "fs/duetfs.h"
#include "fs/duetfs_dir_page.h"
#include "fs/fat32.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "host_test_helper.h"
#include "loader/pe_loader.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "proc/launch_timing.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "proc/user_launch.h"
#include "security/auth.h"

#include <cstdlib>
#include <cstring>
#include <string>

using namespace duetos;

namespace
{
u64 g_mount = 5;                     // of the volume in the slot
bool g_replace_after_lookup = false; // the next lookup is the last one that sees mount 5
bool g_read_error = false;
i32 g_exit = 0; // what the shell command reported
std::string g_console;
std::string g_started; // first byte of the image a process was started from
u64 g_started_mount = 0;
u64 g_grants_for_mount = 0;       // the mount Files asked the launch grants for
bool g_switch_after_name = false; // another account signs in once Files has read the name
bool g_started_current = false;   // the started program's grants were current at the spawn
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
SerialLineGuard::SerialLineGuard() {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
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

namespace duetos::drivers::video
{
void NotifyShow(const char*) {}
void NotifyShowKind(const char*, NotifyKind) {}
void ConsoleWrite(const char* text)
{
    g_console += text;
}
void ConsoleWriteln(const char* text)
{
    g_console += text;
    g_console += '\n';
}
} // namespace duetos::drivers::video

namespace duetos::fs
{
const RamfsNode* RamfsSandboxRoot()
{
    static const RamfsNode root{};
    return &root;
}
void RamVolReaddir(const char*, RamVolEnumCb, void*) {}
namespace duetfs
{
Device DeviceForMountHandleForGeneration(u32, u32)
{
    return Device{};
}
} // namespace duetfs
namespace fat32
{
Volume g_volume = {};
char Fill()
{
    return g_mount == 5u ? 'A' : 'B';
}
const Volume* Fat32Volume(u32 index)
{
    return index == 0u ? &g_volume : nullptr;
}
// Both disks: APP.EXE, HUGE.EXE (streamed) and an empty root directory at 2.
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    while (*path == '/')
        ++path;
    const bool app = std::strcmp(path, "APP.EXE") == 0;
    const bool huge = std::strcmp(path, "HUGE.EXE") == 0;
    if (!app && !huge && *path != '\0')
        return false;
    *out = DirEntry{};
    std::strcpy(out->name, path);
    out->attributes = *path == '\0' ? 0x10 : 0x20;
    out->first_cluster = *path == '\0' ? 2u : 9u;
    out->size_bytes = app ? 64u : (huge ? static_cast<u32>(core::kSpawnPeStreamThresholdBytes + 1u) : 0u);
    out->mount_incarnation = g_mount;
    if (g_replace_after_lookup)
    {
        g_replace_after_lookup = false;
        g_mount = 6;
    }
    return true;
}
i64 Fat32ReadAt(const Volume*, const DirEntry* e, u64, void* out, u64 max)
{
    if (e->mount_incarnation != g_mount)
        return -1;
    std::memset(out, Fill(), max);
    return static_cast<i64>(max);
}
i64 Fat32ReadFile(const Volume* v, const DirEntry* e, void* out, u64 max)
{
    return Fat32ReadAt(v, e, 0, out, max);
}
bool Fat32ReadFileStream(const Volume*, const DirEntry*, ReadChunkCb, void*)
{
    return false;
}
Fat32PinnedVolumeGuard::Fat32PinnedVolumeGuard(const Volume* v, u32, u32, u64 expected_incarnation)
    : m_slot(0), m_owns(false), m_valid(v != nullptr && expected_incarnation == g_mount)
{
}
Fat32PinnedVolumeGuard::~Fat32PinnedVolumeGuard() {}
bool Fat32ListDirByClusterChecked(const Volume*, u32, DirEntry*, u32, u32* out_count)
{
    *out_count = 0;
    return !g_read_error;
}
u32 Fat32ListDirByCluster(const Volume* v, u32 cluster, DirEntry* out, u32 cap)
{
    u32 n = 0;
    (void)Fat32ListDirByClusterChecked(v, cluster, out, cap, &n);
    return n;
}
} // namespace fat32
} // namespace duetos::fs
extern "C" u32 duetos::fs::duetfs::duetfs_readdir(const Device*, u32, u32, DirEntry*, usize, usize*)
{
    return 1;
}

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
u64 SpawnElfFile(const char*, const u8* bytes, u64, CapSet, const fs::RamfsNode*, u64, u64, CapSet,
                 SpawnPrepareCallback, void* context)
{
    g_started_current = PathGrantsCurrent(static_cast<UserLaunchContext*>(context)->grants);
    g_started = static_cast<char>(bytes[0]);
    return 11;
}
// What the grants are is test_app_path_grants.cpp's subject; here only which
// mount Files asks them for.
void UserLaunchContextInit(UserLaunchContext* context, UserLaunchImage, const char*, u32, const char*,
                           u64 mount_incarnation)
{
    *context = UserLaunchContext{};
    context->grants.epoch = PathGrantEpochNow();
    g_grants_for_mount = mount_incarnation;
}
bool UserLaunchPrepareChild(Process*, void*)
{
    return true;
}
namespace
{
u64 TestClockNs()
{
    return 0;
}
LaunchTiming StartLaunchTiming()
{
    return LaunchTiming(&TestClockNs);
}
u64 SpawnPeCommon(const char*, const u8* pe_bytes, u64, const PeByteSource*, CapSet, const fs::RamfsNode*, u64, u64,
                  CapSet, u32, const char*, u64 origin_incarnation, SpawnPrepareCallback, void* context, const char*,
                  u64*, LaunchTiming&)
{
    g_started_current = PathGrantsCurrent(static_cast<UserLaunchContext*>(context)->grants);
    g_started = static_cast<char>(pe_bytes[0]);
    g_started_mount = origin_incarnation;
    return 12;
}
} // namespace
#include "frc_spawn_pe_from_fat32.inc"

namespace shell::internal
{
using drivers::video::ConsoleWrite;
using drivers::video::ConsoleWriteChar;
using drivers::video::ConsoleWriteln;
void WriteU64Dec(u64 v)
{
    g_console += std::to_string(v);
}
void ShellSetExit(i32 code)
{
    g_exit = code;
}
bool SubstringPresent(const char* hay, u32, const char* needle)
{
    return std::strstr(hay, needle) != nullptr;
}
constexpr u32 kFindFatMaxDepth = 6;
constexpr u32 kFindPathMax = 256;
bool g_stop = false;
bool ShellStopRequested()
{
    if (g_stop)
        ShellSetExit(130);
    return g_stop;
}
#include "frc_list_fat32_dir.inc"
#include "frc_vfs_ls_dir.inc"
#include "frc_find_fat32_dir.inc"
#include "frc_find_fat32_mount.inc"
} // namespace shell::internal
} // namespace duetos::core

namespace duetos::apps::user_scope
{
bool DesktopSessionUser(char* out, u32 cap)
{
    std::strncpy(out, "alice", cap);
    if (g_switch_after_name)
        core::PathGrantEpochAdvance(); // `su bob` in the Terminal, which holds no compositor lock
    return true;
}
} // namespace duetos::apps::user_scope

namespace duetos::apps::files
{
namespace
{
namespace fpath = duetos::apps::files::path;
constexpr u32 kFat32PathCap = 256;
constexpr u64 kUserLaunchFrames = 16384;
core::CapSet UserLaunchCaps()
{
    return core::CapSetUserLaunch();
}
fpath::PathStatus BuildFat32EntryPath(const char* name, char* out, u32 out_cap, bool)
{
    std::strncpy(out, name, out_cap - 1u);
    out[out_cap - 1u] = '\0';
    return fpath::PathStatus::Ok;
}
const char* PathStatusMessage(fpath::PathStatus, const char* overflow_msg)
{
    return overflow_msg;
}
#include "frc_ends_with_ci.inc"
#include "frc_launch_entry.inc"
} // namespace
} // namespace duetos::apps::files

namespace
{
fs::fat32::DirEntry Listed(const char* path)
{
    fs::fat32::DirEntry e{};
    EXPECT_TRUE(fs::fat32::Fat32LookupPath(&fs::fat32::g_volume, path, &e));
    return e;
}

void LaunchFromFiles()
{
    using apps::files::MaybeLaunchFat32Entry;
    for (const char* name : {"APP.EXE", "HUGE.EXE", "APP.ELF"})
    {
        g_mount = 5;
        fs::fat32::DirEntry e = Listed(std::strcmp(name, "APP.ELF") == 0 ? "APP.EXE" : name);
        std::strcpy(e.name, name);
        g_started.clear();
        g_grants_for_mount = 0;
        EXPECT_TRUE(MaybeLaunchFat32Entry(e));
        EXPECT_STREQ(g_started.c_str(), "A");
        EXPECT_EQ(g_grants_for_mount, 5u);
        g_started.clear();
        g_mount = 6;
        g_grants_for_mount = 0;
        EXPECT_TRUE(MaybeLaunchFat32Entry(e));
        EXPECT_STREQ(g_started.c_str(), "");
        // Never for the volume that took the slot: the launch helper makes
        // nothing for a mount other than the one it is given.
        EXPECT_TRUE(g_grants_for_mount == 0u || g_grants_for_mount == 5u);
    }
    // Replaced between the lookup inside the spawn and its read.
    g_mount = 5;
    const fs::fat32::DirEntry e = Listed("APP.EXE");
    g_replace_after_lookup = true;
    g_started.clear();
    EXPECT_TRUE(MaybeLaunchFat32Entry(e));
    EXPECT_STREQ(g_started.c_str(), "");
    EXPECT_EQ(g_mount, 6u);
}

// A sign-in between reading the name and working out the grants: the program
// has the folder of the account before, so its grants must not be current.
void LaunchDuringAccountChange()
{
    g_mount = 5;
    for (const char* name : {"APP.EXE", "HUGE.EXE", "APP.ELF"})
    {
        fs::fat32::DirEntry e = Listed(std::strcmp(name, "APP.ELF") == 0 ? "APP.EXE" : name);
        std::strcpy(e.name, name);
        for (const bool change : {false, true})
        {
            g_switch_after_name = change;
            g_started.clear();
            EXPECT_TRUE(apps::files::MaybeLaunchFat32Entry(e));
            EXPECT_STREQ(g_started.c_str(), "A");
            EXPECT_EQ(g_started_current, !change);
        }
    }
    g_switch_after_name = false;
}

const char* Ls(const fs::VfsNode& n)
{
    g_console.clear();
    core::shell::internal::VfsLsDir(n);
    return g_console.c_str();
}

const char* Find()
{
    g_console.clear();
    core::shell::internal::FindFat32Mount(&fs::fat32::g_volume, 5, "/disk/0", "X");
    return g_console.c_str();
}

void ListInShell()
{
    g_mount = 5;
    fs::VfsNode n{};
    n.backend = fs::VfsBackend::Fat32;
    n.fat32_entry = Listed("/");
    n.expected_mount_incarnation = 5;
    EXPECT_STREQ(Ls(n), "(EMPTY DIRECTORY)\n");
    EXPECT_STREQ(Find(), "");
    g_mount = 6;
    EXPECT_STREQ(Ls(n), "LS: DISK REPLACED OR READ ERROR\n");
    EXPECT_STREQ(Find(), "FIND: DISK REPLACED OR READ ERROR: /disk/0\n");
    g_mount = 5;
    g_read_error = true;
    EXPECT_STREQ(Ls(n), "LS: DISK REPLACED OR READ ERROR\n");
    EXPECT_STREQ(Find(), "FIND: DISK REPLACED OR READ ERROR: /disk/0\n");
    EXPECT_EQ(g_exit, 1);
    g_read_error = false;

    // The volume left its slot and nothing took it.
    g_exit = 0;
    n.fat32_volume_idx = 1;
    EXPECT_STREQ(Ls(n), "LS: FAT32 NOT MOUNTED\n");
    EXPECT_EQ(g_exit, 1);
    g_exit = 0;
    g_console.clear();
    core::shell::internal::FindFat32Mount(nullptr, 5, "/disk/0", "X");
    EXPECT_STREQ(g_console.c_str(), "FIND: FAT32 NOT MOUNTED: /disk/0\n");
    EXPECT_EQ(g_exit, 1);

    // Ctrl+C: no directory is read any more and no other mount is searched.
    g_exit = 0;
    g_console.clear();
    core::shell::internal::g_stop = true;
    EXPECT_FALSE(core::shell::internal::FindFat32Mount(&fs::fat32::g_volume, 5, "/disk/0", "X"));
    EXPECT_STREQ(g_console.c_str(), "");
    EXPECT_EQ(g_exit, 130);
    core::shell::internal::g_stop = false;
}
} // namespace

int main()
{
    fs::fat32::g_volume.root_cluster = 2;
    LaunchFromFiles();
    LaunchDuringAccountChange();
    ListInShell();
    return ::duetos_host_test::finish_main("fat32_remount_callers");
}
