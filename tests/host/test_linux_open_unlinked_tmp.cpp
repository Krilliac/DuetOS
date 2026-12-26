// d-linux-files: a /tmp file lives as long as a descriptor is open on it.
// fd = open("/tmp/x"); unlink("/tmp/x"); then read, write and fstat on fd must
// keep working until the last close (POSIX unlink), and the memory must come
// back then. Before the fix the open file description took no reference on the
// RamVol node, so the unlink destroyed it under the open descriptor.
//
// Real code: the RamVol (kernel/fs/tmpfs.cpp), the description pool
// (proc/linux_ofd_pool.h) and process.cpp's LinuxFdPrepare,
// LinuxFdPreparedRelease and release funnel, which every open, dup, fork and
// close goes through.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "fs/fat32.h"
#include "fs/locks.h"
#include "fs/tmpfs.h"
#include "ipc/kobject.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "proc/linux_ofd_pool.h"
#include "subsystems/linux/fs_modify_notify.h"
#include "proc/process.h"
#include "sync/spinlock.h"

#include <cstdlib>
#include <cstring>
#include <map>

namespace
{
using namespace duetos;
std::map<u64, void*> g_frames;
u64 g_next_frame = 0x100000;
u32 g_spin_depth = 0;
bool g_released_under_lock = false; // a frame was freed with the pool lock held
bool g_pool_lock_held = false;
u32 g_flock_releases = 0;
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
const char* FindBootCmdline(uptr)
{
    return nullptr;
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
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
    const u64 phys = g_next_frame;
    g_next_frame += kPageSize;
    g_frames[phys] = std::calloc(1, kPageSize);
    return PhysAddr{phys};
}
core::Result<PhysAddr> AllocateUserFrame()
{
    return AllocateFrame();
}
void FreeFrame(PhysAddr frame)
{
    if (g_pool_lock_held)
        g_released_under_lock = true;
    std::free(g_frames[frame]);
    g_frames.erase(frame);
}
u64 FreeFramesCount()
{
    return 1u << 20;
}
void* PhysToVirt(PhysAddr phys)
{
    const auto it = g_frames.find(phys);
    return it == g_frames.end() ? nullptr : it->second;
}
} // namespace duetos::mm

namespace duetos::ipc
{
u32 KObjectRefcount(const KObject*)
{
    return 1;
}
void KObjectRelease(KObject*) {}
} // namespace duetos::ipc

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
void Fat32ReapUnreferenced(const Volume*) {}
} // namespace duetos::fs::fat32

namespace duetos::fs::locks
{
void ReleaseFlockOwner(u64)
{
    ++g_flock_releases;
}
} // namespace duetos::fs::locks

namespace duetos::fs
{
bool VfsMapPathForProcess(const core::Process*, const char*, u64, VfsBackendTarget*)
{
    return false;
}
void FsWatchPublishOnVolume(FsWatchVolume, const char*, u32) {}
} // namespace duetos::fs

namespace duetos::core
{
Process* CurrentProcess()
{
    return nullptr;
}
} // namespace duetos::core

namespace duetos::subsystems::linux::internal
{
void EpollForgetDescription(u64) {}
} // namespace duetos::subsystems::linux::internal

namespace duetos::core
{
namespace
{
constexpr u32 kOfdPoolCap = 4;
using linux_ofd::OpenFileDescription;
OpenFileDescription g_ofd_pool[kOfdPoolCap] = {};
sync::SpinLock g_ofd_lock{};
u64 g_ofd_next_lock_gen = 1;
#include "lout_ofd_alloc.inc"
#include "lout_clear_snapshot.inc"
#include "lout_consume_prepared.inc"
#include "lout_unreserve.inc"
#include "lout_release_ofd.inc"
} // namespace
#include "lout_prepare.inc"
#include "lout_prepared_release.inc"
} // namespace duetos::core

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    ++g_spin_depth;
    if (&lock == &core::g_ofd_lock)
        g_pool_lock_held = true;
    return IrqFlags{0};
}
core::Result<IrqFlags> SpinLockTryAcquire(SpinLock& lock)
{
    if (g_spin_depth != 0 && !g_pool_lock_held)
        return core::Err{core::ErrorCode::Deadlock}; // nested on one "CPU"
    return SpinLockAcquire(lock);
}
void SpinLockAssertHeld(const SpinLock&) {}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    --g_spin_depth;
    if (&lock == &core::g_ofd_lock)
        g_pool_lock_held = false;
}
} // namespace duetos::sync

// The RamVol under test, verbatim.
#include "../../kernel/fs/tmpfs.cpp"

namespace
{
constexpr u32 kRdwr = 2;

u64 UsedBytes()
{
    u64 used = 0;
    fs::RamVolStats(&used, nullptr);
    return used;
}

core::Process::LinuxFd PayloadFor(const char* path)
{
    core::Process::LinuxFd payload{};
    payload.state = 2;
    payload.vfs_backing = core::Process::kLinuxFdBackingRamVol;
    payload.vfs_object = fs::RamVolNodeIdOf(path);
    std::strncpy(payload.path, path, sizeof(payload.path) - 1);
    return payload;
}

void Create(const char* path, const char* text)
{
    EXPECT_EQ(fs::RamVolWrite(path, 0, text, std::strlen(text)), static_cast<i64>(std::strlen(text)));
}

bool Reads(u64 node, const char* text)
{
    char buf[16] = {};
    const i64 len = static_cast<i64>(std::strlen(text));
    return fs::RamVolReadNode(nullptr, node, 0, buf, sizeof(buf)) == len &&
           std::memcmp(buf, text, static_cast<std::size_t>(len)) == 0;
}

void TestUnlinkWhileOpen()
{
    const u64 before = UsedBytes();
    Create("/tmp/x", "AAAA");
    const core::Process::LinuxFd payload = PayloadFor("/tmp/x");
    core::LinuxFdPrepared open_fd{};
    EXPECT_TRUE(core::LinuxFdPrepare(&open_fd, payload, nullptr, kRdwr));
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/x"));
    Create("/tmp/x", "other"); // a new file under the old name is another file

    EXPECT_TRUE(Reads(payload.vfs_object, "AAAA"));
    EXPECT_EQ(fs::RamVolWriteFileNode(payload.vfs_object, 0, "BBBBBB", 6, false, nullptr, nullptr), 6);
    EXPECT_TRUE(Reads(payload.vfs_object, "BBBBBB"));
    u64 size = 0;
    EXPECT_TRUE(fs::RamVolStatNode(payload.vfs_object, &size, nullptr, nullptr));
    EXPECT_EQ(size, 6ull);

    // The last close frees it, outside the pool's lock.
    core::LinuxFdPreparedRelease(&open_fd);
    EXPECT_FALSE(Reads(payload.vfs_object, "BBBBBB"));
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/x"));
    EXPECT_EQ(UsedBytes(), before);
    EXPECT_FALSE(g_released_under_lock);
}

void TestRenameOverWhileOpen()
{
    const u64 before = UsedBytes();
    Create("/tmp/a", "AAAA");
    Create("/tmp/b", "BBBB");
    const core::Process::LinuxFd payload = PayloadFor("/tmp/a");
    core::LinuxFdPrepared open_fd{};
    EXPECT_TRUE(core::LinuxFdPrepare(&open_fd, payload, nullptr, kRdwr));
    EXPECT_TRUE(fs::RamVolRenameEx("/tmp/b", "/tmp/a", fs::RamVolRenameMode::Replace) == fs::RamVolRenameStatus::Ok);
    EXPECT_TRUE(Reads(payload.vfs_object, "AAAA"));
    core::LinuxFdPreparedRelease(&open_fd);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/a"));
    EXPECT_EQ(UsedBytes(), before);
}

// The file went away before the description existed, or the pool is full:
// no descriptor, and no reference left behind.
void TestFailedOpenLeavesNoReference()
{
    Create("/tmp/x", "AAAA");
    const core::Process::LinuxFd gone = PayloadFor("/tmp/x");
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/x"));
    core::LinuxFdPrepared open_fd{};
    EXPECT_FALSE(core::LinuxFdPrepare(&open_fd, gone, nullptr, kRdwr));
    core::LinuxFdPreparedRelease(&open_fd);

    const u64 before = UsedBytes();
    Create("/tmp/y", "AAAA");
    core::LinuxFdPrepared fds[core::kOfdPoolCap] = {};
    for (core::LinuxFdPrepared& fd : fds)
        EXPECT_TRUE(core::LinuxFdPrepare(&fd, PayloadFor("/tmp/y"), nullptr, kRdwr));
    EXPECT_FALSE(core::LinuxFdPrepare(&open_fd, PayloadFor("/tmp/y"), nullptr, kRdwr));
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/y"));
    for (core::LinuxFdPrepared& fd : fds)
        core::LinuxFdPreparedRelease(&fd);
    EXPECT_EQ(UsedBytes(), before);
}
} // namespace

int main()
{
    fs::RamVolInit(0);
    (void)fs::RamVolMkdir("/tmp");
    TestUnlinkWhileOpen();
    TestRenameOverWhileOpen();
    TestFailedOpenLeavesNoReference();
    for (auto& entry : g_frames)
        std::free(entry.second);
    return duetos_host_test::finish_main("linux_open_unlinked_tmp");
}
