// inotify(7): IN_CLOSE_WRITE is sent when a file opened for writing is closed,
// that is when the last descriptor of the description goes, in whatever way.
//
// The real descriptor core; FsWatchPublishOnVolume records the event.

#define LINUX_ASYNC_RIG_REAL_FDS
#include "linux_async_io_rig.h"

namespace
{
using namespace linux_async_rig;
using Fd = core::Process::LinuxFd;

constexpr u32 kCloseWrite = 1u << 7; // fs::FsWatchMask::kCloseWrite
constexpr u32 kReadOnly = 0;
constexpr u32 kWriteOnly = 1;
constexpr u32 kReadWrite = 2;
constexpr u32 kPath = 0x200000; // O_PATH

i32 OpenFile(u8 backing, u32 volume, const char* path, u32 flags, bool cloexec = false)
{
    Fd payload{};
    payload.state = 2;
    payload.vfs_backing = backing;
    payload.vfs_volume = volume;
    payload.vfs_block_gen = 1;
    std::snprintf(payload.path, sizeof(payload.path), "%s", path);
    core::LinuxFdPrepared prepared{};
    if (!core::LinuxFdPrepare(&prepared, payload, nullptr, flags))
        return -1;
    return core::LinuxFdBindLowest(&g_proc, 3, &prepared, cloexec, nullptr);
}

i32 OpenTmp(u32 flags, bool cloexec = false)
{
    return OpenFile(core::Process::kLinuxFdBackingRamVol, 0, "/tmp/f", flags, cloexec);
}

// The events since the last call.
u32 Events()
{
    return g_watch_events.exchange(0);
}

void ExpectEvent(fs::VfsBackend backend, u32 volume, const char* path)
{
    EXPECT_EQ(Events(), 1u);
    EXPECT_EQ(g_watch_mask, kCloseWrite);
    EXPECT_EQ(g_watch_volume.backend, static_cast<u32>(backend));
    EXPECT_EQ(g_watch_volume.handle, volume);
    EXPECT_TRUE(g_watch_path == path);
    g_watch_path.clear();
}

void TestEveryBacking()
{
    Reset();
    (void)Events();
    Close(OpenTmp(kWriteOnly));
    ExpectEvent(fs::VfsBackend::RamVol, 0, "/tmp/f");
    // The watch keys of FAT32 carry the '/', the descriptor does not.
    Close(OpenFile(core::Process::kLinuxFdBackingFat32, 3, "DIR/F.TXT", kReadWrite));
    ExpectEvent(fs::VfsBackend::Fat32, 3, "/DIR/F.TXT");
    // As at process exit, where the closing task need not run in the process.
    Close(OpenFile(core::Process::kLinuxFdBackingDuetFs, 5, "/disk/f", kWriteOnly));
    ExpectEvent(fs::VfsBackend::DuetFs, 5, "/f");
}

void TestOnlyWritersCount()
{
    Reset();
    (void)Events();
    Close(OpenTmp(kReadOnly));
    Close(OpenTmp(kWriteOnly | kPath));
    Close(OpenFile(core::Process::kLinuxFdBackingVirtualDev, 0, "/dev/null", kReadWrite));
    Close(static_cast<i32>(li::DoEventfd2(0, 0)));
    // An open that failed after its description was made.
    Fd payload{};
    payload.state = 2;
    payload.vfs_backing = core::Process::kLinuxFdBackingRamVol;
    std::snprintf(payload.path, sizeof(payload.path), "/tmp/f");
    core::LinuxFdPrepared prepared{};
    EXPECT_TRUE(core::LinuxFdPrepare(&prepared, payload, nullptr, kWriteOnly));
    core::LinuxFdPreparedRelease(&prepared);
    EXPECT_EQ(Events(), 0u);
}

void TestTheLastDescriptorCounts()
{
    Reset();
    (void)Events();
    const i32 fd = OpenTmp(kWriteOnly);
    const i32 dup = core::LinuxFdDuplicateLowest(&g_proc, static_cast<u32>(fd), 3, false);
    core::LinuxFdTransfer sent{};
    EXPECT_TRUE(core::LinuxFdExport(&g_proc, static_cast<u32>(fd), &sent));
    core::LinuxFdAcquired writing{};
    EXPECT_TRUE(core::LinuxFdAcquire(&g_proc, static_cast<u32>(fd), 0, &writing));
    Close(fd);
    Close(dup);
    EXPECT_EQ(Events(), 0u);
    core::LinuxFdTransferRelease(&sent);
    EXPECT_EQ(Events(), 0u);
    core::LinuxFdAcquiredRelease(&writing); // a write() that outlived the close()
    ExpectEvent(fs::VfsBackend::RamVol, 0, "/tmp/f");

    // The message that carried the last reference is dropped.
    const i32 lost = OpenTmp(kWriteOnly);
    EXPECT_TRUE(core::LinuxFdExport(&g_proc, static_cast<u32>(lost), &sent));
    Close(lost);
    EXPECT_EQ(Events(), 0u);
    core::LinuxFdTransferRelease(&sent);
    ExpectEvent(fs::VfsBackend::RamVol, 0, "/tmp/f");
}

void TestDup2ExecAndEpoll()
{
    Reset();
    (void)Events();
    const i32 replaced = OpenTmp(kReadWrite);
    const i32 other = OpenTmp(kReadOnly);
    EXPECT_TRUE(core::LinuxFdDuplicateExact(&g_proc, static_cast<u32>(other), static_cast<u32>(replaced), false));
    ExpectEvent(fs::VfsBackend::RamVol, 0, "/tmp/f");

    EXPECT_TRUE(OpenTmp(kWriteOnly, true) >= 3);
    core::LinuxFdDetached detached[16]{};
    EXPECT_EQ(core::LinuxFdDetachCloexec(&g_proc, detached, 16), 1u);
    core::LinuxFdDetachedRelease(&detached[0]);
    ExpectEvent(fs::VfsBackend::RamVol, 0, "/tmp/f");

    // A watch does not hold the event back.
    const i32 ep = static_cast<i32>(li::DoEpollCreate1(0));
    const i32 watched = OpenTmp(kWriteOnly);
    li::EpollEvent ev{1, 1};
    EXPECT_EQ(li::DoEpollCtl(static_cast<u64>(ep), 1, static_cast<u64>(watched), User(&ev)), 0);
    Close(watched);
    ExpectEvent(fs::VfsBackend::RamVol, 0, "/tmp/f");
}
} // namespace

int main()
{
    TestEveryBacking();
    TestOnlyWritersCount();
    TestTheLastDescriptorCounts();
    TestDup2ExecAndEpoll();
    return ::duetos_host_test::finish_main("test_linux_close_write");
}
