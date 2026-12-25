// Hosted behavioral tests for Linux follow-up handlers extracted verbatim:
//   - FL-w7-pr4-merge-followups (4c): DoClose (syscall_file.cpp) uses
//     LinuxFdUnbindAcquired on fd >= 3 so a concurrent close+reopen cannot
//     unbind a replacement fd.
//   - FL-w6-pr3-merge-followups (5b): TouchFd (syscall_fs_mut.cpp) propagates
//     -EIO when VfsMapPathForProcess rejects a state == 11 (O_PATH) fd whose
//     mount/block generation is stale, without stamping file times.

#include "host_test_helper.h"

#include "fs/duetfs.h"
#include "fs/file_times.h"
#include "fs/vfs.h"
#include "proc/process.h"
#include "util/nospec.h"

#include <cstring>

namespace
{

using namespace duetos;

constexpr i64 kEBADF = -9;
constexpr i64 kEIO = -5;
constexpr i64 kEACCES = -13;
constexpr i64 kEROFS = -30;

struct MockCloseEnv
{
    core::Process proc{};
    u64 live_gen[16]{};
    u8 live_state[16]{};
    u16 live_ofd[16]{};
    bool simulate_reopen_during_lock_release = false;
    u32 bare_unbind_calls = 0u;
    u32 acquired_unbind_calls = 0u;
    u32 acquired_release_calls = 0u;
    u32 detached_release_calls = 0u;
    u32 poll_wake_calls = 0u;
    u32 locks_on_close_calls = 0u;
};

struct MockTouchEnv
{
    bool has_fs_write = true;
    bool read_only_tier = false;
    bool modeless_fat = false;
    bool modeless_fat_ro = false;
    bool vfs_map_ok = true;
    fs::VfsBackendTarget mapped{};
    bool duet_dev_valid = true;
    bool duet_dev_ro = false;
    u32 times_store_calls = 0u;
    core::Process::LinuxFd fd_snap{};
};

MockCloseEnv g_close_env{};
MockTouchEnv g_touch_env{};

} // namespace

namespace duetos::core
{

Process* CurrentProcess()
{
    return &g_close_env.proc;
}

bool LinuxFdAcquire(Process* p, u32 fd, u8 required_state, LinuxFdAcquired* out)
{
    (void)p;
    if (fd >= 16u || out == nullptr)
        return false;
    if (g_close_env.live_state[fd] == 0u)
        return false;
    if (required_state != 0u && g_close_env.live_state[fd] != required_state)
        return false;
    *out = LinuxFdAcquired{};
    out->snapshot = g_touch_env.fd_snap;
    out->snapshot.state = g_close_env.live_state[fd];
    out->snapshot.ofd = g_close_env.live_ofd[fd];
    out->snapshot.vfs_generation = g_close_env.live_gen[fd];
    return true;
}

void LinuxFdAcquiredRelease(LinuxFdAcquired*)
{
    ++g_close_env.acquired_release_calls;
}

bool LinuxFdUnbind(Process*, u32 fd, LinuxFdDetached* detached)
{
    ++g_close_env.bare_unbind_calls;
    if (fd >= 16u || g_close_env.live_state[fd] == 0u)
        return false;
    if (detached != nullptr)
        *detached = LinuxFdDetached{};
    g_close_env.live_state[fd] = 0u;
    g_close_env.live_ofd[fd] = 0u;
    return true;
}

bool LinuxFdUnbindAcquired(Process*, u32 fd, const LinuxFdAcquired* acquired, LinuxFdDetached* detached)
{
    ++g_close_env.acquired_unbind_calls;
    if (fd >= 16u || acquired == nullptr || g_close_env.live_state[fd] == 0u)
        return false;
    if (g_close_env.live_gen[fd] != acquired->snapshot.vfs_generation ||
        g_close_env.live_ofd[fd] != acquired->snapshot.ofd)
        return false;
    if (detached != nullptr)
        *detached = LinuxFdDetached{};
    g_close_env.live_state[fd] = 0u;
    g_close_env.live_ofd[fd] = 0u;
    return true;
}

void LinuxFdDetachedRelease(LinuxFdDetached*, const Process*)
{
    ++g_close_env.detached_release_calls;
}

} // namespace duetos::core

namespace duetos::fs
{

bool VfsMapPathForProcess(const core::Process*, const char*, u64, VfsBackendTarget* out_target)
{
    if (!g_touch_env.vfs_map_ok)
        return false;
    if (out_target != nullptr)
        *out_target = g_touch_env.mapped;
    return true;
}

namespace duetfs
{

static int FakeRead(void*, u32, u8*)
{
    return 0;
}

Device DeviceForMountHandleForGeneration(u32, u32)
{
    Device d{};
    if (g_touch_env.duet_dev_valid)
    {
        d.read = &FakeRead;
        d.read_only = g_touch_env.duet_dev_ro ? 1 : 0;
    }
    return d;
}

} // namespace duetfs

} // namespace duetos::fs

namespace duetos::subsystems::linux::internal
{

struct LinuxUtimeRequest
{
    bool set_atime = true;
    bool set_mtime = true;
};

void LinuxFileLocksOnClose(core::Process*, const core::LinuxFdAcquired& acquired)
{
    (void)acquired;
    ++g_close_env.locks_on_close_calls;
    if (g_close_env.simulate_reopen_during_lock_release)
    {
        // Simulate a CLONE_FILES sibling closing fd 5 and opening a brand-new
        // file in slot 5 while this thread is releasing locks for the old fd.
        g_close_env.live_gen[5] = 99ULL;
        g_close_env.live_ofd[5] = 0x2002u;
        g_close_env.live_state[5] = 2u;
    }
}

void LinuxPollEventWake()
{
    ++g_close_env.poll_wake_calls;
}

bool RequireFsWrite(core::Process*)
{
    return g_touch_env.has_fs_write;
}

const char* LinuxFdTimesPath(const core::Process::LinuxFd& snap)
{
    return (snap.path[0] != '\0') ? snap.path : nullptr;
}

bool ReadOnlyTierFd(core::Process*, const core::Process::LinuxFd&)
{
    return g_touch_env.read_only_tier;
}

bool ModelessFatFd(core::Process*, const core::Process::LinuxFd&, bool* out_ro)
{
    if (out_ro != nullptr)
        *out_ro = g_touch_env.modeless_fat_ro;
    return g_touch_env.modeless_fat;
}

bool LinuxFillStatFromSnapshot(core::Process*, const core::Process::LinuxFd&, u8*)
{
    return false;
}

fs::file_times::FileTimes LinuxStatGetTimes(const u8*)
{
    return fs::file_times::FileTimes{};
}

u64 LinuxNowFiletime()
{
    return 12345ULL;
}

bool LinuxFileTimesStoreRequest(core::Process*, const char*, const LinuxUtimeRequest&, u64,
                                const fs::file_times::FileTimes&)
{
    ++g_touch_env.times_store_calls;
    return true;
}

#include "w8_linux_do_close.inc"
#include "w8_linux_touch_fd.inc"

} // namespace duetos::subsystems::linux::internal

namespace
{

using namespace duetos::subsystems::linux::internal;

void TestDoCloseFdGe3UsesUnbindAcquired()
{
    g_close_env = MockCloseEnv{};
    g_touch_env = MockTouchEnv{};

    // Case 1: Normal close on fd 5 uses LinuxFdUnbindAcquired (never bare LinuxFdUnbind).
    g_close_env.live_state[5] = 2u;
    g_close_env.live_gen[5] = 7ULL;
    g_close_env.live_ofd[5] = 0x1001u;
    EXPECT_EQ(DoClose(5u), 0);
    EXPECT_EQ(g_close_env.acquired_unbind_calls, 1u);
    EXPECT_EQ(g_close_env.bare_unbind_calls, 0u);
    EXPECT_EQ(g_close_env.live_state[5], 0u);
    EXPECT_EQ(g_close_env.detached_release_calls, 1u);
    EXPECT_EQ(g_close_env.poll_wake_calls, 1u);

    // Case 2: Concurrent close+reopen races fd 5 between Acquire and Unbind.
    // DoClose MUST fail with -EBADF and MUST NOT close the replacement fd!
    g_close_env = MockCloseEnv{};
    g_close_env.live_state[5] = 2u;
    g_close_env.live_gen[5] = 10ULL;
    g_close_env.live_ofd[5] = 0x2001u;
    g_close_env.simulate_reopen_during_lock_release = true;
    EXPECT_EQ(DoClose(5u), kEBADF);
    EXPECT_EQ(g_close_env.acquired_unbind_calls, 1u);
    EXPECT_EQ(g_close_env.bare_unbind_calls, 0u);
    EXPECT_EQ(g_close_env.live_state[5], 2u);
    EXPECT_EQ(g_close_env.live_gen[5], 99ULL);
    EXPECT_EQ(g_close_env.live_ofd[5], 0x2002u);
    EXPECT_EQ(g_close_env.detached_release_calls, 0u);
}

void TestTouchFdState11PropagatesStaleMappingError()
{
    g_close_env = MockCloseEnv{};
    g_touch_env = MockTouchEnv{};
    g_close_env.live_state[4] = 11u;
    g_close_env.live_gen[4] = 1ULL;
    g_close_env.live_ofd[4] = 0x2001u;
    std::strcpy(g_touch_env.fd_snap.path, "/duetfs/foo");

    LinuxUtimeRequest req{};
    req.set_atime = true;
    req.set_mtime = true;

    // Case 1: VfsMapPathForProcess returns false (stale block generation / unmounted)
    // -> TouchFd MUST return -EIO and MUST NOT stamp file times!
    g_touch_env.vfs_map_ok = false;
    EXPECT_EQ(TouchFd(&g_close_env.proc, 4, req), kEIO);
    EXPECT_EQ(g_touch_env.times_store_calls, 0u);

    // Case 2: Valid writable DuetFS target succeeds and stamps file times.
    g_touch_env.vfs_map_ok = true;
    g_touch_env.mapped = fs::VfsBackendTarget{};
    g_touch_env.mapped.backend = fs::VfsBackend::DuetFs;
    g_touch_env.mapped.handle = 3u;
    g_touch_env.mapped.expected_block_generation = 5u;
    g_touch_env.mapped.read_only = false;
    g_touch_env.duet_dev_valid = true;
    g_touch_env.duet_dev_ro = false;
    EXPECT_EQ(TouchFd(&g_close_env.proc, 4, req), 0);
    EXPECT_EQ(g_touch_env.times_store_calls, 1u);

    // Case 3: Read-only DuetFS target returns -EROFS without stamping.
    g_touch_env.mapped.read_only = true;
    EXPECT_EQ(TouchFd(&g_close_env.proc, 4, req), kEROFS);
    EXPECT_EQ(g_touch_env.times_store_calls, 1u);
}

} // namespace

int main()
{
    TestDoCloseFdGe3UsesUnbindAcquired();
    TestTouchFdState11PropagatesStaleMappingError();
    return ::duetos_host_test::finish_main("w8_linux_followup_handlers");
}
