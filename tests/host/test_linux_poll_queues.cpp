// poll, select and epoll on the descriptors that hold a queue of their own:
// mq_overview(7) and fanotify(7) both promise it. The events were queued, the
// waiter woke up, found "not ready" and slept again. A memfd or a directory
// is always ready, as any file without a poll method.
//
// The real epoll, message-queue and fanotify code on the real descriptor core.

#define LINUX_ASYNC_RIG_REAL_FDS
#define LINUX_ASYNC_RIG_REAL_QUEUES
#include "linux_async_io_rig.h"

#include "debug/probes.h"
#include "fs/vfs.h"
#include "subsystems/linux/fanotify.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/linux_ipc_scope.h"

// What the two queue files need besides the rig.
namespace duetos::core
{
ScopedProcessRuntimeAccess::ScopedProcessRuntimeAccess(Process*) {}
ScopedProcessRuntimeAccess::~ScopedProcessRuntimeAccess() {}
} // namespace duetos::core
namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug
namespace duetos::sched
{
bool SchedProcessAlive(u64)
{
    return false;
}
void SchedYield() {}
} // namespace duetos::sched
namespace duetos::subsystems::linux::internal
{
// Every queue call here is non-blocking.
LinuxWaitResult LinuxWaitOnObject(core::Process*, sched::WaitQueue*, u64*, u64, u64, u64)
{
    std::abort();
}
} // namespace duetos::subsystems::linux::internal
namespace duetos::mm
{
UserStringCopyResult CopyUserCString(char* dst, u64 cap, const void* src)
{
    std::snprintf(dst, cap, "%s", static_cast<const char*>(src));
    return {UserStringCopyStatus::Ok, std::strlen(dst)};
}
} // namespace duetos::mm
namespace duetos::fs
{
constexpr u32 kVolume = 7;
bool VfsMapPathForProcess(const core::Process*, const char* path, u64, VfsBackendTarget* out)
{
    out->backend = VfsBackend::Fat32;
    out->handle = kVolume;
    std::snprintf(out->backend_path, sizeof(out->backend_path), "%s", path);
    return true;
}
bool VfsNodeIsValid(const VfsNode&)
{
    return true;
}
VfsNode VfsResolveForProcess(const core::Process*, const char*, u64)
{
    return {};
}
} // namespace duetos::fs
namespace duetos::subsystems::linux::internal
{
i64 CopyAndCanonicalizeLinuxPathAt(core::Process*, i64, u64 user_path, char (&out)[256], bool)
{
    std::snprintf(out, sizeof(out), "%s", reinterpret_cast<const char*>(user_path));
    return 0;
}
ipc::NamedKObjectScope LinuxIpcRequesterScope(const core::Process*)
{
    return {};
}
i64 LinuxSignalDeliver(core::Process*, u32)
{
    return 0;
}
u64 NowNs()
{
    return 0;
}
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace linux_async_rig;

constexpr u32 kIn = 0x001;
constexpr u32 kOut = 0x004;
constexpr u32 kEdge = 1u << 31;

u32 Ready(i32 fd, u32 interest = kIn | kOut)
{
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(&g_proc, static_cast<u32>(fd), 0, &acquired))
        return ~0u;
    const u32 ready = li::LinuxFdEpollReady(acquired, interest, &g_proc);
    core::LinuxFdAcquiredRelease(&acquired);
    return ready;
}

i32 OpenQueue(const char* name, u64 messages)
{
    constexpr u64 kCreateNonblock = 0x40 | 0x800 | 2;
    u64 attr[4] = {0, messages, 16, 0};
    return static_cast<i32>(li::DoMqOpen(User(name), kCreateNonblock, 0600, User(attr)));
}

void TestMessageQueue()
{
    Reset();
    const i32 mq = OpenQueue("/poll", 2);
    EXPECT_TRUE(mq >= 3);
    EXPECT_EQ(Ready(mq), kOut);
    const char text[] = "hi";
    const u64 wakes = g_poll_sequence;
    EXPECT_EQ(li::DoMqTimedsend(static_cast<u64>(mq), User(text), 2, 0, 0), 0);
    EXPECT_TRUE(g_poll_sequence != wakes);
    EXPECT_EQ(Ready(mq), kIn | kOut);
    EXPECT_EQ(Ready(mq, kIn), kIn);
    EXPECT_EQ(Ready(mq, kOut), kOut);
    EXPECT_EQ(li::DoMqTimedsend(static_cast<u64>(mq), User(text), 2, 0, 0), 0);
    EXPECT_EQ(Ready(mq), kIn);
    char out[16] = {};
    const u64 full = g_poll_sequence;
    EXPECT_EQ(li::DoMqTimedreceive(static_cast<u64>(mq), User(out), 16, 0, 0), 2);
    EXPECT_TRUE(g_poll_sequence != full);
    EXPECT_EQ(Ready(mq), kIn | kOut);
    EXPECT_EQ(li::DoMqTimedreceive(static_cast<u64>(mq), User(out), 16, 0, 0), 2);
    EXPECT_EQ(Ready(mq), kOut);
    Close(mq);
}

i64 WaitOnce(i32 ep)
{
    li::EpollEvent out[4] = {};
    return li::DoEpollWait(static_cast<u64>(ep), User(out), 4, 0);
}

// EPOLLET: one report for each message, also when the first is still there.
void TestMessageQueueEdges()
{
    Reset();
    const i32 ep = static_cast<i32>(li::DoEpollCreate1(0));
    const i32 mq = OpenQueue("/edge", 4);
    li::EpollEvent ev{kIn | kEdge, 1};
    EXPECT_EQ(li::DoEpollCtl(static_cast<u64>(ep), 1, static_cast<u64>(mq), User(&ev)), 0);
    EXPECT_EQ(WaitOnce(ep), 0);
    const char text[] = "x";
    for (u32 i = 0; i < 3; ++i)
    {
        EXPECT_EQ(li::DoMqTimedsend(static_cast<u64>(mq), User(text), 1, 0, 0), 0);
        EXPECT_EQ(WaitOnce(ep), 1);
        EXPECT_EQ(WaitOnce(ep), 0);
    }
    Close(mq);
    Close(ep);
}

void TestFanotify()
{
    Reset();
    const i32 fan = static_cast<i32>(li::DoFanotifyInit(0x2, 0));
    EXPECT_TRUE(fan >= 3);
    EXPECT_EQ(Ready(fan), 0u);
    constexpr u64 kMarkAdd = 1;
    constexpr u64 kFanCreate = 0x100;
    constexpr u32 kInCreate = 0x100;
    constexpr u64 kAtFdCwd = static_cast<u64>(-100);
    EXPECT_EQ(li::DoFanotifyMark(static_cast<u64>(fan), kMarkAdd, kFanCreate, kAtFdCwd, User("/tmp/w")), 0);
    li::FanotifyPublishFromInotify({static_cast<u32>(fs::VfsBackend::Fat32), fs::kVolume}, "/tmp/w/new", kInCreate);
    EXPECT_EQ(Ready(fan), kIn);
    EXPECT_EQ(Ready(fan, kOut), 0u);
    u8 record[64] = {};
    core::LinuxFdAcquired acquired{};
    EXPECT_TRUE(core::LinuxFdAcquire(&g_proc, static_cast<u32>(fan), 15, &acquired));
    EXPECT_EQ(li::FanotifyRead(acquired.snapshot.first_cluster, User(record), sizeof(record), true), 24);
    core::LinuxFdAcquiredRelease(&acquired);
    EXPECT_EQ(Ready(fan), 0u);
    Close(fan);
}

void TestPlainFilesAreAlwaysReady()
{
    Reset();
    const i32 memfd = OpenFake(14, 0);
    const i32 directory = OpenFake(11, 0);
    EXPECT_EQ(Ready(memfd), kIn | kOut);
    EXPECT_EQ(Ready(memfd, kIn), kIn);
    EXPECT_EQ(Ready(directory), kIn | kOut);
    EXPECT_EQ(Ready(directory, 0), 0u);
}
} // namespace

int main()
{
    TestMessageQueue();
    TestMessageQueueEdges();
    TestFanotify();
    TestPlainFilesAreAlwaysReady();
    return ::duetos_host_test::finish_main("test_linux_poll_queues");
}
