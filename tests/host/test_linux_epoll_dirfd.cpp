// epoll_ctl refuses a directory descriptor, whose snapshot belongs to the
// calling process: an epoll instance can outlive that process. The real
// DoEpollCtl on the real epoll pool.

#include "dirfd_owner_rig.h"

#include "subsystems/linux/syscall_async_io.cpp"

using namespace dirfd_rig;
namespace li = ::duetos::subsystems::linux::internal;

namespace duetos::subsystems::linux::internal
{
void LinuxPollEventWake() {}
} // namespace duetos::subsystems::linux::internal

namespace
{
constexpr u32 kEpollFd = 3;
constexpr u32 kSourceFd = 4;
constexpr u64 kAdd = 1;
constexpr u64 kDel = 2;
constexpr u64 kMod = 3;

struct EpollFixture
{
    TestProcess parent;
    TestProcess child;
    u32 pool_index = 0;
    ipc::KObject* epoll = nullptr;

    // An epoll descriptor both processes hold, as after a fork.
    EpollFixture()
    {
        Reset();
        g_processes[0] = &parent;
        g_processes[1] = &child;
        const i32 idx = li::EpollAlloc();
        if (idx < 0)
            std::abort();
        pool_index = static_cast<u32>(idx);
        auto file = ipc::KFileCreate(ipc::KFileKind::Epoll, pool_index, &li::EpollRelease, nullptr, 0);
        if (!file.has_value())
            std::abort();
        epoll = &file.value()->base;
        Install(parent, kEpollFd, 9, pool_index, epoll);
        EXPECT_TRUE(ipc::KObjectAcquire(epoll));
        Install(child, kEpollFd, 9, pool_index, epoll);
        g_current = child.Get();
    }
    ~EpollFixture()
    {
        g_processes[0] = nullptr;
        g_processes[1] = nullptr;
    }

    i64 Control(u64 op)
    {
        li::EpollEvent event{1, 42};
        return li::DoEpollCtl(kEpollFd, op, kSourceFd, reinterpret_cast<u64>(&event));
    }
    u32 Watches() const { return li::g_epoll_pool[pool_index].watch_count; }
};

void TestDirectoryIsRefused()
{
    EpollFixture fx;
    ipc::KObject* dir = OpenDirectory(fx.child, kSourceFd);
    for (const u64 op : {kDel, kMod, kAdd})
    {
        EXPECT_EQ(fx.Control(op), i64{-1}); // EPERM, as Linux answers for a file that cannot be polled
        EXPECT_EQ(fx.Watches(), 0u);
        EXPECT_EQ(ipc::KObjectRefcount(dir), 1u);
    }
    // The event is read first, as on Linux: without one an add or change is
    // EFAULT, whatever the descriptor is. A delete does not read it.
    for (const u64 op : {kMod, kAdd})
        EXPECT_EQ(li::DoEpollCtl(kEpollFd, op, kSourceFd, 0), i64{-14});
    EXPECT_EQ(li::DoEpollCtl(kEpollFd, kDel, kSourceFd, 0), i64{-1});
    EXPECT_EQ(ipc::KObjectRefcount(dir), 1u);

    // The child ends first; the parent's close is the last one.
    Exit(fx.child);
    EXPECT_EQ(g_snapshot_closes, 1u);
    Exit(fx.parent);
    EXPECT_EQ(g_snapshot_closes, 1u);
    EXPECT_EQ(g_snapshot_closes_on_dead, 0u);
}

void TestEventfdIsStillWatched()
{
    EpollFixture fx;
    ipc::KObject* event = OpenEventfd(fx.child, kSourceFd);
    EXPECT_EQ(fx.Control(kAdd), i64{0});
    EXPECT_EQ(fx.Watches(), 1u);
    EXPECT_EQ(ipc::KObjectRefcount(event), 2u);
    EXPECT_EQ(fx.Control(kAdd), i64{-17});
    EXPECT_EQ(fx.Control(kMod), i64{0});

    Exit(fx.child);
    EXPECT_EQ(g_pool_releases, 0u);
    Exit(fx.parent);
    EXPECT_EQ(g_pool_releases, 1u);
}
} // namespace

int main()
{
    TestDirectoryIsRefused();
    TestEventfdIsStillWatched();
    return ::duetos_host_test::finish_main("test_linux_epoll_dirfd");
}
