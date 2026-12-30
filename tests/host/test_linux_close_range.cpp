// close_range(2): CLOSE_RANGE_CLOEXEC only marks the descriptors; it used to
// close them at once, the error pipe of a launcher included. Unknown flags are
// EINVAL, and closing wakes pollers as close() does.
//
// The real DoCloseRange on the real descriptor core.

#define LINUX_ASYNC_RIG_REAL_FDS
#include "linux_async_io_rig.h"

namespace
{
duetos::u32 g_lock_releases = 0; // LinuxFileLocksOnClose calls
bool g_locks_after_unbind = false;
} // namespace

namespace duetos::subsystems::linux::internal
{
void LinuxFileLocksOnClose(core::Process* p, const core::LinuxFdAcquired& acquired)
{
    ++g_lock_releases;
    bool bound = false;
    for (const auto& slot : p->linux_fds)
        bound |= slot.state != 0 && slot.ofd == acquired.snapshot.ofd;
    g_locks_after_unbind |= !bound;
}
#include "lcr_close_range.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace linux_async_rig;

constexpr u64 kUnshare = 2;
constexpr u64 kCloexec = 4;
constexpr u64 kAll = 0xFFFFFFFF;

bool Open(i32 fd)
{
    return g_fds[fd].state != 0;
}
bool Marked(i32 fd)
{
    return core::LinuxFdGetCloexec(&g_proc, static_cast<u32>(fd));
}

void TestCloexecMarksOnly()
{
    Reset();
    const i32 a = OpenFake(5, 0);
    const i32 b = OpenFake(5, 0);
    const i32 c = OpenFake(5, 0);
    EXPECT_EQ(li::DoCloseRange(static_cast<u64>(b), kAll, kCloexec), 0);
    EXPECT_TRUE(Open(a) && Open(b) && Open(c));
    EXPECT_FALSE(Marked(a));
    EXPECT_TRUE(Marked(b) && Marked(c));
    EXPECT_EQ(g_lock_releases, 0u);
    core::LinuxFdDetached detached[16]{};
    EXPECT_EQ(core::LinuxFdDetachCloexec(&g_proc, detached, 16), 2u);
    core::LinuxFdDetachedRelease(&detached[0]);
    core::LinuxFdDetachedRelease(&detached[1]);
    EXPECT_EQ(LiveDescriptions(), 1u);
}

void TestClose()
{
    Reset();
    const i32 a = OpenFake(5, 0);
    const i32 b = OpenFake(5, 0);
    const i32 c = OpenFake(5, 0);
    const u64 polls = g_poll_sequence;
    EXPECT_EQ(li::DoCloseRange(static_cast<u64>(b), static_cast<u64>(b), kUnshare), 0);
    EXPECT_TRUE(Open(a) && !Open(b) && Open(c));
    EXPECT_TRUE(g_poll_sequence != polls);
    // fcntl(2): closing any descriptor of a file ends the record locks on it.
    EXPECT_EQ(g_lock_releases, 1u);
    EXPECT_FALSE(g_locks_after_unbind);
    // Both bounds are unsigned int: the upper half of the register is noise.
    EXPECT_EQ(li::DoCloseRange((u64{1} << 32) | static_cast<u64>(c), ~u64{0}, 0), 0);
    EXPECT_TRUE(Open(a) && !Open(c));
    EXPECT_EQ(li::DoCloseRange(16, kAll, 0), 0);
    EXPECT_EQ(li::DoCloseRange(0, 15, 0), 0);
    EXPECT_EQ(LiveDescriptions(), 0u);
    // The boot tty stays, as with close(); a redirected stdout goes.
    EXPECT_TRUE(Open(0) && Open(1) && Open(2));
    const i32 file = OpenFake(5, 0);
    EXPECT_TRUE(core::LinuxFdDuplicateExact(&g_proc, static_cast<u32>(file), 1, false));
    EXPECT_EQ(li::DoCloseRange(0, 2, 0), 0);
    EXPECT_FALSE(Open(1));
    EXPECT_TRUE(Open(0) && Open(2) && Open(file));
}

void TestBadArguments()
{
    Reset();
    const i32 fd = OpenFake(5, 0);
    EXPECT_EQ(li::DoCloseRange(3, kAll, 0x80), -22);
    EXPECT_EQ(li::DoCloseRange(3, kAll, 1), -22);
    EXPECT_EQ(li::DoCloseRange(3, kAll, (u64{1} << 32) | kCloexec), 0);
    EXPECT_EQ(li::DoCloseRange(5, 4, 0), -22);
    EXPECT_TRUE(Open(fd));
}
} // namespace

int main()
{
    TestCloexecMarksOnly();
    TestClose();
    TestBadArguments();
    return ::duetos_host_test::finish_main("test_linux_close_range");
}
