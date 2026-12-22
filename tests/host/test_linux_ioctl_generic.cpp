// d-linux-files: the ioctls Linux answers for every open file, whatever is
// behind it. Compiled verbatim from kernel/subsystems/linux/syscall_io.cpp via
// host_kernel_function (DoIoctl and its local helpers).
//
//   FIONBIO            sets / clears O_NONBLOCK on the open file description.
//                      It was ENOTTY for a socket, so CPython and others could
//                      not make one non-blocking.
//   FIOCLEX / FIONCLEX set / clear close-on-exec. Were ENOTTY.
//   FIONREAD           the bytes a read could return now. It was success with
//                      a constant 0 for every fd; a descriptor with no byte
//                      count (eventfd, a directory) is ENOTTY, as on Linux.
//
// The fd table, pipe pool, inotify queue and stat are recording fakes.

#include "host_test_helper.h"

#include "ipc/pipe_pool.h"
#include "log/klog.h"
#include "proc/process.h"
#include "subsystems/linux/devpts_linux.h"
#include "subsystems/linux/inotify.h"
#include "subsystems/linux/syscall_internal.h"
#include "util/nospec.h"

#include <cstring>
#include <initializer_list>

namespace
{
using namespace duetos;
using LinuxFd = core::Process::LinuxFd;

constexpr u32 kNonblock = 0x800;
constexpr u32 kAppend = 0x400;

core::Process g_proc{};
LinuxFd g_fds[16] = {};
u32 g_status[16] = {}; // open-file-description status flags, one description per fd
u64 g_offset[16] = {};
bool g_cloexec[16] = {};
u32 g_live_refs = 0; // acquired references and guards not given back
u64 g_file_size = 0; // the live size stat reports
bool g_faulty_user = false;
} // namespace

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
bool LinuxFdAcquire(Process*, u32 fd, u8, LinuxFdAcquired* out)
{
    if (fd >= 16 || g_fds[fd].state == 0)
        return false;
    *out = LinuxFdAcquired{};
    out->snapshot = g_fds[fd];
    ++g_live_refs;
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired* acquired)
{
    *acquired = LinuxFdAcquired{};
    --g_live_refs;
}
bool LinuxFdIoGuardEnter(const LinuxFdAcquired* acquired, LinuxFdIoGuard* guard)
{
    if (acquired->snapshot.ofd == 0)
        return false; // the reserved tty has no description
    *guard = LinuxFdIoGuard{};
    guard->ofd = acquired->snapshot.ofd;
    ++g_live_refs;
    return true;
}
void LinuxFdIoGuardExit(LinuxFdIoGuard* guard)
{
    *guard = LinuxFdIoGuard{};
    --g_live_refs;
}
bool LinuxFdIoGuardGetStatusFlags(const LinuxFdIoGuard* guard, u32* out)
{
    *out = g_status[guard->ofd];
    return true;
}
bool LinuxFdIoGuardSetStatusFlags(LinuxFdIoGuard* guard, u32 flags)
{
    g_status[guard->ofd] = flags;
    return true;
}
bool LinuxFdIoGuardGetOffset(const LinuxFdIoGuard* guard, u64* out)
{
    *out = g_offset[guard->ofd];
    return true;
}
bool LinuxFdSetCloexecAcquired(Process*, u32 fd, const LinuxFdAcquired*, bool on)
{
    g_cloexec[fd] = on;
    return true;
}
} // namespace duetos::core

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    if (g_faulty_user || src == nullptr)
        return false;
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    if (g_faulty_user || dst == nullptr)
        return false;
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
} // namespace duetos::mm

namespace duetos::ipc
{
u64 PipeBytesReady(u32 idx)
{
    return idx == 7 ? 5 : 0;
}
} // namespace duetos::ipc

namespace duetos::subsystems::linux::internal
{
u64 InotifyBytesReady(u32 idx)
{
    return idx == 2 ? 48 : 0;
}
bool LinuxDevPtsIsFd(const core::Process::LinuxFd& snap)
{
    return snap.vfs_backing == core::Process::kLinuxFdBackingDevPts;
}
i64 LinuxDevPtsIoctl(const core::Process::LinuxFd&, u64, u64)
{
    return kENOTTY; // its default for a command it does not know
}
bool LinuxFillStatFromSnapshot(core::Process*, const core::Process::LinuxFd&, u8* out)
{
    std::memset(out, 0, 144);
    std::memcpy(out + 48, &g_file_size, sizeof(g_file_size)); // st_size
    return true;
}
namespace
{
// Same values as syscall_io.cpp's file-local constants.
constexpr u8 kDevTty = 5;
constexpr u32 kONonblock = 0x800;
#include "lioc_fionbio.inc"
#include "lioc_fionread.inc"
} // namespace
#include "lioc_do_ioctl.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos::subsystems::linux::internal;

constexpr u64 kFionbio = 0x5421;
constexpr u64 kFioclex = 0x5451;
constexpr u64 kFionclex = 0x5450;
constexpr u64 kFionread = 0x541B;
constexpr u64 kTcgets = 0x5401;

u64 Addr(void* p)
{
    return reinterpret_cast<u64>(p);
}

void Reset()
{
    for (u32 i = 0; i < 16; ++i)
    {
        g_fds[i] = LinuxFd{};
        g_status[i] = 0x2u | kAppend; // O_RDWR | O_APPEND: FIONBIO must keep these
        g_offset[i] = 0;
        g_cloexec[i] = false;
    }
    for (u32 i = 0; i < 3; ++i)
        g_fds[i].state = 1; // reserved tty
    g_faulty_user = false;
    g_file_size = 0;
}

void Open(u32 fd, u8 state, u32 pool_index)
{
    g_fds[fd].state = state;
    g_fds[fd].ofd = static_cast<u16>(fd);
    g_fds[fd].first_cluster = pool_index;
}

void TestFionbio()
{
    // Socket, pipe, regular file, pty: every description has the flag.
    const u8 states[] = {6, 3, 2, 2};
    for (u32 i = 0; i < 4; ++i)
    {
        Reset();
        Open(4, states[i], 7);
        if (i == 3)
            g_fds[4].vfs_backing = core::Process::kLinuxFdBackingDevPts;
        i32 on = 1;
        EXPECT_EQ(DoIoctl(4, kFionbio, Addr(&on)), 0);
        EXPECT_EQ(g_status[4], 0x2u | kAppend | kNonblock);
        i32 off = 0;
        EXPECT_EQ(DoIoctl(4, kFionbio, Addr(&off)), 0);
        EXPECT_EQ(g_status[4], 0x2u | kAppend);
        // The int is read before anything changes.
        g_faulty_user = true;
        EXPECT_EQ(DoIoctl(4, kFionbio, Addr(&on)), kEFAULT);
        EXPECT_EQ(g_status[4], 0x2u | kAppend);
        EXPECT_EQ(g_live_refs, 0u);
    }
    // The reserved tty has no description: accepted, like F_SETFL.
    Reset();
    i32 on = 1;
    EXPECT_EQ(DoIoctl(0, kFionbio, Addr(&on)), 0);
    EXPECT_EQ(DoIoctl(9, kFionbio, Addr(&on)), kEBADF);
    EXPECT_EQ(g_live_refs, 0u);
}

void TestCloexec()
{
    Reset();
    Open(4, 6, 0);
    EXPECT_EQ(DoIoctl(4, kFioclex, 0), 0);
    EXPECT_TRUE(g_cloexec[4]);
    EXPECT_EQ(DoIoctl(4, kFionclex, 0), 0);
    EXPECT_FALSE(g_cloexec[4]);
    EXPECT_EQ(g_live_refs, 0u);
}

i64 Fionread(u32 fd, i32* n)
{
    *n = -1;
    return DoIoctl(fd, kFionread, Addr(n));
}

void TestFionread()
{
    i32 n = 0;
    // Either end of a pipe reports what is queued.
    for (const u8 state : {u8{3}, u8{4}})
    {
        Reset();
        Open(4, state, 7);
        EXPECT_EQ(Fionread(4, &n), 0);
        EXPECT_EQ(n, 5);
    }
    // A file and a memfd: the live size minus the position.
    for (const u8 state : {u8{2}, u8{14}})
    {
        Reset();
        Open(4, state, 0);
        g_file_size = 10;
        g_offset[4] = 4;
        EXPECT_EQ(Fionread(4, &n), 0);
        EXPECT_EQ(n, 6);
        g_offset[4] = 11; // past the end: nothing to read
        EXPECT_EQ(Fionread(4, &n), 0);
        EXPECT_EQ(n, 0);
        g_file_size = 0x100000000ull; // the count is an int
        g_offset[4] = 0;
        EXPECT_EQ(Fionread(4, &n), 0);
        EXPECT_EQ(n, 0x7FFFFFFF);
    }
    // inotify: the size of the queued records.
    Reset();
    Open(4, 10, 2);
    EXPECT_EQ(Fionread(4, &n), 0);
    EXPECT_EQ(n, 48);
    // No byte count: eventfd, timerfd, epoll, directory, /dev/zero.
    for (const u8 state : {u8{5}, u8{7}, u8{9}, u8{11}})
    {
        Reset();
        Open(4, state, 0);
        EXPECT_EQ(Fionread(4, &n), kENOTTY);
        EXPECT_EQ(n, -1);
    }
    Reset();
    Open(4, 2, 0);
    g_fds[4].vfs_backing = core::Process::kLinuxFdBackingVirtualDev;
    g_fds[4].vfs_subkind = 2;
    EXPECT_EQ(Fionread(4, &n), kENOTTY);
    // The serial tty never has input.
    EXPECT_EQ(Fionread(0, &n), 0);
    EXPECT_EQ(n, 0);
    // A bad pointer.
    Reset();
    Open(4, 3, 7);
    g_faulty_user = true;
    EXPECT_EQ(Fionread(4, &n), kEFAULT);
    EXPECT_EQ(g_live_refs, 0u);
}

void TestTtyUnchanged()
{
    Reset();
    u8 termios[36] = {};
    EXPECT_EQ(DoIoctl(1, kTcgets, Addr(termios)), 0);
    Open(4, 6, 0);
    EXPECT_EQ(DoIoctl(4, kTcgets, Addr(termios)), kENOTTY);
    EXPECT_EQ(g_live_refs, 0u);
}
} // namespace

int main()
{
    TestFionbio();
    TestCloexec();
    TestFionread();
    TestTtyUnchanged();
    return duetos_host_test::finish_main("linux_ioctl_generic");
}
