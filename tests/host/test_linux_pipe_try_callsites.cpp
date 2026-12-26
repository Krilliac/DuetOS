// Deep-pass triage B26 follow-up (fu-net): the remaining Linux O_NONBLOCK pipe
// call sites decide would-block inside the pipe pool (ipc::PipeTry*) and
// never park. Compiled verbatim from the production sources via
// host_kernel_function:
//   syscall_io.cpp     - DoRead      (state-3 pipe-read arm)
//   pidfd_splice.cpp   - DoSplice / DoTee / DoVmsplice
//
// Before the fix each arm probed PipeReadReady / PipeWriteReady and then made
// the blocking call, so a competitor that drained or filled the ring between
// the probe and the transfer parked an O_NONBLOCK caller. The fake pipe pool
// below reproduces that window: with `g_competitor` set, a readiness probe
// reports the current state and then a competing task drains (read probe) or
// fills (write probe) the probed ring. A blocking transfer that would park is
// counted in `g_blocking_parks` and returns the cancelled-wait code; a
// PipeTry* transfer returns kPipeErrWouldBlock there. The pool's own lock-held
// would-block decision is covered by tests/host/test_pipe_wake_nonblock.cpp;
// DoWrite and sendfile by tests/host/test_linux_tty_serial_cap_deep.cpp.

#include "host_test_helper.h"

#include "ipc/pipe_pool.h"
#include "log/klog.h"
#include "proc/process.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/fanotify.h"
#include "subsystems/linux/inotify.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/syscall_async_io.h"
#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/syscall_pipe.h"
#include "subsystems/linux/syscall_socket.h"
#include "util/nospec.h"

#include <cstdint>
#include <cstring>
#include <string>

namespace
{
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u32 kFakeRingCap = 16;

struct FakePipe
{
    std::string ring;
    bool writers = true; // a write end is still open
    bool readers = true; // a read end is still open
};

FakePipe g_pipes[2]; // pool indices 7 and 8
duetos::core::Process g_proc{};
u8 g_fd_state[16] = {};       // LinuxFd::state per fd (3 = pipe read, 4 = pipe write)
u32 g_fd_pipe[16] = {};       // pool index behind a pipe fd
u32 g_fd_status[16] = {};     // per-fd status flags (O_NONBLOCK = 0x800)
bool g_read_nonblock = false; // SnapshotAcquiredNonblocking result (DoRead)
bool g_competitor = false;    // a competitor acts right after each readiness probe
u32 g_blocking_parks = 0;     // blocking transfers that would have parked
u32 g_try_calls = 0;          // PipeTry* transfers issued
u32 g_probe_calls = 0;        // PipeReadReady / PipeWriteReady probes
// w3s-b4 (triage B-S8): socket fd reads need kCapNet.
bool g_has_net = false; // the fake caller holds kCapNet
u32 g_socket_reads = 0; // SocketFdRead calls that reached the socket layer
u64 g_net_denials = 0;  // RecordSandboxDenial(kCapNet) calls

FakePipe* PipeAt(u32 idx)
{
    return (idx == 7 || idx == 8) ? &g_pipes[idx - 7] : nullptr;
}
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCap(const Process* process, Cap cap)
{
    return process != nullptr && cap == kCapNet && g_has_net;
}
u64 RecordSandboxDenial(Cap cap)
{
    if (cap == kCapNet)
        ++g_net_denials;
    return g_net_denials;
}
bool ShouldLogDenial(u64)
{
    return false;
}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
bool LinuxFdAcquire(Process* p, u32 fd, u8 expected_state, LinuxFdAcquired* acquired)
{
    (void)expected_state;
    if (p == nullptr || fd >= 16 || g_fd_state[fd] == 0 || acquired == nullptr)
        return false;
    *acquired = LinuxFdAcquired{};
    acquired->snapshot.state = g_fd_state[fd];
    acquired->snapshot.first_cluster = g_fd_pipe[fd];
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired* acquired)
{
    if (acquired != nullptr)
        *acquired = LinuxFdAcquired{};
}
u32 LinuxFdGetStatusFlags(const Process*, u32 fd)
{
    return (fd < 16) ? g_fd_status[fd] : 0;
}
} // namespace duetos::core

namespace duetos::mm
{
bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    if (kernel_dst == nullptr || user_src == nullptr)
        return false;
    std::memcpy(kernel_dst, user_src, static_cast<std::size_t>(len));
    return true;
}
} // namespace duetos::mm

namespace duetos::ipc
{
namespace
{
i64 FakeRead(u32 idx, u64 user_dst, u64 len, bool nonblocking)
{
    FakePipe* p = PipeAt(idx);
    if (p == nullptr || len == 0)
        return 0;
    if (nonblocking)
        ++g_try_calls;
    if (p->ring.empty())
    {
        if (!p->writers)
            return 0;
        if (nonblocking)
            return kPipeErrWouldBlock;
        ++g_blocking_parks;
        return kPipeErrInterrupted;
    }
    const u64 n = (len < p->ring.size()) ? len : p->ring.size();
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(user_dst)), p->ring.data(),
                static_cast<std::size_t>(n));
    p->ring.erase(0, static_cast<std::size_t>(n));
    return static_cast<i64>(n);
}

i64 FakeWrite(u32 idx, u64 user_src, u64 len, bool nonblocking)
{
    FakePipe* p = PipeAt(idx);
    if (p == nullptr || len == 0)
        return 0;
    if (nonblocking)
        ++g_try_calls;
    if (!p->readers)
        return kPipeErrBrokenPipe;
    if (p->ring.size() >= kFakeRingCap)
    {
        if (nonblocking)
            return kPipeErrWouldBlock;
        ++g_blocking_parks;
        return kPipeErrInterrupted;
    }
    const u64 room = kFakeRingCap - p->ring.size();
    const u64 n = (len < room) ? len : room;
    p->ring.append(reinterpret_cast<const char*>(static_cast<std::uintptr_t>(user_src)), static_cast<std::size_t>(n));
    return static_cast<i64>(n);
}

i64 FakeMove(u32 dst_idx, u32 src_idx, u64 len, bool consume, bool nonblocking)
{
    FakePipe* dst = PipeAt(dst_idx);
    FakePipe* src = PipeAt(src_idx);
    if (dst == nullptr || src == nullptr || len == 0)
        return 0;
    if (nonblocking)
        ++g_try_calls;
    if (!dst->readers)
        return kPipeErrBrokenPipe;
    const bool src_empty = src->ring.empty();
    if (src_empty && !src->writers)
        return 0;
    if (src_empty || dst->ring.size() >= kFakeRingCap)
    {
        if (nonblocking)
            return kPipeErrWouldBlock;
        ++g_blocking_parks;
        return kPipeErrInterrupted;
    }
    u64 n = (len < src->ring.size()) ? len : src->ring.size();
    const u64 room = kFakeRingCap - dst->ring.size();
    if (n > room)
        n = room;
    dst->ring.append(src->ring, 0, static_cast<std::size_t>(n));
    if (consume)
        src->ring.erase(0, static_cast<std::size_t>(n));
    return static_cast<i64>(n);
}
} // namespace

i64 PipeRead(u32 idx, u64 user_dst, u64 len)
{
    return FakeRead(idx, user_dst, len, false);
}
i64 PipeTryRead(u32 idx, u64 user_dst, u64 len)
{
    return FakeRead(idx, user_dst, len, true);
}
i64 PipeWrite(u32 idx, u64 user_src, u64 len)
{
    return FakeWrite(idx, user_src, len, false);
}
i64 PipeTryWrite(u32 idx, u64 user_src, u64 len)
{
    return FakeWrite(idx, user_src, len, true);
}
i64 PipeSpliceFromPipe(u32 dst_idx, u32 src_idx, u64 len)
{
    return FakeMove(dst_idx, src_idx, len, true, false);
}
i64 PipeTrySpliceFromPipe(u32 dst_idx, u32 src_idx, u64 len)
{
    return FakeMove(dst_idx, src_idx, len, true, true);
}
i64 PipeTeeFromPipe(u32 dst_idx, u32 src_idx, u64 len)
{
    return FakeMove(dst_idx, src_idx, len, false, false);
}
i64 PipeTryTeeFromPipe(u32 dst_idx, u32 src_idx, u64 len)
{
    return FakeMove(dst_idx, src_idx, len, false, true);
}
// The probe sees the ring as it is; a competitor then drains it before the
// caller's transfer runs (the TOCTOU window the PipeTry* calls close).
bool PipeReadReady(u32 idx)
{
    ++g_probe_calls;
    FakePipe* p = PipeAt(idx);
    if (p == nullptr)
        return false;
    const bool ready = !p->ring.empty() || !p->writers;
    if (g_competitor)
        p->ring.clear();
    return ready;
}
// The probe sees free space; a competitor then fills the ring.
bool PipeWriteReady(u32 idx)
{
    ++g_probe_calls;
    FakePipe* p = PipeAt(idx);
    if (p == nullptr)
        return false;
    const bool ready = p->ring.size() < kFakeRingCap || !p->readers;
    if (g_competitor)
        p->ring.resize(kFakeRingCap, 'C');
    return ready;
}
} // namespace duetos::ipc

namespace duetos::subsystems::linux::internal
{
// The other DoRead arms are not under test; they answer a fixed value.
void LinuxPollEventWake() {}
i64 EventfdRead(u32, u64, u64, bool nonblocking)
{
    return nonblocking ? kEAGAIN : 8;
}
i64 SocketFdRead(u32, u64, u64 len, bool)
{
    ++g_socket_reads;
    return static_cast<i64>(len);
}
i64 TimerfdRead(u32, u64, u64, bool)
{
    return kEINVAL;
}
i64 SignalfdRead(u32, u64, u64, bool)
{
    return kEINVAL;
}
i64 InotifyRead(u32, u64, u64, bool)
{
    return kEINVAL;
}
i64 FanotifyRead(u32, u64, u64, bool)
{
    return kEINVAL;
}

namespace
{
// pidfd_splice.cpp's file-local fd-table bound and acquisition guard.
constexpr u32 kLinuxFdCap = 16;

struct ScopedLinuxFdAcquired
{
    core::LinuxFdAcquired* acquired;

    explicit ScopedLinuxFdAcquired(core::LinuxFdAcquired* value) : acquired(value) {}

    ~ScopedLinuxFdAcquired()
    {
        if (acquired != nullptr)
            core::LinuxFdAcquiredRelease(acquired);
    }

    ScopedLinuxFdAcquired(const ScopedLinuxFdAcquired&) = delete;
    ScopedLinuxFdAcquired& operator=(const ScopedLinuxFdAcquired&) = delete;
};

bool SnapshotAcquiredNonblocking(const core::LinuxFdAcquired&, bool* nonblocking_out)
{
    *nonblocking_out = g_read_nonblock;
    return true;
}
i64 ReadMemfdAcquired(core::LinuxFdAcquired* acquired, u64, u64 len, bool, u64 position, void* kernel_dst = nullptr)
{
    core::LinuxFdAcquiredRelease(acquired);
    if (kernel_dst == nullptr)
        return kEINVAL;
    std::memset(kernel_dst, static_cast<int>(position), static_cast<std::size_t>(len));
    return static_cast<i64>(len);
}
i64 ReadRegularAcquired(core::Process*, u32, core::LinuxFdAcquired* acquired, u64, u64, bool, u64, void* = nullptr)
{
    core::LinuxFdAcquiredRelease(acquired);
    return kEINVAL;
}
#include "lptc_socket_fd_gate.inc"
#include "lptc_sendfile_read.inc"
} // namespace

#include "lptc_do_read.inc"
#include "lptc_do_splice.inc"
#include "lptc_do_tee.inc"
#include "lptc_do_vmsplice.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos;
using namespace duetos::subsystems::linux;
using namespace duetos::subsystems::linux::internal;
using duetos::ipc::kPipeErrInterrupted;
using duetos::ipc::kPipeErrWouldBlock;

constexpr i64 kEAGAIN = -11;
constexpr u32 kONonblock = 0x800;

// fd 3 = read end of pipe 7, fd 4 = write end of pipe 8, fd 5 = read end of
// pipe 8, fd 6 = write end of pipe 7.
void Reset()
{
    for (FakePipe& p : g_pipes)
        p = FakePipe{};
    for (u32 fd = 0; fd < 16; ++fd)
    {
        g_fd_state[fd] = 0;
        g_fd_pipe[fd] = 0;
        g_fd_status[fd] = 0;
    }
    g_fd_state[3] = 3;
    g_fd_pipe[3] = 7;
    g_fd_state[4] = 4;
    g_fd_pipe[4] = 8;
    g_fd_state[5] = 3;
    g_fd_pipe[5] = 8;
    g_fd_state[6] = 4;
    g_fd_pipe[6] = 7;
    g_read_nonblock = false;
    g_competitor = false;
    g_blocking_parks = 0;
    g_try_calls = 0;
    g_probe_calls = 0;
    g_has_net = false;
    g_socket_reads = 0;
    g_net_denials = 0;
}

u64 Addr(const void* p)
{
    return reinterpret_cast<u64>(p);
}

void TestDoReadPipeArm()
{
    char buf[8] = {};

    // O_NONBLOCK, data present, a competitor would drain after any probe: the
    // call must never park (old probe-then-PipeRead parked here).
    Reset();
    g_pipes[0].ring = "abc";
    g_read_nonblock = true;
    g_competitor = true;
    const i64 got = DoRead(3, Addr(buf), sizeof(buf));
    EXPECT_EQ(g_blocking_parks, 0u);
    EXPECT_TRUE(got == 3 || got == kEAGAIN);
    EXPECT_TRUE(g_try_calls >= 1u);

    // O_NONBLOCK on an empty ring with a writer left: -EAGAIN, no park.
    Reset();
    g_read_nonblock = true;
    EXPECT_EQ(DoRead(3, Addr(buf), sizeof(buf)), kPipeErrWouldBlock);
    EXPECT_EQ(g_blocking_parks, 0u);

    // EOF still wins over would-block once every writer is gone.
    Reset();
    g_read_nonblock = true;
    g_pipes[0].writers = false;
    EXPECT_EQ(DoRead(3, Addr(buf), sizeof(buf)), 0);

    // O_NONBLOCK with data: delivers it.
    Reset();
    g_read_nonblock = true;
    g_pipes[0].ring = "xy";
    EXPECT_EQ(DoRead(3, Addr(buf), sizeof(buf)), 2);
    EXPECT_EQ(std::memcmp(buf, "xy", 2), 0);

    // A blocking fd keeps the blocking path (parks on an empty ring).
    Reset();
    EXPECT_EQ(DoRead(3, Addr(buf), sizeof(buf)), kPipeErrInterrupted);
    EXPECT_EQ(g_blocking_parks, 1u);
    EXPECT_EQ(g_try_calls, 0u);
}

void TestDoSpliceArm()
{
    // SPLICE_F_NONBLOCK with src data at the probe, drained by a competitor
    // before the transfer: -EAGAIN, never a park.
    Reset();
    g_pipes[0].ring = "data";
    g_competitor = true;
    EXPECT_EQ(DoSplice(3, 0, 4, 0, 4, kLinuxSpliceFlagNonblock), kEAGAIN);
    EXPECT_EQ(g_blocking_parks, 0u);

    // O_NONBLOCK on the output fd, dst filled by a competitor after the probe.
    Reset();
    g_pipes[0].ring = "data";
    g_fd_status[4] = kONonblock;
    g_competitor = true;
    EXPECT_EQ(DoSplice(3, 0, 4, 0, 4, 0), kEAGAIN);
    EXPECT_EQ(g_blocking_parks, 0u);

    // Non-blocking with room: the bytes move.
    Reset();
    g_pipes[0].ring = "data";
    EXPECT_EQ(DoSplice(3, 0, 4, 0, 4, kLinuxSpliceFlagNonblock), 4);
    EXPECT_TRUE(g_pipes[1].ring == "data");
    EXPECT_TRUE(g_pipes[0].ring.empty());
    EXPECT_EQ(g_try_calls, 1u);

    // Blocking splice keeps the blocking path.
    Reset();
    EXPECT_EQ(DoSplice(3, 0, 4, 0, 4, 0), kPipeErrInterrupted);
    EXPECT_EQ(g_blocking_parks, 1u);
    EXPECT_EQ(g_try_calls, 0u);
}

void TestDoTeeArm()
{
    Reset();
    g_pipes[0].ring = "tee!";
    g_competitor = true;
    EXPECT_EQ(DoTee(3, 4, 4, kLinuxSpliceFlagNonblock), kEAGAIN);
    EXPECT_EQ(g_blocking_parks, 0u);

    Reset();
    g_pipes[0].ring = "tee!";
    g_fd_status[3] = kONonblock;
    g_competitor = true;
    EXPECT_EQ(DoTee(3, 4, 4, 0), kEAGAIN);
    EXPECT_EQ(g_blocking_parks, 0u);

    // Non-blocking with room: copied, src left intact.
    Reset();
    g_pipes[0].ring = "tee!";
    EXPECT_EQ(DoTee(3, 4, 4, kLinuxSpliceFlagNonblock), 4);
    EXPECT_TRUE(g_pipes[1].ring == "tee!");
    EXPECT_TRUE(g_pipes[0].ring == "tee!");

    Reset();
    EXPECT_EQ(DoTee(3, 4, 4, 0), kPipeErrInterrupted);
    EXPECT_EQ(g_blocking_parks, 1u);
}

void TestDoVmspliceArms()
{
    char seg_a[12];
    char seg_b[12];
    std::memset(seg_a, 'a', sizeof(seg_a));
    std::memset(seg_b, 'b', sizeof(seg_b));
    u64 iov[4] = {Addr(seg_a), sizeof(seg_a), Addr(seg_b), sizeof(seg_b)};

    // Write end, SPLICE_F_NONBLOCK, competitor fills after any probe: no park.
    Reset();
    g_competitor = true;
    const i64 w = DoVmsplice(6, Addr(iov), 1, kLinuxSpliceFlagNonblock);
    EXPECT_EQ(g_blocking_parks, 0u);
    EXPECT_TRUE(w == static_cast<i64>(sizeof(seg_a)) || w == kEAGAIN);

    // Write end, O_NONBLOCK, ring full: -EAGAIN, no park.
    Reset();
    g_pipes[0].ring.assign(kFakeRingCap, 'F');
    g_fd_status[6] = kONonblock;
    EXPECT_EQ(DoVmsplice(6, Addr(iov), 2, 0), kPipeErrWouldBlock);
    EXPECT_EQ(g_blocking_parks, 0u);

    // Write end, non-blocking, room for 16 of the 24 bytes: a partial count,
    // not a park and not an error.
    Reset();
    EXPECT_EQ(DoVmsplice(6, Addr(iov), 2, kLinuxSpliceFlagNonblock), static_cast<i64>(kFakeRingCap));
    EXPECT_EQ(g_blocking_parks, 0u);
    EXPECT_EQ(g_pipes[0].ring.size(), static_cast<std::size_t>(kFakeRingCap));

    // Read end, non-blocking, empty ring: -EAGAIN, no park.
    char out_a[8] = {};
    u64 riov[2] = {Addr(out_a), sizeof(out_a)};
    Reset();
    g_fd_status[3] = kONonblock;
    EXPECT_EQ(DoVmsplice(3, Addr(riov), 1, 0), kPipeErrWouldBlock);
    EXPECT_EQ(g_blocking_parks, 0u);

    // Read end, non-blocking, competitor drains after any probe: no park.
    Reset();
    g_pipes[0].ring = "rd";
    g_competitor = true;
    const i64 r = DoVmsplice(3, Addr(riov), 1, kLinuxSpliceFlagNonblock);
    EXPECT_EQ(g_blocking_parks, 0u);
    EXPECT_TRUE(r == 2 || r == kEAGAIN);

    // Read end, blocking: keeps the blocking path.
    Reset();
    EXPECT_EQ(DoVmsplice(3, Addr(riov), 1, 0), kPipeErrInterrupted);
    EXPECT_EQ(g_blocking_parks, 1u);
    EXPECT_EQ(g_try_calls, 0u);
}

// sendfile takes a memfd as its input, like any file with a position.
void TestSendfileReadsMemfd()
{
    u8 out[4] = {};
    Reset();
    g_fd_state[7] = 14;
    EXPECT_EQ(SendfileReadRegular(core::CurrentProcess(), 7, out, sizeof(out), true, 9), 4);
    EXPECT_EQ(out[3], 9);
}

// An eventfd read gets O_NONBLOCK from the description, however it was set.
void TestDoReadEventfdArm()
{
    char buf[8] = {};
    Reset();
    g_fd_state[7] = 5;
    EXPECT_EQ(DoRead(7, Addr(buf), sizeof(buf)), 8);
    g_read_nonblock = true;
    EXPECT_EQ(DoRead(7, Addr(buf), sizeof(buf)), kEAGAIN);
}

// B-S8: read() (and readv / io_uring READ, which funnel through DoRead) on a
// socket fd needs kCapNet, like every native SYS_SOCKET_OP.
void TestDoReadSocketArmNeedsNetCap()
{
    char buf[8] = {};
    Reset();
    g_fd_state[7] = 6;
    EXPECT_EQ(DoRead(7, Addr(buf), sizeof(buf)), kEACCES);
    EXPECT_EQ(g_socket_reads, 0u);
    EXPECT_EQ(g_net_denials, 1ull);

    Reset();
    g_fd_state[7] = 6;
    g_has_net = true;
    EXPECT_EQ(DoRead(7, Addr(buf), sizeof(buf)), static_cast<i64>(sizeof(buf)));
    EXPECT_EQ(g_socket_reads, 1u);
    EXPECT_EQ(g_net_denials, 0ull);
}

} // namespace

int main()
{
    TestDoReadPipeArm();
    TestSendfileReadsMemfd();
    TestDoReadEventfdArm();
    TestDoReadSocketArmNeedsNetCap();
    TestDoSpliceArm();
    TestDoTeeArm();
    TestDoVmspliceArms();
    return duetos_host_test::finish_main("linux_pipe_try_callsites");
}
