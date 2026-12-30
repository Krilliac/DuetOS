// Deep-pass B-S19 (+ review follow-up): every Linux path that writes guest
// bytes to COM1 carries the native SYS_WRITE kCapSerialConsole gate, and
// sendfile honours what fd 1/2 actually are. Compiled verbatim from the
// production sources via host_kernel_function:
//   syscall_io.cpp   - LinuxTtySerialWriteAllowed (the shared gate)
//                    - LinuxTtyWriteToSerial      (DoWrite's state-1 arm)
//                    - DoWrite                    (fd dispatch)
//                    - SendfileOutIsReservedTty / SendfileWriteChunk / DoSendfile
//   syscall_file.cpp - LinuxWriteVirtualFile      (/dev/tty)
//
// COM1 is the kernel log and audit channel. Before the fix a Linux ELF with an
// empty cap set could write anything there through fd 1/2, sendfile(1, ...)
// or /dev/tty (forged "[sys] ..." lines, or a flood), while a native PE in the
// same sandbox got -EACCES from SYS_WRITE. Also, sendfile to fd 1/2 always
// went to COM1, even when stdout had been redirected to a pipe.
//
// The fd table, pipes, regular-file I/O and the cap set are recording fakes.
// (The real open("/dev/tty") + write path also runs in the linux QEMU smoke:
// kernel/subsystems/linux/ring3_smoke.cpp linux-devtty-deny / -allow.)

#include "host_test_helper.h"

#include "ipc/pipe_pool.h"
#include "log/klog.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/linux_tty_gate.h"
#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/syscall_pipe.h"
#include "subsystems/linux/syscall_socket.h"
#include "util/nospec.h"

#include <cstring>
#include <string>

namespace
{
using duetos::u32;
using duetos::u64;
using duetos::u8;

std::string g_serial;
u32 g_serial_without_window = 0; // guest writes that keep interrupts off throughout
std::string g_pipe;              // bytes that reached the fake pipe
duetos::core::CapSet g_caps{};
u64 g_denials = 0;
duetos::core::Cap g_last_denied = duetos::core::kCapNone;
duetos::core::Process g_proc{};
u8 g_fd_state[16] = {};    // LinuxFd::state per fd
bool g_fd_devtty[16] = {}; // state-2 fd open on /dev/tty (VirtualDev subkind 5)
u32 g_sendfile_reads = 0;  // SendfileReadRegular calls
u32 g_regular_writes = 0;  // WriteRegularAcquired calls
// w3a-h3 (triage B26): O_NONBLOCK pipe writes must not park.
bool g_fd_nonblock = false; // SnapshotAcquiredNonblocking result
bool g_pipe_full = false;   // the fake ring has no free space
bool g_competitor = false;  // a competing writer fills the ring on the next probe
u32 g_blocking_parks = 0;   // blocking PipeWrite* calls that hit a full ring
// w3s-b4 (triage B-S8): socket fd writes need kCapNet.
u32 g_socket_writes = 0; // SocketFdWrite calls that reached the socket layer
u64 g_socket_room = 0;   // bytes sendfile may still give to the socket
bool g_socket_nonblock = false;
duetos::i64 g_socket_error = 0; // the answer once the room is used up
// d-linux-files: an input that never ends (/dev/zero). The reader gives up
// after g_endless_cap chunks so that a loop without a bound fails, not hangs.
bool g_endless = false;
u32 g_endless_cap = 0;
u32 g_kill_after = 0;   // reads after which the task is being killed (0 = never)
u32 g_signal_after = 0; // reads after which a signal is deliverable (0 = never)
u32 g_yields = 0;
} // namespace

namespace duetos::sched
{
bool SchedCurrentTaskKillPending()
{
    return g_kill_after != 0 && g_sendfile_reads >= g_kill_after;
}
void SchedYield()
{
    ++g_yields;
}
} // namespace duetos::sched

namespace duetos::subsystems::linux::internal
{
bool LinuxWaitInterrupted(core::Process*)
{
    return g_signal_after != 0 && g_sendfile_reads >= g_signal_after;
}
} // namespace duetos::subsystems::linux::internal

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (s != nullptr)
        g_serial += s;
}
void SerialWriteHex(u64 value)
{
    (void)value;
    g_serial += "<hex>";
}
void SerialWriteN(const char* data, u64 len)
{
    ++g_serial_without_window;
    g_serial.append(data, static_cast<std::size_t>(len));
}
// The entry that opens an interrupt window between slices (a Linux syscall
// runs with IF=0); every guest write must use it.
void SerialWriteFromTask(const char* data, u64 len)
{
    g_serial.append(data, static_cast<std::size_t>(len));
}
} // namespace duetos::arch

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCap(const Process* process, Cap cap)
{
    return process != nullptr && CapSetHas(g_caps, cap);
}
u64 RecordSandboxDenial(Cap cap)
{
    g_last_denied = cap;
    return ++g_denials;
}
bool ShouldLogDenial(u64 denial_index)
{
    return denial_index == 1;
}
const char* CapName(Cap c)
{
    return (c == kCapSerialConsole) ? "SerialConsole" : "?";
}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
bool LinuxFdAcquire(Process* p, u32 fd, u8 expected_state, LinuxFdAcquired* acquired)
{
    (void)expected_state;
    if (p == nullptr || fd >= 16 || g_fd_state[fd] == 0 || acquired == nullptr)
        return false;
    *acquired = LinuxFdAcquired{};
    acquired->snapshot.state = g_fd_state[fd];
    acquired->snapshot.first_cluster = 7; // pipe index for state 4
    if (g_fd_devtty[fd])
    {
        acquired->snapshot.vfs_backing = Process::kLinuxFdBackingVirtualDev;
        acquired->snapshot.vfs_subkind = 5;
    }
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired* acquired)
{
    if (acquired != nullptr)
        *acquired = LinuxFdAcquired{};
}
} // namespace duetos::core

namespace duetos::subsystems::linux::internal
{
// sendfile asks lseek(SEEK_CUR) for a NULL-offset input position (w3u-bc
// B29); the fake input file here is a stream, read in place.
i64 DoLseek(u64, i64, u64)
{
    return kESPIPE;
}
} // namespace duetos::subsystems::linux::internal

namespace duetos::mm
{
bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    if (kernel_dst == nullptr || user_src == nullptr)
        return false;
    std::memcpy(kernel_dst, user_src, static_cast<std::size_t>(len));
    return true;
}
bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (user_dst == nullptr || kernel_src == nullptr)
        return false;
    std::memcpy(user_dst, kernel_src, static_cast<std::size_t>(len));
    return true;
}
} // namespace duetos::mm

namespace duetos::ipc
{
namespace
{
// A full ring is where the real blocking call parks; record it and return the
// interrupted code a cancelled wait would produce.
i64 FakePipeWrite(u32 idx, const char* src, u64 len, bool nonblocking)
{
    if (idx != 7)
        return -9;
    if (g_pipe_full)
    {
        if (nonblocking)
            return kPipeErrWouldBlock;
        ++g_blocking_parks;
        return kPipeErrInterrupted;
    }
    g_pipe.append(src, static_cast<std::size_t>(len));
    return static_cast<i64>(len);
}
} // namespace
i64 PipeWrite(u32 idx, u64 user_src, u64 len)
{
    return FakePipeWrite(idx, reinterpret_cast<const char*>(user_src), len, false);
}
i64 PipeWriteKernel(u32 idx, const u8* src, u64 len)
{
    return FakePipeWrite(idx, reinterpret_cast<const char*>(src), len, false);
}
i64 PipeTryWrite(u32 idx, u64 user_src, u64 len)
{
    return FakePipeWrite(idx, reinterpret_cast<const char*>(user_src), len, true);
}
i64 PipeTryWriteKernel(u32 idx, const u8* src, u64 len)
{
    return FakePipeWrite(idx, reinterpret_cast<const char*>(src), len, true);
}
// The probe sees free space; a competitor then fills the ring before the
// caller's transfer runs (the TOCTOU window).
bool PipeWriteReady(u32)
{
    const bool ready = !g_pipe_full;
    if (g_competitor)
        g_pipe_full = true;
    return ready;
}
} // namespace duetos::ipc

namespace duetos::subsystems::linux::internal
{
void LinuxPollEventWake() {}
i64 EventfdWrite(u32, u64, u64, bool nonblocking)
{
    return nonblocking ? -11 : 8;
}
i64 SocketFdSendKernel(u32, const u8*, u64 len, bool nonblocking)
{
    ++g_socket_writes;
    g_socket_nonblock = nonblocking;
    if (g_socket_room == 0 && g_socket_error != 0)
        return g_socket_error;
    const u64 taken = len < g_socket_room ? len : g_socket_room;
    g_socket_room -= taken;
    return static_cast<i64>(taken);
}
i64 SocketFdWrite(u32, u64, u64 len, bool)
{
    ++g_socket_writes;
    return static_cast<i64>(len);
}

namespace
{
// Same values as syscall_io.cpp's file-local constants.
constexpr u64 kLinuxIoMax = 4096;
constexpr i64 kSignedI64Max = static_cast<i64>(~u64(0) >> 1);
// syscall_file.cpp's /dev subkinds.
constexpr u8 kDevNull = 1;
constexpr u8 kDevZero = 2;
constexpr u8 kDevUrandom = 3;
constexpr u8 kDevRandom = 4;
constexpr u8 kDevTty = 5;

bool SnapshotAcquiredNonblocking(const core::LinuxFdAcquired&, bool* nonblocking_out)
{
    *nonblocking_out = g_fd_nonblock;
    return true;
}
i64 WriteMemfdAcquired(core::LinuxFdAcquired* acquired, u64, u64 len, bool, u64, bool = false, const void* = nullptr)
{
    core::LinuxFdAcquiredRelease(acquired);
    return static_cast<i64>(len);
}
i64 WriteRegularAcquired(core::Process*, u32, core::LinuxFdAcquired* acquired, u64, u64 len, bool, u64,
                         const void* = nullptr)
{
    ++g_regular_writes;
    core::LinuxFdAcquiredRelease(acquired);
    return static_cast<i64>(len);
}
// A 3-byte regular input file for sendfile.
i64 SendfileReadRegular(core::Process*, u64 fd, u8* kernel_dst, u64 len, bool, u64)
{
    ++g_sendfile_reads;
    if (g_endless)
        return (g_sendfile_reads > g_endless_cap) ? 0 : static_cast<i64>(len);
    if (fd != 5 || g_sendfile_reads > 1)
        return 0;
    const u64 n = (len < 3) ? len : 3;
    std::memcpy(kernel_dst, "abc", static_cast<std::size_t>(n));
    return static_cast<i64>(n);
}
} // namespace

#include "lts_tty_gate.inc"
namespace
{
#include "lts_socket_fd_gate.inc"
#include "lts_tty_write.inc"
#include "lts_sendfile_is_tty.inc"
#include "lts_sendfile_chunk.inc"
} // namespace
#include "lts_do_write.inc"
#include "lts_do_sendfile.inc"
#include "lts_write_virtual_file.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos;
using namespace duetos::subsystems::linux::internal;

void Reset(core::CapSet caps)
{
    g_caps = caps;
    g_serial.clear();
    g_pipe.clear();
    g_denials = 0;
    g_last_denied = core::kCapNone;
    g_proc.pid = 0x42;
    for (u8& s : g_fd_state)
        s = 0;
    for (bool& t : g_fd_devtty)
        t = false;
    g_fd_state[0] = 1;
    g_fd_state[1] = 1; // reserved tty
    g_fd_state[2] = 1;
    g_fd_state[5] = 2; // regular input file
    g_sendfile_reads = 0;
    g_regular_writes = 0;
    g_fd_nonblock = false;
    g_pipe_full = false;
    g_competitor = false;
    g_blocking_parks = 0;
    g_socket_writes = 0;
    g_endless = false;
    g_endless_cap = 0;
    g_kill_after = 0;
    g_signal_after = 0;
    g_yields = 0;
}

core::CapSet SerialOnly()
{
    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapSerialConsole);
    return caps;
}

u64 Addr(const void* p)
{
    return reinterpret_cast<u64>(p);
}

void TestDoWriteTtyCaplessDenied()
{
    Reset(core::CapSetEmpty());
    const char forged[] = "[sys] forged kernel line\n";
    EXPECT_EQ(DoWrite(1, Addr(forged), sizeof(forged) - 1), kEACCES);
    EXPECT_EQ(DoWrite(2, Addr(forged), sizeof(forged) - 1), kEACCES);
    // The guest bytes never reach COM1 (only the kernel's own denial record).
    EXPECT_TRUE(g_serial.find("forged") == std::string::npos);
    EXPECT_TRUE(g_serial.find("[linux] denied tty-write pid=") != std::string::npos);
    EXPECT_EQ(g_denials, 2ull);
    EXPECT_EQ(g_last_denied, core::kCapSerialConsole);
    // Second denial is counted but not logged (shared rate limit).
    EXPECT_EQ(g_serial.find("denied tty-write"), g_serial.rfind("denied tty-write"));
    // fd 0 stays -EBADF and is not a serial-cap denial.
    EXPECT_EQ(DoWrite(0, Addr(forged), 4), kEBADF);
    EXPECT_EQ(g_denials, 2ull);
}

void TestDoWriteTtyAllowedAndRedirect()
{
    Reset(SerialOnly());
    const char msg[] = "[exe] ok\n";
    EXPECT_EQ(DoWrite(1, Addr(msg), sizeof(msg) - 1), static_cast<i64>(sizeof(msg) - 1));
    EXPECT_EQ(g_serial, std::string("[exe] ok\n"));
    EXPECT_EQ(g_denials, 0ull);
    // Truncation and EFAULT behind the gate are unchanged.
    g_serial.clear();
    static char big[8192];
    std::memset(big, 'A', sizeof(big));
    EXPECT_EQ(DoWrite(1, Addr(big), sizeof(big)), 4096);
    EXPECT_EQ(g_serial.size(), static_cast<std::size_t>(4096));
    EXPECT_EQ(DoWrite(1, 0, 4), kEFAULT);

    // An eventfd write gets O_NONBLOCK from the description.
    u64 one = 1;
    g_fd_state[7] = 5;
    EXPECT_EQ(DoWrite(7, Addr(reinterpret_cast<const char*>(&one)), 8), 8);
    g_fd_nonblock = true;
    EXPECT_EQ(DoWrite(7, Addr(reinterpret_cast<const char*>(&one)), 8), -11);

    // A capless process whose stdout is a pipe writes to the pipe, ungated.
    Reset(core::CapSetEmpty());
    g_fd_state[1] = 4;
    EXPECT_EQ(DoWrite(1, Addr(msg), sizeof(msg) - 1), static_cast<i64>(sizeof(msg) - 1));
    EXPECT_EQ(g_pipe, std::string("[exe] ok\n"));
    EXPECT_TRUE(g_serial.empty());
    EXPECT_EQ(g_denials, 0ull);
}

void TestSendfileTtyCaplessDeniedBeforeRead()
{
    Reset(core::CapSetEmpty());
    EXPECT_EQ(DoSendfile(1, 5, 0, 3), kEACCES);
    // Refused before the first read: no input bytes consumed.
    EXPECT_EQ(g_sendfile_reads, 0u);
    EXPECT_TRUE(g_serial.find("abc") == std::string::npos);
    EXPECT_EQ(g_denials, 1ull);
}

// w2j: a /dev/tty out fd (state 2) is COM1 too; a capless caller is refused
// before sendfile reads (and so consumes) any input.
void TestSendfileDevTtyCaplessDeniedBeforeRead()
{
    Reset(core::CapSetEmpty());
    g_fd_state[6] = 2;
    g_fd_devtty[6] = true;
    EXPECT_EQ(DoSendfile(6, 5, 0, 3), kEACCES);
    EXPECT_EQ(g_sendfile_reads, 0u);
    EXPECT_EQ(g_regular_writes, 0u);
    EXPECT_EQ(g_denials, 1ull);

    // fd 1 redirected onto /dev/tty is gated the same way.
    Reset(core::CapSetEmpty());
    g_fd_state[1] = 2;
    g_fd_devtty[1] = true;
    EXPECT_EQ(DoSendfile(1, 5, 0, 3), kEACCES);
    EXPECT_EQ(g_sendfile_reads, 0u);

    // A cap holder passes the precheck; the write takes the regular path
    // (LinuxWriteVirtualFile behind WriteRegularAcquired).
    Reset(SerialOnly());
    g_fd_state[6] = 2;
    g_fd_devtty[6] = true;
    EXPECT_EQ(DoSendfile(6, 5, 0, 3), 3);
    EXPECT_EQ(g_regular_writes, 1u);
    EXPECT_EQ(g_denials, 0ull);

    // A plain regular-file out fd (state 2, not /dev/tty) is never gated.
    Reset(core::CapSetEmpty());
    g_fd_state[6] = 2;
    EXPECT_EQ(DoSendfile(6, 5, 0, 3), 3);
    EXPECT_EQ(g_denials, 0ull);
}

void TestSendfileHonoursRedirectedStdout()
{
    // Capless, stdout redirected to a pipe: bytes go to the pipe, not COM1,
    // and no denial is counted.
    Reset(core::CapSetEmpty());
    g_fd_state[1] = 4;
    EXPECT_EQ(DoSendfile(1, 5, 0, 3), 3);
    EXPECT_EQ(g_pipe, std::string("abc"));
    EXPECT_TRUE(g_serial.empty());
    EXPECT_EQ(g_denials, 0ull);

    // stdout redirected to a regular file: the regular write path.
    Reset(core::CapSetEmpty());
    g_fd_state[1] = 2;
    EXPECT_EQ(DoSendfile(1, 5, 0, 3), 3);
    EXPECT_EQ(g_regular_writes, 1u);
    EXPECT_TRUE(g_serial.empty());

    // Cap holder, reserved tty: COM1.
    Reset(SerialOnly());
    EXPECT_EQ(DoSendfile(1, 5, 0, 3), 3);
    EXPECT_EQ(g_serial, std::string("abc"));
}

void TestDevTtyVirtualFileGated()
{
    core::Process::LinuxFd snap{};
    snap.vfs_backing = core::Process::kLinuxFdBackingVirtualDev;
    snap.vfs_subkind = kDevTty;
    const char forged[] = "[sys] via /dev/tty\n";

    Reset(core::CapSetEmpty());
    EXPECT_EQ(LinuxWriteVirtualFile(&g_proc, snap, forged, sizeof(forged) - 1), kEACCES);
    EXPECT_TRUE(g_serial.find("via /dev/tty") == std::string::npos);
    EXPECT_EQ(g_denials, 1ull);

    Reset(SerialOnly());
    EXPECT_EQ(LinuxWriteVirtualFile(&g_proc, snap, forged, sizeof(forged) - 1), static_cast<i64>(sizeof(forged) - 1));
    EXPECT_EQ(g_serial, std::string("[sys] via /dev/tty\n"));

    // /dev/null stays open to everyone.
    Reset(core::CapSetEmpty());
    snap.vfs_subkind = kDevNull;
    EXPECT_EQ(LinuxWriteVirtualFile(&g_proc, snap, forged, 4), 4);
    EXPECT_EQ(g_denials, 0ull);
    (void)kDevZero;
    (void)kDevUrandom;
    (void)kDevRandom;
}

// w3a-h3 (triage B26): the O_NONBLOCK pipe arms of DoWrite and sendfile used
// to probe PipeWriteReady and then call the blocking PipeWrite*. A competing
// writer filling the ring in that gap parked the non-blocking caller. They now
// call PipeTryWrite*, which decides would-block under the pool lock.
void TestNonblockingPipeWriteNeverParks()
{
    const char msg[] = "xyz";

    // A competitor that would fill the ring right after any readiness probe.
    Reset(core::CapSetEmpty());
    g_fd_state[3] = 4;
    g_fd_nonblock = true;
    g_competitor = true;
    const i64 wrote = DoWrite(3, Addr(msg), 3);
    EXPECT_EQ(g_blocking_parks, 0u);
    EXPECT_TRUE(wrote == 3 || wrote == kEAGAIN);

    // Ring already full: -EAGAIN, no park.
    Reset(core::CapSetEmpty());
    g_fd_state[3] = 4;
    g_fd_nonblock = true;
    g_pipe_full = true;
    EXPECT_EQ(DoWrite(3, Addr(msg), 3), kEAGAIN);
    EXPECT_EQ(g_blocking_parks, 0u);

    // A blocking fd still takes the blocking path.
    Reset(core::CapSetEmpty());
    g_fd_state[3] = 4;
    g_pipe_full = true;
    EXPECT_EQ(DoWrite(3, Addr(msg), 3), kEINTR);
    EXPECT_EQ(g_blocking_parks, 1u);

    // sendfile's pipe out arm (SendfileWriteChunk) has the same contract.
    Reset(core::CapSetEmpty());
    g_fd_state[3] = 4;
    g_fd_nonblock = true;
    g_competitor = true;
    const i64 sent = DoSendfile(3, 5, 0, 3);
    EXPECT_EQ(g_blocking_parks, 0u);
    EXPECT_TRUE(sent == 3 || sent == kEAGAIN);

    Reset(core::CapSetEmpty());
    g_fd_state[3] = 4;
    g_fd_nonblock = true;
    g_pipe_full = true;
    EXPECT_EQ(SendfileWriteChunk(&g_proc, 3, reinterpret_cast<const u8*>(msg), 3), kEAGAIN);
    EXPECT_EQ(g_blocking_parks, 0u);
}

// B-S8: a socket fd carries no authority of its own. write() (and writev /
// io_uring WRITE, which funnel through DoWrite) on one needs kCapNet, like
// every native SYS_SOCKET_OP and every Linux socket-family syscall.
void TestSocketFdWriteNeedsNetCap()
{
    const char msg[] = "abc";
    Reset(SerialOnly());
    g_fd_state[3] = 6;
    EXPECT_EQ(DoWrite(3, Addr(msg), 3), kEACCES);
    EXPECT_EQ(g_socket_writes, 0u);
    EXPECT_EQ(g_denials, 1ull);
    EXPECT_TRUE(g_last_denied == core::kCapNet);

    core::CapSet net = core::CapSetEmpty();
    core::CapSetAdd(net, core::kCapNet);
    Reset(net);
    g_fd_state[3] = 6;
    EXPECT_EQ(DoWrite(3, Addr(msg), 3), 3);
    EXPECT_EQ(g_socket_writes, 1u);
    EXPECT_EQ(g_denials, 0ull);
}

// Sending a file to a connection is what sendfile is for.
void TestSendfileToSocket()
{
    core::CapSet net = core::CapSetEmpty();
    core::CapSetAdd(net, core::kCapNet);
    const auto start = [&](core::CapSet caps, u64 room, i64 error)
    {
        Reset(caps);
        g_fd_state[6] = 6;
        g_endless = true;
        g_endless_cap = 1000;
        g_socket_writes = 0;
        g_socket_room = room;
        g_socket_error = error;
    };
    // The socket takes 7000 of 9000 bytes: the count and the offset say so.
    start(net, 7000, 0);
    i64 offset = 100;
    EXPECT_EQ(DoSendfile(6, 5, reinterpret_cast<u64>(&offset), 9000), 7000);
    EXPECT_EQ(offset, 7100);
    EXPECT_EQ(g_socket_writes, 2u);
    EXPECT_FALSE(g_socket_nonblock);
    // Full or closed: the error only if nothing went before it.
    start(net, 0, kEAGAIN);
    g_fd_nonblock = true;
    EXPECT_EQ(DoSendfile(6, 5, reinterpret_cast<u64>(&offset), 9000), kEAGAIN);
    EXPECT_EQ(offset, 7100);
    EXPECT_TRUE(g_socket_nonblock);
    start(net, 4096, -32);
    EXPECT_EQ(DoSendfile(6, 5, reinterpret_cast<u64>(&offset), 9000), 4096);
    EXPECT_EQ(DoSendfile(6, 5, reinterpret_cast<u64>(&offset), 9000), -32);
    // Without kCapNet nothing reaches the socket layer.
    start(core::CapSetEmpty(), 7000, 0);
    EXPECT_EQ(DoSendfile(6, 5, 0, 9000), kEACCES);
    EXPECT_EQ(g_socket_writes, 0u);
    EXPECT_TRUE(g_last_denied == core::kCapNet);
}

// A memfd is as good an output as a file.
void TestSendfileToMemfd()
{
    Reset(core::CapSetEmpty());
    g_fd_state[6] = 14;
    EXPECT_EQ(DoSendfile(6, 5, 0, 3), 3);
}

// sendfile(/dev/null, /dev/zero, NULL, 2^63 - 1) by a program without any cap
// used to hold the CPU for ever: no bound, no look at a kill, no yield.
void TestSendfileIsBoundedAndInterruptible()
{
    constexpr u64 kHuge = 0x7FFFFFFFFFFFFFFFull;
    // Killed while the third chunk is copied: the call ends there.
    Reset(core::CapSetEmpty());
    g_fd_state[6] = 2;
    g_endless = true;
    g_endless_cap = 1000;
    g_kill_after = 3;
    EXPECT_EQ(DoSendfile(6, 5, 0, kHuge), 3 * 4096);
    EXPECT_EQ(g_sendfile_reads, 3u);

    // The same for a deliverable signal: the partial count is returned.
    Reset(core::CapSetEmpty());
    g_fd_state[6] = 2;
    g_endless = true;
    g_endless_cap = 1000;
    g_signal_after = 5;
    EXPECT_EQ(DoSendfile(6, 5, 0, kHuge), 5 * 4096);
    EXPECT_EQ(g_sendfile_reads, 5u);

    // Nobody interferes: one call moves at most MAX_RW_COUNT bytes and lets
    // other tasks run on the way.
    Reset(core::CapSetEmpty());
    g_fd_state[6] = 2;
    g_endless = true;
    g_endless_cap = 600000;
    EXPECT_EQ(DoSendfile(6, 5, 0, kHuge), 0x7FFFF000);
    EXPECT_TRUE(g_yields >= 0x7FFFF000u / 4096u / 16u);
}

void TestNullProcessDenied()
{
    Reset(core::CapSetTrusted());
    EXPECT_FALSE(LinuxTtySerialWriteAllowed(nullptr));
    EXPECT_EQ(g_denials, 1ull);
}

} // namespace

int main()
{
    TestDoWriteTtyCaplessDenied();
    TestDoWriteTtyAllowedAndRedirect();
    TestSendfileTtyCaplessDeniedBeforeRead();
    TestSendfileDevTtyCaplessDeniedBeforeRead();
    TestSendfileHonoursRedirectedStdout();
    TestDevTtyVirtualFileGated();
    TestNullProcessDenied();
    TestNonblockingPipeWriteNeverParks();
    TestSocketFdWriteNeedsNetCap();
    TestSendfileToSocket();
    TestSendfileToMemfd();
    EXPECT_EQ(g_serial_without_window, 0u);
    TestSendfileIsBoundedAndInterruptible();
    return duetos_host_test::finish_main("linux_tty_serial_cap_deep");
}
