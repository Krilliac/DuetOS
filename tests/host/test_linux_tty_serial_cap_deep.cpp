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
std::string g_pipe; // bytes that reached the fake pipe
duetos::core::CapSet g_caps{};
u64 g_denials = 0;
duetos::core::Cap g_last_denied = duetos::core::kCapNone;
duetos::core::Process g_proc{};
u8 g_fd_state[16] = {};    // LinuxFd::state per fd
bool g_fd_devtty[16] = {}; // state-2 fd open on /dev/tty (VirtualDev subkind 5)
u32 g_sendfile_reads = 0;  // SendfileReadRegular calls
u32 g_regular_writes = 0;  // WriteRegularAcquired calls
} // namespace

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
i64 PipeWrite(u32 idx, u64 user_src, u64 len)
{
    if (idx != 7)
        return -9;
    g_pipe.append(reinterpret_cast<const char*>(user_src), static_cast<std::size_t>(len));
    return static_cast<i64>(len);
}
i64 PipeWriteKernel(u32 idx, const u8* src, u64 len)
{
    if (idx != 7)
        return -9;
    g_pipe.append(reinterpret_cast<const char*>(src), static_cast<std::size_t>(len));
    return static_cast<i64>(len);
}
bool PipeWriteReady(u32)
{
    return true;
}
} // namespace duetos::ipc

namespace duetos::subsystems::linux::internal
{
void LinuxPollEventWake() {}
i64 EventfdWrite(u32, u64, u64 len)
{
    return static_cast<i64>(len);
}
i64 SocketFdWrite(u32, u64, u64 len, bool)
{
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
    *nonblocking_out = false;
    return true;
}
i64 WriteMemfdAcquired(core::LinuxFdAcquired* acquired, u64, u64 len, bool, u64)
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
    return duetos_host_test::finish_main("linux_tty_serial_cap_deep");
}
