// Deep-pass B-S19: Linux reserved-tty stdout/stderr writes must carry the same
// kCapSerialConsole gate as native SYS_WRITE. Compiles the tty write path
// verbatim from kernel/subsystems/linux/syscall_io.cpp via
// host_kernel_function:
//   - LinuxTtySerialWriteAllowed  (the gate shared by write(1/2) and
//                                  sendfile(out_fd=1/2))
//   - LinuxTtyWriteToSerial       (DoWrite's state-1 fd 1/2 arm)
//
// COM1 is the kernel log and audit channel. Before the fix a Linux ELF with an
// empty cap set could write anything there through fd 1/2 (forged
// "[sys] ..." / "[smoke] ... PASS" lines, or a flood), while a native PE in the
// same sandbox got -EACCES from SYS_WRITE. Now a capless caller gets -EACCES,
// nothing reaches the serial port, and the denial is counted.

#include "host_test_helper.h"

#include "log/klog.h"
#include "proc/process.h"
#include "subsystems/linux/syscall_internal.h"

#include <cstring>
#include <string>

namespace
{
using duetos::u64;

std::string g_serial;
duetos::core::CapSet g_caps{};
u64 g_denials = 0;
duetos::core::Cap g_last_denied = duetos::core::kCapNone;
duetos::core::Process g_proc{};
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

namespace duetos::subsystems::linux::internal
{
namespace
{
// Same value as syscall_io.cpp's file-local constant.
constexpr u64 kLinuxIoMax = 4096;
#include "lts_tty_gate.inc"
#include "lts_tty_write.inc"
} // namespace
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos;
using namespace duetos::subsystems::linux::internal;

void Reset(core::CapSet caps)
{
    g_caps = caps;
    g_serial.clear();
    g_denials = 0;
    g_last_denied = core::kCapNone;
    g_proc.pid = 0x42;
}

u64 Addr(const void* p)
{
    return reinterpret_cast<u64>(p);
}

void TestCaplessWriteDenied()
{
    Reset(core::CapSetEmpty());
    const char forged[] = "[sys] forged kernel line\n";
    EXPECT_EQ(LinuxTtyWriteToSerial(&g_proc, Addr(forged), sizeof(forged) - 1), kEACCES);
    // The guest bytes never reach COM1 (only the kernel's own denial record).
    EXPECT_TRUE(g_serial.find("forged") == std::string::npos);
    EXPECT_TRUE(g_serial.find("[linux] denied tty-write pid=") != std::string::npos);
    EXPECT_EQ(g_denials, 1ull);
    EXPECT_EQ(g_last_denied, core::kCapSerialConsole);

    // Second denial is still counted but not logged (shared rate limit).
    g_serial.clear();
    EXPECT_EQ(LinuxTtyWriteToSerial(&g_proc, Addr(forged), sizeof(forged) - 1), kEACCES);
    EXPECT_TRUE(g_serial.empty());
    EXPECT_EQ(g_denials, 2ull);
}

void TestSandboxProfileWithoutSerialDenied()
{
    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapFsRead);
    core::CapSetAdd(caps, core::kCapFsWrite);
    core::CapSetAdd(caps, core::kCapNet);
    Reset(caps);
    const char msg[] = "hello\n";
    EXPECT_EQ(LinuxTtyWriteToSerial(&g_proc, Addr(msg), sizeof(msg) - 1), kEACCES);
    EXPECT_TRUE(g_serial.find("hello") == std::string::npos);
    EXPECT_FALSE(LinuxTtySerialWriteAllowed(&g_proc)); // the sendfile gate agrees
}

void TestNullProcessDenied()
{
    Reset(core::CapSetTrusted());
    EXPECT_FALSE(LinuxTtySerialWriteAllowed(nullptr));
    EXPECT_EQ(g_denials, 1ull);
}

void TestSerialCapAllowed()
{
    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapSerialConsole);
    Reset(caps);
    const char msg[] = "[exe] ok\n";
    EXPECT_EQ(LinuxTtyWriteToSerial(&g_proc, Addr(msg), sizeof(msg) - 1), static_cast<i64>(sizeof(msg) - 1));
    EXPECT_EQ(g_serial, std::string("[exe] ok\n"));
    EXPECT_EQ(g_denials, 0ull);
    EXPECT_TRUE(LinuxTtySerialWriteAllowed(&g_proc));

    // Unchanged behaviour behind the gate: zero length, truncation, EFAULT.
    g_serial.clear();
    EXPECT_EQ(LinuxTtyWriteToSerial(&g_proc, Addr(msg), 0), 0);
    static char big[8192];
    std::memset(big, 'A', sizeof(big));
    EXPECT_EQ(LinuxTtyWriteToSerial(&g_proc, Addr(big), sizeof(big)), 4096);
    EXPECT_EQ(g_serial.size(), static_cast<std::size_t>(4096));
    EXPECT_EQ(LinuxTtyWriteToSerial(&g_proc, 0, 4), kEFAULT);
}

} // namespace

int main()
{
    TestCaplessWriteDenied();
    TestSandboxProfileWithoutSerialDenied();
    TestNullProcessDenied();
    TestSerialCapAllowed();
    return duetos_host_test::finish_main("linux_tty_serial_cap_deep");
}
