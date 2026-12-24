// Two system calls that a program without any capability can reach and that
// act on more than the program itself: the system-wide default locale
// (subsystems/translation/translate.cpp) and the diagnostic dumps on the
// kernel's serial console (subsystems/win32/custom.cpp). The shipping setters
// and the shipping branches of DoCustom run against a fake capability set.
#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "subsystems/win32/custom.h"
#include "sync/spinlock.h"

#include <cstring>
#include <memory>
#include <new>

namespace
{
using namespace duetos;
u64 g_caps = 0;
u32 g_serial_writes = 0;
u32 g_denials = 0;
core::Cap g_denied = core::kCapNone;
core::Process* g_proc = nullptr;
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*)
{
    ++g_serial_writes;
}
void SerialWriteHex(u64)
{
    ++g_serial_writes;
}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
Process* CurrentProcess()
{
    return g_proc;
}
bool ProcessHasCap(const Process*, Cap cap)
{
    return (g_caps & (1ULL << static_cast<u32>(cap))) != 0;
}
u64 RecordSandboxDenial(Cap cap)
{
    g_denied = cap;
    return ++g_denials;
}
} // namespace duetos::core

namespace duetos::mm
{
bool CopyToUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, len);
    return true;
}
} // namespace duetos::mm

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 7;
}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::subsystems::translation
{
namespace
{
constexpr i64 kStatusSuccess = 0;
constexpr i64 kStatusInvalidParam = static_cast<i64>(0xC000000Dll);
[[maybe_unused]] constexpr i64 kStatusAccessDenied = static_cast<i64>(0xC0000022ll); // used once the setters are gated
u32 g_default_lcid = 0x0409u;
u16 g_default_langid = 0x0409u;
#include "wcg_may_set_locale.inc"
#include "wcg_query_locale.inc"
#include "wcg_set_locale.inc"
#include "wcg_query_lang.inc"
#include "wcg_set_lang.inc"
} // namespace
} // namespace duetos::subsystems::translation

namespace duetos::subsystems::win32::custom
{
namespace
{
sync::SpinLock g_custom_lock{};
InputReplayEntry g_input_replay[kInputReplayDepth];
u32 g_input_replay_head = 0;
u32 g_input_replay_count = 0;
WaitEdge g_wait_graph[kWaitGraphCap];
#include "wcg_policy_name.inc"
#include "wcg_wait_graph.inc"
} // namespace
ProcessCustomState* g_state = nullptr;
ProcessCustomState* GetState(core::Process*)
{
    return g_state;
}
ProcessCustomState* EnsureState(core::Process*)
{
    return g_state;
}
#include "wcg_exit_dump.inc"
#include "wcg_wait_start.inc"
#include "wcg_wait_end.inc"
void RunCustomOp(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    const u64 op = frame->rdi;
    switch (op)
    {
#include "wcg_custom_ops.inc"
        return;
    default:
        return;
    }
}
} // namespace duetos::subsystems::win32::custom

namespace
{
constexpr u64 Bit(core::Cap cap)
{
    return 1ULL << static_cast<u32>(cap);
}

u32 Locale()
{
    u32 v = 0;
    arch::TrapFrame f{};
    f.rdx = reinterpret_cast<u64>(&v);
    EXPECT_EQ(subsystems::translation::NtDoQueryDefaultLocale(&f), 0);
    return v;
}
u32 Language()
{
    u16 v = 0;
    arch::TrapFrame f{};
    f.rsi = reinterpret_cast<u64>(&v);
    EXPECT_EQ(subsystems::translation::NtDoQueryDefaultUILanguage(&f), 0);
    return v;
}

void TestSystemLocaleNeedsTheRegistryCapability()
{
    constexpr i64 kDenied = static_cast<i64>(0xC0000022ll);
    constexpr i64 kInvalid = static_cast<i64>(0xC000000Dll);
    arch::TrapFrame f{};
    // None, and every capability but the right one.
    for (const u64 caps : {u64{0}, ~Bit(core::kCapFsWrite)})
    {
        g_caps = caps;
        g_denials = 0;
        f.rsi = 1;
        f.rdx = 0x0407;
        EXPECT_EQ(subsystems::translation::NtDoSetDefaultLocale(&f), kDenied);
        f.rsi = 0x0407;
        EXPECT_EQ(subsystems::translation::NtDoSetDefaultUILanguage(&f), kDenied);
        EXPECT_EQ(Locale(), 0x0409u);
        EXPECT_EQ(Language(), 0x0409u);
        EXPECT_EQ(g_denials, 2u);
        EXPECT_TRUE(g_denied == core::kCapFsWrite);
    }
    g_caps = Bit(core::kCapFsWrite);
    g_denials = 0;
    f.rdx = 0;
    EXPECT_EQ(subsystems::translation::NtDoSetDefaultLocale(&f), kInvalid);
    f.rdx = 0xFFFFFFFF00000407ull;
    EXPECT_EQ(subsystems::translation::NtDoSetDefaultLocale(&f), 0);
    f.rsi = 0;
    EXPECT_EQ(subsystems::translation::NtDoSetDefaultUILanguage(&f), kInvalid);
    f.rsi = 0xFFFFFFFFFFFF0407ull;
    EXPECT_EQ(subsystems::translation::NtDoSetDefaultUILanguage(&f), 0);
    EXPECT_EQ(Locale(), 0x0407u);
    EXPECT_EQ(Language(), 0x0407u);
    EXPECT_EQ(g_denials, 0u);
}

i64 Custom(u64 op, u64 arg = 0)
{
    arch::TrapFrame f{};
    f.rdi = op;
    f.rsi = arg;
    subsystems::win32::custom::RunCustomOp(&f);
    return static_cast<i64>(f.rax);
}

void TestDumpsNeedTheConsoleCapability()
{
    using namespace subsystems::win32::custom;
    static ProcessCustomState state{};
    g_state = &state;
    state.flight_count = 1;
    state.handles_count = 1;
    state.quarantine_count = 1;
    state.contention[0].acquire_count = 1;
    for (const u64 caps : {u64{0}, ~Bit(core::kCapSerialConsole)})
    {
        g_caps = caps;
        g_serial_writes = 0;
        // Its own diagnostics are the program's to choose, without noise.
        EXPECT_TRUE(Custom(kOpSetPolicy, ~u64{0}) >= 0);
        EXPECT_EQ(state.policy, kPolicyAllMask);
        for (const u64 op : {kOpDumpFlight, kOpDumpHandles, kOpDumpQuarantine, kOpDumpContention, kOpDumpInputReplay})
        {
            g_denials = 0;
            EXPECT_EQ(Custom(op), -1);
            EXPECT_EQ(g_denials, 1u);
            EXPECT_TRUE(g_denied == core::kCapSerialConsole);
        }
        EXPECT_EQ(g_serial_writes, 0u);
    }
    g_caps = Bit(core::kCapSerialConsole);
    g_denials = 0;
    for (const u64 op : {kOpDumpFlight, kOpDumpHandles, kOpDumpQuarantine, kOpDumpContention, kOpDumpInputReplay})
    {
        g_serial_writes = 0;
        EXPECT_EQ(Custom(op), 0);
        EXPECT_TRUE(g_serial_writes != 0);
    }
    EXPECT_EQ(g_denials, 0u);
}

// A program that waits for a mutex it can never get is told about the deadlock
// as before; the report on the kernel's console needs the console capability,
// since the program can repeat it as often as it likes.
void TestDeadlockReportNeedsTheConsoleCapability()
{
    using namespace subsystems::win32::custom;
    static ProcessCustomState state{};
    g_state = &state;
    state.policy = kPolicyDeadlockDetect;
    for (const u64 caps : {u64{0}, ~Bit(core::kCapSerialConsole), Bit(core::kCapSerialConsole)})
    {
        g_caps = caps;
        g_denials = 0;
        g_serial_writes = 0;
        for (u32 i = 0; i < 3; ++i)
        {
            EXPECT_TRUE(OnMutexWaitStart(g_proc, 0, 0x100, sched::CurrentTaskId(), 1)); // held by itself
            OnMutexWaitEnd(g_proc, 0, 1);
        }
        EXPECT_EQ(g_serial_writes != 0, caps == Bit(core::kCapSerialConsole));
        EXPECT_EQ(g_denials, 0u); // the program asked for nothing it may not have
    }
}

} // namespace

int main()
{
    const std::unique_ptr<unsigned char[]> raw(new unsigned char[sizeof(core::Process)]());
    g_proc = reinterpret_cast<core::Process*>(raw.get());
    TestSystemLocaleNeedsTheRegistryCapability();
    TestDumpsNeedTheConsoleCapability();
    TestDeadlockReportNeedsTheConsoleCapability();
    return duetos_host_test::finish_main("win32_cap_gates");
}
