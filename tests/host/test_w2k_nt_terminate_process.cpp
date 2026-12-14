// Hosted ASan + UBSan test, wave-2 lane w2k: the NT translator's
// NtTerminateProcess(NtCurrentProcess()) ends the whole process through the
// same kernel path as native SYS_PROCESS_TERMINATE, while NtTerminateThread
// still ends only the calling thread. NtDoTerminateProcess and
// NtDoTerminateThread are extracted verbatim from
// kernel/subsystems/translation/translate.cpp (host_kernel_function).
//
// Before the fix NtDoTerminateProcess forwarded to LinuxExit, which ends only
// the calling task: every other thread of the process kept running.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "proc/process.h"
#include "sched/sched.h"

#include <cstring>

namespace
{
using duetos::i64;
using duetos::u32;
using duetos::u64;

duetos::core::Process g_proc{};
duetos::core::Process* g_current = &g_proc;

// Recorded calls, in order.
enum class Call : u32
{
    None,
    RequestCurrentExit,
    KillByProcess,
    LinuxExit,
};
Call g_calls[8] = {};
u32 g_call_count = 0;
u32 g_request_status = 0;
duetos::sched::KillReason g_request_reason{};
const duetos::core::Process* g_kill_target = nullptr;
u32 g_kill_status = 0;
u64 g_linux_exit_status = 0;

void Record(Call c)
{
    if (g_call_count < 8)
        g_calls[g_call_count++] = c;
}

void Reset()
{
    std::memset(g_calls, 0, sizeof(g_calls));
    g_call_count = 0;
    g_request_status = 0;
    g_kill_target = nullptr;
    g_kill_status = 0;
    g_linux_exit_status = 0;
    g_current = &g_proc;
}
} // namespace

namespace duetos::core
{
Process* CurrentProcess()
{
    return g_current;
}
} // namespace duetos::core

namespace duetos::sched
{
void SchedRequestCurrentExit(KillReason reason, u32 exit_code)
{
    Record(Call::RequestCurrentExit);
    g_request_reason = reason;
    g_request_status = exit_code;
}
u64 SchedKillByProcess(core::Process* target, u32 exit_code)
{
    Record(Call::KillByProcess);
    g_kill_target = target;
    g_kill_status = exit_code;
    return 1;
}
} // namespace duetos::sched

namespace duetos::subsystems::linux
{
i64 LinuxExit(u64 status)
{
    Record(Call::LinuxExit);
    g_linux_exit_status = status;
    return 0;
}
} // namespace duetos::subsystems::linux

namespace duetos::subsystems::translation
{
namespace
{
// translate.cpp's file-local NTSTATUS constants used by the two helpers.
constexpr i64 kStatusSuccess = 0;
constexpr i64 kStatusNotImplemented = static_cast<i64>(0xC0000002ll);
constexpr i64 kStatusInvalidHandle = static_cast<i64>(0xC0000008ll);
} // namespace
#include "w2k_nt_terminate_thread.inc"
#include "w2k_nt_terminate_process.inc"
} // namespace duetos::subsystems::translation

int main()
{
    using duetos::subsystems::translation::NtDoTerminateProcess;
    using duetos::subsystems::translation::NtDoTerminateThread;
    namespace sched = duetos::sched;

    // 1. NtTerminateProcess(NtCurrentProcess(), 0x1234): the caller's own
    //    request first (reason ExplicitExit, exact status), then every
    //    sibling through the process-wide kill. No thread-only exit.
    Reset();
    duetos::arch::TrapFrame f{};
    f.rsi = static_cast<u64>(-1);
    f.rdx = 0x1234;
    EXPECT_EQ(NtDoTerminateProcess(&f), 0);
    EXPECT_EQ(g_call_count, 2u);
    EXPECT_TRUE(g_calls[0] == Call::RequestCurrentExit);
    EXPECT_TRUE(g_calls[1] == Call::KillByProcess);
    EXPECT_TRUE(g_request_reason == sched::KillReason::ExplicitExit);
    EXPECT_EQ(g_request_status, 0x1234u);
    EXPECT_TRUE(g_kill_target == &g_proc);
    EXPECT_EQ(g_kill_status, 0x1234u);

    // 2. A foreign / NULL handle never terminates the caller.
    Reset();
    f.rsi = 0x40;
    EXPECT_EQ(NtDoTerminateProcess(&f), static_cast<i64>(0xC0000002ll));
    EXPECT_EQ(g_call_count, 0u);
    Reset();
    f.rsi = 0;
    EXPECT_EQ(NtDoTerminateProcess(&f), static_cast<i64>(0xC0000002ll));
    EXPECT_EQ(g_call_count, 0u);

    // 3. NtTerminateThread is unchanged: the calling thread only.
    Reset();
    f.rsi = static_cast<u64>(-2);
    f.rdx = 7;
    EXPECT_EQ(NtDoTerminateThread(&f), 0);
    EXPECT_EQ(g_call_count, 1u);
    EXPECT_TRUE(g_calls[0] == Call::LinuxExit);
    EXPECT_EQ(g_linux_exit_status, 7u);

    return duetos_host_test::finish_main("w2k_nt_terminate_process");
}
