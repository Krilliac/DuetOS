// A task carries its program's own file name, so the scheduler's log lines may
// not let that name end its field or its line. The boot-smoke gates read the
// exit line (tools/test/ctest-boot-smoke.sh, tools/test/top-page-verdict.py):
// a forged "reason=" token or a forged second line would decide their verdict.
//
// Compiled verbatim from kernel/sched/sched.cpp: FinalizeCurrentCancellation
// (printed on every ring-3 exit), SchedCheckTaskStacks (the [health] lines),
// KillReasonName, and the helper that writes the name.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <regex>
#include <string>

// KillReasonName warns about an unknown enumerator; no case here passes one.
#ifndef KLOG_ONCE_WARN
#define KLOG_ONCE_WARN(subsys, msg) ((void)0)
#endif

namespace
{
std::string g_serial;

struct TaskEnded
{
};
} // namespace

namespace duetos::arch
{
void SerialWrite(const char* str)
{
    g_serial += str;
}
void SerialWriteHex(u64 value)
{
    char buf[19];
    std::snprintf(buf, sizeof(buf), "0x%016llx", static_cast<unsigned long long>(value));
    g_serial += buf;
}
} // namespace duetos::arch

namespace duetos::core
{
struct Process
{
};
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "unexpected panic: %s: %s\n", subsystem, message);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64)
{
    Panic(subsystem, message);
}
} // namespace duetos::core

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

// Ends the thread for user space; this test has no user space.
namespace duetos::subsystems::linux::internal
{
void LinuxOnThreadExitClearTid() {}
} // namespace duetos::subsystems::linux::internal

namespace duetos::sched
{
// The fields the extracted functions read.
struct Task
{
    u64 id = 0x5f;
    const char* name = nullptr;
    core::Process* process = nullptr;
    u32 cancellation_defer_depth = 0;
    bool bootstrap_pending = false;
    u32 owned_internal_mutex_count = 0;
    bool cancellation_finalizing = false;
    KillReason reason = KillReason::UserFault;
    u8* stack_base = nullptr;
    u64 stack_size = 0;
    u64 rsp = 0;
    Task* next = nullptr;
    Task* sleep_next = nullptr;
};

namespace
{
using arch::SerialWrite;
using arch::SerialWriteHex;

constexpr u64 kStackCanary = 0xC0DEB0B0CAFED00DULL;

constinit sync::SpinLock g_sched_lock{};
Task* g_current = nullptr;
Task* g_sleep_head = nullptr;
Task* g_zombies = nullptr;

enum class TaskTerminalContext : u8
{
    CooperativeCancellation,
};

Task* Current()
{
    return g_current;
}
bool KillPending(const Task*)
{
    return true;
}
KillReason PendingKillReason(const Task* task)
{
    return task->reason;
}
[[noreturn]] void SchedExitTerminal(TaskTerminalContext)
{
    throw TaskEnded{};
}
template <typename Fn> void ForEachRunqueueTask(Fn) {}

#include "sched_task_name_write.inc"
} // namespace

#include "sched_task_name_reason.inc"

namespace
{
#include "sched_task_name_finalize.inc"
} // namespace

#include "sched_task_name_stacks.inc"
} // namespace duetos::sched

namespace
{
using duetos::u64;
using duetos::u8;
namespace core = duetos::core;
namespace sched = duetos::sched;

// The longest name a task can carry (Task::kNameCap - 1) is also the size of
// one chunk of SerialWriteUntrusted.
constexpr std::size_t kLongestName = 63;

u64 Count(const std::string& text, const std::string& what)
{
    u64 n = 0;
    for (std::size_t at = text.find(what); at != std::string::npos; at = text.find(what, at + what.size()))
        ++n;
    return n;
}

std::string ExitLine(const char* name, sched::KillReason reason)
{
    core::Process process{};
    sched::Task task{};
    task.name = name;
    task.process = &process;
    task.reason = reason;
    sched::g_current = &task;
    g_serial.clear();
    bool ended = false;
    try
    {
        sched::FinalizeCurrentCancellation(&task);
    }
    catch (const TaskEnded&)
    {
        ended = true;
    }
    EXPECT_TRUE(ended);
    sched::g_current = nullptr;
    return g_serial;
}

// One line of printable text, one name field, one reason token, and that token
// is the kernel's. The pattern is FINAL_RE of tools/test/top-page-verdict.py.
void ExpectOneHonestExitLine(const char* name, const std::string& shown)
{
    const std::string line = ExitLine(name, sched::KillReason::UserFault);
    EXPECT_EQ(Count(line, "\n"), 1u);
    EXPECT_TRUE(!line.empty() && line.back() == '\n');
    EXPECT_EQ(Count(line, "name=\""), 1u);
    EXPECT_EQ(Count(line, "\" reason="), 1u);
    for (std::size_t i = 0; i + 1u < line.size(); ++i)
        EXPECT_TRUE(line[i] >= 0x20 && line[i] <= 0x7E);

    static const std::regex kFinal(
        "\\[sched\\] finalizing task cancellation id=0x[0-9a-f]+ name=\"([^\"]*)\" reason=([A-Za-z]+)\n");
    std::smatch m;
    const bool matched = std::regex_match(line, m, kFinal);
    EXPECT_TRUE(matched);
    if (matched)
    {
        EXPECT_TRUE(m[1].str() == shown);
        EXPECT_TRUE(m[2].str() == "UserFault");
    }
}

void TestExitLineKeepsItsShape()
{
    ExpectOneHonestExitLine("ring3-winkill", "ring3-winkill");
    ExpectOneHonestExitLine("", "");
    ExpectOneHonestExitLine(nullptr, "<unknown>");

    // Ends the field and brings a reason of its own.
    ExpectOneHonestExitLine("a\" reason=ExplicitExit", "a' reason=ExplicitExit");
    // Ends the line and writes another one.
    ExpectOneHonestExitLine("a\n[smoke] profile=ring3 complete\r\n", "a?[smoke] profile=ring3 complete??");
    // Terminal escapes, DEL and bytes above ASCII.
    ExpectOneHonestExitLine("\x1b[2Ja\x07\x7f\x80\xff", "?[2Ja????");
    // Everything in one name.
    ExpectOneHonestExitLine("x\"\n\x1b[31m name=\"y\" reason=ExplicitExit", "x'??[31m name='y' reason=ExplicitExit");

    // One below, at and above one chunk, with the quote as the last byte.
    for (std::size_t len = kLongestName - 1u; len <= kLongestName + 1u; ++len)
    {
        const std::string body(len - 1u, 'n');
        ExpectOneHonestExitLine((body + "\"").c_str(), body + "'");
    }
}

void TestEveryReasonIsPrintedUnderAHostileName()
{
    using sched::KillReason;
    const KillReason reasons[] = {
        KillReason::TickBudget,        KillReason::SandboxDenialThreshold,
        KillReason::UserKill,          KillReason::FsWriteRateExceeded,
        KillReason::CanaryFileTouched, KillReason::PersistenceDrop,
        KillReason::ExplicitExit,      KillReason::UserFault,
        KillReason::ProtocolViolation, KillReason::JobTermination,
    };
    for (const KillReason reason : reasons)
    {
        const std::string line = ExitLine("a\" reason=Forged", reason);
        const std::string tail = std::string("\" reason=") + sched::KillReasonName(reason) + "\n";
        EXPECT_TRUE(line.size() > tail.size() && line.compare(line.size() - tail.size(), tail.size(), tail) == 0);
        EXPECT_EQ(Count(line, "\" reason="), 1u);
    }
}

// The two [health] lines: the name stays inside its quotes, so it can neither
// add an "id=" field nor start a line.
void TestHealthLinesKeepTheirShape()
{
    alignas(8) u8 stack[64] = {}; // no canary: reported as an overflow
    sched::Task task{};
    task.name = "a\" id=0x1\n\x1b[0m";
    task.stack_base = stack;
    task.stack_size = sizeof(stack);
    task.rsp = 1; // outside the stack: the second line
    sched::g_zombies = &task;
    g_serial.clear();
    const sched::StackHealth health = sched::SchedCheckTaskStacks();
    sched::g_zombies = nullptr;

    EXPECT_EQ(health.canary_broken, 1u);
    EXPECT_EQ(health.rsp_out_of_range, 1u);
    EXPECT_EQ(Count(g_serial, "\n"), 2u);
    EXPECT_EQ(Count(g_serial, "\x1b"), 0u);
    EXPECT_EQ(Count(g_serial, "[health] STACK OVERFLOW detected task=\"a' id=0x1??[0m\" id=0x"), 1u);
    EXPECT_EQ(Count(g_serial, "[health] RSP OUT OF RANGE task=\"a' id=0x1??[0m\" id=0x"), 1u);
}
} // namespace

int main()
{
    TestExitLineKeepsItsShape();
    TestEveryReasonIsPrintedUnderAHostileName();
    TestHealthLinesKeepTheirShape();
    return ::duetos_host_test::finish_main("sched_task_name_log");
}
