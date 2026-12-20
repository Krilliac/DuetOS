// Hosted test for the Win32 DPI-awareness state (L09 C6):
//  - kernel/subsystems/win32/dpi_awareness_policy.h (pure transition policy),
//  - DoDpiAwareness extracted verbatim from kernel/subsystems/win32/
//    dpi_syscall.cpp (SYS_WIN32_DPI_AWARENESS) against a real core::Process,
//  - userland/libs/common/duet_dpi.h (constants and Win32 mappings).
// The constants of the kernel policy, the userland mirror and the generated
// syscall-number header must agree.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "proc/process.h"
#include "subsystems/win32/dpi_awareness_policy.h"

#define DUET_DPI_PURE_ONLY
#include "../../userland/libs/common/duet_dpi.h"
#include "../../userland/libc/include/duet/syscall_numbers_generated.h"

#include <atomic>
#include <cstring>
#include <memory>
#include <thread>
#include <vector>

namespace
{
thread_local duetos::core::Process* g_current = nullptr;
}

namespace duetos::core
{
Process* CurrentProcess()
{
    return g_current;
}
} // namespace duetos::core

namespace duetos::subsystems::win32
{
#include "w09_dpi_do_dpi_awareness.inc"
} // namespace duetos::subsystems::win32

namespace
{

using namespace duetos;
using namespace duetos::subsystems::win32;

static_assert(DUET_SYS_WIN32_DPI_AWARENESS_NR == DUET_SYS_WIN32_DPI_AWARENESS, "duet_dpi.h syscall number drifted");
static_assert(DUET_SYS_SETLASTERROR_NR == DUET_SYS_SETLASTERROR, "duet_dpi.h SetLastError number drifted");
static_assert(DUET_DPI_LOCKED == kDpiStateLocked && DUET_DPI_VALUE_MASK == kDpiStateValueMask, "state layout");
static_assert(DUET_DPI_OP_GET == kDpiOpGet && DUET_DPI_OP_SET == kDpiOpSet, "op numbers");
static_assert(DUET_DPI_ERR_INVALID == kDpiErrInvalid && DUET_DPI_ERR_ALREADY_SET == kDpiErrAlreadySet, "errors");
static_assert(static_cast<u8>(core::ManifestInfo::DpiAwareness::Unaware) == 0 &&
                  static_cast<u8>(core::ManifestInfo::DpiAwareness::SystemAware) == 1 &&
                  static_cast<u8>(core::ManifestInfo::DpiAwareness::PerMonitorAware) == 2 &&
                  static_cast<u8>(core::ManifestInfo::DpiAwareness::PerMonitorV2) == 3,
              "manifest enum is the value encoding");

std::unique_ptr<core::Process> MakeProc(u8 state)
{
    auto p = std::make_unique<core::Process>();
    std::memset(static_cast<void*>(p.get()), 0, sizeof(core::Process));
    p->win32_dpi_state = state;
    return p;
}

i64 Call(u64 op, u64 value)
{
    arch::TrapFrame f{};
    f.rdi = op;
    f.rsi = value;
    DoDpiAwareness(&f);
    return static_cast<i64>(f.rax);
}

void policy_pure()
{
    EXPECT_EQ(DpiStateFromManifest(0), 0u); // no / unaware manifest: unlocked
    EXPECT_EQ(DpiStateFromManifest(1), 0x81u);
    EXPECT_EQ(DpiStateFromManifest(2), 0x82u);
    EXPECT_EQ(DpiStateFromManifest(3), 0x83u);
    u8 next = 0xEE;
    EXPECT_TRUE(DpiAwarenessNextState(0, 2, next) == DpiSetResult::Applied);
    EXPECT_EQ(next, 0x82u);
    next = 0xEE;
    EXPECT_TRUE(DpiAwarenessNextState(0x82, 1, next) == DpiSetResult::AlreadySet);
    EXPECT_EQ(next, 0xEEu);
    EXPECT_TRUE(DpiAwarenessNextState(0, 4, next) == DpiSetResult::Invalid);
    EXPECT_TRUE(DpiAwarenessNextState(0x81, 9, next) == DpiSetResult::Invalid);
}

void handler_state_machine()
{
    auto p = MakeProc(0);
    g_current = p.get();
    EXPECT_EQ(Call(0, 0), 0);    // GET: unaware, unlocked
    EXPECT_EQ(Call(1, 4), -1);   // invalid value
    EXPECT_EQ(Call(7, 0), -1);   // invalid op
    EXPECT_EQ(Call(1, 1), 0x81); // SET system aware
    EXPECT_EQ(Call(0, 0), 0x81);
    EXPECT_EQ(Call(1, 2), -2); // already set
    EXPECT_EQ(Call(0, 0), 0x81);

    // A manifest-locked process refuses every SET.
    auto m = MakeProc(DpiStateFromManifest(3));
    g_current = m.get();
    EXPECT_EQ(Call(1, 0), -2);
    EXPECT_EQ(Call(0, 0), 0x83);

    // PE32 callers enter from compatibility mode: only the low 32 bits of
    // op and value count.
    auto c = MakeProc(0);
    g_current = c.get();
    EXPECT_EQ(Call(0xDEADBEEF00000000ULL, 0), 0);
    EXPECT_EQ(Call(0xFFFFFFFF00000001ULL, 0x1234567800000002ULL), 0x82);

    g_current = nullptr;
    EXPECT_EQ(Call(0, 0), -1); // no current process
}

// Sibling threads racing SetProcessDPIAware: exactly one SET wins.
void handler_set_race()
{
    for (int round = 0; round < 200; ++round)
    {
        auto p = MakeProc(0);
        std::atomic<int> applied{0};
        std::atomic<int> already{0};
        std::atomic<bool> go{false};
        std::vector<std::thread> threads;
        for (u64 t = 0; t < 4; ++t)
        {
            threads.emplace_back(
                [&, t]
                {
                    g_current = p.get();
                    while (!go.load(std::memory_order_acquire))
                    {
                    }
                    const i64 r = Call(1, t % 4);
                    if (r >= 0)
                        applied.fetch_add(1);
                    else if (r == -2)
                        already.fetch_add(1);
                });
        }
        go.store(true, std::memory_order_release);
        for (auto& th : threads)
            th.join();
        EXPECT_EQ(applied.load(), 1);
        EXPECT_EQ(already.load(), 3);
        EXPECT_TRUE((p->win32_dpi_state & kDpiStateLocked) != 0);
    }
}

void userland_mapping()
{
    EXPECT_FALSE(duet_dpi_is_aware(0));
    EXPECT_FALSE(duet_dpi_is_aware(0x80)); // locked unaware
    EXPECT_TRUE(duet_dpi_is_aware(0x81));
    EXPECT_TRUE(duet_dpi_is_aware(3));
    EXPECT_FALSE(duet_dpi_is_aware(-1));
    EXPECT_FALSE(duet_dpi_is_aware(-2));
    EXPECT_EQ(duet_dpi_process_awareness(0x83), 2); // V2 reports per-monitor
    EXPECT_EQ(duet_dpi_process_awareness(0x82), 2);
    EXPECT_EQ(duet_dpi_process_awareness(0x81), 1);
    EXPECT_EQ(duet_dpi_process_awareness(0), 0);
    EXPECT_EQ(duet_dpi_process_awareness(-1), 0);
    EXPECT_EQ(duet_dpi_value_from_context(-1), 0);
    EXPECT_EQ(duet_dpi_value_from_context(-2), 1);
    EXPECT_EQ(duet_dpi_value_from_context(-3), 2);
    EXPECT_EQ(duet_dpi_value_from_context(-4), 3);
    EXPECT_EQ(duet_dpi_value_from_context(-5), 0);
    EXPECT_EQ(duet_dpi_value_from_context(0), -1);
    EXPECT_EQ(duet_dpi_value_from_context(-6), -1);
    EXPECT_EQ(duet_dpi_value_from_context(0x1000), -1);
}

} // namespace

// duet_dpi.h under DUET_DPI_PURE_ONLY declares these; this TU never calls
// them, but supplies definitions so the declarations stay honest.
long long duet_dpi_syscall(unsigned long long op, unsigned long long value)
{
    return Call(op, value);
}
void duet_dpi_set_last_error(unsigned) {}

int main()
{
    policy_pure();
    handler_state_machine();
    handler_set_race();
    userland_mapping();
    return duetos_host_test::finish_main("win32_dpi_awareness");
}
