// A power button press counts as a shutdown request by when it happened, not
// by when env-monitor gets round to it. After S3 the resume hooks run with
// interrupts off and the APs come back before env-monitor runs again, so the
// press that woke the machine can be drained many seconds after the sleep
// ended; and a press latched before the sleep must not survive it.
//
// SleepBegins, SleepEnded and PowerButtonPressed are compiled from
// kernel/env/power_actions.cpp; the clock and the power-off are fakes.

#include "host_test_helper.h"

#include <cstring>

#include "drivers/power/power_events.h"
#include "power/suspend.h"

using duetos::u32;
using duetos::u64;

namespace
{
u64 g_now_ns = 0;
u32 g_halts = 0;
u32 g_wake_lines = 0;

struct Halted
{
};
} // namespace

namespace duetos::time
{
u64 MonotonicNs()
{
    return g_now_ns;
}
} // namespace duetos::time

namespace duetos::arch
{
void SerialWrite(const char* text)
{
    g_wake_lines += std::strstr(text, "belongs to a wake") != nullptr ? 1u : 0u;
}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void KernelHalt()
{
    ++g_halts;
    throw Halted{};
}
} // namespace duetos::core

namespace duetos::env
{
namespace
{
using drivers::power::PowerEventKind;

u32 g_pending_kinds = 0;
bool g_asleep = false;
bool g_wake_unseen = false;
u64 g_resumed_ns = 0;

#include "pbw_note_wake.inc"
#include "pbw_sleep_begins.inc"
#include "pbw_sleep_ended.inc"
} // namespace
#include "pbw_pressed.inc"
} // namespace duetos::env

using namespace duetos_host_test;
using namespace duetos::env;

namespace
{
constexpr u64 kSec = 1000000000ULL;
constexpr u32 kButtonBit = 1u << static_cast<u32>(duetos::drivers::power::PowerEventKind::PowerButton);

void Reset()
{
    g_pending_kinds = 0;
    g_asleep = false;
    g_wake_unseen = false;
    g_resumed_ns = 0;
    g_halts = 0;
    g_wake_lines = 0;
}

// True: the machine was switched off.
bool Press(u64 at_ns)
{
    g_now_ns = at_ns;
    try
    {
        PowerButtonPressed(/*control_method=*/true);
    }
    catch (const Halted&)
    {
        return true;
    }
    return false;
}

void Sleep(u64 from_ns, u64 until_ns)
{
    g_now_ns = from_ns;
    EXPECT_TRUE(SleepBegins() == duetos::power::SuspendVerdict::Ready);
    g_now_ns = until_ns;
    SleepEnded();
}
} // namespace

int main()
{
    // Never slept: every press is a request, also at time 0.
    Reset();
    EXPECT_TRUE(Press(0));
    Reset();
    EXPECT_TRUE(Press(5 * kSec));

    // During the transition: never.
    Reset();
    g_now_ns = 10 * kSec;
    (void)SleepBegins();
    EXPECT_FALSE(Press(10 * kSec));
    EXPECT_FALSE(Press(500 * kSec));

    // The wake press, drained 9 s after the sleep ended: still the wake.
    Reset();
    Sleep(10 * kSec, 11 * kSec);
    EXPECT_FALSE(Press(20 * kSec));
    EXPECT_EQ(g_wake_lines, 1u);
    // The 3 s count from that first look, not from the resume hook.
    EXPECT_FALSE(Press(22 * kSec));
    EXPECT_FALSE(Press(23 * kSec - 1));
    EXPECT_TRUE(Press(23 * kSec));

    // A pass without a press starts the 3 s as well: a press 10 s later is
    // a request, whenever env-monitor last looked.
    Reset();
    Sleep(10 * kSec, 11 * kSec);
    NoteWakePass(12 * kSec);
    EXPECT_FALSE(Press(14 * kSec));
    EXPECT_TRUE(Press(22 * kSec));
    Reset();
    Sleep(10 * kSec, 11 * kSec);
    NoteWakePass(0); // a clock that still reads 0 is a time, not "never slept"
    EXPECT_FALSE(Press(1 * kSec));

    // A press latched before the sleep does not survive it.
    Reset();
    g_pending_kinds = kButtonBit | 1u;
    Sleep(10 * kSec, 11 * kSec);
    EXPECT_EQ(g_pending_kinds & kButtonBit, 0u);
    EXPECT_EQ(g_pending_kinds & 1u, 1u); // other kinds only ask for a sample

    // A rolled-back attempt counts like a sleep; a second sleep starts over.
    Reset();
    Sleep(10 * kSec, 10 * kSec);
    EXPECT_FALSE(Press(11 * kSec));
    EXPECT_TRUE(Press(14 * kSec + 1));
    Reset();
    Sleep(10 * kSec, 11 * kSec);
    EXPECT_FALSE(Press(12 * kSec));
    Sleep(100 * kSec, 101 * kSec);
    EXPECT_FALSE(Press(130 * kSec));
    EXPECT_TRUE(Press(133 * kSec));
    return finish_main("power_button_wake");
}
