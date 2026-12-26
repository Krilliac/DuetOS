// "PRESS ANY KEY TO REBOOT" on the panic screen means a key that is pressed
// after the screen could be read. Interrupts are off from the start of a
// panic, so a key hit on the frozen desktop waits in the keyboard controller,
// and a key that is held keeps sending its make code. Neither may reboot the
// machine the moment the screen is painted.
//
// BsodWaitForKey, WaitForKeyAndReset and Read8042Byte are compiled verbatim
// from kernel/diag/bsod.cpp against a fake keyboard controller and clock.

#include "host_test_helper.h"

#include "diag/panic_key.h"
#include "util/types.h"

#include <deque>
#include <string_view>

using namespace duetos;

namespace
{
constexpr u64 kEndUs = 40 * 1'000'000ull; // the user gives up
constexpr u64 kNoReset = ~u64{0};

struct Code
{
    u64 at_ms;
    u8 byte;
    bool mouse = false;
};
std::deque<Code> g_codes; // what the user's hands do, by time
u64 g_now_us = 0;
u64 g_step_us = 100; // one look at the status port
bool g_clock_runs = true;
bool g_screen = true;

struct Reset
{
};
struct NeverReset
{
};
} // namespace

namespace duetos::arch
{
u8 Inb(u16 port)
{
    const bool full = !g_codes.empty() && g_codes.front().at_ms * 1000u <= g_now_us;
    if (port == 0x64)
    {
        const u8 status = full ? (g_codes.front().mouse ? 0x21 : 0x01) : 0x00;
        g_now_us += g_step_us;
        if (g_now_us > kEndUs)
            throw NeverReset{};
        return status;
    }
    if (!full)
        return 0;
    const u8 byte = g_codes.front().byte;
    g_codes.pop_front();
    return byte;
}
void Outb(u16 port, u8 value)
{
    if (port == 0x64 && value == 0xFE)
        throw Reset{};
}
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::time
{
u64 MonotonicNs()
{
    return g_clock_runs ? 5'000'000'000ull + g_now_us * 1000u : 7u;
}
} // namespace duetos::time

namespace duetos::drivers::watchdog
{
bool g_resets = false;
bool WatchdogResetsAfterPanic()
{
    return g_resets;
}
} // namespace duetos::drivers::watchdog

namespace duetos::drivers::video
{
bool FramebufferAvailable()
{
    return g_screen;
}
} // namespace duetos::drivers::video

namespace duetos::diag
{
bool g_panic_wait = false;
bool PanicWaitArmed()
{
    return g_panic_wait;
}
namespace
{
#include "psk_read_byte.inc"
#include "psk_wait.inc"
} // namespace
#include "psk_wait_for_key.inc"
#include "psk_footer.inc"
} // namespace duetos::diag

namespace
{
// Milliseconds from the painted screen to the reset.
u64 ResetAt(std::deque<Code> codes)
{
    g_codes = codes;
    g_now_us = 0;
    try
    {
        diag::BsodWaitForKey();
    }
    catch (const Reset&)
    {
        return g_now_us / 1000u;
    }
    catch (const NeverReset&)
    {
    }
    return kNoReset;
}

// The make code of a held key, every 33 ms from `from` to `to`.
std::deque<Code> Held(u8 make, u64 from, u64 to)
{
    std::deque<Code> codes;
    for (u64 at = from; at < to; at += 33)
        codes.push_back({at, make});
    codes.push_back({to, static_cast<u8>(make | 0x80)});
    return codes;
}

std::deque<Code> operator+(std::deque<Code> codes, Code next)
{
    codes.push_back(next);
    return codes;
}

constexpr u8 kEnter = 0x1C;
constexpr u8 kEnterUp = 0x9C;
constexpr u8 kSpace = 0x39;

void TestKeysFromBeforeTheScreenDoNotCount()
{
    // Waiting in the controller; with and without its release.
    EXPECT_EQ(ResetAt({{0, kEnter}}), kNoReset);
    EXPECT_EQ(ResetAt({{0, kEnter}, {0, kEnterUp}}), kNoReset);
    // Hit while the eye still looks for the text.
    EXPECT_EQ(ResetAt({{600, kEnter}, {700, kEnterUp}, {1900, kSpace}, {1990, 0xB9}}), kNoReset);
    // Held since the freeze, for ever or until 9 s.
    EXPECT_EQ(ResetAt(Held(kEnter, 0, 39'000)), kNoReset);
    EXPECT_EQ(ResetAt(Held(kEnter, 0, 9'000)), kNoReset);
    // Pressed at the last moment; its autorepeat starts after the two seconds.
    EXPECT_EQ(ResetAt(Held(kEnter, 1'990, 6'000)), kNoReset);
}

void TestANewPressReboots()
{
    const auto near = [](u64 got, u64 want) { return got >= want && got <= want + 2; };
    EXPECT_TRUE(near(ResetAt({{2'100, kEnter}}), 2'100));
    EXPECT_TRUE(near(ResetAt({{0, kEnter}, {30'000, kSpace}}), 30'000));
    // The same key again after it was let go, and another key while it is held.
    EXPECT_TRUE(near(ResetAt(Held(kEnter, 0, 9'000) + Code{9'500, kEnter}), 9'500));
    EXPECT_TRUE(near(ResetAt({{0, kEnter}, {3'000, kSpace}}), 3'000));
    // Keys with a prefix: a held left arrow (E0 4B) is not keypad 4 (4B).
    EXPECT_TRUE(near(ResetAt({{3'000, 0xE0}, {3'000, 0x4B}}), 3'000));
    EXPECT_EQ(ResetAt({{0, 0xE0}, {0, 0x4B}, {3'000, 0xE0}, {3'000, 0x4B}}), kNoReset);
    EXPECT_TRUE(near(ResetAt({{0, 0xE0}, {0, 0x4B}, {3'000, 0x4B}}), 3'000));
}

void TestWhatIsNotAKey()
{
    // Releases, the overrun codes, an acknowledge, a self-test result, a
    // prefix alone, the mouse.
    EXPECT_EQ(ResetAt({{3'000, kEnterUp}, {3'001, 0x00}, {3'002, 0xFF}, {3'003, 0xFA}, {3'004, 0xAA}, {3'005, 0xE0}}),
              kNoReset);
    EXPECT_EQ(ResetAt({{3'000, kEnter, true}, {3'001, 0x08, true}}), kNoReset);
}

// A clock that needs interrupts stands still in a panic. The key must work
// all the same, only not as exactly.
void TestStandingClock()
{
    g_clock_runs = false;
    g_step_us = 20; // as in a VM; a real machine needs one or two
    EXPECT_EQ(ResetAt({{0, kEnter}}), kNoReset);
    EXPECT_TRUE(ResetAt({{39'000, kSpace}}) != kNoReset);
    g_step_us = 100;
    g_clock_runs = true;
}

void TestNoScreenNoWait()
{
    g_screen = false;
    g_codes.assign({{0, kEnter}});
    g_now_us = 0;
    diag::BsodWaitForKey();
    EXPECT_EQ(g_now_us, 0u);
    g_screen = true;
}

// With the watchdog on, the machine reboots by itself. Whoever wants to take a
// picture of the screen must know, and nobody may be told so without it.
void TestFooterSaysWhatHappens()
{
    for (const bool resets : {false, true})
    {
        drivers::watchdog::g_resets = resets;
        const std::string_view text = diag::FooterText();
        EXPECT_TRUE(text.starts_with("PRESS ANY KEY TO REBOOT"));
        EXPECT_EQ(text.find("64 s") != text.npos, resets);
        EXPECT_TRUE(text.size() <= (640u - 2 * 32u) / 8u); // the narrowest screen
    }
    // panic_wait=gdb: a kernel with its own GDB stub stops in there first, and
    // no key works until the debugger lets it go on.
    drivers::watchdog::g_resets = false;
    diag::g_panic_wait = true;
    const std::string_view text = diag::FooterText();
    EXPECT_FALSE(text.starts_with("PRESS ANY KEY"));
    EXPECT_TRUE(text.find("DEBUGGER") != text.npos);
    EXPECT_TRUE(text.size() <= (640u - 2 * 32u) / 8u);
    diag::g_panic_wait = false;
}
} // namespace

int main()
{
    TestKeysFromBeforeTheScreenDoNotCount();
    TestANewPressReboots();
    TestWhatIsNotAKey();
    TestStandingClock();
    TestNoScreenNoWait();
    TestFooterSaysWhatHappens();
    return duetos_host_test::finish_main("panic_screen_key");
}
