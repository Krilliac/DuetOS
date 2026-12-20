// L08 item 2: the Security Guard consent prompt must be answerable from a USB
// HID keyboard. Covers kernel/drivers/input/hid_console.h (HidCaptureRing and
// HidCaptureState, the logic behind HidConsoleOfferChar / CaptureBegin /
// CaptureEnd in hid_console.cpp) and the prompt key machine
// (security/guard_boot_policy.h GuardPromptKeys) fed from the capture queue.
//
// Pre-fix behaviour: with hid_console.h absent this TU does not build (HID keys have no
// path to the prompt). Mutating Offer to ignore `capturing`, End to keep the
// ring, or Begin to keep stale keys fails the matching test below.
#include "drivers/input/hid_console.h"
#include "host_test_helper.h"
#include "security/guard_boot_policy.h"
#include "util/types.h"

using duetos::u32;
using duetos::u64;
using duetos::drivers::input::HidCaptureRing;
using duetos::drivers::input::HidCaptureState;
using duetos::security::GuardPromptKeys;
using duetos::security::PromptKeyResult;

namespace
{

void TestRingFifoFullClear()
{
    HidCaptureRing r{};
    EXPECT_TRUE(r.Empty());
    EXPECT_EQ(static_cast<int>(r.Pop()), 0);
    EXPECT_TRUE(r.Push('a'));
    EXPECT_TRUE(r.Push('b'));
    EXPECT_TRUE(r.Push('c'));
    EXPECT_EQ(r.Pop(), 'a');
    EXPECT_EQ(r.Pop(), 'b');
    EXPECT_EQ(r.Pop(), 'c');
    EXPECT_TRUE(r.Empty());

    // Capacity 64 keeps one slot free: 63 pushes fit, the 64th is dropped.
    u32 accepted = 0;
    for (u32 i = 0; i < 70; ++i)
    {
        if (r.Push(static_cast<char>('A' + (i % 26))))
            ++accepted;
    }
    EXPECT_EQ(accepted, 63u);
    EXPECT_EQ(r.Pop(), 'A'); // oldest survives, newest was dropped
    r.Clear();
    EXPECT_TRUE(r.Empty());
    EXPECT_EQ(static_cast<int>(r.Pop()), 0);

    // Wrap-around keeps FIFO order.
    for (u32 round = 0; round < 5; ++round)
    {
        for (u32 i = 0; i < 40; ++i)
            EXPECT_TRUE(r.Push(static_cast<char>('a' + (i % 26))));
        for (u32 i = 0; i < 40; ++i)
            EXPECT_EQ(r.Pop(), static_cast<char>('a' + (i % 26)));
    }
}

void TestCaptureSemantics()
{
    HidCaptureState s{};
    // Not armed: the key is not consumed and nothing is queued.
    EXPECT_FALSE(s.Offer('y'));
    EXPECT_FALSE(s.Pending());

    s.Begin();
    EXPECT_TRUE(s.Offer('y'));
    EXPECT_TRUE(s.Pending());
    EXPECT_TRUE(s.Offer('\n'));
    EXPECT_EQ(s.TryRead(), 'y');
    EXPECT_EQ(s.TryRead(), '\n');
    EXPECT_FALSE(s.Pending());

    // End discards unread keys: typed-at-prompt keys never replay into the shell.
    EXPECT_TRUE(s.Offer('n'));
    s.End();
    EXPECT_FALSE(s.Pending());
    EXPECT_FALSE(s.Offer('x'));

    // Begin discards keys left from an earlier arming (pre-prompt keys never count).
    s.Begin();
    EXPECT_TRUE(s.Offer('y'));
    s.Begin();
    EXPECT_FALSE(s.Pending());
    EXPECT_EQ(static_cast<int>(s.TryRead()), 0);
}

// The HID channel answers the prompt exactly like the PS/2 channel: the same
// quiet period applies and Enter ('\n', what the HID translation emits for
// kKeyEnter) completes the answer.
void TestPromptAnswersFromHid()
{
    constexpr u64 kStart = 1000;
    constexpr u64 kIdle = 100;

    // y then Enter after the quiet period -> allow once.
    {
        HidCaptureState s{};
        s.Begin();
        GuardPromptKeys keys{kStart, kIdle};
        EXPECT_TRUE(s.Offer('y'));
        EXPECT_TRUE(keys.Feed(s.TryRead(), kStart + kIdle) == PromptKeyResult::Pending);
        EXPECT_TRUE(s.Offer('\n'));
        EXPECT_TRUE(keys.Feed(s.TryRead(), kStart + kIdle + 1) == PromptKeyResult::AllowOnce);
    }
    // y inside the idle window must not arm, so Enter cannot allow.
    {
        HidCaptureState s{};
        s.Begin();
        GuardPromptKeys keys{kStart, kIdle};
        EXPECT_TRUE(s.Offer('y'));
        EXPECT_TRUE(keys.Feed(s.TryRead(), kStart + 5) == PromptKeyResult::Pending);
        EXPECT_TRUE(s.Offer('\n'));
        EXPECT_TRUE(keys.Feed(s.TryRead(), kStart + kIdle + 10) != PromptKeyResult::AllowOnce);
    }
    // a, Enter -> allow always; n denies at once.
    {
        GuardPromptKeys keys{kStart, kIdle};
        EXPECT_TRUE(keys.Feed('a', kStart + kIdle) == PromptKeyResult::Pending);
        EXPECT_TRUE(keys.Feed('\n', kStart + kIdle + 1) == PromptKeyResult::AllowAlways);
        GuardPromptKeys deny{kStart, kIdle};
        EXPECT_TRUE(deny.Feed('n', kStart + 1) == PromptKeyResult::Deny);
    }
}

} // namespace

int main()
{
    TestRingFifoFullClear();
    TestCaptureSemantics();
    TestPromptAnswersFromHid();
    return ::duetos_host_test::finish_main("tests/host/test_hid_console_ring.cpp");
}
