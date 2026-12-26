// Desktop clocks that must follow elapsed time and not the number of composes
// or ticker passes: the notification toast, the text caret and the periodic
// repaint a window asks for. notify.cpp is compiled whole on a headless
// framebuffer; the caret and repaint functions are the real bodies from
// kernel/drivers/video/widget.cpp driven by a virtual clock.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/shadow.h"
#include "drivers/video/sound_cue.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"

#if __has_include("drivers/video/ui_cadence.h")
#include "drivers/video/ui_cadence.h"
#endif

static duetos::u64 g_now = 5000;

namespace duetos::arch
{
void SerialWrite(const char*) {}
u64 TimerTicks()
{
    return g_now;
}
} // namespace duetos::arch

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 1;
}
} // namespace duetos::sched

namespace duetos::drivers::video
{

static Theme g_theme{};
const Theme& ThemeCurrent()
{
    return g_theme;
}
ThemeId ThemeCurrentId()
{
    return ThemeId::Classic;
}
bool ThemeTactilityEffective()
{
    return false;
}
u8 ThemeIntensityEffective(u8 raw)
{
    return raw;
}
FramebufferInfo FramebufferGet()
{
    return FramebufferInfo{};
}
u32 TaskbarHeight()
{
    return 40;
}
void SoundCueError() {}
void SoundCueChime() {}
bool SoundCueIsEnabled()
{
    return false;
}
void SoundCueSetEnabled(bool) {}

static u32 g_snapshot_drops = 0;
void FramebufferDropSnapshot()
{
    ++g_snapshot_drops;
}

// Painting is never reached on the 0x0 framebuffer; these only satisfy the
// linker.
void FramebufferFillRect(u32, u32, u32, u32, u32) {}
void FramebufferDrawRect(u32, u32, u32, u32, u32, u32) {}
void FramebufferBlendFill(u32, u32, u32, u32, u32) {}
void FramebufferDrawRoundRect(u32, u32, u32, u32, u32, u32) {}
void FramebufferFillRoundRect(u32, u32, u32, u32, u32, u32) {}
bool FramebufferApplyBackdropBlur(u32, u32, u32, u32, u32, u32, u32, u32)
{
    return false;
}
void RenderSoftShadow(i32, i32, u32, u32, u32, u8, u32) {}
u32 ChromeTextMeasure(ChromeTextRole, const char*, ChromeTextWeight)
{
    return 0;
}
u32 ChromeTextRoleHeight(ChromeTextRole)
{
    return 8;
}
void ChromeTextDraw(ChromeTextRole, u32, u32, const char*, u32, u32, ChromeTextWeight) {}
// What AppLabel asks besides: 8x8 text, set at the top of its box.
void ChromeTextDrawClippedTo(ChromeTextRole, u32, u32, const char*, u32, u32, ChromeTextWeight, const ChromeTextClip&)
{
}
bool ChromeTextUsesTtf()
{
    return false;
}
u32 ChromeTextCenterY(ChromeTextRole, u32 box_y, u32)
{
    return box_y;
}

} // namespace duetos::drivers::video

#include "drivers/video/notify.cpp"

namespace duetos::drivers::video
{

// Caret state, as in widget.cpp.
static Caret g_caret{};
[[maybe_unused]] static u32 g_caret_blink_ms = kCaretBlinkDefaultMs;
static u64 g_caret_phase_start_ms = 0;
[[maybe_unused]] static u64 g_caret_moved_tick = 0;
[[maybe_unused]] constexpr u64 kCaretSettleTicks = 5;
struct CaretPaint
{
    bool valid;
    bool direct;
    bool on;
    u32 x, y, w, h;
};
static CaretPaint g_caret_paint{};
static bool g_live = true;
static u32 g_flips = 0;
[[maybe_unused]] static bool CaretLiveRect(u32* x, u32* y, u32* w, u32* h)
{
    *x = g_caret.x;
    *y = g_caret.y;
    *w = g_caret.w;
    *h = g_caret.h;
    return g_live;
}
[[maybe_unused]] static bool CaretFlipDirect(bool on)
{
    ++g_flips;
    g_caret_paint.on = on;
    return true;
}

struct RegisteredWindow
{
    bool alive;
    bool visible;
    u32 repaint_period_ticks;
    u64 repaint_last_tick;
};
static RegisteredWindow g_windows[3] = {};
[[maybe_unused]] static u32 g_window_count = 3;
[[maybe_unused]] static bool WindowValid(WindowHandle h)
{
    return h < 3 && g_windows[h].alive;
}

#include "uic_caret_next_due.inc"
#include "uic_caret_tick.inc"
#include "uic_set_repaint_period.inc"
#include "uic_repaint_due.inc"

} // namespace duetos::drivers::video

using namespace duetos;
using namespace duetos::drivers::video;

namespace
{

// Trees without the function report "nothing to do", which is their behaviour.
template <class Now> bool CaretTick([[maybe_unused]] Now now)
{
    if constexpr (requires { WindowCaretTick(now); })
        return WindowCaretTick(now);
    else
        return false;
}
template <class H> void SetPeriod([[maybe_unused]] H h, [[maybe_unused]] u32 ms)
{
    if constexpr (requires { WindowSetRepaintPeriod(h, ms); })
        WindowSetRepaintPeriod(h, ms);
}
template <class Now> bool RepaintDue([[maybe_unused]] Now now)
{
    if constexpr (requires { WindowRepaintDue(now); })
        return WindowRepaintDue(now);
    else
        return false;
}

} // namespace

int main()
{
    // Toast: 100 composes in 1 s (a window drag) do not eat a 3 s toast, and
    // the toast ends after 3 s even if nothing composes at all.
    {
        NotifyShow("saved");
        for (u32 i = 0; i < 100; ++i)
        {
            ++g_now;
            NotifyRedraw();
        }
        EXPECT_TRUE(NotifyIsActive());
        g_now += 250;
        EXPECT_FALSE(NotifyIsActive());
        g_snapshot_drops = 0;
        NotifyRedraw(); // the compose after expiry clears it once
        NotifyRedraw();
        EXPECT_TRUE(g_snapshot_drops == 1);
        NotifyShowFor("welcome", 8);
        g_now += 700;
        EXPECT_TRUE(NotifyIsActive());
        g_now += 101;
        EXPECT_FALSE(NotifyIsActive());
        NotifyRedraw();
    }

    // Caret: 10 s of a 500 ms blink with nothing else composing is 20 flips,
    // each one on the caret alone, and no flip is asked for when none is live.
    {
        g_caret = Caret{10, 10, 2, 14, true, true, {}, 1};
        g_caret_phase_start_ms = g_now * 10;
        g_caret_paint = CaretPaint{true, true, true, 10, 10, 2, 14};
        u32 composes = 0;
        for (u32 pass = 0; pass < 200; ++pass)
        {
            g_now += 5;
            composes += CaretTick(g_now) ? 1u : 0u;
        }
        std::printf("10 s of caret: %u flips, %u full composes (want 20, 0)\n", g_flips, composes);
        EXPECT_TRUE(g_flips == 20);
        EXPECT_TRUE(composes == 0);

        // Covered by a dialog or a tooltip: the flip goes through a compose.
        g_caret_paint.direct = false;
        g_now += 50;
        EXPECT_TRUE(CaretTick(g_now));

        g_live = false;
        g_caret_paint.valid = false;
        g_flips = 0;
        composes = 0;
        for (u32 pass = 0; pass < 200; ++pass)
        {
            g_now += 5;
            composes += CaretTick(g_now) ? 1u : 0u;
        }
        EXPECT_TRUE(g_flips == 0);
        EXPECT_TRUE(composes == 0);
    }

    // Periodic repaint: served once a second while visible, never when the
    // window is hidden or did not ask.
    {
        g_windows[0] = RegisteredWindow{true, true, 0, 0};
        g_windows[1] = RegisteredWindow{true, true, 0, 0};
        u32 due = 0;
        for (u32 s = 0; s < 10; ++s)
        {
            g_now += 100;
            due += RepaintDue(g_now) ? 1u : 0u;
        }
        EXPECT_TRUE(due == 0);
        SetPeriod(static_cast<WindowHandle>(1), 1000u);
        for (u32 s = 0; s < 10; ++s)
        {
            g_now += (s % 2) ? 99 : 101; // a pass is never exactly on time
            due += RepaintDue(g_now) ? 1u : 0u;
        }
        EXPECT_TRUE(due == 10);
        g_windows[1].visible = false;
        g_now += 500;
        EXPECT_FALSE(RepaintDue(g_now));
    }

    return duetos_host_test::finish_main("test_ui_cadence");
}
