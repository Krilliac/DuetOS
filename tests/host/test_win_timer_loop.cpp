// The win-timer thread's schedule. Runs the real WinTimerTickerTask from
// kernel/core/boot_tasks.cpp on the real deadline, timer, tween, quake-slide,
// tooltip and caret code from kernel/drivers/video/widget.cpp. The scheduler is
// a virtual clock that sleeps exactly as long as the thread asked for and wakes
// it early only when CompositorUnlock did, so a missing kick or a deadline left
// out of WindowCadenceNextDue shows up as late work.
//
// Also checked: every frame this loop composes has the mouse pointer in it.

#include "host_test_helper.h"

#include "drivers/video/backdrop_blur.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/gui_message_queue.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/quake_shell.h"
#include "drivers/video/theme.h"
#include "drivers/video/ui_cadence.h"
#include "drivers/video/widget.h"
#include "sched/sched.h"

#include <vector>

using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

u64 g_now = 10'000;
u64 g_end = 0;
bool g_locked = false;
bool g_woken = false;

struct Event
{
    u64 at;
    void (*run)();
};
std::vector<Event> g_events;

struct Stop
{
};

// What the loop did.
bool g_desktop_visible = true;
bool g_motion = false;
bool g_wallpaper_moves = true; // false: the Aurora backdrop, which stands still
u64 g_compose_cost = 0;
u32 g_passes = 0;
u32 g_wallpaper_frames = 0;
bool g_pointer_hidden = false;
u32 g_composes_without_pointer = 0;
std::vector<u64> g_composes;
std::vector<u64> g_fired;
std::vector<u64> g_flips;
u64 g_tooltip_shown_at = 0;
u64 g_tooltip_erased_at = 0;

} // namespace

namespace duetos::arch
{
u64 TimerTicks()
{
    return g_now;
}
} // namespace duetos::arch

namespace duetos::mm
{
void KFree(void*) {}
} // namespace duetos::mm

namespace duetos::i18n
{
void UiLeaveAudioCueDefer() {}
bool UiHasPendingAudioCue()
{
    return false;
}
bool UiFlushPendingAudioCues()
{
    return false;
}
} // namespace duetos::i18n

namespace duetos::sched
{
u64 SchedNowTicks()
{
    return g_now;
}
void MutexUnlock(Mutex*)
{
    EXPECT_TRUE(g_locked);
    g_locked = false;
}
} // namespace duetos::sched

namespace duetos::drivers::video
{

// --- State and collaborators of the widget.cpp functions below ---------

struct RegisteredWindow
{
    WindowChrome chrome;
    u64 owner_pid;
    u64 owner_tid;
    bool alive;
    bool visible;
    bool anim_active;
    u32 anim_start_x, anim_start_y, anim_start_w, anim_start_h;
    u32 anim_target_x, anim_target_y, anim_target_w, anim_target_h;
    u8 anim_total_ticks;
    u8 anim_remaining_ticks;
    u8 anim_ease;
    u8 anim_post_action;
};
static RegisteredWindow g_windows[2] = {};
static u32 g_window_count = 2;
static WindowHandle g_active_window = 1;

static bool WindowValid(WindowHandle h)
{
    return h < g_window_count && g_windows[h].alive;
}
u32 WindowPublicHandle(WindowHandle h)
{
    return 0x10000u + h;
}
bool WindowIsVisible(WindowHandle h)
{
    return WindowValid(h) && g_windows[h].visible;
}
WindowHandle WindowTopmostAt(u32, u32)
{
    return 1;
}
bool WindowGetClientRect(WindowHandle, u32* x, u32* y, u32* w, u32* h)
{
    *x = 100;
    *y = 100;
    *w = 400;
    *h = 300;
    return true;
}
void WindowMsgWakeAll() {}

struct WindowTimerSlot
{
    bool in_use;
    u32 timer_id;
    u64 owner_pid;
    u64 owner_tid;
    WindowHandle hwnd;
    u32 interval_ticks;
    u64 due_tick;
};
static WindowTimerSlot g_timers[kWindowTimersMax] = {};
static u32 g_thread_timer_next_id = 1;

GuiTimerPostResult GuiMessagePostTimer(u64, u64, const WindowMsg&)
{
    g_fired.push_back(g_now);
    return GuiTimerPostResult::Posted;
}

constexpr u32 kTooltipTextCap = 96;
static u32 g_tooltip_widget = kWidgetInvalid;
static bool g_tooltip_is_taskbar = false;
static char g_tooltip_text[kTooltipTextCap] = {};
static u64 g_tooltip_arm_tick = 0;
static u32 g_tooltip_cursor_x = 0;
static u32 g_tooltip_cursor_y = 0;
constexpr u64 kTooltipArmTicks = 100;
static u64 g_tooltip_due_tick = kUiNoDeadline;
static bool g_tooltip_painted = false;

static ButtonWidget g_widgets[1] = {};
static u32 g_widget_count = 1;
static u32 FindWidgetAt(u32 cx, u32)
{
    return (cx < 50) ? 0 : kWidgetInvalid; // one button at the left edge
}
[[maybe_unused]] static bool TooltipTextsEqual(const char*, const char*)
{
    return true;
}
[[maybe_unused]] static void CopyTooltipText(char*, u32, const char*) {}
const char* TaskbarHoverTooltipText(u32, u32)
{
    return nullptr;
}
OverlaySurface OverlaySurfaceAt(u32, u32)
{
    return OverlaySurface::Desktop;
}

static Theme g_theme{};
const Theme& ThemeCurrent()
{
    return g_theme;
}
bool ThemeTactilityEffective()
{
    return false;
}
bool ThemeMotionRequested()
{
    return g_motion;
}
bool WallpaperTick()
{
    ++g_wallpaper_frames;
    return g_wallpaper_moves;
}
bool DesktopOwnsScreen()
{
    ++g_passes;
    return g_desktop_visible;
}
DisplayMode GetDisplayMode()
{
    return DisplayMode::Desktop;
}

FramebufferInfo FramebufferGet()
{
    return FramebufferInfo{};
}
void FramebufferFillRect(u32, u32, u32, u32, u32) {}
void FramebufferDrawRect(u32, u32, u32, u32, u32, u32) {}
void FramebufferDrawRoundRect(u32, u32, u32, u32, u32, u32) {}
bool FramebufferApplyBackdropBlur(u32, u32, u32, u32, u32, u32, u32, u32)
{
    return false;
}
void FramebufferPutPixel(u32, u32, u32) {}
u32 FramebufferReadComposePixel(u32, u32)
{
    return 0;
}
void FramebufferInvalidateSnapshot(u32, u32, u32, u32) {}
void FramebufferPresent()
{
    g_flips.push_back(g_now); // only CaretFlipDirect presents on its own here
}
void RenderSoftShadow(duetos::i32, duetos::i32, u32, u32, u32, u8, u32) {}
u32 ChromeTextMeasure(ChromeTextRole, const char*, ChromeTextWeight)
{
    return 40;
}
u32 ChromeTextRoleHeight(ChromeTextRole)
{
    return 8;
}
void ChromeTextDraw(ChromeTextRole, u32, u32, const char*, u32, u32, ChromeTextWeight) {}

static u32 g_pointer_x = 900;
static u32 g_pointer_y = 700;
void CursorPosition(u32* x, u32* y)
{
    *x = g_pointer_x;
    *y = g_pointer_y;
}
void CursorHide()
{
    g_pointer_hidden = true;
}
void CursorShow()
{
    g_pointer_hidden = false;
}

static Caret g_caret{};
static u32 g_caret_blink_ms = kCaretBlinkDefaultMs;
static u64 g_caret_phase_start_ms = 0;
static u64 g_caret_moved_tick = 0;
constexpr u64 kCaretSettleTicks = 5;
constexpr u32 kCaretRgb = 0;
struct CaretPaint
{
    bool valid;
    bool direct;
    bool on;
    u32 x, y, w, h;
};
constexpr u32 kCaretUnderlayMaxPixels = 2048;
static CaretPaint g_caret_paint{};
static u32 g_caret_underlay[kCaretUnderlayMaxPixels] = {};

static QuakeShellCoreState g_quake{};
bool QuakeShellIsTargetOpen()
{
    return g_quake.IsTargetOpen();
}
u8 QuakeShellAnimProgress()
{
    return g_quake.AnimProgress();
}
bool QuakeShellStepAnim()
{
    return g_quake.StepAnim();
}

static bool g_anim_was_running = false;
static u64 g_anim_last_tick = 0;
static bool g_quake_was_animating = false;
static u64 g_quake_last_tick = 0;
[[maybe_unused]] static bool g_cadence_desktop_hidden = false;

static bool g_cadence_kick_pending = false;
static duetos::sched::WaitQueue g_cadence_wq{};
static u64 g_cadence_sequence = 1;
static duetos::sched::Mutex g_compositor_mutex{};
static bool g_msg_wake_pending = false;
constexpr u32 kMaxPendingPresentFrees = 64;
static void* g_pending_present_free[kMaxPendingPresentFrees] = {};
static u32 g_pending_present_free_count = 0;
static void WakeWindowMsgWaitersNow() {}
static void WakeWaitersNow(duetos::sched::WaitQueue* wq)
{
    EXPECT_FALSE(g_locked);
    g_woken = g_woken || wq == &g_cadence_wq;
}

void CompositorLock()
{
    EXPECT_FALSE(g_locked);
    g_locked = true;
}

// --- The code under test ------------------------------------------------

#include "wtl_kick.inc"
#include "wtl_tooltip_schedule.inc"
#include "wtl_tooltip_track.inc"
#include "wtl_tooltip_render.inc"
#include "wtl_animate.inc"
#include "wtl_animate_step_one.inc"
#include "wtl_animate_step_all.inc"
#include "wtl_any_animating.inc"
#include "wtl_animate_advance.inc"
#include "wtl_unlock_only.inc" // CompositorUnlock ends in it
#include "wtl_unlock.inc"
#include "wtl_caret_live_rect.inc"
#include "wtl_caret_compose_paint.inc"
#include "wtl_caret_flip_direct.inc"
#include "wtl_quake_animating.inc"
#include "wtl_quake_advance.inc"
#include "wtl_find_timer_slot.inc"
#include "wtl_alloc_timer_slot.inc"
#include "wtl_timer_set.inc"
#include "wtl_thread_timer_set.inc"
#include "wtl_timer_tick.inc"
#include "wtl_caret_changed.inc"
#include "wtl_caret_create.inc"
#include "wtl_caret_set_pos.inc"
#include "wtl_caret_show.inc"
#include "wtl_caret_destroy.inc"
#include "wtl_caret_next_due.inc"
#include "wtl_caret_tick.inc"
#include "wtl_next_due.inc"
#include "wtl_step.inc"
#include "wtl_sequence.inc"
#include "wtl_wait.inc"

// The parts of DesktopCompose that take part in the schedule, plus its cost.
void DesktopCompose(u32, const char*)
{
    EXPECT_TRUE(g_locked);
    g_composes.push_back(g_now);
    g_composes_without_pointer += g_pointer_hidden ? 1u : 0u;
    QuakeShellAdvance(g_now);
    const bool tooltip_was_painted = g_tooltip_painted;
    WidgetTooltipRender();
    if (g_tooltip_painted && !tooltip_was_painted)
        g_tooltip_shown_at = g_now;
    if (!g_tooltip_painted && tooltip_was_painted)
        g_tooltip_erased_at = g_now;
    CaretComposePaint();
    g_now += g_compose_cost;
}

} // namespace duetos::drivers::video

namespace duetos::sched
{

// The thread sleeps here. Other threads' work (g_events) runs while it sleeps,
// or right after it dropped the lock when it was busy past their time.
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue* wq, const u64* sequence,
                                                                         u64 observed_sequence, u64 ticks)
{
    using namespace duetos::drivers::video;
    EXPECT_TRUE(wq == &g_cadence_wq);
    EXPECT_FALSE(g_locked);
    if (g_now >= g_end)
        throw Stop{};
    const u64 deadline = g_now + ticks;
    while (!g_events.empty() && g_events.front().at <= deadline)
    {
        const Event e = g_events.front();
        g_events.erase(g_events.begin());
        g_now = (e.at > g_now) ? e.at : g_now;
        g_woken = false;
        CompositorLock();
        e.run();
        CompositorUnlock();
        if (g_woken && *sequence != observed_sequence)
            return WaitQueueBlockResult::Woken;
    }
    g_now = (deadline > g_now) ? deadline : g_now;
    return WaitQueueBlockResult::TimedOut;
}

} // namespace duetos::sched

// No resolution is on trial here; test_display_trial_return.cpp runs the
// loop with one.
namespace duetos::apps::settings
{
bool SettingsDisplayTrialTick()
{
    return false;
}
bool SettingsDisplayTrialFrameDue()
{
    return false;
}
u64 SettingsDisplayTrialNextDue()
{
    return duetos::drivers::video::kUiNoDeadline;
}
} // namespace duetos::apps::settings

namespace duetos::core
{
enum class LoginMode : u8
{
    Gui,
};
bool LoginIsActive()
{
    return false;
}
LoginMode LoginCurrentMode()
{
    return LoginMode::Gui;
}
void LoginRepaint() {}

#include "wtl_task.inc"
} // namespace duetos::core

using namespace duetos::drivers::video;

namespace
{

void Reset()
{
    for (auto& t : g_timers)
        t = {};
    g_windows[1] = {};
    g_windows[1].alive = true;
    g_windows[1].visible = true;
    g_windows[1].owner_pid = 7;
    g_windows[1].owner_tid = 70;
    g_windows[1].chrome.w = 400;
    g_windows[1].chrome.h = 300;
    g_widgets[0].owner = 1;
    g_widgets[0].label = "OK";
    g_desktop_visible = true;
    g_motion = false;
    g_compose_cost = 0;
    g_passes = 0;
    g_wallpaper_frames = 0;
    g_composes.clear();
    g_fired.clear();
    g_flips.clear();
    g_events.clear();
}

void Run(u64 ticks)
{
    g_end = g_now + ticks;
    try
    {
        duetos::core::WinTimerTickerTask(nullptr);
    }
    catch (const Stop&)
    {
    }
}

} // namespace

int main()
{
    // Nothing armed: about one pass a second and no compose.
    Reset();
    Run(1000);
    std::printf("idle 10 s: %u passes, %zu composes\n", g_passes, g_composes.size());
    EXPECT_TRUE(g_passes <= 12);
    EXPECT_TRUE(g_composes.empty());

    // 500 ms timers armed in the middle of an idle sleep fire on the tick, also
    // while the login screen covers the desktop.
    for (const bool visible : {true, false})
    {
        Reset();
        g_desktop_visible = visible;
        const u64 armed = g_now + 30;
        g_events = {{armed,
                     []
                     {
                         EXPECT_TRUE(WindowTimerSet(7, 1, 1, 500));
                         EXPECT_TRUE(g_cadence_kick_pending);
                     }},
                    {armed + 1010, []
                     {
                         g_timers[0] = {};
                         g_fired.clear();
                         EXPECT_TRUE(WindowThreadTimerSet(8, 80, 0, 500) != 0);
                         EXPECT_TRUE(g_cadence_kick_pending);
                     }}};
        Run(1000);
        EXPECT_TRUE(g_fired.size() == 20);
        for (u32 i = 0; i < g_fired.size(); ++i)
            EXPECT_TRUE(g_fired[i] == armed + 50 * (i + 1));
        Run(1000);
        EXPECT_TRUE(g_fired.size() >= 19);
        for (u32 i = 0; i < g_fired.size(); ++i)
            EXPECT_TRUE(g_fired[i] == armed + 1010 + 50 * (i + 1));
    }

    // A tween of 20 ticks ends after 20 ticks with composes that take 3, and it
    // is drawn on the way.
    {
        Reset();
        g_compose_cost = 3;
        static u64 armed;
        armed = g_now + 30;
        g_events = {{armed, []
                     {
                         WindowAnimate(1, 300, 200, 200, 100, 20);
                         EXPECT_TRUE(g_cadence_kick_pending);
                     }}};
        Run(300);
        EXPECT_FALSE(g_windows[1].anim_active);
        EXPECT_TRUE(g_windows[1].chrome.x == 300 && g_windows[1].chrome.w == 200);
        const u64 last = g_composes.empty() ? 0 : g_composes.back();
        std::printf("tween of 20 ticks: %zu composes, last at +%d\n", g_composes.size(),
                    static_cast<int>(last - armed));
        EXPECT_TRUE(g_composes.size() >= 5);
        EXPECT_TRUE(last >= armed + 19 && last <= armed + 23);
    }

    // The quake console slides open and shut in 6 ticks (48 of 255 a tick) after
    // the one compose its hot key makes.
    for (u32 round = 0; round < 2; ++round)
    {
        Reset();
        g_compose_cost = 3;
        const u64 armed = g_now + 30;
        g_events = {{armed, []
                     {
                         g_quake.Toggle();
                         DesktopCompose(0, nullptr);
                         EXPECT_TRUE(g_cadence_kick_pending);
                     }}};
        Run(300);
        EXPECT_FALSE(QuakeShellAnimating());
        EXPECT_TRUE(g_quake.AnimProgress() == (round == 0 ? 255 : 0));
        EXPECT_TRUE(g_composes.size() >= 2 && g_composes.back() <= armed + 12);
    }

    // A tooltip shows when the hover delay ends and goes when the pointer does.
    {
        Reset();
        const u64 armed = g_now + 30;
        g_events = {{armed,
                     []
                     {
                         WidgetTooltipTrack(10, 10, g_now);
                         EXPECT_TRUE(g_cadence_kick_pending);
                     }},
                    // An unrelated wake-up, so that the loop's longest sleep does not
                    // end on the tooltip's tick by chance.
                    {armed + 40, [] { EXPECT_TRUE(WindowTimerSet(7, 1, 1, 10'000)); }},
                    {armed + 230, []
                     {
                         WidgetTooltipTrack(500, 500, g_now);
                         EXPECT_TRUE(g_cadence_kick_pending);
                     }}};
        Run(500);
        EXPECT_TRUE(g_tooltip_shown_at == armed + 100);
        EXPECT_TRUE(g_tooltip_erased_at == armed + 230);
        EXPECT_TRUE(g_composes.size() == 2);
    }

    // A caret shown without a repaint by its application appears after the
    // settle time, then blinks every 500 ms without a compose.
    {
        Reset();
        const u64 armed = g_now + 30;
        g_events = {{armed, []
                     {
                         WindowCaretCreate(1, 2, 14);
                         EXPECT_TRUE(g_cadence_kick_pending);
                         g_cadence_kick_pending = false;
                         WindowCaretSetPos(150, 150);
                         EXPECT_TRUE(g_cadence_kick_pending);
                         g_cadence_kick_pending = false;
                         WindowCaretShow(true);
                         EXPECT_TRUE(g_cadence_kick_pending);
                     }}};
        Run(1025);
        EXPECT_TRUE(g_composes.size() == 1 && g_composes[0] == armed + kCaretSettleTicks);
        std::printf("caret for 10 s: %zu flips\n", g_flips.size());
        EXPECT_TRUE(g_flips.size() >= 19 && g_flips.size() <= 20);
        for (u32 i = 0; i < g_flips.size(); ++i)
            EXPECT_TRUE(g_flips[i] == armed + 50 * (i + 1));

        // Under the pointer each flip is a compose.
        g_pointer_x = 145;
        g_pointer_y = 145;
        g_composes.clear();
        g_flips.clear();
        Run(500);
        EXPECT_TRUE(g_composes.size() >= 9 && g_flips.empty());
        g_pointer_x = 900;
        g_pointer_y = 700;
        WindowCaretDestroy();
        Run(200);
    }

    // motion=on is 25 frames a second.
    {
        Reset();
        g_motion = true;
        g_compose_cost = 2;
        Run(1000);
        std::printf("motion for 10 s: %u wallpaper frames\n", g_wallpaper_frames);
        EXPECT_TRUE(g_wallpaper_frames >= 249 && g_wallpaper_frames <= 252);
        EXPECT_TRUE(g_composes.size() == g_wallpaper_frames);

        // A wallpaper with nothing that moves costs no compose, and does not
        // swallow the compose that something else asked for.
        Reset();
        g_motion = true;
        g_wallpaper_moves = false;
        Run(1000);
        EXPECT_TRUE(g_wallpaper_frames >= 249 && g_composes.empty());
        Reset();
        g_motion = true;
        const u64 armed = g_now + 30;
        g_events = {{armed, [] { WindowAnimate(1, 300, 200, 200, 100, 20); }}};
        Run(300);
        EXPECT_FALSE(g_windows[1].anim_active);
        std::printf("tween over a still wallpaper: %zu composes\n", g_composes.size());
        EXPECT_TRUE(g_composes.size() >= 15 && g_composes.size() <= 21);
        g_wallpaper_moves = true;
    }

    // The pointer is part of each frame. Hiding it around a compose publishes a
    // frame without it: at 25 FPS it is gone most of the time.
    std::printf("composes without the pointer: %u\n", g_composes_without_pointer);
    EXPECT_TRUE(g_composes_without_pointer == 0);

    return duetos_host_test::finish_main("test_win_timer_loop");
}
