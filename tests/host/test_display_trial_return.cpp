// tests/host/test_display_trial_return.cpp
//
// Settings > Display tries a resolution and takes it back when nobody
// confirms it. This runs that whole path, compiled verbatim from the kernel
// sources via host_kernel_function() / fuvm_extract_span():
//   kernel/apps/settings_display.cpp   ApplySelectedResolutionMode,
//       KeepPendingResolutionMode, SettingsDisplayRevertTick,
//       SettingsDisplayTrialTick, the click on the action line in Mouse()
//   kernel/drivers/video/widget.cpp    DesktopSetResolution,
//       DesktopRelayoutAfterModeChange, RelayoutDesktopForGeometry and the
//       layout hold around them
//   kernel/drivers/video/menu.cpp      MenuClose, MenuCloseAfterPick,
//       MenuSetCancelNotify, MenuIsOpen, MenuContext
//   kernel/subsystems/win32/window_syscall.cpp  TrackPopupCompleteFromKernel,
//       TrackPopupMenuCancelled, the lines of DoWinTrackPopup that open the
//       popup's menu
//   kernel/core/boot_tasks.cpp         StartMenuToggleLocked,
//       WinTimerTickerTask
//   kernel/core/session_restore.cpp    SessionRestoreSave, the window lines
//       of FormatPayload
// The display, the window registry's storage, the scheduler, the paint and
// the disk are stand-ins.
//
// What it holds the kernel to:
//   - the return happens at the deadline, to the size that was live before,
//     not before it, not after Keep, and a failed switch is reported;
//   - a TrackPopupMenu popup that is open when the screen changes is
//     answered with "cancel" (the program waits without a timeout), and so
//     is one closed by the start key on the Aero themes;
//   - the windows come back with the resolution, and their trial positions
//     are not written to the session file meanwhile, while everything else a
//     save carries (theme, settings) still is: the save at power-off must
//     not be lost to a trial;
//   - the second half of a double click does not confirm the mode;
//   - the return does not run on the task that does the disk work.

#include "host_test_helper.h"

#include "apps/settings_saved_mode.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/contrast.h"
#include "drivers/video/menu.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/ui_cadence.h"
#include "drivers/video/window_refit.h"
#include "subsystems/win32/window_syscall.h"

#include <cstring>
#include <functional>
#include <string>
#include <vector>

// Counted: a warning that repeats once a second is a finding of its own.
static unsigned g_klog_warns = 0;
#define KLOG_WARN(subsystem, message) (++g_klog_warns)
#define KLOG_INFO(subsystem, message) ((void)0)

using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// ---------------------------------------------------------------------------
// Stand-ins: clock, scheduler, display.
// ---------------------------------------------------------------------------
namespace
{
u64 g_now_ticks = 1000;
u32 g_fb_w = 1280;
u32 g_fb_h = 800;
bool g_set_mode_fails = false;
bool g_set_mode_rolls_back = false; // refused after the device was touched
bool g_set_mode_dies = false;       // ... and the way back failed as well
u32 g_set_mode_calls = 0;
std::string g_last_toast;
bool g_last_toast_is_warning = false;
u32 g_last_toast_ttl = 0;
u64 g_toast_expire_tick = 0; // a toast lives until this tick (notify.cpp expire_tick)
u32 g_condvar_signals = 0;
u32 g_desktop_composes = 0;
u32 g_login_repaints = 0;
u32 g_double_click_ticks = 50; // 500 ms, the kernel's default
bool g_login_gate_up = false;
// A backend may keep the video memory across a mode switch (Bochs clears it,
// test_bochs_vbe_clear.cpp): until something paints, the new surface shows the
// old frame at the new pitch.
bool g_old_frame_on_screen = false;
bool g_black_fill_waits = false;
u32 g_black_presents = 0;
// What Draw() put on the action line under the resolution list.
struct ActionLinePaint
{
    std::string text;
    u32 text_x = 0;
    u32 ink = 0;
    u32 fill = 0;
    u32 text_y = 0;
    bool body_role = false;
    std::string key; // the right-aligned key hint
    u32 key_ink = 0;
    u32 key_right = 0;  // where it ends
    bool band = false;  // a filled shape behind the text
    bool round = false; // with round corners
    u32 band_h = 0;
    u32 band_w = 0;
    u32 band_rgb = 0;
    u32 outline_px = 0; // 0: none
    u32 outline_rgb = 0;
    bool bar = false;
    u32 bar_rgb = 0;
};
ActionLinePaint g_action_paint;
u32 g_pointer_x = 0;
u32 g_pointer_y = 0;
u32 g_window_under_pointer = 0; // 0: the Settings window
struct StopTask
{
};
// The win-timer task sleeps on this clock (RunFor): exactly as long as it
// asked for, or until somebody's CompositorUnlock woke it. What other tasks
// do meanwhile is a list of events.
struct Event
{
    u64 at;
    std::function<void()> run;
};
std::vector<Event> g_events;
u64 g_run_until = 0;
bool g_cadence_kick_pending = false;
u64 g_cadence_sequence = 1;
u32 g_win_timer_passes = 0;
u32 g_compose_cost = 0;
std::vector<u64> g_compose_ticks;
} // namespace

namespace duetos::arch
{
inline constexpr u64 kTickFrequencyHz = 100;
u64 TimerTicks()
{
    return g_now_ticks;
}
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::sched
{
struct Mutex
{
};
struct Condvar
{
};
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
void CondvarSignal(Condvar*)
{
    ++g_condvar_signals;
}
u64 SchedNowTicks()
{
    return g_now_ticks; // the same counter as arch::TimerTicks
}
} // namespace duetos::sched

namespace duetos::drivers::gpu
{
namespace
{
DisplayMode g_modes[3] = {};
void InitModes()
{
    g_modes[0].width = 1280;
    g_modes[0].height = 800;
    g_modes[1].width = 1024;
    g_modes[1].height = 768;
    g_modes[2].width = 800;
    g_modes[2].height = 600;
}
} // namespace

const DisplayMode& DisplayModeAt(u32 index)
{
    return g_modes[index < 3u ? index : 0u];
}
u32 DisplayModeCount()
{
    return 3u;
}
u32 DisplayCurrentModeIndex()
{
    for (u32 i = 0; i < 3u; ++i)
    {
        if (g_modes[i].width == g_fb_w && g_modes[i].height == g_fb_h)
        {
            return i;
        }
    }
    return 3u;
}
bool DisplayModesetAvailable()
{
    return true;
}
DisplaySetModeResult DisplaySetModeDetailed(u32 width, u32 height)
{
    ++g_set_mode_calls;
    if (g_set_mode_dies)
    {
        return DisplaySetModeResult::kFailedFrameLost;
    }
    if (g_set_mode_fails)
    {
        return DisplaySetModeResult::kFailed;
    }
    if (g_set_mode_rolls_back)
    {
        return DisplaySetModeResult::kRecoveredPrior;
    }
    g_old_frame_on_screen = g_old_frame_on_screen || width != g_fb_w || height != g_fb_h;
    g_fb_w = width;
    g_fb_h = height;
    return DisplaySetModeResult::kApplied;
}
} // namespace duetos::drivers::gpu

// ---------------------------------------------------------------------------
// The compositor side: window storage stand-in, the real relayout.
// ---------------------------------------------------------------------------
namespace duetos::drivers::video
{
struct FramebufferInfo
{
    u32 width;
    u32 height;
};
FramebufferInfo FramebufferGet()
{
    return FramebufferInfo{g_fb_w, g_fb_h};
}
bool FramebufferAvailable()
{
    return true;
}
void FramebufferDropSnapshot() {}
void FramebufferClear(u32 rgb)
{
    g_black_fill_waits = rgb == 0u;
}
void FramebufferPresent()
{
    if (g_black_fill_waits)
    {
        g_black_fill_waits = false;
        g_old_frame_on_screen = false;
        ++g_black_presents;
    }
}
// The paint calls of the action line in Settings > Display.
enum class ChromeTextRole : u8
{
    Body,
    Caption,
};
u32 ChromeTextMeasure(ChromeTextRole, const char* text)
{
    return 8u * static_cast<u32>(std::strlen(text));
}
// Puts an 8 px cell in the middle.
u32 ChromeTextCenterY(ChromeTextRole, u32 box_y, u32 box_h)
{
    return box_y + (box_h - 8u) / 2u;
}
void ChromeTextDraw(ChromeTextRole role, u32 x, u32 y, const char* text, u32 fg, u32 bg)
{
    if (!g_action_paint.text.empty())
    {
        g_action_paint.key = text;
        g_action_paint.key_right = x + ChromeTextMeasure(role, text);
        g_action_paint.key_ink = fg;
        return;
    }
    g_action_paint.text = text;
    g_action_paint.text_x = x;
    g_action_paint.text_y = y;
    g_action_paint.body_role = role == ChromeTextRole::Body;
    g_action_paint.ink = fg;
    g_action_paint.fill = bg;
}
void FramebufferFillRoundRect(u32, u32, u32 w, u32 h, u32, u32 rgb)
{
    g_action_paint.band = true;
    g_action_paint.round = true;
    g_action_paint.band_w = w;
    g_action_paint.band_h = h;
    g_action_paint.band_rgb = rgb;
}
void FramebufferFillRect(u32, u32, u32 w, u32 h, u32 rgb)
{
    if (w <= 4u)
    {
        g_action_paint.bar = true;
        g_action_paint.bar_rgb = rgb;
        return;
    }
    g_action_paint.band = true;
    g_action_paint.band_w = w;
    g_action_paint.band_h = h;
    g_action_paint.band_rgb = rgb;
}
void FramebufferDrawRect(u32, u32, u32, u32, u32 rgb, u32 thickness)
{
    g_action_paint.outline_px = thickness;
    g_action_paint.outline_rgb = rgb;
}
inline constexpr u32 kNotifyDefaultTtlTicks = 3; // seconds, as in notify.h
enum class NotifyKind : u8
{
    Info = 0,
    Success = 1,
    Warning = 2,
    Error = 3,
};
void NotifyShowKindFor(const char* text, NotifyKind kind, u32 ttl_ticks)
{
    g_last_toast = text;
    g_last_toast_is_warning = kind == NotifyKind::Warning;
    g_last_toast_ttl = ttl_ticks;
    g_toast_expire_tick = g_now_ticks + static_cast<u64>(ttl_ticks) * arch::kTickFrequencyHz;
}
void NotifyShow(const char* text)
{
    NotifyShowKindFor(text, NotifyKind::Info, kNotifyDefaultTtlTicks);
}
u32 WindowDoubleClickTicks()
{
    return g_double_click_ticks;
}

inline constexpr u32 kMaxWindows = 40;
inline constexpr u32 kWidgetInvalid = 0xFFFFFFFFu;
struct WindowChrome
{
    u32 x, y, w, h;
};
// The fields of widget.cpp's RegisteredWindow a resolution change reads.
struct RegisteredWindow
{
    WindowChrome chrome;
    u32 generation;
    u32 saved_x, saved_y, saved_w, saved_h;
    bool anim_active;
    bool alive;
    bool dirty;
    bool maximized;
    bool snapped;
};
struct BspStandIn
{
    bool IsAutoBspEnabled() const { return false; }
};
struct SnapPopoverOverlayState
{
    bool open = false;
};

enum class DisplayMode : u8
{
    Desktop,
    Tty,
};
enum class ThemeId : u8
{
    Duet,
    DuetAero,
    DuetClassic,
    HighContrast,
};
struct Theme
{
    u32 desktop_bg;
    u32 taskbar_tab_inactive;
    u32 window_border;
};

namespace
{
RegisteredWindow g_windows[kMaxWindows] = {};
BspStandIn g_bsp_mgr;
SnapPopoverOverlayState g_snap_popover;
u32 g_tooltip_widget = kWidgetInvalid;
ThemeId g_theme = ThemeId::Duet;
Theme g_theme_colours{0x00102030u, 0x00B0B4B8u, 0x00404448u};

// menu.cpp's state; the real MenuClose / MenuIsOpen / MenuContext run on it.
u32 g_panel_depth = 0;
u32 g_context = 0;
u32 g_window_identity = 0;
MenuCancelFn g_cancel_notify = nullptr;

// The taskbar tooltip, and three flyouts that store the anchor they were
// opened at.
bool g_tooltip_is_taskbar = false;
char g_tooltip_text[96] = {};
bool g_calendar_open = false;
bool g_netpanel_open = false;
bool g_volume_flyout_open = false;
// The tray flyout and the Control Center behind the same pair of calls.
bool g_tray_flyout_open = false;
// The dock chevron's hover highlight (taskbar.cpp), set by the mouse reader.
bool g_chevron_hover = false;

// widget.cpp's layout hold.
WindowTrialHold g_layout_hold[kMaxWindows] = {};
u32 g_layout_hold_fb_w = 0;
u32 g_layout_hold_fb_h = 0;
u8 g_layout_hold_active = 0;
[[maybe_unused]] u32 g_layout_hold_epoch = 0;
bool g_relayout_happened = false;

bool WindowAnimateStepOne(RegisteredWindow&)
{
    return false;
}
void DesktopApplyBspTiling() {}
// 40 px taskbar along the bottom, as in the review's example.
SnapRect WorkAreaRectFor(u32 fb_w, u32 fb_h)
{
    return SnapRect{0u, 0u, fb_w, fb_h - 40u};
}
} // namespace

using WindowHandle = u32;
inline constexpr u32 kWindowInvalid = 0xFFFFFFFFu;
// The session file's view of the windows: role i is window slot i.
inline constexpr u32 kRoleWindows = 2;
enum class ThemeRole : u32
{
    kCount = kRoleWindows,
};
WindowHandle ThemeRoleWindow(ThemeRole role)
{
    return static_cast<WindowHandle>(role);
}
// Runs once, just before the save reads window 1.
void (*g_before_bounds_of_window_1)() = nullptr;
bool WindowGetBounds(WindowHandle h, u32* x_out, u32* y_out, u32* w_out, u32* h_out)
{
    if (h == 1u && g_before_bounds_of_window_1 != nullptr)
    {
        void (*const hook)() = g_before_bounds_of_window_1;
        g_before_bounds_of_window_1 = nullptr;
        hook();
    }
    if (h >= kMaxWindows || !g_windows[h].alive)
    {
        return false;
    }
    const WindowChrome& c = g_windows[h].chrome;
    *x_out = c.x;
    *y_out = c.y;
    *w_out = c.w;
    *h_out = c.h;
    return true;
}
enum class WindowResizeEdge : u8
{
    None = 0,
    Right = 2,
};
void CursorPosition(u32* x, u32* y)
{
    *x = g_pointer_x;
    *y = g_pointer_y;
}
WindowHandle WindowTopmostAt(u32, u32)
{
    return g_window_under_pointer;
}
// Every identity still names its window: only the screen changes here.
WindowHandle WindowResolvePublicHandle(u64 hwnd)
{
    return static_cast<WindowHandle>(hwnd);
}
enum class NetPanelMode : u8
{
    Closed = 0,
    Preview = 1,
};
bool CalendarIsOpen()
{
    return g_calendar_open;
}
void CalendarClose()
{
    g_calendar_open = false;
}
NetPanelMode NetPanelCurrentMode()
{
    return g_netpanel_open ? NetPanelMode::Preview : NetPanelMode::Closed;
}
void NetPanelClose()
{
    g_netpanel_open = false;
}
bool VolumeFlyoutIsOpen()
{
    return g_volume_flyout_open;
}
void VolumeFlyoutClose()
{
    g_volume_flyout_open = false;
}
bool TrayFlyoutIsOpen()
{
    return g_tray_flyout_open;
}
void TaskbarChevronSetHover(bool hovered)
{
    g_chevron_hover = hovered;
}
void TrayFlyoutClose()
{
    g_tray_flyout_open = false;
}

void TaskbarReanchor() {}
void CursorMove(i32, i32) {}
void CursorHide() {}
void CursorShow() {}
void CompositorLock() {}
void CompositorUnlock()
{
    if (g_cadence_kick_pending)
    {
        g_cadence_kick_pending = false;
        ++g_cadence_sequence;
    }
}
void WindowCadenceKick()
{
    g_cadence_kick_pending = true;
}
void DesktopCompose(u32, void*)
{
    ++g_desktop_composes;
    g_compose_ticks.push_back(g_now_ticks);
    g_now_ticks += g_compose_cost;
    g_old_frame_on_screen = false;
}
const Theme& ThemeCurrent()
{
    return g_theme_colours;
}
ThemeId ThemeCurrentId()
{
    return g_theme;
}
bool IsDuetAeroTheme(ThemeId id)
{
    return id == ThemeId::DuetAero;
}
DisplayMode GetDisplayMode()
{
    return DisplayMode::Desktop;
}
bool QuickLauncherIsOpen()
{
    return false;
}
void QuickLauncherClose() {}
void OskClearHover() {}
bool AltTabHudIsOpen()
{
    return false;
}
void AltTabHudClose() {}
void AeroStartMenuClose() {}
bool TopStripIsMenuOpen()
{
    return false;
}
void TopStripCloseMenu() {}
bool AeroStartMenuIsOpen()
{
    return false;
}
bool DuetStartMenuIsOpen()
{
    return false;
}
void DuetStartMenuClose() {}
void DuetStartMenuOpen() {}
void TaskbarStartBounds(u32* x, u32* y, u32* w, u32* h)
{
    *x = 0;
    *y = 0;
    *w = 40;
    *h = 40;
}
void AeroStartMenuToggle(u32) {}
// The win-timer task's other work (test_win_timer_loop.cpp runs the real
// schedule): nothing else is armed here.
bool ThemeMotionRequested()
{
    return false;
}
bool WallpaperTick()
{
    return false;
}
bool DesktopOwnsScreen()
{
    return !g_login_gate_up;
}
bool WindowCadenceStep(u64, bool)
{
    ++g_win_timer_passes;
    return false;
}
u64 WindowCadenceNextDue(u64, bool)
{
    return kUiNoDeadline;
}
u64 WindowCadenceSequence()
{
    return g_cadence_sequence;
}
// The task never returns; the fixture stops it here, after the one pass of
// WinTimerPass or when the time of RunFor is over.
void WindowCadenceWait(u64 observed_sequence, u64 ticks)
{
    if (g_now_ticks >= g_run_until)
    {
        throw StopTask{};
    }
    const u64 deadline = g_now_ticks + ticks;
    while (!g_events.empty() && g_events.front().at <= deadline && g_events.front().at < g_run_until)
    {
        const Event event = g_events.front();
        g_events.erase(g_events.begin());
        g_now_ticks = event.at > g_now_ticks ? event.at : g_now_ticks;
        CompositorLock();
        event.run();
        CompositorUnlock();
        if (g_cadence_sequence != observed_sequence)
        {
            return;
        }
    }
    if (deadline >= g_run_until)
    {
        g_now_ticks = g_run_until > g_now_ticks ? g_run_until : g_now_ticks;
        throw StopTask{};
    }
    g_now_ticks = deadline > g_now_ticks ? deadline : g_now_ticks;
}

// The opener's side of MenuOpen: one root panel with this context. Layout
// and hover are not what this test is about (test_l07_overlay_line.cpp runs
// the real MenuOpen).
void MenuOpen(const MenuItem* items, u32 count, u32, u32, u32 context)
{
    if (g_cancel_notify != nullptr)
    {
        MenuClose();
    }
    if (items == nullptr || count == 0)
    {
        return;
    }
    g_panel_depth = 1;
    g_context = context;
}

#include "dtr_menu_set_cancel_notify.inc"
#include "dtr_menu_close_after_pick.inc"
#include "dtr_menu_close.inc"
#include "dtr_menu_context.inc"
#include "dtr_menu_is_open.inc"

#include "dtr_layout_hold_active.inc"
// Stops a DesktopLayoutHoldDrop right after it cleared the flag, as when its
// task is preempted there, or slower than a save on another CPU.
bool g_preempt_drop = false;
struct Preempted
{
};
template <typename T> T HoldDropStep(T value)
{
    if (g_preempt_drop && g_layout_hold_active == 0)
    {
        throw Preempted{};
    }
    return value;
}
#define __atomic_exchange_n(p, v, o) HoldDropStep(__atomic_exchange_n(p, v, o))
#define __atomic_fetch_add(p, v, o) HoldDropStep(__atomic_fetch_add(p, v, o))
#define __atomic_store_n(p, v, o) (__atomic_store_n(p, v, o), (void)HoldDropStep(0))
#include "dtr_layout_hold_drop.inc"
#undef __atomic_exchange_n
#undef __atomic_fetch_add
#undef __atomic_store_n
#include "dtr_layout_hold_epoch.inc"
#include "dtr_layout_hold_bounds.inc"
namespace
{
#include "dtr_window_layout_of.inc"
#include "dtr_window_layout_put.inc"
#include "dtr_relayout_for_geometry.inc"
} // namespace
#include "dtr_layout_hold_begin.inc"
#include "dtr_relayout_take_happened.inc"
#include "dtr_relayout_after_mode_change.inc"
#include "dtr_desktop_set_resolution.inc"
} // namespace duetos::drivers::video

// ---------------------------------------------------------------------------
// The Win32 side: a program waiting in TrackPopupMenu.
// ---------------------------------------------------------------------------
namespace duetos::subsystems::win32
{
namespace
{
duetos::sched::Mutex g_tp_lock{};
duetos::sched::Condvar g_tp_done{};
bool g_tp_in_flight = false;
bool g_tp_completed = false;
u32 g_tp_result = 0;
const duetos::drivers::video::MenuItem g_tp_items[1] = {{"Copy", 10u, 0u, nullptr, 0u}};
} // namespace

#include "dtr_tp_complete_from_kernel.inc"
#include "dtr_tp_menu_cancelled.inc"

// DoWinTrackPopup up to its wait: the popup is in flight and its menu is
// open. The lines that open the menu are the kernel's own.
void OpenTrackedPopup()
{
    using namespace duetos::drivers::video;
    g_tp_in_flight = true;
    g_tp_completed = false;
    g_tp_result = 0xDEADu;
    g_condvar_signals = 0;
    const struct
    {
        u32 root_count;
    } req{1u};
    const i64 ax = 100;
    const i64 ay = 100;
#include "dtr_tp_open_menu.inc"
}

// What the waiting program sees: has TrackPopupMenu returned, and with what.
bool PopupReturned()
{
    return g_tp_completed;
}
u32 PopupResult()
{
    return g_tp_result;
}
} // namespace duetos::subsystems::win32

// ---------------------------------------------------------------------------
// Settings > Display: the real apply / keep / return and the action click.
// ---------------------------------------------------------------------------
namespace duetos::apps::settings
{
namespace
{
constexpr u64 kRevertSeconds = 10;
constexpr u32 kActionLineX = 40; // where the test has Draw() put the line
#include "dtr_mode_action_metrics.inc"
u32 g_sel = 0;
bool g_selftest_mode_rows = false;
bool g_pending = false;
u64 g_revert_deadline_ticks = 0;
u32 g_prev_w = 0;
u32 g_prev_h = 0;
u64 g_keep_click_from_ticks = 0;
bool g_trial_frame_owed = false;
u64 g_trial_frame_seconds = ~0ULL;
bool g_trial_frame_click_live = false;
SavedDisplayMode g_saved{};
// The row and the action line the pointer was last seen on.
[[maybe_unused]] u32 g_hovered_mode = 0xFFFFFFFFU;
[[maybe_unused]] bool g_hovered_mode_action = false;
bool g_mode_hover_stale = false;
u32 g_mode_hover_scroll_y = 0;
constexpr u32 kNoModeRow = 0xFFFFFFFFu;
constexpr u32 kModeListVirtualY = 8; // four lines and the gap above the action line at 60
constexpr const char* kModeApplyLabel = "Apply selected";
constexpr const char* kModeApplyKey = "M";
#include "dtr_keep_click_guard_ticks.inc"
#include "dtr_revert_seconds_left.inc"
void AppendStr(char* out, u32 cap, u32* o, const char* s)
{
    while (*s != '\0' && *o + 1u < cap)
    {
        out[(*o)++] = *s++;
    }
}
void AppendDec(char* out, u32 cap, u32* o, u64 v)
{
    AppendStr(out, cap, o, std::to_string(v).c_str());
}
} // namespace

bool SettingsDisplayTrialTick();

namespace
{
// The after-boot restore has its own test (test_settings_saved_mode.cpp).
bool RestoreSavedModeTick()
{
    return false;
}

#include "dtr_apply_selected.inc"
#include "dtr_keep_pending.inc"
} // namespace

#include "dtr_revert_tick.inc"
#include "dtr_trial_tick.inc"
#include "dtr_trial_frame_due.inc"
#include "dtr_trial_next_due.inc"
#include "dtr_keep_trial.inc"

namespace
{
// One press and release on the action line ("Apply selected", which turns
// into "Keep it?" in place): the branch Mouse() ends in.
bool ClickActionLine()
{
    const bool hit_mode_action = true;
    const bool was_mode_action = true;
    bool changed = false;
    if (false)
    {
    }
#include "dtr_action_click.inc"
    return changed;
}
} // namespace

duetos::drivers::video::WindowHandle SettingsWindow()
{
    return 0;
}
namespace
{
using duetos::drivers::video::ChromeTextRole;
#include "dtr_mode_action_width.inc"
#include "dtr_hit_mode_list.inc"
#include "dtr_rehit_mode_hover.inc"

// A packet over the panel, past its hit test.
bool HoverPacket(u32 hit_mode, bool hit_mode_action)
{
    bool changed = false;
#include "dtr_hover_change.inc"
}
return changed;
}
} // namespace

// The lines of Draw() that paint the action line under the resolution list,
// on a body `bg` whose ink is `fg` and whose muted ink is `dim`.
struct SurfaceStandIn
{
    bool aurora;
    u32 warn_fg;
    u32 header_fg;
};
constexpr u32 kAccent = 0x002DD4BFu;
constexpr u32 kActionLineY = 100u + 60u; // body top + cur_vy
constexpr u32 kModeRowW = 320;
u32 g_panel_scroll = 0; // how far the panel is scrolled
void DrawActionLine(u32 bg, u32 fg, u32 dim, u32 warn_fg)
{
    using duetos::drivers::video::BlendOver;
    using duetos::drivers::video::ChromeTextDraw;
    using duetos::drivers::video::ChromeTextRole;
    using duetos::drivers::video::ThemeCurrent;
    using duetos::drivers::video::ThemeCurrentId;
    using duetos::drivers::video::ThemeId;
    const ThemeId theme = ThemeCurrentId();
    const SurfaceStandIn surf{theme == ThemeId::Duet || theme == ThemeId::DuetAero, warn_fg, kAccent};
    const u32 x = kActionLineX;
    const u32 mode_row_w = kModeRowW;
    const u32 body_y0 = 100;
    const u32 body_y1 = 500;
    const u32 scroll_y = g_panel_scroll;
    u32 cur_vy = 60;
    char line[96];
    u32 o = 0;
    RehitModeHover(x, mode_row_w, body_y0, body_y1, scroll_y);
    g_action_paint = ActionLinePaint{};
#include "dtr_action_line_paint.inc"
    (void)cur_vy;
}
u32 HoveredRow()
{
    return g_hovered_mode;
}
ActionLinePaint PaintActionLine(u32 bg, u32 fg, u32 dim, u32 warn_fg, bool hovered)
{
    g_hovered_mode_action = hovered;
    g_mode_hover_stale = false;
    DrawActionLine(bg, fg, dim, warn_fg);
    return g_action_paint;
}

// One Draw() of the panel, with whatever it knows about the pointer.
void RedrawActionLine()
{
    DrawActionLine(0x000E1218u, 0x00EEF3F9u, 0x00A0A8B4u, 0x00F5B73Au);
}
bool TrialPending()
{
    return g_pending;
}
bool ModeSaved()
{
    u32 w = 0;
    u32 h = 0;
    return SavedModeGet(g_saved, &w, &h);
}
void SelectMode(u32 index)
{
    g_sel = index;
}
void ApplySelected()
{
    ApplySelectedResolutionMode();
}
void KeepByKey()
{
    (void)SettingsDisplayKeepTrial(); // what K reaches from every panel
}
bool ClickAction()
{
    return ClickActionLine();
}
void HoverActionLineAndRow(u32 row)
{
    g_hovered_mode = row;
    g_hovered_mode_action = true;
}
bool AnythingHovered()
{
    return g_hovered_mode != 0xFFFFFFFFU || g_hovered_mode_action;
}
void ResetSettings()
{
    g_hovered_mode = 0xFFFFFFFFU;
    g_hovered_mode_action = false;
    g_mode_hover_stale = false;
    g_panel_scroll = 0;
    g_mode_hover_scroll_y = 0;
    g_sel = 0;
    g_pending = false;
    g_revert_deadline_ticks = 0;
    g_prev_w = 0;
    g_prev_h = 0;
    g_keep_click_from_ticks = 0;
    g_trial_frame_owed = false;
    g_trial_frame_seconds = ~0ULL;
    g_trial_frame_click_live = false;
    g_saved = SavedDisplayMode{};
}
} // namespace duetos::apps::settings

// ---------------------------------------------------------------------------
// The session file's autosave.
// ---------------------------------------------------------------------------
namespace
{
u32 g_session_writes = 0;
std::string g_session_written;
bool g_disk_refuses_writes = false; // Safe Mode: no-disk-write=1
} // namespace

namespace duetos::fs::fat32
{
struct Volume
{
};
enum class Fat32ReplaceStatus : u8
{
    Committed,
    CommittedStagingRetained,
    OldPreserved,
    RecoveryStaged,
    Rejected,
};
const Volume* Fat32Volume(u32)
{
    static const Volume volume{};
    return &volume;
}
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume*, const char*, const char*, const char* data, u64 len)
{
    if (g_disk_refuses_writes)
    {
        return Fat32ReplaceStatus::Rejected;
    }
    ++g_session_writes;
    g_session_written.assign(data, static_cast<size_t>(len));
    return Fat32ReplaceStatus::Committed;
}
} // namespace duetos::fs::fat32

namespace duetos::core
{
namespace
{
struct SessionGuard
{
    SessionGuard() {}
    ~SessionGuard() {}
};
constexpr u64 kPayloadCap = 256;
constexpr const char* kCfgPath = "SESSION.CFG";
constexpr const char* kStagingPath = "SESSION.TMP";
char g_last_payload[kPayloadCap] = {};
u64 g_last_len = 0;
[[maybe_unused]] u8 g_save_failure_said = 0;

void Append(char* dst, u64* pos, u64 cap, const char* s)
{
    while (*s != '\0' && *pos < cap)
    {
        dst[(*pos)++] = *s++;
    }
}
void AppendU32(char* dst, u64* pos, u64 cap, u32 value)
{
    Append(dst, pos, cap, std::to_string(value).c_str());
}
// No resolution is owed after boot in these cases (session_restore.h).
struct SessionHeldWinRect
{
};
SessionHeldWinRect g_held_win[duetos::drivers::video::kRoleWindows] = {};
bool HeldWinArmed()
{
    return false;
}
void SessionHeldWinOverlay(const SessionHeldWinRect&, u32*, u32*, u32*, u32*) {}

// The real one writes the theme, every role window's rectangle and then the
// settings. Here: the theme (the setting these cases change) and the window
// lines, which are the kernel's own.
void FormatPayload(char* dst, u64 cap, u64* len_out)
{
    namespace v = drivers::video;
    u64 pos = 0;
    Append(dst, &pos, cap, "theme=");
    Append(dst, &pos, cap, v::ThemeCurrentId() == v::ThemeId::Duet ? "duet" : "other");
    Append(dst, &pos, cap, "\n");

#include "dtr_session_window_lines.inc"

    *len_out = pos;
}
bool BytewiseEqual(const char* a, u64 a_len, const char* b, u64 b_len)
{
    return a_len == b_len && std::memcmp(a, b, static_cast<size_t>(a_len)) == 0;
}

// The other overlays are closed here.
bool CloseFlyoutsExceptLocked(drivers::video::OverlaySurface)
{
    return false;
}
#include "dtr_close_overlays.inc"
} // namespace

enum class LoginMode : u8
{
    Gui,
    Tty,
};
bool LoginIsActive()
{
    return g_login_gate_up;
}
LoginMode LoginCurrentMode()
{
    return LoginMode::Gui;
}
void LoginRepaint()
{
    ++g_login_repaints;
}

#include "dtr_session_restore_save.inc"

namespace
{
#include "dtr_start_menu_toggle_locked.inc"
} // namespace

#include "dtr_win_timer_ticker_task.inc"

// The mouse reader's border-resize state and the check it runs on every
// packet before it acts on one (MouseReaderTask, "stale resize cancelled").
struct ResizeState
{
    duetos::drivers::video::WindowHandle window;
    u64 window_identity;
    bool active;
    duetos::drivers::video::WindowResizeEdge edge;
};
ResizeState resize{};
struct DragStandIn
{
    bool active = false;
};
DragStandIn drag{};
struct ScrollbarDragStandIn
{
    bool active = false;
};
ScrollbarDragStandIn sb_drag{};

void MouseReaderStaleChecks()
{
    using duetos::arch::SerialWrite;
#include "dtr_stale_resize.inc"
    {
    }
}

// The end of one mouse packet in MouseReaderTask: the compose it does only
// when the packet changed something. Nothing else changed here.
void MouseReaderEndOfPacket()
{
    auto desktop_bg = []() { return 0u; };
    bool composed_this_iter = false;
    const bool need_compose = false;
    const bool alt_tab_hover_changed = false;
    const bool quick_hover_changed = false;
    const bool aero_start_hover_changed = false;
    const bool duet_start_hover_changed = false;
    const bool top_strip_hover_changed = false;
    const bool snap_grid_hover_changed = false;
    const bool osk_hover_changed = false;
    const bool menu_hover_changed = false;
    const bool icon_hover_changed = false;
    const bool tooltip_dropped = false;
#include "dtr_mouse_packet_compose.inc"
    (void)composed_this_iter;
}

void BeginBorderResize(u32 slot)
{
    resize.window = slot;
    resize.window_identity = slot;
    resize.active = true;
    resize.edge = duetos::drivers::video::WindowResizeEdge::Right;
}

// Ctrl+Esc, or a click on the Start button.
void PressStartKey()
{
    StartMenuToggleLocked();
}
} // namespace duetos::core

// ---------------------------------------------------------------------------
// The tests.
// ---------------------------------------------------------------------------
namespace
{
namespace gpu = duetos::drivers::gpu;
namespace video = duetos::drivers::video;
namespace win32 = duetos::subsystems::win32;
namespace st = duetos::apps::settings;
namespace core = duetos::core;

constexpr u32 kMode1280 = 0;
constexpr u32 kMode1024 = 1;
constexpr u32 kMode800 = 2;

void PutWindow(u32 slot, u32 x, u32 y, u32 w, u32 h)
{
    video::RegisteredWindow& win = video::g_windows[slot];
    win = video::RegisteredWindow{};
    win.alive = true;
    win.generation = 1u + slot;
    win.chrome = video::WindowChrome{x, y, w, h};
}

void ResetAll()
{
    g_now_ticks = 1000;
    g_fb_w = 1280;
    g_fb_h = 800;
    g_set_mode_fails = false;
    g_set_mode_rolls_back = false;
    g_set_mode_dies = false;
    g_set_mode_calls = 0;
    g_last_toast.clear();
    g_toast_expire_tick = 0;
    g_desktop_composes = 0;
    g_events.clear();
    g_run_until = 0;
    g_cadence_kick_pending = false;
    g_win_timer_passes = 0;
    g_compose_cost = 0;
    g_compose_ticks.clear();
    g_login_repaints = 0;
    g_double_click_ticks = 50;
    g_login_gate_up = false;
    g_pointer_x = 0;
    g_pointer_y = 0;
    g_window_under_pointer = 0;
    g_old_frame_on_screen = false;
    g_black_fill_waits = false;
    g_black_presents = 0;
    g_session_writes = 0;
    g_session_written.clear();
    core::g_last_len = 0;
    core::g_save_failure_said = 0;
    g_disk_refuses_writes = false;
    video::g_before_bounds_of_window_1 = nullptr;
    video::g_theme = video::ThemeId::Duet;
    for (auto& w : video::g_windows)
    {
        w = video::RegisteredWindow{};
    }
    // Close whatever an earlier case left open, then start with no popup.
    video::MenuClose();
    win32::g_tp_in_flight = false;
    win32::g_tp_completed = false;
    win32::g_tp_result = 0;
    g_condvar_signals = 0;
    st::ResetSettings();
    video::DesktopLayoutHoldDrop();
    video::g_tooltip_is_taskbar = false;
    video::g_tooltip_text[0] = '\0';
    video::g_calendar_open = false;
    video::g_netpanel_open = false;
    video::g_volume_flyout_open = false;
    video::g_tray_flyout_open = false;
    video::g_chevron_hover = false;
    core::MouseReaderStaleChecks(); // takes any "the screen changed" note of an earlier case
    core::resize = core::ResizeState{};
}

void Advance(u64 ticks)
{
    g_now_ticks += ticks;
}

// One 1 Hz pass of the UI ticker, as far as the display is concerned.
bool UiTickerPass()
{
    return st::SettingsDisplayRevertTick();
}

// One pass of the win-timer task (compositor lock only, no disk).
void WinTimerPass()
{
    try
    {
        core::WinTimerTickerTask(nullptr);
    }
    catch (const StopTask&)
    {
    }
}

// The win-timer task from now for `ticks` ticks, sleeping as it asks to.
void RunFor(u64 ticks)
{
    g_run_until = g_now_ticks + ticks;
    WinTimerPass();
    g_run_until = 0;
}

// Whichever task carries the return, both get their turn.
void LetTheTickersRun()
{
    WinTimerPass();
    (void)UiTickerPass();
}

void ApplyMode(u32 index)
{
    st::SelectMode(index);
    st::ApplySelected();
}

// The automatic return itself: not early, to the old size, not after Keep,
// and a switch that fails is said out loud (display-mode-6).
void TestReturnTiming()
{
    ResetAll();
    ApplyMode(kMode1024);
    EXPECT_EQ(g_fb_w, 1024u);
    EXPECT_EQ(g_fb_h, 768u);
    EXPECT_TRUE(st::TrialPending());
    EXPECT_FALSE(st::ModeSaved()); // applied is not kept

    Advance(999); // 9.99 s
    LetTheTickersRun();
    EXPECT_EQ(g_fb_w, 1024u);
    EXPECT_TRUE(st::TrialPending());

    Advance(1); // 10.00 s
    LetTheTickersRun();
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_EQ(g_fb_h, 800u);
    EXPECT_FALSE(st::TrialPending());
    EXPECT_FALSE(st::ModeSaved());
    EXPECT_STREQ(g_last_toast.c_str(), "Resolution not confirmed. The earlier one is back.");

    // Nothing more happens later.
    const u32 calls = g_set_mode_calls;
    Advance(2000);
    LetTheTickersRun();
    EXPECT_EQ(g_set_mode_calls, calls);

    // Keep just before the deadline: the mode stays and is saved.
    ResetAll();
    ApplyMode(kMode1024);
    Advance(999);
    st::KeepByKey();
    EXPECT_FALSE(st::TrialPending());
    EXPECT_TRUE(st::ModeSaved());
    Advance(500);
    LetTheTickersRun();
    EXPECT_EQ(g_fb_w, 1024u);
    EXPECT_EQ(g_fb_h, 768u);

    // The switch back fails: the trial mode stays, the user is told, and
    // the timer does not fire again every tick.
    ResetAll();
    ApplyMode(kMode1024);
    Advance(1000);
    g_set_mode_fails = true;
    LetTheTickersRun();
    EXPECT_EQ(g_fb_w, 1024u);
    EXPECT_FALSE(st::TrialPending());
    EXPECT_STREQ(g_last_toast.c_str(), "Could not go back to the earlier resolution.");
    const u32 failed_calls = g_set_mode_calls;
    Advance(100);
    LetTheTickersRun();
    EXPECT_EQ(g_set_mode_calls, failed_calls);

    // A switch that fails at Apply arms nothing.
    ResetAll();
    g_set_mode_fails = true;
    ApplyMode(kMode1024);
    EXPECT_FALSE(st::TrialPending());
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_STREQ(g_last_toast.c_str(), "The resolution could not be changed.");
}

// A second Apply while the first still waits for Keep must not make the
// unconfirmed mode the one to return to.
void TestSecondApplyKeepsTheWayBack()
{
    ResetAll();
    ApplyMode(kMode1024);
    Advance(300);
    ApplyMode(kMode800);
    EXPECT_EQ(g_fb_w, 800u);
    EXPECT_TRUE(st::TrialPending());
    Advance(1000);
    LetTheTickersRun();
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_EQ(g_fb_h, 800u);
    EXPECT_FALSE(st::TrialPending());
}

// cross-1 / video-ui-1 / display-mode-1 / video-core-1: a program waits in
// TrackPopupMenu, its popup is open, and the trial runs out. The relayout
// closes the popup; the program must get its answer (0, cancelled).
void TestPopupIsAnsweredWhenTheScreenChanges()
{
    ResetAll();
    ApplyMode(kMode1024);
    win32::OpenTrackedPopup();
    EXPECT_TRUE(video::MenuIsOpen());
    EXPECT_FALSE(win32::PopupReturned());

    Advance(1000);
    LetTheTickersRun();
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_FALSE(video::MenuIsOpen());
    EXPECT_TRUE(win32::PopupReturned());
    EXPECT_EQ(win32::PopupResult(), 0u);
    EXPECT_EQ(g_condvar_signals, 1u);

    // The Apply itself, with a popup already open (`vbe W H` from a shell
    // takes the same DesktopSetResolution path).
    ResetAll();
    win32::OpenTrackedPopup();
    ApplyMode(kMode1024);
    EXPECT_FALSE(video::MenuIsOpen());
    EXPECT_TRUE(win32::PopupReturned());
    EXPECT_EQ(win32::PopupResult(), 0u);
    EXPECT_EQ(g_condvar_signals, 1u);
}

// The same rule for the close that was missing before this diff: the start
// key on the Aero themes closes an open popup.
void TestPopupIsAnsweredByTheStartKeyOnAero()
{
    ResetAll();
    video::g_theme = video::ThemeId::DuetAero;
    win32::OpenTrackedPopup();
    core::PressStartKey();
    EXPECT_FALSE(video::MenuIsOpen());
    EXPECT_TRUE(win32::PopupReturned());
    EXPECT_EQ(win32::PopupResult(), 0u);
    EXPECT_EQ(g_condvar_signals, 1u);
}

// display-mode-3 / video-core-3: the windows come back with the resolution.
// 1280x800 with a 40 px taskbar, trial 1024x768.
void TestWindowsComeBackWithTheResolution()
{
    ResetAll();
    PutWindow(0, 700, 100, 500, 300); // right part off the trial screen
    PutWindow(1, 50, 40, 1100, 700);  // larger than the trial screen
    PutWindow(2, 100, 100, 300, 200); // fits both
    PutWindow(3, 0, 0, 1280, 760);    // maximized
    video::g_windows[3].maximized = true;
    video::g_windows[3].saved_x = 600;
    video::g_windows[3].saved_y = 100;
    video::g_windows[3].saved_w = 650;
    video::g_windows[3].saved_h = 500;
    PutWindow(4, 900, 300, 300, 200); // the user moves this one during the trial

    ApplyMode(kMode1024);
    EXPECT_EQ(video::g_windows[0].chrome.x, 524u);
    EXPECT_EQ(video::g_windows[1].chrome.w, 1024u);
    EXPECT_EQ(video::g_windows[3].chrome.w, 1024u);
    // Dragged while the trial is on screen: this is where the user wants it.
    video::g_windows[4].chrome.x = 10;
    video::g_windows[4].chrome.y = 20;

    Advance(1000);
    LetTheTickersRun();
    EXPECT_EQ(g_fb_w, 1280u);

    EXPECT_EQ(video::g_windows[0].chrome.x, 700u);
    EXPECT_EQ(video::g_windows[0].chrome.y, 100u);
    EXPECT_EQ(video::g_windows[0].chrome.w, 500u);
    EXPECT_EQ(video::g_windows[0].chrome.h, 300u);

    EXPECT_EQ(video::g_windows[1].chrome.x, 50u);
    EXPECT_EQ(video::g_windows[1].chrome.y, 40u);
    EXPECT_EQ(video::g_windows[1].chrome.w, 1100u);
    EXPECT_EQ(video::g_windows[1].chrome.h, 700u);

    EXPECT_EQ(video::g_windows[2].chrome.x, 100u);
    EXPECT_EQ(video::g_windows[2].chrome.w, 300u);

    // Maximized again on the old screen, and Restore still goes back to
    // where the window was before it was maximized.
    EXPECT_EQ(video::g_windows[3].chrome.w, 1280u);
    EXPECT_EQ(video::g_windows[3].chrome.h, 760u);
    EXPECT_EQ(video::g_windows[3].saved_x, 600u);
    EXPECT_EQ(video::g_windows[3].saved_y, 100u);
    EXPECT_EQ(video::g_windows[3].saved_w, 650u);
    EXPECT_EQ(video::g_windows[3].saved_h, 500u);

    EXPECT_EQ(video::g_windows[4].chrome.x, 10u);
    EXPECT_EQ(video::g_windows[4].chrome.y, 20u);

    // Keep makes the trial layout the layout: a later change back to the
    // old size is an ordinary change and fits windows, it restores nothing.
    ResetAll();
    PutWindow(0, 700, 100, 500, 300);
    ApplyMode(kMode1024);
    st::KeepByKey();
    video::g_windows[0].chrome.x = 400; // moved after Keep
    ApplyMode(kMode1280);
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_EQ(video::g_windows[0].chrome.x, 400u);
}

// The 1 Hz session autosave must not record where the trial put the windows:
// the user has not accepted that screen.
void TestAutosaveDoesNotRecordTheTrialLayout()
{
    ResetAll();
    PutWindow(0, 700, 100, 500, 300);
    core::SessionRestoreSave();
    EXPECT_EQ(g_session_writes, 1u);
    EXPECT_STREQ(g_session_written.c_str(), "theme=duet\nwin.0.x=700\nwin.0.y=100\nwin.0.w=500\nwin.0.h=300\n");

    ApplyMode(kMode1024);
    EXPECT_EQ(video::g_windows[0].chrome.x, 524u);
    core::SessionRestoreSave();
    EXPECT_EQ(g_session_writes, 1u);

    Advance(1000);
    LetTheTickersRun();
    core::SessionRestoreSave();
    EXPECT_EQ(g_session_writes, 1u); // back where it was: nothing new to write
    EXPECT_STREQ(g_session_written.c_str(), "theme=duet\nwin.0.x=700\nwin.0.y=100\nwin.0.w=500\nwin.0.h=300\n");

    // After Keep the new layout is the user's and is saved.
    ApplyMode(kMode1024);
    st::KeepByKey();
    core::SessionRestoreSave();
    EXPECT_EQ(g_session_writes, 2u);
    EXPECT_STREQ(g_session_written.c_str(), "theme=duet\nwin.0.x=524\nwin.0.y=100\nwin.0.w=500\nwin.0.h=300\n");
}

// mdr1-1: a save carries more than window rectangles (theme, time zone,
// sound, mouse, keyboard, locale, ...), and the last one runs at power-off.
// A trial must not swallow it: what changed is written, with each window
// where it was before the trial.
void TestASaveDuringATrialKeepsTheSettings()
{
    ResetAll();
    PutWindow(0, 700, 100, 500, 300);
    core::SessionRestoreSave();
    EXPECT_EQ(g_session_writes, 1u);

    ApplyMode(kMode1024);
    EXPECT_EQ(video::g_windows[0].chrome.x, 524u);
    video::g_theme = video::ThemeId::DuetAero; // the user changes a setting, then REBOOT
    core::SessionRestoreSave();
    EXPECT_EQ(g_session_writes, 2u);
    EXPECT_STREQ(g_session_written.c_str(), "theme=other\nwin.0.x=700\nwin.0.y=100\nwin.0.w=500\nwin.0.h=300\n");

    // A window opened during the trial has no earlier place: its own is written.
    PutWindow(1, 60, 80, 300, 200);
    core::SessionRestoreSave();
    EXPECT_EQ(g_session_writes, 3u);
    EXPECT_STREQ(g_session_written.c_str(), "theme=other\nwin.0.x=700\nwin.0.y=100\nwin.0.w=500\nwin.0.h=300\n"
                                            "win.1.x=60\nwin.1.y=80\nwin.1.w=300\nwin.1.h=200\n");

    // The return puts window 0 where the saves said it was: nothing to write.
    Advance(1000);
    LetTheTickersRun();
    EXPECT_EQ(video::g_windows[0].chrome.x, 700u);
    core::SessionRestoreSave();
    EXPECT_EQ(g_session_writes, 3u);
}

// The format reads the windows without the compositor lock. A trial that
// ends (or begins) while it runs must not leave a payload with one window
// from before the trial and the next from during it.
void TestASaveAcrossTheEndOfATrialIsNotMixed()
{
    ResetAll();
    PutWindow(0, 700, 100, 500, 300);
    PutWindow(1, 760, 300, 500, 300);
    ApplyMode(kMode1024);
    EXPECT_EQ(video::g_windows[0].chrome.x, 524u);
    EXPECT_EQ(video::g_windows[1].chrome.x, 524u);
    // Keep lands after the format has read window 0 and before window 1.
    video::g_before_bounds_of_window_1 = [] { st::KeepByKey(); };
    core::SessionRestoreSave();
    EXPECT_TRUE(video::g_before_bounds_of_window_1 == nullptr);
    EXPECT_EQ(g_session_writes, 1u);
    EXPECT_STREQ(g_session_written.c_str(), "theme=duet\nwin.0.x=524\nwin.0.y=100\nwin.0.w=500\nwin.0.h=300\n"
                                            "win.1.x=524\nwin.1.y=300\nwin.1.w=500\nwin.1.h=300\n");
}

// The same, with the save on another CPU so fast that it is over before the
// task that ends the trial gets past clearing the flag. (r3-3: the epoch moved
// only after that, so the save saw no change and wrote window 0 from before
// the trial beside window 1 from during it.)
void TestASaveInsideTheEndOfATrialIsNotMixed()
{
    ResetAll();
    PutWindow(0, 700, 100, 500, 300);
    PutWindow(1, 760, 300, 500, 300);
    ApplyMode(kMode1024);
    video::g_before_bounds_of_window_1 = []
    {
        video::g_preempt_drop = true;
        try
        {
            video::DesktopLayoutHoldDrop();
        }
        catch (const video::Preempted&)
        {
        }
        video::g_preempt_drop = false;
    };
    core::SessionRestoreSave();
    EXPECT_TRUE(video::g_before_bounds_of_window_1 == nullptr);
    EXPECT_FALSE(video::DesktopLayoutHoldActive());
    EXPECT_EQ(g_session_writes, 0u); // nothing mixed, and no layout guessed

    // The task goes on; the next save writes the layout that is there.
    video::g_layout_hold_epoch += video::g_layout_hold_epoch & 1u;
    core::SessionRestoreSave();
    EXPECT_EQ(g_session_writes, 1u);
    EXPECT_STREQ(g_session_written.c_str(), "theme=duet\nwin.0.x=524\nwin.0.y=100\nwin.0.w=500\nwin.0.h=300\n"
                                            "win.1.x=524\nwin.1.y=300\nwin.1.w=500\nwin.1.h=300\n");

    // Ending no trial changes nothing for a save that is under way.
    const u32 epoch = video::DesktopLayoutHoldEpoch();
    video::DesktopLayoutHoldDrop();
    EXPECT_EQ(video::DesktopLayoutHoldEpoch(), epoch);
}

// ux-11: Safe Mode refuses every disk write, and the autosave tries once a
// second: 55 "SESSION.CFG replacement rejected" warnings in a minute of log.
// A save that keeps failing the same way says so once.
void TestARefusedSaveIsSaidOnce()
{
    ResetAll();
    PutWindow(0, 700, 100, 500, 300);
    g_disk_refuses_writes = true;
    const unsigned before = g_klog_warns;
    core::SessionRestoreSave();
    core::SessionRestoreSave();
    core::SessionRestoreSave();
    EXPECT_EQ(g_session_writes, 0u);
    EXPECT_EQ(g_klog_warns - before, 1u);

    // A save that worked ends the streak: the next refusal is news again.
    g_disk_refuses_writes = false;
    core::SessionRestoreSave();
    EXPECT_EQ(g_session_writes, 1u);
    g_disk_refuses_writes = true;
    video::g_windows[0].chrome.x = 600; // something new to write
    core::SessionRestoreSave();
    core::SessionRestoreSave();
    EXPECT_EQ(g_klog_warns - before, 2u);

    // So does a change that was taken back (mdr2-1). The refused save is
    // said; the setting goes back to what is on disk, so nothing is left to
    // write; a later change that is refused the same way is a new failure,
    // not more of the old one.
    ResetAll();
    PutWindow(0, 700, 100, 500, 300);
    core::SessionRestoreSave();
    EXPECT_EQ(g_session_writes, 1u);
    g_disk_refuses_writes = true;
    const unsigned before_second = g_klog_warns;
    video::g_windows[0].chrome.x = 600;
    core::SessionRestoreSave();
    EXPECT_EQ(g_klog_warns - before_second, 1u);
    video::g_windows[0].chrome.x = 700; // back to what the file holds
    core::SessionRestoreSave();
    video::g_windows[0].chrome.x = 500; // later: another change
    core::SessionRestoreSave();
    core::SessionRestoreSave();
    EXPECT_EQ(g_klog_warns - before_second, 2u);
    EXPECT_EQ(g_session_writes, 1u);
}

// display-mode-2: "Apply selected" turns into "Keep it?"
// under the pointer. A double click must apply, not apply and keep.
void TestDoubleClickDoesNotKeep()
{
    ResetAll();
    st::SelectMode(kMode1024);
    EXPECT_TRUE(st::ClickAction()); // applies
    EXPECT_EQ(g_fb_w, 1024u);
    EXPECT_TRUE(st::TrialPending());

    Advance(20); // 200 ms: the second half of the double click
    (void)st::ClickAction();
    EXPECT_TRUE(st::TrialPending());
    EXPECT_FALSE(st::ModeSaved());

    // And so the mode still goes back when nobody confirms it.
    Advance(980);
    LetTheTickersRun();
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_FALSE(st::ModeSaved());

    // A click the user had time to mean does keep it.
    ResetAll();
    st::SelectMode(kMode1024);
    (void)st::ClickAction();
    Advance(200); // 2 s
    (void)st::ClickAction();
    EXPECT_FALSE(st::TrialPending());
    EXPECT_TRUE(st::ModeSaved());
    EXPECT_EQ(g_fb_w, 1024u);

    // The K key is a different key from the one that applied: no guard.
    ResetAll();
    ApplyMode(kMode1024);
    Advance(20);
    st::KeepByKey();
    EXPECT_FALSE(st::TrialPending());
    EXPECT_TRUE(st::ModeSaved());
}

// display-mode-5: the UI ticker writes logs and walks the drive before it
// reaches the display. With that task stuck behind a disk, the return must
// still happen: the win-timer task (compositor lock only) carries it, and
// paints, because the new surface holds no frame yet.
void TestReturnDoesNotWaitForTheDiskTicker()
{
    ResetAll();
    ApplyMode(kMode1024);
    Advance(1000);
    g_desktop_composes = 0;
    WinTimerPass(); // the UI ticker never gets its turn
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_EQ(g_fb_h, 800u);
    EXPECT_FALSE(st::TrialPending());
    EXPECT_TRUE(g_desktop_composes >= 1u);

    // No trial, or one still inside its 10 s: the task leaves the display alone.
    ResetAll();
    WinTimerPass();
    EXPECT_EQ(g_set_mode_calls, 0u);
    EXPECT_EQ(g_desktop_composes, 0u);
    ApplyMode(kMode1024);
    Advance(500);
    WinTimerPass();
    EXPECT_EQ(g_fb_w, 1024u);
    EXPECT_TRUE(st::TrialPending());
}

// video-core-5: what was anchored at coordinates of the old screen goes
// away with it: the taskbar tooltip (its own state, not the widget one) and
// the calendar, network panel, volume flyout and tray flyout (with the
// Control Center), which keep the anchor they were opened at.
void TestOldScreenSurfacesAreDismissed()
{
    ResetAll();
    video::g_tooltip_is_taskbar = true;
    std::strcpy(video::g_tooltip_text, "Files (Pinned)");
    video::g_calendar_open = true;
    video::g_netpanel_open = true;
    video::g_volume_flyout_open = true;
    video::g_tray_flyout_open = true;
    ApplyMode(kMode1024);
    EXPECT_FALSE(video::g_tooltip_is_taskbar);
    EXPECT_EQ(video::g_tooltip_text[0], '\0');
    EXPECT_FALSE(video::g_calendar_open);
    EXPECT_FALSE(video::g_netpanel_open);
    EXPECT_FALSE(video::g_volume_flyout_open);
    EXPECT_FALSE(video::g_tray_flyout_open);

    // The way back is a relayout too (ux-2: the flyout opened during the
    // trial stayed in the middle of the restored screen). The chevron that
    // opened it moved away from under the pointer with the dock, and kept
    // its hover highlight until the next mouse packet (seen live).
    video::g_tray_flyout_open = true;
    video::g_chevron_hover = true;
    Advance(1000);
    LetTheTickersRun();
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_FALSE(video::g_tray_flyout_open);
    EXPECT_FALSE(video::g_chevron_hover);
}

// ux-3: the Settings window moves with the mode, the pointer does not. The
// hover Settings latched belongs to the old layout: the action line kept
// its highlight with the pointer 85 px away, until the next mouse packet.
void TestHoverDoesNotOutliveTheLayout()
{
    ResetAll();
    st::HoverActionLineAndRow(kMode1024);
    ApplyMode(kMode1024);
    EXPECT_FALSE(st::AnythingHovered());

    st::HoverActionLineAndRow(kMode1024);
    Advance(1000);
    LetTheTickersRun();
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_FALSE(st::AnythingHovered());
}

// ux-6: the toast of the automatic return is the only thing that says why
// the screen jumped back, so it stays longer than the default.
void TestTheReturnToastStays()
{
    ResetAll();
    ApplyMode(kMode1024);
    Advance(1000);
    LetTheTickersRun();
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_TRUE(g_last_toast_is_warning);
    EXPECT_TRUE(g_last_toast_ttl >= 2u * video::kNotifyDefaultTtlTicks);

    // So is the one that says the return failed.
    ApplyMode(kMode1024);
    g_set_mode_fails = true;
    Advance(1000);
    LetTheTickersRun();
    EXPECT_EQ(g_fb_w, 1024u);
    EXPECT_TRUE(g_last_toast_is_warning);
    EXPECT_TRUE(g_last_toast_ttl >= 2u * video::kNotifyDefaultTtlTicks);
}

// video-core-2: a border resize latches the window's rectangle at the press
// and re-applies it on every packet. A resolution change in between makes
// that rectangle one of the old screen (re-applied, it put the window back
// off screen), so the resize ends.
void TestBorderResizeEndsWhenTheScreenChanges()
{
    ResetAll();
    PutWindow(0, 100, 100, 300, 200);
    core::BeginBorderResize(0);
    core::MouseReaderStaleChecks();
    EXPECT_TRUE(core::resize.active); // nothing changed: the resize goes on

    ApplyMode(kMode1024);
    core::MouseReaderStaleChecks();
    EXPECT_FALSE(core::resize.active);

    // A resize that begins after the change is an ordinary one.
    core::BeginBorderResize(0);
    core::MouseReaderStaleChecks();
    EXPECT_TRUE(core::resize.active);

    // The change is noted even when no resize was running, and does not
    // end the next one.
    ResetAll();
    ApplyMode(kMode1024);
    core::MouseReaderStaleChecks();
    core::BeginBorderResize(0);
    core::MouseReaderStaleChecks();
    EXPECT_TRUE(core::resize.active);
}

// r2-2: the keep line shows the seconds that are left, and it was only as
// fresh as the last compose. With the pointer still nothing composed, and
// the line read "(8 s)" one second before the screen went back. The trial
// asks for its own frames: one for each whole second, and one when the click
// guard runs out and the line turns from a statement into the prompt.
//
// The task that serves it sleeps until the next deadline it knows, one second
// at most. The trial's are among them, so each frame and the return come on
// their tick, and Apply wakes the task out of a sleep it began before.
void TestTheCountdownAsksForItsFrames()
{
    for (const u32 compose_cost : {0u, 3u})
    {
        ResetAll();
        g_compose_cost = compose_cost;
        const u64 applied = g_now_ticks + 37; // in the middle of an idle sleep
        g_events = {{applied, [] { ApplyMode(kMode1024); }}};
        RunFor(1000);
        EXPECT_TRUE(st::TrialPending());
        RunFor(500);
        EXPECT_FALSE(st::TrialPending());
        EXPECT_EQ(g_fb_w, 1280u);
        // The new surface at once, nine seconds, and the old screen again.
        EXPECT_EQ(g_compose_ticks.size(), 11u);
        for (size_t i = 0; i < g_compose_ticks.size(); ++i)
        {
            EXPECT_EQ(g_compose_ticks[i], applied + 100u * i);
        }
        EXPECT_TRUE(g_win_timer_passes <= 30u); // and it is no poll
    }

    // A click guard that ends inside a second gets a frame of its own: the
    // line changes there.
    ResetAll();
    g_double_click_ticks = 150;
    u64 start = g_now_ticks;
    ApplyMode(kMode1024);
    RunFor(200);
    EXPECT_TRUE((g_compose_ticks == std::vector<u64>{start, start + 100u, start + 150u}));

    // A double-click time longer than the trial: a click never counts, the
    // seconds still get their frames and the screen still goes back.
    ResetAll();
    g_double_click_ticks = 2000;
    start = g_now_ticks;
    ApplyMode(kMode1024);
    RunFor(1000);
    EXPECT_EQ(g_desktop_composes, 10u);
    EXPECT_EQ(g_fb_w, 1024u);
    RunFor(1);
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_EQ(g_compose_ticks.back(), start + 1000u);

    // A second Apply starts the ten seconds again, and only once.
    ResetAll();
    start = g_now_ticks;
    g_events = {{start + 250u, [] { ApplyMode(kMode800); }}};
    ApplyMode(kMode1024);
    RunFor(1249);
    EXPECT_EQ(g_fb_w, 800u);
    RunFor(2);
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_EQ(g_compose_ticks.back(), start + 1250u);

    // Kept: nothing counts down any more, and the task goes back to one
    // wake-up a second.
    ResetAll();
    ApplyMode(kMode1024);
    WinTimerPass(); // the frame Apply owed
    st::KeepByKey();
    g_desktop_composes = 0;
    g_win_timer_passes = 0;
    RunFor(1500);
    EXPECT_EQ(g_desktop_composes, 0u);
    EXPECT_TRUE(g_win_timer_passes <= 17u);
    EXPECT_EQ(g_fb_w, 1024u);

    // Behind the sign-in screen the desktop is not painted for a countdown,
    // and the return repaints the sign-in screen.
    ResetAll();
    ApplyMode(kMode1024);
    g_login_gate_up = true;
    g_desktop_composes = 0;
    RunFor(1000);
    EXPECT_EQ(g_desktop_composes, 0u);
    EXPECT_EQ(g_login_repaints, 0u);
    RunFor(1);
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_EQ(g_desktop_composes, 0u);
    EXPECT_EQ(g_login_repaints, 1u);
}

// The toast that names the key is the only prompt for a user who is not on
// the Display panel. It ends with the trial, not with a number of frames:
// not for the trial's own, not for the UI ticker's (it composes once a second
// while a toast is up), not for a moving pointer's.
void TestTheToastLastsAsLongAsTheTrial()
{
    for (const u32 pointer_every : {0u, 2u})
    {
        ResetAll();
        const u64 applied = g_now_ticks;
        ApplyMode(kMode1024);
        for (u64 at = 1; at < 1000u; ++at)
        {
            if (at % 100u == 50u || (pointer_every != 0u && at % pointer_every == 0u))
            {
                g_events.push_back({applied + at, []
                                    {
                                        video::DesktopCompose(0, nullptr);
                                        EXPECT_TRUE(g_last_toast.find("Press K") != std::string::npos);
                                        EXPECT_TRUE(g_now_ticks < g_toast_expire_tick);
                                    }});
            }
        }
        RunFor(1000);
        EXPECT_TRUE(st::TrialPending());
        EXPECT_TRUE(g_events.empty());
        EXPECT_TRUE(g_last_toast.find("Press K") != std::string::npos);
        EXPECT_TRUE(g_now_ticks <= g_toast_expire_tick);
        RunFor(1);
        EXPECT_FALSE(st::TrialPending());
        EXPECT_TRUE(g_last_toast.find("Press K") == std::string::npos);
    }
    // The lifetime is the trial's, no guess on top of it.
    ResetAll();
    ApplyMode(kMode1024);
    EXPECT_EQ(g_toast_expire_tick, g_now_ticks + 1000u);
}

// r2-3: a mode switch kept the video memory, so until the next compose the
// screen showed the old frame at the new pitch; after Apply by mouse that
// was up to 0.9 s, because the mouse reader composes only for what it knows
// changed. The switch leaves a black surface, and the packet that applied
// composes.
void TestAMouseApplyPaintsAtOnce()
{
    ResetAll();
    st::SelectMode(kMode1024);
    EXPECT_TRUE(st::ClickAction());
    EXPECT_EQ(g_fb_w, 1024u);
    EXPECT_FALSE(g_old_frame_on_screen); // before anything composed
    EXPECT_EQ(g_black_presents, 1u);
    EXPECT_EQ(g_desktop_composes, 0u);
    core::MouseReaderEndOfPacket();
    EXPECT_EQ(g_desktop_composes, 1u);
    core::MouseReaderEndOfPacket(); // a packet that changed nothing
    EXPECT_EQ(g_desktop_composes, 1u);

    // The way back is a switch too.
    Advance(1000);
    WinTimerPass();
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_EQ(g_black_presents, 2u);

    // A second Apply inside the same second: the line reads the same
    // ("(10 s)", guard running), but the surface is new again.
    ResetAll();
    st::SelectMode(kMode1024);
    (void)st::ClickAction();
    core::MouseReaderEndOfPacket();
    Advance(20);
    ApplyMode(kMode800);
    EXPECT_EQ(g_fb_w, 800u);
    g_desktop_composes = 0;
    core::MouseReaderEndOfPacket();
    EXPECT_EQ(g_desktop_composes, 1u);

    // Applying the first mode again by hand ends the trial. Nothing counts
    // down any more, and the surface still wants its one frame.
    ApplyMode(kMode1280);
    EXPECT_FALSE(st::TrialPending());
    EXPECT_FALSE(g_old_frame_on_screen);
    g_desktop_composes = 0;
    WinTimerPass();
    EXPECT_EQ(g_desktop_composes, 1u);
    WinTimerPass();
    EXPECT_EQ(g_desktop_composes, 1u);

    // A switch that did not happen leaves the picture alone.
    ResetAll();
    g_set_mode_fails = true;
    ApplyMode(kMode1024);
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_EQ(g_black_presents, 0u);

    // One the display refused and took back: the size is the old one, but the
    // device cleared its memory on the way. The picture is painted again now,
    // by the packet that applied and by the task that tried the return.
    ResetAll();
    st::SelectMode(kMode1024);
    g_set_mode_rolls_back = true;
    (void)st::ClickAction();
    EXPECT_EQ(g_fb_w, 1280u);
    EXPECT_FALSE(st::TrialPending());
    core::MouseReaderEndOfPacket();
    EXPECT_EQ(g_desktop_composes, 1u);
    core::MouseReaderEndOfPacket();
    EXPECT_EQ(g_desktop_composes, 1u);

    // r4-3: refused, and the old mode did not come back either. The device
    // was touched twice, so this owes a frame as well.
    ResetAll();
    st::SelectMode(kMode1024);
    g_set_mode_dies = true;
    (void)st::ClickAction();
    EXPECT_FALSE(st::TrialPending());
    core::MouseReaderEndOfPacket();
    EXPECT_EQ(g_desktop_composes, 1u);
    core::MouseReaderEndOfPacket();
    EXPECT_EQ(g_desktop_composes, 1u);

    for (const bool gate : {false, true})
    {
        ResetAll();
        ApplyMode(kMode1024);
        WinTimerPass();
        g_set_mode_rolls_back = true;
        g_login_gate_up = gate;
        g_desktop_composes = 0;
        Advance(1000);
        WinTimerPass();
        EXPECT_EQ(g_fb_w, 1024u);
        EXPECT_FALSE(st::TrialPending());
        EXPECT_EQ(g_desktop_composes, gate ? 0u : 1u);
        EXPECT_EQ(g_login_repaints, gate ? 1u : 0u);
        WinTimerPass();
        EXPECT_EQ(g_desktop_composes + g_login_repaints, 1u);
    }
}

// r2-4, r2-6, r2-7: the keep line. Its ink was the surface's warning colour
// whatever it was drawn on. Measured on screen: 3.12:1 on Duet Classic's
// grey body and 3.78:1 on Duet Light's hover band.
constexpr u32 kWarnOnLight = 0x009A5600u; // settings.h, light surfaces
constexpr u32 kWarnOnDark = 0x00F5B73Au;
static_assert(video::ContrastRatioX1000(kWarnOnLight, 0x00C0C0C0u) < video::kContrastTextMinX1000);
static_assert(video::ContrastRatioX1000(kWarnOnLight, 0x00D1D3D7u) < video::kContrastTextMinX1000);

void TestTheKeepLineCanBeRead()
{
    const auto readable = [](const ActionLinePaint& p)
    { return video::ContrastRatioX1000(p.ink, p.fill) >= video::kContrastTextMinX1000; };

    ResetAll();
    ApplyMode(kMode1024);
    Advance(200); // past the click guard: the line asks

    // Duet Classic, at rest: grey body, dark ink.
    ActionLinePaint p = st::PaintActionLine(0x00C0C0C0u, 0x00202830u, 0x00485058u, kWarnOnLight, false);
    EXPECT_EQ(p.fill, 0x00C0C0C0u);
    EXPECT_TRUE(readable(p));
    EXPECT_TRUE(p.text.find("Keep it?") == 0u);
    EXPECT_TRUE(p.text.find("(8 s)") != std::string::npos);
    // The warning is carried by a bar on the leading edge, also where the
    // text cannot have the colour.
    EXPECT_TRUE(p.bar);
    EXPECT_EQ(p.bar_rgb, kWarnOnLight);
    EXPECT_TRUE(p.text_x >= st::kActionLineX + 8u); // clear of the bar
    const u32 text_x = p.text_x;

    // Duet Light, hovered: the band is darker than the body.
    p = st::PaintActionLine(0x00EDEFF2u, 0x00111A24u, 0x004B5765u, kWarnOnLight, true);
    EXPECT_TRUE(p.band);
    EXPECT_TRUE(p.fill != 0x00EDEFF2u);
    EXPECT_TRUE(readable(p));
    EXPECT_TRUE(p.bar);
    // One line of text gets 24 px, and stands in the middle of them (r3-3).
    EXPECT_EQ(p.band_h, 24u);
    EXPECT_EQ(p.text_y, st::kActionLineY + 8u);
    // Hover is the accent over the body, as on the rows above, and it does
    // not change the colour of the text (r3-4).
    EXPECT_EQ(p.band_rgb, video::BlendOver(0x00EDEFF2u, st::kAccent, 32u));
    EXPECT_EQ(p.ink, st::PaintActionLine(0x00EDEFF2u, 0x00111A24u, 0x004B5765u, kWarnOnLight, false).ink);

    // Where the warning colour reads, the text keeps it.
    p = st::PaintActionLine(0x000E1218u, 0x00EEF3F9u, 0x00A0A8B4u, kWarnOnDark, false);
    EXPECT_EQ(p.ink, kWarnOnDark);
    EXPECT_TRUE(p.bar);
    // Amber: every line has the warning's colour. The bar marks this one.
    p = st::PaintActionLine(0x00100800u, 0x00F5B73Au, 0x00B08020u, kWarnOnDark, false);
    EXPECT_TRUE(p.bar);
    EXPECT_TRUE(readable(p));

    // Inside the click guard nothing can be answered by a click: the line
    // says what is going on, it does not ask, and it does not light up.
    ResetAll();
    ApplyMode(kMode1024);
    p = st::PaintActionLine(0x00C0C0C0u, 0x00202830u, 0x00485058u, kWarnOnLight, true);
    EXPECT_TRUE(p.text.find('?') == std::string::npos);
    EXPECT_TRUE(p.text.find("(10 s)") != std::string::npos);
    EXPECT_FALSE(p.band);
    EXPECT_TRUE(readable(p));

    // No trial: there is nothing K could keep, so the line does not offer it.
    ResetAll();
    p = st::PaintActionLine(0x00C0C0C0u, 0x00202830u, 0x00485058u, kWarnOnLight, false);
    EXPECT_STREQ(p.text.c_str(), "Apply selected");
    EXPECT_FALSE(p.bar);
    // The text of the line does not jump when a trial begins or ends (r3-7),
    // the action has the shape of a button as wide as its label and key with
    // 12 px around them, and the key is a caption at its right edge.
    EXPECT_EQ(p.text_x, text_x);
    EXPECT_TRUE(p.body_role);
    EXPECT_TRUE(p.band);
    EXPECT_EQ(p.band_w, 12u + 14u * 8u + 12u + 8u + 12u);
    EXPECT_EQ(p.band_h, 24u);
    EXPECT_STREQ(p.key.c_str(), "M");
    EXPECT_EQ(p.key_right, st::kActionLineX + p.band_w - 12u);
    EXPECT_TRUE(readable(p));
    const ActionLinePaint lit = st::PaintActionLine(0x00C0C0C0u, 0x00202830u, 0x00485058u, kWarnOnLight, true);
    EXPECT_TRUE(lit.band_rgb != p.band_rgb);
    EXPECT_EQ(lit.ink, p.ink);
    EXPECT_TRUE(readable(lit));

    // r4-4: the key is the quieter of the two, also where the muted ink is
    // too dark to be read on the button (Amber).
    const auto ratio = [](const ActionLinePaint& q, u32 ink) { return video::ContrastRatioX1000(ink, q.fill); };
    for (const bool hovered : {false, true})
    {
        p = st::PaintActionLine(0x00100800u, 0x00F5B73Au, 0x00705010u, kWarnOnDark, hovered);
        EXPECT_TRUE(ratio(p, 0x00705010u) < video::kContrastTextMinX1000);
        EXPECT_TRUE(ratio(p, p.key_ink) >= video::kContrastTextMinX1000);
        EXPECT_TRUE(ratio(p, p.key_ink) <= ratio(p, p.ink));
        // Where the muted ink reads, it stays.
        p = st::PaintActionLine(0x000E1218u, 0x00EEF3F9u, 0x00A0A8B4u, kWarnOnDark, hovered);
        EXPECT_EQ(p.key_ink, 0x00A0A8B4u);
    }
    // The same for the line of a trial that does not ask yet.
    ResetAll();
    ApplyMode(kMode1024);
    p = st::PaintActionLine(0x00100800u, 0x00F5B73Au, 0x00705010u, kWarnOnDark, false);
    EXPECT_TRUE(p.text.find("Checking") == 0u);
    EXPECT_TRUE(readable(p));
    EXPECT_TRUE(ratio(p, p.ink) <= ratio(p, 0x00F5B73Au));
}

// r3-6: the bitmap themes have no round corners, and High Contrast tells
// nothing apart by a tint: the hover there is an outline in the ink.
void TestTheActionLineOnBitmapThemes()
{
    for (const bool trial : {true, false})
    {
        ResetAll();
        if (trial)
        {
            ApplyMode(kMode1024);
            Advance(200);
        }
        video::g_theme = video::ThemeId::DuetClassic;
        ActionLinePaint p = st::PaintActionLine(0x00C0C0C0u, 0x00202830u, 0x00485058u, kWarnOnLight, true);
        EXPECT_TRUE(p.band);
        EXPECT_FALSE(p.round);
        EXPECT_TRUE(video::ContrastRatioX1000(p.ink, p.fill) >= video::kContrastTextMinX1000);

        video::g_theme = video::ThemeId::HighContrast;
        constexpr u32 kInk = 0x00FFFFFFu;
        p = st::PaintActionLine(0x00000000u, kInk, 0x00B8B8B8u, kWarnOnDark, true);
        EXPECT_FALSE(p.round);
        EXPECT_EQ(p.fill, 0u);
        EXPECT_TRUE(p.outline_px >= 1u);
        EXPECT_EQ(p.outline_rgb, kInk);
        const ActionLinePaint rest = st::PaintActionLine(0x00000000u, kInk, 0x00B8B8B8u, kWarnOnDark, false);
        EXPECT_TRUE(rest.outline_px < p.outline_px);
        EXPECT_EQ(rest.outline_px, trial ? 0u : 1u); // a button is one at rest too
        EXPECT_EQ(rest.ink, p.ink);
    }
}

// r3-5: Apply by mouse leaves the pointer on the line that now asks. The
// window moved under it, so the hover is worked out again from where the
// pointer is when the line is next drawn, not from the next packet.
void TestTheKeepLineSeesARestingPointer()
{
    const auto paint = []
    {
        st::RedrawActionLine();
        return g_action_paint;
    };
    for (const bool on_the_line : {true, false})
    {
        ResetAll();
        g_pointer_x = st::kActionLineX + 30u;
        g_pointer_y = on_the_line ? st::kActionLineY + 5u : st::kActionLineY + 200u;
        st::SelectMode(kMode1024);
        (void)st::ClickAction();
        EXPECT_FALSE(paint().band); // the click guard
        Advance(100);
        EXPECT_EQ(paint().band, on_the_line);
        // What a click there would do is what the highlight says.
        for (const u32 dy : {0u, 23u, 24u})
        {
            u32 row = 0;
            bool action = false;
            st::HitModeList(st::kActionLineX, st::kModeRowW, 100, 500, 0, st::kActionLineX + st::kModeRowW - 1u,
                            st::kActionLineY + dy, &row, &action);
            EXPECT_EQ(row, st::kNoModeRow);
            EXPECT_EQ(action, dy < 24u); // the whole row while a trial runs
        }
        // Another window in front of it: the pointer is not on the line.
        ResetAll();
        g_window_under_pointer = 7u;
        st::SelectMode(kMode1024);
        (void)st::ClickAction();
        Advance(100);
        EXPECT_FALSE(paint().band);
    }

    // The highlight follows the pointer: the packet that moved it onto the
    // button composes, and so does the one that leaves (seen live: up to
    // 1.6 s late, whenever something else composed).
    ResetAll();
    EXPECT_TRUE(st::HoverPacket(st::kNoModeRow, true));
    core::MouseReaderEndOfPacket();
    EXPECT_EQ(g_desktop_composes, 1u);
    EXPECT_FALSE(st::HoverPacket(st::kNoModeRow, true)); // still on it
    core::MouseReaderEndOfPacket();
    EXPECT_EQ(g_desktop_composes, 1u);
    EXPECT_TRUE(st::HoverPacket(1u, false)); // a row
    core::MouseReaderEndOfPacket();
    EXPECT_TRUE(st::HoverPacket(st::kNoModeRow, false));
    core::MouseReaderEndOfPacket();
    EXPECT_EQ(g_desktop_composes, 3u);

    // The list without a trial: three rows of 12 px, then a button as wide as
    // its label. Its edges, one past them, and points left of and above it.
    ResetAll();
    const auto hit = [](u32 cx, u32 cy, u32 scroll)
    {
        u32 row = 0;
        bool action = false;
        st::HitModeList(st::kActionLineX, st::kModeRowW, 100, 500, scroll, cx, cy, &row, &action);
        return action ? 100u : row;
    };
    const u32 left = st::kActionLineX;
    const u32 rows_top = 100u + 8u + 12u;
    EXPECT_EQ(hit(left, rows_top - 1u, 0), st::kNoModeRow);
    EXPECT_EQ(hit(left, rows_top, 0), 0u);
    EXPECT_EQ(hit(left, rows_top + 11u, 0), 0u);
    EXPECT_EQ(hit(left, rows_top + 35u, 0), 2u);
    EXPECT_EQ(hit(left + 319u, rows_top, 0), 0u);
    EXPECT_EQ(hit(left + 320u, rows_top, 0), st::kNoModeRow);
    EXPECT_EQ(hit(left - 1u, rows_top, 0), st::kNoModeRow);
    EXPECT_EQ(hit(left, rows_top + 39u, 0), st::kNoModeRow); // the gap
    EXPECT_EQ(hit(left + 155u, rows_top + 40u, 0), 100u);
    EXPECT_EQ(hit(left + 156u, rows_top + 40u, 0), st::kNoModeRow);
    EXPECT_EQ(hit(left, rows_top + 63u, 0), 100u);
    EXPECT_EQ(hit(left, rows_top + 64u, 0), st::kNoModeRow);
    EXPECT_EQ(hit(left, 100u, 20u), 0u);                         // scrolled
    EXPECT_EQ(hit(left, 99u, 20u), st::kNoModeRow);              // under the header
    EXPECT_EQ(hit(0xFFFFFFFFu, 0xFFFFFFFFu, 0), st::kNoModeRow); // "nowhere"
    EXPECT_EQ(hit(left, 499u, 0xFFFFFFFFu), st::kNoModeRow);
}

// r4-2: the wheel moves the list under a pointer that rests, and the packet
// composes before it hands the pointer to the panel. The frame it paints
// already shows the row that is now under the pointer.
void TestTheHoverFollowsTheWheel()
{
    ResetAll();
    const u32 rows_top = 100u + 8u + 12u;
    g_pointer_x = st::kActionLineX + 30u;
    g_pointer_y = rows_top + 5u;
    (void)st::HoverPacket(0u, false);
    st::RedrawActionLine();
    EXPECT_EQ(st::HoveredRow(), 0u);
    st::g_panel_scroll = 12u; // down one row
    st::RedrawActionLine();
    EXPECT_EQ(st::HoveredRow(), 1u);
    st::g_panel_scroll = 40u; // the button, a gap below the last row
    st::RedrawActionLine();
    EXPECT_EQ(st::HoveredRow(), st::kNoModeRow);
    EXPECT_TRUE(g_action_paint.text == "Apply selected");
    EXPECT_TRUE(st::AnythingHovered());
    st::g_panel_scroll = 200u; // past the list
    st::RedrawActionLine();
    EXPECT_FALSE(st::AnythingHovered());
    st::g_panel_scroll = 0u;
    st::RedrawActionLine();
    EXPECT_EQ(st::HoveredRow(), 0u);

    // Another window under the pointer: the wheel lights nothing up.
    ResetAll();
    g_window_under_pointer = 7u;
    st::g_panel_scroll = 12u;
    st::RedrawActionLine();
    EXPECT_FALSE(st::AnythingHovered());
}

} // namespace

int main()
{
    gpu::InitModes();
    TestReturnTiming();
    TestSecondApplyKeepsTheWayBack();
    TestPopupIsAnsweredWhenTheScreenChanges();
    TestPopupIsAnsweredByTheStartKeyOnAero();
    TestWindowsComeBackWithTheResolution();
    TestAutosaveDoesNotRecordTheTrialLayout();
    TestASaveDuringATrialKeepsTheSettings();
    TestASaveAcrossTheEndOfATrialIsNotMixed();
    TestASaveInsideTheEndOfATrialIsNotMixed();
    TestARefusedSaveIsSaidOnce();
    TestDoubleClickDoesNotKeep();
    TestReturnDoesNotWaitForTheDiskTicker();
    TestOldScreenSurfacesAreDismissed();
    TestHoverDoesNotOutliveTheLayout();
    TestTheReturnToastStays();
    TestBorderResizeEndsWhenTheScreenChanges();
    TestTheCountdownAsksForItsFrames();
    TestTheToastLastsAsLongAsTheTrial();
    TestAMouseApplyPaintsAtOnce();
    TestTheKeepLineCanBeRead();
    TestTheActionLineOnBitmapThemes();
    TestTheKeepLineSeesARestingPointer();
    TestTheHoverFollowsTheWheel();
    return duetos_host_test::finish_main("display_trial_return");
}
