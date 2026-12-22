// The overlay that is drawn on top is the one that gets the keys and the
// clicks, and nothing below it sees the pointer.
//
// DesktopCompose paints, lowest first: the windows, the taskbar, the Aero
// start menu, the popup layer (Duet start menu, popup menus, Quick Launcher),
// the drop-down console, the on-screen keyboard, the modal dialog. The
// readers asked the start menus first, so with the on-screen keyboard over
// the start menu a tap on a visible key fired the tile hidden under it
// ("Shut down" under the Left arrow at 1024x768), and with the console down
// over the start menu the typed command went into the menu's search field.
//
// Compiled verbatim from kernel/core/boot_tasks.cpp:
//   the mouse reader's press blocks from the modal dialog to the on-screen
//   keyboard, the gate for a press on a flyout, the Quick Launcher, popup
//   menu and calendar blocks, the right button's chain, both buttons'
//   "who took the press" lines, the PE and native-app gates,
//   the keyboard reader's start-menu and console blocks, the Win+` hotkey,
//   CloseOverlaysForQuickLauncher, StartMenuToggleLocked and
//   QuakeShellToggleExclusive
// over stand-in surfaces (a rectangle each) that record what reached them.
// The rule itself is the kernel's drivers/video/overlay_order.h; a tree
// without it builds this fixture and fails at run time.
//
// The modal dialog is the top of that order, and it belongs to the session
// that opened it. The sign-in gate closed the menus but not the dialog: a
// RENAME box one user had filled in was still up for the next user, whose
// Enter ran it with that user's rights. Compiled verbatim as well:
//   kernel/drivers/video/dialog.cpp  the dialog's state, Resolve,
//       InputBoxOpen, MessageBoxOpen, DialogIsActive, DialogFeedKey,
//       DialogFeedChar, DialogDrainResolved, DialogCancelForSessionChange
//   kernel/core/boot_tasks.cpp       ShellOverlaysCloseForGate
//   kernel/security/login.cpp        LoginStart, LoginActiveStore, ClearField,
//       the kDesktopScrubHooks table, ScrubDesktopAppState
#include "host_test_helper.h"

#include "drivers/input/input_source.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/dialog.h"
#include "security/auth.h"
#include "security/login.h"
#include "util/types.h"

#include <cstring>
#include <string>
#include <vector>

namespace duetos::drivers::video
{
struct QuickLaunchAction
{
    bool valid = false;
    bool IsValid() const { return valid; }
};
struct AeroStartAction
{
    bool valid = false;
    bool IsValid() const { return valid; }
};
struct ControlCenterAction
{
    bool valid = false;
    bool IsValid() const { return valid; }
};
enum class NetPanelMode : u8
{
    Closed = 0,
    Open = 1,
};
} // namespace duetos::drivers::video

#if __has_include("drivers/video/overlay_order.h")
#include "drivers/video/overlay_order.h"
#define OIO_HAS_OVERLAY_ORDER 1
#endif

namespace
{
using duetos::u16;
using duetos::u32;
using duetos::u8;

struct Rect
{
    u32 x, y, w, h;
    bool Contains(u32 px, u32 py) const { return px >= x && px < x + w && py >= y && py < y + h; }
};

// 1024x768, Duet theme: the keyboard's panel lies over the lower part of the
// start menu, the console over its search field.
constexpr Rect kDuetPanel{104, 240, 500, 458};
// The search field is at (120, 254), 468x36: a press there keeps the menu open.
constexpr Rect kDuetPower{520, 650, 60, 36}; // "Shut down": a press activates it and closes the menu
constexpr Rect kAeroPanel{8, 300, 520, 420};
constexpr Rect kAeroRow{20, 600, 240, 30};
constexpr Rect kOskPanel{142, 472, 740, 220};
constexpr Rect kQuakePanel{154, 0, 716, 322};
constexpr Rect kQuakeClose{840, 4, 24, 24};
// The Control Center, clamped to the right edge: the keyboard lies over its
// left part. The slider is above the keyboard, the Guard toggle under it.
constexpr Rect kCcPanel{700, 380, 316, 340};
constexpr Rect kCcToggle{720, 560, 60, 40};
constexpr Rect kCcSlider{720, 420, 200, 14};
constexpr Rect kHudPanel{200, 300, 600, 240};
constexpr Rect kHudCard{220, 480, 100, 50};
constexpr Rect kTaskbar{0, 724, 1024, 44};
// A context menu opened beside the calendar flyout, which is drawn over its
// upper rows; and the network panel, over a window's title bar and close box.
constexpr Rect kPopupPanel{780, 500, 240, 200};
constexpr Rect kCalPanel{760, 300, 260, 260};
constexpr Rect kNetPanel{700, 100, 320, 300};

struct Fake
{
    bool duet_open = false;
    bool aero_open = false;
    bool quake_open = false;
    bool osk_visible = false;
    bool popup_open = false;
    bool launcher_open = false;
    bool alttab_open = false;
    bool aero_theme = false;
    u32 flyouts_open = 0; // calendar, net panel, volume, tray, control center, top strip menu

    u32 duet_presses = 0;
    u32 duet_wheels = 0;
    u32 duet_actions = 0;
    bool duet_pending = false;
    std::string duet_query;
    u32 aero_presses = 0;
    u32 aero_actions = 0;
    bool aero_pending = false;
    std::string aero_query;
    u32 quake_presses = 0;
    std::string quake_line;
    u32 quake_submits = 0;
    u32 osk_presses = 0;
    u32 osk_releases = 0;
    bool osk_types = false; // a tapped key goes through the keyboard reader, as the real one's does

    bool cc_open = false;
    bool cc_dragging = false;
    bool cc_pending = false;
    u32 cc_presses = 0;
    u32 cc_actions = 0;
    u32 cc_drag_moves = 0;
    u32 cc_drag_releases = 0;
    u32 hud_switches = 0;
    bool snap_open = false;
    u32 snap_clicks = 0;
    u32 context_menus = 0;
    bool cal_open = false;
    u32 cal_presses = 0;
    bool net_open = false;
    u32 menu_actions = 0;
    u32 launcher_presses = 0;
    // A press that reached what lies under every overlay: window chrome,
    // the taskbar, the desktop.
    u32 chrome_presses = 0;

    // One PE window under the whole desktop, and the messages it was posted.
    bool pe_window = false;
    u32 pe_downs = 0;
    u32 pe_moves = 0;
    u32 pe_ups = 0;
    u32 pe_right_downs = 0;
    u32 pe_right_ups = 0; // WM_RBUTTONUP, and with it WM_CONTEXTMENU
    u32 pe_wheels = 0;

    std::string toast;
    u32 toast_ttl = 0;
    std::vector<std::string> history; // notify.cpp: every toast is also a history row, newest last here
    std::vector<std::string> paint;   // the tail of DesktopCompose, in order
    u32 error_cues = 0;

    // What the windows and widgets below were given, and what an app that
    // derives its press from its own previous-button bit made of it.
    std::vector<u8> app_masks;
    u8 app_mask = 0;
    bool app_prev_left = false;
    u32 app_presses = 0;
    u32 app_releases = 0;
};
Fake g;
bool g_prev_left = false;
bool g_prev_right = false;
u32 g_last_x = 0;
u32 g_last_y = 0;
void (*g_osk_sink)(u16 code) = nullptr;

// The session slot, and what the handover ran besides the dialog.
duetos::u64 g_generation = 1;
u32 g_other_hooks_run = 0;

} // namespace

namespace duetos::sync
{
struct SpinLock
{
};
struct SpinLockGuard
{
    explicit SpinLockGuard(SpinLock&) {}
    ~SpinLockGuard() {}
};
} // namespace duetos::sync

namespace duetos::drivers::input
{
InputSource CurrentDesktopInputSource()
{
    return InputSource::Local;
}
} // namespace duetos::drivers::input

namespace duetos::drivers::usb
{
void UsbClassBindSignedIn() {}
} // namespace duetos::drivers::usb

namespace duetos::apps
{
namespace notes
{
void NotesResetForLogout()
{
    ++g_other_hooks_run;
}
} // namespace notes
namespace files
{
void FilesResetForLogout()
{
    ++g_other_hooks_run;
}
} // namespace files
namespace calendar
{
void CalendarResetForLogout()
{
    ++g_other_hooks_run;
}
bool CalendarLoad()
{
    return false;
}
} // namespace calendar
namespace browser
{
void BrowserResetForLogout()
{
    ++g_other_hooks_run;
}
} // namespace browser
namespace terminal
{
void TerminalResetForLogout()
{
    ++g_other_hooks_run;
}
} // namespace terminal
namespace calculator
{
void CalculatorResetForLogout()
{
    ++g_other_hooks_run;
}
} // namespace calculator
namespace notify_center
{
void NotifyCenterResetForLogout()
{
    ++g_other_hooks_run;
}
} // namespace notify_center
} // namespace duetos::apps

namespace duetos::subsystems::win32
{
constexpr u32 kTrackPopupSentinelCtx = 0xFFFF0001u;
void TrackPopupCompleteFromKernel(u32) {}
} // namespace duetos::subsystems::win32

namespace duetos::apps::terminal
{
bool TerminalFeedCharDirect(char c)
{
    if (c == '\n')
    {
        ++g.quake_submits;
    }
    return true;
}
} // namespace duetos::apps::terminal

namespace duetos::drivers::video
{
void CompositorLock() {}
void CompositorUnlock() {}
void CursorHide() {}
void CursorShow() {}
void DesktopCompose(u32, const char*) {}

// ---- Aero start menu ------------------------------------------------------
bool AeroStartMenuIsOpen()
{
    return g.aero_open;
}
void AeroStartMenuClose()
{
    g.aero_open = false;
}
void AeroStartMenuToggle(u32)
{
    g.aero_open = !g.aero_open;
}
bool AeroStartMenuContains(u32 x, u32 y)
{
    return g.aero_open && kAeroPanel.Contains(x, y);
}
bool AeroStartMenuHandleMouse(u32 x, u32 y, bool press)
{
    if (!press)
    {
        return false;
    }
    ++g.aero_presses;
    if (kAeroRow.Contains(x, y))
    {
        g.aero_pending = true;
        g.aero_open = false;
        return true;
    }
    return kAeroPanel.Contains(x, y);
}
AeroStartAction AeroStartMenuTakePendingAction()
{
    AeroStartAction act{g.aero_pending};
    g.aero_actions += g.aero_pending ? 1u : 0u;
    g.aero_pending = false;
    return act;
}
bool AeroStartMenuNeedsRemoteLine()
{
    return false;
}
bool AeroStartMenuFeedKey(u16)
{
    return false;
}
bool AeroStartMenuFeedChar(char c)
{
    g.aero_query.push_back(c);
    return true;
}

// ---- Duet start menu ------------------------------------------------------
bool DuetStartMenuIsOpen()
{
    return g.duet_open;
}
void DuetStartMenuOpen()
{
    g.duet_open = true;
}
void DuetStartMenuClose()
{
    g.duet_open = false;
}
bool DuetStartMenuContains(u32 x, u32 y)
{
    return g.duet_open && kDuetPanel.Contains(x, y);
}
bool DuetStartMenuHandleMouse(u32 x, u32 y, bool press)
{
    if (!press)
    {
        return false;
    }
    ++g.duet_presses;
    if (kDuetPower.Contains(x, y))
    {
        g.duet_pending = true;
        g.duet_open = false;
    }
    else if (!kDuetPanel.Contains(x, y))
    {
        g.duet_open = false;
    }
    return true;
}
bool DuetStartMenuWheel(duetos::i32)
{
    ++g.duet_wheels;
    return true;
}
QuickLaunchAction DuetStartMenuTakePendingAction()
{
    QuickLaunchAction act{g.duet_pending};
    g.duet_actions += g.duet_pending ? 1u : 0u;
    g.duet_pending = false;
    return act;
}
bool DuetStartMenuNeedsRemoteLine()
{
    return false;
}
bool DuetStartMenuFeedKey(u16 code, u8)
{
    if (code == 0x0A) // Enter runs the top hit
    {
        g.duet_pending = !g.duet_query.empty();
        g.duet_open = false;
        return true;
    }
    return false;
}
bool DuetStartMenuFeedChar(char c)
{
    g.duet_query.push_back(c);
    return true;
}

// ---- drop-down console ----------------------------------------------------
bool QuakeShellIsOpen()
{
    return g.quake_open;
}
bool QuakeShellIsTargetOpen()
{
    return g.quake_open;
}
void QuakeShellOpen()
{
    g.quake_open = true;
}
void QuakeShellClose()
{
    g.quake_open = false;
}
void QuakeShellToggle()
{
    g.quake_open = !g.quake_open;
}
// quake_shell.cpp: a query (press_edge false) says whether the panel holds
// the point; a press on the close box or outside the panel closes it.
bool QuakeShellFeedMouse(u32 x, u32 y, bool press_edge)
{
    if (!g.quake_open)
    {
        return false;
    }
    if (!press_edge)
    {
        return kQuakePanel.Contains(x, y);
    }
    ++g.quake_presses;
    if (kQuakeClose.Contains(x, y) || !kQuakePanel.Contains(x, y))
    {
        g.quake_open = false;
    }
    return true;
}
bool QuakeShellFeedKey(u16, u8)
{
    return false;
}
bool QuakeShellFeedChar(char c)
{
    g.quake_line.push_back(c);
    return true;
}

// ---- on-screen keyboard ---------------------------------------------------
bool OskIsVisible()
{
    return g.osk_visible;
}
bool OskContains(u32 x, u32 y)
{
    return g.osk_visible && kOskPanel.Contains(x, y);
}
bool OskHandleMouse(u32 x, u32 y, bool press_edge, bool release_edge)
{
    if (!kOskPanel.Contains(x, y))
    {
        return false;
    }
    g.osk_presses += press_edge ? 1u : 0u;
    g.osk_releases += release_edge ? 1u : 0u;
    if (press_edge && g.osk_types && g_osk_sink != nullptr)
    {
        g_osk_sink('x');
    }
    return true;
}
bool OskToggleWithNotice(bool = true)
{
    g.osk_visible = !g.osk_visible;
    return g.osk_visible;
}

// ---- the rest of what the closer and the gates ask ------------------------
bool MenuIsOpen()
{
    return g.popup_open;
}
void MenuClose()
{
    g.popup_open = false;
}
u32 MenuContext()
{
    return 0;
}
u32 MenuWindowIdentity()
{
    return 0;
}
u32 MenuStackDepth()
{
    return g.popup_open ? 1u : 0u;
}
// menu.cpp: the action of the row under the point, 0 beside the panel.
u32 MenuItemAt(u32 x, u32 y)
{
    return (g.popup_open && kPopupPanel.Contains(x, y)) ? 3u : 0u;
}
bool MenuNeedsRemoteLine()
{
    return false;
}
// A press on the Quick Launcher activates a row or dismisses it.
bool QuickLauncherFeedMouse(u32, u32, bool press)
{
    if (press)
    {
        ++g.launcher_presses;
        g.launcher_open = false;
    }
    return true;
}
QuickLaunchAction QuickLauncherTakePendingAction()
{
    return {};
}
bool QuickLauncherNeedsRemoteLine()
{
    return false;
}
bool QuickLauncherIsOpen()
{
    return g.launcher_open;
}
void QuickLauncherClose()
{
    g.launcher_open = false;
}
bool AltTabHudIsOpen()
{
    return g.alttab_open;
}
void AltTabHudClose()
{
    g.alttab_open = false;
}
bool AltTabHudContains(u32 x, u32 y)
{
    return g.alttab_open && kHudPanel.Contains(x, y);
}
duetos::i32 AltTabHudHitTest(u32 x, u32 y)
{
    return (g.alttab_open && kHudCard.Contains(x, y)) ? 0 : -1;
}
void AltTabHudSelectIndex(u32) {}
u32 AltTabHudCommitSelection()
{
    ++g.hud_switches;
    g.alttab_open = false;
    return 1;
}
bool DesktopSnapGridIsOpen()
{
    return g.snap_open;
}
bool DesktopSnapGridHandleClick(u32, u32)
{
    ++g.snap_clicks;
    g.snap_open = false;
    return true;
}
bool TaskbarContains(u32 x, u32 y)
{
    return kTaskbar.Contains(x, y);
}
bool CalendarContains(u32 x, u32 y)
{
    return g.cal_open && kCalPanel.Contains(x, y);
}
bool CalendarOnPress(u32, u32)
{
    ++g.cal_presses;
    return true;
}
bool NetPanelContains(u32 x, u32 y)
{
    return g.net_open && kNetPanel.Contains(x, y);
}
bool VolumeFlyoutContains(u32, u32)
{
    return false;
}
bool VolumeFlyoutIsDragging()
{
    return false;
}
bool TrayFlyoutContains(u32 x, u32 y)
{
    return g.cc_open && kCcPanel.Contains(x, y);
}
void NotifyShowFor(const char* text, u32 ttl_ticks)
{
    g.toast = (text != nullptr) ? text : "";
    g.toast_ttl = g.toast.empty() ? 0u : ttl_ticks;
    if (!g.toast.empty())
    {
        g.history.push_back(g.toast);
    }
}
u32 NotifyHistoryCount()
{
    return static_cast<u32>(g.history.size());
}
void NotifyHistoryDropNewest(u32 count)
{
    for (; count != 0 && !g.history.empty(); --count)
    {
        g.history.pop_back();
    }
}
void NotifyShow(const char* text)
{
    NotifyShowFor(text, 3u); // notify.h kNotifyDefaultTtlTicks
}
bool ShellOverlayIsOpen()
{
    return g.popup_open || g.launcher_open || g.alttab_open || g.duet_open || g.aero_open;
}
bool CalendarIsOpen()
{
    return g.flyouts_open != 0 || g.cal_open;
}
void CalendarClose()
{
    g.flyouts_open = 0;
    g.cal_open = false;
}
NetPanelMode NetPanelCurrentMode()
{
    return NetPanelMode::Closed;
}
void NetPanelClose() {}
bool VolumeFlyoutIsOpen()
{
    return false;
}
void VolumeFlyoutClose() {}
bool TrayFlyoutIsOpen()
{
    return false;
}
void TrayFlyoutClose() {}
bool ControlCenterIsOpen()
{
    return g.cc_open;
}
void ControlCenterClose()
{
    g.cc_open = false;
}
bool ControlCenterContains(u32 x, u32 y)
{
    return g.cc_open && kCcPanel.Contains(x, y);
}
// tray_flyout.h ControlCenter::FeedMouse: a release ends a slider drag, a
// held move continues one, and only a press starts anything. A press
// outside the panel closes it.
bool ControlCenterFeedMouse(u32 x, u32 y, bool press_edge, bool release_edge, bool left_down)
{
    if (!g.cc_open)
    {
        return false;
    }
    if (release_edge && g.cc_dragging)
    {
        g.cc_dragging = false;
        ++g.cc_drag_releases;
        return true;
    }
    if (g.cc_dragging && left_down && !press_edge)
    {
        ++g.cc_drag_moves;
        return true;
    }
    if (!press_edge)
    {
        return false;
    }
    ++g.cc_presses;
    if (!kCcPanel.Contains(x, y))
    {
        g.cc_open = false;
        return true;
    }
    if (kCcToggle.Contains(x, y))
    {
        g.cc_pending = true; // "Guard": enforce -> advisory
        return true;
    }
    if (kCcSlider.Contains(x, y))
    {
        g.cc_dragging = true;
    }
    return true;
}
ControlCenterAction ControlCenterTakePendingAction()
{
    ControlCenterAction act{g.cc_pending};
    g.cc_actions += g.cc_pending ? 1u : 0u;
    g.cc_pending = false;
    return act;
}
bool TopStripIsMenuOpen()
{
    return false;
}
void TopStripCloseMenu() {}
void DesktopSnapGridHide() {}
int ThemeCurrentId()
{
    return 0;
}
bool IsDuetAeroTheme(int)
{
    return g.aero_theme;
}
void TaskbarStartBounds(u32* x, u32* y, u32* w, u32* h)
{
    *x = 8;
    *y = 724;
    *w = 40;
    *h = 40;
}
void WindowClipboardClear()
{
    ++g_other_hooks_run;
}
void DuetStartMenuResetForLogout()
{
    ++g_other_hooks_run;
}
void QuickLauncherResetForLogout()
{
    ++g_other_hooks_run;
}
void AeroStartMenuResetForLogout()
{
    ++g_other_hooks_run;
}
void FramebufferDropSnapshot() {}
void SoundCueChime() {}
void SoundCueError()
{
    ++g.error_cues;
}

// ---- the kernel's dialog ---------------------------------------------------
namespace
{
#include "oio_dialog_state.inc"
#include "oio_dialog_resolve.inc"
// dialog.cpp CurrentLayout, on the 1024x768 screen the rectangles above assume:
// the panel is (312, 310) 400x148, clear of the keyboard.
DialogLayout CurrentLayout()
{
    return DialogComputeLayout(1024u, 768u);
}
} // namespace
#include "oio_dialog_on_press.inc"
#include "oio_dialog_contains.inc"
#include "oio_dialog_input_box_open.inc"
#include "oio_dialog_message_box_open.inc"
#include "oio_dialog_is_active.inc"
#include "oio_dialog_drain.inc"
#include "oio_dialog_feed_key.inc"
#include "oio_dialog_feed_char.inc"
#include "oio_dialog_cancel_for_session_change.inc"
#include "oio_dialog_opener_came_back.inc"

// ---- the tail of DesktopCompose (widget.cpp) --------------------------------
void OskPaint()
{
    if (g.osk_visible)
    {
        g.paint.push_back("keyboard");
    }
}
void DndCompose() {}
void WidgetTooltipRender() {}
void DialogComposeScrim()
{
    if (DialogIsActive())
    {
        g.paint.push_back("scrim");
    }
}
void DialogComposeBox()
{
    if (DialogIsActive())
    {
        g.paint.push_back("box");
    }
}
void ComposeTail()
{
#include "oio_compose_tail.inc"
}
} // namespace duetos::drivers::video

namespace duetos::core
{

// ---- the slice of login.cpp LoginStart writes ----------------------------
constexpr u32 kUsernameFieldMax = kAuthNameMax;
constexpr u32 kPasswordFieldMax = kAuthPasswordMax;

enum class Field : u8
{
    Username = 0,
    Password = 1,
};

struct State
{
    bool active;
    LoginMode mode;
    Field focus;
    char username[kUsernameFieldMax];
    char password[kPasswordFieldMax];
    u32 username_len;
    u32 password_len;
    const char* status;
    u32 attempts;
    u8 input_channels;
    u64 gate_generation;
    // What HandDesktopTo reads and BindDesktopToSession writes.
    bool locked;
    bool desktop_bound;
    u64 desktop_generation;
    char desktop_owner[kUsernameFieldMax];
};
State g_login = {};

void EndChangeStage() {}
void AuthEndBootSelfTestWindow() {}
void ShellConfigSealBootSeeds() {}
AuthSessionSnapshot AuthCurrentSession()
{
    AuthSessionSnapshot snap{};
    snap.active = true;
    snap.generation = g_generation;
    snap.channel = AuthChannel::Local;
    return snap;
}
bool AuthPersistenceBlocked()
{
    return false;
}
void GuiRepaint() {}
void TtyPrintBanner() {}
#define KLOG_INFO(subsys, msg) ((void)0)
} // namespace duetos::core

namespace duetos::core
{
namespace
{
namespace video = duetos::drivers::video;

constexpr u16 kKeyEnter = 0x0A;
constexpr u16 kKeyBackspace = 0x08;
void SerialWrite(const char*) {}
void SerialWriteHex(duetos::u64) {}
bool DrainResolvedDialogOnItsLine()
{
    return video::DialogDrainResolved();
}
void ExecuteAeroStartActionOnItsLine(const video::AeroStartAction&, bool) {}
void ExecuteQuickLaunchActionOnItsLine(const video::QuickLaunchAction&, bool) {}
void DispatchBootMenuActionOnItsLine(u32, u32, u32, bool)
{
    ++g.menu_actions;
}

// ---- the kernel's code ----------------------------------------------------
#include "oio_close_overlays.inc"
#include "oio_quake_toggle_exclusive.inc"
#include "oio_start_menu_toggle.inc"
} // namespace
#include "oio_overlays_close_for_gate.inc"
#include "oio_login_active_store.inc"
#include "oio_login_clear_field.inc"
#include "oio_login_start.inc"
#include "oio_scrub_hook_struct.inc"
#include "oio_scrub_hook_table.inc"
#include "oio_scrub_app_state.inc"
bool StrEqual(const char* a, const char* b)
{
    return std::strcmp(a, b) == 0;
}
void ScrubDesktopState()
{
    ScrubDesktopAppState();
}
void BindDesktopToSession(u64 generation, const char* user)
{
    std::strncpy(g_login.desktop_owner, user, sizeof(g_login.desktop_owner) - 1);
    g_login.desktop_generation = generation;
    g_login.desktop_bound = true;
}
#include "oio_hand_desktop.inc"
namespace
{

#ifdef OIO_HAS_OVERLAY_ORDER
video::ShellPressLatch shell_press;
video::ShellPressLatch below_press;
video::ShellPressLatch shell_right_press;
video::ShellPressLatch below_right_press;
#endif

// One pointer packet through the mouse reader's right-button chain, its
// overlay blocks (to the calendar flyout's), the gate of the window chrome,
// its PE gate and its native-app gate. Bit 0 of `buttons` is the left
// button, bit 1 the right one.
void Packet(u32 cx, u32 cy, u8 buttons, int wheel = 0)
{
    struct
    {
        int dz;
        int source;
        u8 buttons;
        int dx;
        int dy;
    } p{wheel, 0, buttons, static_cast<int>(cx) - static_cast<int>(g_last_x),
        static_cast<int>(cy) - static_cast<int>(g_last_y)};
    g_last_x = cx;
    g_last_y = cy;
    const struct
    {
        bool active;
    } drag{false};
    auto desktop_bg = []() -> u32 { return 0u; };
    // pointer_line_guard.h: the last mask the apps were given.
    struct
    {
        struct
        {
            bool Held() const { return g.app_mask != 0; }
            bool NeedsCancel(int) const { return false; }
            void Deliver(int, u8 mask) { g.app_mask = mask; }
        } apps;
    } line_arbiter;
    const u8 buttons_eff = buttons;
    const bool left_down = (buttons & 1u) != 0;
    const bool press_edge = left_down && !g_prev_left;
    const bool release_edge = !left_down && g_prev_left;
    g_prev_left = left_down;
    const bool right_down = (buttons & 2u) != 0;
    const bool right_press = right_down && !g_prev_right;
    const bool right_release = !right_down && g_prev_right;
    g_prev_right = right_down;
    bool menu_handled = false;
    bool need_compose = false;
    bool composed_this_iter = false;
    bool apps_served = false;
    video::ControlCenterAction cc_mouse_action{};
    video::AeroStartAction aero_start_mouse_action{};
    video::QuickLaunchAction duet_start_mouse_action{};
    bool duet_start_mouse_remote = false;
    bool aero_start_mouse_remote = false;
    video::QuickLaunchAction quick_mouse_action{};
    bool quick_mouse_remote = false;
    bool pe_right_skip = false;
    auto route_to_apps = [&](u8 raw_mask, u8)
    {
        g.app_masks.push_back(raw_mask);
        const bool app_left = (raw_mask & 1u) != 0;
        g.app_presses += (app_left && !g.app_prev_left) ? 1u : 0u;
        g.app_releases += (!app_left && g.app_prev_left) ? 1u : 0u;
        g.app_prev_left = app_left;
    };
    // The spans below open and close braces of their own.
    // clang-format off
#include "oio_right_chain.inc"
        else if (g.pe_window)
        {
            // A PE window's body: no kernel menu, the window gets the
            // press itself and the packet goes on to its gate.
            pe_right_skip = true;
        }
        else
        {
            // The rest of the chain: a context menu for the window, the
            // taskbar or the desktop under the pointer.
            ++g.context_menus;
            g.popup_open = true;
        }
#include "oio_right_console.inc"
#include "oio_right_latch_set.inc"
        if (!pe_right_skip)
        {
            return; // the reader composes and drops the packet
        }
    }
#include "oio_right_latch.inc"
#include "oio_press_chain.inc"
#include "oio_overlay_gate.inc"
#include "oio_popup_blocks.inc"
#include "oio_calendar_block.inc"
    if (false)
    {
    }
#include "oio_chrome_gate.inc"
    {
        ++g.chrome_presses;
    }
#include "oio_press_latch.inc"
#include "oio_below_latch.inc"
#include "oio_below_hidden.inc"
#include "oio_left_reaches.inc"
#include "oio_right_reaches.inc"
#include "oio_moves_reach.inc"
    // The reader's PE block posts each button's messages only when that
    // button's edges are the window's, and the wheel only at a point the
    // window shows. A tree without that rule posts whatever enters the gate.
#ifdef OIO_HAS_PER_BUTTON
    const bool left_ok = left_reaches_below;
    const bool right_ok = right_reaches_below;
    const bool wheel_ok = !below_hidden;
    const bool move_ok = moves_reach_below;
#else
    const bool move_ok = true;
    const bool left_ok = true;
    const bool right_ok = true;
    const bool wheel_ok = true;
#endif
#include "oio_pe_gate.inc"
    {
        if (g.pe_window)
        {
            g.pe_moves += (move_ok && (p.dx != 0 || p.dy != 0)) ? 1u : 0u;
            g.pe_downs += (press_edge && left_ok) ? 1u : 0u;
            g.pe_ups += (release_edge && left_ok) ? 1u : 0u;
            g.pe_right_downs += (right_press && right_ok) ? 1u : 0u;
            g.pe_right_ups += (right_release && right_ok) ? 1u : 0u;
            g.pe_wheels += (p.dz != 0 && wheel_ok) ? 1u : 0u;
        }
    }
    if (false)
    {
    }
#include "oio_native_gate.inc"
    (void)need_compose;
    (void)composed_this_iter;
    (void)quick_mouse_action;
    (void)quick_mouse_remote;
    (void)left_ok;
    (void)right_ok;
    (void)wheel_ok;
    (void)move_ok;
    (void)right_release;
    (void)cc_mouse_action;
    (void)left_down;
    (void)buttons_eff;
    (void)aero_start_mouse_remote;
    (void)duet_start_mouse_remote;
    (void)aero_start_mouse_action;
    (void)duet_start_mouse_action;
}
// clang-format on

// One key through the keyboard reader's modal-dialog branch, its start-menu
// and console blocks, the Win+` hotkey and the on-screen keyboard chord.
// True when one of them took it.
bool Key(u16 code, bool meta = false, bool ctrl_alt = false)
{
    const struct
    {
        u16 code;
        u8 modifiers;
        bool is_release;
    } ev{code, 0, false};
    const bool ctrl = ctrl_alt;
    const bool alt = ctrl_alt;
    const bool shift = false;
    auto desktop_bg = []() -> u32 { return 0u; };
    bool taken = true;
    for (int once = 0; once < 1; ++once)
    {
#include "oio_key_dialog.inc"
#include "oio_key_chain.inc"
#include "oio_quake_hotkey.inc"
#include "oio_osk_chord.inc"
        taken = false;
    }
    return taken;
}
void OskTypes(u16 code)
{
    (void)Key(code);
}

void Reset()
{
    g = {};
    g_prev_left = false;
    g_prev_right = false;
    g_last_x = 0;
    g_last_y = 0;
    g_osk_sink = &OskTypes;
#ifdef OIO_HAS_OVERLAY_ORDER
    shell_press = {};
    below_press = {};
    shell_right_press = {};
    below_right_press = {};
#endif
}

// video-ui-2: a tap on an on-screen key that lies over the start menu.
void TestTheOnScreenKeyboardIsAskedBeforeWhatLiesUnderIt()
{
    // Over "Shut down" in the Duet start menu.
    Reset();
    g.duet_open = true;
    g.osk_visible = true;
    Packet(553, 669, 1);
    EXPECT_EQ(g.osk_presses, 1u);
    EXPECT_EQ(g.duet_presses, 0u);
    EXPECT_EQ(g.duet_actions, 0u);
    EXPECT_TRUE(g.duet_open);
    Packet(553, 669, 0);
    EXPECT_EQ(g.osk_releases, 1u);
    EXPECT_TRUE(g.duet_open);
    // The wheel over the keyboard does not scroll the list under it.
    Packet(553, 669, 0, 1);
    EXPECT_EQ(g.duet_wheels, 0u);
    // Control: the same button, not covered, is the menu's.
    g.osk_visible = false;
    Packet(553, 669, 1);
    EXPECT_EQ(g.duet_presses, 1u);
    EXPECT_EQ(g.duet_actions, 1u);

    // Over a row of the Aero start menu.
    Reset();
    g.aero_open = true;
    g.osk_visible = true;
    Packet(200, 610, 1);
    EXPECT_EQ(g.osk_presses, 1u);
    EXPECT_EQ(g.aero_presses, 0u);
    EXPECT_EQ(g.aero_actions, 0u);
    EXPECT_TRUE(g.aero_open);

    // With the console down: the key is typed, the console stays.
    Reset();
    g.quake_open = true;
    g.osk_visible = true;
    Packet(400, 600, 1);
    EXPECT_EQ(g.osk_presses, 1u);
    EXPECT_EQ(g.quake_presses, 0u);
    EXPECT_TRUE(g.quake_open);
}

// video-ui-3: the console drawn over the start menu owns keys and clicks.
void TestTheConsoleIsAskedBeforeTheStartMenuUnderIt()
{
    Reset();
    g.duet_open = true;
    g.quake_open = true;
    EXPECT_TRUE(Key('h'));
    EXPECT_TRUE(Key('i'));
    EXPECT_TRUE(g.quake_line == "hi");
    EXPECT_TRUE(g.duet_query.empty());
    EXPECT_TRUE(Key(kKeyEnter));
    EXPECT_EQ(g.quake_submits, 1u);
    EXPECT_EQ(g.duet_actions, 0u);
    // A click on the console, over the menu's search field.
    Packet(300, 270, 1);
    EXPECT_EQ(g.quake_presses, 1u);
    EXPECT_EQ(g.duet_presses, 0u);
    EXPECT_TRUE(g.duet_open);
}

// video-ui-3: the two are not left open together in the first place.
void TestTheConsoleAndTheLaunchersCloseEachOther()
{
    // Win+` with the start menu open.
    Reset();
    g.duet_open = true;
    EXPECT_TRUE(Key('`', true));
    EXPECT_TRUE(g.quake_open);
    EXPECT_FALSE(g.duet_open);
    // Win+` again closes the console and opens nothing.
    EXPECT_TRUE(Key('`', true));
    EXPECT_FALSE(g.quake_open);
    EXPECT_FALSE(g.duet_open);

    Reset();
    g.aero_open = true;
    g.launcher_open = true;
    g.popup_open = true;
    EXPECT_TRUE(Key('`', true));
    EXPECT_TRUE(g.quake_open);
    EXPECT_FALSE(g.aero_open);
    EXPECT_FALSE(g.launcher_open);
    EXPECT_FALSE(g.popup_open);

    // Ctrl+Esc with the console down.
    Reset();
    g.quake_open = true;
    StartMenuToggleLocked();
    EXPECT_TRUE(g.duet_open);
    EXPECT_FALSE(g.quake_open);

    Reset();
    g.aero_theme = true;
    g.quake_open = true;
    StartMenuToggleLocked();
    EXPECT_TRUE(g.aero_open);
    EXPECT_FALSE(g.quake_open);

    // Anything that opens through the closer (Quick Launcher, palette).
    Reset();
    g.quake_open = true;
    CloseOverlaysForQuickLauncher();
    EXPECT_FALSE(g.quake_open);
}

// video-ui-5: a native app under an open start menu.
void TestNothingBelowAnOverlaySeesThePointer()
{
    // A press on the search field keeps the menu open; the pointer then
    // moves a pixel with the button held, and comes up.
    Reset();
    g.duet_open = true;
    Packet(300, 270, 0);
    Packet(300, 270, 1);
    Packet(301, 270, 1);
    Packet(301, 270, 0);
    EXPECT_TRUE(g.duet_open);
    EXPECT_EQ(g.app_presses, 0u);
    EXPECT_EQ(g.app_releases, 0u);
    EXPECT_EQ(g.app_masks.size(), static_cast<size_t>(0));

    // A press that closes the menu (a tile) is still the menu's until the
    // button comes up; after that the app has the pointer again.
    Reset();
    g.duet_open = true;
    Packet(540, 660, 1);
    EXPECT_FALSE(g.duet_open);
    Packet(541, 660, 1);
    Packet(542, 660, 1);
    EXPECT_EQ(g.app_presses, 0u);
    Packet(542, 660, 0);
    EXPECT_EQ(g.app_presses, 0u);
    EXPECT_EQ(g.app_releases, 0u);
    Packet(543, 660, 0);
    EXPECT_EQ(g.app_masks.size(), static_cast<size_t>(1));
    Packet(543, 660, 1);
    EXPECT_EQ(g.app_presses, 1u);
    Packet(543, 660, 0);
    EXPECT_EQ(g.app_releases, 1u);

    // Control: no overlay, the app gets its click on the first packet.
    Reset();
    Packet(700, 100, 1);
    Packet(700, 100, 0);
    EXPECT_EQ(g.app_presses, 1u);
    EXPECT_EQ(g.app_releases, 1u);

    // An app that got its press before the menu opened (Ctrl+Esc with the
    // button held) is not left holding it: the release still arrives, and
    // nothing after it.
    Reset();
    Packet(700, 100, 1);
    g.duet_open = true;
    Packet(701, 100, 1);
    Packet(701, 100, 0);
    EXPECT_EQ(g.app_presses, 1u);
    EXPECT_EQ(g.app_releases, 1u);
    const size_t packets_seen = g.app_masks.size();
    Packet(702, 100, 0);
    EXPECT_EQ(g.app_masks.size(), packets_seen);

    // The console and the on-screen keyboard hide what they cover, and
    // only that.
    Reset();
    g.quake_open = true;
    g.osk_visible = true;
    Packet(300, 100, 0); // over the console
    Packet(400, 600, 0); // over the keyboard
    EXPECT_EQ(g.app_masks.size(), static_cast<size_t>(0));
    Packet(950, 400, 0); // beside both
    EXPECT_EQ(g.app_masks.size(), static_cast<size_t>(1));
}

// UX-1: the Control Center is drawn under the on-screen keyboard too. A tap
// on a visible key fired the toggle hidden under it ("Guard": enforce ->
// advisory under Bksp at 1280x800), and a tap on any other key closed it.
void TestAKeyOverTheControlCenterIsTheKeyboards()
{
    Reset();
    g.cc_open = true;
    g.osk_visible = true;
    Packet(740, 580, 1); // inside the Guard toggle and inside the keyboard
    EXPECT_EQ(g.osk_presses, 1u);
    EXPECT_EQ(g.cc_presses, 0u);
    EXPECT_EQ(g.cc_actions, 0u);
    EXPECT_FALSE(g.cc_pending);
    EXPECT_TRUE(g.cc_open);
    Packet(740, 580, 0);
    EXPECT_EQ(g.osk_releases, 1u);
    EXPECT_TRUE(g.cc_open);
    // A key away from the panel does not close it either.
    Packet(400, 600, 1);
    Packet(400, 600, 0);
    EXPECT_EQ(g.osk_presses, 2u);
    EXPECT_TRUE(g.cc_open);

    // A slider drag that began on the panel is the panel's until the button
    // comes up, over the keyboard as well.
    Packet(730, 426, 1);
    EXPECT_TRUE(g.cc_dragging);
    Packet(730, 500, 1);
    EXPECT_EQ(g.cc_drag_moves, 1u);
    Packet(730, 500, 0);
    EXPECT_EQ(g.cc_drag_releases, 1u);
    EXPECT_FALSE(g.cc_dragging);
    EXPECT_EQ(g.osk_presses, 2u);

    // Control: the same toggle, not covered.
    g.osk_visible = false;
    Packet(740, 580, 1);
    EXPECT_EQ(g.cc_actions, 1u);
    Packet(740, 580, 0);
    // And a press beside the panel closes it.
    Packet(100, 100, 1);
    EXPECT_FALSE(g.cc_open);
}

// rv-1: the other two blocks the reader asks before the keyboard.
void TestAKeyOverTheSwitcherOrTheSnapGridIsTheKeyboards()
{
    Reset();
    g.alttab_open = true;
    g.osk_visible = true;
    Packet(250, 500, 1); // a card of the Alt+Tab HUD, under a key
    EXPECT_EQ(g.osk_presses, 1u);
    EXPECT_EQ(g.hud_switches, 0u);
    EXPECT_TRUE(g.alttab_open);
    Packet(250, 500, 0);
    Packet(850, 600, 1); // a key beside the HUD: it is not dismissed
    EXPECT_TRUE(g.alttab_open);
    Packet(850, 600, 0);
    g.osk_visible = false;
    Packet(250, 500, 1);
    EXPECT_EQ(g.hud_switches, 1u);
    Packet(250, 500, 0);

    Reset();
    g.snap_open = true;
    g.osk_visible = true;
    Packet(400, 600, 1);
    EXPECT_EQ(g.osk_presses, 1u);
    EXPECT_EQ(g.snap_clicks, 0u);
    EXPECT_TRUE(g.snap_open);
}

// rv-3, sv-2: the right button follows the paint order as well.
void TestARightPressOnAnOverlayIsNotForWhatLiesUnderIt()
{
    // On the keyboard: no context menu for the desktop behind it, and an
    // open start menu is not dismissed.
    Reset();
    g.osk_visible = true;
    g.duet_open = true;
    Packet(400, 600, 2);
    Packet(400, 600, 0);
    EXPECT_EQ(g.context_menus, 0u);
    EXPECT_FALSE(g.popup_open);
    EXPECT_TRUE(g.duet_open);

    // On the console.
    Reset();
    g.quake_open = true;
    Packet(300, 100, 2);
    Packet(300, 100, 0);
    EXPECT_EQ(g.context_menus, 0u);
    EXPECT_TRUE(g.quake_open);

    // On the Control Center.
    Reset();
    g.cc_open = true;
    Packet(900, 600, 2);
    Packet(900, 600, 0);
    EXPECT_EQ(g.context_menus, 0u);

    // The Aero start menu is dismissed like the Duet one.
    Reset();
    g.aero_open = true;
    Packet(900, 100, 2);
    Packet(900, 100, 0);
    EXPECT_FALSE(g.aero_open);
    EXPECT_EQ(g.context_menus, 0u);

    // Control: on the bare desktop the menu opens; and the console, which
    // is never left up with another overlay, closes for it.
    Reset();
    g.quake_open = true;
    Packet(950, 400, 2);
    Packet(950, 400, 0);
    EXPECT_EQ(g.context_menus, 1u);
    EXPECT_FALSE(g.quake_open);
}

// rv-2: a PE window that got the press keeps the gesture over the keyboard
// and the console, and above all gets its WM_LBUTTONUP.
void TestAWindowKeepsItsPressOverAnOverlay()
{
    Reset();
    g.pe_window = true;
    g.osk_visible = true;
    Packet(100, 300, 0);
    Packet(100, 300, 1);
    Packet(200, 400, 1);
    Packet(300, 500, 1); // over the keyboard from here on
    Packet(400, 600, 1);
    Packet(400, 600, 0);
    EXPECT_EQ(g.pe_downs, 1u);
    EXPECT_EQ(g.pe_ups, 1u);
    EXPECT_EQ(g.pe_moves, 4u); // the approach and the three held moves
    EXPECT_EQ(g.osk_presses, 0u);
    // The gesture is over: the window is hidden there again.
    const u32 moves_seen = g.pe_moves;
    Packet(410, 600, 0);
    EXPECT_EQ(g.pe_moves, moves_seen);
    // A press that starts on the keyboard was never the window's.
    Packet(410, 600, 1);
    Packet(100, 300, 1);
    Packet(100, 300, 0);
    EXPECT_EQ(g.pe_downs, 1u);
    EXPECT_EQ(g.pe_ups, 1u);
    // A right press on the keyboard is not posted to the window under it.
    Packet(400, 600, 2);
    Packet(400, 600, 0);
    EXPECT_EQ(g.pe_right_downs, 0u);
}

// rv2-1, sv2-1: the flyouts are drawn over the popup layer. With the calendar
// open over a context menu, a press on a calendar day fired the menu row
// hidden under it ("List windows", "Cycle theme"; "Close" for a window menu).
void TestAPressOnAFlyoutIsNotForThePopupUnderIt()
{
    Reset();
    g.cal_open = true;
    g.popup_open = true;
    Packet(800, 520, 0);
    Packet(800, 520, 1); // inside the calendar, over a row of the menu
    Packet(800, 520, 0);
    EXPECT_EQ(g.menu_actions, 0u);
    EXPECT_TRUE(g.popup_open);
    EXPECT_EQ(g.cal_presses, 1u);
    EXPECT_TRUE(g.cal_open);
    EXPECT_EQ(g.chrome_presses, 0u);
    EXPECT_EQ(g.app_presses, 0u);
    // Control: a row the calendar does not cover fires.
    Packet(800, 600, 1);
    Packet(800, 600, 0);
    EXPECT_EQ(g.menu_actions, 1u);
    EXPECT_FALSE(g.popup_open);
    EXPECT_EQ(g.cal_presses, 1u);

    // The Quick Launcher is on the popup layer as well.
    Reset();
    g.cal_open = true;
    g.launcher_open = true;
    Packet(800, 520, 1);
    Packet(800, 520, 0);
    EXPECT_EQ(g.launcher_presses, 0u);
    EXPECT_TRUE(g.launcher_open);
    EXPECT_EQ(g.cal_presses, 1u);
    Packet(300, 300, 1); // beside the calendar: the launcher's press
    Packet(300, 300, 0);
    EXPECT_EQ(g.launcher_presses, 1u);

    // The keyboard is over both: its key gets the press, the calendar and
    // the menu get nothing and stay.
    Reset();
    g.cal_open = true;
    g.popup_open = true;
    g.osk_visible = true;
    Packet(800, 520, 1);
    Packet(800, 520, 0);
    EXPECT_EQ(g.osk_presses, 1u);
    EXPECT_EQ(g.cal_presses, 0u);
    EXPECT_EQ(g.menu_actions, 0u);
    EXPECT_TRUE(g.popup_open);
    EXPECT_TRUE(g.cal_open);
}

// sv2-2: a press on a flyout where the flyout has no control of its own (the
// body of the network panel) went on to the window under it: a title bar
// began a drag, a close box closed the window.
void TestAPressOnAFlyoutBodyStaysWithTheFlyout()
{
    Reset();
    g.net_open = true;
    Packet(800, 200, 0);
    Packet(800, 200, 1);
    EXPECT_EQ(g.chrome_presses, 0u);
    EXPECT_EQ(g.app_presses, 0u);
    // The button is still down when the pointer leaves the panel: that is
    // not a fresh press in the app beside it.
    Packet(600, 200, 1);
    EXPECT_EQ(g.app_presses, 0u);
    EXPECT_EQ(g.chrome_presses, 0u);
    Packet(600, 200, 0);
    EXPECT_EQ(g.app_releases, 0u);
    // The same body with a PE window under it: no WM_LBUTTONDOWN either.
    g.pe_window = true;
    Packet(800, 200, 1);
    Packet(800, 200, 0);
    EXPECT_EQ(g.pe_downs, 0u);
    EXPECT_EQ(g.pe_ups, 0u);
    // Control: beside the panel the press is the window's.
    Packet(600, 200, 1);
    Packet(600, 200, 0);
    EXPECT_EQ(g.chrome_presses, 1u);
    EXPECT_EQ(g.pe_downs, 1u);
    EXPECT_EQ(g.pe_ups, 1u);
}

// rv2-3, sv2-6: the right button's press has an owner until it comes up, as
// the left one's has.
void TestTheRightButtonKeepsItsOwnerToo()
{
    // A window that got WM_RBUTTONDOWN gets WM_RBUTTONUP (and with it
    // WM_CONTEXTMENU) when the button comes up over the keyboard.
    Reset();
    g.pe_window = true;
    g.osk_visible = true;
    Packet(100, 300, 0);
    Packet(100, 300, 2);
    Packet(400, 600, 2);
    Packet(400, 600, 0);
    EXPECT_EQ(g.pe_right_downs, 1u);
    EXPECT_EQ(g.pe_right_ups, 1u);
    EXPECT_EQ(g.osk_presses, 0u);
    EXPECT_EQ(g.context_menus, 0u);

    // A right press on the keyboard was never the window's: no release for
    // it when the button comes up over the window.
    Reset();
    g.pe_window = true;
    g.osk_visible = true;
    Packet(400, 600, 2);
    Packet(100, 300, 2);
    Packet(100, 300, 0);
    EXPECT_EQ(g.pe_right_downs, 0u);
    EXPECT_EQ(g.pe_right_ups, 0u);

    // A right click that only dismissed the start menu is not a context
    // menu request to the program behind it.
    Reset();
    g.pe_window = true;
    g.duet_open = true;
    Packet(900, 100, 2);
    EXPECT_FALSE(g.duet_open);
    Packet(900, 100, 0);
    EXPECT_EQ(g.pe_right_downs, 0u);
    EXPECT_EQ(g.pe_right_ups, 0u);

    // Each button on its own: the left button is down on the window, the
    // right one clicks a key. The window keeps its left release and gets
    // nothing of the right button.
    Reset();
    g.pe_window = true;
    g.osk_visible = true;
    Packet(100, 300, 1);
    Packet(400, 600, 1);
    Packet(400, 600, 3);
    Packet(400, 600, 1);
    Packet(400, 600, 0);
    EXPECT_EQ(g.pe_downs, 1u);
    EXPECT_EQ(g.pe_ups, 1u);
    EXPECT_EQ(g.pe_right_downs, 0u);
    EXPECT_EQ(g.pe_right_ups, 0u);
    // And the other way round: right held by the window, left taps a key.
    Reset();
    g.pe_window = true;
    g.osk_visible = true;
    Packet(100, 300, 2);
    Packet(400, 600, 2);
    Packet(400, 600, 3);
    Packet(400, 600, 2);
    Packet(400, 600, 0);
    EXPECT_EQ(g.osk_presses, 1u);
    EXPECT_EQ(g.pe_downs, 0u);
    EXPECT_EQ(g.pe_ups, 0u);
    EXPECT_EQ(g.pe_right_downs, 1u);
    EXPECT_EQ(g.pe_right_ups, 1u);

    // Control: a plain right click on the window.
    Reset();
    g.pe_window = true;
    Packet(100, 300, 2);
    Packet(100, 300, 0);
    EXPECT_EQ(g.pe_right_downs, 1u);
    EXPECT_EQ(g.pe_right_ups, 1u);
    // A second click decides afresh after one the shell took.
    g.duet_open = true;
    Packet(100, 300, 2);
    Packet(100, 300, 0);
    Packet(100, 300, 2);
    Packet(100, 300, 0);
    EXPECT_EQ(g.pe_right_downs, 2u);
    EXPECT_EQ(g.pe_right_ups, 2u);
}

// ---- the modal dialog across a change of user ------------------------------
struct DialogLog
{
    u32 ok = 0;
    u32 cancel = 0;
    std::string text;
    bool owner_busy = false; // the opener's own "a dialog of mine is up" flag (Files: g_rename_active)
};
DialogLog g_dialog_log;

void OnRenameResult(video::DialogResult r, const char* text, void*)
{
    g_dialog_log.owner_busy = false;
    if (r == video::DialogResult::Ok)
    {
        ++g_dialog_log.ok;
        g_dialog_log.text = (text != nullptr) ? text : "";
    }
    else
    {
        ++g_dialog_log.cancel;
        video::NotifyShow("rename cancelled"); // files.cpp OnFat32RenameDialogResult
    }
}

void DialogReset()
{
    Reset();
    video::g_state = {};
    video::g_pending = {};
    g_login = {};
    g_generation = 1;
    g_other_hooks_run = 0;
    g_dialog_log = {};
}

// The kbd reader's dialog branch: the key, then (outside the compositor
// lock, and never while the gate is up) the drain.
void DialogKey(u16 code)
{
    (void)video::DialogFeedKey(code, false, 0);
    if (code >= 0x20 && code <= 0x7E)
    {
        (void)video::DialogFeedChar(static_cast<char>(code));
    }
}

void AliceFillsInARenameBox()
{
    EXPECT_TRUE(video::InputBoxOpen("RENAME", "Enter new name:", "REPORT.TXT", &OnRenameResult, nullptr));
    g_dialog_log.owner_busy = true;
    for (const char* c = ".HACKED"; *c != '\0'; ++c)
    {
        DialogKey(static_cast<u16>(*c));
    }
}

bool DialogMemoryHolds(const char* needle)
{
    const std::string live(video::g_state.input_buf, sizeof(video::g_state.input_buf));
    const std::string queued(video::g_pending.input_buf, sizeof(video::g_pending.input_buf));
    return live.find(needle) != std::string::npos || queued.find(needle) != std::string::npos;
}

// The next account signs in: the session changes and the desktop is handed over.
void BobSignsIn()
{
    ++g_generation;
    ScrubDesktopAppState();
    LoginActiveStore(false);
}

// rest-1, kernel-core-1: nothing a user typed waits behind the gate.
void TestTheGateEndsAnOpenDialog()
{
    DialogReset();
    AliceFillsInARenameBox();
    g.quake_open = true; // rest-5: the console is an overlay too
    LoginStart(LoginMode::Gui);
    EXPECT_FALSE(video::DialogIsActive());
    EXPECT_FALSE(g.quake_open);
    EXPECT_FALSE(DialogMemoryHolds("HACKED"));
    BobSignsIn();
    DialogKey(kKeyEnter);
    (void)video::DialogDrainResolved();
    EXPECT_EQ(g_dialog_log.ok, 0u);
    EXPECT_TRUE(g_dialog_log.text.empty());
    // The opener heard "cancel", so its own state is not stuck ...
    EXPECT_EQ(g_dialog_log.cancel, 1u);
    EXPECT_FALSE(g_dialog_log.owner_busy);
    // ... and the next dialog opens.
    EXPECT_TRUE(video::InputBoxOpen("RENAME", "Enter new name:", "A.TXT", &OnRenameResult, nullptr));

    // A confirm box with OK focused is cancelled as well, never confirmed.
    DialogReset();
    EXPECT_TRUE(video::MessageBoxOpen("DELETE", "Delete REPORT.TXT?", &OnRenameResult, nullptr, nullptr, nullptr));
    LoginStart(LoginMode::Tty);
    EXPECT_FALSE(video::DialogIsActive());
    BobSignsIn();
    DialogKey(kKeyEnter);
    (void)video::DialogDrainResolved();
    EXPECT_EQ(g_dialog_log.ok, 0u);
    EXPECT_EQ(g_dialog_log.cancel, 1u);
}

// Enter was pressed, but the lock came before the reader ran the callback:
// the answer must not run in the next session either.
void TestTheGateCancelsAnAnswerThatHasNotRunYet()
{
    DialogReset();
    AliceFillsInARenameBox();
    DialogKey(kKeyEnter);
    LoginStart(LoginMode::Gui);
    EXPECT_FALSE(DialogMemoryHolds("HACKED"));
    BobSignsIn();
    (void)video::DialogDrainResolved();
    EXPECT_EQ(g_dialog_log.ok, 0u);
    EXPECT_EQ(g_dialog_log.cancel, 1u);
    EXPECT_TRUE(g_dialog_log.text.empty());
}

// A session change that raises no gate (`su` in the Terminal) hands the
// desktop over through the scrub hooks alone.
void TestTheHandoverEndsAnOpenDialog()
{
    DialogReset();
    AliceFillsInARenameBox();
    BobSignsIn();
    EXPECT_FALSE(video::DialogIsActive());
    EXPECT_FALSE(DialogMemoryHolds("HACKED"));
    EXPECT_TRUE(g_other_hooks_run >= 10u);
    DialogKey(kKeyEnter);
    (void)video::DialogDrainResolved();
    EXPECT_EQ(g_dialog_log.ok, 0u);
    EXPECT_EQ(g_dialog_log.cancel, 1u);

    // Control: the same user answers their own dialog.
    DialogReset();
    AliceFillsInARenameBox();
    DialogKey(kKeyEnter);
    (void)video::DialogDrainResolved();
    EXPECT_EQ(g_dialog_log.ok, 1u);
    EXPECT_TRUE(g_dialog_log.text == "REPORT.TXT.HACKED");
}

// A session change that neither raised the gate nor handed the desktop over
// yet (a sign-in on the serial console while the box is up): the dialog
// itself knows which session opened it.
void TestAnAnswerRunsOnlyInTheSessionThatOpenedTheDialog()
{
    DialogReset();
    AliceFillsInARenameBox();
    ++g_generation;
    DialogKey(kKeyEnter);
    (void)video::DialogDrainResolved();
    EXPECT_EQ(g_dialog_log.ok, 0u);
    EXPECT_EQ(g_dialog_log.cancel, 1u);
    EXPECT_TRUE(g_dialog_log.text.empty());
    EXPECT_FALSE(g_dialog_log.owner_busy);
}

// UX-2: a desk without a hardware keyboard answers an input box with the
// on-screen keyboard. The box is drawn over everything, the keyboard next:
// where the box does not cover it, a tap is the keyboard's.
void TestTheOnScreenKeyboardTypesIntoAnInputBox()
{
    DialogReset();
    EXPECT_TRUE(video::InputBoxOpen("RENAME", "Enter new name:", "A", &OnRenameResult, nullptr));
    // Ctrl+Alt+O brings the keyboard up while the box is open ...
    EXPECT_TRUE(Key('o', false, true));
    EXPECT_TRUE(g.osk_visible);
    EXPECT_TRUE(std::string(video::g_state.input_buf) == "A");
    // ... and a tap on a key types into the box.
    g.osk_types = true;
    Packet(400, 600, 1);
    Packet(400, 600, 0);
    EXPECT_EQ(g.osk_presses, 1u);
    EXPECT_EQ(g.osk_releases, 1u);
    EXPECT_TRUE(std::string(video::g_state.input_buf) == "Ax");
    EXPECT_TRUE(video::DialogIsActive());
    // The box is still modal for everything else: a press beside both
    // reaches nothing, and one on its Cancel button is the box's.
    g.duet_open = true;
    Packet(900, 100, 1);
    Packet(900, 100, 0);
    EXPECT_TRUE(g.duet_open);
    EXPECT_EQ(g.app_masks.size(), static_cast<size_t>(0));
    const video::DialogLayout lay = video::DialogComputeLayout(1024u, 768u);
    Packet(lay.cancel_btn.x + 4, lay.cancel_btn.y + 4, 1);
    Packet(lay.cancel_btn.x + 4, lay.cancel_btn.y + 4, 0);
    EXPECT_FALSE(video::DialogIsActive());
    EXPECT_EQ(g.osk_presses, 1u);
}

// UX-3: the user who locked the screen and comes back is told that the box
// was closed, once; the opener's own "cancelled" toast would read as if they
// had cancelled it themselves. sv-4: no generation change on this path.
void TestTheSameUserIsToldTheirBoxWasClosed()
{
    DialogReset();
    AliceFillsInARenameBox();
    LoginStart(LoginMode::Gui);
    LoginActiveStore(false); // the same user unlocks: no handover, same session
    (void)video::DialogDrainResolved();
    EXPECT_EQ(g_dialog_log.ok, 0u);
    EXPECT_EQ(g_dialog_log.cancel, 1u);
    EXPECT_FALSE(g_dialog_log.owner_busy);
    EXPECT_TRUE(g.toast == "Rename was closed when the screen locked");
    EXPECT_TRUE(g.toast_ttl > 3u); // longer than a default toast: it appears right after the sign-in screen
    // sv2-5: the history has the notice, not the opener's "rename cancelled".
    EXPECT_TRUE(g.history == (std::vector<std::string>{"Rename was closed when the screen locked"}));

    // An OK that was pressed but had not run when the lock came.
    DialogReset();
    AliceFillsInARenameBox();
    DialogKey(kKeyEnter);
    LoginStart(LoginMode::Gui);
    LoginActiveStore(false);
    (void)video::DialogDrainResolved();
    EXPECT_EQ(g_dialog_log.ok, 0u);
    EXPECT_EQ(g_dialog_log.cancel, 1u);
    EXPECT_TRUE(g_dialog_log.text.empty());

    // A confirm box: no error cue for a "Cancel" nobody pressed.
    DialogReset();
    EXPECT_TRUE(video::MessageBoxOpen("DELETE", "Delete REPORT.TXT?", &OnRenameResult, nullptr, nullptr, nullptr));
    LoginStart(LoginMode::Gui);
    LoginActiveStore(false);
    (void)video::DialogDrainResolved();
    EXPECT_EQ(g_dialog_log.cancel, 1u);
    EXPECT_EQ(g.error_cues, 0u);
    EXPECT_TRUE(g.toast == "Delete was closed when the screen locked");

    // The same person after a keyboard lock (Ctrl+Alt+Del, L): that lock
    // logs the session out, so they come back in a new session, to their
    // own desktop, scrubbed. They are told as well.
    DialogReset();
    BindDesktopToSession(g_generation, "alice");
    AliceFillsInARenameBox();
    LoginStart(LoginMode::Gui);
    ++g_generation;
    HandDesktopTo("alice");
    LoginActiveStore(false);
    (void)video::DialogDrainResolved();
    EXPECT_EQ(g_dialog_log.ok, 0u);
    EXPECT_EQ(g_dialog_log.cancel, 1u);
    EXPECT_TRUE(g.toast == "Rename was closed when the screen locked");
    // Another account at the same gate is not.
    DialogReset();
    BindDesktopToSession(g_generation, "alice");
    AliceFillsInARenameBox();
    LoginStart(LoginMode::Gui);
    ++g_generation;
    HandDesktopTo("bob");
    LoginActiveStore(false);
    (void)video::DialogDrainResolved();
    EXPECT_EQ(g_dialog_log.cancel, 1u);
    EXPECT_TRUE(g.toast.empty());

    // The next user is told nothing about the previous user's box.
    DialogReset();
    AliceFillsInARenameBox();
    LoginStart(LoginMode::Gui);
    BobSignsIn();
    (void)video::DialogDrainResolved();
    EXPECT_EQ(g_dialog_log.cancel, 1u);
    EXPECT_TRUE(g.toast.empty());
    // sv2-5: nor does the next user's notification history list a line about it.
    EXPECT_TRUE(g.history.empty());

    // Control: a Cancel the user pressed keeps the opener's own toast.
    DialogReset();
    AliceFillsInARenameBox();
    DialogKey(0x1B);
    (void)video::DialogDrainResolved();
    EXPECT_EQ(g_dialog_log.cancel, 1u);
    EXPECT_TRUE(g.toast == "rename cancelled");
    EXPECT_TRUE(g.history == (std::vector<std::string>{"rename cancelled"}));
}

// rv2-2, sv2-4, UX2-1: the modal dialog is asked first for every button and
// for the wheel. A right press beside a RENAME box opened the Files row menu
// under it, and the wheel scrolled Files behind the box.
void TestAModalDialogTakesEveryButtonAndTheWheel()
{
    DialogReset();
    g.pe_window = true;
    EXPECT_TRUE(video::InputBoxOpen("RENAME", "Enter new name:", "A", &OnRenameResult, nullptr));
    const video::DialogLayout lay = video::DialogComputeLayout(1024u, 768u);
    // Beside the box: a move reaches no window and no app.
    Packet(40, 40, 0);
    Packet(41, 40, 0);
    EXPECT_EQ(g.pe_moves, 0u);
    EXPECT_EQ(g.app_masks.size(), static_cast<size_t>(0));
    // A right click beside the box, and one on its title bar.
    Packet(41, 40, 2);
    Packet(41, 40, 0);
    Packet(lay.title_bar.x + 8, lay.title_bar.y + 4, 2);
    Packet(lay.title_bar.x + 8, lay.title_bar.y + 4, 0);
    EXPECT_EQ(g.context_menus, 0u);
    EXPECT_FALSE(g.popup_open);
    EXPECT_EQ(g.pe_right_downs, 0u);
    EXPECT_EQ(g.pe_right_ups, 0u);
    // The wheel beside the box.
    Packet(41, 40, 0, -1);
    EXPECT_EQ(g.pe_wheels, 0u);
    EXPECT_EQ(g.duet_wheels, 0u);
    // A right press does not dismiss what is open under the box either.
    g.duet_open = true;
    Packet(41, 40, 2);
    Packet(41, 40, 0);
    EXPECT_TRUE(g.duet_open);
    g.duet_open = false;
    // With the on-screen keyboard up, a right press on a key is nobody's.
    g.osk_visible = true;
    Packet(400, 600, 2);
    Packet(400, 600, 0);
    EXPECT_EQ(g.context_menus, 0u);
    EXPECT_EQ(g.pe_right_downs, 0u);
    EXPECT_EQ(g.osk_presses, 0u);
    EXPECT_TRUE(video::DialogIsActive());
    EXPECT_EQ(g.chrome_presses, 0u);

    // A window that held the button when the box came up (F2 during a drag)
    // is not left holding it: it still gets its release, and nothing after.
    DialogReset();
    g.pe_window = true;
    Packet(100, 300, 1);
    EXPECT_TRUE(video::InputBoxOpen("RENAME", "Enter new name:", "A", &OnRenameResult, nullptr));
    Packet(101, 300, 1, -1); // the wheel is not part of that gesture
    Packet(101, 300, 0);
    EXPECT_EQ(g.pe_downs, 1u);
    EXPECT_EQ(g.pe_ups, 1u);
    EXPECT_EQ(g.pe_wheels, 0u);
    const u32 moves_seen = g.pe_moves;
    Packet(102, 300, 0);
    EXPECT_EQ(g.pe_moves, moves_seen);

    // Control: no dialog. The wheel and the right click are the window's.
    DialogReset();
    g.pe_window = true;
    Packet(41, 40, 0, -1);
    EXPECT_EQ(g.pe_wheels, 1u);
    Packet(41, 40, 2);
    Packet(41, 40, 0);
    EXPECT_EQ(g.pe_right_downs, 1u);
    EXPECT_EQ(g.pe_right_ups, 1u);
}

// UX2-2: the keyboard answers the dialog, so it is painted over the dialog's
// dim layer and under the box. It was painted under the dim layer and looked
// disabled (key labels 13:1 -> 5.7:1).
void TestTheKeyboardIsPaintedOverTheDialogsDimLayer()
{
    using Order = std::vector<std::string>;
    DialogReset();
    g.osk_visible = true;
    EXPECT_TRUE(video::InputBoxOpen("RENAME", "Enter new name:", "A", &OnRenameResult, nullptr));
    video::ComposeTail();
    EXPECT_TRUE(g.paint == (Order{"scrim", "keyboard", "box"}));
    // No keyboard: the dim layer and the box.
    g.osk_visible = false;
    g.paint.clear();
    video::ComposeTail();
    EXPECT_TRUE(g.paint == (Order{"scrim", "box"}));
    // No dialog: the keyboard alone, once.
    DialogReset();
    g.osk_visible = true;
    video::ComposeTail();
    EXPECT_TRUE(g.paint == (Order{"keyboard"}));
}

} // namespace
} // namespace duetos::core

int main()
{
    using namespace duetos::core;
    TestTheOnScreenKeyboardIsAskedBeforeWhatLiesUnderIt();
    TestTheConsoleIsAskedBeforeTheStartMenuUnderIt();
    TestTheConsoleAndTheLaunchersCloseEachOther();
    TestNothingBelowAnOverlaySeesThePointer();
    TestAKeyOverTheControlCenterIsTheKeyboards();
    TestAKeyOverTheSwitcherOrTheSnapGridIsTheKeyboards();
    TestARightPressOnAnOverlayIsNotForWhatLiesUnderIt();
    TestAWindowKeepsItsPressOverAnOverlay();
    TestAPressOnAFlyoutIsNotForThePopupUnderIt();
    TestAPressOnAFlyoutBodyStaysWithTheFlyout();
    TestTheRightButtonKeepsItsOwnerToo();
    TestTheGateEndsAnOpenDialog();
    TestTheGateCancelsAnAnswerThatHasNotRunYet();
    TestTheHandoverEndsAnOpenDialog();
    TestAnAnswerRunsOnlyInTheSessionThatOpenedTheDialog();
    TestTheOnScreenKeyboardTypesIntoAnInputBox();
    TestTheSameUserIsToldTheirBoxWasClosed();
    TestAModalDialogTakesEveryButtonAndTheWheel();
    TestTheKeyboardIsPaintedOverTheDialogsDimLayer();
    return ::duetos_host_test::finish_main("overlay_input_order");
}
