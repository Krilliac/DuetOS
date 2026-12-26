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
//   the mouse reader's state and its whole loop body, from the packet's
//   buttons to the actions it runs after the lock is dropped,
//   the keyboard reader's release branch, the part from the drag-and-drop
//   branch to the app chords, the Win+` hotkey, the on-screen keyboard chord
//   and the messages for the program whose window is active,
//   CloseOverlaysForQuickLauncher, StartMenuToggleLocked and
//   QuakeShellToggleExclusive
// over stand-in surfaces (a rectangle each) that record what reached them,
// declared by the kernel's own headers. The rule itself is the kernel's
// drivers/video/overlay_order.{h,cpp}; a tree without it builds this fixture
// and fails at run time.
//
// The table (TestEverySurfaceTimesEveryInput) is made from the kernel's list,
// drivers/video/overlay_surfaces.h: a surface without a row here does not
// compile. Every surface is tried alone and over every surface below it.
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

#include "apps/about.h"
#include "apps/browser.h"
#include "apps/calculator.h"
#include "apps/calendar.h"
#include "apps/charmap.h"
#include "apps/clock.h"
#include "apps/dbg.h"
#include "apps/devicemgr.h"
#include "apps/files.h"
#include "apps/firewall.h"
#include "apps/help.h"
#include "apps/hexview.h"
#include "apps/imageview.h"
#include "apps/netstatus.h"
#include "apps/notes.h"
#include "apps/notify_center.h"
#include "apps/settings.h"
#include "apps/sysmon.h"
#include "apps/taskman.h"
#include "apps/terminal.h"
#include "core/menu_dispatch.h"
#include "drivers/input/input_source.h"
#include "drivers/input/pointer_line_guard.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/video/aero_start_menu.h"
#include "drivers/video/alt_tab_hud.h"
#include "drivers/video/calendar.h"
#include "drivers/video/console.h"
#include "drivers/video/cursor.h"
#include "drivers/video/desktop_icons.h"
#include "drivers/video/dialog.h"
#include "drivers/video/dnd.h"
#include "drivers/video/duet_start_menu.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/menu.h"
#include "drivers/video/modal_input.h"
#include "drivers/video/netpanel.h"
#include "drivers/video/notify.h"
#include "drivers/video/osk.h"
#include "drivers/video/quake_shell.h"
#include "drivers/video/quick_launcher.h"
#include "drivers/video/scrollbar.h"
#include "drivers/video/snap_zone_core.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/titlebar_buttons.h"
#include "drivers/video/top_strip.h"
#include "drivers/video/tray_flyout.h"
#include "drivers/video/volume_flyout.h"
#include "drivers/video/widget.h"
#include "security/auth.h"
#include "security/guard.h"
#include "security/login.h"
#include "security/secure_attention.h"
#include "shell/shell.h"
#include "subsystems/audio/audio_backend.h"
#include "subsystems/win32/keycode_vk.h"
#include "util/types.h"

#include <cstring>
#include <string>
#include <vector>

#include "drivers/input/press_series.h"
#include "drivers/video/overlay_order.h"
#if __has_include("drivers/video/overlay_surfaces.h")
#define OIO_HAS_SURFACE_LIST 1
#endif
#if __has_include("drivers/video/window_held_keys.h")
#include "drivers/video/window_held_keys.h"
#define OIO_HAS_HELD_KEYS 1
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
constexpr Rect kRenew{900, 370, 80, 20};
constexpr Rect kVolPanel{660, 560, 200, 150};
constexpr Rect kMute{670, 670, 60, 24};
constexpr Rect kSlider{670, 600, 180, 20};
constexpr Rect kTrayPanel{640, 600, 160, 110};
// The dock's cells: tray chevron, network, volume, clock.
constexpr Rect kChevronCell{700, 730, 24, 32};
constexpr Rect kNetCell{730, 730, 32, 32};
constexpr Rect kVolumeCell{770, 730, 32, 32};
constexpr Rect kCloseBox{980, 40, 20, 20}; // of the window under everything
constexpr Rect kClockCell{880, 730, 90, 32};
// The table test: a point inside every surface that is open, and one beside
// all of them, on the window.
constexpr u32 kAllX = 512, kAllY = 600;
constexpr u32 kBesideX = 60, kBesideY = 60;

// The timer: every pointer packet comes a tick after the one before.
duetos::u64 g_ticks = 1000;

struct Fake
{
    u32 double_click_ticks = 0; // 0: no two presses here are one series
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
    bool net_preview = false;
    bool vol_open = false;
    bool tray_open = false;
    duetos::i32 strip_menu = -1; // top_strip.cpp: g_open_menu_idx
    bool strip_on = true;        // whether the shell style has a top strip
    u32 renews = 0;
    bool muted = false;
    bool vol_dragging = false;
    u32 vol_drag_moves = 0;
    u32 vol_wheels = 0;

    // The table test's surfaces, all at one point of the screen.
    bool table = false;
    bool dock_here = false;
    bool strip_here = false;
    bool preview_card = false;
    bool toast_up = false;
    bool dnd = false;
    bool ime = false;
    bool caption = false;
    bool tty = false;
    bool elevation = false;
    bool secure_attention = false;
    bool guard = false;
    u32 strip_presses = 0;
    u32 dock_presses = 0;
    u32 card_presses = 0;
    u32 menu_presses = 0;
    u32 hud_presses = 0;
    u32 net_presses = 0;
    u32 vol_presses = 0;
    u32 toast_presses = 0;
    u32 drops = 0;
    u32 gate_presses = 0;
    duetos::drivers::video::CursorShape shape = duetos::drivers::video::CursorShape::Arrow;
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
    u32 pe_closes = 0;

    // Key messages a program was posted, the key presses that went on to a
    // native app or the kernel shell, and the shell's Ctrl+C.
    struct KeyMsg
    {
        u32 window;
        u32 message;
        duetos::u64 code;
    };
    std::vector<KeyMsg> key_msgs;
    u32 keys_past = 0;
    u32 help_prints = 0; // F1's text on the console
    u32 interrupts = 0;
    bool stdin_owner = false;
    std::string stdin_line;
    bool console_tty = false;
    u32 active = 1;     // WindowActive
    u32 gone = ~u32{0}; // a window that has closed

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

    // Where the tooltip believes the pointer is, and the icon that is lit.
    u32 tooltip_x = 0;
    u32 tooltip_y = 0;
    int icon_hover = -1;

    // The window on top at every point: 1 is the PE one.
    u32 topmost = 1;
    // The native apps, each with a window that fills the screen.
    struct NativeApp
    {
        u32 presses = 0;
        u32 releases = 0;
        u32 hovers = 0;
        bool prev_left = false;
        bool prev_right = false;
    } native[18];
};
Fake g;

// As the apps do it: the press is one of their own if it lies in their client
// rectangle, which a hidden or covered window has too.
constexpr u32 kNativeWindow = 10;
void NativeAppInput(u32 index, u32 x, u32 y, u8 mask)
{
    Fake::NativeApp& app = g.native[index];
    const bool inside = x < 1024u && y < 768u;
    const bool left = (mask & 1u) != 0;
    const bool right = (mask & 2u) != 0;
    app.hovers += inside ? 1u : 0u;
    app.presses += (inside && ((left && !app.prev_left) || (right && !app.prev_right))) ? 1u : 0u;
    app.releases += (inside && ((!left && app.prev_left) || (!right && app.prev_right))) ? 1u : 0u;
    app.prev_left = left;
    app.prev_right = right;
}

// A surface that is open: its rectangle, or in the table test the point all
// of them share.
bool Covers(bool open, const Rect& rect, u32 x, u32 y)
{
    return open && (rect.Contains(x, y) || (g.table && x == kAllX && y == kAllY));
}
u32 g_last_x = 0;
u32 g_last_y = 0;
void (*g_osk_sink)(u16 code) = nullptr;

// The session slot, and what the handover ran besides the dialog.
duetos::u64 g_generation = 1;
duetos::u64 g_muted_task = 0;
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

namespace duetos::arch
{
u64 TimerTicks()
{
    return g_ticks;
}
} // namespace duetos::arch

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 7;
}
} // namespace duetos::sched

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
namespace hexview
{
void HexViewResetForLogout()
{
    ++g_other_hooks_run;
}
} // namespace hexview
namespace imageview
{
void ImageViewResetForLogout()
{
    ++g_other_hooks_run;
}
} // namespace imageview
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
void MouseInputAccumulate(i32, i32, i32, u8) {}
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
    return Covers(g.aero_open, kAeroPanel, x, y);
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
    return Covers(true, kAeroPanel, x, y);
}
AeroStartAction AeroStartMenuTakePendingAction()
{
    AeroStartAction act{};
    act.kind = g.aero_pending ? static_cast<AeroStartActionKind>(1) : AeroStartActionKind::None;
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
    return Covers(g.duet_open, kDuetPanel, x, y);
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
    QuickLaunchAction act{};
    act.cmd = g.duet_pending ? static_cast<QuickLaunchCommand>(1) : QuickLaunchCommand::None;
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
        return Covers(true, kQuakePanel, x, y);
    }
    ++g.quake_presses;
    if (kQuakeClose.Contains(x, y) || !Covers(true, kQuakePanel, x, y))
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
    return Covers(g.osk_visible, kOskPanel, x, y);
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
bool OskToggleWithNotice(bool)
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
void MenuCloseAfterPick()
{
    MenuClose();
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
    ++g.menu_presses;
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
    return Covers(g.alttab_open, kHudPanel, x, y);
}
duetos::i32 AltTabHudHitTest(u32 x, u32 y)
{
    ++g.hud_presses;
    return (g.alttab_open && kHudCard.Contains(x, y)) ? 0 : -1;
}
bool AltTabHudSelectIndex(u32)
{
    return true;
}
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
    return Covers(g.dock_here || !g.table, kTaskbar, x, y);
}
bool CalendarContains(u32 x, u32 y)
{
    return Covers(g.cal_open, kCalPanel, x, y);
}
bool CalendarOnPress(u32, u32)
{
    ++g.cal_presses;
    return true;
}
bool NetPanelContains(u32 x, u32 y)
{
    return Covers(g.net_open || g.net_preview, kNetPanel, x, y);
}
bool VolumeFlyoutContains(u32 x, u32 y)
{
    return Covers(g.vol_open, kVolPanel, x, y);
}
bool VolumeFlyoutIsDragging()
{
    return g.vol_dragging;
}
bool TrayFlyoutContains(u32 x, u32 y)
{
    return Covers(g.cc_open, kCcPanel, x, y) || Covers(g.tray_open, kTrayPanel, x, y);
}
void NotifyShowFor(const char* text, u32 ttl_ticks)
{
    if (g_muted_task != 0)
    {
        return;
    }
    g.toast = (text != nullptr) ? text : "";
    g.toast_ttl = g.toast.empty() ? 0u : ttl_ticks;
    if (!g.toast.empty())
    {
        g.history.push_back(g.toast);
    }
}
// notify.cpp: while the dialog's drain has muted this task, its toasts go nowhere.
void NotifyMuteTask(duetos::u64 task_id)
{
    g_muted_task = task_id;
}
// A tree without the mute counts rows and takes them back.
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
    return g.net_open ? NetPanelMode::Full : (g.net_preview ? NetPanelMode::Preview : NetPanelMode::Closed);
}
void NetPanelClose()
{
    g.net_open = false;
    g.net_preview = false;
}
bool VolumeFlyoutIsOpen()
{
    return g.vol_open;
}
void VolumeFlyoutClose()
{
    g.vol_open = false;
}
bool TrayFlyoutIsOpen()
{
    return g.tray_open;
}
void TrayFlyoutClose()
{
    g.tray_open = false;
}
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
    return Covers(g.cc_open, kCcPanel, x, y);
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
    if (!Covers(true, kCcPanel, x, y))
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
    ControlCenterAction act{};
    act.kind = g.cc_pending ? static_cast<ControlCenterActionKind>(1) : ControlCenterActionKind::None;
    g.cc_actions += g.cc_pending ? 1u : 0u;
    g.cc_pending = false;
    return act;
}
// widget.cpp: SetDisplayMode.
void ConsoleSetTextMode(bool on)
{
    g.console_tty = on;
}
namespace
{
DisplayMode g_display_mode = DisplayMode::Desktop;
}
#include "oio_set_display_mode.inc"

// top_strip.cpp, over a shell style that has a strip or not.
bool FramebufferAvailable()
{
    return true;
}
bool ShellTopStripEffective() noexcept
{
    return g.strip_on;
}
void ShellStyleToggleTilingMode() noexcept {}
u32 TopStripGlobalMenuItemCount(u32)
{
    return 4;
}
namespace
{
#define g_open_menu_idx g.strip_menu
TopStripAction g_pending_action{};
u32 g_active_workspace = 0;
bool g_tiling_bsp_override = false;
bool g_has_tiling_override = false;
#include "oio_strip_layout.inc"
} // namespace
#include "oio_strip_is_open.inc"
#include "oio_strip_close.inc"
namespace
{
#define TopStripHandleClick StripHandleClick
#include "oio_strip_click.inc"
#undef TopStripHandleClick
#undef g_open_menu_idx
} // namespace
void DesktopSnapGridHide()
{
    g.snap_open = false;
}
ThemeId ThemeCurrentId()
{
    return g.aero_theme ? ThemeId::DuetAero : ThemeId::Duet;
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
void ConsoleResetForLogout()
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
void AuthEndAutologinDesktop() {}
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
void LoginRepaint() {}
#define KLOG_INFO(subsys, msg) ((void)0)
} // namespace duetos::core

// ---- what the readers call that no test here looks at --------------------
// clang-format off
namespace duetos::apps::about
{
void AboutMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(17, x, y, mask); }
duetos::drivers::video::WindowHandle AboutWindow() { return kNativeWindow + 17; }
} // namespace duetos::apps::about
namespace duetos::apps::browser
{
void BrowserMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(5, x, y, mask); }
bool BrowserOnDoubleClick(duetos::u32, duetos::u32) { return {}; }
} // namespace duetos::apps::browser
namespace duetos::apps::calculator
{
void CalculatorMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(0, x, y, mask); }
duetos::drivers::video::WindowHandle CalculatorWindow() { return kNativeWindow + 0; }
bool CalculatorOnWidgetEvent(u32) { return {}; }
} // namespace duetos::apps::calculator
namespace duetos::apps::calendar
{
void CalendarMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(6, x, y, mask); }
bool CalendarOnClick(duetos::u32, duetos::u32) { return {}; }
} // namespace duetos::apps::calendar
namespace duetos::apps::charmap
{
void CharMapMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(11, x, y, mask); }
duetos::drivers::video::WindowHandle CharMapWindow() { return kNativeWindow + 11; }
} // namespace duetos::apps::charmap
namespace duetos::apps::clock
{
void ClockMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(8, x, y, mask); }
duetos::drivers::video::WindowHandle ClockWindow() { return kNativeWindow + 8; }
} // namespace duetos::apps::clock
namespace duetos::apps::dbg
{
bool DbgMouseInput(u32, u32, bool) { return {}; }
} // namespace duetos::apps::dbg
namespace duetos::apps::devicemgr
{
void DeviceMgrMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(12, x, y, mask); }
duetos::drivers::video::WindowHandle DeviceMgrWindow() { return kNativeWindow + 12; }
} // namespace duetos::apps::devicemgr
namespace duetos::apps::files
{
void FilesMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(2, x, y, mask); }
bool FilesOnDoubleClick(duetos::u32, duetos::u32) { return {}; }
bool FilesOnRightClick(duetos::u32, duetos::u32) { return {}; }
} // namespace duetos::apps::files
namespace duetos::apps::firewall
{
void FirewallMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(13, x, y, mask); }
duetos::drivers::video::WindowHandle FirewallWindow() { return kNativeWindow + 13; }
} // namespace duetos::apps::firewall
namespace duetos::apps::help
{
void HelpMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(14, x, y, mask); }
duetos::drivers::video::WindowHandle HelpWindow() { return kNativeWindow + 14; }
} // namespace duetos::apps::help
namespace duetos::apps::hexview
{
void HexViewMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(9, x, y, mask); }
duetos::drivers::video::WindowHandle HexViewWindow() { return kNativeWindow + 9; }
} // namespace duetos::apps::hexview
namespace duetos::apps::imageview
{
void ImageViewMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(7, x, y, mask); }
duetos::drivers::video::WindowHandle ImageViewWindow() { return kNativeWindow + 7; }
} // namespace duetos::apps::imageview
namespace duetos::apps::netstatus
{
void NetStatusMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(15, x, y, mask); }
duetos::drivers::video::WindowHandle NetStatusWindow() { return kNativeWindow + 15; }
} // namespace duetos::apps::netstatus
namespace duetos::apps::notes
{
void NotesMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(1, x, y, mask); }
bool NotesOnDoubleClick(duetos::u32, duetos::u32) { return {}; }
} // namespace duetos::apps::notes
namespace duetos::apps::notify_center
{
void NotifyCenterMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(10, x, y, mask); }
duetos::drivers::video::WindowHandle NotifyCenterWindow() { return kNativeWindow + 10; }
} // namespace duetos::apps::notify_center
namespace duetos::apps::settings
{
void SettingsMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(4, x, y, mask); }
duetos::drivers::video::WindowHandle SettingsWindow() { return kNativeWindow + 4; }
bool SettingsDisplayTrialFrameDue() { return {}; }
bool SettingsOnWidgetEvent(u32) { return {}; }
} // namespace duetos::apps::settings
namespace duetos::apps::sysmon
{
void SysmonMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(16, x, y, mask); }
duetos::drivers::video::WindowHandle SysmonWindow() { return kNativeWindow + 16; }
} // namespace duetos::apps::sysmon
namespace duetos::apps::taskman
{
void TaskmanMouseInput(u32 x, u32 y, u8 mask) { NativeAppInput(3, x, y, mask); }
duetos::drivers::video::WindowHandle TaskmanWindow() { return kNativeWindow + 3; }
} // namespace duetos::apps::taskman
namespace duetos::core
{
void ProcessNoteUserInput() {}
void LoginFocusPassword() {}
void LoginFocusUsername() {}
bool LoginHitTestUsernameField(u32, u32) { return {}; }
} // namespace duetos::core
namespace duetos::drivers::video
{
void AltTabHudMarkMinimized(u32, bool) {}
bool AltTabHudTrackHover(u32, u32) { return {}; }
u32 CalendarPanelHeight() { return {}; }
u32 CalendarPanelWidth() { return {}; }
void CursorMove(i32, i32) {}
void DesktopIconActivate(int) {}
bool DesktopIconSetHover(int icon) { g.icon_hover = icon; return {}; }
void DndUpdateCursor(u32, u32) {}
bool MenuTrackHoverAt(u32, u32) { return {}; }
bool ModalInputIsActive() { return {}; }
void ModalInputOnMotion(u32, u32) {}
void ModalInputOnPress(u32, u32) {}
bool NetPanelDoRenew() { ++g.renews; return true; }
u32 NetPanelHeight() { return {}; }
u32 ScrollbarDragTo(u32, u32, u32, u32, ScrollbarState) { return {}; }
u32 ScrollbarThumbH(u32, ScrollbarState) { return {}; }
u32 ScrollbarThumbY(u32, ScrollbarState) { return {}; }
void TaskbarBeginDrag() {}
void TaskbarChevronSetHover(bool) {}
void TaskbarControlCenterBounds(u32*, u32*, u32*, u32*) {}
void TaskbarEndDrag(u32) {}
TaskbarDock TaskbarGetDock() { return {}; }
bool TaskbarIsDragging() { return {}; }
void TaskbarSearchBounds(u32*, u32*, u32*, u32*) {}
void TaskbarShowDesktopBounds(u32*, u32*, u32*, u32*) {}
bool TopStripHandleHover(u32, u32) { return {}; }
TopStripAction TopStripTakePendingAction() { return {}; }
void TrayFlyoutSetHover(bool) {}
void VolumeFlyoutBeginDrag(u32) { g.vol_dragging = true; }
void VolumeFlyoutEndDrag() { g.vol_dragging = false; }
u32 VolumeFlyoutHeight() { return {}; }
bool VolumeFlyoutOnWheel(i32) { ++g.vol_wheels; return true; }
bool VolumeFlyoutSliderContains(u32 x, u32 y) { return g.vol_open && kSlider.Contains(x, y); }
void VolumeFlyoutUpdateDrag(u32) { ++g.vol_drag_moves; }
u32 VolumeFlyoutWidth() { return {}; }
void DesktopSnapGridShowForWindow(WindowHandle, u32, u32, u32, u32) {}
void DesktopSnapGridUpdateHover(u32, u32) {}
bool DesktopWindowPointInTabAddBox(WindowHandle, u32, u32) { return {}; }
bool DesktopWindowTabGroupAttachNext(WindowHandle) { return {}; }
bool DesktopWindowTabMergeDragged(WindowHandle, u32, u32) { return {}; }
bool DesktopWindowTabStripClick(WindowHandle, u32, u32) { return {}; }
void SnapPreviewArm(SnapZone) {}
SnapZone SnapPreviewArmed() { return {}; }
SnapZone SnapPreviewHitTest(u32, u32) { return {}; }
void SnapZoneGetRect(SnapZone, u32*, u32*, u32*, u32*) {}
bool WidgetCursorOverButton(u32, u32) { return {}; }
bool WindowAnimateActive(WindowHandle) { return {}; }
bool WindowAnimateStepAll() { return {}; }
void WindowDispatchScroll(WindowHandle, u32) {}
bool DesktopRelayoutTakeHappened() { return {}; }
u32 WindowDoubleClickTicks() { return g.double_click_ticks; }
u32 WindowEffectiveTitleHeight(WindowHandle) { return {}; }
bool WindowGetBounds(WindowHandle, u32*, u32*, u32*, u32*) { return {}; }
bool WindowGetScrollbar(WindowHandle, WindowScrollbarSurface*) { return {}; }
bool WindowIsMaximized(WindowHandle) { return {}; }
bool WindowIsVisible(WindowHandle) { return {}; }
void WindowMaximize(WindowHandle) {}
void WindowMinimize(WindowHandle) {}
u8 WindowModifierState() { return {}; }
bool WindowMouseButtonSwap() { return {}; }
u8 WindowMouseSensitivity() { return {}; }
void WindowMoveTo(WindowHandle, u32, u32) {}
bool WindowPointInMaxBox(WindowHandle, u32, u32) { return {}; }
bool WindowPointInMinBox(WindowHandle, u32, u32) { return {}; }
WindowResizeEdge WindowPointInResizeEdge(WindowHandle, u32, u32) { return {}; }
bool WindowPointInTitle(WindowHandle, u32, u32) { return {}; }
void WindowResizeFromEdge(WindowHandle, WindowResizeEdge, u32, u32, u32, u32, i32, i32) {}
void WindowRestore(WindowHandle) {}
void WindowSetVisible(WindowHandle, bool) {}
bool WindowShowDesktopToggle() { return {}; }
void WindowSnapBottomLeft(WindowHandle) {}
void WindowSnapBottomRight(WindowHandle) {}
void WindowSnapLeft(WindowHandle) {}
void WindowSnapRight(WindowHandle) {}
void WindowSnapTopLeft(WindowHandle) {}
void WindowSnapTopRight(WindowHandle) {}
} // namespace duetos::drivers::video
namespace duetos::subsystems::audio
{
duetos::u8 AudioGetMasterVolume() { return {}; }
bool AudioIsMuted() { return g.muted; }
void AudioSetMasterVolume(duetos::u8) {}
void AudioSetMuted(bool muted) { g.muted = muted; }
} // namespace duetos::subsystems::audio
namespace duetos::apps::notes
{
duetos::drivers::video::WindowHandle NotesWindow() { return kNativeWindow + 1; }
}
namespace duetos::apps::browser
{
duetos::drivers::video::WindowHandle BrowserWindow() { return kNativeWindow + 5; }
}
namespace duetos::apps::files
{
duetos::drivers::video::WindowHandle FilesWindow() { return kNativeWindow + 2; }
}
namespace duetos::apps::calendar
{
duetos::drivers::video::WindowHandle CalendarWindow() { return kNativeWindow + 6; }
}
namespace duetos::apps::dbg
{
duetos::drivers::video::WindowHandle DbgWindow() { return 0xFFFFFFFFu; }
}
namespace duetos::apps::terminal
{
duetos::drivers::video::WindowHandle TerminalWindow() { return 0xFFFFFFFFu; }
}
// clang-format on

// ---- what the tests look at ------------------------------------------------
namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::time
{
u64 MonotonicNs()
{
    return 1000;
}
} // namespace duetos::time

namespace duetos::i18n
{
bool UiImeOverlayContains(u32 x, u32 y)
{
    return Covers(g.ime, Rect{}, x, y);
}
bool UiNarrationCaptionContains(u32 x, u32 y)
{
    return Covers(g.caption, Rect{}, x, y);
}
} // namespace duetos::i18n

namespace duetos::security
{
bool BrokerPromptActive()
{
    return g.elevation;
}
bool SecureAttentionScreenActive()
{
    return g.secure_attention;
}
bool GuardPromptActive()
{
    return g.guard;
}
} // namespace duetos::security

namespace duetos::core
{
void DispatchMenuAction(u32, u32, u32) {}
// The user's shell, when it has the console: usershell takes Ctrl+C as ETX.
bool ProcessFeedStdinFocusChar(char c)
{
    if (g.stdin_owner)
    {
        g.stdin_line += c;
    }
    return g.stdin_owner;
}
void ShellInterrupt() {}
void PrintShortcutHelp()
{
    ++g.help_prints;
}
void ShellInterruptLine()
{
    ++g.interrupts;
}
bool LoginIsActive()
{
    return g_login.active;
}
LoginMode LoginCurrentMode()
{
    return g_login.mode;
}
bool LoginHitTestSignInButton(u32, u32)
{
    ++g.gate_presses;
    return false;
}
bool LoginHitTestPasswordField(u32, u32)
{
    return true;
}
bool LoginFeedKey(u16)
{
    return g_login.active;
}
} // namespace duetos::core

namespace duetos::drivers::video
{
DisplayMode GetDisplayMode()
{
    return g.tty ? DisplayMode::Tty : DisplayMode::Desktop;
}
CursorShape CursorGetShape()
{
    return g.shape;
}
void CursorSetShape(CursorShape shape)
{
    g.shape = shape;
}
void CursorPosition(u32* x, u32* y)
{
    *x = g_last_x;
    *y = g_last_y;
}
FramebufferInfo FramebufferGet()
{
    FramebufferInfo info{};
    info.width = 1024;
    info.height = 768;
    return info;
}
const Theme& ThemeCurrent()
{
    static const Theme theme{};
    return theme;
}
const ShellStyleConfig& ShellStyleCurrent() noexcept
{
    static const ShellStyleConfig style{};
    return style;
}
bool WindowIsSnapped(u32)
{
    return false;
}

// One window under everything: the PE one, or a native app's.
WindowHandle WindowTopmostAt(u32, u32)
{
    return g.topmost;
}
WindowHandle WindowActive()
{
    return g.active;
}
WindowHandle WindowGetCapture()
{
    return kWindowInvalid;
}
u32 WindowPublicHandle(WindowHandle h)
{
    return h + 100u;
}
WindowHandle WindowResolvePublicHandle(u64 hwnd)
{
    return (hwnd < 100u || hwnd - 100u == g.gone) ? kWindowInvalid : static_cast<WindowHandle>(hwnd - 100u);
}
u64 WindowOwnerPid(WindowHandle)
{
    return g.pe_window ? 7u : 0u;
}
bool WindowPostMessage(WindowHandle window, u32 message, u64 wparam, u64)
{
    if (message >= 0x0100u && message <= 0x0106u)
    {
        g.key_msgs.push_back({window, message, wparam});
    }
    g.pe_moves += (message == 0x0200u) ? 1u : 0u;
    g.pe_downs += (message == 0x0201u || message == 0x0203u) ? 1u : 0u;
    g.pe_ups += (message == 0x0202u) ? 1u : 0u;
    g.pe_right_downs += (message == 0x0204u) ? 1u : 0u;
    g.pe_right_ups += (message == 0x0205u) ? 1u : 0u;
    g.pe_closes += (message == 0x0010u) ? 1u : 0u;
    return true;
}
void WindowDispatchWheel(WindowHandle, i32, i32, i32, u32, u32, u64, u8)
{
    ++g.pe_wheels;
}
// SetCursor: the window under everything asks for the text cursor.
bool WindowGetRequestedCursorShape(WindowHandle, u8* shape_out)
{
    *shape_out = static_cast<u8>(CursorShape::IBeam);
    return true;
}
bool WindowPointInCloseBox(WindowHandle, u32 x, u32 y)
{
    return kCloseBox.Contains(x, y);
}
void WindowRaise(WindowHandle)
{
    ++g.chrome_presses;
}
WindowHandle ThemeRoleWindow(ThemeRole)
{
    return kNativeWindow;
}
u32 ScrollbarHitTest(u32, u32, u32, u32, u32, u32, ScrollbarState)
{
    return kScrollbarNoHit;
}
// The widget table stands for every native app: an app derives its press
// from its own previous-button bit.
u32 WidgetRouteMouse(u32, u32, u8 mask)
{
    g.app_masks.push_back(mask);
    g.app_mask = mask;
    const bool app_left = (mask & 1u) != 0;
    g.app_presses += (app_left && !g.app_prev_left) ? 1u : 0u;
    g.app_releases += (!app_left && g.app_prev_left) ? 1u : 0u;
    g.app_prev_left = app_left;
    return kWidgetInvalid;
}
#ifdef OIO_HAS_SURFACE_LIST
bool WidgetTooltipTrack(u32 x, u32 y, u64)
{
    g.tooltip_x = x;
    g.tooltip_y = y;
    return false;
}
#else
void WidgetTooltipTrack(u32, u32, u64) {}
#endif
int DesktopIconHitTest(u32, u32)
{
    return -1;
}
WindowHandle DesktopSnapGridWindow()
{
    return kWindowInvalid;
}
bool DesktopSnapGridContains(u32 x, u32 y)
{
    return Covers(g.snap_open, Rect{}, x, y);
}

// ---- the dock and the top strip ---
void Bounds(const Rect& rect, u32* x, u32* y, u32* w, u32* h)
{
    *x = rect.x;
    *y = rect.y;
    *w = rect.w;
    *h = rect.h;
}
void TaskbarClockBounds(u32* x, u32* y, u32* w, u32* h)
{
    Bounds(kClockCell, x, y, w, h);
}
void TaskbarNetCellBounds(u32* x, u32* y, u32* w, u32* h)
{
    Bounds(kNetCell, x, y, w, h);
}
void TaskbarVolumeBounds(u32* x, u32* y, u32* w, u32* h)
{
    Bounds(kVolumeCell, x, y, w, h);
}
void TaskbarChevronBounds(u32* x, u32* y, u32* w, u32* h)
{
    Bounds(kChevronCell, x, y, w, h);
}
bool TaskbarIsLocked()
{
    return true;
}
u32 TaskbarTabAt(u32, u32)
{
    ++g.dock_presses;
    return kWindowInvalid;
}
bool TaskbarHoverPreviewContains(u32 x, u32 y)
{
    return Covers(g.preview_card, Rect{}, x, y);
}
bool TaskbarHoverPreviewCloseHit(u32 x, u32 y, u32*)
{
    g.card_presses += TaskbarHoverPreviewContains(x, y) ? 1u : 0u;
    return false; // the card's body
}
bool TopStripContains(u32 x, u32 y)
{
    return Covers(g.strip_here, Rect{}, x, y);
}
bool TopStripHandleClick(u32 x, u32 y)
{
    ++g.strip_presses;
    return StripHandleClick(x, y);
}

// ---- the flyouts' openers ---
void CalendarOpen(u32, u32)
{
    g.cal_open = true;
}
void NetPanelOpen(u32, u32, NetPanelMode mode)
{
    g.net_open = mode == NetPanelMode::Full;
    g.net_preview = mode == NetPanelMode::Preview;
}
bool NetPanelRenewButtonContains(u32 x, u32 y)
{
    g.net_presses += NetPanelContains(x, y) ? 1u : 0u;
    return g.net_open && kRenew.Contains(x, y);
}
void VolumeFlyoutOpen(u32, u32)
{
    g.vol_open = true;
}
bool VolumeFlyoutMuteContains(u32 x, u32 y)
{
    ++g.vol_presses;
    return g.vol_open && kMute.Contains(x, y);
}
void TrayFlyoutOpen(u32, u32)
{
    g.tray_open = true;
}
void ControlCenterOpen(u32, u32, bool)
{
    g.cc_open = true;
}
void QuickLauncherOpen()
{
    g.launcher_open = true;
}

// ---- the toast, drag-and-drop, menus ---
bool NotifyContains(u32 x, u32 y)
{
    return Covers(g.toast_up, Rect{}, x, y);
}
void NotifyDismiss()
{
    ++g.toast_presses;
    g.toast_up = false;
}
bool DndIsActive()
{
    return g.dnd;
}
bool DndResolveAt(u32, u32)
{
    ++g.drops;
    g.dnd = false;
    return true;
}
void DndCancel()
{
    g.dnd = false;
}
void ModalInputOnCancel() {}
void MenuOpen(const MenuItem*, u32, u32, u32, u32)
{
    ++g.context_menus;
    g.popup_open = true;
}
void MenuOpenWindow(const MenuItem*, u32, u32, u32, u32, u32)
{
    ++g.context_menus;
    g.popup_open = true;
}
u32 MenuFeedKey(u16)
{
    return 0;
}
void AltTabHudStep(i32) {}
bool QuickLauncherFeedKey(u16, u8)
{
    return true;
}
bool QuickLauncherFeedChar(char)
{
    return true;
}
} // namespace duetos::drivers::video

namespace duetos::core
{
namespace
{
namespace video = duetos::drivers::video;

using namespace duetos::drivers::input;
using duetos::arch::SerialWrite;
using duetos::arch::SerialWriteHex;
#include "oio_menu_ids.inc"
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
#include "oio_close_flyouts.inc"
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

// ---- the readers -----------------------------------------------------------
struct PendingMousePacket
{
};
void FlushTrailingMotionForCompose(const PendingMousePacket&, const duetos::drivers::input::MousePacket&, u32*, u32*) {}
void SyncControlCenterTelemetryOutsideLock(bool*, bool*, bool*) {}
void ApplyControlCenterStatusLocked(bool, bool, bool) {}
void ExecuteControlCenterAction(const video::ControlCenterAction&) {}
void ExecuteTopStripAction(const video::TopStripAction&) {}
bool DrainResolvedDropOnItsLine()
{
    return false;
}
// The reader's own state, from the title-bar drag to the declaration of its
// pending packet.
// clang-format off
#include "oio_reader_state.inc"
    {};
// clang-format on
duetos::drivers::input::PointerLineArbiter line_arbiter{};
duetos::drivers::input::PressSeries press_series{};
duetos::drivers::input::DeferredPointerPacket<duetos::drivers::input::MousePacket> line_deferred{};

// The span with the packet's buttons starts at the end of the block before it
// (a tree without the list has them inside the body).
#ifdef OIO_HAS_SURFACE_LIST
#define OIO_SPAN_START                                                                                                 \
    if (false)                                                                                                         \
    {
#else
#define OIO_SPAN_START
#endif

// One pointer packet through the mouse reader's loop body. Bit 0 of
// `buttons` is the left button, bit 1 the right one.
void Packet(u32 cx_in, u32 cy_in, u8 buttons, int wheel = 0)
{
    using namespace duetos::arch;
    duetos::drivers::input::MousePacket p{};
    p.dx = static_cast<i32>(cx_in) - static_cast<i32>(g_last_x);
    p.dy = static_cast<i32>(cy_in) - static_cast<i32>(g_last_y);
    p.dz = wheel;
    p.buttons = buttons;
    p.source = duetos::drivers::input::InputSource::Local;
    g_last_x = cx_in;
    g_last_y = cy_in;
    const bool cancel_packet = false;
    ++g_ticks;
    // clang-format off
    for (int once = 0; once < 1; ++once)
    {
        OIO_SPAN_START
#include "oio_reader_buttons.inc"
#include "oio_reader_body.inc"
    }
    // clang-format on
}

enum : u8
{
    kPlain = 0,
    kMeta = 1,
    kCtrl = 2,
    kAlt = 4,
};

// One key through the keyboard reader, from the drag-and-drop branch to the
// app chords, and the two hotkeys. True when it got no further: false is a
// key for the active window.
bool KeyWith(u16 code, u8 mods)
{
    const struct
    {
        u16 code;
        u8 modifiers;
        bool is_release;
    } ev{code, 0, false};
    const bool meta = (mods & kMeta) != 0;
    const bool ctrl = (mods & kCtrl) != 0;
    const bool alt = (mods & kAlt) != 0;
    const bool shift = false;
    bool taken = true;
    (void)DrainResolvedDialogOnItsLine();
    // clang-format off
    for (int once = 0; once < 1; ++once)
    {
#include "oio_key_owner.inc"
#include "oio_key_chain.inc"
#include "oio_quake_hotkey.inc"
#include "oio_osk_chord.inc"
        taken = false;
    }
    // clang-format on
    return taken;
}
bool Key(u16 code, bool meta = false, bool ctrl_alt = false)
{
    return KeyWith(code, static_cast<u8>((meta ? kMeta : 0) | (ctrl_alt ? (kCtrl | kAlt) : 0)));
}

// The keyboard reader's own state.
u16 last_release_code = 0;
duetos::u64 last_release_ns = 0;
#ifdef OIO_HAS_HELD_KEYS
video::WindowHeldKeys window_keys{};
#endif
#include "oio_key_up.inc"
#include "oio_keys_let_go.inc"

// One edge of a key through the keyboard reader: from its first look at a
// release to the message for the program whose window is active.
void KeyEdge(u16 code, u8 mods, bool release)
{
    KeyEvent ev{};
    ev.code = code;
    ev.is_release = release;
    const bool meta = (mods & kMeta) != 0;
    const bool ctrl = (mods & kCtrl) != 0;
    const bool alt = (mods & kAlt) != 0;
    const bool shift = false;
    ev.modifiers = static_cast<u8>((meta ? kKeyModMeta : 0) | (ctrl ? kKeyModCtrl : 0) | (alt ? kKeyModAlt : 0));
    const u16 vk = duetos::subsystems::win32::KeyCodeToVk(code);
    const bool auth_screen_active = LoginIsActive() || duetos::security::SecureAttentionScreenActive();
    // clang-format off
    for (int once = 0; once < 1; ++once)
    {
#include "oio_key_release.inc"
        if (LoginIsActive())
        {
            break; // the gate's own field gets it
        }
#include "oio_key_owner.inc"
#include "oio_key_chain.inc"
#include "oio_f1.inc"
#include "oio_quake_hotkey.inc"
#include "oio_osk_chord.inc"
#include "oio_key_to_window.inc"
        ++g.keys_past;
    }
    // clang-format on
}
void Tap(u16 code, u8 mods = kPlain)
{
    KeyEdge(code, mods, false);
    KeyEdge(code, mods, true);
}
u32 KeyMsgs(u32 message)
{
    u32 n = 0;
    for (const auto& m : g.key_msgs)
    {
        n += (m.message == message) ? 1u : 0u;
    }
    return n;
}
constexpr u32 kDown = 0x0100u, kUp = 0x0101u, kChar = 0x0102u;

void OskTypes(u16 code)
{
    (void)Key(code);
}

void Reset()
{
    g = {};
    g_login.active = false;
    g_last_x = 0;
    g_last_y = 0;
    g_osk_sink = &OskTypes;
#ifdef OIO_HAS_HELD_KEYS
    window_keys = {};
#endif
    line_arbiter = {};
    press_series = {};
    drag.active = false;
    resize.active = false;
    sb_drag.active = false;
#ifdef OIO_HAS_SURFACE_LIST
    pointer = {};
#else
    prev_left = false;
    prev_right = false;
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
    // It is a hover popover, and the pointer left it.
    EXPECT_FALSE(g.snap_open);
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
    // Ctrl+Alt+K goes on to the lock, which an open box must not prevent; the
    // chord beside it does not.
    EXPECT_FALSE(Key('k', false, true));
    EXPECT_TRUE(Key('l', false, true));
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

// ---- every surface, every input ---------------------------------------------
enum class Kind : u8
{
    Panel,  // covers its rectangle
    Flyout, // the same, and a press beside it closes it
    Menu,   // covers the screen while it is open; a press beside it closes it
    Modal,  // covers the screen; a press does not close it, or ends it
    Screen, // painted instead of the desktop
};
struct Row
{
    const char* name;
    Kind kind;
    bool* open;      // null: the modal dialog and the drop-down, see SetOpen
    const u32* took; // presses it was given; null: it has nothing to press
    bool keys;       // the window below gets no key while it is up
};

Row Row_Desktop()
{
    return {"Desktop", Kind::Panel, nullptr, nullptr, false};
}
Row Row_SnapGrid()
{
    return {"SnapGrid", Kind::Flyout, &g.snap_open, &g.snap_clicks, false};
}
Row Row_TopStrip()
{
    return {"TopStrip", Kind::Panel, &g.strip_here, &g.strip_presses, false};
}
Row Row_Taskbar()
{
    return {"Taskbar", Kind::Panel, &g.dock_here, &g.dock_presses, false};
}
Row Row_TaskbarPreview()
{
    return {"TaskbarPreview", Kind::Panel, &g.preview_card, &g.card_presses, false};
}
Row Row_TopStripMenu()
{
    return {"TopStripMenu", Kind::Menu, nullptr, &g.strip_presses, true};
}
Row Row_AeroStart()
{
    return {"AeroStart", Kind::Menu, &g.aero_open, &g.aero_presses, true};
}
Row Row_DuetStart()
{
    return {"DuetStart", Kind::Menu, &g.duet_open, &g.duet_presses, true};
}
Row Row_PopupMenu()
{
    return {"PopupMenu", Kind::Menu, &g.popup_open, &g.menu_presses, true};
}
Row Row_AltTabHud()
{
    return {"AltTabHud", Kind::Menu, &g.alttab_open, &g.hud_presses, true};
}
Row Row_QuickLauncher()
{
    return {"QuickLauncher", Kind::Menu, &g.launcher_open, &g.launcher_presses, true};
}
Row Row_Calendar()
{
    return {"Calendar", Kind::Flyout, &g.cal_open, &g.cal_presses, true};
}
Row Row_NetPanel()
{
    return {"NetPanel", Kind::Flyout, &g.net_open, &g.net_presses, true};
}
Row Row_VolumeFlyout()
{
    return {"VolumeFlyout", Kind::Flyout, &g.vol_open, &g.vol_presses, true};
}
Row Row_TrayFlyout()
{
    return {"TrayFlyout", Kind::Flyout, &g.cc_open, &g.cc_presses, true};
}
Row Row_QuakeShell()
{
    return {"QuakeShell", Kind::Flyout, &g.quake_open, &g.quake_presses, true};
}
Row Row_Toast()
{
    return {"Toast", Kind::Panel, &g.toast_up, &g.toast_presses, false};
}
Row Row_Osk()
{
    return {"Osk", Kind::Panel, &g.osk_visible, &g.osk_presses, false};
}
Row Row_DragSession()
{
    return {"DragSession", Kind::Modal, &g.dnd, &g.drops, true};
}
Row Row_Dialog()
{
    return {"Dialog", Kind::Modal, nullptr, nullptr, true};
}
Row Row_ImeOverlay()
{
    return {"ImeOverlay", Kind::Panel, &g.ime, nullptr, false};
}
Row Row_Caption()
{
    return {"Caption", Kind::Panel, &g.caption, nullptr, false};
}
Row Row_Tty()
{
    return {"Tty", Kind::Screen, &g.tty, nullptr, false};
}
Row Row_ElevationPrompt()
{
    return {"ElevationPrompt", Kind::Screen, &g.elevation, nullptr, true};
}
Row Row_SecureAttention()
{
    return {"SecureAttention", Kind::Screen, &g.secure_attention, nullptr, true};
}
Row Row_GuardPrompt()
{
    return {"GuardPrompt", Kind::Screen, &g.guard, nullptr, true};
}
Row Row_SignInGate()
{
    return {"SignInGate", Kind::Screen, &g_login.active, &g.gate_presses, true};
}

#ifndef OIO_HAS_SURFACE_LIST
// A tree without the list: the surfaces DesktopCompose paints there.
#define DUETOS_OVERLAY_SURFACES(X)                                                                                     \
    X(Desktop, , , )                                                                                                   \
    X(SnapGrid, , , )                                                                                                  \
    X(TopStrip, , , )                                                                                                  \
    X(Taskbar, , , )                                                                                                   \
    X(TaskbarPreview, , , )                                                                                            \
    X(TopStripMenu, , , )                                                                                              \
    X(AeroStart, , , )                                                                                                 \
    X(DuetStart, , , )                                                                                                 \
    X(PopupMenu, , , )                                                                                                 \
    X(AltTabHud, , , )                                                                                                 \
    X(QuickLauncher, , , )                                                                                             \
    X(Calendar, , , )                                                                                                  \
    X(NetPanel, , , )                                                                                                  \
    X(VolumeFlyout, , , )                                                                                              \
    X(TrayFlyout, , , )                                                                                                \
    X(QuakeShell, , , )                                                                                                \
    X(Toast, , , )                                                                                                     \
    X(Osk, , , )                                                                                                       \
    X(DragSession, , , )                                                                                               \
    X(Dialog, , , )                                                                                                    \
    X(ImeOverlay, , , )                                                                                                \
    X(Caption, , , )                                                                                                   \
    X(Tty, , , )                                                                                                       \
    X(ElevationPrompt, , , )                                                                                           \
    X(SecureAttention, , , )                                                                                           \
    X(GuardPrompt, , , )                                                                                               \
    X(SignInGate, , , )
#endif
#define OIO_ROW(name, painter, covers, has_keys) Row_##name(),
const Row kRows[] = {DUETOS_OVERLAY_SURFACES(OIO_ROW)};
#undef OIO_ROW
constexpr u32 kRowCount = sizeof(kRows) / sizeof(kRows[0]);

bool Is(const Row& row, const char* name)
{
    return std::strcmp(row.name, name) == 0;
}
void TableReset()
{
    video::DialogCancelForSessionChange();
    (void)video::DialogDrainResolved();
    Reset();
    g_login.mode = LoginMode::Gui;
    g.table = true;
    g.pe_window = true;
    Packet(kBesideX, kBesideY, 0);
    g.pe_moves = 0;
}
void SetOpen(const Row& row, bool open)
{
    if (Is(row, "Dialog"))
    {
        if (open)
        {
            (void)video::MessageBoxOpen("T", "B", nullptr, nullptr);
        }
        else
        {
            video::DialogCancelForSessionChange();
            (void)video::DialogDrainResolved();
        }
        return;
    }
    if (Is(row, "TopStripMenu"))
    {
        g.strip_menu = open ? 2 : -1;
        return;
    }
    if (row.open != nullptr)
    {
        *row.open = open;
    }
}
bool IsOpen(const Row& row)
{
    if (Is(row, "TopStripMenu"))
    {
        return g.strip_menu >= 0;
    }
    return Is(row, "Dialog") ? video::DialogIsActive() : (row.open != nullptr && *row.open);
}
// Everything the windows, apps and the desktop were given, and what the
// surfaces other than `owner` were.
u32 Below()
{
    return g.pe_downs + g.pe_ups + g.pe_moves + g.pe_right_downs + g.pe_right_ups + g.pe_wheels + g.app_presses +
           g.app_releases + g.chrome_presses + g.context_menus;
}
u32 OthersTook(const Row& owner)
{
    u32 sum = 0;
    for (const Row& row : kRows)
    {
        sum += (row.took != nullptr && row.took != owner.took) ? *row.took : 0u;
    }
    return sum;
}
#define EXPECT_ROW(cond, row, what)                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        const bool row_ok = (cond);                                                                                    \
        if (!row_ok)                                                                                                   \
        {                                                                                                              \
            std::printf("surface %s: %s\n", (row).name, what);                                                         \
        }                                                                                                              \
        EXPECT_TRUE(row_ok);                                                                                           \
    } while (false)

// Both edges of a key. What a program is told of the keyboard is what was
// typed into its window: nothing of a key that another surface got, and the
// release of every key whose press it got, once.
void TestKeysOfOneSurface(const Row& row)
{
    // (Text mode is not a panel with a key block, but the console is on the
    // screen and not the window.)
    const bool taken = row.keys || Is(row, "Tty");

    TableReset();
    SetOpen(row, true);
    Tap('x');
    EXPECT_ROW(KeyMsgs(kDown) == (taken ? 0u : 1u) && KeyMsgs(kChar) == KeyMsgs(kDown), row,
               "a letter typed with it up: press");
    EXPECT_ROW(KeyMsgs(kUp) == (taken ? 0u : 1u), row, "a letter typed with it up: release");
    EXPECT_ROW(g.keys_past == (Is(row, "Tty") ? 1u : 0u), row, "a letter typed with it up: apps and shell");

    // Pressed in the window, released after it came up.
    TableReset();
    KeyEdge('x', kPlain, false);
    SetOpen(row, true);
    KeyEdge('x', kPlain, true);
    KeyEdge('x', kPlain, true);
    EXPECT_ROW(KeyMsgs(kDown) == 1 && KeyMsgs(kUp) == 1, row, "a key held when it comes up is released once");

    // The same with more typed into it first, the held key included.
    TableReset();
    KeyEdge('x', kPlain, false);
    SetOpen(row, true);
    Tap('s');
    SetOpen(row, true); // (the switcher commits when a key comes up without Alt)
    Tap('x');
    KeyEdge('x', kPlain, true);
    // (Beside a surface without keys the second 'x' is the held key repeating.)
    EXPECT_ROW(KeyMsgs(kDown) == (taken ? 1u : 3u) && KeyMsgs(kUp) == (taken ? 1u : 2u), row,
               "a key held when it comes up, and typing: one release per key");
    for (const auto& m : g.key_msgs)
    {
        EXPECT_ROW(!taken || m.code != 'S', row, "the program is not told what was typed into it");
    }

    // Pressed in it, released after it went.
    TableReset();
    SetOpen(row, true);
    KeyEdge('x', kPlain, false);
    SetOpen(row, false);
    KeyEdge('x', kPlain, true);
    EXPECT_ROW(KeyMsgs(kUp) == KeyMsgs(kDown) && KeyMsgs(kDown) == (taken ? 0u : 1u), row,
               "a key it got is not released into the window");

    // A shell chord nobody has: not the program's, nor an app's or the shell's.
    if (row.keys)
    {
        for (const u8 mods : {u8{kMeta}, u8{kCtrl | kAlt}})
        {
            TableReset();
            SetOpen(row, true);
            Tap('q', mods);
            EXPECT_ROW(g.key_msgs.empty() && g.keys_past == 0, row, "a chord nobody has");
        }
    }
}

void TestOneSurface(const Row& row)
{
    TestKeysOfOneSurface(row);
    // Left press and release on it.
    TableReset();
    SetOpen(row, true);
    Packet(kAllX, kAllY, 0);
    Packet(kAllX, kAllY, 1);
    EXPECT_ROW(row.took == nullptr || *row.took == 1, row, "gets the left press");
    EXPECT_ROW(OthersTook(row) == 0, row, "no other surface gets the left press");
    SetOpen(row, false); // a press can close it: what is held afterwards is still its own
    Packet(kBesideX, kBesideY, 1);
    Packet(kBesideX, kBesideY, 0);
    EXPECT_ROW(Below() == 0, row, "nothing of its left press reaches what is below, after it closed either");

    // Right press and release.
    TableReset();
    SetOpen(row, true);
    Packet(kAllX, kAllY, 2);
    EXPECT_ROW(row.kind != Kind::Menu || !IsOpen(row), row, "a right press closes a menu");
    SetOpen(row, false);
    Packet(kBesideX, kBesideY, 2);
    Packet(kBesideX, kBesideY, 0);
    if (Is(row, "Taskbar"))
    {
        g.context_menus = 0; // its own menu
        g.popup_open = false;
    }
    EXPECT_ROW(Below() == 0, row, "nothing of its right press reaches what is below");

    // Both buttons in one packet.
    TableReset();
    SetOpen(row, true);
    Packet(kAllX, kAllY, 3);
    SetOpen(row, false);
    Packet(kBesideX, kBesideY, 3);
    Packet(kBesideX, kBesideY, 0);
    g.context_menus = Is(row, "Taskbar") ? 0u : g.context_menus;
    EXPECT_ROW(Below() == 0, row, "nothing of both buttons pressed at once reaches what is below");

    // Wheel, moves, the shape of the pointer.
    TableReset();
    SetOpen(row, true);
    Packet(kAllX, kAllY, 0, 1);
    EXPECT_ROW(Below() == 0, row, "the wheel and the pointer's moves stop at it");
    EXPECT_ROW(Is(row, "Tty") || g.shape == video::CursorShape::Arrow, row,
               "the pointer has no shape of a window under it");

    // A window that holds a button gets the release over it.
    TableReset();
    Packet(kBesideX, kBesideY, 1);
    EXPECT_ROW(g.pe_downs == 1 && g.app_presses == 1, row, "(the window below got the press)");
    SetOpen(row, true);
    Packet(kAllX, kAllY, 1);
    Packet(kAllX, kAllY, 0);
    EXPECT_ROW(row.took == nullptr || *row.took == 0, row, "gets nothing of a gesture that began below");
    if (row.kind == Kind::Screen)
    {
        // Nothing on the desktop hears anything while it is up. Afterwards no
        // app is left holding the button.
        EXPECT_ROW(g.pe_ups == 0 && g.app_releases == 0, row, "keeps the release, too");
        SetOpen(row, false);
        Packet(kBesideX, kBesideY, 0);
    }
    else
    {
        EXPECT_ROW(g.pe_ups == 1, row, "the window that got the press gets the release over it");
    }
    EXPECT_ROW(g.app_releases == 1 && g.pe_downs == 1 && g.app_presses == 1, row, "no app is left holding the button");

    // A press beside it. A menu or a modal box takes that one as well.
    if (row.kind == Kind::Panel || row.kind == Kind::Flyout)
    {
        for (const u8 button : {u8{1}, u8{2}})
        {
            TableReset();
            SetOpen(row, true);
            Packet(kBesideX, kBesideY, button);
            EXPECT_ROW((button == 1 ? g.pe_downs : g.pe_right_downs) == 1, row, "a press beside it is the window's");
            EXPECT_ROW(IsOpen(row) == (row.kind == Kind::Panel), row,
                       "a press beside a flyout closes it, no other panel");
        }
    }
    else
    {
        TableReset();
        SetOpen(row, true);
        Packet(kBesideX, kBesideY, 1);
        Packet(kBesideX, kBesideY, 0);
        EXPECT_ROW(Below() == 0, row, "takes the press beside it");
    }

    // Keys: a letter, a chord of the apps, Alt+F4, and Esc.
    // (The gate and the secure screen read theirs before this part.)
    if (Is(row, "SignInGate") || Is(row, "SecureAttention"))
    {
        return;
    }
    TableReset();
    SetOpen(row, true);
    EXPECT_ROW(KeyWith('x', kPlain) == row.keys, row, "a typed letter");
    // (In text mode a letter is the console's; the chords of an app or a
    // window nobody sees are nobody's.)
    TableReset();
    SetOpen(row, true);
    EXPECT_ROW(KeyWith('x', kCtrl) == (row.keys || Is(row, "Tty")), row, "Ctrl+X");
    TableReset();
    SetOpen(row, true);
    EXPECT_ROW(KeyWith(duetos::drivers::input::kKeyF4, kAlt) == (row.keys || Is(row, "Tty")), row, "Alt+F4");
    if (row.kind == Kind::Flyout && row.keys && !Is(row, "QuakeShell")) // the console's own FeedKey has Esc
    {
        TableReset();
        SetOpen(row, true);
        EXPECT_ROW(KeyWith(duetos::drivers::input::kKeyEsc, kPlain) && !IsOpen(row), row, "Esc closes it");
    }
}

void TestEverySurfaceTimesEveryInput()
{
#ifdef OIO_HAS_SURFACE_LIST
    static_assert(kRowCount == video::kOverlaySurfaceCount);
#endif
    // The control: with nothing open, all of it reaches the window.
    TableReset();
    Packet(kAllX, kAllY, 0, 1);
    EXPECT_EQ(g.pe_moves, 1u);
    EXPECT_EQ(g.pe_wheels, 1u);
    EXPECT_TRUE(g.shape == video::CursorShape::IBeam);
    Packet(kAllX, kAllY, 1);
    Packet(kAllX, kAllY, 3);
    Packet(kAllX, kAllY, 0);
    EXPECT_TRUE(g.pe_downs == 1 && g.pe_ups == 1 && g.pe_right_downs == 1 && g.pe_right_ups == 1);
    EXPECT_TRUE(g.app_presses == 1 && g.app_releases == 1);
    EXPECT_FALSE(KeyWith('x', kPlain));
    EXPECT_FALSE(KeyWith('x', kCtrl));
    for (u32 i = 1; i < kRowCount; ++i)
    {
        TestOneSurface(kRows[i]);
    }
}

// Two surfaces over each other: the upper one gets the press, the lower one
// nothing. The list's order is the paint order.
void TestEverySurfaceOverEveryOther()
{
    for (u32 upper = 1; upper < kRowCount; ++upper)
    {
        for (u32 lower = 1; lower < upper; ++lower)
        {
            // The one exception: a key of the on-screen keyboard beside the
            // dialog's box.
            const bool osk_key = Is(kRows[upper], "Dialog") && Is(kRows[lower], "Osk");
            const Row& owner = osk_key ? kRows[lower] : kRows[upper];
            if (Is(kRows[upper], "SignInGate") && Is(kRows[lower], "Tty"))
            {
                continue; // the graphical gate is never up in text mode
            }
            for (const u8 button : {u8{1}, u8{2}})
            {
                TableReset();
                SetOpen(kRows[lower], true);
                SetOpen(kRows[upper], true);
#ifdef OIO_HAS_SURFACE_LIST
                EXPECT_TRUE(video::OverlaySurfaceAt(kAllX, kAllY) ==
                            static_cast<video::OverlaySurface>(osk_key ? lower : upper));
#endif
                Packet(kAllX, kAllY, button);
                Packet(kAllX, kAllY, 0, 1);
                if (button == 1 && owner.took != nullptr && *owner.took != 1)
                {
                    std::printf("%s over %s: ", kRows[upper].name, kRows[lower].name);
                    EXPECT_ROW(false, owner, "gets the press");
                }
                if (OthersTook(owner) != 0)
                {
                    std::printf("%s over %s: ", kRows[upper].name, kRows[lower].name);
                    EXPECT_ROW(false, owner, "nothing under it gets the press");
                }
                g.context_menus = Is(owner, "Taskbar") ? 0u : g.context_menus;
                const u32 moved = g.pe_moves; // the upper one closed: the second packet is the window's
                EXPECT_ROW(Below() == moved + g.pe_wheels, owner, "no window gets the press");
            }
        }
    }
}

// Opening one flyout from the dock closes the one that is open; a press on
// the control of the open one closes it and does not open it again.
void TestOneFlyoutAtATime()
{
    struct Cell
    {
        const char* name;
        Rect at;
        bool* open;
    };
    const Cell cells[] = {{"clock", kClockCell, &g.cal_open},
                          {"network", kNetCell, &g.net_open},
                          {"volume", kVolumeCell, &g.vol_open},
                          {"chevron", kChevronCell, &g.tray_open}};
    for (const Cell& first : cells)
    {
        for (const Cell& second : cells)
        {
            TableReset();
            g.table = false;
            Packet(first.at.x + 4, first.at.y + 4, 1);
            Packet(first.at.x + 4, first.at.y + 4, 0);
            EXPECT_TRUE(*first.open);
            Packet(second.at.x + 4, second.at.y + 4, 1);
            Packet(second.at.x + 4, second.at.y + 4, 0);
            if (*second.open != (&first != &second) || (&first != &second && *first.open))
            {
                std::printf("%s, then %s\n", first.name, second.name);
            }
            EXPECT_EQ(*second.open, &first != &second);
            EXPECT_TRUE(&first == &second || !*first.open);
        }
        // The pointer resting on the network cell opens no preview beside it.
        TableReset();
        g.table = false;
        Packet(first.at.x + 4, first.at.y + 4, 1);
        Packet(kNetCell.x + 4, kNetCell.y + 4, 0);
        EXPECT_FALSE(g.net_preview);
    }
    // With nothing open it does, and it goes when the pointer leaves.
    TableReset();
    g.table = false;
    Packet(kNetCell.x + 4, kNetCell.y + 4, 0);
    EXPECT_TRUE(g.net_preview);
    Packet(kBesideX, kBesideY, 0);
    EXPECT_FALSE(g.net_preview);
}

// rv3-4: the button that signs in is still down when the desktop is back.
void TestAPressOnTheGateIsNotOneOnTheDesktop()
{
    TableReset();
    g_login.active = true;
    Packet(kBesideX, kBesideY, 1);
    EXPECT_EQ(g.gate_presses, 1u);
    g_login.active = false;
    Packet(kBesideX, kBesideY, 1);
    Packet(kBesideX + 1, kBesideY, 1);
    Packet(kBesideX + 1, kBesideY, 0);
    EXPECT_EQ(Below(), 0u);
    // The next press is the desktop's again.
    Packet(kBesideX + 1, kBesideY, 1);
    EXPECT_EQ(g.pe_downs, 1u);
}

// The other way round: a key held on the on-screen keyboard when a gate or
// prompt comes up is let go there, once.
void TestAKeyHeldWhenAGateComesUpIsLetGo()
{
    for (const char* name : {"SignInGate", "SecureAttention", "GuardPrompt", "ElevationPrompt"})
    {
        for (const Row& row : kRows)
        {
            if (!Is(row, name))
            {
                continue;
            }
            TableReset();
            g.osk_visible = true;
            Packet(kAllX, kAllY, 1);
            SetOpen(row, true);
            Packet(kAllX, kAllY, 1);
            Packet(kAllX, kAllY, 0);
            Packet(kAllX, kAllY, 0);
            EXPECT_ROW(g.osk_presses == 1 && g.osk_releases == 1, row, "a key held on the keyboard is let go");
        }
    }
}

// The pointer moves while a gate or prompt is up: what it hovered before is
// not lit, or labelled, when the desktop comes back.
void TestAHoverEndsAtTheGate()
{
    for (const char* name : {"SignInGate", "SecureAttention", "GuardPrompt", "ElevationPrompt"})
    {
        for (const Row& row : kRows)
        {
            if (!Is(row, name))
            {
                continue;
            }
            TableReset();
            g.icon_hover = 3;
            SetOpen(row, true);
            Packet(kAllX, kAllY, 0);
            EXPECT_ROW(g.icon_hover == -1, row, "the desktop icon is not lit any more");
            EXPECT_ROW(g.tooltip_x == kAllX && g.tooltip_y == kAllY, row, "the tooltip learns that the pointer left");
        }
    }
}

// The window closes under the pointer: the rest of the press is not one on
// the window behind it.
void TestTheCloseBoxPressEndsAtTheCloseBox()
{
    TableReset();
    Packet(kCloseBox.x + 2, kCloseBox.y + 2, 1);
    EXPECT_EQ(g.pe_closes, 1u);
    Packet(kCloseBox.x + 3, kCloseBox.y + 2, 1);
    Packet(kCloseBox.x + 3, kCloseBox.y + 2, 0);
    EXPECT_EQ(g.pe_downs + g.pe_ups + g.app_presses + g.pe_moves, 0u);
}

// A window is in front of another one too. Every native app sees every packet
// and hit-tests its own rectangle, so the reader gives the point only to the
// app whose window is on top there, and a gesture to the one it began on.
// A double-click on a menu item: the first press takes the menu away, and the
// second one is not for the window that was behind it.
void TestTheSecondPressOfADoubleClickStaysWithTheOverlay()
{
    const Row menu = Row_PopupMenu();
    TableReset();
    g.double_click_ticks = 50;
    SetOpen(menu, true);
    Packet(kAllX, kAllY, 1);
    Packet(kAllX, kAllY, 0);
    EXPECT_EQ(g.menu_presses, 1u);
    SetOpen(menu, false);
    Packet(kAllX, kAllY, 1);
    Packet(kAllX, kAllY, 0);
    EXPECT_TRUE(g.pe_downs == 0 && g.pe_ups == 0);
    // The series is over: a press of its own.
    g_ticks += 60;
    Packet(kAllX, kAllY, 1);
    Packet(kAllX, kAllY, 0);
    EXPECT_TRUE(g.pe_downs == 1 && g.pe_ups == 1);
}

void TestAPressIsForTheWindowOnTop()
{
    constexpr u32 kApps = sizeof(g.native) / sizeof(g.native[0]);
    for (u32 on_top = 0; on_top <= kApps + 1u; ++on_top)
    {
        // Past the apps: the PE window, and the bare desktop.
        const u32 window = (on_top < kApps)    ? kNativeWindow + on_top
                           : (on_top == kApps) ? 1u
                                               : duetos::drivers::video::kWindowInvalid;
        for (const u8 button : {u8{1}, u8{2}})
        {
            TableReset();
            g.topmost = window;
            g.pe_window = window == 1u;
            Packet(400, 300, 0);
            Packet(400, 300, button);
            // The gesture leaves for another window and comes up there.
            g.topmost = kNativeWindow + (on_top + 1u) % kApps;
            Packet(410, 300, button);
            Packet(410, 300, 0);
            for (u32 i = 0; i < kApps; ++i)
            {
                const bool theirs = i == on_top;
                // (A right press on a native window is the context menu's.)
                const bool pressed = theirs && button == 1;
                if (g.native[i].presses != (pressed ? 1u : 0u) || g.native[i].releases != (pressed ? 1u : 0u) ||
                    (theirs ? g.native[i].hovers == 0u : g.native[i].hovers != 0u))
                {
                    std::printf("window %u on top, button %u: app %u got %u presses, %u releases, %u moves\n", on_top,
                                button, i, g.native[i].presses, g.native[i].releases, g.native[i].hovers);
                    EXPECT_TRUE(false);
                }
            }
        }
    }
}

// The release goes to the window that got the press, whatever happened since.
void TestAKeyIsReleasedWhereItWasPressed()
{
    // The active window changes under a held key.
    TableReset();
    KeyEdge('x', kPlain, false);
    g.active = 2;
    KeyEdge('x', kPlain, true);
    EXPECT_TRUE(KeyMsgs(kUp) == 1 && g.key_msgs.back().window == 1);
    // It repeats there: the first window is told that it is up, once.
    TableReset();
    KeyEdge('x', kPlain, false);
    g.active = 2;
    KeyEdge('x', kPlain, false);
    KeyEdge('x', kPlain, false);
    KeyEdge('x', kPlain, true);
    u32 ups_1 = 0, ups_2 = 0;
    for (const auto& m : g.key_msgs)
    {
        ups_1 += (m.message == kUp && m.window == 1) ? 1u : 0u;
        ups_2 += (m.message == kUp && m.window == 2) ? 1u : 0u;
    }
    EXPECT_TRUE(ups_1 == 1 && ups_2 == 1);
    // It closed: nobody is told.
    TableReset();
    KeyEdge('x', kPlain, false);
    g.gone = 1;
    g.active = 2;
    KeyEdge('x', kPlain, true);
    EXPECT_EQ(KeyMsgs(kUp), 0u);
    // Shift comes up first: '!' was pressed and '1' is released, one key.
    TableReset();
    KeyEdge('!', kPlain, false);
    KeyEdge('1', kPlain, true);
    EXPECT_TRUE(KeyMsgs(kDown) == 1 && KeyMsgs(kUp) == 1);
    // The shell's chord: the program heard no press.
    TableReset();
    Tap('`', kMeta);
    EXPECT_TRUE(g.quake_open && g.key_msgs.empty());
    // More keys at once than anybody has fingers: one release for each press.
    TableReset();
    for (u16 c = 'a'; c <= 'z'; ++c)
    {
        KeyEdge(c, kPlain, false);
    }
    for (u16 c = 'a'; c <= 'z'; ++c)
    {
        KeyEdge(c, kPlain, true);
    }
    EXPECT_TRUE(KeyMsgs(kDown) == 26 && KeyMsgs(kUp) == 26);
}

// Text mode: Ctrl+C is the console's own, and what the chords of the windows
// would do cannot be seen.
void TestTextModeKeysAreTheConsoles()
{
    TableReset();
    g.tty = true;
    Tap('c', kCtrl);
    EXPECT_TRUE(g.interrupts == 1 && g.key_msgs.empty() && g.keys_past == 0);
    Tap('v', kCtrl);
    Tap(' ', kAlt);
    Tap(kKeyF3);
    EXPECT_TRUE(g.interrupts == 1 && g.key_msgs.empty() && g.keys_past == 0);
    Tap(kKeyEnter);
    EXPECT_TRUE(g.key_msgs.empty() && g.keys_past == 1);
    // Nothing on the hidden desktop moves: F1 prints its text and raises no
    // window, and the chords of windows, panels and workspaces end here.
    TableReset();
    g.tty = true;
    Tap(kKeyF1);
    EXPECT_TRUE(g.help_prints == 1 && g.chrome_presses == 0 && g.keys_past == 0);
    Tap('`', kMeta);
    EXPECT_FALSE(g.quake_open);
    Tap('o', kCtrl | kAlt);
    EXPECT_FALSE(g.osk_visible);
    for (const u16 code : {u16{'t'}, u16{'2'}, u16{'x'}, u16{kKeyArrowLeft}})
    {
        Tap(code, kMeta);
    }
    for (const u16 code : {u16{'c'}, u16{'b'}, u16{'l'}, u16{'m'}, u16{','}, u16{kKeyArrowUp}, u16{'q'}})
    {
        Tap(code, kCtrl | kAlt);
    }
    EXPECT_TRUE(g.key_msgs.empty() && g.keys_past == 0);
    // What shows or matters there goes on: leave, lock, pick the console,
    // brightness, a picture, the theme.
    for (const u16 code : {u16{'t'}, u16{'k'}, u16{kKeyF1}, u16{kKeyF2}, u16{kKeyF5}, u16{kKeyF6}, u16{'p'}, u16{'y'},
                           u16{'1'}, u16{'9'}})
    {
        g.keys_past = 0;
        Tap(code, kCtrl | kAlt);
        EXPECT_EQ(g.keys_past, 1u);
    }
    // On the desktop F1 raises the Help window as well.
    TableReset();
    Tap(kKeyF1);
    EXPECT_TRUE(g.help_prints == 1 && g.chrome_presses == 1);
    // The user's shell has the console: Ctrl+C is for the line typed there.
    TableReset();
    g.tty = true;
    g.stdin_owner = true;
    Tap('c', kCtrl);
    EXPECT_TRUE(g.interrupts == 0 && g.stdin_line == "\x03");
}

// Text mode shows the console, also when the desktop keeps it hidden
// (test_text_mode_console has the screen).
void TestTextModePaintsTheConsole()
{
    video::SetDisplayMode(video::DisplayMode::Tty);
    EXPECT_TRUE(g.console_tty);
    video::SetDisplayMode(video::DisplayMode::Tty); // chosen again from a menu
    EXPECT_TRUE(g.console_tty);
    video::SetDisplayMode(video::DisplayMode::Desktop);
    EXPECT_FALSE(g.console_tty);
    // On black: dark ink of a light theme becomes light, any other stays.
    EXPECT_TRUE(video::TextModeInk(0x000F172Au) == 0x00E8EDF2u && video::TextModeInk(0u) == 0x00E8EDF2u);
    EXPECT_TRUE(video::TextModeInk(0x00FFA830u) == 0x00FFA830u && video::TextModeInk(0x0080F088u) == 0x0080F088u);
}

// The theme changes to one without a top strip while its drop-down is open:
// nothing of it is on the screen, so nothing of it takes input.
void TestTheDropDownGoesWithTheStrip()
{
    const auto strip_gone = []()
    {
        TableReset();
        g.strip_menu = 2;
        g.strip_on = false;
    };
    strip_gone();
#ifdef OIO_HAS_SURFACE_LIST
    EXPECT_TRUE(video::OverlaySurfaceAt(kBesideX, kBesideY) == video::OverlaySurface::Desktop);
    EXPECT_TRUE(video::OverlayKeyboardOwner() == video::OverlaySurface::Desktop);
#endif
    Packet(kBesideX, kBesideY, 1);
    Packet(kBesideX, kBesideY, 0);
    EXPECT_TRUE(g.pe_downs == 1 && g.pe_ups == 1);
    Packet(kBesideX, kBesideY, 0, 1);
    EXPECT_EQ(g.pe_wheels, 1u);
    Tap('x');
    EXPECT_EQ(KeyMsgs(kDown), 1u);
    // The Start button.
    strip_gone();
    g.table = false;
    Packet(12, 730, 1);
    EXPECT_TRUE(g.duet_open);
}

// The network panel and the volume flyout open on every theme (the Aero dock
// has no cell for them, the Quick Launcher opens them), and answer there.
void TestTheFlyoutsAnswerOnEveryTheme()
{
    for (const bool aero : {false, true})
    {
        const auto reset = [aero]()
        {
            TableReset();
            g.table = false;
            g.aero_theme = aero;
        };
        reset();
        g.net_open = true;
        Packet(kRenew.x + 4, kRenew.y + 4, 1);
        Packet(kRenew.x + 4, kRenew.y + 4, 0);
        EXPECT_TRUE(g.renews == 1 && g.net_open);

        reset();
        g.vol_open = true;
        Packet(kMute.x + 4, kMute.y + 4, 1);
        Packet(kMute.x + 4, kMute.y + 4, 0);
        EXPECT_TRUE(g.muted && g.vol_open);
        Packet(kMute.x + 4, kMute.y + 4, 0, 1);
        EXPECT_EQ(g.vol_wheels, 1u);
        // The slider follows the pointer off the panel and lets go there.
        Packet(kSlider.x + 4, kSlider.y + 4, 1);
        EXPECT_TRUE(g.vol_dragging);
        Packet(kBesideX, kBesideY, 1);
        EXPECT_EQ(g.vol_drag_moves, 1u);
        Packet(kBesideX, kBesideY, 0);
        EXPECT_FALSE(g.vol_dragging);
        EXPECT_EQ(Below(), 0u);

        // A hover preview that is up when the theme changes goes, too.
        reset();
        g.net_preview = true;
        Packet(kBesideX, kBesideY, 0);
        EXPECT_FALSE(g.net_preview);
    }
}

// TrackPopupMenu: a program's popup never takes down, or lies under, what the
// user has open.
void TestAProgramPopupNeedsAFreeDesktop()
{
#ifdef OIO_HAS_SURFACE_LIST
    for (u32 i = 0; i < kRowCount; ++i)
    {
        TableReset();
        SetOpen(kRows[i], true);
        EXPECT_ROW(video::OverlayAllowsProgramPopup(video::OverlayKeyboardOwner()) ==
                           (!kRows[i].keys && !Is(kRows[i], "Tty")) ||
                       Is(kRows[i], "PopupMenu"),
                   kRows[i], "a program's popup menu");
    }
#else
    EXPECT_TRUE(false); // no rule to ask
#endif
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
    TestEverySurfaceTimesEveryInput();
    TestEverySurfaceOverEveryOther();
    TestOneFlyoutAtATime();
    TestAPressOnTheGateIsNotOneOnTheDesktop();
    TestAKeyHeldWhenAGateComesUpIsLetGo();
    TestAHoverEndsAtTheGate();
    TestTheCloseBoxPressEndsAtTheCloseBox();
    TestAPressIsForTheWindowOnTop();
    TestTheSecondPressOfADoubleClickStaysWithTheOverlay();
    TestAProgramPopupNeedsAFreeDesktop();
    TestAKeyIsReleasedWhereItWasPressed();
    TestTextModeKeysAreTheConsoles();
    TestTextModePaintsTheConsole();
    TestTheDropDownGoesWithTheStrip();
    TestTheFlyoutsAnswerOnEveryTheme();
    return ::duetos_host_test::finish_main("overlay_input_order");
}
