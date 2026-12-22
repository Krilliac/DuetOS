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
//   the mouse reader's press blocks from the Aero start menu to the
//   on-screen keyboard, its "shell took the press" line, its native-app gate,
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
    bool IsValid() const
    {
        return valid;
    }
};
struct AeroStartAction
{
    bool valid = false;
    bool IsValid() const
    {
        return valid;
    }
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
    bool Contains(u32 px, u32 py) const
    {
        return px >= x && px < x + w && py >= y && py < y + h;
    }
};

// 1024x768, Duet theme: the keyboard's panel lies over the lower part of the
// start menu, the console over its search field.
constexpr Rect kDuetPanel{104, 240, 500, 458};
// The search field is at (120, 254), 468x36: a press there keeps the menu open.
constexpr Rect kDuetPower{520, 650, 60, 36};   // "Shut down": a press activates it and closes the menu
constexpr Rect kAeroPanel{8, 300, 520, 420};
constexpr Rect kAeroRow{20, 600, 240, 30};
constexpr Rect kOskPanel{142, 472, 740, 220};
constexpr Rect kQuakePanel{154, 0, 716, 322};
constexpr Rect kQuakeClose{840, 4, 24, 24};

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
    return true;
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
bool ShellOverlayIsOpen()
{
    return g.popup_open || g.launcher_open || g.alttab_open || g.duet_open || g.aero_open;
}
bool CalendarIsOpen()
{
    return g.flyouts_open != 0;
}
void CalendarClose()
{
    g.flyouts_open = 0;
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
    return false;
}
void ControlCenterClose() {}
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
void SoundCueError() {}

// ---- the kernel's dialog ---------------------------------------------------
namespace
{
#include "oio_dialog_state.inc"
#include "oio_dialog_resolve.inc"
} // namespace
#include "oio_dialog_input_box_open.inc"
#include "oio_dialog_message_box_open.inc"
#include "oio_dialog_is_active.inc"
#include "oio_dialog_drain.inc"
#include "oio_dialog_feed_key.inc"
#include "oio_dialog_feed_char.inc"
#include "oio_dialog_cancel_for_session_change.inc"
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
void ExecuteAeroStartActionOnItsLine(const video::AeroStartAction&, bool) {}
void ExecuteQuickLaunchActionOnItsLine(const video::QuickLaunchAction&, bool) {}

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
namespace
{

#ifdef OIO_HAS_OVERLAY_ORDER
video::ShellPressLatch shell_press;
#endif

// One pointer packet through the mouse reader's overlay blocks and its
// native-app gate. Bit 0 of `buttons` is the left button.
void Packet(u32 cx, u32 cy, u8 buttons, int wheel = 0)
{
    struct
    {
        int dz;
        int source;
        u8 buttons;
    } p{wheel, 0, buttons};
    // pointer_line_guard.h: the last mask the apps were given.
    struct
    {
        struct
        {
            bool Held() const
            {
                return g.app_mask != 0;
            }
            bool NeedsCancel(int) const
            {
                return false;
            }
            void Deliver(int, u8 mask)
            {
                g.app_mask = mask;
            }
        } apps;
    } line_arbiter;
    const u8 buttons_eff = buttons;
    const bool left_down = (buttons & 1u) != 0;
    const bool press_edge = left_down && !g_prev_left;
    const bool release_edge = !left_down && g_prev_left;
    g_prev_left = left_down;
    bool menu_handled = false;
    bool need_compose = false;
    bool apps_served = false;
    video::AeroStartAction aero_start_mouse_action{};
    video::QuickLaunchAction duet_start_mouse_action{};
    bool duet_start_mouse_remote = false;
    bool aero_start_mouse_remote = false;
    auto route_to_apps = [&](u8 raw_mask, u8)
    {
        g.app_masks.push_back(raw_mask);
        const bool app_left = (raw_mask & 1u) != 0;
        g.app_presses += (app_left && !g.app_prev_left) ? 1u : 0u;
        g.app_releases += (!app_left && g.app_prev_left) ? 1u : 0u;
        g.app_prev_left = app_left;
    };
#include "oio_press_chain.inc"
#include "oio_press_latch.inc"
    if (false)
    {
    }
#include "oio_native_gate.inc"
    (void)need_compose;
    (void)left_down;
    (void)buttons_eff;
    (void)aero_start_mouse_remote;
    (void)duet_start_mouse_remote;
    (void)aero_start_mouse_action;
    (void)duet_start_mouse_action;
}

// One key through the keyboard reader's start-menu and console blocks and
// the Win+` hotkey. True when one of them took it.
bool Key(u16 code, bool meta = false)
{
    const struct
    {
        u16 code;
        u8 modifiers;
    } ev{code, 0};
    const bool ctrl = false;
    const bool alt = false;
    auto desktop_bg = []() -> u32 { return 0u; };
    bool taken = true;
    for (int once = 0; once < 1; ++once)
    {
#include "oio_key_chain.inc"
#include "oio_quake_hotkey.inc"
        taken = false;
    }
    return taken;
}

void Reset()
{
    g = {};
    g_prev_left = false;
#ifdef OIO_HAS_OVERLAY_ORDER
    shell_press = {};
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

} // namespace
} // namespace duetos::core

int main()
{
    using namespace duetos::core;
    TestTheOnScreenKeyboardIsAskedBeforeWhatLiesUnderIt();
    TestTheConsoleIsAskedBeforeTheStartMenuUnderIt();
    TestTheConsoleAndTheLaunchersCloseEachOther();
    TestNothingBelowAnOverlaySeesThePointer();
    TestTheGateEndsAnOpenDialog();
    TestTheGateCancelsAnAnswerThatHasNotRunYet();
    TestTheHandoverEndsAnOpenDialog();
    TestAnAnswerRunsOnlyInTheSessionThatOpenedTheDialog();
    return ::duetos_host_test::finish_main("overlay_input_order");
}
