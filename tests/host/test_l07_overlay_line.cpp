// L07-user-isolation: an overlay action runs on the line of its least
// trusted input.
//
// The Quick Launcher query, the Aero start menu search and the Duet start
// menu (search field, selection, hovered row) are shared state:
// a drsh desktop client (Remote line) can type into them and the person at
// the machine (Local line) can press Enter. Before the fix the action ran on
// the line of whoever pressed Enter, so a shell command typed by the Remote
// client ran with the console's authority.
//
// Compiled verbatim from the kernel sources via host_kernel_function():
//   kernel/drivers/video/quick_launcher.cpp   SyncLauncherOpenAtomic,
//       QuickLauncherOpen, QuickLauncherOpenPalette, QuickLauncherFeedKey,
//       QuickLauncherFeedChar, QuickLauncherTakePendingAction,
//       QuickLauncherNeedsRemoteLine
//   kernel/drivers/video/aero_start_menu.cpp  AeroStartMenuOpen,
//       AeroStartMenuIsOpen, AeroStartMenuFeedKey, AeroStartMenuFeedChar,
//       AeroStartMenuTakePendingAction, AeroStartMenuNeedsRemoteLine
//   kernel/drivers/video/duet_start_menu.cpp  DuetSyncOpen, DuetAfterInput,
//       DuetStartMenuOpen, DuetStartMenuIsOpen, DuetStartMenuFeedKey,
//       DuetStartMenuFeedChar, DuetStartMenuHandleMouse, DuetStartMenuWheel,
//       DuetStartMenuTakePendingAction, DuetStartMenuNeedsRemoteLine
//   kernel/core/boot_tasks.cpp                ExecuteQuickLaunchActionOnItsLine,
//       ExecuteAeroStartActionOnItsLine
//   kernel/drivers/video/menu.cpp             the classic popup menu: MenuOpen,
//       MenuOpenWindow, MenuOpenSubmenu, MenuPopSubmenu, MenuClose,
//       MenuItemAt, MenuTrackHoverAt, MenuSetHover, MenuMoveHover,
//       MenuActivateHover, MenuFeedKey, MenuNeedsRemoteLine and their helpers
//   kernel/core/boot_tasks.cpp                DispatchBootMenuActionOnItsLine
// over the real overlay cores (quick_launcher_index.h, aero_start_menu.h,
// duet_start_menu_core.h) and
// the real OverlayLineTaint (drivers/input/input_source.h). The window
// registry, the framebuffer, the per-task channel ledger, the action
// executors and the menu dispatcher are stand-ins; they record the line they
// ran on. The menu's panel table is declared here as menu.cpp declares it.
#include "host_test_helper.h"

#include "drivers/input/input_source.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/aero_start_menu.h"
#include "drivers/video/alt_tab_hud.h"
#include "drivers/video/drive_index.h"
#include "drivers/video/duet_start_menu.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/menu.h"
#include "drivers/video/menu_layout.h"
#include "drivers/video/quick_launcher.h"
#include "drivers/video/start_menu_apps.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "security/auth.h"
#include "security/login.h"
#include "subsystems/win32/window_syscall.h"

#include <cstring>
#include <string>

namespace
{
// The one task's line in the stand-in channel ledger.
bool g_bound_remote = false;
bool g_bind_fails = false;
// TrackPopupMenu completions the menu dispatch delivered to ring 3.
duetos::u32 g_track_popup_completes = 0;
duetos::u32 g_track_popup_result = 0;
// Shell chrome reserves MenuOpen / MenuOpenSubmenu clamp against. Zero unless
// a clamp case sets them, so the line-taint cases keep the raw anchors.
duetos::u32 g_taskbar_height = 0;
duetos::u32 g_top_strip_height = 0;
} // namespace

namespace duetos::subsystems::win32
{
void TrackPopupCompleteFromKernel(u32 action_id)
{
    ++g_track_popup_completes;
    g_track_popup_result = action_id;
}
} // namespace duetos::subsystems::win32

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
AuthChannel DesktopInputChannel()
{
    return g_bound_remote ? AuthChannel::Remote : AuthChannel::Local;
}

// The start menu shows the signed-in name; display only.
const char* AuthCurrentUserName()
{
    return "tester";
}

DesktopInputLine::DesktopInputLine(bool remote) : task_id_(0), bound_(false), ok_(true)
{
    if (!remote)
    {
        return;
    }
    if (g_bind_fails || g_bound_remote)
    {
        ok_ = false;
        return;
    }
    g_bound_remote = true;
    bound_ = true;
}

DesktopInputLine::~DesktopInputLine()
{
    if (bound_)
    {
        g_bound_remote = false;
    }
}
} // namespace duetos::core

namespace duetos::drivers::input
{
// The kernel definition (security/login.cpp) reads the same ledger.
InputSource CurrentDesktopInputSource()
{
    return g_bound_remote ? InputSource::Remote : InputSource::Local;
}
} // namespace duetos::drivers::input

namespace duetos::drivers::video
{
u32 WindowRegistryCount()
{
    return 0u;
}
WindowHandle WindowActive()
{
    return kWindowInvalid;
}
bool WindowIsAlive(WindowHandle)
{
    return false;
}
const char* WindowTitle(WindowHandle)
{
    return "";
}
u32 WindowPublicHandle(WindowHandle)
{
    return 0u;
}
bool WindowIsVisible(WindowHandle)
{
    return false;
}
bool WindowHiddenByShowDesktop(WindowHandle)
{
    return false;
}
void StartMenuAppsAppendTo(MenuItem*, u32*, u32) {}
// Both search overlays list a hidden window only when it is minimized or a
// ring-3 program's, and add the main drive's names. No window is registered
// here and the drive index is empty; test_shell_overlay_handover.cpp covers
// both.
u64 WindowOwnerPid(WindowHandle)
{
    return 0u;
}
bool AltTabHudIsMinimized(u32)
{
    return false;
}
const DriveIndex& DriveIndexPublished()
{
    static const DriveIndex empty{};
    return empty;
}
void FramebufferDropSnapshot() {}
u32 TaskbarHeight()
{
    return g_taskbar_height;
}
u32 ShellTopStripHeight() noexcept
{
    return g_top_strip_height;
}
FramebufferInfo FramebufferGet()
{
    FramebufferInfo fb{};
    fb.width = 1024u;
    fb.height = 768u;
    return fb;
}

namespace
{
// quick_launcher.cpp state.
QuickLauncherCoreState g_launcher{};
u8 g_launcher_open_atomic = 0u;
input::OverlayLineTaint g_launcher_line{};
#include "l07_ql_sync_open_atomic.inc"

// aero_start_menu.cpp state.
AeroStartMenuState g_state{};
bool g_initialized = false;
u32 g_anchor_x = 10u;
AeroStartMenuLayout g_last_layout{};
input::OverlayLineTaint g_menu_line{};
void EnsureInitialized()
{
    if (!g_initialized)
    {
        g_state.ResetDefaults();
        g_initialized = true;
    }
}
AeroStartMenuLayout CurrentLayout()
{
    return {};
}

// duet_start_menu.cpp state. The layout is the default desktop's: a
// 1024x768 framebuffer with the island's Start cell at (124, 718).
DuetStartMenuState g_duet{};
u8 g_duet_open_atomic = 0u;
input::OverlayLineTaint g_duet_line{};
DuetStartLayout DuetLayoutNow()
{
    return ComputeDuetStartLayout(1024u, 768u, 124u, 712u, 40u, 0u, g_duet.Searching());
}
#include "l07_ds_sync_open.inc"
#include "l07_ds_after_input.inc"

// menu.cpp state and layout constants (geometry itself is menu_layout.h).
constexpr u32 kMaxItems = kMenuMaxItemsPerPanel;
constexpr u32 kMenuWidth = kMenuPanelWidth;
struct Panel
{
    MenuItem items[kMaxItems];
    u32 count;
    u32 anchor_x;
    u32 anchor_y;
    i32 hovered_row;
    i32 open_row;
};
Panel g_panels[kMenuMaxStack] = {};
u32 g_panel_depth = 0;
u32 g_context = 0;
u32 g_window_identity = 0;
MenuCancelFn g_cancel_notify = nullptr;
input::OverlayLineTaint g_popup_line{};
#include "l07_menu_panel_height_for.inc"
#include "l07_menu_item_is_activatable.inc"
#include "l07_menu_panel_at.inc"
#include "l07_menu_row_in_panel.inc"
#include "l07_menu_hover_signature.inc"
} // namespace

// The kernel one initialises the menu state before it rescans /APPS.
void AeroStartMenuRefreshUserApps()
{
    EnsureInitialized();
}

#include "l07_ql_open.inc"
#include "l07_ql_open_palette.inc"
#include "l07_ql_feed_key.inc"
#include "l07_ql_feed_char.inc"
#include "l07_ql_take_pending.inc"
#include "l07_ql_needs_remote_line.inc"

#include "l07_as_open.inc"
#include "l07_as_is_open.inc"
#include "l07_as_feed_key.inc"
#include "l07_as_feed_char.inc"
#include "l07_as_take_pending.inc"
#include "l07_as_needs_remote_line.inc"

#include "l07_ds_open.inc"
#include "l07_ds_is_open.inc"
#include "l07_ds_handle_mouse.inc"
#include "l07_ds_wheel.inc"
#include "l07_ds_feed_key.inc"
#include "l07_ds_feed_char.inc"
#include "l07_ds_take_pending.inc"
#include "l07_ds_needs_remote_line.inc"

#include "l07_menu_open.inc"
#include "l07_menu_open_window.inc"
#include "l07_menu_open_submenu.inc"
#include "l07_menu_pop_submenu.inc"
#include "l07_menu_stack_depth.inc"
#include "l07_menu_context.inc"
#include "l07_menu_window_identity.inc"
#include "l07_menu_set_cancel_notify.inc"
#include "l07_menu_close_after_pick.inc"
#include "l07_menu_close.inc"
#include "l07_menu_needs_remote_line.inc"
#include "l07_menu_is_open.inc"
#include "l07_menu_item_at.inc"
#include "l07_menu_track_hover_at.inc"
#include "l07_menu_set_hover.inc"
#include "l07_menu_move_hover.inc"
#include "l07_menu_activate_hover.inc"
#include "l07_menu_feed_key.inc"
} // namespace duetos::drivers::video

namespace duetos::core
{
namespace
{
u32 g_quick_execs = 0;
u32 g_quick_local_execs = 0;
AuthChannel g_quick_exec_line = AuthChannel::Local;
std::string g_quick_exec_label;
u32 g_start_execs = 0;
u32 g_start_local_execs = 0;
AuthChannel g_start_exec_line = AuthChannel::Local;

// Stand-in for boot_tasks.cpp ExecuteQuickLaunchAction: record the line the
// action runs on (the real one feeds a RunShellCommand label to the shell).
void ExecuteQuickLaunchAction(const duetos::drivers::video::QuickLaunchAction& act)
{
    ++g_quick_execs;
    g_quick_exec_line = DesktopInputChannel();
    g_quick_exec_label = act.label;
    if (g_quick_exec_line == AuthChannel::Local)
    {
        ++g_quick_local_execs;
    }
}

// Stand-in for boot_tasks.cpp ExecuteAeroStartAction: record the line, and
// open the palette with the typed query as the real OpenCommandPalette case
// does.
void ExecuteAeroStartAction(const duetos::drivers::video::AeroStartAction& act)
{
    ++g_start_execs;
    g_start_exec_line = DesktopInputChannel();
    if (g_start_exec_line == AuthChannel::Local)
    {
        ++g_start_local_execs;
    }
    if (act.kind == duetos::drivers::video::AeroStartActionKind::OpenCommandPalette)
    {
        duetos::drivers::video::QuickLauncherOpenPalette(act.label);
    }
}

#include "l07_exec_quick_on_its_line.inc"
#include "l07_exec_start_on_its_line.inc"

u32 g_menu_execs = 0;
u32 g_menu_local_execs = 0;
u32 g_menu_action = 0;
u32 g_menu_ctx = 0;
u32 g_menu_window = 0;
u32 g_menu_shutdowns = 0;
AuthChannel g_menu_exec_line = AuthChannel::Local;

// Stand-in for boot_tasks.cpp DispatchBootMenuAction: the TrackPopupMenu
// branch as the real one has it, then record the line the action runs on.
// Action 41 (SHUT DOWN) models MenuShutdown: AuthLocalConsoleMayPower passes
// only on the Local line.
void DispatchBootMenuAction(duetos::u32 action, duetos::u32 ctx, duetos::u32 window_identity)
{
    if (ctx == duetos::subsystems::win32::kTrackPopupSentinelCtx)
    {
        duetos::subsystems::win32::TrackPopupCompleteFromKernel(action);
        return;
    }
    ++g_menu_execs;
    g_menu_action = action;
    g_menu_ctx = ctx;
    g_menu_window = window_identity;
    g_menu_exec_line = DesktopInputChannel();
    if (g_menu_exec_line == AuthChannel::Local)
    {
        ++g_menu_local_execs;
        if (action == 41u)
        {
            ++g_menu_shutdowns;
        }
    }
}

#include "l07_dispatch_menu_on_its_line.inc"
} // namespace
} // namespace duetos::core

namespace
{
using duetos::u32;
using duetos::core::AuthChannel;
using duetos::drivers::input::InputSource;
using duetos::drivers::input::OverlayLineTaint;
namespace video = duetos::drivers::video;
namespace core = duetos::core;

void ResetAll()
{
    g_bound_remote = false;
    g_bind_fails = false;
    core::g_quick_execs = 0;
    core::g_quick_local_execs = 0;
    core::g_quick_exec_line = AuthChannel::Local;
    core::g_quick_exec_label.clear();
    core::g_start_execs = 0;
    core::g_start_local_execs = 0;
    core::g_start_exec_line = AuthChannel::Local;
    core::g_menu_execs = 0;
    core::g_menu_local_execs = 0;
    core::g_menu_action = 0;
    core::g_menu_ctx = 0;
    core::g_menu_window = 0;
    core::g_menu_shutdowns = 0;
    core::g_menu_exec_line = AuthChannel::Local;
    g_track_popup_completes = 0;
    g_track_popup_result = 0;
    g_taskbar_height = 0;
    g_top_strip_height = 0;
    video::MenuClose();
}

// One key event the kbd reader dispatches to the open launcher: the reader
// binds the Remote line around a Remote event (core::DesktopInputLine), feeds
// the key, takes the pending action with its line, and runs it after the
// event's own line scope is still open (boot_tasks.cpp KbdReaderTask).
void LauncherKey(bool remote, duetos::u16 code)
{
    core::DesktopInputLine line(remote);
    EXPECT_TRUE(line.ok());
    bool consumed = video::QuickLauncherFeedKey(code, 0);
    if (!consumed && code >= 0x20 && code <= 0x7E)
    {
        consumed = video::QuickLauncherFeedChar(static_cast<char>(code));
    }
    (void)consumed;
    const video::QuickLaunchAction pending = video::QuickLauncherTakePendingAction();
    const bool pending_remote = video::QuickLauncherNeedsRemoteLine();
    if (pending.IsValid())
    {
        core::ExecuteQuickLaunchActionOnItsLine(pending, pending_remote);
    }
}

void LauncherType(bool remote, const char* text)
{
    for (const char* c = text; *c != '\0'; ++c)
    {
        LauncherKey(remote, static_cast<duetos::u16>(*c));
    }
}

void OpenPaletteFrom(bool remote)
{
    core::DesktopInputLine line(remote);
    EXPECT_TRUE(line.ok());
    video::QuickLauncherOpenPalette();
}

// Same for the Aero start menu.
void StartMenuKey(bool remote, duetos::u16 code)
{
    core::DesktopInputLine line(remote);
    EXPECT_TRUE(line.ok());
    bool consumed = video::AeroStartMenuFeedKey(code);
    if (!consumed && code >= 0x20 && code <= 0x7E)
    {
        consumed = video::AeroStartMenuFeedChar(static_cast<char>(code));
    }
    (void)consumed;
    const video::AeroStartAction pending = video::AeroStartMenuTakePendingAction();
    const bool pending_remote = video::AeroStartMenuNeedsRemoteLine();
    if (pending.IsValid())
    {
        core::ExecuteAeroStartActionOnItsLine(pending, pending_remote);
    }
}

void StartMenuType(bool remote, const char* text)
{
    for (const char* c = text; *c != '\0'; ++c)
    {
        StartMenuKey(remote, static_cast<duetos::u16>(*c));
    }
}

void OpenStartMenuFrom(bool remote)
{
    core::DesktopInputLine line(remote);
    EXPECT_TRUE(line.ok());
    video::AeroStartMenuOpen(10u);
}

void TestTaintRule()
{
    OverlayLineTaint t{};
    EXPECT_FALSE(t.NeedsRemoteLine());
    t.Feed(InputSource::Local);
    EXPECT_FALSE(t.NeedsRemoteLine());
    t.Feed(InputSource::Remote);
    EXPECT_TRUE(t.NeedsRemoteLine());
    t.Feed(InputSource::Local); // later Local input does not clean it
    EXPECT_TRUE(t.NeedsRemoteLine());
    t.Open(InputSource::Local); // only a fresh Local open does
    EXPECT_FALSE(t.NeedsRemoteLine());
    t.Open(InputSource::Remote);
    EXPECT_TRUE(t.NeedsRemoteLine());
}

// The control: a command typed and submitted at the machine runs as Local.
void TestLocalQueryRunsLocal()
{
    ResetAll();
    OpenPaletteFrom(false);
    LauncherType(false, ">reboot");
    EXPECT_EQ(core::g_quick_execs, 0u);
    LauncherKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_TRUE(core::g_quick_exec_label == ">reboot");
    EXPECT_TRUE(core::g_quick_exec_line == AuthChannel::Local);
    EXPECT_FALSE(g_bound_remote);
}

// The reported path: the Remote client types the command, a Local Enter
// submits it. It must run on the Remote line, never as the console.
void TestRemoteQueryLocalEnterRunsRemote()
{
    ResetAll();
    OpenPaletteFrom(false);
    LauncherType(true, ">reboot");
    EXPECT_TRUE(video::QuickLauncherNeedsRemoteLine());
    LauncherKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_TRUE(core::g_quick_exec_label == ">reboot");
    EXPECT_TRUE(core::g_quick_exec_line == AuthChannel::Remote);
    EXPECT_EQ(core::g_quick_local_execs, 0u);
    EXPECT_FALSE(g_bound_remote); // the bind ended with the action

    // One Remote character among Local ones is enough.
    ResetAll();
    OpenPaletteFrom(false);
    LauncherType(false, ">reboo");
    LauncherType(true, "t");
    LauncherKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_EQ(core::g_quick_local_execs, 0u);

    // So is a Remote navigation key (it moves the selection).
    ResetAll();
    OpenPaletteFrom(false);
    LauncherType(false, ">reboot");
    LauncherKey(true, video::kQuickKeyArrowDown);
    LauncherKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_EQ(core::g_quick_local_execs, 0u);

    // And a palette the Remote client opened.
    ResetAll();
    OpenPaletteFrom(true);
    LauncherType(false, ">reboot");
    LauncherKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_EQ(core::g_quick_local_execs, 0u);
}

// No line to run on: the action is dropped, not run as Local.
void TestBindFailureDropsAction()
{
    ResetAll();
    OpenPaletteFrom(false);
    LauncherType(true, ">reboot");
    g_bind_fails = true;
    LauncherKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 0u);
    EXPECT_FALSE(g_bound_remote);
}

// The mark belongs to one opening: the next Local open starts clean.
void TestNextLocalOpenIsClean()
{
    ResetAll();
    OpenPaletteFrom(false);
    LauncherType(true, ">reboot");
    LauncherKey(true, video::kQuickKeyEnter); // Remote runs its own command as Remote
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_TRUE(core::g_quick_exec_line == AuthChannel::Remote);

    ResetAll();
    OpenPaletteFrom(false);
    EXPECT_FALSE(video::QuickLauncherNeedsRemoteLine());
    LauncherType(false, ">uptime");
    LauncherKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_TRUE(core::g_quick_exec_line == AuthChannel::Local);
}

// Start menu search typed by the Remote client, Local Enter: the action runs
// on the Remote line, so the palette it opens with that text is marked, and
// the Local Enter that then runs the command runs it as Remote.
void TestStartMenuSearchCarriesItsLine()
{
    ResetAll();
    OpenStartMenuFrom(false);
    EXPECT_TRUE(video::AeroStartMenuIsOpen());
    StartMenuType(true, ">reboot");
    EXPECT_TRUE(video::AeroStartMenuNeedsRemoteLine());
    StartMenuKey(false, video::kAeroStartKeyEnter);
    EXPECT_EQ(core::g_start_execs, 1u);
    EXPECT_TRUE(core::g_start_exec_line == AuthChannel::Remote);
    EXPECT_EQ(core::g_start_local_execs, 0u);
    EXPECT_TRUE(video::QuickLauncherNeedsRemoteLine());
    EXPECT_FALSE(g_bound_remote);
    LauncherKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_TRUE(core::g_quick_exec_label == ">reboot");
    EXPECT_EQ(core::g_quick_local_execs, 0u);

    // The control: an all-Local start menu search stays Local.
    ResetAll();
    OpenStartMenuFrom(false);
    StartMenuType(false, ">reboot");
    StartMenuKey(false, video::kAeroStartKeyEnter);
    EXPECT_EQ(core::g_start_execs, 1u);
    EXPECT_TRUE(core::g_start_exec_line == AuthChannel::Local);
    EXPECT_FALSE(video::QuickLauncherNeedsRemoteLine());

    // Bind failure drops the start menu action too.
    ResetAll();
    OpenStartMenuFrom(false);
    StartMenuType(true, ">reboot");
    g_bind_fails = true;
    StartMenuKey(false, video::kAeroStartKeyEnter);
    EXPECT_EQ(core::g_start_execs, 0u);
}

// ---------------------------------------------------------------------------
// The Duet start menu (every theme but Duet Aero). Its actions are
// QuickLaunchActions and run through ExecuteQuickLaunchActionOnItsLine.
// ---------------------------------------------------------------------------

// One key event the kbd reader dispatches to the open Duet start menu
// (boot_tasks.cpp KbdReaderTask "Duet start menu").
void DuetKey(bool remote, duetos::u16 code)
{
    core::DesktopInputLine line(remote);
    EXPECT_TRUE(line.ok());
    bool consumed = video::DuetStartMenuFeedKey(code, 0);
    if (!consumed && code >= 0x20 && code <= 0x7E)
    {
        consumed = video::DuetStartMenuFeedChar(static_cast<char>(code));
    }
    (void)consumed;
    const video::QuickLaunchAction pending = video::DuetStartMenuTakePendingAction();
    const bool pending_remote = video::DuetStartMenuNeedsRemoteLine();
    if (pending.IsValid())
    {
        core::ExecuteQuickLaunchActionOnItsLine(pending, pending_remote);
    }
}

void DuetType(bool remote, const char* text)
{
    for (const char* c = text; *c != '\0'; ++c)
    {
        DuetKey(remote, static_cast<duetos::u16>(*c));
    }
}

// One mouse packet: the hover track every packet gets, then the press
// branch (boot_tasks.cpp MouseReaderTask).
void DuetMouse(bool remote, u32 x, u32 y, bool press)
{
    core::DesktopInputLine line(remote);
    EXPECT_TRUE(line.ok());
    if (!video::DuetStartMenuIsOpen())
    {
        return;
    }
    (void)video::DuetStartMenuHandleMouse(x, y, false);
    if (!press)
    {
        return;
    }
    (void)video::DuetStartMenuHandleMouse(x, y, true);
    const video::QuickLaunchAction pending = video::DuetStartMenuTakePendingAction();
    const bool pending_remote = video::DuetStartMenuNeedsRemoteLine();
    if (pending.IsValid())
    {
        core::ExecuteQuickLaunchActionOnItsLine(pending, pending_remote);
    }
}

void OpenDuetFrom(bool remote)
{
    core::DesktopInputLine line(remote);
    EXPECT_TRUE(line.ok());
    video::DuetStartMenuOpen();
}

video::DuetStartLayout DuetHomeLayout()
{
    return video::ComputeDuetStartLayout(1024u, 768u, 124u, 712u, 40u, 0u, false);
}

// The control: opened, typed and submitted at the machine, it runs Local.
void TestDuetStartLocalRunsLocal()
{
    ResetAll();
    OpenDuetFrom(false);
    EXPECT_TRUE(video::DuetStartMenuIsOpen());
    EXPECT_FALSE(video::DuetStartMenuNeedsRemoteLine());
    DuetType(false, ">reboot");
    EXPECT_EQ(core::g_quick_execs, 0u);
    DuetKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_TRUE(core::g_quick_exec_label == ">reboot");
    EXPECT_TRUE(core::g_quick_exec_line == AuthChannel::Local);
    EXPECT_FALSE(video::DuetStartMenuIsOpen());
    EXPECT_FALSE(g_bound_remote);
}

// The Remote client types, the console presses Enter: the action must run
// on the Remote line. One Remote character, one Remote arrow, or a Remote
// open is enough.
void TestDuetStartRemoteInputLocalEnterRunsRemote()
{
    ResetAll();
    OpenDuetFrom(false);
    DuetType(true, ">reboot");
    EXPECT_TRUE(video::DuetStartMenuNeedsRemoteLine());
    DuetKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_TRUE(core::g_quick_exec_label == ">reboot");
    EXPECT_TRUE(core::g_quick_exec_line == AuthChannel::Remote);
    EXPECT_EQ(core::g_quick_local_execs, 0u);
    EXPECT_FALSE(g_bound_remote); // the bind ended with the action

    ResetAll();
    OpenDuetFrom(false);
    DuetType(false, ">reboo");
    DuetType(true, "t");
    DuetKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_EQ(core::g_quick_local_execs, 0u);

    // A Remote arrow moves the selection the Local Enter then fires
    // (home view: from the pinned grid to another tile).
    ResetAll();
    OpenDuetFrom(false);
    DuetKey(true, video::kAeroStartKeyArrowRight);
    DuetKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_EQ(core::g_quick_local_execs, 0u);

    // A menu the Remote client opened.
    ResetAll();
    OpenDuetFrom(true);
    DuetType(false, "calc");
    DuetKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_EQ(core::g_quick_local_execs, 0u);

    // The power section is no exception: Remote walks to Shut down, the
    // console presses Enter.
    ResetAll();
    OpenDuetFrom(false);
    DuetKey(true, video::kQuickKeyTab);
    DuetKey(true, video::kQuickKeyTab);
    for (u32 i = 0; i + 1u < video::kDuetStartPowerCount; ++i)
    {
        DuetKey(true, video::kAeroStartKeyArrowRight);
    }
    DuetKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_TRUE(core::g_quick_exec_label == "Shut down");
    EXPECT_TRUE(core::g_quick_exec_line == AuthChannel::Remote);
    EXPECT_EQ(core::g_quick_local_execs, 0u);
}

// The pointer stages a target as well: a Remote hover that moves the
// highlight marks the menu, one that leaves it where it was does not, and
// a Remote wheel that scrolls the list does.
void TestDuetStartRemotePointer()
{
    const video::DuetStartLayout lay = DuetHomeLayout();
    const video::DuetStartRect& tile0 = lay.pinned[0];
    const video::DuetStartRect& tile3 = lay.pinned[3];

    // Local hover puts the highlight on tile 3; a Remote pointer resting on
    // the same tile changes nothing, so a Local click stays Local.
    ResetAll();
    OpenDuetFrom(false);
    DuetMouse(false, tile3.x + 5u, tile3.y + 5u, false);
    DuetMouse(true, tile3.x + 9u, tile3.y + 9u, false);
    EXPECT_FALSE(video::DuetStartMenuNeedsRemoteLine());
    DuetMouse(false, tile3.x + 5u, tile3.y + 5u, true);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_TRUE(core::g_quick_exec_line == AuthChannel::Local);

    // Remote moves the highlight to another tile; the console's Enter then
    // launches what Remote chose: it runs Remote.
    ResetAll();
    OpenDuetFrom(false);
    DuetMouse(true, tile3.x + 5u, tile3.y + 5u, false);
    EXPECT_TRUE(video::DuetStartMenuNeedsRemoteLine());
    DuetKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_EQ(core::g_quick_local_execs, 0u);

    // A Remote click runs Remote.
    ResetAll();
    OpenDuetFrom(false);
    DuetMouse(true, tile0.x + 5u, tile0.y + 5u, true);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_TRUE(core::g_quick_exec_line == AuthChannel::Remote);
    EXPECT_FALSE(g_bound_remote);

    // A Remote wheel scrolls the app list under the console's pointer.
    ResetAll();
    OpenDuetFrom(false);
    {
        core::DesktopInputLine line(true);
        EXPECT_TRUE(video::DuetStartMenuWheel(-1));
    }
    EXPECT_TRUE(video::DuetStartMenuNeedsRemoteLine());
    DuetMouse(false, lay.rows[0].x + 30u, lay.rows[0].y + 5u, true);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_EQ(core::g_quick_local_execs, 0u);
}

// No line to run on: the action is dropped. The mark belongs to one
// opening, and a launch a Remote line touched is not "recently used".
void TestDuetStartBindFailureNextOpenAndRecents()
{
    ResetAll();
    OpenDuetFrom(false);
    DuetType(true, ">reboot");
    g_bind_fails = true;
    DuetKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 0u);
    EXPECT_FALSE(g_bound_remote);

    // Remote launches Hex Viewer through the menu; the next Local-only
    // open is clean and does not list it under Recent.
    ResetAll();
    const u32 recents_before = video::g_duet.RecentCount();
    OpenDuetFrom(true);
    DuetType(true, "hex viewer");
    DuetKey(true, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_TRUE(core::g_quick_exec_line == AuthChannel::Remote);

    ResetAll();
    OpenDuetFrom(false);
    EXPECT_FALSE(video::DuetStartMenuNeedsRemoteLine());
    EXPECT_EQ(video::g_duet.RecentCount(), recents_before);
    DuetType(false, "clock");
    DuetKey(false, video::kQuickKeyEnter);
    EXPECT_EQ(core::g_quick_execs, 1u);
    EXPECT_TRUE(core::g_quick_exec_line == AuthChannel::Local);
    // The console's own launch is remembered.
    EXPECT_EQ(video::g_duet.RecentCount(), recents_before + 1u);
}

// ---------------------------------------------------------------------------
// The classic popup menu (context menus, TrackPopupMenu).
// ---------------------------------------------------------------------------

constexpr u32 kSentinel = duetos::subsystems::win32::kTrackPopupSentinelCtx;

// window_syscall.cpp TrackPopupMenuCancelled: the menu reports a close that
// was not a pick, and the waiting TrackPopupMenu returns 0. The kernel's
// completion counts only once per popup (g_tp_completed); this stand-in
// counts every call, so the cases below see a double report.
void PopupMenuCancelled(u32 context)
{
    if (context == kSentinel)
    {
        duetos::subsystems::win32::TrackPopupCompleteFromKernel(0);
    }
}
constexpr duetos::u16 kDown = duetos::drivers::input::kKeyArrowDown;
constexpr duetos::u16 kRight = duetos::drivers::input::kKeyArrowRight;
constexpr duetos::u16 kLeft = duetos::drivers::input::kKeyArrowLeft;
constexpr duetos::u16 kEnter = duetos::drivers::input::kKeyEnter;

// A popup with the shape that matters here: a plain row, a separator and a
// submenu whose rows are the menu dispatcher's reboot (40) and shut down
// (41) actions.
const video::MenuItem kPowerItems[] = {
    {"REBOOT", 40u, 0u, nullptr, 0u},
    {"SHUT DOWN", 41u, 0u, nullptr, 0u},
};
const video::MenuItem kRootItems[] = {
    {"ABOUT", 1u, 0u, nullptr, 0u},
    {nullptr, 0u, video::kMenuItemFlagSeparator, nullptr, 0u},
    {"POWER", 0u, video::kMenuItemFlagSubmenu, kPowerItems, 2u},
};
const video::MenuItem kRowItems[] = {
    {"DELETE", 30u, 0u, nullptr, 0u},
};

// The root panel sits at (100, 100): row 0 covers y 105..132, the separator
// 133..141 and row 2 y 142..169 (menu_layout.h: 5 px padding, 28 px rows,
// a 9 px separator, 240 px wide).
constexpr u32 kMenuX = 150u;
constexpr u32 kRow0Y = 110u;
constexpr u32 kRow0OtherY = 118u;
constexpr u32 kRow2Y = 150u;

void OpenMenuFrom(bool remote, const video::MenuItem* items, u32 count, u32 ctx)
{
    core::DesktopInputLine line(remote);
    EXPECT_TRUE(line.ok());
    video::MenuOpen(items, count, 100u, 100u, ctx);
    if (ctx == kSentinel)
    {
        // DoWinTrackPopup names itself as the one waiting for this menu.
        video::MenuSetCancelNotify(&PopupMenuCancelled);
    }
}

// One key event the kbd reader dispatches to the open menu (boot_tasks.cpp
// KbdReaderTask "Menu navigation").
void MenuKey(bool remote, duetos::u16 code)
{
    core::DesktopInputLine line(remote);
    EXPECT_TRUE(line.ok());
    const u32 ctx_before = video::MenuContext();
    const u32 window_identity_before = video::MenuWindowIdentity();
    const u32 fired = video::MenuFeedKey(code);
    const bool menu_remote = video::MenuNeedsRemoteLine();
    const bool still_open = video::MenuIsOpen();
    if (fired != 0)
    {
        video::MenuCloseAfterPick();
        core::DispatchBootMenuActionOnItsLine(fired, ctx_before, window_identity_before, menu_remote);
    }
    else if (!still_open && ctx_before == kSentinel)
    {
        duetos::subsystems::win32::TrackPopupCompleteFromKernel(0);
    }
}

// One mouse packet the mouse reader dispatches: the hover track every packet
// gets, then the press branch (boot_tasks.cpp MouseReaderTask).
void MenuMouse(bool remote, u32 x, u32 y, bool press)
{
    core::DesktopInputLine line(remote);
    EXPECT_TRUE(line.ok());
    (void)video::MenuTrackHoverAt(x, y);
    if (!press || !video::MenuIsOpen())
    {
        return;
    }
    const u32 ctx = video::MenuContext();
    const u32 window_identity = video::MenuWindowIdentity();
    const u32 prev_depth = video::MenuStackDepth();
    const u32 action = video::MenuItemAt(x, y);
    const bool menu_remote = video::MenuNeedsRemoteLine();
    const u32 new_depth = video::MenuStackDepth();
    if (new_depth > prev_depth)
    {
        return;
    }
    if (action != 0)
        video::MenuCloseAfterPick();
    else
        video::MenuClose();
    if (action != 0)
    {
        core::DispatchBootMenuActionOnItsLine(action, ctx, window_identity, menu_remote);
    }
    else if (ctx == kSentinel)
    {
        duetos::subsystems::win32::TrackPopupCompleteFromKernel(0);
    }
}

// ABOUT -> POWER -> (submenu) REBOOT -> SHUT DOWN.
void NavigateToShutDown(bool remote)
{
    MenuKey(remote, kDown);
    MenuKey(remote, kRight);
    MenuKey(remote, kDown);
}

// The control: a menu opened, navigated and fired at the machine runs Local.
void TestLocalMenuRunsLocal()
{
    ResetAll();
    OpenMenuFrom(false, kRootItems, 3u, 0u);
    NavigateToShutDown(false);
    EXPECT_FALSE(video::MenuNeedsRemoteLine());
    EXPECT_EQ(core::g_menu_execs, 0u);
    MenuKey(false, kEnter);
    EXPECT_EQ(core::g_menu_execs, 1u);
    EXPECT_EQ(core::g_menu_action, 41u);
    EXPECT_TRUE(core::g_menu_exec_line == AuthChannel::Local);
    EXPECT_EQ(core::g_menu_shutdowns, 1u);
    EXPECT_FALSE(video::MenuIsOpen());
    EXPECT_FALSE(g_bound_remote);
}

// The reported path: the Remote client opens a menu and arrows to
// POWER > SHUT DOWN; the next Local Enter fires it. It must run on the Remote
// line (the admin check refuses), never as the console.
void TestRemoteStagedMenuLocalEnterRunsRemote()
{
    ResetAll();
    OpenMenuFrom(true, kRootItems, 3u, 0u);
    NavigateToShutDown(true);
    EXPECT_TRUE(video::MenuNeedsRemoteLine());
    MenuKey(false, kEnter);
    EXPECT_EQ(core::g_menu_execs, 1u);
    EXPECT_EQ(core::g_menu_action, 41u);
    EXPECT_TRUE(core::g_menu_exec_line == AuthChannel::Remote);
    EXPECT_EQ(core::g_menu_local_execs, 0u);
    EXPECT_EQ(core::g_menu_shutdowns, 0u);
    EXPECT_FALSE(g_bound_remote); // the bind ended with the action

    // A menu the Remote client only opened: Local navigation does not clean it.
    ResetAll();
    OpenMenuFrom(true, kRootItems, 3u, 0u);
    NavigateToShutDown(false);
    MenuKey(false, kEnter);
    EXPECT_EQ(core::g_menu_execs, 1u);
    EXPECT_EQ(core::g_menu_local_execs, 0u);
    EXPECT_EQ(core::g_menu_shutdowns, 0u);

    // One Remote navigation key in a Local menu is enough.
    ResetAll();
    OpenMenuFrom(false, kRootItems, 3u, 0u);
    MenuKey(false, kDown);
    MenuKey(false, kRight);
    MenuKey(true, kDown);
    MenuKey(false, kEnter);
    EXPECT_EQ(core::g_menu_execs, 1u);
    EXPECT_EQ(core::g_menu_action, 41u);
    EXPECT_EQ(core::g_menu_local_execs, 0u);

    // So is a Remote Left that pops the submenu the console opened.
    ResetAll();
    OpenMenuFrom(false, kRootItems, 3u, 0u);
    MenuKey(false, kDown);
    MenuKey(false, kRight);
    EXPECT_EQ(video::MenuStackDepth(), 2u);
    EXPECT_FALSE(video::MenuNeedsRemoteLine());
    MenuKey(true, kLeft);
    EXPECT_EQ(video::MenuStackDepth(), 1u);
    EXPECT_TRUE(video::MenuNeedsRemoteLine());

    // Remote opens and fires its own menu: it runs as Remote too.
    ResetAll();
    OpenMenuFrom(true, kRootItems, 3u, 0u);
    NavigateToShutDown(true);
    MenuKey(true, kEnter);
    EXPECT_EQ(core::g_menu_execs, 1u);
    EXPECT_TRUE(core::g_menu_exec_line == AuthChannel::Remote);
    EXPECT_EQ(core::g_menu_shutdowns, 0u);
    EXPECT_FALSE(g_bound_remote);
}

// The pointer stages a row as well: a Remote hover that moves the highlight
// marks the menu; one that leaves it where the console put it does not.
void TestRemoteHoverMarksOnlyWhenItMovesTheHighlight()
{
    ResetAll();
    OpenMenuFrom(false, kRootItems, 3u, 0u); // highlight starts on row 0
    MenuMouse(true, kMenuX, kRow0Y, false);
    MenuMouse(true, kMenuX, kRow0OtherY, false);
    EXPECT_FALSE(video::MenuNeedsRemoteLine());
    MenuKey(false, kEnter);
    EXPECT_EQ(core::g_menu_execs, 1u);
    EXPECT_EQ(core::g_menu_action, 1u);
    EXPECT_TRUE(core::g_menu_exec_line == AuthChannel::Local);

    ResetAll();
    OpenMenuFrom(false, kRootItems, 3u, 0u);
    MenuMouse(true, kMenuX, kRow2Y, false); // Remote moves the highlight to POWER
    EXPECT_TRUE(video::MenuNeedsRemoteLine());
    MenuKey(false, kRight);
    MenuKey(false, kDown);
    MenuKey(false, kEnter);
    EXPECT_EQ(core::g_menu_execs, 1u);
    EXPECT_EQ(core::g_menu_action, 41u);
    EXPECT_EQ(core::g_menu_local_execs, 0u);
    EXPECT_EQ(core::g_menu_shutdowns, 0u);

    // A Remote pointer that clears the highlight (outside every panel).
    ResetAll();
    OpenMenuFrom(false, kRootItems, 3u, 0u);
    MenuMouse(true, 900u, 700u, false);
    EXPECT_TRUE(video::MenuNeedsRemoteLine());

    // A Remote click that opens the submenu.
    ResetAll();
    OpenMenuFrom(false, kRootItems, 3u, 0u);
    MenuMouse(false, kMenuX, kRow2Y, false);
    EXPECT_FALSE(video::MenuNeedsRemoteLine());
    MenuMouse(true, kMenuX, kRow2Y, true);
    EXPECT_EQ(video::MenuStackDepth(), 2u);
    EXPECT_TRUE(video::MenuNeedsRemoteLine());
    MenuKey(false, kEnter); // REBOOT, the submenu's first row
    EXPECT_EQ(core::g_menu_execs, 1u);
    EXPECT_EQ(core::g_menu_action, 40u);
    EXPECT_EQ(core::g_menu_local_execs, 0u);

    // The direct hover poke counts like any other feed.
    ResetAll();
    OpenMenuFrom(false, kRootItems, 3u, 0u);
    {
        core::DesktopInputLine line(true);
        video::MenuSetHover(0, 2);
    }
    EXPECT_TRUE(video::MenuNeedsRemoteLine());
}

// A context menu the Remote client opened carries a Remote-chosen target
// (the Files row index, the window): a Local click on its row runs Remote.
void TestRemoteContextMenuLocalClickRunsRemote()
{
    ResetAll();
    OpenMenuFrom(true, kRowItems, 1u, 7u);
    MenuMouse(false, kMenuX, kRow0Y, true);
    EXPECT_EQ(core::g_menu_execs, 1u);
    EXPECT_EQ(core::g_menu_action, 30u);
    EXPECT_EQ(core::g_menu_ctx, 7u);
    EXPECT_TRUE(core::g_menu_exec_line == AuthChannel::Remote);
    EXPECT_EQ(core::g_menu_local_execs, 0u);
    EXPECT_FALSE(g_bound_remote);

    // Window menus keep their identity next to the mark.
    ResetAll();
    {
        core::DesktopInputLine line(true);
        video::MenuOpenWindow(kRowItems, 1u, 100u, 100u, 3u, 0x51u);
    }
    MenuKey(false, kEnter);
    EXPECT_EQ(core::g_menu_execs, 1u);
    EXPECT_EQ(core::g_menu_window, 0x51u);
    EXPECT_EQ(core::g_menu_local_execs, 0u);

    // The control: the console's own context menu, clicked at the console.
    ResetAll();
    OpenMenuFrom(false, kRowItems, 1u, 7u);
    MenuMouse(false, kMenuX, kRow0Y, true);
    EXPECT_EQ(core::g_menu_execs, 1u);
    EXPECT_EQ(core::g_menu_ctx, 7u);
    EXPECT_TRUE(core::g_menu_exec_line == AuthChannel::Local);
}

// No line to run on: the action is dropped, not run as Local. The mark
// belongs to one opening: the next Local open starts clean.
void TestMenuBindFailureAndNextOpen()
{
    ResetAll();
    OpenMenuFrom(true, kRootItems, 3u, 0u);
    NavigateToShutDown(true);
    g_bind_fails = true;
    MenuKey(false, kEnter);
    EXPECT_EQ(core::g_menu_execs, 0u);
    EXPECT_EQ(core::g_menu_shutdowns, 0u);
    EXPECT_FALSE(video::MenuIsOpen());
    EXPECT_FALSE(g_bound_remote);

    ResetAll();
    OpenMenuFrom(true, kRowItems, 1u, 7u);
    g_bind_fails = true;
    MenuMouse(false, kMenuX, kRow0Y, true);
    EXPECT_EQ(core::g_menu_execs, 0u);

    // The mark outlives MenuClose (the reader reads it around the close) and
    // goes with the next Local open.
    ResetAll();
    OpenMenuFrom(true, kRootItems, 3u, 0u);
    video::MenuClose();
    EXPECT_TRUE(video::MenuNeedsRemoteLine());
    OpenMenuFrom(false, kRootItems, 3u, 0u);
    EXPECT_FALSE(video::MenuNeedsRemoteLine());
    NavigateToShutDown(false);
    MenuKey(false, kEnter);
    EXPECT_EQ(core::g_menu_execs, 1u);
    EXPECT_TRUE(core::g_menu_exec_line == AuthChannel::Local);
    EXPECT_EQ(core::g_menu_shutdowns, 1u);
}

// A TrackPopupMenu menu returns its pick to the ring-3 caller: it is always
// completed exactly once, with cancel when the staged pick could not be
// delivered on its line, so the waiting syscall never hangs.
void TestTrackPopupAlwaysCompletes()
{
    ResetAll();
    OpenMenuFrom(false, kRowItems, 1u, kSentinel);
    MenuKey(false, kEnter);
    EXPECT_EQ(g_track_popup_completes, 1u);
    EXPECT_EQ(g_track_popup_result, 30u);
    EXPECT_EQ(core::g_menu_execs, 0u);

    ResetAll();
    OpenMenuFrom(false, kRowItems, 1u, kSentinel);
    MenuMouse(true, 900u, 700u, false); // Remote clears the highlight
    MenuMouse(false, kMenuX, kRow0Y, true);
    EXPECT_EQ(g_track_popup_completes, 1u);
    EXPECT_EQ(g_track_popup_result, 30u);
    EXPECT_FALSE(g_bound_remote);

    ResetAll();
    OpenMenuFrom(false, kRowItems, 1u, kSentinel);
    MenuMouse(true, 900u, 700u, false);
    g_bind_fails = true;
    MenuMouse(false, kMenuX, kRow0Y, true);
    EXPECT_EQ(g_track_popup_completes, 1u);
    EXPECT_EQ(g_track_popup_result, 0u);
    EXPECT_EQ(core::g_menu_execs, 0u);

    // A close that no reader branch stands behind (a resolution change, the
    // start key on the Aero themes, any future caller of MenuClose) still
    // answers the popup: the menu reports it.
    ResetAll();
    OpenMenuFrom(false, kRowItems, 1u, kSentinel);
    video::MenuClose();
    EXPECT_EQ(g_track_popup_completes, 1u);
    EXPECT_EQ(g_track_popup_result, 0u);
    video::MenuClose(); // already closed: nothing more to report
    EXPECT_EQ(g_track_popup_completes, 1u);

    // Another menu opened over the popup replaces it without a pick.
    ResetAll();
    OpenMenuFrom(false, kRowItems, 1u, kSentinel);
    video::MenuOpen(kRowItems, 1u, 300u, 300u, 0u);
    EXPECT_EQ(g_track_popup_completes, 1u);
    EXPECT_EQ(g_track_popup_result, 0u);
    EXPECT_TRUE(video::MenuIsOpen());
    video::MenuClose(); // the new menu has no waiter
    EXPECT_EQ(g_track_popup_completes, 1u);

    // A pick is reported once, as the pick, never as a cancel first.
    ResetAll();
    OpenMenuFrom(false, kRowItems, 1u, kSentinel);
    MenuMouse(false, kMenuX, kRow0Y, true);
    EXPECT_EQ(g_track_popup_completes, 1u);
    EXPECT_EQ(g_track_popup_result, 30u);

    // A click beside the menu and Esc cancel. The reader branches still
    // complete the popup themselves after the menu has reported it; the
    // kernel's completion ignores the second one.
    ResetAll();
    OpenMenuFrom(false, kRowItems, 1u, kSentinel);
    MenuMouse(false, 900u, 700u, true);
    EXPECT_TRUE(g_track_popup_completes >= 1u);
    EXPECT_EQ(g_track_popup_result, 0u);
    EXPECT_FALSE(video::MenuIsOpen());
}

// Popup menus stay inside the work area: below the top strip and above the
// taskbar (plus its 4-px gap), not merely inside the framebuffer. 1024x768,
// 36-px taskbar, 28-px strip: the work area is y 28..728.
const video::MenuItem kEightItems[] = {
    {"A", 1u, 0u, nullptr, 0u}, {"B", 2u, 0u, nullptr, 0u}, {"C", 3u, 0u, nullptr, 0u}, {"D", 4u, 0u, nullptr, 0u},
    {"E", 5u, 0u, nullptr, 0u}, {"F", 6u, 0u, nullptr, 0u}, {"G", 7u, 0u, nullptr, 0u}, {"H", 8u, 0u, nullptr, 0u},
};
const video::MenuItem kTallSubRoot[] = {
    {"X", 9u, 0u, nullptr, 0u},
    {"MORE", 0u, video::kMenuItemFlagSubmenu, kEightItems, 8u},
};
const video::MenuItem kTopSubRoot[] = {
    {"MORE", 0u, video::kMenuItemFlagSubmenu, kEightItems, 8u},
};
constexpr u32 kEightH = 8u * 28u + 2u * 5u; // eight 28-px rows and 5 px above and below: 234
constexpr u32 kBottomLimit = 768u - 36u - 4u;

u32 OpenedRootY(u32 ay)
{
    video::MenuClose();
    video::MenuOpen(kEightItems, 8u, 100u, ay, 0u);
    return video::g_panels[0].anchor_y;
}

void TestMenuClampsToWorkArea()
{
    ResetAll();
    g_taskbar_height = 36u;
    g_top_strip_height = 28u;

    // Exactly fits above the taskbar: not moved.
    EXPECT_EQ(OpenedRootY(kBottomLimit - kEightH), kBottomLimit - kEightH);
    // Would cover the taskbar: flips to open upwards from the anchor.
    EXPECT_EQ(OpenedRootY(560u), 560u - kEightH);
    // Anchor inside the taskbar itself: pinned to the work-area bottom.
    EXPECT_EQ(OpenedRootY(750u), kBottomLimit - kEightH);
    // Anchor under the top strip: pushed below it; on the edge: not moved.
    EXPECT_EQ(OpenedRootY(10u), 28u);
    EXPECT_EQ(OpenedRootY(28u), 28u);
    // The right edge is still the framebuffer edge.
    video::MenuClose();
    video::MenuOpen(kEightItems, 8u, 1000u, 100u, 0u);
    EXPECT_EQ(video::g_panels[0].anchor_x, 1024u - 240u);

    // A submenu near the bottom is lifted to end at the work-area bottom.
    video::MenuClose();
    video::MenuOpen(kTallSubRoot, 2u, 100u, 700u, 0u);
    video::MenuOpenSubmenu(1u);
    EXPECT_EQ(video::MenuStackDepth(), 2u);
    EXPECT_EQ(video::g_panels[1].anchor_y, kBottomLimit - kEightH);

    // A submenu whose parent sits above the strip is pushed below it.
    g_top_strip_height = 0u;
    video::MenuClose();
    video::MenuOpen(kTopSubRoot, 1u, 100u, 5u, 0u);
    g_top_strip_height = 28u;
    video::MenuOpenSubmenu(0u);
    EXPECT_EQ(video::MenuStackDepth(), 2u);
    EXPECT_EQ(video::g_panels[1].anchor_y, 28u);
    ResetAll();
}

} // namespace

int main()
{
    TestMenuClampsToWorkArea();
    TestTaintRule();
    TestLocalQueryRunsLocal();
    TestRemoteQueryLocalEnterRunsRemote();
    TestBindFailureDropsAction();
    TestNextLocalOpenIsClean();
    TestStartMenuSearchCarriesItsLine();
    TestDuetStartLocalRunsLocal();
    TestDuetStartRemoteInputLocalEnterRunsRemote();
    TestDuetStartRemotePointer();
    TestDuetStartBindFailureNextOpenAndRecents();
    TestLocalMenuRunsLocal();
    TestRemoteStagedMenuLocalEnterRunsRemote();
    TestRemoteHoverMarksOnlyWhenItMovesTheHighlight();
    TestRemoteContextMenuLocalClickRunsRemote();
    TestMenuBindFailureAndNextOpen();
    TestTrackPopupAlwaysCompletes();
    return duetos_host_test::finish_main("l07_overlay_line");
}
