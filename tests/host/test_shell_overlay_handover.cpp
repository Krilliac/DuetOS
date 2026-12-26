// Shell overlays across a user switch, and what their window lists show.
//
// 1. Session handover. The Duet start menu, the Quick Launcher and the Aero
//    start menu take typed text and keep a selection. That state belongs to
//    the session that typed it: 'user' could open the start menu, type
//    ">whoami", lock the screen, and the next account to sign in found the
//    menu still open with the query in it; one Enter ran the command in the
//    new session. The gate now closes every overlay when it comes up
//    (LoginStart), and the desktop handover (ScrubDesktopAppState) resets
//    them: query, pending action, recently used list, the signed-in name.
// 2. Window list. A hidden window is offered as "Minimized" only
//    when it really is one: the user minimized it, or a ring-3 program owns
//    it. The kernel registers its own app windows hidden at boot (Network
//    Status, Device Manager, Firewall have no ThemeRole); those are apps the
//    catalog already lists, not minimized windows.
//
// 3. File names. Both overlays offer the folders and files the UI ticker
//    last found on the main drive (drive_index.h), and nothing else by
//    path: the fixed "/duetfs/home" list offered folders that do not exist.
//
// Compiled verbatim from the kernel sources via host_kernel_function():
//   kernel/drivers/video/duet_start_menu.cpp  DuetSyncOpen, DuetAfterInput,
//       DuetStartMenuOpen, DuetStartMenuClose, DuetStartMenuIsOpen,
//       DuetStartMenuFeedKey, DuetStartMenuFeedChar,
//       DuetStartMenuTakePendingAction, DuetStartMenuResetForLogout
//   kernel/drivers/video/quick_launcher.cpp   SyncLauncherOpenAtomic,
//       QuickLauncherOpen, QuickLauncherOpenPalette, QuickLauncherClose,
//       QuickLauncherIsOpen, QuickLauncherFeedKey, QuickLauncherFeedChar,
//       QuickLauncherTakePendingAction, QuickLauncherResetForLogout
//   kernel/drivers/video/aero_start_menu.cpp  AeroStartMenuOpen,
//       AeroStartMenuClose, AeroStartMenuIsOpen, AeroStartMenuFeedKey,
//       AeroStartMenuFeedChar, AeroStartMenuTakePendingAction,
//       AeroStartMenuResetForLogout
//   kernel/core/boot_tasks.cpp                CloseOverlaysForQuickLauncher,
//       ShellOverlaysCloseForGate
//   kernel/security/login.cpp                 DesktopScrubHook, the
//       kDesktopScrubHooks table, ScrubDesktopAppState, LoginStart,
//       LoginActiveStore, ClearField
// over the real overlay cores. The window registry, the other desktop apps'
// logout hooks, the other overlays and the gate's paint are stand-ins. A
// function the tree does not have yet extracts as an empty fragment
// (host_kernel_function_optional), so the fixture builds and the missing
// behaviour fails at run time.
#include "host_test_helper.h"

#include "drivers/input/input_source.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/aero_start_menu.h"
#include "drivers/video/alt_tab_hud.h"
#include "drivers/video/drive_index.h"
#include "drivers/video/duet_start_menu.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/menu.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/quick_launcher.h"
#include "drivers/video/start_menu_apps.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/widget.h"
#include "security/auth.h"
#include "security/login.h"
#include "subsystems/win32/window_syscall.h"

#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

namespace
{

// One row of the stand-in window registry; the handle is the row index.
struct FakeWindow
{
    const char* title;
    duetos::u32 public_hwnd;
    bool visible;
    duetos::u64 owner_pid; // 0 = a kernel app's window
    bool has_role;         // ThemeRoleForWindow knows it
    bool user_minimized;   // the minimize box / taskbar / Ctrl+Alt+Down marked it
    bool hidden_by_desktop = false;
};
std::vector<FakeWindow> g_windows;

// What the UI ticker last published of the main drive (drive_index.cpp).
duetos::drivers::video::DriveIndex g_drive{};

// The signed-in account the start menus show.
const char* g_session_user = "user";

// What the gate and the handover touched besides the three overlays.
duetos::u32 g_popup_closes = 0;
bool g_popup_open = false;
duetos::u32 g_other_hooks_run = 0;
duetos::u32 g_gate_paints = 0;

} // namespace

namespace duetos::subsystems::win32
{
void TrackPopupCompleteFromKernel(u32) {}
} // namespace duetos::subsystems::win32

namespace duetos::core
{
const char* AuthCurrentUserName()
{
    return g_session_user;
}
} // namespace duetos::core

namespace duetos::drivers::input
{
InputSource CurrentDesktopInputSource()
{
    return InputSource::Local;
}
} // namespace duetos::drivers::input

// LoginActiveStore starts the USB adapters that waited at the sign-in screen.
namespace duetos::drivers::usb
{
u32 g_signed_in_wakes = 0;
void UsbClassBindSignedIn()
{
    ++g_signed_in_wakes;
}
} // namespace duetos::drivers::usb

// The other desktop apps' logout hooks (login.cpp kDesktopScrubHooks).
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

namespace duetos::drivers::video
{

// The closer also closes the drop-down console, and the gate and the scrub
// table cancel an open dialog; both have their own test
// (test_overlay_input_order.cpp).
bool QuakeShellIsTargetOpen()
{
    return false;
}
void QuakeShellClose() {}
bool DesktopSnapGridIsOpen()
{
    return false;
}
void DialogCancelForSessionChange() {}

// ---- the window registry -------------------------------------------------
u32 WindowRegistryCount()
{
    return static_cast<u32>(g_windows.size());
}
WindowHandle WindowActive()
{
    return kWindowInvalid;
}
bool WindowIsAlive(WindowHandle h)
{
    return h < g_windows.size();
}
const char* WindowTitle(WindowHandle h)
{
    return (h < g_windows.size()) ? g_windows[h].title : "";
}
u32 WindowPublicHandle(WindowHandle h)
{
    return (h < g_windows.size()) ? g_windows[h].public_hwnd : 0u;
}
bool WindowIsVisible(WindowHandle h)
{
    return h < g_windows.size() && g_windows[h].visible;
}
bool WindowHiddenByShowDesktop(WindowHandle h)
{
    return h < g_windows.size() && g_windows[h].hidden_by_desktop;
}
u64 WindowOwnerPid(WindowHandle h)
{
    return (h < g_windows.size()) ? g_windows[h].owner_pid : 0u;
}
bool ThemeRoleForWindow(WindowHandle h, ThemeRole* out)
{
    if (h >= g_windows.size() || !g_windows[h].has_role)
    {
        return false;
    }
    *out = ThemeRole{};
    return true;
}
bool AltTabHudIsMinimized(u32 public_hwnd)
{
    for (const FakeWindow& w : g_windows)
    {
        if (w.public_hwnd == public_hwnd)
        {
            return w.user_minimized;
        }
    }
    return false;
}

const DriveIndex& DriveIndexPublished()
{
    return g_drive;
}

// ---- everything else the overlays and the gate reach ---------------------
void StartMenuAppsAppendTo(MenuItem*, u32*, u32) {}
void FramebufferDropSnapshot() {}
void WindowClipboardClear()
{
    ++g_other_hooks_run;
}
void ConsoleResetForLogout()
{
    ++g_other_hooks_run;
}
bool MenuIsOpen()
{
    return g_popup_open;
}
u32 MenuContext()
{
    return 0u;
}
void MenuClose()
{
    g_popup_open = false;
    ++g_popup_closes;
}
bool AltTabHudIsOpen()
{
    return false;
}
void AltTabHudClose() {}
bool CalendarIsOpen()
{
    return false;
}
void CalendarClose() {}
enum class NetPanelMode : u8
{
    Closed = 0,
};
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

namespace
{
// quick_launcher.cpp state.
QuickLauncherCoreState g_launcher{};
u8 g_launcher_open_atomic = 0u;
input::OverlayLineTaint g_launcher_line{};
#include "soh_ql_sync_open_atomic.inc"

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
#include "soh_ds_sync_open.inc"
#include "soh_ds_after_input.inc"
} // namespace

// The kernel one initialises the menu state before it rescans /APPS.
void AeroStartMenuRefreshUserApps()
{
    EnsureInitialized();
}

#include "soh_ql_open.inc"
#include "soh_ql_open_palette.inc"
#include "soh_ql_close.inc"
#include "soh_ql_is_open.inc"
#include "soh_ql_feed_key.inc"
#include "soh_ql_feed_char.inc"
#include "soh_ql_take_pending.inc"
#include "soh_ql_reset_for_logout.inc"

#include "soh_as_open.inc"
#include "soh_as_close.inc"
#include "soh_as_is_open.inc"
#include "soh_as_feed_key.inc"
#include "soh_as_feed_char.inc"
#include "soh_as_take_pending.inc"
#include "soh_as_reset_for_logout.inc"

#include "soh_ds_open.inc"
#include "soh_ds_close.inc"
#include "soh_ds_is_open.inc"
#include "soh_ds_feed_key.inc"
#include "soh_ds_feed_char.inc"
#include "soh_ds_take_pending.inc"
#include "soh_ds_reset_for_logout.inc"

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
void AuthEndAutologinDesktop() {}
void ShellConfigSealBootSeeds() {}
AuthSessionSnapshot AuthCurrentSession()
{
    return {};
}
bool AuthPersistenceBlocked()
{
    return false;
}
void GuiRepaint()
{
    ++g_gate_paints;
}
void TtyPrintBanner() {}
void LoginRepaint() {}
#define KLOG_INFO(subsys, msg) ((void)0)

// ---- the kernel's code ---------------------------------------------------
void CloseOverlaysForQuickLauncher();
#include "soh_close_flyouts.inc"
#include "soh_close_overlays.inc"
#include "soh_overlays_close_for_gate.inc"

#include "soh_login_active_store.inc"
#include "soh_login_clear_field.inc"
#include "soh_login_start.inc"

#include "soh_scrub_hook_struct.inc"
#include "soh_scrub_hook_table.inc"
#include "soh_scrub_app_state.inc"

} // namespace duetos::core

namespace
{
using duetos::u16;
using duetos::u32;
namespace video = duetos::drivers::video;
namespace core = duetos::core;

void ResetAll()
{
    g_windows.clear();
    g_drive = {};
    g_session_user = "alice";
    g_popup_open = false;
    g_popup_closes = 0;
    g_other_hooks_run = 0;
    g_gate_paints = 0;
    video::DuetStartMenuClose();
    video::QuickLauncherClose();
    video::AeroStartMenuClose();
    video::g_duet = {};
    video::g_duet_open_atomic = 0u;
    video::g_launcher = {};
    video::g_launcher_open_atomic = 0u;
    video::g_state = {};
    video::g_initialized = false;
    core::g_login = {};
}

// One key as the kbd reader feeds it to the open overlay: the key, then the
// character when the key was not the overlay's, then the pending action.
video::QuickLaunchAction DuetPress(u16 code)
{
    if (!video::DuetStartMenuFeedKey(code, 0) && code >= 0x20 && code <= 0x7E)
    {
        (void)video::DuetStartMenuFeedChar(static_cast<char>(code));
    }
    return video::DuetStartMenuTakePendingAction();
}

video::QuickLaunchAction LauncherPress(u16 code)
{
    if (!video::QuickLauncherFeedKey(code, 0) && code >= 0x20 && code <= 0x7E)
    {
        (void)video::QuickLauncherFeedChar(static_cast<char>(code));
    }
    return video::QuickLauncherTakePendingAction();
}

video::AeroStartAction AeroPress(u16 code)
{
    if (!video::AeroStartMenuFeedKey(code) && code >= 0x20 && code <= 0x7E)
    {
        (void)video::AeroStartMenuFeedChar(static_cast<char>(code));
    }
    return video::AeroStartMenuTakePendingAction();
}

void DuetType(const char* text)
{
    for (const char* c = text; *c != '\0'; ++c)
    {
        EXPECT_FALSE(DuetPress(static_cast<u16>(*c)).IsValid());
    }
}

// A window entry of a search catalog, by title.
const video::QuickLaunchItem* WindowEntry(const video::QuickLauncherCoreState& core_state, const char* title)
{
    for (u32 i = 0; i < core_state.ItemCount(); ++i)
    {
        const video::QuickLaunchItem& it = core_state.ItemAt(i);
        if (it.kind == video::QuickLaunchKind::Window && std::strcmp(it.title, title) == 0)
        {
            return &it;
        }
    }
    return nullptr;
}

// 'alice' launches an app (so the recent list has a row), opens the menu
// again and types a shell command without running it.
void AliceStagesAQueryInTheDuetMenu()
{
    video::DuetStartMenuOpen();
    EXPECT_TRUE(DuetPress(video::kQuickKeyEnter).IsValid()); // the focused pinned tile
    EXPECT_EQ(video::g_duet.RecentCount(), 1u);
    video::DuetStartMenuOpen();
    DuetType(">whoami");
    EXPECT_TRUE(video::DuetStartMenuIsOpen());
    EXPECT_TRUE(std::strcmp(video::g_duet.Query(), ">whoami") == 0);
    EXPECT_TRUE(std::strcmp(video::g_duet.UserLabel(), "alice") == 0);
}

// The reported path. The desktop passes to another session (a sign-in at the
// gate, or `su` in the Terminal, which reaches the scrub without a gate):
// nothing of the menu survives, and the new user's Enter runs nothing.
void TestHandoverResetsTheDuetStartMenu()
{
    ResetAll();
    g_windows = {{"Payroll.txt - Notes", 201u, true, 0u, true, false}};
    AliceStagesAQueryInTheDuetMenu();
    EXPECT_TRUE(WindowEntry(video::g_duet.Search(), "Payroll.txt - Notes") != nullptr);

    g_session_user = "admin";
    core::ScrubDesktopAppState();

    EXPECT_FALSE(video::DuetStartMenuIsOpen());
    EXPECT_EQ(std::strlen(video::g_duet.Query()), static_cast<size_t>(0));
    EXPECT_EQ(video::g_duet.RecentCount(), 0u);
    EXPECT_TRUE(std::strcmp(video::g_duet.UserLabel(), "alice") != 0);
    EXPECT_TRUE(WindowEntry(video::g_duet.Search(), "Payroll.txt - Notes") == nullptr);
    EXPECT_FALSE(DuetPress(video::kQuickKeyEnter).IsValid());
    // The table's other rows still ran: nine apps, the clipboard, the console.
    EXPECT_EQ(g_other_hooks_run, 11u);

    // The next open is the new user's own: empty field, no recent rows.
    video::DuetStartMenuOpen();
    EXPECT_FALSE(video::g_duet.Searching());
    EXPECT_EQ(video::g_duet.RecentCount(), 0u);
    EXPECT_TRUE(std::strcmp(video::g_duet.UserLabel(), "admin") == 0);
}

void TestHandoverResetsTheQuickLauncher()
{
    ResetAll();
    g_windows = {{"Payroll.txt - Notes", 201u, true, 0u, true, false}};
    video::QuickLauncherOpenPalette(">whoami");
    EXPECT_TRUE(video::QuickLauncherIsOpen());
    EXPECT_TRUE(WindowEntry(video::g_launcher, "Payroll.txt - Notes") != nullptr);

    core::ScrubDesktopAppState();

    EXPECT_FALSE(video::QuickLauncherIsOpen());
    EXPECT_EQ(video::g_launcher.QueryLength(), 0u);
    EXPECT_TRUE(WindowEntry(video::g_launcher, "Payroll.txt - Notes") == nullptr);
    EXPECT_FALSE(LauncherPress(video::kQuickKeyEnter).IsValid());
}

void TestHandoverResetsTheAeroStartMenu()
{
    ResetAll();
    video::AeroStartMenuOpen(10u);
    for (const char* c = "calc"; *c != '\0'; ++c)
    {
        (void)AeroPress(static_cast<u16>(*c));
    }
    EXPECT_TRUE(video::AeroStartMenuIsOpen());
    EXPECT_TRUE(std::strcmp(video::g_state.Query(), "calc") == 0);
    EXPECT_TRUE(std::strcmp(video::g_state.UserLabel(), "alice") == 0);

    core::ScrubDesktopAppState();

    EXPECT_FALSE(video::AeroStartMenuIsOpen());
    EXPECT_EQ(video::g_state.QueryLength(), 0u);
    EXPECT_TRUE(std::strcmp(video::g_state.UserLabel(), "alice") != 0);
    EXPECT_FALSE(AeroPress(video::kQuickKeyEnter).IsValid());
}

// The gate coming up (a lock, a logout, the idle lock) closes every overlay,
// so nothing typed before it is waiting behind the sign-in screen. A lock
// keeps the session: the recent list stays for the same user's unlock.
void TestTheGateClosesTheOverlays()
{
    ResetAll();
    AliceStagesAQueryInTheDuetMenu();
    g_popup_open = true; // a context menu with a row highlighted
    core::LoginStart(core::LoginMode::Gui);
    EXPECT_EQ(g_gate_paints, 1u);
    EXPECT_FALSE(video::DuetStartMenuIsOpen());
    EXPECT_EQ(std::strlen(video::g_duet.Query()), static_cast<size_t>(0));
    EXPECT_FALSE(g_popup_open);
    EXPECT_EQ(video::g_duet.RecentCount(), 1u);
    EXPECT_FALSE(DuetPress(video::kQuickKeyEnter).IsValid());

    ResetAll();
    video::QuickLauncherOpenPalette(">whoami");
    core::LoginStart(core::LoginMode::Gui);
    EXPECT_FALSE(video::QuickLauncherIsOpen());
    EXPECT_EQ(video::g_launcher.QueryLength(), 0u);
    EXPECT_FALSE(LauncherPress(video::kQuickKeyEnter).IsValid());

    ResetAll();
    video::AeroStartMenuOpen(10u);
    (void)AeroPress(static_cast<u16>('c'));
    core::LoginStart(core::LoginMode::Gui);
    EXPECT_FALSE(video::AeroStartMenuIsOpen());
    EXPECT_EQ(video::g_state.QueryLength(), 0u);

    // The TTY gate is a gate too.
    ResetAll();
    video::DuetStartMenuOpen();
    core::LoginStart(core::LoginMode::Tty);
    EXPECT_FALSE(video::DuetStartMenuIsOpen());

    // USB adapters plugged in at the gate start when it comes down, never when it goes up.
    EXPECT_EQ(duetos::drivers::usb::g_signed_in_wakes, 0u);
    core::LoginActiveStore(false);
    EXPECT_EQ(duetos::drivers::usb::g_signed_in_wakes, 1u);
}

// ---- which windows a search catalog offers -------------------------------

void SeedDesktopWindows()
{
    g_windows = {
        {"Network Status", 101u, false, 0u, false, false}, // boot viewer without a ThemeRole, never opened
        {"Calculator", 102u, false, 0u, true, false},      // role app, never opened
        {"game.exe", 103u, false, 42u, false, false},      // ring-3 window its program minimized
        {"Notes", 104u, false, 0u, true, true},            // kernel app the user minimized
        {"Files", 105u, true, 0u, true, false},            // open
    };
}

void ExpectOnlyRealWindows(const video::QuickLauncherCoreState& core_state)
{
    // Hidden since boot: an app in the catalog, not a minimized window.
    EXPECT_TRUE(WindowEntry(core_state, "Network Status") == nullptr);
    EXPECT_TRUE(WindowEntry(core_state, "Calculator") == nullptr);

    const video::QuickLaunchItem* game = WindowEntry(core_state, "game.exe");
    EXPECT_TRUE(game != nullptr);
    EXPECT_TRUE(game != nullptr && game->window_minimized && game->target == 103u);

    const video::QuickLaunchItem* notes = WindowEntry(core_state, "Notes");
    EXPECT_TRUE(notes != nullptr);
    EXPECT_TRUE(notes != nullptr && notes->window_minimized);

    const video::QuickLaunchItem* files = WindowEntry(core_state, "Files");
    EXPECT_TRUE(files != nullptr);
    EXPECT_TRUE(files != nullptr && files->window_visible && !files->window_minimized);
}

void TestTheDuetMenuListsOnlyRealWindows()
{
    ResetAll();
    SeedDesktopWindows();
    video::DuetStartMenuOpen();
    ExpectOnlyRealWindows(video::g_duet.Search());

    // The reported symptom: "net" listed Network Status twice, the first
    // row a "Minimized - Restore" for a window nobody had opened.
    DuetType("net");
    const video::QuickLauncherCoreState& found = video::g_duet.Search();
    u32 rows = 0;
    for (u32 i = 0; i < found.MatchCount(); ++i)
    {
        const video::QuickLaunchItem* it = found.MatchedItem(i);
        if (it != nullptr && std::strcmp(it->title, "Network Status") == 0)
        {
            ++rows;
            EXPECT_TRUE(it->kind == video::QuickLaunchKind::App);
        }
    }
    EXPECT_EQ(rows, 1u);
}

void TestTheQuickLauncherListsOnlyRealWindows()
{
    ResetAll();
    SeedDesktopWindows();
    video::QuickLauncherOpen();
    ExpectOnlyRealWindows(video::g_launcher);
}

void TestLauncherFindsWindowsHiddenByShowDesktop()
{
    ResetAll();
    SeedDesktopWindows();
    g_windows.push_back({"Invoice - Notes", 0x246u, false, 0u, true, false, true});
    g_windows.push_back({"Travel - Notes", 0x247u, false, 0u, true, false, true});
    video::QuickLauncherOpenPalette("invoice");
    EXPECT_TRUE(WindowEntry(video::g_launcher, "Calculator") == nullptr);
    EXPECT_TRUE(WindowEntry(video::g_launcher, "Travel - Notes") != nullptr);
    const video::QuickLaunchItem* row = video::g_launcher.MatchedItem(0);
    EXPECT_TRUE(row != nullptr && row->window_minimized && !row->window_active);
    const video::QuickLaunchAction picked = LauncherPress(video::kQuickKeyEnter);
    EXPECT_TRUE(picked.cmd == video::QuickLaunchCommand::FocusWindow);
    EXPECT_EQ(picked.target, 0x246u);
}

// ---- folders and files of the main drive ---------------------------------

void PublishDrive(std::initializer_list<std::pair<const char*, bool>> rows)
{
    g_drive = {};
    for (const auto& [path, is_dir] : rows)
    {
        video::DriveIndexEntry& e = g_drive.entries[g_drive.count++];
        std::strncpy(e.path, path, sizeof(e.path) - 1);
        e.is_dir = is_dir;
    }
}

const video::QuickLaunchItem* PathEntry(const video::QuickLauncherCoreState& core_state, const char* path)
{
    for (u32 i = 0; i < core_state.ItemCount(); ++i)
    {
        const video::QuickLaunchItem& it = core_state.ItemAt(i);
        if (it.kind == video::QuickLaunchKind::Path && std::strcmp(it.title, path) == 0)
        {
            return &it;
        }
    }
    return nullptr;
}

// Typing a file name finds the file; Enter hands its exact path to Files.
// Only what the drive listing holds is offered: no "/duetfs/home" here.
void TestTypingAFileNameFindsIt()
{
    ResetAll();
    PublishDrive({{"/duetfs/etc", true}, {"/duetfs/bin", true}, {"/duetfs/etc/version", false}});

    video::DuetStartMenuOpen();
    EXPECT_TRUE(PathEntry(video::g_duet.Search(), "/duetfs/etc") != nullptr);
    EXPECT_TRUE(PathEntry(video::g_duet.Search(), "/duetfs/etc/version") != nullptr);
    EXPECT_TRUE(PathEntry(video::g_duet.Search(), "/duetfs/home") == nullptr);
    DuetType("version");
    const video::QuickLaunchItem* top = video::g_duet.Search().MatchedItem(0);
    EXPECT_TRUE(top != nullptr && top->kind == video::QuickLaunchKind::Path);
    EXPECT_TRUE(top != nullptr && std::strcmp(top->title, "/duetfs/etc/version") == 0);
    const video::QuickLaunchAction act = DuetPress(video::kQuickKeyEnter);
    EXPECT_TRUE(act.cmd == video::QuickLaunchCommand::OpenPath);
    EXPECT_TRUE(std::strcmp(act.label, "/duetfs/etc/version") == 0);

    // A folder the drive does not have is not offered by name.
    video::DuetStartMenuOpen();
    DuetType("home");
    for (u32 i = 0; i < video::g_duet.Search().MatchCount(); ++i)
    {
        const video::QuickLaunchItem* it = video::g_duet.Search().MatchedItem(i);
        EXPECT_TRUE(it != nullptr && it->kind != video::QuickLaunchKind::Path);
    }

    // The Quick Launcher reads the same index.
    video::QuickLauncherOpen();
    EXPECT_TRUE(PathEntry(video::g_launcher, "/duetfs/etc/version") != nullptr);
    EXPECT_TRUE(PathEntry(video::g_launcher, "/duetfs/home") == nullptr);
    for (const char* c = "version"; *c != '\0'; ++c)
    {
        (void)LauncherPress(static_cast<u16>(*c));
    }
    const video::QuickLaunchAction picked = LauncherPress(video::kQuickKeyEnter);
    EXPECT_TRUE(picked.cmd == video::QuickLaunchCommand::OpenPath);
    EXPECT_TRUE(std::strcmp(picked.label, "/duetfs/etc/version") == 0);
}

// A full index does not push a fixed command out of the catalog: paths go
// in last, and a full catalog drops paths.
void TestDrivePathsNeverCrowdOutCommands()
{
    ResetAll();
    static char titles[40][16];
    for (u32 i = 0; i < 40u; ++i)
    {
        std::snprintf(titles[i], sizeof(titles[i]), "window %02u", i);
        g_windows.push_back({titles[i], 300u + i, true, 7u, false, false});
    }
    static char paths[32][24];
    g_drive = {};
    for (u32 i = 0; i < video::kDriveIndexMaxEntries; ++i)
    {
        std::snprintf(paths[i], sizeof(paths[i]), "/duetfs/file%02u", i);
        std::strncpy(g_drive.entries[i].path, paths[i], sizeof(g_drive.entries[i].path) - 1);
    }
    g_drive.count = video::kDriveIndexMaxEntries;

    video::DuetStartMenuOpen();
    DuetType(">uptime");
    const video::QuickLaunchItem* top = video::g_duet.Search().MatchedItem(0);
    EXPECT_TRUE(top != nullptr && top->kind == video::QuickLaunchKind::ShellCmd);
    EXPECT_TRUE(top != nullptr &&
                std::strcmp(top->subtitle, "Shell command") == 0); // the catalog row, not the typed one
    EXPECT_TRUE(PathEntry(video::g_duet.Search(), "/duetfs/file00") != nullptr);

    video::QuickLauncherOpen();
    bool has_catalog_command = false;
    for (u32 i = 0; i < video::g_launcher.ItemCount(); ++i)
    {
        has_catalog_command =
            has_catalog_command || video::g_launcher.ItemAt(i).kind == video::QuickLaunchKind::ShellCmd;
    }
    EXPECT_TRUE(has_catalog_command);
}

} // namespace

int main()
{
    TestTypingAFileNameFindsIt();
    TestDrivePathsNeverCrowdOutCommands();
    TestTheDuetMenuListsOnlyRealWindows();
    TestTheQuickLauncherListsOnlyRealWindows();
    TestLauncherFindsWindowsHiddenByShowDesktop();
    TestHandoverResetsTheDuetStartMenu();
    TestHandoverResetsTheQuickLauncher();
    TestHandoverResetsTheAeroStartMenu();
    TestTheGateClosesTheOverlays();
    return ::duetos_host_test::finish_main("shell_overlay_handover");
}
