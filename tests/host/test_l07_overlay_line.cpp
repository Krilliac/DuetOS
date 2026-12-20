// L07-user-isolation: an overlay action runs on the line of its least
// trusted input.
//
// The Quick Launcher query and the Aero start menu search are shared state:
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
//   kernel/core/boot_tasks.cpp                ExecuteQuickLaunchActionOnItsLine,
//       ExecuteAeroStartActionOnItsLine
// over the real overlay cores (quick_launcher_index.h, aero_start_menu.h) and
// the real OverlayLineTaint (drivers/input/input_source.h). The window
// registry, the framebuffer, the per-task channel ledger and the two action
// executors are stand-ins; the executors record the line they ran on.
#include "host_test_helper.h"

#include "drivers/input/input_source.h"
#include "drivers/video/aero_start_menu.h"
#include "drivers/video/quick_launcher.h"
#include "drivers/video/start_menu_apps.h"
#include "drivers/video/widget.h"
#include "security/login.h"

#include <cstring>
#include <string>

namespace
{
// The one task's line in the stand-in channel ledger.
bool g_bound_remote = false;
bool g_bind_fails = false;
} // namespace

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
void StartMenuAppsAppendTo(MenuItem*, u32*, u32) {}
void FramebufferDropSnapshot() {}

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

} // namespace

int main()
{
    TestTaintRule();
    TestLocalQueryRunsLocal();
    TestRemoteQueryLocalEnterRunsRemote();
    TestBindFailureDropsAction();
    TestNextLocalOpenIsClean();
    TestStartMenuSearchCarriesItsLine();
    return duetos_host_test::finish_main("l07_overlay_line");
}
