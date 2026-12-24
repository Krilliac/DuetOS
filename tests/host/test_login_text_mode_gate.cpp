// The sign-in gate and the kernel console, in text mode.
//
// Text mode paints the kernel console, which holds what the session typed and
// read. Two people must not see it there:
//   - whoever stands at a locked machine. The text gate only appends its
//     prompt to that console, and painted nothing: after the idle lock the
//     owner's commands stayed on the screen and no prompt said it was locked;
//   - the next account that signs in. No handover hook cleared the grid.
//
// Compiled verbatim from kernel/security/login.cpp: the gate's state, the text
// form, the mode choice, LoginStart, LoginLock, LoginReopenGate, LoginRepaint,
// the scrub table and the handover, over the real console (console.cpp,
// console_mux.cpp, console_capture.cpp). The screen is a grid of characters
// that DesktopCompose and the graphical gate's paint write; the credentials
// check and the other apps' logout hooks are stand-ins.
#include "host_test_helper.h"

#include "apps/browser.h"
#include "apps/calculator.h"
#include "apps/calendar.h"
#include "apps/files.h"
#include "apps/hexview.h"
#include "apps/imageview.h"
#include "apps/notes.h"
#include "apps/notify_center.h"
#include "apps/terminal.h"
#include "core/boot_tasks.h"
#include "crypto/wipe.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/aero_start_menu.h"
#include "drivers/video/console.h"
#include "drivers/video/console_mux.h"
#include "drivers/video/dialog.h"
#include "drivers/video/duet_start_menu.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/quick_launcher.h"
#include "drivers/video/widget.h"
#include "net/cookies.h"
#include "proc/path_grants.h"
#include "security/auth.h"
#include "security/login.h"
#include "shell/shell.h"
#include "util/string.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

namespace
{
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// The screen, one character per 8x8 cell.
constexpr u32 kCols = 160;
constexpr u32 kRows = 100;
std::string g_screen(kCols* kRows, ' ');
bool g_have_screen = true;
bool g_text_mode = false;
u64 g_generation = 1;
std::string g_user = "admin";

void ScreenClear()
{
    std::fill(g_screen.begin(), g_screen.end(), ' ');
}
bool OnScreen(const char* text)
{
    return g_screen.find(text) != std::string::npos;
}
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteByte(u8) {}
} // namespace duetos::arch

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 7;
}
} // namespace duetos::sched

// console_capture.cpp's host seams: one task, nothing captured.
namespace duetos::drivers::video::capture
{
u64 CaptureTaskKey()
{
    return 7;
}
bool CaptureTaskAlive(u64)
{
    return true;
}
} // namespace duetos::drivers::video::capture

namespace duetos::drivers::usb
{
void UsbClassBindSignedIn() {}
} // namespace duetos::drivers::usb

namespace duetos::drivers::video
{
void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32)
{
    for (u32 r = y / 8; r < std::min((y + h) / 8, kRows); ++r)
    {
        for (u32 c = x / 8; c < std::min((x + w) / 8, kCols); ++c)
        {
            g_screen[r * kCols + c] = ' ';
        }
    }
}
void FramebufferDrawChar(u32 x, u32 y, char ch, u32, u32)
{
    if (x / 8 < kCols && y / 8 < kRows)
    {
        g_screen[(y / 8) * kCols + x / 8] = ch;
    }
}
bool FramebufferAvailable()
{
    return g_have_screen;
}
DisplayMode GetDisplayMode()
{
    return g_text_mode ? DisplayMode::Tty : DisplayMode::Desktop;
}
// The two branches of the kernel's DesktopCompose that matter here.
void DesktopCompose(u32, const char*)
{
    if (duetos::core::LoginIsActive() && duetos::core::LoginCurrentMode() == duetos::core::LoginMode::Gui)
    {
        duetos::core::LoginRepaint();
        return;
    }
    ScreenClear();
    if (g_text_mode)
    {
        ConsoleRedraw();
    }
}
void WindowClipboardClear() {}
void DuetStartMenuResetForLogout() {}
void QuickLauncherResetForLogout() {}
void AeroStartMenuResetForLogout() {}
void DialogCancelForSessionChange() {}
void DialogOpenerCameBack() {}
} // namespace duetos::drivers::video

namespace duetos::net
{
void CookieJarClear() {}
bool CookieJarSave()
{
    return true;
}
} // namespace duetos::net

namespace duetos::apps
{
namespace notes
{
void NotesResetForLogout() {}
} // namespace notes
namespace files
{
void FilesResetForLogout() {}
} // namespace files
namespace hexview
{
void HexViewResetForLogout() {}
} // namespace hexview
namespace imageview
{
void ImageViewResetForLogout() {}
} // namespace imageview
namespace calendar
{
void CalendarResetForLogout() {}
bool CalendarLoad()
{
    return true;
}
} // namespace calendar
namespace browser
{
void BrowserResetForLogout() {}
void BrowserPurgeHttpState(u64) {}
} // namespace browser
namespace terminal
{
void TerminalResetForLogout() {}
} // namespace terminal
namespace calculator
{
void CalculatorResetForLogout() {}
} // namespace calculator
namespace notify_center
{
void NotifyCenterResetForLogout() {}
} // namespace notify_center
} // namespace duetos::apps

#undef KLOG_INFO
#undef KLOG_INFO_S
#undef KLOG_WARN
#define KLOG_INFO(subsys, msg) ((void)0)
#define KLOG_INFO_S(subsys, msg, label, str) ((void)0)
#define KLOG_WARN(subsys, msg) ((void)0)

namespace duetos::core
{
using duetos::drivers::video::ConsoleActiveSession;
using duetos::drivers::video::ConsoleClear;
using duetos::drivers::video::ConsoleRedraw;
using duetos::drivers::video::ConsoleSessionId;
using duetos::drivers::video::ConsoleSetActiveSession;
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

void ShellOverlaysCloseForGate() {}
void ShellConfigSealBootSeeds() {}
void ShellHistorySecureWipe() {}
void AuthEndBootSelfTestWindow() {}
void AuthEndAutologinDesktop() {}
bool AuthPersistenceBlocked()
{
    return false;
}
bool AuthFirstBootAdminPassword(char*, u32)
{
    return false;
}
bool AuthFirstBootPasswordWeak()
{
    return false;
}
AuthChannel DesktopInputChannel()
{
    return AuthChannel::Local;
}
AuthSessionSnapshot AuthCurrentSession()
{
    AuthSessionSnapshot snap{};
    snap.active = true;
    snap.generation = g_generation;
    snap.channel = AuthChannel::Local;
    return snap;
}
AuthSessionSnapshot AuthCurrentSessionUser(char* out, u32 cap)
{
    std::strncpy(out, g_user.c_str(), cap - 1);
    return AuthCurrentSession();
}
namespace
{
constexpr u32 kUsernameFieldMax = kAuthNameMax;
constexpr u32 kPasswordFieldMax = kAuthPasswordMax;
constexpr u32 kFirstBootPwBuf = 24;
enum class Field : u8
{
    Username = 0,
    Password = 1,
};
#include "ltm_state.inc"
State g_login = {};

enum class SubmitOutcome : u8
{
    Opened,
    NeedNewPassword,
    NewPasswordWeak,
    Failed,
};
// Every account's password is "pw".
SubmitOutcome SubmitCredentialsOrChange()
{
    if (!StrEqual(g_login.password, "pw"))
    {
        return SubmitOutcome::Failed;
    }
    g_user = g_login.username;
    ++g_generation;
    return SubmitOutcome::Opened;
}
void EndChangeStage() {}
bool LoginActiveLoad()
{
    return g_login.active;
}
// The graphical gate covers the whole screen (test_login_gate_opaque).
void GuiRepaint()
{
    ScreenClear();
    const std::string form = std::string("GRAPHICAL GATE ") + g_login.username;
    std::copy(form.begin(), form.end(), g_screen.begin());
}
#include "ltm_active_store.inc"
#include "ltm_clear_field.inc"
#include "ltm_scrub_text.inc"
#include "ltm_console_to_text_form.inc"
#include "ltm_gui_try_submit.inc"
#include "ltm_gui_feed_key.inc"
} // namespace
#include "ltm_login_start.inc"
bool LoginIsActive()
{
    return LoginActiveLoad();
}
LoginMode LoginCurrentMode()
{
    return g_login.mode;
}
#include "ltm_login_repaint.inc"
namespace
{
#include "ltm_feed_key.inc"
#include "ltm_gate_mode.inc"
#include "ltm_reopen_in.inc"
} // namespace
#include "ltm_login_lock.inc"
#include "ltm_reopen.inc"
} // namespace duetos::core

namespace
{
namespace core = duetos::core;
namespace video = duetos::drivers::video;
constexpr const char* kSecret = "SECRET-OF-ADMIN";

// A key at the gate, as the keyboard reader and the serial pump feed it. The
// reader composes only when the gate comes down.
bool GateKey(u16 code)
{
    const bool still_up = core::FeedKeyImpl(code);
    if (!still_up)
    {
        video::DesktopCompose(0, nullptr);
    }
    return still_up;
}
void GateType(const char* text)
{
    for (; *text != '\0'; ++text)
    {
        (void)GateKey(static_cast<u16>(*text));
    }
}
bool SignIn(const char* user)
{
    GateType(user);
    (void)GateKey(duetos::drivers::input::kKeyEnter);
    GateType("pw");
    return !GateKey(duetos::drivers::input::kKeyEnter);
}
// The admin has the desktop, in text mode, with something on the console.
void AdminInTextMode()
{
    core::g_login = {};
    g_generation = 1;
    g_user = "admin";
    g_have_screen = true;
    g_text_mode = true;
    video::ConsoleMuxReset();
    video::ConsoleInit(16, 16, 1, 0);
    core::BindDesktopToSession(g_generation, "admin");
    video::ConsoleWriteln(kSecret);
    video::DesktopCompose(0, nullptr);
    EXPECT_TRUE(OnScreen(kSecret));
}
bool ConsoleHolds(const char* text)
{
    std::string grid;
    for (u32 r = 0; r < video::kConsoleRows; ++r)
    {
        for (u32 c = 0; c < video::kConsoleCols; ++c)
        {
            grid += video::ConsoleShellCharAt(r, c);
        }
    }
    std::vector<char> ring(64 * 1024);
    const u32 n =
        video::ConsoleMuxReadHistory(video::kConsoleSessionDefault, ring.data(), static_cast<u32>(ring.size()));
    return grid.find(text) != std::string::npos || std::string(ring.data(), n).find(text) != std::string::npos;
}

// The idle lock and a shell `logout` in text mode: the session's console is
// off the screen at once, stays off while someone types at the gate, and the
// screen shows that there is a gate.
void TestALockHidesTheConsole()
{
    for (const bool logout : {false, true})
    {
        AdminInTextMode();
        if (logout)
        {
            core::LoginReopenGate();
        }
        else
        {
            core::LoginLock();
        }
        EXPECT_FALSE(OnScreen(kSecret));
        EXPECT_TRUE(OnScreen("GRAPHICAL GATE") || OnScreen("USERNAME:"));
        GateType("bob");
        EXPECT_FALSE(OnScreen(kSecret));
        EXPECT_TRUE(OnScreen("bob"));
        video::DesktopCompose(0, nullptr); // the ticker's
        EXPECT_FALSE(OnScreen(kSecret));
        EXPECT_TRUE(OnScreen("bob"));
    }
}

// The text gate is on the screen when it comes up and after every key.
void TestTheTextGateIsPainted()
{
    AdminInTextMode();
    video::ConsoleClear();
    core::LoginStart(core::LoginMode::Tty);
    EXPECT_TRUE(OnScreen("DUETOS LOGIN") && OnScreen("USERNAME:"));
    GateType("bo");
    EXPECT_TRUE(OnScreen("USERNAME: bo") && !OnScreen("USERNAME: bob"));
    GateType("bb");
    (void)GateKey(duetos::drivers::input::kKeyBackspace);
    EXPECT_TRUE(OnScreen("USERNAME: bob") && !OnScreen("USERNAME: bobb"));
    (void)GateKey(duetos::drivers::input::kKeyEnter);
    EXPECT_TRUE(OnScreen("PASSWORD:"));
    GateType("no");
    EXPECT_TRUE(OnScreen("PASSWORD: **") && !OnScreen("PASSWORD: no"));
    (void)GateKey(duetos::drivers::input::kKeyEnter);
    EXPECT_TRUE(OnScreen("LOGIN FAILED."));
}

// What one account left on the console is not there for the next one, on the
// grid or in the scrollback, whichever console session is in front; the owner
// who unlocks the same session finds it as it was.
void TestTheConsoleBelongsToTheSession()
{
    AdminInTextMode();
    core::LoginLock();
    EXPECT_TRUE(SignIn("admin"));
    EXPECT_TRUE(ConsoleHolds(kSecret) && OnScreen(kSecret));

    for (const bool other_in_front : {false, true})
    {
        AdminInTextMode();
        video::ConsoleSessionId second = video::kConsoleSessionDefault;
        if (other_in_front)
        {
            second = video::ConsoleMuxCreateSession("second");
            EXPECT_TRUE(video::ConsoleSetActiveSession(second));
        }
        core::LoginReopenGate();
        EXPECT_TRUE(SignIn("bob"));
        EXPECT_FALSE(ConsoleHolds(kSecret));
        EXPECT_FALSE(OnScreen(kSecret));
        EXPECT_EQ(video::ConsoleActiveSession(), second);
        // The console goes on from the top left.
        video::ConsoleWriteSession(video::kConsoleSessionDefault, "bob's");
        EXPECT_TRUE(ConsoleHolds("bob's"));
    }

    // A session change without a gate (`su`), on the desktop.
    AdminInTextMode();
    g_text_mode = false;
    core::ScrubDesktopState();
    EXPECT_FALSE(ConsoleHolds(kSecret));
}

// Without a screen the text form on the serial line is all there is.
void TestNoScreenKeepsTheTextGate()
{
    AdminInTextMode();
    g_have_screen = false;
    core::LoginLock();
    EXPECT_TRUE(core::LoginCurrentMode() == core::LoginMode::Tty);
    EXPECT_TRUE(ConsoleHolds("DUETOS LOGIN"));
}
} // namespace

int main()
{
    TestALockHidesTheConsole();
    TestTheTextGateIsPainted();
    TestTheConsoleBelongsToTheSession();
    TestNoScreenKeepsTheTextGate();
    return ::duetos_host_test::finish_main("login_text_mode_gate");
}
