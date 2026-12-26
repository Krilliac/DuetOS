// Text mode: what is on the screen, not what is in the console's grid.
//
// The console is a grid of characters; it reaches the screen when
// DesktopCompose paints it. Compiled verbatim from the kernel: the console
// (console.cpp, console_mux.cpp, console_capture.cpp), SetDisplayMode and the
// text-mode branch of DesktopCompose (widget.cpp), the elevation prompt from
// RunPrompt down (broker.cpp) and the Ctrl+Alt+Del notice
// (secure_attention.cpp), the shell's `console` command and ThemeApplyToAll
// (theme.cpp). The keyboard is a script that records the screen
// each time the kernel waits for a key; the framebuffer is a grid of
// characters with a shadow frame.
#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "crypto/wipe.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/calendar.h"
#include "drivers/video/console.h"
#include "drivers/video/console_mux.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/menu.h"
#include "drivers/video/netpanel.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/tray_flyout.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "security/broker.h"
#include "security/guard.h"
#include "security/login.h"
#include "security/secure_attention.h"
#include "time/tick.h"
#include "time/timekeeper.h"

#include <algorithm>
#include <deque>
#include <string>
#include <vector>

namespace
{
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::drivers::input::KeyEvent;

// One character per 8x8 cell.
constexpr u32 kCols = 160;
constexpr u32 kRows = 100;
std::string g_screen(kCols* kRows, ' ');
std::string g_frame(kCols* kRows, ' '); // the shadow, between BeginCompose and EndCompose
bool g_composing = false;
int g_lock_depth = 0;
int g_wrong_lock = 0; // taken twice, a compose without it, or a sleep with it

std::deque<KeyEvent> g_keys;
std::vector<std::string> g_screen_at_read;

u32 g_console_ink = 0;   // the last character drawn
u32 g_console_paper = 0; // and what it stands on
duetos::drivers::video::Theme g_theme{};

std::string& Target()
{
    return g_composing ? g_frame : g_screen;
}
bool Shows(const std::string& screen, const char* text)
{
    return screen.find(text) != std::string::npos;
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
void SchedSleepTicks(u64) {}
} // namespace duetos::sched

namespace duetos::time
{
u64 MonotonicNs()
{
    return 1;
}
} // namespace duetos::time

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

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
bool LoginIsActive()
{
    return false;
}
} // namespace duetos::core

namespace duetos::drivers::input
{
KeyEvent Ps2KeyboardReadEvent()
{
    g_wrong_lock += g_lock_depth != 0 ? 1 : 0;
    g_screen_at_read.push_back(g_screen);
    if (g_keys.empty())
    {
        std::fprintf(stderr, "FAIL: key script ran dry\n");
        std::exit(1);
    }
    const KeyEvent ev = g_keys.front();
    g_keys.pop_front();
    return ev;
}
void KeyboardUnreadEvent(const KeyEvent&) {}
void KeyboardWakeReaderAfter(u64) {}
} // namespace duetos::drivers::input

namespace duetos::drivers::video
{
void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32)
{
    for (u32 r = y / 8; r < std::min((y + h) / 8, kRows); ++r)
    {
        for (u32 c = x / 8; c < std::min((x + w) / 8, kCols); ++c)
        {
            Target()[r * kCols + c] = ' ';
        }
    }
}
void FramebufferDrawChar(u32 x, u32 y, char ch, u32 fg, u32 bg)
{
    g_console_ink = fg;
    g_console_paper = bg;
    if (x / 8 < kCols && y / 8 < kRows)
    {
        Target()[(y / 8) * kCols + x / 8] = ch;
    }
}
void FramebufferClear(u32)
{
    std::fill(Target().begin(), Target().end(), ' ');
}
void FramebufferBeginCompose()
{
    g_composing = true;
}
void FramebufferEndCompose()
{
    g_composing = false;
    g_screen = g_frame;
}
void FramebufferPresent() {}
void CursorHide() {}
void CursorShow() {}
void WindowInputReleaseAllKeys() {}
void CompositorLock()
{
    g_wrong_lock += g_lock_depth != 0 ? 1 : 0;
    ++g_lock_depth;
}
void CompositorUnlock()
{
    --g_lock_depth;
}
const Theme& ThemeCurrent()
{
    return g_theme;
}
namespace
{
DisplayMode g_display_mode = DisplayMode::Desktop;
}
DisplayMode GetDisplayMode()
{
    return g_display_mode;
}
#include "tmc_set_display_mode.inc"
void ShellStyleResetForTheme(ThemeId) noexcept {}
bool WindowIsAlive(WindowHandle)
{
    return false;
}
void WindowSetColours(WindowHandle, u32, u32, u32, u32) {}
void WidgetRethemeAll(u32, u32, u32, u32) {}
void TaskbarSetColours(u32, u32, u32, u32, u32) {}
void CursorSetDesktopBackground(u32) {}
void CursorSetColours(u32, u32) {}
void FramebufferDropSnapshot() {}
void MenuSetColours(u32, u32, u32, u32) {}
void CalendarSetColours(u32, u32, u32, u32) {}
void NetPanelSetColours(u32, u32, u32, u32, u32) {}
void TrayFlyoutSetColours(u32, u32, u32, u32, u32, u32) {}
ThemeId ThemeCurrentId()
{
    return ThemeId::Classic;
}
namespace
{
ThemeId g_current = ThemeId::Classic;
ThemeId g_shell_style_theme = ThemeId::Classic;
struct
{
    WindowHandle h[static_cast<u32>(ThemeRole::kCount)];
} g_role_window{};
} // namespace
#include "tmc_theme_apply.inc"
bool FramebufferScreenHeld()
{
    return false; // test_broker_prompt_gate.cpp
}
void DesktopCompose(u32, const char*)
{
    g_wrong_lock += g_lock_depth != 1 ? 1 : 0;
#include "tmc_compose.inc"
    std::fill(g_screen.begin(), g_screen.end(), ' '); // the desktop: no console
}
} // namespace duetos::drivers::video

namespace duetos::security
{
#include "tmc_text_paint.inc"
bool GuardPromptActive()
{
    return false;
}
void GuardPromptHoldOffRaise() {}
void GuardPromptHoldOffEnd() {}
namespace
{
using duetos::drivers::video::GetDisplayMode;
using DisplayMode = duetos::drivers::video::DisplayMode;
bool g_prompt_saw_remote = false;
bool g_gui_prompt_active = false;
u64 g_kbd_reader_tid = 7; // this is the keyboard reader
BrokerPromptHook g_prompt_hook = nullptr;
#include "tmc_prompt_result.inc"
PromptResult RunPromptDeferred(const char*, const char*, char*, u32)
{
    return PromptResult::Busy;
}
bool DefaultPromptGui(const char*, const char*, char*, u32, u64)
{
    return false;
}
bool DeferredRequestLive(u64)
{
    return true;
}
#include "tmc_prompt_request.inc"
#include "tmc_yields_to_gate.inc"
#include "tmc_prompt_cli.inc"
#include "tmc_run_prompt.inc"
} // namespace

// A request that waits while Ctrl+Alt+Del is pressed.
bool BrokerKbdReaderPumpDeferred()
{
    char pw[64] = {};
    return RunPrompt("FILE WRITE", "PID 7 EVIL.EXE", pw, sizeof(pw)) != PromptResult::GateUp;
}
SakResult SakInTextMode(bool pending)
{
    using namespace duetos::drivers::video;
    struct
    {
        bool pending;
    } view{pending};
#include "tmc_sak_notice.inc"
    return SakResult::GateRepainted;
}
} // namespace duetos::security

namespace duetos::core::shell::internal
{
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteln;
#include "tmc_cmd_console.inc"
} // namespace duetos::core::shell::internal

namespace
{
namespace video = duetos::drivers::video;
using namespace duetos::drivers::input;

bool RunPrompt(const char* reason, const char* origin, char* pw, u32 cap)
{
    return duetos::security::RunPrompt(reason, origin, pw, cap) == duetos::security::PromptResult::Answered;
}

void Press(u16 code)
{
    KeyEvent ev{};
    ev.code = code;
    ev.source = kKeySourceLocal;
    g_keys.push_back(ev);
}

// Text mode as Ctrl+Alt+T enters it, from a desktop that hides the console.
void EnterTextMode()
{
    g_keys.clear();
    g_screen_at_read.clear();
    g_wrong_lock = 0;
    video::SetDisplayMode(video::DisplayMode::Desktop);
    (void)video::ConsoleSetActiveSession(video::kConsoleSessionDefault);
    video::ConsoleSelectShell();
    video::ConsoleClear();
    video::ConsoleSetPaintEnabled(false);
    video::SetDisplayMode(video::DisplayMode::Tty);
    video::ConsoleSetOrigin(16, 16);
    video::CompositorLock();
    video::DesktopCompose(0, nullptr);
    video::CompositorUnlock();
}

void ExpectPromptSeen(const char* where)
{
    const bool seen = !g_screen_at_read.empty() && Shows(g_screen_at_read[0], "requested from PID 7 EVIL.EXE") &&
                      Shows(g_screen_at_read[0], "password required for FILE WRITE (esc to cancel):");
    if (!seen)
        std::fprintf(stderr, "not on the screen when the first key is read: %s\n", where);
    EXPECT_TRUE(seen);
    EXPECT_EQ(g_wrong_lock, 0);
    EXPECT_EQ(g_lock_depth, 0);
}

// The prompt is on the screen before the first key is read, whatever the
// console was doing, and the screen follows each key and the end.
void TestThePromptIsSeen()
{
    char pw[64] = {};
    EnterTextMode();
    for (const u16 key : {u16{'a'}, u16{'b'}, u16{kKeyBackspace}, u16{kKeySecureAttention}, u16{'c'}, u16{kKeyEsc}})
        Press(key);
    EXPECT_FALSE(RunPrompt("FILE WRITE", "PID 7 EVIL.EXE", pw, sizeof(pw)));
    ExpectPromptSeen("plain");
    EXPECT_EQ(g_screen_at_read.size(), std::size_t{6});
    if (g_screen_at_read.size() == 6)
    {
        EXPECT_TRUE(Shows(g_screen_at_read[1], "cancel): * "));
        EXPECT_TRUE(Shows(g_screen_at_read[2], "cancel): ** "));
        EXPECT_TRUE(Shows(g_screen_at_read[3], "cancel): * ") && !Shows(g_screen_at_read[3], "**"));
        EXPECT_TRUE(Shows(g_screen_at_read[4], "[sak] secure attention: this prompt is drawn by the kernel"));
        EXPECT_TRUE(Shows(g_screen_at_read[5], "cancel): * "));
    }
    EXPECT_TRUE(Shows(g_screen, "[elevate] cancelled"));

    // The kernel log was on the screen (Ctrl+Alt+F2).
    EnterTextMode();
    video::ConsoleSelectKlog();
    Press(kKeyEsc);
    EXPECT_FALSE(RunPrompt("FILE WRITE", "PID 7 EVIL.EXE", pw, sizeof(pw)));
    ExpectPromptSeen("kernel log console");

    // Another tab of the Terminal has the shell's output.
    EnterTextMode();
    const auto tab = video::ConsoleMuxCreateSession("tab");
    EXPECT_TRUE(tab != video::kConsoleSessionInvalid && video::ConsoleSetActiveSession(tab));
    Press(kKeyEsc);
    EXPECT_FALSE(RunPrompt("FILE WRITE", "PID 7 EVIL.EXE", pw, sizeof(pw)));
    ExpectPromptSeen("second Terminal tab");
    EXPECT_TRUE(video::ConsoleSetActiveSession(video::kConsoleSessionDefault));

    // `elevate FsWrite | grep x`: the command's output goes into the pipe.
    EnterTextMode();
    char pipe[512] = {};
    u32 piped = 0;
    EXPECT_TRUE(video::ConsoleBeginCapture(pipe, sizeof(pipe), &piped));
    Press(kKeyEsc);
    EXPECT_FALSE(RunPrompt("FILE WRITE", "PID 7 EVIL.EXE", pw, sizeof(pw)));
    video::ConsoleEndCapture();
    ExpectPromptSeen("in a pipe");
}

// Ctrl+Alt+Del in text mode says whether a prompt on the screen was real.
void TestTheSecureAttentionNoticeIsSeen()
{
    using duetos::security::SakInTextMode;
    using duetos::security::SakResult;
    for (const bool klog : {false, true})
    {
        EnterTextMode();
        if (klog)
            video::ConsoleSelectKlog();
        EXPECT_TRUE(SakInTextMode(false) == SakResult::Returned);
        EXPECT_TRUE(Shows(g_screen, "[sak] secure attention: this console is drawn by the kernel."));
        EXPECT_TRUE(Shows(g_screen, "screen before this line was not DuetOS asking."));
        EXPECT_EQ(g_wrong_lock, 0);
    }
    EnterTextMode();
    Press(kKeyEsc);
    EXPECT_TRUE(SakInTextMode(true) == SakResult::Returned);
    ExpectPromptSeen("after Ctrl+Alt+Del");
    EXPECT_TRUE(Shows(g_screen_at_read[0], "an elevation request is waiting; its prompt follows."));
}

// `console`, `console hide` and `console show`, typed in text mode, are about
// the desktop: text mode has nothing else to show and stays readable.
void TestHidingTheConsoleKeepsTextMode()
{
    using duetos::core::shell::internal::CmdConsole;
    char name[] = "console";
    char hide[] = "hide";
    char show[] = "show";
    const auto compose = []()
    {
        video::CompositorLock();
        video::DesktopCompose(0, nullptr);
        video::CompositorUnlock();
    };
    const auto run = [&](char* arg)
    {
        char* argv[] = {name, arg};
        CmdConsole(arg != nullptr ? 2u : 1u, argv);
    };
    for (char* arg : {static_cast<char*>(nullptr), hide})
    {
        EnterTextMode();
        run(show);
        run(arg); // the toggle: from shown to hidden
        video::ConsoleWrite("STILL HERE");
        compose();
        EXPECT_TRUE(Shows(g_screen, "STILL HERE"));
        // Chosen again from a menu, and by a chord.
        video::SetDisplayMode(video::DisplayMode::Tty);
        compose();
        EXPECT_TRUE(Shows(g_screen, "STILL HERE"));
        // The desktop does what was asked, and only the desktop.
        video::SetDisplayMode(video::DisplayMode::Desktop);
        EXPECT_FALSE(video::ConsoleIsPaintEnabled());
        g_screen.assign(g_screen.size(), ' ');
        video::ConsoleRedraw();
        EXPECT_FALSE(Shows(g_screen, "STILL HERE"));
    }
    EnterTextMode();
    run(show);
    video::SetDisplayMode(video::DisplayMode::Desktop);
    EXPECT_TRUE(video::ConsoleIsPaintEnabled());
    video::ConsoleRedraw();
    EXPECT_TRUE(Shows(g_screen, "console"));
}

// Ctrl+Alt+Y, Ctrl+Alt+1..9 and `theme`, used in text mode: the console keeps
// the look text mode has when it is entered. On the desktop it is the theme's.
void TestAThemeChangeKeepsTextModeColours()
{
    struct Colours
    {
        u32 fg;
        u32 bg;
        u32 ink; // in text mode
    };
    for (const Colours& c : {Colours{0x000F172A, 0x00F1F5F9, 0x00E8EDF2}, Colours{0x00FFA830, 0x00100800, 0x00FFA830}})
    {
        EnterTextMode();
        video::ConsoleWrite("X");
        g_theme.console_fg = c.fg;
        g_theme.console_bg = c.bg;
        video::CompositorLock();
        video::ThemeApplyToAll();
        video::DesktopCompose(0, nullptr);
        video::CompositorUnlock();
        EXPECT_EQ(g_console_ink, c.ink);
        EXPECT_EQ(g_console_paper, 0u);

        video::SetDisplayMode(video::DisplayMode::Desktop);
        video::ConsoleSetPaintEnabled(true);
        video::ThemeApplyToAll();
        video::ConsoleRedraw();
        EXPECT_EQ(g_console_ink, c.fg);
        EXPECT_EQ(g_console_paper, c.bg);
    }
}

} // namespace

int main()
{
    video::ConsoleInit(16, 400, 0x00FFFFFF, 0);
    TestThePromptIsSeen();
    TestTheSecureAttentionNoticeIsSeen();
    TestHidingTheConsoleKeepsTextMode();
    TestAThemeChangeKeepsTextModeColours();
    return ::duetos_host_test::finish_main("text_mode_console");
}
