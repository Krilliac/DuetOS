// Submitting a shell line runs the command, and commands such as `theme
// duetaero` take CompositorLock themselves. The lock is not recursive, so the
// three paths that submit from the keyboard reader must drop it first:
//   - the palette's RunShellCommand action,
//   - Enter in the quake dropdown terminal,
//   - Enter in the Terminal app window.
//
// Compiled verbatim from kernel/core/boot_tasks.cpp (the three blocks). The
// terminal stand-in runs a "command" on newline that takes CompositorLock the
// way ApplyThemeAndRepaint does, and records a self-deadlock if it is held.

#include "host_test_helper.h"

#include "drivers/video/overlay_order.h"
#include "util/types.h"

#include <string>

namespace
{
int g_lock_depth = 0;
int g_deadlocks = 0;
int g_unbalanced = 0;
int g_commands_run = 0;
std::string g_line;
std::string g_submitted;
bool g_quake_open = false;
int g_composes_unlocked = 0;
} // namespace

namespace duetos
{
namespace drivers::video
{
void CompositorLock()
{
    if (g_lock_depth != 0)
        ++g_deadlocks; // the kernel would hang (lockdep panic) right here
    ++g_lock_depth;
}
void CompositorUnlock()
{
    if (g_lock_depth == 0)
        ++g_unbalanced;
    else
        --g_lock_depth;
}
void CursorHide() {}
void CursorShow() {}
void DesktopCompose(u32, const char*)
{
    if (g_lock_depth == 0)
        ++g_composes_unlocked;
}
bool QuakeShellIsTargetOpen()
{
    return g_quake_open;
}
void QuakeShellOpen()
{
    g_quake_open = true;
}
void QuakeShellToggle()
{
    g_quake_open = !g_quake_open;
}
bool QuakeShellFeedKey(u16, u8)
{
    return false;
}
bool QuakeShellFeedChar(char c)
{
    g_line.push_back(c);
    return true;
}
} // namespace drivers::video

namespace apps::terminal
{
bool TerminalFeedChar(char c)
{
    if (c != '\n' && c != '\r')
    {
        g_line.push_back(c);
        return true;
    }
    // ShellSubmit -> a command that repaints under CompositorLock.
    g_submitted = g_line;
    g_line.clear();
    ++g_commands_run;
    drivers::video::CompositorLock();
    drivers::video::CompositorUnlock();
    return true;
}
bool TerminalFeedCharDirect(char c)
{
    return TerminalFeedChar(c);
}
using WindowHandle = u32;
WindowHandle TerminalWindow()
{
    return 7u;
}
} // namespace apps::terminal
namespace core
{
// Ctrl+C in the console; no case here presses it.
void ShellInterruptLine() {}
} // namespace core
} // namespace duetos

namespace
{
using duetos::u16;
using duetos::u32;
using duetos::u8;
using duetos::drivers::video::CompositorLock;
using duetos::drivers::video::CompositorUnlock;
using duetos::drivers::video::OverlaySurface;
using duetos::drivers::video::QuakeShellIsTargetOpen;
using duetos::drivers::video::QuakeShellOpen;

void compose_desktop_locked()
{
    duetos::drivers::video::DesktopCompose(0u, nullptr);
}
void SerialWrite(const char*) {}
// boot_tasks.cpp's exclusive open (it closes the other overlays first): the
// palette case calls it only while the console is not up, so it opens.
void QuakeShellToggleExclusive()
{
    QuakeShellOpen();
}
u32 desktop_bg()
{
    return 0u;
}

enum class QuickLaunchCommand
{
    RunShellCommand,
};
struct Action
{
    const char* label;
};

void PaletteRunShell(const Action& act)
{
    switch (QuickLaunchCommand::RunShellCommand)
    {
#include "submit_palette_case.inc"
    }
}

constexpr u16 kKeyEnter = 0x0D;
constexpr u16 kKeyBackspace = 0x08;
struct KeyEvent
{
    u16 code;
    u8 modifiers;
};

// One key event through the reader's quake-dropdown block.
void QuakeKey(u16 code)
{
    const KeyEvent ev{code, 0};
    const bool meta = false;
    const bool alt = false;
    const bool ctrl = false;
    const bool shift = false;
    const OverlaySurface keys = QuakeShellIsTargetOpen() ? OverlaySurface::QuakeShell : OverlaySurface::Desktop;
    for (int once = 0; once < 1; ++once)
    {
#include "submit_quake_block.inc"
    }
}

// One character through the reader's Terminal-window path: the focused-app
// dispatch runs under CompositorLock, the deferred submit after it.
void TerminalAppKey(char key)
{
    const u32 active = duetos::apps::terminal::TerminalWindow();
    bool defer_terminal_submit = false;
    auto feed_char_to_active = [&](char ch) -> bool
    {
#include "submit_terminal_route.inc"
        return false;
    };
    duetos::drivers::video::CompositorLock();
    (void)feed_char_to_active(key);
#include "submit_terminal_after_unlock.inc"
}

void Reset()
{
    g_lock_depth = 0;
    g_deadlocks = 0;
    g_unbalanced = 0;
    g_commands_run = 0;
    g_line.clear();
    g_submitted.clear();
    g_quake_open = false;
    g_composes_unlocked = 0;
}

void ExpectCleanSubmit(const char* command)
{
    EXPECT_EQ(g_commands_run, 1);
    EXPECT_TRUE(g_submitted == command);
    EXPECT_EQ(g_deadlocks, 0);
    EXPECT_EQ(g_unbalanced, 0);
    EXPECT_EQ(g_lock_depth, 0);
    EXPECT_EQ(g_composes_unlocked, 0);
}

void TestPaletteRunShell()
{
    Reset();
    PaletteRunShell(Action{"> theme duetaero"});
    EXPECT_TRUE(g_quake_open);
    ExpectCleanSubmit("theme duetaero");

    // Embedded newlines in the label do not submit early.
    Reset();
    PaletteRunShell(Action{">echo a\nb\r"});
    ExpectCleanSubmit("echo ab");

    // An empty command still submits once, unlocked.
    Reset();
    PaletteRunShell(Action{">"});
    ExpectCleanSubmit("");
}

void TestQuakeEnter()
{
    Reset();
    g_quake_open = true;
    for (const char* c = "ver"; *c != '\0'; ++c)
        QuakeKey(static_cast<u16>(*c));
    EXPECT_EQ(g_commands_run, 0);
    EXPECT_EQ(g_lock_depth, 0);
    QuakeKey(kKeyEnter);
    ExpectCleanSubmit("ver");
}

void TestTerminalAppEnter()
{
    for (const char newline : {'\n', '\r'})
    {
        Reset();
        for (const char* c = "ver"; *c != '\0'; ++c)
            TerminalAppKey(*c);
        EXPECT_EQ(g_commands_run, 0);
        EXPECT_EQ(g_lock_depth, 0);
        TerminalAppKey(newline);
        ExpectCleanSubmit("ver");
    }
}

} // namespace

int main()
{
    TestPaletteRunShell();
    TestQuakeEnter();
    TestTerminalAppEnter();
    return duetos_host_test::finish_main("compositor_submit_unlocked");
}
