// A window that becomes visible owes its program one WM_PAINT, without the
// program calling InvalidateRect. Runs the shipping DoWinShow against a
// one-window desktop; the queue is what GetMessage would hand out.

#include "host_test_helper.h"

#include "util/types.h"

#include <algorithm>
#include <vector>

using duetos::i32;
using duetos::u32;
using duetos::u64;

namespace
{
struct Desk
{
    bool visible = false;
    bool dirty = false;
    bool may_activate = true;
    std::vector<u32> queue;
} g_desk;
int g_lock_depth = 0;
constexpr u32 kPaint = 0x000F;
constexpr u32 kShowWindow = 0x0018;

long Count(u32 msg)
{
    return std::count(g_desk.queue.begin(), g_desk.queue.end(), msg);
}
} // namespace

namespace duetos::arch
{
struct TrapFrame
{
    u64 rax, rdi, rsi;
};
} // namespace duetos::arch

namespace duetos::core
{
enum Cap : u32
{
    kCapInput = 7
};
struct Process
{
    u64 pid;
};
static Process g_proc{9};
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCap(const Process*, Cap)
{
    return false;
}
} // namespace duetos::core

namespace duetos::drivers::video
{
using WindowHandle = u32;
constexpr u32 kWindowInvalid = 0xFFFFFFFFu;
struct Theme
{
    u32 desktop_bg;
};
static Theme g_theme{};
const Theme& ThemeCurrent()
{
    return g_theme;
}
void DesktopCompose(u32, const char*) {}
void CompositorLock()
{
    ++g_lock_depth;
}
void CompositorUnlock()
{
    --g_lock_depth;
}
bool WindowIsAlive(WindowHandle)
{
    return true;
}
bool WindowIsVisible(WindowHandle)
{
    return g_desk.visible;
}
void WindowSetVisible(WindowHandle, bool on)
{
    g_desk.visible = on;
}
void WindowRaise(WindowHandle) {}
void WindowPostMessage(WindowHandle, u32 msg, u64, u64)
{
    g_desk.queue.push_back(msg);
}
void WindowInvalidate(WindowHandle)
{
    EXPECT_TRUE(g_lock_depth == 1);
    g_desk.dirty = true;
}
u32 WindowDrainPaints()
{
    EXPECT_TRUE(g_lock_depth == 1);
    if (!g_desk.dirty)
        return 0;
    g_desk.dirty = false;
    g_desk.queue.push_back(kPaint);
    return 1;
}
} // namespace duetos::drivers::video

namespace duetos::subsystems::win32
{
static u32 HwndToCompositorHandleForCaller(u64 hwnd, u64)
{
    return hwnd == 0x10001 ? 1u : drivers::video::kWindowInvalid;
}
static bool CallerMayActivateLocked(const core::Process*, bool)
{
    return g_desk.may_activate;
}
static void WindowShowNoActivateLocked(u32) {}
#include "win32_first_paint_show.inc"
} // namespace duetos::subsystems::win32

static u64 Show(u64 hwnd, u64 cmd)
{
    duetos::arch::TrapFrame f{0, hwnd, cmd};
    duetos::subsystems::win32::DoWinShow(&f);
    EXPECT_TRUE(g_lock_depth == 0);
    return f.rax;
}

int main()
{
    // Hidden -> shown: exactly one WM_PAINT, after WM_SHOWWINDOW.
    EXPECT_TRUE(Show(0x10001, 5) == 0);
    EXPECT_TRUE(Count(kPaint) == 1);
    EXPECT_TRUE(!g_desk.queue.empty() && g_desk.queue.front() == kShowWindow && g_desk.queue.back() == kPaint);

    // Already visible: nothing new to paint.
    g_desk.queue.clear();
    EXPECT_TRUE(Show(0x10001, 5) == 1);
    EXPECT_TRUE(Count(kPaint) == 0);

    // Hiding never paints; showing again does, also for a background program.
    EXPECT_TRUE(Show(0x10001, 0) == 1);
    EXPECT_TRUE(Count(kPaint) == 0);
    g_desk.may_activate = false;
    EXPECT_TRUE(Show(0x10001, 5) == 0);
    EXPECT_TRUE(Count(kPaint) == 1);

    // A handle the caller does not own changes nothing.
    g_desk.queue.clear();
    EXPECT_TRUE(Show(0x10002, 5) == 0);
    EXPECT_TRUE(g_desk.queue.empty());
    return ::duetos_host_test::finish_main("test_win32_first_paint");
}
