// The end of DoWinTrackPopup (kernel/subsystems/win32/window_syscall.cpp): the
// thread waits for its popup menu. When the thread is being killed the wait
// ends, the menu goes, and the one popup slot of the system is free again.
#include "host_test_helper.h"

#include "util/types.h"

#include <functional>
#include <utility>

namespace duetos::arch
{
struct TrapFrame
{
    u64 rax = 0xDEAD;
};
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace
{
using namespace duetos;
struct StillWaiting
{
};
std::function<void()> g_while_waiting; // runs with the popup's lock dropped
bool g_killed = false;
bool g_lock_held = false;
bool g_compositor_held = false;
bool g_menu_open = false;
u32 g_menu_context = 0;
u32 g_posted = 0;
} // namespace

namespace duetos::sched
{
struct Mutex
{
};
struct Condvar
{
};
enum class WaitQueueBlockResult : u8
{
    Woken,
    TimedOut,
    Cancelled,
};
void MutexLock(Mutex*)
{
    EXPECT_FALSE(g_lock_held);
    g_lock_held = true;
}
void MutexUnlock(Mutex*)
{
    g_lock_held = false;
}
void CondvarSignal(Condvar*) {}
// A plain wait is not woken by a kill: with nobody left to close the menu it
// never returns.
[[maybe_unused]] void CondvarWait(Condvar*, Mutex*)
{
    if (!g_while_waiting)
        throw StillWaiting{};
    g_lock_held = false;
    std::exchange(g_while_waiting, nullptr)();
    g_lock_held = true;
}
[[maybe_unused]] WaitQueueBlockResult CondvarWaitCancellable(Condvar* cv, Mutex* m)
{
    if (g_killed)
        return WaitQueueBlockResult::Cancelled;
    CondvarWait(cv, m);
    return g_killed ? WaitQueueBlockResult::Cancelled : WaitQueueBlockResult::Woken;
}
} // namespace duetos::sched

namespace duetos::subsystems::win32
{
constexpr u32 kTrackPopupSentinelCtx = 0xFFFFFFFFu;
constexpr u32 kTpFlagReturnCmd = 0x0100;
constexpr u32 kTpFlagNoNotify = 0x0080;
constexpr u32 kWindowInvalid = 0xFFFFFFFFu;
void TrackPopupCompleteFromKernel(u32 action_id);
void TrackPopupMenuCancelled(u32 context);

namespace
{
sched::Mutex g_tp_lock{};
sched::Condvar g_tp_done{};
bool g_tp_in_flight = false;
bool g_tp_completed = false;
u64 g_tp_owner_pid = 0;
u32 g_tp_result = 0;
u32 g_tp_caller_flags = 0;
u64 g_tp_hwnd_biased = 0;

void CompositorLock()
{
    EXPECT_FALSE(g_lock_held); // compositor first, then the popup lock
    g_compositor_held = true;
}
void CompositorUnlock()
{
    g_compositor_held = false;
}
bool MenuIsOpen()
{
    return g_menu_open;
}
u32 MenuContext()
{
    return g_menu_context;
}
void MenuClose()
{
    const bool was_open = std::exchange(g_menu_open, false);
    const u32 context = std::exchange(g_menu_context, 0);
    if (was_open)
        TrackPopupMenuCancelled(context);
}
struct Theme
{
    u32 desktop_bg = 0;
};
Theme ThemeCurrent()
{
    return {};
}
void DesktopCompose(u32, const char*) {}
u32 HwndToCompositorHandleForCaller(u64, u64)
{
    return 1;
}
bool WindowIsAlive(u32)
{
    return true;
}
void WindowPostMessage(u32, u32, u32, u32)
{
    ++g_posted;
}
} // namespace

#include "tpc_menu_cancelled.inc"
#include "tpc_complete.inc"

void WaitForPopup(arch::TrapFrame* frame)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    const struct
    {
        u64 pid = 7;
    } process, *proc = &process;
    {
#include "tpc_wait.inc"
    }
}
} // namespace duetos::subsystems::win32

namespace
{
using namespace duetos::subsystems::win32;

void OpenPopup()
{
    g_tp_in_flight = true;
    g_tp_completed = false;
    g_tp_owner_pid = 7;
    g_tp_result = 0;
    g_menu_open = true;
    g_menu_context = kTrackPopupSentinelCtx;
    g_lock_held = false;
    g_posted = 0;
    g_killed = false;
}

u64 Wait()
{
    arch::TrapFrame frame{};
    try
    {
        WaitForPopup(&frame);
    }
    catch (const StillWaiting&)
    {
        return ~u64{0};
    }
    EXPECT_FALSE(g_lock_held);
    EXPECT_FALSE(g_compositor_held);
    return frame.rax;
}

void ExpectSlotFree()
{
    EXPECT_FALSE(g_tp_in_flight);
    EXPECT_FALSE(g_menu_open);
    EXPECT_EQ(g_tp_owner_pid, 0u);
}

} // namespace

int main()
{
    // Killed before the wait, and while waiting.
    OpenPopup();
    g_killed = true;
    EXPECT_EQ(Wait(), 0u);
    ExpectSlotFree();
    OpenPopup();
    g_while_waiting = [] { g_killed = true; };
    EXPECT_EQ(Wait(), 0u);
    ExpectSlotFree();
    EXPECT_EQ(g_posted, 0u);

    // The user picks an entry: at once, or after a wake-up that meant nothing.
    OpenPopup();
    TrackPopupCompleteFromKernel(42);
    EXPECT_EQ(Wait(), 42u);
    ExpectSlotFree();
    EXPECT_EQ(g_posted, 1u);
    OpenPopup();
    g_while_waiting = [] { g_while_waiting = [] { TrackPopupCompleteFromKernel(43); }; };
    EXPECT_EQ(Wait(), 43u);
    ExpectSlotFree();

    // Picked and killed at the same moment: the pick was first.
    OpenPopup();
    g_while_waiting = []
    {
        TrackPopupCompleteFromKernel(44);
        g_killed = true;
    };
    EXPECT_EQ(Wait(), 44u);
    ExpectSlotFree();
    return duetos_host_test::finish_main("track_popup_cancel");
}
