// WM_TIMER cadence: the win-timer thread sleeps several scheduler ticks between
// passes, so WindowTimerTick must measure elapsed ticks, not count its calls.
//
// Compiles the real WindowTimerSet / WindowThreadTimerSet / WindowTimerTick
// bodies from kernel/drivers/video/widget.cpp against the real GUI message
// queue, with a virtual clock. Checked: the rate at a 5-tick poll, no drift,
// no burst after a stall, and at most one queued WM_TIMER per timer.

#include "host_test_helper.h"

#include "drivers/video/backdrop_blur.h"
#include "drivers/video/gui_message_queue.h"
#include "drivers/video/widget.h"

#include "debug/probes.h"
#include "sync/spinlock.h"

// Single-threaded test: the queue locks only have to exist.
namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
void SpinLockAssertHeld(const SpinLock&) {}
} // namespace duetos::sync

#include "drivers/video/gui_message_queue.cpp"

#if __has_include("drivers/video/ui_cadence.h")
#include "drivers/video/ui_cadence.h"
#endif

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

static duetos::u64 g_now = 1000;

namespace duetos::sched
{
u64 SchedNowTicks()
{
    return g_now;
}
} // namespace duetos::sched

namespace duetos::drivers::video
{

struct RegisteredWindow
{
    u64 owner_pid;
    u64 owner_tid;
};
static RegisteredWindow g_windows[4] = {{0, 0}, {7, 70}, {7, 70}, {8, 80}};

static bool WindowValid(WindowHandle h)
{
    return h > 0 && h < 4;
}
u32 WindowPublicHandle(WindowHandle h)
{
    return 0x10000u + h;
}
void WindowMsgWakeAll() {}
[[maybe_unused]] static void CadenceKickLocked() {}

bool WindowPostMessage(WindowHandle h, u32 message, u64 wparam, u64 lparam)
{
    const WindowMsg queued{WindowPublicHandle(h), message, wparam, lparam};
    return GuiMessagePost(g_windows[h].owner_pid, g_windows[h].owner_tid, queued);
}
bool WindowPostThreadMessage(u64 pid, u64 tid, u32 message, u64 wparam, u64 lparam)
{
    const WindowMsg queued{0, message, wparam, lparam};
    return GuiMessagePost(pid, tid, queued);
}

// Superset of the slot layouts, so the test also builds against a tree that
// still counts calls.
struct WindowTimerSlot
{
    bool in_use;
    u32 timer_id;
    u64 owner_pid;
    u64 owner_tid;
    WindowHandle hwnd;
    u32 interval_ticks;
    u32 remaining_ticks;
    u64 due_tick;
};
static WindowTimerSlot g_timers[kWindowTimersMax] = {};
static u32 g_thread_timer_next_id = 1;

#include "wtc_find_timer_slot.inc"
#include "wtc_alloc_timer_slot.inc"
#include "wtc_window_timer_set.inc"
#include "wtc_thread_timer_set.inc"
#include "wtc_window_timer_tick.inc"

} // namespace duetos::drivers::video

using namespace duetos;
using namespace duetos::drivers::video;

namespace
{

// A tree that counts calls has no argument to pass the clock in.
template <class... None> void TickWithoutClock(None... none)
{
    WindowTimerTick(none...);
}
template <class Now> void Tick(Now now)
{
    if constexpr (requires { WindowTimerTick(now); })
        WindowTimerTick(now);
    else
        TickWithoutClock<>();
}

// Drain one task queue and count its WM_TIMER messages per timer id.
struct Counts
{
    u32 by_id[8] = {};
    u32 total = 0;
};
Counts Drain(u64 pid, u64 tid)
{
    Counts c{};
    GuiMessageClaim claim{};
    while (GuiMessageSnapshot(pid, tid, 0, &claim))
    {
        if (claim.message.message == 0x0113u && claim.message.wparam < 8)
            ++c.by_id[claim.message.wparam];
        ++c.total;
        if (!GuiMessageCommit(claim, true))
            break;
    }
    return c;
}

void ResetTimers()
{
    for (auto& t : g_timers)
        t = {};
    (void)Drain(7, 70);
    (void)Drain(8, 80);
}

} // namespace

int main()
{
    EXPECT_TRUE(GuiMessageEnsureQueue(7, 70));
    EXPECT_TRUE(GuiMessageEnsureQueue(8, 80));

    // Rate: three 500 ms window timers plus one 500 ms thread timer for 17 s,
    // with the thread's idle sleep of 5 ticks between passes.
    {
        ResetTimers();
        for (u32 id = 1; id <= 3; ++id)
            EXPECT_TRUE(WindowTimerSet(7, 1, id, 500));
        const u32 thread_id = WindowThreadTimerSet(8, 80, 0, 500);
        EXPECT_TRUE(thread_id != 0 && thread_id < 8);
        Counts window{};
        Counts thread{};
        for (u32 pass = 0; pass < 1700 / 5; ++pass)
        {
            g_now += 5;
            Tick(g_now);
            const Counts w = Drain(7, 70);
            const Counts t = Drain(8, 80);
            for (u32 id = 0; id < 8; ++id)
            {
                window.by_id[id] += w.by_id[id];
                thread.by_id[id] += t.by_id[id];
            }
        }
        std::printf("17 s of 500 ms timers: window %u/%u/%u, thread %u (want 34 each)\n", window.by_id[1],
                    window.by_id[2], window.by_id[3], thread.by_id[thread_id]);
        for (u32 id = 1; id <= 3; ++id)
            EXPECT_TRUE(window.by_id[id] == 34);
        EXPECT_TRUE(thread.by_id[thread_id] == 34);
    }

    // No drift: a 70 ms timer polled every 5 ticks still averages 70 ms,
    // because the next deadline follows the old one and not the late pass.
    {
        ResetTimers();
        EXPECT_TRUE(WindowTimerSet(7, 1, 1, 70));
        u32 fired = 0;
        for (u32 pass = 0; pass < 700; ++pass)
        {
            g_now += 5;
            Tick(g_now);
            fired += Drain(7, 70).by_id[1];
        }
        std::printf("35 s of a 70 ms timer polled at 50 ms: %u (want 500)\n", fired);
        EXPECT_TRUE(fired == 500);
    }

    // No burst: after a 10 s stall one message is due, not a hundred, and the
    // following passes go back to the normal rate.
    {
        ResetTimers();
        EXPECT_TRUE(WindowTimerSet(7, 1, 1, 100));
        g_now += 1000;
        Tick(g_now);
        EXPECT_TRUE(Drain(7, 70).total == 1);
        u32 fired = 0;
        for (u32 pass = 0; pass < 20; ++pass)
        {
            g_now += 5;
            Tick(g_now);
            fired += Drain(7, 70).by_id[1];
        }
        EXPECT_TRUE(fired == 10);
    }

    // Coalescing: an application that does not pump has one WM_TIMER per timer
    // in its queue, whatever the elapsed time, and other messages still fit.
    {
        ResetTimers();
        EXPECT_TRUE(WindowTimerSet(7, 1, 1, 50));
        EXPECT_TRUE(WindowTimerSet(7, 1, 2, 50));
        EXPECT_TRUE(WindowTimerSet(7, 2, 1, 50)); // same id, another window
        for (u32 pass = 0; pass < 400; ++pass)
        {
            g_now += 5;
            Tick(g_now);
        }
        EXPECT_TRUE(WindowPostMessage(1, 0x0100, 'A', 0));
        const Counts c = Drain(7, 70);
        std::printf("20 s without a pump: %u messages queued (want 4)\n", c.total);
        EXPECT_TRUE(c.by_id[1] == 2);
        EXPECT_TRUE(c.by_id[2] == 1);
        EXPECT_TRUE(c.total == 4);
    }

    // A thread timer whose queue is gone is dropped.
    {
        ResetTimers();
        const u32 id = WindowThreadTimerSet(8, 80, 0, 50);
        EXPECT_TRUE(id != 0);
        (void)GuiMessageReapTask(8, 80);
        for (u32 pass = 0; pass < 50; ++pass)
        {
            g_now += 5;
            Tick(g_now);
        }
        EXPECT_TRUE(FindTimerSlot(8, kWindowInvalid, id) == kWindowTimersMax);
    }

    return duetos_host_test::finish_main("test_win_timer_cadence");
}
