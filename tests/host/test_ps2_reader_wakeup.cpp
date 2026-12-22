// Hosted test for the keyboard reader of kernel/drivers/input/ps2kbd.cpp
// against producers on other CPUs: IrqHandler and KeyboardInjectEvent run
// while Ps2KeyboardRead looks at the rings or goes to sleep.
//
// Real code under test, compiled verbatim: both rings, RingPop, WakeReader, IrqHandler,
// KeyboardInjectEvent, Ps2KeyboardRead and Ps2KeyboardShutdown. The wait queue
// is a model of sched.cpp: a wake with nobody queued is not remembered, and
// the sequence form compares under the scheduler lock before it sleeps.
//   test_ps2_reader_wakeup           the window, step by step, on one thread
//   test_ps2_reader_wakeup threads   producers and reader on their own threads
#include "host_test_helper.h"

#include "drivers/input/ps2_modifiers.h"
#include "drivers/input/ps2kbd.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/saturating.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <mutex>
#include <thread>
#include <utility>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

std::atomic<int> g_port{-1}; // the 8042's output byte, -1 = none

std::mutex g_sched_mutex; // g_sched_lock
std::condition_variable g_sched_cv;
u64 g_queued = 0;
u64 g_woken = 0;
std::function<void()> g_before_sleep; // what another CPU does once the reader has decided to sleep
u32 g_sleeps = 0;                     // step-by-step mode: how often the reader really slept
bool g_threads = false;

void Sleep(const u64* sequence, u64 seen)
{
    if (g_before_sleep)
    {
        const std::function<void()> other_cpu = std::exchange(g_before_sleep, nullptr);
        other_cpu();
    }
    std::unique_lock<std::mutex> lock(g_sched_mutex);
    if (sequence != nullptr && __atomic_load_n(sequence, __ATOMIC_ACQUIRE) != seen)
    {
        return;
    }
    if (!g_threads)
    {
        ++g_sleeps; // nobody is left to wake it; go on so that the test can say so
        return;
    }
    ++g_queued;
    g_sched_cv.wait(lock, [] { return g_woken != 0; });
    --g_woken;
}

} // namespace

namespace duetos::arch
{
void Cli() {} // masks interrupts of the calling CPU only
void Sti() {}
u8 Inb(u16 port)
{
    if (port == 0x64)
    {
        return g_port.load(std::memory_order_relaxed) >= 0 ? 0x01 : 0x00;
    }
    return static_cast<u8>(g_port.exchange(-1, std::memory_order_relaxed));
}
void IoApicMask(u32) {}
} // namespace duetos::arch
namespace duetos::acpi
{
u32 IsaIrqToGsi(u8 irq)
{
    return irq;
}
} // namespace duetos::acpi
namespace duetos::core
{
[[noreturn]] void Panic(const char* a, const char* b)
{
    std::fprintf(stderr, "PANIC %s %s\n", a, b);
    std::exit(3);
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void InputActivityStamp() {}
} // namespace duetos::core
namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util
namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& l)
{
    const u32 ticket = __atomic_fetch_add(&l.next_ticket, 1u, __ATOMIC_ACQ_REL);
    while (__atomic_load_n(&l.now_serving, __ATOMIC_ACQUIRE) != ticket)
    {
        std::this_thread::yield();
    }
    return {};
}
void SpinLockRelease(SpinLock& l, IrqFlags)
{
    __atomic_fetch_add(&l.now_serving, 1u, __ATOMIC_RELEASE);
}
} // namespace duetos::sync
namespace duetos::sched
{
void WaitQueueBlock(WaitQueue*)
{
    Sleep(nullptr, 0);
}
bool WaitQueueBlockIfSequenceUnchanged(WaitQueue*, const u64* sequence, u64 observed_sequence)
{
    Sleep(sequence, observed_sequence);
    return true;
}
u64 g_ticks = 100;
u64 SchedNowTicks()
{
    return g_ticks;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeout(WaitQueue*, const u64* sequence, u64 observed_sequence,
                                                              u64 ticks)
{
    const u32 before = g_sleeps;
    Sleep(sequence, observed_sequence);
    if (g_sleeps == before)
    {
        return WaitQueueBlockResult::SequenceChanged;
    }
    g_ticks += ticks; // nobody wakes it on one thread: the time runs out
    return WaitQueueBlockResult::TimedOut;
}
Task* WaitQueueWakeOne(WaitQueue*)
{
    std::lock_guard<std::mutex> lock(g_sched_mutex);
    if (g_queued != 0)
    {
        --g_queued;
        ++g_woken;
        g_sched_cv.notify_one();
    }
    return nullptr;
}
} // namespace duetos::sched

namespace duetos::drivers::input
{
namespace
{
using arch::Inb;
constexpr u8 kKbdIsaIrq = 1;
bool s_kbd_initialised = true;
#include "ps2_wake_command_state.inc"
#include "ps2_wake_inject.inc"
#include "ps2_wake_ports.inc"
#include "ps2_wake_ring.inc"
#include "ps2_wake_scan_consts.inc"
#include "ps2_wake_ring_pop.inc"
#include "ps2_wake_stats.inc"
#include "ps2_wake_status.inc"
constinit duetos::sched::WaitQueue g_readers{};
#include "ps2_wake_wake_reader.inc"
#include "ps2_wake_irq_handler.inc"
} // namespace
#include "ps2_wake_inject_event.inc"
#include "ps2_wake_read.inc"
#include "ps2_wake_shutdown.inc"

namespace
{

// A byte arrives on the CPU that takes IRQ 1.
void KeyIrq(u8 byte)
{
    g_port.store(byte, std::memory_order_relaxed);
    IrqHandler();
}

void Inject(u16 code)
{
    KeyEvent ev{};
    ev.code = code;
    KeyboardInjectEvent(ev);
}

// Both rings are empty, the reader has seen that, and then the event comes:
// it must not be slept over.
void EventBeforeSleep()
{
    g_before_sleep = [] { KeyIrq(0x1E); };
    EXPECT_EQ(int(Ps2KeyboardRead()), 0x1E);
    EXPECT_EQ(g_sleeps, 0u);

    g_sleeps = 0;
    g_before_sleep = [] { Inject('a'); };
    EXPECT_EQ(int(Ps2KeyboardRead()), 0); // "look at the injected events"
    EXPECT_EQ(g_sleeps, 0u);
    KeyEvent ev{};
    EXPECT_TRUE(InjectRingPop(&ev));
    EXPECT_EQ(int(ev.code), int('a'));

    // The same while the reader waits for its own timed wake, which then comes.
    g_reader_wake_tick = sched::g_ticks + 50;
    g_before_sleep = [] { KeyIrq(0x1E); };
    EXPECT_EQ(int(Ps2KeyboardRead()), 0x1E);
    EXPECT_EQ(g_sleeps, 0u);
    EXPECT_EQ(int(Ps2KeyboardRead()), 0);
    EXPECT_EQ(g_sleeps, 1u);
    EXPECT_TRUE(InjectRingPop(&ev) && ev.source == kKeySourceInternal);
    EXPECT_EQ(g_reader_wake_tick, u64(0));
    g_sleeps = 0;
}

// A module stop must not write the cursor that belongs to the reader, which
// may be about to advance it. What was typed before the stop is still read.
void StopKeepsTheCursors()
{
    for (u8 b : {u8(0x1E), u8(0x1F), u8(0x20)})
    {
        KeyIrq(b);
    }
    EXPECT_EQ(int(Ps2KeyboardRead()), 0x1E);
    const u64 tail = g_ring_tail;
    EXPECT_TRUE(Ps2KeyboardShutdown().has_value());
    EXPECT_EQ(g_ring_tail, tail);
    EXPECT_EQ(g_ring_head - g_ring_tail, u64(2));
    s_kbd_initialised = true;
    if (g_ring_head != g_ring_tail)
    {
        EXPECT_EQ(int(Ps2KeyboardRead()), 0x1F);
        EXPECT_EQ(int(Ps2KeyboardRead()), 0x20);
    }
}

// The ring full, one more byte, and cursors that wrap at 64.
void FullRing()
{
    for (u32 round = 0; round < 3; ++round)
    {
        for (u32 i = 0; i < kRingSize + 1; ++i)
        {
            KeyIrq(u8(i + 1));
        }
        for (u32 i = 0; i < kRingSize; ++i)
        {
            EXPECT_EQ(int(Ps2KeyboardRead()), int(i + 1));
        }
        EXPECT_EQ(g_ring_head, g_ring_tail);
    }
}

// Waits until the reader has taken `n` events; false after two seconds.
bool Taken(const std::atomic<u32>& taken, u32 n)
{
    const auto start = std::chrono::steady_clock::now();
    while (taken.load(std::memory_order_acquire) < n)
    {
        if (std::chrono::steady_clock::now() - start > std::chrono::seconds(2))
        {
            return false;
        }
        std::this_thread::yield();
    }
    return true;
}

// Each producer sends its next event when the reader has taken the last one,
// so most looks at the rings find them empty and race with the next event.
void Threads(u32 count)
{
    g_threads = true;
    std::atomic<u32> bytes{0};
    std::atomic<u32> events{0};
    std::atomic<u32> wrong{0};
    std::atomic<bool> stop{false};
    std::thread reader(
        [&]
        {
            while (!stop.load(std::memory_order_acquire))
            {
                const u8 b = Ps2KeyboardRead();
                KeyEvent ev{};
                if (b != 0)
                {
                    wrong += b != 1 + bytes.load() % 100;
                    bytes.fetch_add(1, std::memory_order_release);
                }
                while (InjectRingPop(&ev))
                {
                    wrong += ev.code != 1 + events.load() % 100;
                    events.fetch_add(1, std::memory_order_release);
                }
            }
        });
    std::atomic<u32> lost{0};
    std::thread cpu0(
        [&]
        {
            for (u32 i = 0; i < count && lost == 0; ++i)
            {
                KeyIrq(u8(1 + i % 100));
                lost += Taken(bytes, i + 1) ? 0u : 1u;
            }
        });
    std::thread cpu1(
        [&]
        {
            for (u32 i = 0; i < count && lost == 0; ++i)
            {
                Inject(u16(1 + i % 100));
                lost += Taken(events, i + 1) ? 0u : 1u;
            }
        });
    cpu0.join();
    cpu1.join();
    EXPECT_EQ(lost.load(), 0u);
    EXPECT_EQ(wrong.load(), 0u);
    std::printf("bytes %u, events %u of %u each\n", bytes.load(), events.load(), count);
    stop = true;
    for (u32 i = 0; i < 100; ++i) // out of whatever sleep it is in
    {
        Inject(1);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    reader.join();
}

} // namespace
} // namespace duetos::drivers::input

int main(int argc, char** argv)
{
    using namespace duetos::drivers::input;
    if (argc > 1 && std::strcmp(argv[1], "threads") == 0)
    {
        Threads(20000);
    }
    else
    {
        EventBeforeSleep();
        StopKeepsTheCursors();
        FullRing();
    }
    return ::duetos_host_test::finish_main("test_ps2_reader_wakeup");
}
