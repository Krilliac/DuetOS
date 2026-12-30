// signal(7): a handler runs while the program waits in wait4, waitid, a futex,
// semop, msgsnd/msgrcv or an mq call, and the call returns EINTR. The waits and
// the signal publication are the real code; the scheduler is a model with real
// threads. `g_in_window` runs where a wait asks the scheduler to park, that is
// between its last check and its sleep.

#include "host_test_helper.h"

#include "mm/address_space.h"
#include "mm/cow.h"
#include "mm/uaccess_bounds.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <thread>

using namespace duetos;

namespace
{
core::Process g_proc;
std::mutex g_sched; // the scheduler lock of the model
std::condition_variable g_wake;
std::map<const sched::WaitQueue*, u64> g_wakes_of; // wakes sent to a queue
bool g_asleep = false;                             // g_sched
bool g_killed = false;                             // g_sched
std::atomic<u32> g_timeouts{0};                    // parks that ended by their time
std::atomic<bool> g_overslept{false};              // a second without the wake that was due
std::atomic<u64> g_alarm_tick{0};
std::function<void()> g_in_window; // used once, by the waiting thread
std::recursive_mutex g_spin;       // every kernel spinlock

void RunOnce(std::function<void()>& hook)
{
    if (hook)
    {
        const std::function<void()> fn = std::move(hook);
        hook = nullptr;
        fn();
    }
}

sched::WaitQueueBlockResult Park(sched::WaitQueue* wq, const u64* sequence, u64 observed, u64 ticks)
{
    RunOnce(g_in_window);
    std::unique_lock<std::mutex> lock(g_sched);
    if (g_killed)
        return sched::WaitQueueBlockResult::Cancelled;
    if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed)
        return sched::WaitQueueBlockResult::SequenceChanged;
    if (ticks == 0)
        return sched::WaitQueueBlockResult::TimedOut;
    const u64 seen = g_wakes_of[wq];
    const u64 limit = ticks < 1000 ? ticks : 1000;
    g_asleep = true;
    g_wake.notify_all();
    const bool woken =
        g_wake.wait_for(lock, std::chrono::milliseconds(limit), [&] { return g_killed || g_wakes_of[wq] != seen; });
    g_asleep = false;
    if (g_killed)
        return sched::WaitQueueBlockResult::Cancelled;
    if (woken)
        return sched::WaitQueueBlockResult::Woken;
    if (limit != ticks || g_timeouts > 100)
    {
        g_overslept = true; // unwind instead of hanging
        return sched::WaitQueueBlockResult::Cancelled;
    }
    ++g_timeouts;
    return sched::WaitQueueBlockResult::TimedOut;
}
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_spin.lock();
    return {};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_spin.unlock();
}
} // namespace duetos::sync

namespace duetos::sched
{
// One tick of the model lasts a millisecond.
u64 SchedNowTicks()
{
    return static_cast<u64>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count());
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue* wq, const u64* sequence,
                                                                         u64 observed, u64 ticks)
{
    return Park(wq, sequence, observed, ticks);
}
u64 WaitQueueWakeAll(WaitQueue* wq)
{
    std::lock_guard<std::mutex> lock(g_sched);
    ++g_wakes_of[wq];
    g_wake.notify_all();
    return 0;
}
void SchedKickCpusRunningProcess(const core::Process*) {}
} // namespace duetos::sched

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, len);
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, len);
    return true;
}
u64 AddressSpaceProbePteRaw(const AddressSpace*, u64)
{
    return 0;
}
} // namespace duetos::mm

namespace duetos::core
{
[[noreturn]] void Panic(const char* where, const char* what)
{
    std::fprintf(stderr, "%s: %s\n", where, what);
    std::abort();
}
namespace
{
std::mutex g_child_lock;
bool g_child_exited = false;              // g_child_lock
std::function<void()> g_after_child_scan; // used once, by the waiting thread

namespace arch
{
u64 ReadRflags()
{
    return 0;
}
void Cli() {}
void Sti() {}
} // namespace arch
#include "lws_advance_sequence.inc"
#include "lws_wake_waits.inc"
#include "lws_wake_readers.inc"
} // namespace

#include "lws_raise_pending.inc"
#include "lws_wait_register.inc"
#include "lws_wait_unregister.inc"

Process* CurrentProcess()
{
    return &g_proc;
}
LinuxChildWaitResult ProcessClaimLinuxChild(Process* parent, i64, Process::LinuxChildExit* exit, u64* token,
                                            u64* observed)
{
    {
        std::lock_guard<std::mutex> lock(g_child_lock);
        *observed = __atomic_load_n(&parent->linux_child_event_sequence, __ATOMIC_ACQUIRE);
        if (g_child_exited)
        {
            exit->pid = 42;
            *token = 1;
            return LinuxChildWaitResult::Exited;
        }
    }
    RunOnce(g_after_child_scan);
    return LinuxChildWaitResult::Pending;
}
bool ProcessAbortLinuxChildClaim(Process*, u64)
{
    return true;
}
bool ProcessCommitLinuxChildClaim(Process*, u64)
{
    return true;
}
} // namespace duetos::core

namespace duetos::subsystems::linux::internal
{
bool LinuxWaitInterrupted(core::Process* p)
{
    const u64 alarm = g_alarm_tick;
    if (alarm != 0 && sched::SchedNowTicks() >= alarm)
    {
        g_alarm_tick = 0;
        (void)core::ProcessLinuxSignalRaisePending(p, 14);
    }
    return __atomic_load_n(&p->linux_pending_signals, __ATOMIC_ACQUIRE) != 0;
}
u64 LinuxWaitClampTicks(const core::Process*, u64 deadline_tick, u64 max_step)
{
    const u64 now = sched::SchedNowTicks();
    const u64 alarm = g_alarm_tick;
    if (now >= deadline_tick)
        return 0;
    u64 step = deadline_tick - now < max_step ? deadline_tick - now : max_step;
    if (alarm != 0)
        step = alarm <= now ? 1 : (alarm - now < step ? alarm - now : step);
    return step;
}
u64 NowNs()
{
    return sched::SchedNowTicks() * 10'000'000ULL;
}
i64 LinuxFutexWakeAddress(core::Process* proc, u64 uaddr, u32 max_wake, u32 bitset = 0xFFFFFFFFu);
#include "lws_wait_on_object.inc"
namespace
{
constexpr u32 kWNOHANG = 0x1;
constexpr i64 kWaitPidAny = -1;
#include "lws_encode_wstatus.inc"
#include "lws_child_event.inc"
constexpr i64 kFutexEtimedout = -110;
constexpr u64 kMiscUserHalfMaxExclusive = ~u64{0}; // user memory is host memory here
#include "lws_ns_to_ticks.inc"
#include "lws_sign_extend12.inc"
// The extracted span ends with the name of the function after the pool.
[[maybe_unused]] u64 MsToTicksCeil(u64);
#include "lws_waiter_pool.inc"
(u64);
namespace sem
{
#include "lws_sem_deadline.inc"
;
#include "lws_sem_wait.inc"
} // namespace sem
namespace mq
{
constexpr i64 kETimedOut = -110;
#include "lws_mq_publish.inc"
#include "lws_mq_wait.inc"
#include "lws_mq_deadline.inc"
} // namespace mq
} // namespace
#include "lws_do_futex.inc"
#include "lws_do_wait4.inc"
#include "lws_do_waitid.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
namespace li = ::duetos::subsystems::linux::internal;

constexpr i64 kIntr = -4;
constexpr i64 kReady = 1;
constexpr u32 kUsr1 = 10;
constexpr u32 kChld = 17;

// A queue object as sysv_ipc.cpp and msg_queues.cpp keep one.
std::mutex g_object_lock;
sched::WaitQueue g_object_wq;
u64 g_object_sequence = 1;
bool g_object_ready = false; // g_object_lock
alignas(4) u32 g_word = 0;

// The loop of SemOperate, DoMsgrcv and the mq calls around one wait step.
template <typename Step> i64 WaitForObject(Step step)
{
    while (true)
    {
        u64 observed = 0;
        {
            std::lock_guard<std::mutex> lock(g_object_lock);
            if (g_object_ready)
                return kReady;
            observed = __atomic_load_n(&g_object_sequence, __ATOMIC_ACQUIRE);
        }
        const i64 rv = step(observed);
        if (rv != 0)
            return rv;
    }
}

void PublishObject()
{
    {
        std::lock_guard<std::mutex> lock(g_object_lock);
        g_object_ready = true;
        li::mq::WaitSequencePublishLocked(&g_object_sequence);
    }
    (void)sched::WaitQueueWakeAll(&g_object_wq);
}

void ExitChild()
{
    {
        std::lock_guard<std::mutex> lock(core::g_child_lock);
        core::g_child_exited = true;
        __atomic_fetch_add(&g_proc.linux_child_event_sequence, 1, __ATOMIC_RELEASE);
    }
    (void)sched::WaitQueueWakeAll(&g_proc.linux_wait_wq);
}

i64 SemWait(bool timed)
{
    const li::sem::SemDeadline deadline{timed, sched::SchedNowTicks() + 1900};
    return WaitForObject([&](u64 observed)
                         { return li::sem::SemWaitCancellable(&g_object_wq, &g_object_sequence, observed, deadline); });
}

i64 MqWait(bool timed)
{
    const u64 deadline = sched::SchedNowTicks() + 1900;
    return WaitForObject(
        [&](u64 observed)
        { return li::mq::WaitWithDeadline(&g_object_wq, &g_object_sequence, observed, deadline, !timed); });
}

i64 MsgWait()
{
    return WaitForObject(
        [](u64 observed) -> i64
        { return li::mq::WaitForSequenceChangeCancellable(&g_object_wq, &g_object_sequence, observed) ? 0 : kIntr; });
}

i64 FutexWait(bool timed)
{
    const i64 timeout[2] = {19, 0}; // 1900 model ticks
    return li::DoFutex(reinterpret_cast<u64>(&g_word), 0x80, 0, timed ? reinterpret_cast<u64>(timeout) : 0, 0, 0);
}

struct WaitCall
{
    const char* name;
    i64 (*run)();
    void (*event)(); // what the call waits for
    i64 done;        // its result then
};

const WaitCall kCalls[] = {
    {"wait4", [] { return li::DoWait4(~u64{0}, 0, 0, 0); }, ExitChild, 42},
    {"waitid", [] { return li::DoWaitid(0, 0, 0, 4, 0); }, ExitChild, 0},
    {"futex", [] { return FutexWait(false); },
     [] { EXPECT_EQ(li::DoFutex(reinterpret_cast<u64>(&g_word), 0x81, 1, 0, 0, 0), i64{1}); }, 0},
    {"futex with a timeout", [] { return FutexWait(true); },
     [] { EXPECT_EQ(li::DoFutex(reinterpret_cast<u64>(&g_word), 0x81, 1, 0, 0, 0), i64{1}); }, 0},
    {"semop", [] { return SemWait(false); }, PublishObject, kReady},
    {"semtimedop", [] { return SemWait(true); }, PublishObject, kReady},
    {"msgrcv", [] { return MsgWait(); }, PublishObject, kReady},
    {"mq_receive", [] { return MqWait(false); }, PublishObject, kReady},
    {"mq_timedreceive", [] { return MqWait(true); }, PublishObject, kReady},
};

void Reset()
{
    __atomic_store_n(&g_proc.linux_pending_signals, 0, __ATOMIC_RELEASE);
    core::g_child_exited = false;
    g_object_ready = false;
    g_killed = false;
    g_in_window = nullptr;
    core::g_after_child_scan = nullptr;
    g_alarm_tick = 0;
    g_timeouts = 0;
    g_overslept = false;
}

void Raise(u32 sig)
{
    EXPECT_TRUE(core::ProcessLinuxSignalRaisePending(&g_proc, sig));
}

// `max_timeouts`: steps that may end by their time (a due alarm does).
void ExpectResult(const WaitCall& call, const char* what, i64 expected, u32 max_timeouts = 0)
{
    const i64 got = call.run();
    if (got != expected || g_overslept || g_timeouts > max_timeouts)
        std::fprintf(stderr, "%s, %s: result %lld, %u timeouts, overslept %d\n", call.name, what,
                     static_cast<long long>(got), g_timeouts.load(), g_overslept.load() ? 1 : 0);
    EXPECT_EQ(got, expected);
    EXPECT_FALSE(g_overslept.load());
    EXPECT_TRUE(g_timeouts <= max_timeouts);
}

// Runs `act` on another thread once the waiter sleeps.
template <typename Act> void ExpectAsleepThen(const WaitCall& call, const char* what, Act act, i64 expected)
{
    Reset();
    std::thread other(
        [&]
        {
            {
                std::unique_lock<std::mutex> lock(g_sched);
                g_wake.wait_for(lock, std::chrono::seconds(2), [] { return g_asleep; });
            }
            act();
        });
    ExpectResult(call, what, expected);
    other.join();
}

void TestEveryWait()
{
    for (const WaitCall& call : kCalls)
    {
        Reset();
        Raise(kUsr1);
        ExpectResult(call, "signal before", kIntr);

        Reset();
        g_in_window = [] { Raise(kUsr1); };
        ExpectResult(call, "signal in the window", kIntr);

        Reset();
        g_in_window = call.event;
        ExpectResult(call, "event in the window", call.done);

        ExpectAsleepThen(call, "signal while asleep", [] { Raise(kUsr1); }, kIntr);
        ExpectAsleepThen(call, "event while asleep", call.event, call.done);
        ExpectAsleepThen(
            call, "kill while asleep",
            []
            {
                std::lock_guard<std::mutex> lock(g_sched);
                g_killed = true;
                g_wake.notify_all();
            },
            kIntr);

        // alarm(2): nobody sends anything, the wait itself has to look.
        Reset();
        g_alarm_tick = sched::SchedNowTicks() + 30;
        ExpectResult(call, "alarm while asleep", kIntr, 60);
    }
}

// A child exits, and SIGCHLD has a handler. The row is published before the
// signal, so the wait returns the child and not EINTR.
void TestChildBeforeItsSignal()
{
    for (u32 i = 0; i < 2; ++i)
    {
        const WaitCall& call = kCalls[i];
        const auto exit_and_signal = []
        {
            ExitChild();
            Raise(kChld);
        };
        Reset();
        core::g_after_child_scan = exit_and_signal;
        ExpectResult(call, "SIGCHLD right after the scan", call.done);
        ExpectAsleepThen(call, "SIGCHLD while asleep", exit_and_signal, call.done);
    }
}

// Signals at any moment of the wait, against other events on the same queue.
void TestNoSignalIsLost()
{
    Reset();
    constexpr u32 kRounds = 3000;
    std::atomic<u32> handled{0};
    std::atomic<bool> stop{false};
    std::thread waiter(
        [&]
        {
            while (handled < kRounds && !g_overslept)
            {
                if (MsgWait() != kIntr)
                    break;
                __atomic_store_n(&g_proc.linux_pending_signals, 0, __ATOMIC_RELEASE);
                ++handled;
            }
        });
    std::thread noise(
        [&]
        {
            while (!stop)
            {
                {
                    std::lock_guard<std::mutex> lock(g_object_lock);
                    li::mq::WaitSequencePublishLocked(&g_object_sequence);
                }
                (void)sched::WaitQueueWakeAll(&g_object_wq);
                std::this_thread::yield();
            }
        });
    u32 sent = 0;
    for (; sent < kRounds && !g_overslept; ++sent)
    {
        Raise(kUsr1);
        const u64 end = sched::SchedNowTicks() + 3000;
        while (handled <= sent && !g_overslept && sched::SchedNowTicks() < end)
            std::this_thread::yield();
        if (handled <= sent)
            break;
    }
    EXPECT_EQ(sent, kRounds);
    if (sent != kRounds)
        PublishObject();
    waiter.join();
    stop = true;
    noise.join();
    EXPECT_FALSE(g_overslept.load());
}

} // namespace

int main()
{
    TestEveryWait();
    TestChildBeforeItsSignal();
    TestNoSignalIsLost();
    return ::duetos_host_test::finish_main("linux_wait_signals");
}
