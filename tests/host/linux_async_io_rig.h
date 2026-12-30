#pragma once
// Rig for host tests of kernel/subsystems/linux/syscall_async_io.cpp: the
// whole production file is included, so its pools and file-local helpers are
// reachable, and pipes and eventfds are the real ipc/pipe_pool.cpp and
// syscall_pipe.cpp. Sockets and inotify queues are fakes. The fd table is a
// 16-row model, the clocks are plain variables, and a wait never sleeps: it
// records its step, moves the clock by it and runs an optional hook. User
// pointers are plain host pointers.
//
// With LINUX_ASYNC_RIG_REAL_FDS defined the fd table is the real one as well
// (linux_fd_core_rig.h): descriptions, KFiles and handles, with real locks, so
// a test may use it from several threads.
//
// Include exactly once, from the test's own .cpp.

// The target defines DUETOS_HOST_TEST for pipe_pool.cpp. The kernel headers
// hide their kernel-only declarations behind it, and this file needs those.
#undef DUETOS_HOST_TEST

#include "host_test_helper.h"

#include "subsystems/linux/syscall_async_io.cpp"

#include "log/klog.h"

#include <cstring>
#include <memory>
#include <vector>

namespace linux_async_rig
{
using namespace duetos;

inline core::Process g_proc;
#ifdef LINUX_ASYNC_RIG_REAL_FDS
inline auto& g_fds = g_proc.linux_fds;
#else
inline core::Process::LinuxFd g_fds[16];
#endif
inline u16 g_generation = 1;
inline u64 g_now_tick = 1000;
inline u64 g_mono_ns = 0; // time::MonotonicNs, which programs never see
// clock_gettime(CLOCK_MONOTONIC) minus g_mono_ns: the vDSO page has a rate of
// its own, so the two drift apart.
inline i64 g_vdso_ahead_ns = 0;
inline u64 g_realtime_ns = 0;
inline u64 g_realtime_step_ns = 1; // 1 s = no TSC, the wall clock is the RTC
// How much of tick g_now_tick has already passed.
inline u64 g_tick_phase_ns = 0;
// Clock made while g_async_lock was held, which stops every CPU
// that needs the lock for as long as a clock reading takes.
inline u32 g_clock_reads_under_lock = 0;
// Called once, after a clock reading was taken and before it is returned:
// what another CPU does in between.
inline void (*g_after_clock_read)() = nullptr;
inline u64 g_boottime_offset_ns = 0;
inline u64 g_poll_sequence = 1;
inline u64 g_signal_sequence = 1;
inline u64 g_signal_pending = 0;
inline sched::WaitQueue g_poll_wq{};
inline bool g_user_faults = false;

// Every block, by its length in ticks (~0 = no timeout).
inline std::vector<u64> g_waits;
// Called for each block, after the clock moved. Return false to end the wait
// as cancelled (-EINTR). Without a hook the 64th block is cancelled, so a
// wait that never ends fails the test instead of hanging it.
inline bool (*g_wait_hook)() = nullptr;

// Socket 0 .. 3: what the net layer would report.
struct FakeSocket
{
    bool readable;
    bool writable;
    bool hangup;
    bool peer_done;
    u64 in_changes;
    u64 out_changes;
};
inline FakeSocket g_sockets[4];

inline bool g_inotify_readable = false;
inline u64 g_inotify_changes = 0;

// Tick `ticks` tick boundaries further, with every clock.
inline void PassTicks(u64 ticks)
{
    if (ticks == 0)
        return;
    const u64 ns = ticks * sched::kSchedTickNs - g_tick_phase_ns;
    g_tick_phase_ns = 0;
    g_now_tick += ticks;
    g_mono_ns += ns;
    g_realtime_ns += ns;
}

inline sched::WaitQueueBlockResult Block(const u64* sequence, u64 observed, u64 ticks)
{
    if (sequence != nullptr && *sequence != observed)
        return sched::WaitQueueBlockResult::SequenceChanged;
    g_waits.push_back(ticks);
    if (ticks != ~u64{0})
        PassTicks(ticks);
    if (g_wait_hook != nullptr ? !g_wait_hook() : g_waits.size() >= 64)
        return sched::WaitQueueBlockResult::Cancelled;
    return sequence != nullptr && *sequence != observed ? sched::WaitQueueBlockResult::Woken
                                                        : sched::WaitQueueBlockResult::TimedOut;
}
} // namespace linux_async_rig

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

#ifndef LINUX_ASYNC_RIG_REAL_FDS
namespace duetos::sync
{
// One thread: a lock taken twice is a self-deadlock in the kernel.
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    if (lock.next_ticket != lock.now_serving)
    {
        std::fprintf(stderr, "spinlock taken twice\n");
        std::abort();
    }
    lock.next_ticket = lock.next_ticket + 1;
    return IrqFlags{};
}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    lock.now_serving = lock.now_serving + 1;
}
} // namespace duetos::sync
#endif

namespace duetos::sched
{
u64 SchedNowTicks()
{
    return linux_async_rig::g_now_tick;
}
u64 CurrentTaskId()
{
    return 1;
}
core::Process* SchedFindProcessByPidRetained(u64)
{
    return nullptr;
}
#ifndef LINUX_ASYNC_RIG_REAL_WAITS
Task* WaitQueueWakeOne(WaitQueue*)
{
    return nullptr;
}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
WaitQueueBlockResult WaitQueueBlockTimeoutCancellable(WaitQueue*, u64 ticks)
{
    return linux_async_rig::Block(nullptr, 0, ticks);
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedCancellable(WaitQueue*, const u64* sequence, u64 observed)
{
    return linux_async_rig::Block(sequence, observed, ~u64{0});
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64* sequence, u64 observed,
                                                                         u64 ticks)
{
    return linux_async_rig::Block(sequence, observed, ticks);
}
#endif
} // namespace duetos::sched

#ifndef LINUX_ASYNC_RIG_REAL_FDS
namespace duetos::ipc
{
core::Result<KFile*> KFileCreate(KFileKind, u32, KFilePoolRelease, void*, u32)
{
    static KFile file{};
    return &file;
}
void KObjectRelease(KObject*) {}
} // namespace duetos::ipc
#endif

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
Process* CurrentProcess()
{
    return &linux_async_rig::g_proc;
}
void ProcessRelease(Process*) {}
bool ProcessHasCap(const Process*, Cap)
{
    return true;
}
u64 RecordSandboxDenial(Cap)
{
    return 1;
}
#ifndef LINUX_ASYNC_RIG_REAL_FDS
bool LinuxFdAcquire(Process*, u32 fd, u8 expected_state, LinuxFdAcquired* acquired)
{
    using linux_async_rig::g_fds;
    if (fd >= 16 || g_fds[fd].state == 0 || (expected_state != 0 && g_fds[fd].state != expected_state))
        return false;
    *acquired = LinuxFdAcquired{};
    acquired->snapshot = g_fds[fd];
    return true;
}
bool LinuxFdAcquiredClone(const LinuxFdAcquired* source, LinuxFdAcquired* clone_out)
{
    *clone_out = *source;
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired* acquired)
{
    *acquired = LinuxFdAcquired{};
}
bool LinuxFdWatchAcquire(const LinuxFdAcquired* source, LinuxFdAcquired* watch, u64* description_out)
{
    *watch = *source;
    *description_out = 0;
    return true;
}
void LinuxFdWatchRelease(LinuxFdAcquired* watch)
{
    *watch = LinuxFdAcquired{};
}
void LinuxFdDetachedRelease(LinuxFdDetached*, const Process*) {}
bool LinuxFdUnbindAcquired(Process*, u32, const LinuxFdAcquired*, LinuxFdDetached*)
{
    return false;
}
bool LinuxFdPrepare(LinuxFdPrepared* prepared, const Process::LinuxFd& payload, ipc::KObject* kfile, u32)
{
    *prepared = LinuxFdPrepared{};
    prepared->snapshot = payload;
    prepared->kfile_ref = kfile;
    return true;
}
void LinuxFdPreparedRelease(LinuxFdPrepared* prepared)
{
    *prepared = LinuxFdPrepared{};
}
i32 LinuxFdBindLowest(Process*, u32 lo, LinuxFdPrepared* prepared, bool, LinuxFdAcquired*)
{
    for (u32 fd = lo; fd < 16; ++fd)
    {
        if (linux_async_rig::g_fds[fd].state != 0)
            continue;
        linux_async_rig::g_fds[fd] = prepared->snapshot;
        linux_async_rig::g_fds[fd].generation = ++linux_async_rig::g_generation;
        *prepared = LinuxFdPrepared{};
        return static_cast<i32>(fd);
    }
    return -1;
}
bool LinuxFdBindPairLowest(Process* p, u32 lo, LinuxFdPrepared* first, LinuxFdPrepared* second, u32* first_fd,
                           u32* second_fd, LinuxFdAcquired*, LinuxFdAcquired*)
{
    *first_fd = static_cast<u32>(LinuxFdBindLowest(p, lo, first, false, nullptr));
    *second_fd = static_cast<u32>(LinuxFdBindLowest(p, lo, second, false, nullptr));
    return *first_fd < 16 && *second_fd < 16;
}
#endif
u64 ProcessLinuxSignalPendingSnapshot(const Process*)
{
    return linux_async_rig::g_signal_pending;
}
u64 ProcessLinuxSignalEventSequenceSnapshot(const Process*)
{
    return linux_async_rig::g_signal_sequence;
}
void ProcessLinuxSignalNotifyWaiters(Process*) {}
void ProcessLinuxSignalRestorePending(Process*, u64) {}
sched::WaitQueueBlockResult ProcessWaitForLinuxSignalEvent(Process*, u64)
{
    return sched::WaitQueueBlockResult::Cancelled;
}
ProcessLifecycleState ProcessLifecycleLoad(const Process*)
{
    return ProcessLifecycleState::Published;
}
} // namespace duetos::core

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    if (src == nullptr || linux_async_rig::g_user_faults)
        return false;
    std::memcpy(dst, src, len);
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    if (dst == nullptr || linux_async_rig::g_user_faults)
        return false;
    std::memcpy(dst, src, len);
    return true;
}
} // namespace duetos::mm

namespace duetos::subsystems::linux
{
bool LinuxDevPtsIsFd(const core::Process::LinuxFd&)
{
    return false;
}
u32 LinuxDevPtsPollMask(const core::Process::LinuxFd&)
{
    return 0;
}
} // namespace duetos::subsystems::linux

namespace duetos::subsystems::linux::internal
{
u64 TakeReading(u64 now);
u64 TakeReading(u64 now)
{
    using namespace linux_async_rig;
    if (g_async_lock.next_ticket != g_async_lock.now_serving)
    {
        ++g_clock_reads_under_lock;
        return now;
    }
    void (*const hook)() = g_after_clock_read;
    g_after_clock_read = nullptr;
    if (hook != nullptr)
        hook();
    return now;
}
// What clock_gettime reports.
u64 LinuxRealtimeVdsoNowNs()
{
    using namespace linux_async_rig;
    return TakeReading(g_realtime_ns - g_realtime_ns % g_realtime_step_ns);
}
u64 LinuxClockAxisNowNs(LinuxClockAxis axis);
u64 LinuxClockAxisNowNs(LinuxClockAxis axis)
{
    using namespace linux_async_rig;
    if (axis == LinuxClockAxis::Wall)
        return LinuxRealtimeVdsoNowNs();
    const u64 mono = g_mono_ns + static_cast<u64>(g_vdso_ahead_ns);
    return TakeReading(axis == LinuxClockAxis::Boottime ? mono + g_boottime_offset_ns : mono);
}
void LinuxPollEventWake()
{
    __atomic_add_fetch(&linux_async_rig::g_poll_sequence, 1, __ATOMIC_ACQ_REL);
}
u64 LinuxPollEventSequenceSnapshot()
{
    return __atomic_load_n(&linux_async_rig::g_poll_sequence, __ATOMIC_ACQUIRE);
}
const u64* LinuxPollEventSequenceAddress()
{
    return &linux_async_rig::g_poll_sequence;
}
sched::WaitQueue* LinuxPollEventWq()
{
    return &linux_async_rig::g_poll_wq;
}
core::Process* LinuxPidfdAcquireTarget(const core::LinuxFdAcquired&)
{
    return nullptr;
}
bool LinuxWaitInterrupted(core::Process*)
{
    return false;
}
u64 LinuxWaitClampTicks(const core::Process*, u64 deadline_tick, u64 max_step)
{
    return LinuxWaitChunkTicks(linux_async_rig::g_now_tick, deadline_tick, max_step, 0, 0, sched::kSchedTickNs);
}
bool LinuxSigsuspendBegin(core::Process*, u64, u64)
{
    return true;
}
void LinuxSigsuspendRestoreIfPending(core::Process*, u64) {}
bool LinuxClaimSignal(core::Process*, u64, u64, LinuxClaimedSignal*)
{
    return false;
}
void LinuxUnclaimSignal(core::Process*, const LinuxClaimedSignal&) {}
void LinuxResolveClaimedTimer(core::Process*, LinuxClaimedSignal&) {}

bool SocketFdReadReady(u32 idx)
{
    return linux_async_rig::g_sockets[idx].readable;
}
bool SocketFdWriteReady(u32 idx)
{
    return linux_async_rig::g_sockets[idx].writable;
}
bool SocketFdHangup(u32 idx)
{
    return linux_async_rig::g_sockets[idx].hangup;
}
void SocketFdPollTokens(u32 idx, u64* in, u64* out);
void SocketFdPollTokens(u32 idx, u64* in, u64* out)
{
    *in = linux_async_rig::g_sockets[idx].in_changes;
    *out = linux_async_rig::g_sockets[idx].out_changes;
}
bool SocketFdPeerFinished(u32 idx);
bool SocketFdPeerFinished(u32 idx)
{
    return linux_async_rig::g_sockets[idx].peer_done;
}
bool InotifyPollState(u32 idx, u64* token);
bool InotifyPollState(u32, u64* token)
{
    *token = linux_async_rig::g_inotify_changes;
    return linux_async_rig::g_inotify_readable;
}
#ifndef LINUX_ASYNC_RIG_REAL_QUEUES // msg_queues.cpp and fanotify.cpp are linked in
bool FanotifyPollState(u32, u64* token)
{
    *token = 0;
    return false;
}
void PosixMqPollState(u32, bool* readable, bool* writable, u64* token)
{
    *readable = *writable = false;
    *token = 0;
}
#endif
} // namespace duetos::subsystems::linux::internal

#ifdef LINUX_ASYNC_RIG_REAL_FDS
#include "linux_fd_core_rig.h"
#endif

namespace linux_async_rig
{
namespace li = ::duetos::subsystems::linux::internal;

template <typename T> u64 User(T* pointer)
{
    return reinterpret_cast<u64>(pointer);
}

inline void Reset()
{
#ifdef LINUX_ASYNC_RIG_REAL_FDS
    CloseAll(g_proc);
    g_proc.linux_rlimit_nofile_cur = 16;
#endif
    for (auto& fd : g_fds)
        fd = {};
    for (u32 i = 0; i < 3; ++i)
        g_fds[i].state = 1; // reserved tty
    for (auto& socket : g_sockets)
        socket = {};
    for (u32 i = 0; i < 8; ++i)
    {
        li::EpollRelease(i);
        li::TimerfdRelease(i);
        li::SignalfdRelease(i);
    }
    g_now_tick = 1000;
    g_tick_phase_ns = 0;
    g_mono_ns = 5'000'000'000ull;
    g_vdso_ahead_ns = 0;
    g_realtime_step_ns = 1;
    g_realtime_ns = 1'800'000'000ull * 1'000'000'000ull;
    g_boottime_offset_ns = 0;
    g_clock_reads_under_lock = 0;
    g_after_clock_read = nullptr;
    g_signal_pending = 0;
    g_inotify_readable = false;
    g_waits.clear();
    g_wait_hook = nullptr;
    g_user_faults = false;
}

// A descriptor of one of the faked kinds: 6 = socket, 10 = inotify.
inline i32 OpenFake(u8 state, u32 idx)
{
    core::Process::LinuxFd payload{};
    payload.state = state;
    payload.first_cluster = idx;
    core::LinuxFdPrepared prepared{};
#ifdef LINUX_ASYNC_RIG_REAL_FDS
    if (!core::LinuxFdPrepare(&prepared, payload, nullptr, 0))
        return -1;
#else
    prepared.snapshot = payload;
#endif
    return core::LinuxFdBindLowest(&g_proc, 3, &prepared, false, nullptr);
}

inline void Close(i32 fd)
{
#ifdef LINUX_ASYNC_RIG_REAL_FDS
    core::LinuxFdClose(&g_proc, static_cast<u32>(fd));
#else
    g_fds[fd] = {};
#endif
}
} // namespace linux_async_rig
