/*
 * Linux pipe(2) / pipe2(2) / eventfd(2) / eventfd2(2) — syscall front-end
 * and Linux eventfd pool.
 *
 * Three LinuxFd kinds land here (state values 3, 4, 5):
 *   state=3 -> pipe-read end,  first_cluster = kernel pipe pool index
 *   state=4 -> pipe-write end, first_cluster = kernel pipe pool index
 *   state=5 -> eventfd,        first_cluster = eventfd pool index
 *
 * Pipe backing storage, refcounting, ring buffers, and cancellable waits
 * live in the kernel-owned IPC pipe pool (`kernel/ipc/pipe_pool.{h,cpp}`,
 * `namespace duetos::ipc`). This TU owns only the Linux eventfd pool
 * (`g_eventfd_pool` guarded by `g_eventfd_lock`) and the Linux fd-binding
 * syscall handlers (`DoPipe`, `DoPipe2`, `DoEventfd`, `DoEventfd2`).
 *
 * Wired into syscall_io.cpp's DoRead / DoWrite and syscall_file.cpp's
 * DoClose dispatch by state value — see those files for the arms.
 */

#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/syscall_pipe.h"

#include "arch/x86_64/serial.h"
#include "ipc/kfile.h"
#include "ipc/pipe_pool.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::subsystems::linux::internal
{

void LinuxPollEventWake();

namespace
{

constexpr u32 kEventfdPoolCap = 16;

struct Eventfd
{
    bool in_use;
    bool closing;
    u8 _pad[2];
    u32 refs;
    u32 pins;
    u64 counter;
    // Monotonic predicate epoch bridges g_eventfd_lock to scheduler enqueue.
    // Producers publish the epoch before waking read_wq; consumers snapshot
    // it under g_eventfd_lock and revalidate under g_sched_lock.
    u64 read_sequence;
    // The same for writers that wait for room: published by every read.
    u64 write_sequence;
    bool semaphore; // EFD_SEMAPHORE; O_NONBLOCK lives in the description
    u8 _pad2[7];
    sched::WaitQueue read_wq;
    sched::WaitQueue write_wq;
};

// The counter never holds ~0: a write that would reach it waits.
constexpr u64 kEventfdMax = ~u64{0} - 1;

Eventfd g_eventfd_pool[kEventfdPoolCap];
constinit sync::SpinLock g_eventfd_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

u64 WaitSequenceSnapshotLocked(const u64* sequence)
{
    return __atomic_load_n(sequence, __ATOMIC_ACQUIRE);
}

void WaitSequencePublishLocked(u64* sequence)
{
    const u64 observed = __atomic_load_n(sequence, __ATOMIC_RELAXED);
    if (observed != ~u64{0})
        __atomic_store_n(sequence, observed + 1, __ATOMIC_RELEASE);
}

struct EventfdPin
{
    u32 idx;
    Eventfd* eventfd;

    explicit EventfdPin(u32 value) : idx(value), eventfd(nullptr)
    {
        if (value >= kEventfdPoolCap)
            return;
        sync::SpinLockGuard guard(g_eventfd_lock);
        Eventfd& e = g_eventfd_pool[value];
        if (e.in_use && !e.closing && e.pins != ~0U)
        {
            ++e.pins;
            eventfd = &e;
        }
    }

    ~EventfdPin()
    {
        if (eventfd == nullptr)
            return;
        sync::SpinLockGuard guard(g_eventfd_lock);
        Eventfd& e = g_eventfd_pool[idx];
        if (e.pins > 0)
            --e.pins;
        if (e.pins == 0 && e.refs == 0)
        {
            e.in_use = false;
            e.closing = false;
            e.counter = 0;
            e.read_sequence = 0;
            e.write_sequence = 0;
        }
    }

    EventfdPin(const EventfdPin&) = delete;
    EventfdPin& operator=(const EventfdPin&) = delete;

    explicit operator bool() const { return eventfd != nullptr; }
};

bool EventfdWaitCancellable(sched::WaitQueue* wq, const u64* sequence, u64 observed_sequence)
{
    // A saturated sequence can no longer prove that no producer raced this
    // wait. Retain bounded polling as a fail-closed fallback: it still exposes
    // cancellation, but cannot park forever after a lost producer wake.
    if (observed_sequence == ~u64{0})
    {
        return sched::WaitQueueBlockTimeoutCancellable(wq, 1) != sched::WaitQueueBlockResult::Cancelled;
    }
    return sched::WaitQueueBlockIfSequenceUnchangedCancellable(wq, sequence, observed_sequence) !=
           sched::WaitQueueBlockResult::Cancelled;
}

i32 EventfdAlloc(u64 initval, bool semaphore)
{
    sync::SpinLockGuard guard(g_eventfd_lock);
    for (u32 i = 0; i < kEventfdPoolCap; ++i)
    {
        Eventfd& e = g_eventfd_pool[i];
        if (e.in_use)
            continue;
        e.in_use = true;
        e.closing = false;
        e.refs = 1;
        e.pins = 0;
        e.counter = initval;
        e.read_sequence = 1;
        e.write_sequence = 1;
        e.semaphore = semaphore;
        e.read_wq.head = nullptr;
        e.read_wq.tail = nullptr;
        e.write_wq.head = nullptr;
        e.write_wq.tail = nullptr;
        return static_cast<i32>(i);
    }
    return -1;
}

} // namespace

void EventfdRetain(u32 idx)
{
    if (idx >= kEventfdPoolCap)
        return;
    sync::SpinLockGuard guard(g_eventfd_lock);
    Eventfd& e = g_eventfd_pool[idx];
    if (e.in_use && !e.closing && e.refs != ~0U)
        ++e.refs;
}

void EventfdRelease(u32 idx)
{
    if (idx >= kEventfdPoolCap)
        return;
    bool wake = false;
    auto flags = sync::SpinLockAcquire(g_eventfd_lock);
    Eventfd& e = g_eventfd_pool[idx];
    if (!e.in_use || e.refs == 0)
    {
        sync::SpinLockRelease(g_eventfd_lock, flags);
        return;
    }
    --e.refs;
    if (e.refs == 0)
    {
        e.closing = true;
        WaitSequencePublishLocked(&e.read_sequence);
        WaitSequencePublishLocked(&e.write_sequence);
        wake = true;
        if (e.pins == 0)
        {
            e.in_use = false;
            e.closing = false;
            e.counter = 0;
            e.read_sequence = 0;
            e.write_sequence = 0;
        }
    }
    sync::SpinLockRelease(g_eventfd_lock, flags);
    if (wake)
    {
        sched::WaitQueueWakeAll(&e.read_wq);
        sched::WaitQueueWakeAll(&e.write_wq);
        LinuxPollEventWake();
    }
}

i64 EventfdRead(u32 idx, u64 user_dst, u64 len, bool nonblocking)
{
    if (idx >= kEventfdPoolCap || len < 8)
        return kEINVAL;
    EventfdPin pin(idx);
    if (!pin)
        return 0;
    while (true)
    {
        auto flags = sync::SpinLockAcquire(g_eventfd_lock);
        Eventfd& e = *pin.eventfd;
        if (!e.in_use || e.closing)
        {
            sync::SpinLockRelease(g_eventfd_lock, flags);
            return 0;
        }
        if (e.counter == 0)
        {
            if (nonblocking)
            {
                sync::SpinLockRelease(g_eventfd_lock, flags);
                return kEAGAIN;
            }
            sched::WaitQueue* wq = &e.read_wq;
            const u64 observed_sequence = WaitSequenceSnapshotLocked(&e.read_sequence);
            sync::SpinLockRelease(g_eventfd_lock, flags);
            if (!EventfdWaitCancellable(wq, &e.read_sequence, observed_sequence))
                return kEINTR;
            continue;
        }
        u64 out;
        if (e.semaphore)
        {
            out = 1;
            --e.counter;
        }
        else
        {
            out = e.counter;
            e.counter = 0;
        }
        WaitSequencePublishLocked(&e.write_sequence);
        sync::SpinLockRelease(g_eventfd_lock, flags);
        // All of them: how many now fit depends on what each wants to add.
        sched::WaitQueueWakeAll(&e.write_wq);
        LinuxPollEventWake();
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_dst), &out, sizeof(out)))
            return kEFAULT;
        return 8;
    }
}

bool EventfdReady(u32 idx)
{
    if (idx >= kEventfdPoolCap)
        return false;
    sync::SpinLockGuard guard(g_eventfd_lock);
    const Eventfd& e = g_eventfd_pool[idx];
    return e.in_use && !e.closing && e.counter > 0;
}

bool EventfdWriteReady(u32 idx)
{
    if (idx >= kEventfdPoolCap)
        return false;
    sync::SpinLockGuard guard(g_eventfd_lock);
    const Eventfd& e = g_eventfd_pool[idx];
    return e.in_use && !e.closing && e.counter < kEventfdMax;
}

void EventfdPollTokens(u32 idx, u64* in, u64* out)
{
    *in = 0;
    *out = 0;
    if (idx >= kEventfdPoolCap)
        return;
    sync::SpinLockGuard guard(g_eventfd_lock);
    *in = WaitSequenceSnapshotLocked(&g_eventfd_pool[idx].read_sequence);
    *out = WaitSequenceSnapshotLocked(&g_eventfd_pool[idx].write_sequence);
}

i64 EventfdWrite(u32 idx, u64 user_src, u64 len, bool nonblocking)
{
    if (idx >= kEventfdPoolCap || len < 8)
        return kEINVAL;
    u64 in = 0;
    if (!mm::CopyFromUser(&in, reinterpret_cast<const void*>(user_src), sizeof(in)))
        return kEFAULT;
    if (in == static_cast<u64>(-1))
        return kEINVAL;
    EventfdPin pin(idx);
    if (!pin)
        return kEINVAL;
    while (true)
    {
        auto flags = sync::SpinLockAcquire(g_eventfd_lock);
        Eventfd& e = *pin.eventfd;
        if (!e.in_use || e.closing)
        {
            sync::SpinLockRelease(g_eventfd_lock, flags);
            return kEINVAL;
        }
        if (in > kEventfdMax - e.counter)
        {
            if (nonblocking)
            {
                sync::SpinLockRelease(g_eventfd_lock, flags);
                return kEAGAIN;
            }
            const u64 observed_sequence = WaitSequenceSnapshotLocked(&e.write_sequence);
            sync::SpinLockRelease(g_eventfd_lock, flags);
            if (!EventfdWaitCancellable(&e.write_wq, &e.write_sequence, observed_sequence))
                return kEINTR;
            continue;
        }
        e.counter += in;
        WaitSequencePublishLocked(&e.read_sequence);
        sync::SpinLockRelease(g_eventfd_lock, flags);
        // All of them: a semaphore read takes one, so one write can serve many.
        sched::WaitQueueWakeAll(&e.read_wq);
        LinuxPollEventWake();
        return 8;
    }
}

i64 DoPipe(u64 user_fds)
{
    return DoPipe2(user_fds, /*flags=*/0);
}

i64 DoPipe2(u64 user_fds, u64 flags)
{
    // Linux open-flag bits we honour: O_CLOEXEC (0x80000) — stamps
    // the cloexec bit on both ends; O_NONBLOCK (0x800) — stored in
    // both ends' status flags; read/write (syscall_io.cpp), vmsplice,
    // splice/tee and sendfile route an O_NONBLOCK end through the
    // ipc::PipeTry* calls, which decide would-block under the pipe-pool
    // lock at the exact point the blocking call would park and return
    // -EAGAIN there — a concurrent reader/writer on the same pipe cannot
    // make a nonblocking call wait (triage B26).
    constexpr u64 kO_CLOEXEC = 0x80000;
    constexpr u64 kO_NONBLOCK = 0x800;
    if ((flags & ~(kO_CLOEXEC | kO_NONBLOCK)) != 0)
        return kEINVAL;

    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    const i32 idx = ::duetos::ipc::PipeAlloc();
    if (idx < 0)
        return kENFILE;

    auto read_file_result = ::duetos::ipc::KFileCreate(::duetos::ipc::KFileKind::PipeRead, static_cast<u32>(idx),
                                                       &::duetos::ipc::PipeReleaseRead, nullptr, 0);
    if (!read_file_result.has_value())
    {
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(idx));
        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(idx));
        return kENOMEM;
    }
    auto write_file_result = ::duetos::ipc::KFileCreate(::duetos::ipc::KFileKind::PipeWrite, static_cast<u32>(idx),
                                                        &::duetos::ipc::PipeReleaseWrite, nullptr, 0);
    if (!write_file_result.has_value())
    {
        ::duetos::ipc::KObjectRelease(&read_file_result.value()->base);
        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(idx));
        return kENOMEM;
    }

    core::Process::LinuxFd read_payload{};
    read_payload.state = 3;
    read_payload.first_cluster = static_cast<u32>(idx);
    core::Process::LinuxFd write_payload{};
    write_payload.state = 4;
    write_payload.first_cluster = static_cast<u32>(idx);
    if ((flags & kO_CLOEXEC) != 0)
    {
        read_payload.flags = core::Process::kLinuxFdFlagCloexec;
        write_payload.flags = core::Process::kLinuxFdFlagCloexec;
    }

    core::LinuxFdPrepared read_prepared{};
    core::LinuxFdPrepared write_prepared{};
    constexpr u32 kO_RDONLY = 0;
    constexpr u32 kO_WRONLY = 1;
    const u32 pipe_status_flags = static_cast<u32>(flags & kO_NONBLOCK);
    if (!core::LinuxFdPrepare(&read_prepared, read_payload, &read_file_result.value()->base,
                              kO_RDONLY | pipe_status_flags))
    {
        ::duetos::ipc::KObjectRelease(&read_file_result.value()->base);
        ::duetos::ipc::KObjectRelease(&write_file_result.value()->base);
        return kENFILE;
    }
    if (!core::LinuxFdPrepare(&write_prepared, write_payload, &write_file_result.value()->base,
                              kO_WRONLY | pipe_status_flags))
    {
        core::LinuxFdPreparedRelease(&read_prepared);
        ::duetos::ipc::KObjectRelease(&write_file_result.value()->base);
        return kENFILE;
    }

    u32 r_fd = 0;
    u32 w_fd = 0;
    core::LinuxFdAcquired read_acquired{};
    core::LinuxFdAcquired write_acquired{};
    if (!core::LinuxFdBindPairLowest(p, 3, &read_prepared, &write_prepared, &r_fd, &w_fd, &read_acquired,
                                     &write_acquired))
    {
        core::LinuxFdPreparedRelease(&read_prepared);
        core::LinuxFdPreparedRelease(&write_prepared);
        return kEMFILE;
    }

    // The acquired outputs pin both exact published identities across the
    // user copy, making an EFAULT rollback generation-safe under close/reuse.
    u32 fds[2];
    fds[0] = r_fd;
    fds[1] = w_fd;
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_fds), fds, sizeof(fds)))
    {
        core::LinuxFdDetached read_detached{};
        core::LinuxFdDetached write_detached{};
        if (core::LinuxFdUnbindAcquired(p, r_fd, &read_acquired, &read_detached))
            core::LinuxFdDetachedRelease(&read_detached);
        if (core::LinuxFdUnbindAcquired(p, w_fd, &write_acquired, &write_detached))
            core::LinuxFdDetachedRelease(&write_detached);
        core::LinuxFdAcquiredRelease(&read_acquired);
        core::LinuxFdAcquiredRelease(&write_acquired);
        return kEFAULT;
    }

    core::LinuxFdAcquiredRelease(&read_acquired);
    core::LinuxFdAcquiredRelease(&write_acquired);

    arch::SerialWrite("[linux/pipe] r_fd=");
    arch::SerialWriteHex(r_fd);
    arch::SerialWrite(" w_fd=");
    arch::SerialWriteHex(w_fd);
    arch::SerialWrite(" pool_idx=");
    arch::SerialWriteHex(static_cast<u64>(idx));
    arch::SerialWrite("\n");
    return 0;
}

i64 DoEventfd(u64 initval)
{
    return DoEventfd2(initval, /*flags=*/0);
}

i64 DoEventfd2(u64 initval, u64 flags)
{
    constexpr u64 kEFD_CLOEXEC = 0x80000;
    constexpr u64 kEFD_NONBLOCK = 0x800;
    constexpr u64 kEFD_SEMAPHORE = 0x1;
    if ((flags & ~(kEFD_CLOEXEC | kEFD_NONBLOCK | kEFD_SEMAPHORE)) != 0)
        return kEINVAL;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    initval = static_cast<u32>(initval); // `unsigned int` in the ABI
    const i32 idx = EventfdAlloc(initval, (flags & kEFD_SEMAPHORE) != 0);
    if (idx < 0)
        return kENFILE;

    auto kfile_result = ::duetos::ipc::KFileCreate(::duetos::ipc::KFileKind::Eventfd, static_cast<u32>(idx),
                                                   &EventfdRelease, nullptr, 0);
    if (!kfile_result.has_value())
    {
        EventfdRelease(static_cast<u32>(idx));
        return kENOMEM;
    }

    core::Process::LinuxFd payload{};
    payload.state = 5;
    payload.first_cluster = static_cast<u32>(idx);
    core::LinuxFdPrepared prepared{};
    constexpr u32 kO_RDWR = 2;
    const u32 eventfd_status_flags = kO_RDWR | static_cast<u32>(flags & kEFD_NONBLOCK);
    if (!core::LinuxFdPrepare(&prepared, payload, &kfile_result.value()->base, eventfd_status_flags))
    {
        ::duetos::ipc::KObjectRelease(&kfile_result.value()->base);
        return kENFILE;
    }
    const i32 fd = core::LinuxFdBindLowest(p, 3, &prepared, (flags & kEFD_CLOEXEC) != 0);
    if (fd < 0)
    {
        core::LinuxFdPreparedRelease(&prepared);
        return kEMFILE;
    }
    arch::SerialWrite("[linux/eventfd] fd=");
    arch::SerialWriteHex(fd);
    arch::SerialWrite(" pool_idx=");
    arch::SerialWriteHex(static_cast<u64>(idx));
    arch::SerialWrite(" initval=");
    arch::SerialWriteHex(initval);
    arch::SerialWrite("\n");
    return static_cast<i64>(fd);
}

} // namespace duetos::subsystems::linux::internal
