/*
 * DuetOS — Win32 kernel-direct socket event signaling & socket->IOCP bridge.
 *
 * Locking discipline:
 *   - `g_sock_iocp_lock` is a leaf IRQ-save SpinLock protecting only the fixed
 *     association tables `g_iocp_assoc[]` and `g_event_assoc[]`.
 *   - `KObjectAcquire` (SpinLock) may run under `g_sock_iocp_lock` to pin a
 *     referenced `IocpPort*` or `KEvent*` before dropping the spinlock.
 *   - `KObjectRelease`, `IocpTryPost`, `IocpAdjustAssociationCount`,
 *     `KEventSet`, `KMultiWait`, `KWaitListSignal`, `SocketPollEvents`,
 *     `CopyFromUser`, and all blocking waits ALWAYS execute strictly outside
 *     `g_sock_iocp_lock` so no Spin -> Sleep lockdep violation can occur.
 *   - Teardown safety: holding a real `KObjectAcquire` reference on both
 *     `IocpPort` and `KEvent` guarantees zero UAF even if `HandleTableDrain`
 *     runs before `SocketReleaseByOwner` during `ProcessRelease`.
 */

#include "subsystems/win32/sock_iocp.h"

#include "arch/x86_64/traps.h"
#include "ipc/handle_table.h"
#include "ipc/iocp.h"
#include "ipc/kevent.h"
#include "ipc/kobject.h"
#include "ipc/kwait_multi.h"
#include "mm/paging.h"
#include "net/socket.h"
#include "net/tcp.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/win32/iocp_syscall.h"
#include "sync/spinlock.h"

namespace duetos::subsystems::win32
{

namespace
{

constexpr u64 kInfiniteMs = 0xFFFFFFFFu;
constexpr u64 kMsPerTick = 10; // scheduler runs at 100 Hz
constexpr u64 kMaxRelativeWaitTicks = (~u64(0)) >> 1;
constexpr u64 kWaitMaxSliceTicks = 1; // bounded slice for wire-TCP / manual SetEvent wakeup safety

struct SockIocpSlot
{
    bool bound;
    u64 owner_pid;
    u64 generation; // the incarnation of the socket slot that was bound
    ipc::IocpPort* port;
    u64 completion_key;
};

struct SockEventSlot
{
    bool bound;
    u64 owner_pid;
    u64 generation; // the incarnation of the socket slot that was bound
    ipc::KEvent* event;
    u64 event_handle;
    u32 fd_mask;
};

constinit SockIocpSlot g_iocp_assoc[net::kSocketPoolCap] = {};
constinit SockEventSlot g_event_assoc[net::kSocketPoolCap] = {};
constinit sync::SpinLock g_sock_iocp_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};
constinit bool g_hooks_registered = false;
// Advanced and signalled when a socket is bound to an event, so a wait that
// is parked on plain events notices that it now has a socket to watch.
constinit u64 g_event_bind_generation = 0;
constinit ipc::KWaitList g_event_bind_waiters = {};

bool EventBindingsChanged(void* context)
{
    return __atomic_load_n(&g_event_bind_generation, __ATOMIC_ACQUIRE) != *static_cast<const u64*>(context);
}

u64 RelativeDeadlineFromNow(u64 now, u64 ticks)
{
    const u64 bounded = (ticks > kMaxRelativeWaitTicks) ? kMaxRelativeWaitTicks : ticks;
    return (bounded > (~u64(0) - now)) ? ~u64(0) : (now + bounded);
}

bool TickDeadlineReached(u64 now, u64 deadline)
{
    return static_cast<i64>(now - deadline) >= 0;
}

ipc::Handle Win32EventHandleToIpc(u64 handle)
{
    ipc::Handle decoded = ipc::kHandleInvalid;
    return ipc::HandleDecodeTagged(handle, static_cast<u32>(core::Process::kWin32EventBase), &decoded)
               ? decoded
               : ipc::kHandleInvalid;
}

ipc::KEvent* RetainEventForProcess(core::Process* proc, u64 handle, u64 required_rights)
{
    if (proc == nullptr)
    {
        return nullptr;
    }
    const ipc::Handle ipc_h = Win32EventHandleToIpc(handle);
    if (ipc_h == ipc::kHandleInvalid)
    {
        return nullptr;
    }
    ipc::KObject* obj = ipc::HandleTableLookupRef(proc->kobj_handles, ipc_h, ipc::KObjectType::Event, required_rights);
    if (obj == nullptr)
    {
        return nullptr;
    }
    return reinterpret_cast<ipc::KEvent*>(obj);
}

bool SlotOwnerMatchesProcess(const core::Process* proc, u64 slot_owner_pid)
{
    if (proc == nullptr)
    {
        return false;
    }
    return (proc->pid != 0) ? (slot_owner_pid == proc->pid) : (slot_owner_pid == 0);
}

bool SocketOwnedByProcess(const core::Process* proc, u32 sock_idx, u64* out_generation = nullptr)
{
    if (proc == nullptr || sock_idx >= net::kSocketPoolCap)
    {
        return false;
    }
    // Single g_sock_lock check: rejects dead/closing slots and prevents any
    // userland process (pid != 0) from binding or posting to kernel-owned
    // sockets (owner_pid == 0, e.g. DRSH).
    return net::SocketOwnedBy(sock_idx, proc->pid, out_generation);
}

void ReleaseDetachedIocp(ipc::IocpPort* port)
{
    if (port == nullptr)
    {
        return;
    }
    IocpAdjustAssociationCount(port, -1);
    ipc::KObjectRelease(&port->base);
}

void ReleaseDetachedEvent(ipc::KEvent* ev)
{
    if (ev == nullptr)
    {
        return;
    }
    ipc::KObjectRelease(&ev->base);
}

} // namespace

void SockIocpEnsureHooksRegistered()
{
    if (__atomic_load_n(&g_hooks_registered, __ATOMIC_ACQUIRE))
    {
        return;
    }
    net::SocketRegisterCloseHook(&SockIocpOnSocketClose);
    __atomic_store_n(&g_hooks_registered, true, __ATOMIC_RELEASE);
}

void SockIocpOnSocketClose(u32 sock_idx, u64 generation)
{
    if (sock_idx >= net::kSocketPoolCap)
    {
        return;
    }
    ipc::IocpPort* old_port = nullptr;
    ipc::KEvent* old_event = nullptr;
    {
        // The slot may have a new socket by now, whose bindings stay.
        sync::SpinLockGuard guard(g_sock_iocp_lock);
        if (g_iocp_assoc[sock_idx].bound && g_iocp_assoc[sock_idx].generation == generation)
        {
            old_port = g_iocp_assoc[sock_idx].port;
            g_iocp_assoc[sock_idx] = SockIocpSlot{};
        }
        if (g_event_assoc[sock_idx].bound && g_event_assoc[sock_idx].generation == generation)
        {
            old_event = g_event_assoc[sock_idx].event;
            g_event_assoc[sock_idx] = SockEventSlot{};
        }
    }
    ReleaseDetachedIocp(old_port);
    ReleaseDetachedEvent(old_event);
}

void SockIocpDetachProcess(u64 pid)
{
    if (pid == 0)
    {
        return;
    }
    for (u32 i = 0; i < net::kSocketPoolCap; ++i)
    {
        ipc::IocpPort* old_port = nullptr;
        ipc::KEvent* old_event = nullptr;
        {
            sync::SpinLockGuard guard(g_sock_iocp_lock);
            if (g_iocp_assoc[i].bound && g_iocp_assoc[i].owner_pid == pid)
            {
                old_port = g_iocp_assoc[i].port;
                g_iocp_assoc[i] = SockIocpSlot{};
            }
            if (g_event_assoc[i].bound && g_event_assoc[i].owner_pid == pid)
            {
                old_event = g_event_assoc[i].event;
                g_event_assoc[i] = SockEventSlot{};
            }
        }
        ReleaseDetachedIocp(old_port);
        ReleaseDetachedEvent(old_event);
    }
}

i64 SockIocpBindEvent(core::Process* proc, u32 sock_idx, u64 event_handle, u64 event_mask)
{
    if (proc == nullptr)
    {
        return -13; // -EACCES
    }
    if (sock_idx >= net::kSocketPoolCap)
    {
        return -9; // -EBADF
    }
    SockIocpEnsureHooksRegistered();

    // Unbind path: event_mask == 0 or event_handle == 0 clears any prior binding.
    if (event_mask == 0 || event_handle == 0)
    {
        ipc::KEvent* old_event = nullptr;
        {
            sync::SpinLockGuard guard(g_sock_iocp_lock);
            if (g_event_assoc[sock_idx].bound && SlotOwnerMatchesProcess(proc, g_event_assoc[sock_idx].owner_pid))
            {
                old_event = g_event_assoc[sock_idx].event;
                g_event_assoc[sock_idx] = SockEventSlot{};
            }
        }
        ReleaseDetachedEvent(old_event);
        return 0;
    }

    if (!SocketOwnedByProcess(proc, sock_idx))
    {
        return -9; // -EBADF
    }

    ipc::KEvent* new_event = RetainEventForProcess(proc, event_handle, ipc::kHandleRightSignal);
    if (new_event == nullptr)
    {
        return -9; // -EBADF
    }

    const u32 mask = static_cast<u32>(event_mask & 0xFFFFFFFFu);
    ipc::KEvent* old_event = nullptr;
    bool committed = false;
    bool have_probe_ref = false;
    {
        sync::SpinLockGuard guard(g_sock_iocp_lock);
        // Re-verify exact socket liveness and PID ownership under lock to close
        // close-and-reallocate TOCTOU races across processes.
        u64 generation = 0;
        if (SocketOwnedByProcess(proc, sock_idx, &generation))
        {
            // Acquire the transient readiness-probe reference BEFORE publishing
            // and releasing `g_sock_iocp_lock` so a concurrent unbind/close on
            // another thread cannot destroy `new_event` before `KEventSet`.
            have_probe_ref = ipc::KObjectAcquire(&new_event->base);
            if (g_event_assoc[sock_idx].bound)
            {
                old_event = g_event_assoc[sock_idx].event;
            }
            g_event_assoc[sock_idx].bound = true;
            g_event_assoc[sock_idx].owner_pid = proc->pid;
            g_event_assoc[sock_idx].generation = generation;
            g_event_assoc[sock_idx].event = new_event;
            g_event_assoc[sock_idx].event_handle = event_handle;
            g_event_assoc[sock_idx].fd_mask = mask;
            committed = true;
            (void)__atomic_add_fetch(&g_event_bind_generation, 1, __ATOMIC_RELEASE);
        }
    }
    ReleaseDetachedEvent(old_event);

    if (!committed)
    {
        ReleaseDetachedEvent(new_event);
        return -9; // -EBADF
    }
    ipc::KWaitListSignal(&g_event_bind_waiters);

    // If the socket already satisfies a subscribed FD_* condition, signal the
    // bound KEvent immediately using the transient reference retained above.
    if (have_probe_ref)
    {
        if ((net::SocketPollEvents(sock_idx) & mask) != 0)
        {
            ipc::KEventSet(new_event);
        }
        ipc::KObjectRelease(&new_event->base);
    }
    return 0;
}

i64 SockIocpWaitEvents(core::Process* proc, u64 user_handles_va, u64 count, bool wait_all, u64 timeout_ms)
{
    if (proc == nullptr)
    {
        return -13; // -EACCES
    }
    if (user_handles_va == 0 || count == 0 || count > kSockEventWaitMaxHandles)
    {
        return -22; // -EINVAL
    }
    SockIocpEnsureHooksRegistered();

    u64 handles[kSockEventWaitMaxHandles] = {};
    const u64 copy_bytes = count * sizeof(u64);
    if (!mm::CopyFromUser(handles, reinterpret_cast<const void*>(user_handles_va), copy_bytes))
    {
        return -14; // -EFAULT
    }

    ipc::KEvent* events[kSockEventWaitMaxHandles] = {};
    ipc::KWaitItem items[kSockEventWaitMaxHandles] = {};
    const u32 n = static_cast<u32>(count);
    for (u32 i = 0; i < n; ++i)
    {
        events[i] = RetainEventForProcess(proc, handles[i], ipc::kHandleRightWait);
        if (events[i] == nullptr)
        {
            for (u32 j = 0; j < i; ++j)
            {
                ipc::KObjectRelease(&events[j]->base);
            }
            return -9; // -EBADF
        }
        items[i].kind = ipc::KWaitKind::Event;
        items[i].object = &events[i]->base;
    }

    auto release_all = [&]()
    {
        for (u32 i = 0; i < n; ++i)
        {
            ipc::KObjectRelease(&events[i]->base);
        }
    };

    const bool infinite = (timeout_ms >= kInfiniteMs);
    const u64 timeout_ticks = (timeout_ms == 0) ? 0 : ((timeout_ms + (kMsPerTick - 1)) / kMsPerTick);
    const u64 deadline = infinite ? ~u64(0) : RelativeDeadlineFromNow(sched::SchedNowTicks(), timeout_ticks);

    // Snapshot socket bindings for the waited KEvents. A KEvent may be bound to
    // zero, one, or multiple sockets (e.g. a single event multiplexed over a
    // listener + client sockets).
    struct WatchedSock
    {
        u32 event_index;
        u32 sock_idx;
        u32 fd_mask;
        u64 generation;
    };
    WatchedSock watched[net::kSocketPoolCap] = {};

    for (;;)
    {
        // Sample the monotonic socket-activity sequence BEFORE probing socket
        // readiness so an event arriving between probe and park cannot be lost.
        const u64 seq = net::SocketPollSequence();
        u64 bind_generation = __atomic_load_n(&g_event_bind_generation, __ATOMIC_ACQUIRE);

        u32 watched_count = 0;
        {
            sync::SpinLockGuard guard(g_sock_iocp_lock);
            for (u32 s = 0; s < net::kSocketPoolCap; ++s)
            {
                const SockEventSlot& slot = g_event_assoc[s];
                if (!slot.bound || slot.owner_pid != proc->pid || slot.event == nullptr)
                {
                    continue;
                }
                for (u32 i = 0; i < n; ++i)
                {
                    if (slot.event == events[i])
                    {
                        watched[watched_count].event_index = i;
                        watched[watched_count].sock_idx = s;
                        watched[watched_count].fd_mask = slot.fd_mask;
                        watched[watched_count].generation = slot.generation;
                        ++watched_count;
                        break;
                    }
                }
            }
        }

        // Propagate live kernel socket readiness into the corresponding KEvents
        // (task context, outside g_sock_iocp_lock).
        for (u32 w = 0; w < watched_count; ++w)
        {
            const u32 sidx = watched[w].sock_idx;
            const u32 mask = watched[w].fd_mask;
            const u32 ready = net::SocketPollEvents(sidx) & mask;
            // Asked after the poll: if the slot still holds the socket that was bound, the readiness was that socket's
            // and not that of a later one in the same slot.
            u64 generation = 0;
            if (ready != 0 && SocketOwnedByProcess(proc, sidx, &generation) && generation == watched[w].generation)
            {
                ipc::KEventSet(events[watched[w].event_index]);
            }
        }

        // How long this pass may sleep.
        u64 remaining_ticks = kMaxRelativeWaitTicks;
        bool expired = timeout_ms == 0;
        if (!infinite && !expired)
        {
            const u64 now = sched::SchedNowTicks();
            expired = TickDeadlineReached(now, deadline);
            remaining_ticks = expired ? 0 : deadline - now;
        }

        // Test and consume the events in one step. With no socket behind any
        // of them this is also the whole wait: it blocks until an event is
        // set, the time is up, or a socket gets bound.
        const bool block_here = watched_count == 0 && !expired;
        ipc::KMultiWaitRequest request{};
        request.items = items;
        request.count = n;
        request.wait_all = wait_all;
        request.infinite = block_here && infinite;
        request.ticks = block_here ? remaining_ticks : 0;
        if (block_here)
        {
            request.alerted = &EventBindingsChanged;
            request.alert_context = &bind_generation;
            request.alert_list = &g_event_bind_waiters;
        }
        const ipc::KMultiWaitResult result = ipc::KMultiWait(request);
        if (result.status == ipc::KMultiWaitStatus::Signaled)
        {
            release_all();
            return static_cast<i64>(result.index); // WSA_WAIT_EVENT_0 + i
        }
        if (result.status == ipc::KMultiWaitStatus::Invalid)
        {
            release_all();
            return -22; // -EINVAL: the same event twice in a wait-all
        }
        if (result.status == ipc::KMultiWaitStatus::Cancelled)
        {
            release_all();
            return -1;
        }
        if (result.status == ipc::KMultiWaitStatus::Alerted)
        {
            continue;
        }
        if (expired || block_here)
        {
            release_all();
            return static_cast<i64>(kSockEventWaitTimeout);
        }

        // At least one event has a socket behind it: sequence-guarded wait on
        // the global socket activity wait queue (`g_sock_poll_wq` /
        // `g_sock_poll_seq`, sampled BEFORE `SocketPollEvents`). Any socket activity
        // (loopback/UDP/AF_UNIX/connect/shutdown/close/wire-TCP ops) wakes the
        // waiter immediately with zero lost-wakeup window; capping each sleep
        // slice to `kWaitMaxSliceTicks` guarantees inbound wire-TCP RX/FIN/
        // SYN+ACK, `FD_WRITE`, `closesocket`, and manual `WSASetEvent`/`SetEvent`
        // from another thread can never hang forever.
        u64 step_ticks = remaining_ticks;
        if (infinite || step_ticks > kWaitMaxSliceTicks)
        {
            step_ticks = kWaitMaxSliceTicks;
        }
        const sched::WaitQueueBlockResult wr = sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(
            net::SocketPollWaitQueue(), net::SocketPollSequencePtr(), seq, step_ticks);
        if (wr == sched::WaitQueueBlockResult::Cancelled)
        {
            release_all();
            return -1;
        }
    }
}

i64 SockIocpBindIocp(core::Process* proc, u32 sock_idx, u64 iocp_handle, u64 completion_key)
{
    if (proc == nullptr)
    {
        return -13; // -EACCES
    }
    if (sock_idx >= net::kSocketPoolCap)
    {
        return -9; // -EBADF
    }
    SockIocpEnsureHooksRegistered();

    // Detach path when iocp_handle == 0.
    if (iocp_handle == 0)
    {
        ipc::IocpPort* old_port = nullptr;
        {
            sync::SpinLockGuard guard(g_sock_iocp_lock);
            if (g_iocp_assoc[sock_idx].bound && SlotOwnerMatchesProcess(proc, g_iocp_assoc[sock_idx].owner_pid))
            {
                old_port = g_iocp_assoc[sock_idx].port;
                g_iocp_assoc[sock_idx] = SockIocpSlot{};
            }
        }
        ReleaseDetachedIocp(old_port);
        return 0;
    }

    if (!SocketOwnedByProcess(proc, sock_idx))
    {
        return -9; // -EBADF
    }

    ipc::IocpPort* port = RetainIocpPortForProcess(proc, iocp_handle, ipc::kHandleRightWrite);
    if (port == nullptr)
    {
        return -9; // -EBADF
    }

    // Increment association count before publishing so a concurrent close
    // never observes underflow.
    IocpAdjustAssociationCount(port, 1);

    ipc::IocpPort* old_port = nullptr;
    bool committed = false;
    {
        sync::SpinLockGuard guard(g_sock_iocp_lock);
        // Re-verify exact socket liveness and PID ownership under lock to close
        // close-and-reallocate TOCTOU races across processes.
        u64 generation = 0;
        if (SocketOwnedByProcess(proc, sock_idx, &generation))
        {
            if (g_iocp_assoc[sock_idx].bound)
            {
                old_port = g_iocp_assoc[sock_idx].port;
            }
            g_iocp_assoc[sock_idx].bound = true;
            g_iocp_assoc[sock_idx].owner_pid = proc->pid;
            g_iocp_assoc[sock_idx].generation = generation;
            g_iocp_assoc[sock_idx].port = port;
            g_iocp_assoc[sock_idx].completion_key = completion_key;
            committed = true;
        }
    }
    ReleaseDetachedIocp(old_port);

    if (!committed)
    {
        ReleaseDetachedIocp(port);
        return -9; // -EBADF
    }
    return 0;
}

i64 SockIocpCompleteIocp(core::Process* proc, u32 sock_idx, u64 bytes_transferred, u64 overlapped_va, u32 ntstatus,
                         u64 hevent_handle)
{
    if (proc == nullptr)
    {
        return -13; // -EACCES
    }
    if (sock_idx >= net::kSocketPoolCap)
    {
        return -9; // -EBADF
    }
    if (!SocketOwnedByProcess(proc, sock_idx))
    {
        return -9; // -EBADF
    }
    SockIocpEnsureHooksRegistered();

    // MSDN Win32 OVERLAPPED contract: bit 0 set on hEvent suppresses IOCP
    // queuing while still signaling the underlying event handle (with bit 0
    // masked off).
    const bool suppress_iocp = (hevent_handle & 1ULL) != 0;
    const u64 clean_event_handle = hevent_handle & ~1ULL;

    ipc::IocpPort* port = nullptr;
    u64 key = 0;
    if (!suppress_iocp)
    {
        sync::SpinLockGuard guard(g_sock_iocp_lock);
        const SockIocpSlot& slot = g_iocp_assoc[sock_idx];
        // A closed socket's port, not yet detached, is not the port of the socket that took its slot.
        u64 generation = 0;
        if (slot.bound && slot.port != nullptr && SlotOwnerMatchesProcess(proc, slot.owner_pid) &&
            SocketOwnedByProcess(proc, sock_idx, &generation) && slot.generation == generation)
        {
            if (ipc::KObjectAcquire(&slot.port->base))
            {
                port = slot.port;
                key = slot.completion_key;
            }
        }
    }

    i64 rv = 0;
    if (port != nullptr)
    {
        ipc::IocpCompletion c = {};
        c.overlapped_user_va = overlapped_va;
        c.completion_key = key;
        c.bytes_transferred = bytes_transferred;
        c.ntstatus = ntstatus;
        if (!ipc::IocpTryPost(port, c))
        {
            rv = -11; // -EAGAIN (port ring full or closed)
        }
        ipc::KObjectRelease(&port->base);
    }

    if (clean_event_handle != 0)
    {
        ipc::KEvent* ev = RetainEventForProcess(proc, clean_event_handle, ipc::kHandleRightSignal);
        if (ev != nullptr)
        {
            ipc::KEventSet(ev);
            ipc::KObjectRelease(&ev->base);
        }
    }

    return rv;
}

bool SockIocpTryDispatch(core::Process* proc, const arch::TrapFrame* frame, i64* out_rv)
{
    if (frame == nullptr || out_rv == nullptr)
    {
        return false;
    }
    switch (frame->rdi)
    {
    case kSockOpBindEvent:
        if (frame->rsi >= net::kSocketPoolCap)
        {
            *out_rv = -9; // -EBADF
            return true;
        }
        *out_rv = SockIocpBindEvent(proc, static_cast<u32>(frame->rsi), frame->rdx, frame->r10);
        return true;
    case kSockOpWaitEvents:
        *out_rv = SockIocpWaitEvents(proc, frame->rsi, frame->rdx, frame->r10 != 0, frame->r8);
        return true;
    case kSockOpBindIocp:
        if (frame->rsi >= net::kSocketPoolCap)
        {
            *out_rv = -9; // -EBADF
            return true;
        }
        *out_rv = SockIocpBindIocp(proc, static_cast<u32>(frame->rsi), frame->rdx, frame->r10);
        return true;
    case kSockOpCompleteIocp:
        if (frame->rsi >= net::kSocketPoolCap)
        {
            *out_rv = -9; // -EBADF
            return true;
        }
        *out_rv = SockIocpCompleteIocp(proc, static_cast<u32>(frame->rsi), frame->rdx, frame->r10,
                                       static_cast<u32>(frame->r8), frame->r9);
        return true;
    default:
        return false;
    }
}

} // namespace duetos::subsystems::win32
