/*
 * DuetOS — kernel-owned pipe pool implementation.
 *
 * Extracted from kernel/subsystems/linux/syscall_pipe.cpp to satisfy
 * Subsystem Isolation Rules 5 & 6: both Win32 and Linux pipe syscalls,
 * VFS file routing, named pipes, and loopback sockets share one
 * kernel-owned pool under `namespace duetos::ipc`.
 */

#include "ipc/pipe_pool.h"

#if defined(DUETOS_HOST_TEST)
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <mutex>
#else
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#endif

namespace duetos::ipc
{

namespace
{

constexpr i64 kEINTR = kPipeErrInterrupted;
constexpr i64 kEFAULT = kPipeErrFault;
constexpr i64 kEINVAL = kPipeErrInvalid;
constexpr i64 kEpipe = kPipeErrBrokenPipe;

#if defined(DUETOS_HOST_TEST)

enum class WaitQueueBlockResult : u8
{
    Woken = 0,
    TimedOut = 1,
    Cancelled = 2,
};

struct WaitQueue
{
    std::mutex mu;
    std::condition_variable cv;
    // Parked-task count, bumped under `mu` before the cv wait so a host test
    // that observes N waiters knows a later notify reaches all N of them.
    std::atomic<u32> waiters{0};
    // The next wake-one goes to nobody (PipePoolHostLoseNextReadWake).
    std::atomic<bool> lose_next_wake{false};
};

struct PipeLock
{
    std::mutex mu;
};

struct LockToken
{
};

struct PipeLockGuard
{
    explicit PipeLockGuard(PipeLock& lock) : m_lock(lock.mu) {}

    PipeLockGuard(const PipeLockGuard&) = delete;
    PipeLockGuard& operator=(const PipeLockGuard&) = delete;

    std::unique_lock<std::mutex> m_lock;
};

std::atomic<bool> g_host_cancel{false};
std::atomic<bool> g_host_fail_copy_from_user{false};
std::atomic<bool> g_host_fail_copy_to_user{false};
std::atomic<bool> g_host_fail_alloc{false};
std::atomic<void (*)()> g_host_copy_hook{nullptr};

LockToken LockAcquire(PipeLock& lock)
{
    lock.mu.lock();
    return {};
}

void LockRelease(PipeLock& lock, LockToken)
{
    lock.mu.unlock();
}

void WaitQueueInit(WaitQueue*) {}

void WaitQueueWakeOne(WaitQueue* wq)
{
    if (wq->lose_next_wake.exchange(false, std::memory_order_acq_rel))
        return;
    std::lock_guard<std::mutex> guard(wq->mu);
    wq->cv.notify_one();
}

void WaitQueueWakeAll(WaitQueue* wq)
{
    std::lock_guard<std::mutex> guard(wq->mu);
    wq->cv.notify_all();
}

WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedCancellable(WaitQueue* wq, const u64* sequence,
                                                                  u64 observed_sequence)
{
    std::unique_lock<std::mutex> guard(wq->mu);
    wq->waiters.fetch_add(1, std::memory_order_acq_rel);
    wq->cv.wait(guard,
                [&]()
                {
#if defined(_MSC_VER)
                    return g_host_cancel.load(std::memory_order_acquire) ||
                           std::atomic_ref<u64>(*const_cast<u64*>(sequence)).load(std::memory_order_acquire) !=
                               observed_sequence;
#else
                    return g_host_cancel.load(std::memory_order_acquire) ||
                           __atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed_sequence;
#endif
                });
    wq->waiters.fetch_sub(1, std::memory_order_acq_rel);
    return g_host_cancel.load(std::memory_order_acquire) ? WaitQueueBlockResult::Cancelled
                                                         : WaitQueueBlockResult::Woken;
}

// A host tick is one millisecond.
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue* wq, const u64* sequence,
                                                                         u64 observed_sequence, u64 ticks)
{
    std::unique_lock<std::mutex> guard(wq->mu);
    wq->waiters.fetch_add(1, std::memory_order_acq_rel);
    const bool ended =
        wq->cv.wait_for(guard, std::chrono::milliseconds(ticks),
                        [&]()
                        {
#if defined(_MSC_VER)
                            return g_host_cancel.load(std::memory_order_acquire) ||
                                   std::atomic_ref<u64>(*const_cast<u64*>(sequence)).load(std::memory_order_acquire) !=
                                       observed_sequence;
#else
                            return g_host_cancel.load(std::memory_order_acquire) ||
                                   __atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed_sequence;
#endif
                        });
    wq->waiters.fetch_sub(1, std::memory_order_acq_rel);
    if (g_host_cancel.load(std::memory_order_acquire))
        return WaitQueueBlockResult::Cancelled;
    return ended ? WaitQueueBlockResult::Woken : WaitQueueBlockResult::TimedOut;
}

WaitQueueBlockResult WaitQueueBlockTimeoutCancellable(WaitQueue* wq, u64 ticks)
{
    std::unique_lock<std::mutex> guard(wq->mu);
    const u64 ms = (ticks == 0) ? 1 : ticks;
    wq->waiters.fetch_add(1, std::memory_order_acq_rel);
    const bool cancelled = wq->cv.wait_for(guard, std::chrono::milliseconds(ms),
                                           []() { return g_host_cancel.load(std::memory_order_acquire); });
    wq->waiters.fetch_sub(1, std::memory_order_acq_rel);
    return cancelled ? WaitQueueBlockResult::Cancelled : WaitQueueBlockResult::TimedOut;
}

u8* AllocPipeBuf()
{
    if (g_host_fail_alloc.load(std::memory_order_acquire))
        return nullptr;
    return static_cast<u8*>(std::malloc(kPipeBufBytes));
}

void FreePipeBuf(u8* buf)
{
    std::free(buf);
}

bool CopyPipeToUser(u64 user_dst, const void* src, u64 len)
{
    if (g_host_fail_copy_to_user.load(std::memory_order_acquire) || user_dst == 0)
        return false;
    std::memcpy(reinterpret_cast<void*>(static_cast<uptr>(user_dst)), src, static_cast<size_t>(len));
    return true;
}

bool CopyPipeFromUser(void* dst, u64 user_src, u64 len)
{
    if (void (*hook)() = g_host_copy_hook.load(std::memory_order_acquire); hook != nullptr)
        hook();
    if (g_host_fail_copy_from_user.load(std::memory_order_acquire) || user_src == 0)
        return false;
    std::memcpy(dst, reinterpret_cast<const void*>(static_cast<uptr>(user_src)), static_cast<size_t>(len));
    return true;
}

#else

using sched::WaitQueue;
using sched::WaitQueueBlockIfSequenceUnchangedCancellable;
using sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable;
using sched::WaitQueueBlockResult;
using sched::WaitQueueBlockTimeoutCancellable;
using sched::WaitQueueWakeAll;
using sched::WaitQueueWakeOne;
using PipeLock = sync::SpinLock;
using LockToken = sync::IrqFlags;
using PipeLockGuard = sync::SpinLockGuard;

LockToken LockAcquire(PipeLock& lock)
{
    return sync::SpinLockAcquire(lock);
}

void LockRelease(PipeLock& lock, LockToken flags)
{
    sync::SpinLockRelease(lock, flags);
}

void WaitQueueInit(WaitQueue* wq)
{
    wq->head = nullptr;
    wq->tail = nullptr;
}

u8* AllocPipeBuf()
{
    return static_cast<u8*>(mm::KMalloc(kPipeBufBytes));
}

void FreePipeBuf(u8* buf)
{
    mm::KFree(buf);
}

bool CopyPipeToUser(u64 user_dst, const void* src, u64 len)
{
    return mm::CopyToUser(reinterpret_cast<void*>(user_dst), src, len);
}

bool CopyPipeFromUser(void* dst, u64 user_src, u64 len)
{
    return mm::CopyFromUser(dst, reinterpret_cast<const void*>(user_src), len);
}

#endif

struct Pipe
{
    bool in_use;
    bool closing;
    // A user read holds a peeked reservation over the ring head: its bytes
    // are still counted and stay in the ring until the copy-out succeeds
    // (triage S14). Every consumer waits while it is set; see PipeReadTake.
    bool read_busy;
    // Named pipe: the registry's hold on the slot, which end is the server's,
    // and whether a client has been here since the last disconnect.
    bool listener;
    bool server_is_writer;
    bool connected;
    u32 session;    // the client that is (or was last) connected
    u32 stale_refs; // references of clients whose session has ended
    u32 read_refs;
    u32 write_refs;
    u32 pins;
    u32 flushers; // calls parked in PipeFlush
    u32 head;
    u32 tail;
    u32 count;
    PipeOwner owner;
    // Monotonic predicate epochs bridge g_pipe_lock to scheduler enqueue.
    // Producers publish the matching epoch before waking the queue; consumers
    // snapshot it while holding g_pipe_lock and revalidate under g_sched_lock.
    u64 read_sequence;
    u64 write_sequence;
    u64 flush_sequence;
    u64 taken;      // bytes read out of the ring since PipeAlloc
    u64 drops;      // disconnects, each of which emptied the ring
    u64 drop_taken; // `taken` at the last of them
    u8* buf;        // KMalloc'd kPipeBufBytes
    WaitQueue read_wq;
    WaitQueue write_wq;
    WaitQueue flush_wq;
};

Pipe g_pipe_pool[kPipePoolCap];
#if defined(DUETOS_HOST_TEST)
PipeLock g_pipe_lock;
#else
constinit PipeLock g_pipe_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassPipePool};
#endif

u64 WaitSequenceSnapshotLocked(const u64* sequence)
{
#if defined(_MSC_VER)
    return std::atomic_ref<u64>(*const_cast<u64*>(sequence)).load(std::memory_order_acquire);
#else
    return __atomic_load_n(sequence, __ATOMIC_ACQUIRE);
#endif
}

void WaitSequencePublishLocked(u64* sequence)
{
#if defined(_MSC_VER)
    std::atomic_ref<u64> ref(*sequence);
    const u64 observed = ref.load(std::memory_order_relaxed);
    if (observed != ~u64{0})
        ref.store(observed + 1, std::memory_order_release);
#else
    const u64 observed = __atomic_load_n(sequence, __ATOMIC_RELAXED);
    if (observed != ~u64{0})
        __atomic_store_n(sequence, observed + 1, __ATOMIC_RELEASE);
#endif
}

// The other side has gone for good, as seen from a reader / a writer. A named
// pipe that no client has opened yet still waits for one.
bool WritersGone(const Pipe& p)
{
    return p.write_refs == 0 && (!p.listener || p.connected);
}

bool ReadersGone(const Pipe& p)
{
    return p.read_refs == 0 && (!p.listener || p.connected);
}

// `idx` as the callers hold it: a slot number, or the token of a named-pipe
// client (kPipeClientBit | session << 8 | slot). False for anything else.
bool DecodeIndex(u32 idx, u32* slot, u32* session)
{
    *slot = idx < kPipePoolCap ? idx : idx & (kPipePoolCap - 1);
    *session = idx < kPipePoolCap ? 0 : (idx & ~kPipeClientBit) / kPipePoolCap;
    return idx < kPipePoolCap || ((idx & kPipeClientBit) != 0 && *session != 0);
}

// The server has disconnected the client that holds this index. What it holds
// is counted in stale_refs, and it sees neither data nor waits any more.
bool SessionEnded(const Pipe& p, u32 session)
{
    return session != 0 && (!p.connected || p.session != session);
}

void WakeFlushersLocked(Pipe& p)
{
    if (p.flushers == 0)
        return;
    WaitSequencePublishLocked(&p.flush_sequence);
    WaitQueueWakeAll(&p.flush_wq);
}

void WakeAllLocked(Pipe& p)
{
    WakeFlushersLocked(p);
    WaitSequencePublishLocked(&p.read_sequence);
    WaitQueueWakeAll(&p.read_wq);
    WaitSequencePublishLocked(&p.write_sequence);
    WaitQueueWakeAll(&p.write_wq);
}

u8* TakePipeFreeLocked(Pipe& p)
{
    // Caller holds g_pipe_lock.
    if (p.read_refs != 0 || p.write_refs != 0 || p.stale_refs != 0 || p.listener || p.pins != 0 || !p.in_use)
        return nullptr;
    u8* b = p.buf;
    p.in_use = false;
    p.closing = false;
    p.read_busy = false;
    p.connected = false;
    p.buf = nullptr;
    p.head = 0;
    p.tail = 0;
    p.count = 0;
    p.owner = {};
    p.read_sequence = 0;
    p.write_sequence = 0;
    return b;
}

void FinishPipeFree(u8* buf)
{
    if (buf != nullptr)
        FreePipeBuf(buf);
}

PipeMark MarkLocked(const Pipe& p)
{
    return {.drops = p.drops, .end = p.taken + p.count};
}

struct PipePin
{
    u32 idx;
    u32 session;
    PipeMark start; // when the call started: now, or `since`; see CutOff
    Pipe* pipe;

    explicit PipePin(u32 value, const PipeMark* since = nullptr) : idx(0), session(0), start(), pipe(nullptr)
    {
        if (!DecodeIndex(value, &idx, &session))
            return;
        PipeLockGuard guard(g_pipe_lock);
        Pipe& p = g_pipe_pool[idx];
        if (p.in_use && !p.closing && p.pins != ~0U)
        {
            ++p.pins;
            start = since != nullptr ? *since : MarkLocked(p);
            pipe = &p;
        }
    }

    ~PipePin()
    {
        if (pipe == nullptr)
            return;
        auto flags = LockAcquire(g_pipe_lock);
        Pipe& p = g_pipe_pool[idx];
        if (p.pins > 0)
            --p.pins;
        u8* buf = TakePipeFreeLocked(p);
        LockRelease(g_pipe_lock, flags);
        FinishPipeFree(buf);
    }

    PipePin(const PipePin&) = delete;
    PipePin& operator=(const PipePin&) = delete;

    explicit operator bool() const { return pipe != nullptr; }
};

// The server has disconnected since this call started, or the call came with the
// token of an ended session. What it still had to move belonged to that session,
// so it must end. The server's own end is a plain slot number, which has no
// session of its own to compare: only `drops` tells there. Caller holds g_pipe_lock.
bool CutOff(const Pipe& p, const PipePin& pin)
{
    return p.drops != pin.start.drops || SessionEnded(p, pin.session);
}

bool PipeWaitCancellable(WaitQueue* wq, const u64* sequence, u64 observed_sequence)
{
    // A saturated sequence can no longer prove that no producer raced this
    // wait. Retain bounded polling as a fail-closed fallback: it still exposes
    // cancellation, but cannot park forever after a lost producer wake.
    if (observed_sequence == ~u64{0})
    {
        return WaitQueueBlockTimeoutCancellable(wq, 1) != WaitQueueBlockResult::Cancelled;
    }
    return WaitQueueBlockIfSequenceUnchangedCancellable(wq, sequence, observed_sequence) !=
           WaitQueueBlockResult::Cancelled;
}

namespace detail
{

// A free slot that `owner` may take, or kPipePoolCap. Caller holds g_pipe_lock.
// One pass over 256 small records, only when a pipe is made; counters per owner
// would have to stay right on every path that frees a slot.
u32 PickSlotLocked(const PipeOwner& owner)
{
    u32 free_slot = kPipePoolCap;
    u32 live = 0;
    u32 process_live = 0;
    u32 domain_live = 0;
    for (u32 i = 0; i < kPipePoolCap; ++i)
    {
        const Pipe& p = g_pipe_pool[i];
        if (!p.in_use)
        {
            if (free_slot == kPipePoolCap)
                free_slot = i;
            continue;
        }
        ++live;
        if (p.owner.process == owner.process)
            ++process_live;
        if (owner.domain_generation != 0 && p.owner.domain_slot == owner.domain_slot &&
            p.owner.domain_generation == owner.domain_generation)
            ++domain_live;
    }
    if (owner.process != 0 && (process_live >= kPipePoolPerOwnerCap || domain_live >= kPipePoolPerDomainCap ||
                               live >= kPipePoolCap - kPipePoolKernelReserve))
        return kPipePoolCap;
    return free_slot;
}

i32 PipeAlloc(const PipeOwner& owner)
{
    // Take the slot first, so that a caller over its quota never gets to the
    // heap. While `closing` is set nobody can pin, retain or release it.
    u32 slot = kPipePoolCap;
    {
        PipeLockGuard guard(g_pipe_lock);
        slot = PickSlotLocked(owner);
        if (slot == kPipePoolCap)
            return -1;
        Pipe& p = g_pipe_pool[slot];
        p.in_use = true;
        p.closing = true;
        p.owner = owner;
    }

    u8* b = AllocPipeBuf();
    PipeLockGuard guard(g_pipe_lock);
    Pipe& p = g_pipe_pool[slot];
    if (b == nullptr)
    {
        (void)TakePipeFreeLocked(p); // no references yet, and no ring to free
        return -1;
    }
    p.buf = b;
    p.closing = false;
    p.read_busy = false;
    p.listener = false;
    p.server_is_writer = false;
    p.connected = false;
    p.session = 0;
    p.stale_refs = 0;
    p.read_refs = 1;
    p.write_refs = 1;
    p.pins = 0;
    p.flushers = 0;
    p.head = 0;
    p.tail = 0;
    p.count = 0;
    p.read_sequence = 1;
    p.write_sequence = 1;
    p.flush_sequence = 1;
    p.taken = 0;
    p.drops = 0;
    p.drop_taken = 0;
    WaitQueueInit(&p.read_wq);
    WaitQueueInit(&p.write_wq);
    WaitQueueInit(&p.flush_wq);
    return static_cast<i32>(slot);
}

} // namespace detail

} // namespace

i32 PipeAllocForOwner(const PipeOwner& owner)
{
    return detail::PipeAlloc(owner);
}

i32 PipeAlloc()
{
#if defined(DUETOS_HOST_TEST)
    return detail::PipeAlloc({});
#else
    const ::duetos::core::Process* proc = ::duetos::core::CurrentProcess();
    if (proc == nullptr)
        return detail::PipeAlloc({});
    return detail::PipeAlloc({proc->pid, proc->resource_domain.slot, proc->resource_domain.generation});
#endif
}

namespace
{

// A disconnected client can still duplicate the handle it has.
bool RetainStaleLocked(Pipe& p)
{
    if (!p.in_use || p.stale_refs == 0 || p.stale_refs == ~0U)
        return false;
    ++p.stale_refs;
    return true;
}

} // namespace

bool PipeRetainRead(u32 idx)
{
    u32 slot = 0;
    u32 session = 0;
    if (!DecodeIndex(idx, &slot, &session))
        return false;
    PipeLockGuard guard(g_pipe_lock);
    Pipe& p = g_pipe_pool[slot];
    if (SessionEnded(p, session))
        return RetainStaleLocked(p);
    if (p.in_use && !p.closing && p.read_refs != ~0U)
    {
        ++p.read_refs;
        return true;
    }
    return false;
}

bool PipeRetainWrite(u32 idx)
{
    u32 slot = 0;
    u32 session = 0;
    if (!DecodeIndex(idx, &slot, &session))
        return false;
    PipeLockGuard guard(g_pipe_lock);
    Pipe& p = g_pipe_pool[slot];
    if (SessionEnded(p, session))
        return RetainStaleLocked(p);
    if (p.in_use && !p.closing && p.write_refs != ~0U)
    {
        ++p.write_refs;
        return true;
    }
    return false;
}

void PipeReleaseRead(u32 idx)
{
    u32 slot = 0;
    u32 session = 0;
    if (!DecodeIndex(idx, &slot, &session))
        return;
    auto flags = LockAcquire(g_pipe_lock);
    Pipe& p = g_pipe_pool[slot];
    const bool stale = SessionEnded(p, session);
    u32& refs = stale ? p.stale_refs : p.read_refs;
    if (!p.in_use || refs == 0)
    {
        LockRelease(g_pipe_lock, flags);
        return;
    }
    --refs;
    if (!stale && refs == 0)
    {
        WakeFlushersLocked(p);
        WaitSequencePublishLocked(&p.write_sequence);
        WaitQueueWakeAll(&p.write_wq);
        if (p.write_refs == 0)
            p.closing = true;
    }
    u8* buf = TakePipeFreeLocked(p);
    LockRelease(g_pipe_lock, flags);
    FinishPipeFree(buf);
}

void PipeReleaseWrite(u32 idx)
{
    u32 slot = 0;
    u32 session = 0;
    if (!DecodeIndex(idx, &slot, &session))
        return;
    auto flags = LockAcquire(g_pipe_lock);
    Pipe& p = g_pipe_pool[slot];
    const bool stale = SessionEnded(p, session);
    u32& refs = stale ? p.stale_refs : p.write_refs;
    if (!p.in_use || refs == 0)
    {
        LockRelease(g_pipe_lock, flags);
        return;
    }
    --refs;
    if (!stale && refs == 0)
    {
        WaitSequencePublishLocked(&p.read_sequence);
        WaitQueueWakeAll(&p.read_wq);
        if (p.read_refs == 0)
            p.closing = true;
    }
    u8* buf = TakePipeFreeLocked(p);
    LockRelease(g_pipe_lock, flags);
    FinishPipeFree(buf);
}

void PipeListen(u32 idx, bool server_is_writer)
{
    if (idx >= kPipePoolCap)
        return;
    PipeLockGuard guard(g_pipe_lock);
    Pipe& p = g_pipe_pool[idx];
    u32& client_refs = server_is_writer ? p.read_refs : p.write_refs;
    if (!p.in_use || p.closing || p.listener || client_refs == 0)
        return;
    p.listener = true;
    p.server_is_writer = server_is_writer;
    p.connected = false;
    --client_refs;
}

void PipeUnlisten(u32 idx)
{
    if (idx >= kPipePoolCap)
        return;
    auto flags = LockAcquire(g_pipe_lock);
    Pipe& p = g_pipe_pool[idx];
    if (!p.in_use || !p.listener)
    {
        LockRelease(g_pipe_lock, flags);
        return;
    }
    p.listener = false;
    // Nobody can connect any more: a side that still waits must look again.
    WakeAllLocked(p);
    if (p.read_refs == 0 && p.write_refs == 0)
        p.closing = true;
    u8* buf = TakePipeFreeLocked(p);
    LockRelease(g_pipe_lock, flags);
    FinishPipeFree(buf);
}

PipeConnectResult PipeConnect(u32 idx, u32* client_idx)
{
    if (idx >= kPipePoolCap || client_idx == nullptr)
        return PipeConnectResult::NoServer;
    PipeLockGuard guard(g_pipe_lock);
    Pipe& p = g_pipe_pool[idx];
    if (!p.in_use || p.closing || !p.listener || (p.server_is_writer ? p.write_refs : p.read_refs) == 0)
        return PipeConnectResult::NoServer;
    // The session counter may start over only when no handle of an old session
    // is left that could be taken for one of a new session.
    if (p.connected || (p.session == kPipeSessionMax && p.stale_refs != 0))
        return PipeConnectResult::Busy;
    p.session = p.session == kPipeSessionMax ? 1 : p.session + 1;
    p.connected = true;
    ++(p.server_is_writer ? p.read_refs : p.write_refs);
    *client_idx = kPipeClientBit | (p.session * kPipePoolCap) | idx;
    return PipeConnectResult::Connected;
}

bool PipeHasClient(u32 idx)
{
    if (idx >= kPipePoolCap)
        return false;
    PipeLockGuard guard(g_pipe_lock);
    return g_pipe_pool[idx].in_use && g_pipe_pool[idx].connected;
}

void PipeDisconnect(u32 idx)
{
    if (idx >= kPipePoolCap)
        return;
    PipeLockGuard guard(g_pipe_lock);
    Pipe& p = g_pipe_pool[idx];
    if (!p.in_use || p.closing || !p.listener)
        return;
    // The client's references go to the ended session, where a later release
    // finds them; as readers or writers they no longer count.
    u32& client_refs = p.server_is_writer ? p.read_refs : p.write_refs;
    p.stale_refs += client_refs;
    client_refs = 0;
    p.connected = false;
    // Every call in progress sees `drops` and ends (CutOff). A user read that
    // is copying out has its bytes already; PipeReadFinish leaves the ring alone.
    ++p.drops;
    p.drop_taken = p.taken;
    p.read_busy = false;
    p.head = 0;
    p.tail = 0;
    p.count = 0;
    WakeAllLocked(p);
}

namespace
{

constexpr i64 kEAGAIN = kPipeErrWouldBlock;

// Pass the wake baton on after every ring transfer. Caller holds g_pipe_lock.
//
// Producers and consumers wake ONE waiter per transfer, and a woken task moves
// only its own request. Without this cascade, a 2-byte write that woke one of
// two parked 1-byte readers left the second parked while a byte sat in the
// ring, and the same for writers and free space (triage B6). So whoever leaves
// bytes behind wakes the next reader, and whoever leaves space behind wakes the
// next writer. A woken task that loses the race finds the predicate false and
// re-parks with no further wake, so the cascade cannot livelock. Each sequence
// is published before its wake, the same contract the transfer paths use.
void PipeSignalLocked(Pipe& p)
{
    if (p.count > 0)
    {
        WaitSequencePublishLocked(&p.read_sequence);
        WaitQueueWakeOne(&p.read_wq);
    }
    if (p.count < kPipeBufBytes)
    {
        WaitSequencePublishLocked(&p.write_sequence);
        WaitQueueWakeOne(&p.write_wq);
    }
}

// Hand the wake on from a call that copied bytes and left them in the ring
// (peek, and tee on its source): the task it woke may have been the only one the
// write woke. Caller holds g_pipe_lock and has seen the bytes.
//
// No new epoch: read_sequence is also the token of edge-triggered watches
// (PipePollTokens), and nothing arrived. Without one no reader is missed: each
// waits with an epoch it read while there was nothing for it, and what changed
// that has published a newer one. Writers are left alone, no space was freed.
void PipePassReadWakeLocked(Pipe& p)
{
    WaitQueueWakeOne(&p.read_wq);
}

// Take `n` bytes from the front of the ring. Caller holds g_pipe_lock.
void PipeConsumeLocked(Pipe& p, u64 n)
{
    p.tail = static_cast<u32>((p.tail + n) % kPipeBufBytes);
    p.count -= static_cast<u32>(n);
    p.taken += n;
    WakeFlushersLocked(p);
}

// How PipeReadTake treats the bytes it copied.
enum class PipeReadMode : u8
{
    Consume,
    Reserve,
    Peek,
};

// Shared bodies for the blocking and PipeTry* entry points. `nonblocking` is
// decided under g_pipe_lock at the exact point the blocking variant would
// park, so an O_NONBLOCK caller can never be parked by a competitor that
// drained or filled the ring between a readiness probe and the transfer
// (triage B26).
//
// PipeReadTake copies up to `len` bytes from the ring head of the pinned pipe
// into `dst`. Consume takes them off the ring under g_pipe_lock
// (a kernel destination; the copy cannot fault). Reserve only copies them:
// the bytes stay in the ring, `read_busy` is set, and the caller
// must call PipeReadFinish exactly once after its user copy. Consuming before
// the copy-out lost the bytes whenever the copy faulted (triage S14); Linux
// likewise commits a pipe read only after copy_page_to_iter succeeds.
//
// While `read_busy` is set, every other consumer (kernel reads, user reads,
// splice) treats the ring as unavailable: the blocking form parks on
// read_wq, the PipeTry* form returns kEAGAIN. `read_busy` implies the
// reserved bytes are still counted, so `count == 0` never coexists with it.
// Tee does not consume, so it may copy reserved bytes.
//
// Peek copies from `skip` bytes past the head and changes
// nothing; like every reader it waits behind a reservation, which may be about
// to consume those bytes.
i64 PipeReadTake(const PipePin& pin, u8* dst, u64 len, bool nonblocking, PipeReadMode mode, u64 skip = 0)
{
    Pipe& p = *pin.pipe;
    while (true)
    {
        auto flags = LockAcquire(g_pipe_lock);
        if (!p.in_use || CutOff(p, pin))
        {
            LockRelease(g_pipe_lock, flags);
            return 0;
        }
        if (p.count <= skip || p.read_busy)
        {
            if (p.count <= skip && WritersGone(p))
            {
                LockRelease(g_pipe_lock, flags);
                return 0;
            }
            if (nonblocking)
            {
                LockRelease(g_pipe_lock, flags);
                return kEAGAIN;
            }
            WaitQueue* wq = &p.read_wq;
            const u64 observed_sequence = WaitSequenceSnapshotLocked(&p.read_sequence);
            LockRelease(g_pipe_lock, flags);
            if (!PipeWaitCancellable(wq, &p.read_sequence, observed_sequence))
                return kEINTR;
            continue;
        }
        const u64 available = p.count - skip;
        const u64 to_read = (len < available) ? len : available;
        u32 cursor = static_cast<u32>((p.tail + skip) % kPipeBufBytes);
        for (u64 i = 0; i < to_read; ++i)
        {
            dst[i] = p.buf[cursor];
            cursor = (cursor + 1) % kPipeBufBytes;
        }
        if (mode == PipeReadMode::Peek)
        {
            PipePassReadWakeLocked(p);
            LockRelease(g_pipe_lock, flags);
            return static_cast<i64>(to_read);
        }
        if (mode == PipeReadMode::Reserve)
        {
            // No signal: the ring is unchanged and every other reader would
            // only find read_busy set. PipeReadFinish passes the wake on.
            p.read_busy = true;
            LockRelease(g_pipe_lock, flags);
            return static_cast<i64>(to_read);
        }
        PipeConsumeLocked(p, to_read);
        PipeSignalLocked(p);
        LockRelease(g_pipe_lock, flags);
        return static_cast<i64>(to_read);
    }
}

// Ends a PipeReadTake(PipeReadMode::Reserve) reservation of `n` bytes: consume
// them when the copy-out succeeded (`commit`), leave them at the ring head
// for the next read when it faulted. Readers that parked behind the
// reservation are released by the B6 cascade when bytes remain, and all at
// once when the ring is now empty with no writer left (EOF): a reader
// parked on read_busy after the last writer's wake-all would otherwise
// sleep forever on an empty, writerless pipe.
// After a disconnect the bytes and the reservation are gone already.
void PipeReadFinish(const PipePin& pin, u64 n, bool commit)
{
    Pipe& p = *pin.pipe;
    auto flags = LockAcquire(g_pipe_lock);
    if (p.drops != pin.start.drops)
    {
        LockRelease(g_pipe_lock, flags);
        return;
    }
    p.read_busy = false;
    if (commit)
        PipeConsumeLocked(p, n);
    PipeSignalLocked(p);
    if (p.count == 0 && WritersGone(p))
    {
        WaitSequencePublishLocked(&p.read_sequence);
        WaitQueueWakeAll(&p.read_wq);
    }
    LockRelease(g_pipe_lock, flags);
}

i64 PipeReadKernelImpl(u32 idx, u8* dst, u64 len, bool nonblocking, const PipeMark* since = nullptr)
{
    if (len == 0 || dst == nullptr)
        return 0;
    PipePin pin(idx, since);
    if (!pin)
        return 0;
    return PipeReadTake(pin, dst, len, nonblocking, PipeReadMode::Consume);
}

// Shared body of the kernel and the user writes.
i64 PipeWritePut(const PipePin& pin, const u8* src, u64 len, bool nonblocking)
{
    Pipe& p = *pin.pipe;
    while (true)
    {
        auto flags = LockAcquire(g_pipe_lock);
        if (!p.in_use || CutOff(p, pin) || ReadersGone(p))
        {
            LockRelease(g_pipe_lock, flags);
            return kEpipe;
        }
        if (p.count == kPipeBufBytes)
        {
            if (nonblocking)
            {
                LockRelease(g_pipe_lock, flags);
                return kEAGAIN;
            }
            WaitQueue* wq = &p.write_wq;
            const u64 observed_sequence = WaitSequenceSnapshotLocked(&p.write_sequence);
            LockRelease(g_pipe_lock, flags);
            if (!PipeWaitCancellable(wq, &p.write_sequence, observed_sequence))
                return kEINTR;
            continue;
        }
        const u64 free_slots = kPipeBufBytes - p.count;
        const u64 to_write = (len < free_slots) ? len : free_slots;
        for (u64 i = 0; i < to_write; ++i)
        {
            p.buf[p.head] = src[i];
            p.head = (p.head + 1) % kPipeBufBytes;
            ++p.count;
        }
        PipeSignalLocked(p);
        LockRelease(g_pipe_lock, flags);
        return static_cast<i64>(to_write);
    }
}

i64 PipeWriteKernelImpl(u32 idx, const u8* src, u64 len, bool nonblocking, const PipeMark* since = nullptr)
{
    u32 slot = 0;
    u32 session = 0;
    if (!DecodeIndex(idx, &slot, &session) || len == 0 || src == nullptr)
        return 0;
    PipePin pin(idx, since);
    if (!pin)
        return kEpipe;
    return PipeWritePut(pin, src, len, nonblocking);
}

// User-pointer variants stage at most 256 bytes on the kernel stack so the
// user copy happens with g_pipe_lock dropped (a fault may sleep). A read
// reserves the staged bytes and commits them only after the copy-out
// succeeds, so an EFAULT leaves them in the ring for the next read (S14).
// The pin keeps the slot alive across the unlocked copy, and a write takes it
// before the copy, so that it belongs to the session in which it was called.
i64 PipeReadUserImpl(u32 idx, u64 user_dst, u64 len, bool nonblocking)
{
    if (len == 0)
        return 0;
    PipePin pin(idx);
    if (!pin)
        return 0;
    u8 stage[256];
    const u64 to_read = (len < sizeof(stage)) ? len : sizeof(stage);
    const i64 got = PipeReadTake(pin, stage, to_read, nonblocking, PipeReadMode::Reserve);
    if (got <= 0)
        return got;
    const bool copied = CopyPipeToUser(user_dst, stage, static_cast<u64>(got));
    PipeReadFinish(pin, static_cast<u64>(got), copied);
    return copied ? got : kEFAULT;
}

i64 PipeWriteUserImpl(u32 idx, u64 user_src, u64 len, bool nonblocking)
{
    u32 slot = 0;
    u32 session = 0;
    if (!DecodeIndex(idx, &slot, &session) || len == 0)
        return 0;
    PipePin pin(idx);
    u8 stage[256];
    const u64 to_stage = (len < sizeof(stage)) ? len : sizeof(stage);
    if (!CopyPipeFromUser(stage, user_src, to_stage))
        return kEFAULT;
    if (!pin)
        return kEpipe;
    return PipeWritePut(pin, stage, to_stage, nonblocking);
}

} // namespace

i64 PipeRead(u32 idx, u64 user_dst, u64 len)
{
    return PipeReadUserImpl(idx, user_dst, len, false);
}

i64 PipeTryRead(u32 idx, u64 user_dst, u64 len)
{
    return PipeReadUserImpl(idx, user_dst, len, true);
}

i64 PipeWrite(u32 idx, u64 user_src, u64 len)
{
    return PipeWriteUserImpl(idx, user_src, len, false);
}

i64 PipeTryWrite(u32 idx, u64 user_src, u64 len)
{
    return PipeWriteUserImpl(idx, user_src, len, true);
}

i64 PipeReadKernel(u32 idx, u8* dst, u64 len)
{
    return PipeReadKernelImpl(idx, dst, len, false);
}

i64 PipeReadKernel(u32 idx, u8* dst, u64 len, const PipeMark& since)
{
    return PipeReadKernelImpl(idx, dst, len, false, &since);
}

i64 PipeTryReadKernel(u32 idx, u8* dst, u64 len)
{
    return PipeReadKernelImpl(idx, dst, len, true);
}

i64 PipeReadKernelTimeout(u32 idx, u8* dst, u64 len, u64 ticks)
{
    if (len == 0 || dst == nullptr)
        return 0;
    PipePin pin(idx);
    if (!pin)
        return 0;
    Pipe& p = *pin.pipe;
    // The epoch is read before the ring is looked at, so bytes or an EOF that
    // arrive after the look change it and the wait does not start.
    u64 observed_sequence = 0;
    {
        PipeLockGuard guard(g_pipe_lock);
        observed_sequence = WaitSequenceSnapshotLocked(&p.read_sequence);
    }
    const i64 rc = PipeReadTake(pin, dst, len, /*nonblocking=*/true, PipeReadMode::Consume);
    if (rc != kEAGAIN)
        return rc;
    if (WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(&p.read_wq, &p.read_sequence, observed_sequence, ticks) ==
        WaitQueueBlockResult::Cancelled)
        return kEINTR;
    // Look again after a timeout too: a wake may have come at the same moment.
    return PipeReadTake(pin, dst, len, /*nonblocking=*/true, PipeReadMode::Consume);
}

i64 PipeTryPeekKernel(u32 idx, u64 skip, u8* dst, u64 len)
{
    if (len == 0 || dst == nullptr)
        return 0;
    PipePin pin(idx);
    if (!pin)
        return 0;
    return PipeReadTake(pin, dst, len, /*nonblocking=*/true, PipeReadMode::Peek, skip);
}

i64 PipeWriteKernel(u32 idx, const u8* src, u64 len)
{
    return PipeWriteKernelImpl(idx, src, len, false);
}

i64 PipeWriteKernel(u32 idx, const u8* src, u64 len, const PipeMark& since)
{
    return PipeWriteKernelImpl(idx, src, len, false, &since);
}

i64 PipeTryWriteKernel(u32 idx, const u8* src, u64 len)
{
    return PipeWriteKernelImpl(idx, src, len, true);
}

PipeMark PipeMarkNow(u32 idx)
{
    u32 slot = 0;
    u32 session = 0;
    if (!DecodeIndex(idx, &slot, &session))
        return {};
    PipeLockGuard guard(g_pipe_lock);
    return MarkLocked(g_pipe_pool[slot]);
}

namespace
{

i64 PipeFlushImpl(u32 idx, const PipeMark* since)
{
    PipePin pin(idx, since);
    if (!pin)
        return kEpipe;
    Pipe& p = *pin.pipe;
    auto flags = LockAcquire(g_pipe_lock);
    // What is in the ring now has to go; later writes are not waited for. When
    // a disconnect came first, only the mark still says what was there.
    const u64 drops = pin.start.drops;
    const u64 target = p.drops == drops ? MarkLocked(p).end : pin.start.end;
    // The disconnect threw away what a client had written and not flushed.
    i64 result = SessionEnded(p, pin.session) ? kEpipe : 0;
    while (result == 0)
    {
        if (p.drops != drops)
        {
            // `taken` may have moved on with the bytes of the next session.
            // After more than one disconnect nothing says any more what the
            // first one threw away: report a loss.
            result = p.drops == drops + 1 && p.drop_taken >= target ? 0 : kEpipe;
            break;
        }
        if (p.taken >= target)
            break;
        if (ReadersGone(p))
        {
            result = kEpipe;
            break;
        }
        ++p.flushers;
        const u64 observed_sequence = WaitSequenceSnapshotLocked(&p.flush_sequence);
        LockRelease(g_pipe_lock, flags);
        const bool woken = PipeWaitCancellable(&p.flush_wq, &p.flush_sequence, observed_sequence);
        flags = LockAcquire(g_pipe_lock);
        --p.flushers;
        if (!woken)
        {
            result = kEINTR;
            break;
        }
    }
    LockRelease(g_pipe_lock, flags);
    return result;
}

} // namespace

i64 PipeFlush(u32 idx)
{
    return PipeFlushImpl(idx, nullptr);
}

i64 PipeFlush(u32 idx, const PipeMark& since)
{
    return PipeFlushImpl(idx, &since);
}

bool PipePeek(u32 idx, bool write_end, u8* dst, u32 cap, PipeEndState* out)
{
    u32 slot = 0;
    u32 session = 0;
    if (!DecodeIndex(idx, &slot, &session) || out == nullptr || (dst == nullptr && cap != 0))
        return false;
    PipeLockGuard guard(g_pipe_lock);
    const Pipe& p = g_pipe_pool[slot];
    if (p.in_use && SessionEnded(p, session))
    {
        *out = {.available = 0, .copied = 0, .other_gone = true};
        return true;
    }
    if (!p.in_use || p.closing)
        return false;
    out->available = p.count;
    out->copied = cap < p.count ? cap : p.count;
    out->other_gone = write_end ? ReadersGone(p) : WritersGone(p);
    for (u32 i = 0; i < out->copied; ++i) // at most one 4 KiB ring
        dst[i] = p.buf[(p.tail + i) % kPipeBufBytes];
    return true;
}

bool PipeReadReady(u32 idx)
{
    u32 slot = 0;
    u32 session = 0;
    if (!DecodeIndex(idx, &slot, &session))
        return false;
    PipeLockGuard guard(g_pipe_lock);
    const Pipe& p = g_pipe_pool[slot];
    return p.in_use && (SessionEnded(p, session) || (!p.closing && (p.count > 0 || WritersGone(p))));
}

bool PipeWriteReady(u32 idx)
{
    u32 slot = 0;
    u32 session = 0;
    if (!DecodeIndex(idx, &slot, &session))
        return false;
    PipeLockGuard guard(g_pipe_lock);
    const Pipe& p = g_pipe_pool[slot];
    return p.in_use && (SessionEnded(p, session) || (!p.closing && (p.count < kPipeBufBytes || ReadersGone(p))));
}

void PipePollTokens(u32 idx, u64* readable, u64* writable)
{
    *readable = 0;
    *writable = 0;
    u32 slot = 0;
    u32 session = 0;
    if (!DecodeIndex(idx, &slot, &session))
        return;
    PipeLockGuard guard(g_pipe_lock);
    *readable = WaitSequenceSnapshotLocked(&g_pipe_pool[slot].read_sequence);
    *writable = WaitSequenceSnapshotLocked(&g_pipe_pool[slot].write_sequence);
}

bool PipeWritersGone(u32 idx)
{
    u32 slot = 0;
    u32 session = 0;
    if (!DecodeIndex(idx, &slot, &session))
        return true;
    PipeLockGuard guard(g_pipe_lock);
    const Pipe& p = g_pipe_pool[slot];
    return !p.in_use || SessionEnded(p, session) || WritersGone(p);
}

u64 PipeBytesReady(u32 idx)
{
    u32 slot = 0;
    u32 session = 0;
    if (!DecodeIndex(idx, &slot, &session))
        return 0;
    PipeLockGuard guard(g_pipe_lock);
    const Pipe& p = g_pipe_pool[slot];
    return (p.in_use && !p.closing && !SessionEnded(p, session)) ? p.count : 0;
}

namespace
{

// Pass on a wake this splice/tee consumed but cannot use (B6 baton for the
// two-pipe case). Caller holds g_pipe_lock. `baton` is the pipe whose queue
// last woke this call (nullptr if it has not parked yet); `next` is the pipe it
// is about to park on, or nullptr when it is about to return without a
// transfer. A splicer popped off src.read_wq that then parks on dst.write_wq
// (or returns -EPIPE) would otherwise swallow the wake a plain src reader
// queued behind it needed, stranding that reader with bytes in the ring; the
// same holds for dst.write_wq and free space. Re-parking on the queue that
// woke us passes nothing on (the predicate is false there, as in
// PipeSignalLocked), so the hand-off cannot ping-pong: each pass moves the
// splicer to a different queue or out of the call.
void PipePassBatonLocked(Pipe*& baton, const Pipe* next)
{
    if (baton != nullptr && baton != next && baton->in_use)
        PipeSignalLocked(*baton);
    baton = nullptr;
}

// Shared body of splice (consume == true) and tee (consume == false).
// Parks on `src` while it is empty and writers remain, and on `dst` while it
// is full and readers remain; the PipeTry* entry points return
// kPipeErrWouldBlock at either of those points instead. Before 2026-12-13 a
// full `dst` returned 0, which a splice(2)/tee(2) caller reads as EOF.
i64 PipeMoveImpl(u32 dst_idx, u32 src_idx, u64 len, bool consume, bool nonblocking)
{
    u32 dst_slot = 0;
    u32 src_slot = 0;
    u32 session = 0;
    if (!DecodeIndex(dst_idx, &dst_slot, &session) || !DecodeIndex(src_idx, &src_slot, &session) || len == 0)
        return 0;
    if (dst_slot == src_slot)
        return kEINVAL;
    PipePin dst_pin(dst_idx);
    PipePin src_pin(src_idx);
    if (!dst_pin || !src_pin)
        return 0;
    Pipe* baton = nullptr; // queue owner whose wake this call last consumed
    while (true)
    {
        auto flags = LockAcquire(g_pipe_lock);
        Pipe& dst = *dst_pin.pipe;
        Pipe& src = *src_pin.pipe;
        if (!src.in_use || !dst.in_use || CutOff(dst, dst_pin) || ReadersGone(dst))
        {
            const bool src_live = src.in_use;
            PipePassBatonLocked(baton, nullptr);
            LockRelease(g_pipe_lock, flags);
            return src_live ? kEpipe : 0;
        }
        const bool src_ended = CutOff(src, src_pin);
        if (src.count == 0 || src_ended)
        {
            if (src_ended || WritersGone(src))
            {
                PipePassBatonLocked(baton, nullptr);
                LockRelease(g_pipe_lock, flags);
                return 0;
            }
            if (nonblocking)
            {
                LockRelease(g_pipe_lock, flags);
                return kEAGAIN;
            }
            PipePassBatonLocked(baton, &src);
            WaitQueue* wq = &src.read_wq;
            const u64 observed_sequence = WaitSequenceSnapshotLocked(&src.read_sequence);
            LockRelease(g_pipe_lock, flags);
            if (!PipeWaitCancellable(wq, &src.read_sequence, observed_sequence))
                return kEINTR;
            baton = src_pin.pipe;
            continue;
        }
        if (consume && src.read_busy)
        {
            // A user read holds a reservation over src's head (S14);
            // consuming now would hand the same bytes to both. Wait for its
            // PipeReadFinish, exactly like a reader would.
            if (nonblocking)
            {
                LockRelease(g_pipe_lock, flags);
                return kEAGAIN;
            }
            PipePassBatonLocked(baton, &src);
            WaitQueue* wq = &src.read_wq;
            const u64 observed_sequence = WaitSequenceSnapshotLocked(&src.read_sequence);
            LockRelease(g_pipe_lock, flags);
            if (!PipeWaitCancellable(wq, &src.read_sequence, observed_sequence))
                return kEINTR;
            baton = src_pin.pipe;
            continue;
        }
        if (dst.count == kPipeBufBytes)
        {
            if (nonblocking)
            {
                LockRelease(g_pipe_lock, flags);
                return kEAGAIN;
            }
            PipePassBatonLocked(baton, &dst);
            WaitQueue* wq = &dst.write_wq;
            const u64 observed_sequence = WaitSequenceSnapshotLocked(&dst.write_sequence);
            LockRelease(g_pipe_lock, flags);
            if (!PipeWaitCancellable(wq, &dst.write_sequence, observed_sequence))
                return kEINTR;
            baton = dst_pin.pipe;
            continue;
        }
        const u64 dst_free = kPipeBufBytes - dst.count;
        u64 to_move = (len < src.count) ? len : src.count;
        if (to_move > dst_free)
            to_move = dst_free;
        u32 src_cursor = src.tail;
        for (u64 i = 0; i < to_move; ++i)
        {
            dst.buf[dst.head] = src.buf[src_cursor];
            dst.head = (dst.head + 1) % kPipeBufBytes;
            ++dst.count;
            src_cursor = (src_cursor + 1) % kPipeBufBytes;
        }
        // to_move > 0 here: bytes went into dst. Waking both pipes also
        // discharges any baton this call was holding: only src's read wake or
        // dst's write wake can be one. Tee leaves src unchanged and hands its
        // bytes to the next src reader.
        PipeSignalLocked(dst);
        if (consume)
        {
            PipeConsumeLocked(src, to_move);
            PipeSignalLocked(src);
        }
        else
        {
            PipePassReadWakeLocked(src);
        }
        LockRelease(g_pipe_lock, flags);
        return static_cast<i64>(to_move);
    }
}

} // namespace

i64 PipeSpliceFromPipe(u32 dst_idx, u32 src_idx, u64 len)
{
    return PipeMoveImpl(dst_idx, src_idx, len, true, false);
}

i64 PipeTrySpliceFromPipe(u32 dst_idx, u32 src_idx, u64 len)
{
    return PipeMoveImpl(dst_idx, src_idx, len, true, true);
}

i64 PipeTeeFromPipe(u32 dst_idx, u32 src_idx, u64 len)
{
    return PipeMoveImpl(dst_idx, src_idx, len, false, false);
}

i64 PipeTryTeeFromPipe(u32 dst_idx, u32 src_idx, u64 len)
{
    return PipeMoveImpl(dst_idx, src_idx, len, false, true);
}

#if defined(DUETOS_HOST_TEST)

void PipePoolHostReset()
{
    g_host_cancel.store(false, std::memory_order_release);
    g_host_fail_copy_from_user.store(false, std::memory_order_release);
    g_host_fail_copy_to_user.store(false, std::memory_order_release);
    g_host_fail_alloc.store(false, std::memory_order_release);
    g_host_copy_hook.store(nullptr, std::memory_order_release);

    u8* to_free[kPipePoolCap] = {};
    {
        PipeLockGuard guard(g_pipe_lock);
        for (u32 i = 0; i < kPipePoolCap; ++i)
        {
            Pipe& p = g_pipe_pool[i];
            to_free[i] = p.buf;
            p.in_use = false;
            p.closing = false;
            p.read_busy = false;
            p.listener = false;
            p.server_is_writer = false;
            p.connected = false;
            p.session = 0;
            p.stale_refs = 0;
            p.read_refs = 0;
            p.write_refs = 0;
            p.pins = 0;
            p.flushers = 0;
            p.head = 0;
            p.tail = 0;
            p.count = 0;
            p.owner = {};
            p.read_sequence = 0;
            p.write_sequence = 0;
            p.flush_sequence = 0;
            p.taken = 0;
            p.drops = 0;
            p.drop_taken = 0;
            p.buf = nullptr;
            p.read_wq.lose_next_wake.store(false, std::memory_order_release);
        }
    }
    for (u32 i = 0; i < kPipePoolCap; ++i)
        FinishPipeFree(to_free[i]);
}

void PipePoolHostCancelWaiters()
{
    g_host_cancel.store(true, std::memory_order_release);
    for (u32 i = 0; i < kPipePoolCap; ++i)
    {
        WaitQueueWakeAll(&g_pipe_pool[i].read_wq);
        WaitQueueWakeAll(&g_pipe_pool[i].write_wq);
        WaitQueueWakeAll(&g_pipe_pool[i].flush_wq);
    }
}

void PipePoolHostClearCancel()
{
    g_host_cancel.store(false, std::memory_order_release);
}

void PipePoolHostSetUserCopyFault(bool fail_from_user, bool fail_to_user)
{
    g_host_fail_copy_from_user.store(fail_from_user, std::memory_order_release);
    g_host_fail_copy_to_user.store(fail_to_user, std::memory_order_release);
}

void PipePoolHostSetUserCopyHook(void (*hook)())
{
    g_host_copy_hook.store(hook, std::memory_order_release);
}

void PipePoolHostSetAllocFail(bool fail_alloc)
{
    g_host_fail_alloc.store(fail_alloc, std::memory_order_release);
}

u32 PipePoolHostWaiterCount(u32 idx, bool readers)
{
    if (idx >= kPipePoolCap)
        return 0;
    const Pipe& p = g_pipe_pool[idx];
    return (readers ? p.read_wq : p.write_wq).waiters.load(std::memory_order_acquire);
}

u32 PipePoolHostFlushWaiterCount(u32 idx)
{
    return idx < kPipePoolCap ? g_pipe_pool[idx].flush_wq.waiters.load(std::memory_order_acquire) : 0;
}

void PipePoolHostLoseNextReadWake(u32 idx)
{
    if (idx < kPipePoolCap)
        g_pipe_pool[idx].read_wq.lose_next_wake.store(true, std::memory_order_release);
}

void PipePoolHostSetSession(u32 idx, u32 session)
{
    PipeLockGuard guard(g_pipe_lock);
    g_pipe_pool[idx].session = session;
}

u32 PipePoolHostLiveCount()
{
    PipeLockGuard guard(g_pipe_lock);
    u32 live = 0;
    for (u32 i = 0; i < kPipePoolCap; ++i)
    {
        if (g_pipe_pool[i].in_use)
            ++live;
    }
    return live;
}

#endif

} // namespace duetos::ipc
