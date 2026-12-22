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
    if (g_host_fail_copy_from_user.load(std::memory_order_acquire) || user_src == 0)
        return false;
    std::memcpy(dst, reinterpret_cast<const void*>(static_cast<uptr>(user_src)), static_cast<size_t>(len));
    return true;
}

#else

using sched::WaitQueue;
using sched::WaitQueueBlockIfSequenceUnchangedCancellable;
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
    // Named pipe: the registry's hold on the slot, and whether a client has
    // been here since the server last waited for one.
    bool listener;
    bool connected;
    u32 read_refs;
    u32 write_refs;
    u32 pins;
    u32 head;
    u32 tail;
    u32 count;
    PipeOwner owner;
    // Monotonic predicate epochs bridge g_pipe_lock to scheduler enqueue.
    // Producers publish the matching epoch before waking the queue; consumers
    // snapshot it while holding g_pipe_lock and revalidate under g_sched_lock.
    u64 read_sequence;
    u64 write_sequence;
    u8* buf; // KMalloc'd kPipeBufBytes
    WaitQueue read_wq;
    WaitQueue write_wq;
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

void WakeAllLocked(Pipe& p)
{
    WaitSequencePublishLocked(&p.read_sequence);
    WaitQueueWakeAll(&p.read_wq);
    WaitSequencePublishLocked(&p.write_sequence);
    WaitQueueWakeAll(&p.write_wq);
}

u8* TakePipeFreeLocked(Pipe& p)
{
    // Caller holds g_pipe_lock.
    if (p.read_refs != 0 || p.write_refs != 0 || p.listener || p.pins != 0 || !p.in_use)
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

struct PipePin
{
    u32 idx;
    Pipe* pipe;

    explicit PipePin(u32 value) : idx(value), pipe(nullptr)
    {
        if (value >= kPipePoolCap)
            return;
        PipeLockGuard guard(g_pipe_lock);
        Pipe& p = g_pipe_pool[value];
        if (p.in_use && !p.closing && p.pins != ~0U)
        {
            ++p.pins;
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
    p.connected = false;
    p.read_refs = 1;
    p.write_refs = 1;
    p.pins = 0;
    p.head = 0;
    p.tail = 0;
    p.count = 0;
    p.read_sequence = 1;
    p.write_sequence = 1;
    WaitQueueInit(&p.read_wq);
    WaitQueueInit(&p.write_wq);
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

bool PipeRetainRead(u32 idx)
{
    if (idx >= kPipePoolCap)
        return false;
    PipeLockGuard guard(g_pipe_lock);
    Pipe& p = g_pipe_pool[idx];
    if (p.in_use && !p.closing && p.read_refs != ~0U)
    {
        ++p.read_refs;
        return true;
    }
    return false;
}

bool PipeRetainWrite(u32 idx)
{
    if (idx >= kPipePoolCap)
        return false;
    PipeLockGuard guard(g_pipe_lock);
    Pipe& p = g_pipe_pool[idx];
    if (p.in_use && !p.closing && p.write_refs != ~0U)
    {
        ++p.write_refs;
        return true;
    }
    return false;
}

void PipeReleaseRead(u32 idx)
{
    if (idx >= kPipePoolCap)
        return;
    auto flags = LockAcquire(g_pipe_lock);
    Pipe& p = g_pipe_pool[idx];
    if (!p.in_use || p.read_refs == 0)
    {
        LockRelease(g_pipe_lock, flags);
        return;
    }
    --p.read_refs;
    if (p.read_refs == 0)
    {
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
    if (idx >= kPipePoolCap)
        return;
    auto flags = LockAcquire(g_pipe_lock);
    Pipe& p = g_pipe_pool[idx];
    if (!p.in_use || p.write_refs == 0)
    {
        LockRelease(g_pipe_lock, flags);
        return;
    }
    --p.write_refs;
    if (p.write_refs == 0)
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

bool PipeConnect(u32 idx, bool client_is_writer)
{
    if (idx >= kPipePoolCap)
        return false;
    PipeLockGuard guard(g_pipe_lock);
    Pipe& p = g_pipe_pool[idx];
    u32& client_refs = client_is_writer ? p.write_refs : p.read_refs;
    const u32 server_refs = client_is_writer ? p.read_refs : p.write_refs;
    if (!p.in_use || p.closing || !p.listener || server_refs == 0 || client_refs == ~0U)
        return false;
    ++client_refs;
    p.connected = true;
    return true;
}

// GAP: a client that is still open keeps its end and can reach the next client's session - revisit with pipe instances
void PipeDisconnect(u32 idx)
{
    if (idx >= kPipePoolCap)
        return;
    PipeLockGuard guard(g_pipe_lock);
    Pipe& p = g_pipe_pool[idx];
    if (!p.in_use || p.closing || !p.listener)
        return;
    p.connected = false;
    if (!p.read_busy) // a read in progress owns the head of the ring and takes it out itself
    {
        p.head = 0;
        p.tail = 0;
        p.count = 0;
    }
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

// Shared bodies for the blocking and PipeTry* entry points. `nonblocking` is
// decided under g_pipe_lock at the exact point the blocking variant would
// park, so an O_NONBLOCK caller can never be parked by a competitor that
// drained or filled the ring between a readiness probe and the transfer
// (triage B26).
//
// PipeReadTake copies up to `len` bytes from the ring head of the pinned pipe
// `p` into `dst`. With `reserve == false` it consumes them under g_pipe_lock
// (a kernel destination; the copy cannot fault). With `reserve == true` it
// only peeks: the bytes stay in the ring, `read_busy` is set, and the caller
// must call PipeReadFinish exactly once after its user copy. Consuming before
// the copy-out lost the bytes whenever the copy faulted (triage S14); Linux
// likewise commits a pipe read only after copy_page_to_iter succeeds.
//
// While `read_busy` is set, every other consumer (kernel reads, user reads,
// splice) treats the ring as unavailable: the blocking form parks on
// read_wq, the PipeTry* form returns kEAGAIN. `read_busy` implies the
// reserved bytes are still counted, so `count == 0` never coexists with it.
// Tee does not consume, so it may copy reserved bytes.
i64 PipeReadTake(Pipe& p, u8* dst, u64 len, bool nonblocking, bool reserve)
{
    while (true)
    {
        auto flags = LockAcquire(g_pipe_lock);
        if (!p.in_use)
        {
            LockRelease(g_pipe_lock, flags);
            return 0;
        }
        if (p.count == 0 || p.read_busy)
        {
            if (p.count == 0 && WritersGone(p))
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
        const u64 to_read = (len < p.count) ? len : p.count;
        u32 cursor = p.tail;
        for (u64 i = 0; i < to_read; ++i)
        {
            dst[i] = p.buf[cursor];
            cursor = (cursor + 1) % kPipeBufBytes;
        }
        if (reserve)
        {
            // No signal: the ring is unchanged and every other reader would
            // only find read_busy set. PipeReadFinish passes the wake on.
            p.read_busy = true;
            LockRelease(g_pipe_lock, flags);
            return static_cast<i64>(to_read);
        }
        p.tail = cursor;
        p.count -= static_cast<u32>(to_read);
        PipeSignalLocked(p);
        LockRelease(g_pipe_lock, flags);
        return static_cast<i64>(to_read);
    }
}

// Ends a PipeReadTake(reserve == true) reservation of `n` bytes: consume
// them when the copy-out succeeded (`commit`), leave them at the ring head
// for the next read when it faulted. Readers that parked behind the
// reservation are released by the B6 cascade when bytes remain, and all at
// once when the ring is now empty with no writer left (EOF): a reader
// parked on read_busy after the last writer's wake-all would otherwise
// sleep forever on an empty, writerless pipe.
void PipeReadFinish(Pipe& p, u64 n, bool commit)
{
    auto flags = LockAcquire(g_pipe_lock);
    p.read_busy = false;
    if (commit)
    {
        p.tail = static_cast<u32>((p.tail + n) % kPipeBufBytes);
        p.count -= static_cast<u32>(n);
    }
    PipeSignalLocked(p);
    if (p.count == 0 && WritersGone(p))
    {
        WaitSequencePublishLocked(&p.read_sequence);
        WaitQueueWakeAll(&p.read_wq);
    }
    LockRelease(g_pipe_lock, flags);
}

i64 PipeReadKernelImpl(u32 idx, u8* dst, u64 len, bool nonblocking)
{
    if (idx >= kPipePoolCap || len == 0 || dst == nullptr)
        return 0;
    PipePin pin(idx);
    if (!pin)
        return 0;
    return PipeReadTake(*pin.pipe, dst, len, nonblocking, /*reserve=*/false);
}

i64 PipeWriteKernelImpl(u32 idx, const u8* src, u64 len, bool nonblocking)
{
    if (idx >= kPipePoolCap || len == 0 || src == nullptr)
        return 0;
    PipePin pin(idx);
    if (!pin)
        return kEpipe;
    while (true)
    {
        auto flags = LockAcquire(g_pipe_lock);
        Pipe& p = *pin.pipe;
        if (!p.in_use || ReadersGone(p))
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

// User-pointer variants stage at most 256 bytes on the kernel stack so the
// user copy happens with g_pipe_lock dropped (a fault may sleep). A read
// reserves the staged bytes and commits them only after the copy-out
// succeeds, so an EFAULT leaves them in the ring for the next read (S14).
// The pin keeps the slot alive across the unlocked copy.
i64 PipeReadUserImpl(u32 idx, u64 user_dst, u64 len, bool nonblocking)
{
    if (idx >= kPipePoolCap || len == 0)
        return 0;
    PipePin pin(idx);
    if (!pin)
        return 0;
    u8 stage[256];
    const u64 to_read = (len < sizeof(stage)) ? len : sizeof(stage);
    const i64 got = PipeReadTake(*pin.pipe, stage, to_read, nonblocking, /*reserve=*/true);
    if (got <= 0)
        return got;
    const bool copied = CopyPipeToUser(user_dst, stage, static_cast<u64>(got));
    PipeReadFinish(*pin.pipe, static_cast<u64>(got), copied);
    return copied ? got : kEFAULT;
}

i64 PipeWriteUserImpl(u32 idx, u64 user_src, u64 len, bool nonblocking)
{
    if (idx >= kPipePoolCap || len == 0)
        return 0;
    u8 stage[256];
    const u64 to_stage = (len < sizeof(stage)) ? len : sizeof(stage);
    if (!CopyPipeFromUser(stage, user_src, to_stage))
        return kEFAULT;
    return PipeWriteKernelImpl(idx, stage, to_stage, nonblocking);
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

i64 PipeTryReadKernel(u32 idx, u8* dst, u64 len)
{
    return PipeReadKernelImpl(idx, dst, len, true);
}

i64 PipeWriteKernel(u32 idx, const u8* src, u64 len)
{
    return PipeWriteKernelImpl(idx, src, len, false);
}

i64 PipeTryWriteKernel(u32 idx, const u8* src, u64 len)
{
    return PipeWriteKernelImpl(idx, src, len, true);
}

bool PipePeek(u32 idx, bool write_end, u8* dst, u32 cap, PipeEndState* out)
{
    if (idx >= kPipePoolCap || out == nullptr || (dst == nullptr && cap != 0))
        return false;
    PipeLockGuard guard(g_pipe_lock);
    const Pipe& p = g_pipe_pool[idx];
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
    if (idx >= kPipePoolCap)
        return false;
    PipeLockGuard guard(g_pipe_lock);
    const Pipe& p = g_pipe_pool[idx];
    return p.in_use && !p.closing && (p.count > 0 || WritersGone(p));
}

bool PipeWriteReady(u32 idx)
{
    if (idx >= kPipePoolCap)
        return false;
    PipeLockGuard guard(g_pipe_lock);
    const Pipe& p = g_pipe_pool[idx];
    return p.in_use && !p.closing && (p.count < kPipeBufBytes || ReadersGone(p));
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
    if (dst_idx >= kPipePoolCap || src_idx >= kPipePoolCap || len == 0)
        return 0;
    if (dst_idx == src_idx)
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
        if (!src.in_use || !dst.in_use || ReadersGone(dst))
        {
            const bool src_live = src.in_use;
            PipePassBatonLocked(baton, nullptr);
            LockRelease(g_pipe_lock, flags);
            return src_live ? kEpipe : 0;
        }
        if (src.count == 0)
        {
            if (WritersGone(src))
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
        if (consume)
        {
            src.tail = src_cursor;
            src.count -= static_cast<u32>(to_move);
        }
        // to_move > 0 here: src is non-empty and dst has space. Tee leaves src
        // unchanged, so the src cascade hands its bytes to the next src reader.
        // These two signals also discharge any baton this call was holding.
        PipeSignalLocked(dst);
        PipeSignalLocked(src);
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
            p.connected = false;
            p.read_refs = 0;
            p.write_refs = 0;
            p.pins = 0;
            p.head = 0;
            p.tail = 0;
            p.count = 0;
            p.owner = {};
            p.read_sequence = 0;
            p.write_sequence = 0;
            p.buf = nullptr;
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
