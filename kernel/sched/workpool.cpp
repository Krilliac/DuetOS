/*
 * DuetOS — kernel work pool: implementation.
 *
 * See `workpool.h` for the public contract. This TU owns the
 * pool struct, the per-lane slot rings, the worker entry function,
 * the lifecycle of every spawned worker, and the boot self-test.
 *
 * SHAPE
 *   The queue is split into N "lanes" (one per worker). Each lane
 *   has its own slots and lock. Submitters round-robin across lanes;
 *   workers prefer their own lane and steal from peers when their own
 *   is empty. The shared shutdown / drain / wake state is carried by
 *   a single `inner` mutex + condvars on the pool.
 *
 * STATE INVARIANTS
 *   (under `p->inner`)
 *     - count_total == sum of every lane's count whenever no lane
 *       lock is held (push/pop update the lane AND count_total inside
 *       one lane-lock critical section)
 *     - active <= worker_count
 *     - workers_alive <= worker_count
 *     - shutdown == true => no further Submit calls (KASSERT'd)
 *
 *   (under `lane.lock`)
 *     - lane.count <= lane.capacity
 *     - lane.head == lane.tail + lane.count (mod capacity)
 *
 * LOCK ORDER
 *   `lane.lock` -> `inner`, NESTED (lockdep classes workpool-lane ->
 *   workpool-inner). TryPushToLane / TryPopFromLane take `inner` while
 *   still holding the lane lock, so an item only becomes poppable after
 *   its ++count_total has landed. Nothing that holds `inner` ever takes
 *   a lane lock; workers wait on `not_empty` under `inner` only.
 */

#include "sched/workpool.h"

#include "acpi/acpi.h"
#include "arch/x86_64/smp.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "sync/lockdep.h"
#endif
#include "util/types.h"

namespace duetos::sched
{

namespace
{

struct WorkItem
{
    WorkFn fn;
    void* arg;
};

struct WorkPoolLane
{
    sched::Mutex lock;
    WorkItem* slots;
    u32 capacity;
    u32 count;
    u32 head; ///< Next slot a Submit will write to.
    u32 tail; ///< Next slot a worker will read from.
};

} // namespace

struct WorkPool
{
    sched::Mutex inner;
    sched::Condvar not_empty;   ///< Workers wait here when count_total == 0.
    sched::Condvar space_avail; ///< Submitters wait here when every lane was full at scan time.
    sched::Condvar drained;     ///< Drain waiters wake when count_total == 0 && active == 0.
    sched::Condvar exited;      ///< Shutdown waits here for workers_alive to hit 0.

    u32 worker_count;  ///< Worker threads spawned at Create.
    u32 workers_alive; ///< Worker threads still running.
    u32 active;        ///< Workers currently inside a work-item callback.
    u64 count_total;   ///< Sum across every lane; updated under `inner`.
    bool shutdown;     ///< Set by Shutdown; tells workers to exit when queues empty.

    u32 lane_count;
    WorkPoolLane* lanes;

    u32 next_submit_lane; ///< Round-robin counter for Submit, atomic.

    const char* name_prefix;
};

namespace
{

// Per-worker context handed to WorkerMain so each thread knows which
// lane is its "preferred" starting point for the steal scan.
struct WorkerCtx
{
    WorkPool* pool;
    u32 idx; ///< 0..worker_count-1; doubles as preferred lane index.
};

struct InitialAffinity
{
    u32 cpu_id;
    bool applied;
};

void PrepareInitialAffinity(Task* task, void* context)
{
    auto* affinity = static_cast<InitialAffinity*>(context);
    affinity->applied = SchedSetAffinity(task, affinity->cpu_id);
}

// Try to claim one item from `l`. Returns true on success and writes
// the item into `*out`. Caller must NOT hold `inner`: we take the lane
// lock first, then `inner` (`lane.lock` -> `inner`) to update shared
// accounting atomically with the lane pop before releasing `l.lock`.
// Used by both the local-lane path and the steal scan.
bool TryPopFromLane(WorkPool* p, WorkPoolLane& l, WorkItem* out)
{
    sched::MutexLock(&l.lock);
    if (l.count == 0)
    {
        sched::MutexUnlock(&l.lock);
        return false;
    }
    *out = l.slots[l.tail];
    l.tail = (l.tail + 1) % l.capacity;
    --l.count;

    sched::MutexLock(&p->inner);
    KASSERT(p->count_total > 0, "workpool", "count_total underflow");
    --p->count_total;
    ++p->active;
    // A pop opens space in some lane -- wake any submitter
    // that was waiting because every lane was full.
    sched::CondvarSignal(&p->space_avail);
    sched::MutexUnlock(&p->inner);

    sched::MutexUnlock(&l.lock);
    return true;
}

// Worker main loop. Pulls items from its preferred lane first,
// then steals from peers when the local lane is empty. Blocks on
// the pool-wide `not_empty` condvar when every lane is dry.
void WorkerMain(void* arg)
{
    auto* ctx = static_cast<WorkerCtx*>(arg);
    WorkPool* p = ctx->pool;
    const u32 my_idx = ctx->idx;

    // An idle worker waits as long as nobody has work for it; that is no hang.
    // A submitter that waits for a stuck item is still watched.
    sched::SchedExemptCurrentFromHungTask();

    for (;;)
    {
        // ---- Sleep until there's work or shutdown ---------------
        sched::MutexLock(&p->inner);
        while (p->count_total == 0 && !p->shutdown)
        {
            sched::CondvarWait(&p->not_empty, &p->inner);
        }
        if (p->count_total == 0 && p->shutdown)
        {
            --p->workers_alive;
            if (p->workers_alive == 0)
            {
                sched::CondvarBroadcast(&p->exited);
            }
            sched::MutexUnlock(&p->inner);
            duetos::mm::KFree(ctx);
            sched::SchedExit();
            // [[noreturn]] above; flow does not reach here.
        }
        sched::MutexUnlock(&p->inner);

        // ---- Scan lanes starting at the preferred slot ----------
        // The wake above only proves count_total WAS > 0 at some
        // point; a peer may have grabbed the only item. Pop is
        // best-effort across every lane.
        WorkItem item{};
        bool got = false;
        for (u32 i = 0; i < p->lane_count; ++i)
        {
            const u32 lane_idx = (my_idx + i) % p->lane_count;
            if (TryPopFromLane(p, p->lanes[lane_idx], &item))
            {
                got = true;
                break;
            }
        }
        if (!got)
        {
            // Spurious wake / lost race — go back to wait.
            continue;
        }

        // Run the user callback OUTSIDE every pool lock. This is
        // the whole point of the pool — concurrent execution of
        // independent items.
        item.fn(item.arg);

        sched::MutexLock(&p->inner);
        --p->active;
        if (p->count_total == 0 && p->active == 0)
        {
            sched::CondvarBroadcast(&p->drained);
        }
        sched::MutexUnlock(&p->inner);
    }
}

void DestroyLanes(WorkPool* p)
{
    if (p == nullptr || p->lanes == nullptr)
    {
        return;
    }
    for (u32 i = 0; i < p->lane_count; ++i)
    {
        if (p->lanes[i].slots != nullptr)
        {
            duetos::mm::KFree(p->lanes[i].slots);
            p->lanes[i].slots = nullptr;
        }
    }
    duetos::mm::KFree(p->lanes);
    p->lanes = nullptr;
}

} // namespace

WorkPool* WorkPoolCreate(u32 worker_count, u32 queue_capacity, const char* name_prefix)
{
    if (worker_count == 0 || queue_capacity == 0 || name_prefix == nullptr)
    {
        return nullptr;
    }

    auto* p = static_cast<WorkPool*>(duetos::mm::KMalloc(sizeof(WorkPool)));
    if (p == nullptr)
    {
        return nullptr;
    }
    *p = WorkPool{};
#if !defined(DUETOS_HOST_TEST)
    p->inner.class_id = sync::kLockClassWorkPoolInner;
#endif
    p->worker_count = worker_count;
    p->name_prefix = name_prefix;

    // One lane per worker — bounded by acpi::kMaxCpus so a caller
    // that requests more workers than the architecture supports
    // is silently capped. Each lane gets queue_capacity / lane_count
    // slots (rounded up to at least 1) so the TOTAL pool capacity
    // matches the caller's request.
    p->lane_count = worker_count <= acpi::kMaxCpus ? worker_count : static_cast<u32>(acpi::kMaxCpus);
    const u32 per_lane = (queue_capacity + p->lane_count - 1) / p->lane_count;

    p->lanes = static_cast<WorkPoolLane*>(duetos::mm::KMalloc(sizeof(WorkPoolLane) * p->lane_count));
    if (p->lanes == nullptr)
    {
        duetos::mm::KFree(p);
        return nullptr;
    }
    for (u32 i = 0; i < p->lane_count; ++i)
    {
        p->lanes[i] = WorkPoolLane{};
#if !defined(DUETOS_HOST_TEST)
        p->lanes[i].lock.class_id = sync::kLockClassWorkPoolLane;
#endif
    }
    for (u32 i = 0; i < p->lane_count; ++i)
    {
        p->lanes[i].capacity = per_lane;
        p->lanes[i].slots = static_cast<WorkItem*>(duetos::mm::KMalloc(sizeof(WorkItem) * per_lane));
        if (p->lanes[i].slots == nullptr)
        {
            DestroyLanes(p);
            duetos::mm::KFree(p);
            return nullptr;
        }
    }

    // Spawn workers under the inner mutex so a worker that wakes
    // before WorkPoolCreate returns sees workers_alive consistent
    // with the actual spawn count.
    sched::MutexLock(&p->inner);
    for (u32 i = 0; i < worker_count; ++i)
    {
        auto* ctx = static_cast<WorkerCtx*>(duetos::mm::KMalloc(sizeof(WorkerCtx)));
        if (ctx == nullptr)
        {
            p->shutdown = true;
            sched::CondvarBroadcast(&p->not_empty);
            while (p->workers_alive > 0)
            {
                sched::CondvarWait(&p->exited, &p->inner);
            }
            sched::MutexUnlock(&p->inner);
            DestroyLanes(p);
            duetos::mm::KFree(p);
            return nullptr;
        }
        ctx->pool = p;
        ctx->idx = i;
        const u32 online = static_cast<u32>(arch::SmpCpusOnline());
        const u32 affinity_cpus = (online == 0u) ? 1u : ((online < 32u) ? online : 32u);
        InitialAffinity affinity{i % affinity_cpus, false};
        if (sched::SchedCreatePrepared(&WorkerMain, ctx, p->name_prefix, &PrepareInitialAffinity, &affinity) == nullptr)
        {
            duetos::mm::KFree(ctx);
            p->shutdown = true;
            sched::CondvarBroadcast(&p->not_empty);
            while (p->workers_alive > 0)
            {
                sched::CondvarWait(&p->exited, &p->inner);
            }
            sched::MutexUnlock(&p->inner);
            DestroyLanes(p);
            duetos::mm::KFree(p);
            KLOG_WARN_S("workpool", "WorkPoolCreate: SchedCreate failed", "name", name_prefix);
            return nullptr;
        }
        // The callback hard-pins the worker before publication, so
        // no immediate run/exit/reap can race a raw Task* affinity
        // update. Pairing this spread with round-robin Submit keeps
        // CPU-local callback data warm without post-create ABA risk.
        if (!affinity.applied)
            KLOG_WARN_V("workpool", "worker initial affinity rejected", affinity.cpu_id);
        ++p->workers_alive;
    }
    sched::MutexUnlock(&p->inner);

    KLOG_INFO_S("workpool", "WorkPoolCreate: pool ready", "name", name_prefix);
    return p;
}

namespace
{

// Try to push (fn, arg) onto the lane indexed by `lane_idx`.
// Returns true on success. On failure, the lane was full at the
// moment of the test; caller decides whether to wait or move on.
bool TryPushToLane(WorkPool* p, u32 lane_idx, WorkFn fn, void* arg)
{
    WorkPoolLane& l = p->lanes[lane_idx];
    sched::MutexLock(&l.lock);
    if (l.count >= l.capacity)
    {
        sched::MutexUnlock(&l.lock);
        return false;
    }
    l.slots[l.head] = WorkItem{fn, arg};
    l.head = (l.head + 1) % l.capacity;
    ++l.count;

    sched::MutexLock(&p->inner);
    ++p->count_total;
    sched::CondvarSignal(&p->not_empty);
    sched::MutexUnlock(&p->inner);

    sched::MutexUnlock(&l.lock);
    return true;
}

} // namespace

void WorkPoolSubmit(WorkPool* p, WorkFn fn, void* arg)
{
    KASSERT(p != nullptr, "workpool", "WorkPoolSubmit null pool");
    KASSERT(fn != nullptr, "workpool", "WorkPoolSubmit null fn");
    KASSERT(!p->shutdown, "workpool", "WorkPoolSubmit on shutdown pool");

    while (true)
    {
        // Round-robin over lanes. The fast path is one trylock that
        // either succeeds or sees a full lane; on full we move on
        // to the next index instead of blocking the caller.
        const u32 start = __atomic_fetch_add(&p->next_submit_lane, 1, __ATOMIC_RELAXED);
        bool any_full = false;
        for (u32 i = 0; i < p->lane_count; ++i)
        {
            const u32 lane_idx = (start + i) % p->lane_count;
            if (TryPushToLane(p, lane_idx, fn, arg))
            {
                return;
            }
            any_full = true;
        }
        // Every lane was full at the moment we scanned. Wait on
        // the pool-wide space_avail condvar; workers signal it on
        // every successful pop, so we wake as soon as ANY lane has
        // room. Re-check the predicate under `inner` before waiting
        // so a signal sent between our lane scan and the wait isn't
        // lost — that lost-wakeup is the classic intermittent
        // workpool-selftest hang (Submit blocks forever after the
        // last worker drained the last lane between scan and wait).
        if (any_full)
        {
            const u64 total_capacity = static_cast<u64>(p->lane_count) * static_cast<u64>(p->lanes[0].capacity);
            sched::MutexLock(&p->inner);
            while (p->count_total >= total_capacity && !p->shutdown)
            {
                sched::CondvarWait(&p->space_avail, &p->inner);
            }
            sched::MutexUnlock(&p->inner);
        }
    }
}

bool WorkPoolTrySubmit(WorkPool* p, WorkFn fn, void* arg)
{
    KASSERT(p != nullptr, "workpool", "WorkPoolTrySubmit null pool");
    KASSERT(fn != nullptr, "workpool", "WorkPoolTrySubmit null fn");
    KASSERT(!p->shutdown, "workpool", "WorkPoolTrySubmit on shutdown pool");

    const u32 start = __atomic_fetch_add(&p->next_submit_lane, 1, __ATOMIC_RELAXED);
    for (u32 i = 0; i < p->lane_count; ++i)
    {
        const u32 lane_idx = (start + i) % p->lane_count;
        if (TryPushToLane(p, lane_idx, fn, arg))
        {
            return true;
        }
    }
    return false;
}

void WorkPoolDrain(WorkPool* p)
{
    KASSERT(p != nullptr, "workpool", "WorkPoolDrain null pool");
    sched::MutexLock(&p->inner);
    while (p->count_total != 0 || p->active != 0)
    {
        sched::CondvarWait(&p->drained, &p->inner);
    }
    sched::MutexUnlock(&p->inner);
}

void WorkPoolShutdown(WorkPool* p)
{
    KASSERT(p != nullptr, "workpool", "WorkPoolShutdown null pool");
    sched::MutexLock(&p->inner);
    while (p->count_total != 0 || p->active != 0)
    {
        sched::CondvarWait(&p->drained, &p->inner);
    }
    p->shutdown = true;
    sched::CondvarBroadcast(&p->not_empty);
    while (p->workers_alive > 0)
    {
        sched::CondvarWait(&p->exited, &p->inner);
    }
    sched::MutexUnlock(&p->inner);

    DestroyLanes(p);
    duetos::mm::KFree(p);
}

u32 WorkPoolPending(const WorkPool* p)
{
    return p == nullptr ? 0u : static_cast<u32>(p->count_total);
}

u32 WorkPoolActive(const WorkPool* p)
{
    return p == nullptr ? 0u : p->active;
}

u32 WorkPoolWorkerCount(const WorkPool* p)
{
    return p == nullptr ? 0u : p->worker_count;
}

// ---------------------------------------------------------------------------
// ParallelRows and the system pool
// ---------------------------------------------------------------------------

namespace
{

// Shared state of one ParallelRows call. On the heap and reference counted,
// because a helper item can still sit in the queue when the last row is done:
// the caller must not wait for it (every worker may be blocked in a call of
// its own), so whoever comes last frees the job.
struct RowsJob
{
    RowsFn fn;
    void* ctx;
    u64 next; ///< First row nobody has claimed; atomic, may run past `end`.
    u32 end;
    u32 grain;
    u32 rows_left; ///< Rows not finished yet; atomic.
    u32 next_slot; ///< Atomic.
    u32 refs;      ///< The caller plus every submitted helper; atomic.
    sched::Mutex lock;
    sched::Condvar done; ///< Signalled under `lock` when rows_left reaches 0.
};

void RowsJobRelease(RowsJob* job)
{
    if (__atomic_sub_fetch(&job->refs, 1u, __ATOMIC_ACQ_REL) == 0u)
    {
        duetos::mm::KFree(job);
    }
}

void RowsJobRun(RowsJob* job, u32 slot)
{
    for (;;)
    {
        const u64 begin = __atomic_fetch_add(&job->next, static_cast<u64>(job->grain), __ATOMIC_RELAXED);
        if (begin >= job->end)
        {
            return;
        }
        const u32 first = static_cast<u32>(begin);
        const u32 count = (job->end - first < job->grain) ? (job->end - first) : job->grain;
        job->fn(job->ctx, first, first + count, slot);
        // Release: the caller's acquire load of 0 sees every chunk's writes.
        if (__atomic_sub_fetch(&job->rows_left, count, __ATOMIC_ACQ_REL) == 0u)
        {
            sched::MutexLock(&job->lock);
            sched::CondvarSignal(&job->done);
            sched::MutexUnlock(&job->lock);
        }
    }
}

void RowsJobHelper(void* arg)
{
    auto* job = static_cast<RowsJob*>(arg);
    RowsJobRun(job, __atomic_fetch_add(&job->next_slot, 1u, __ATOMIC_RELAXED));
    RowsJobRelease(job);
}

constinit WorkPool* g_system_pool = nullptr;

} // namespace

u32 ParallelRowsSlots(const WorkPool* p)
{
    const u32 workers = WorkPoolWorkerCount(p);
    return 1u + ((workers < kSystemWorkPoolMaxWorkers) ? workers : kSystemWorkPoolMaxWorkers);
}

void ParallelRows(WorkPool* p, u32 begin, u32 end, u32 grain, RowsFn fn, void* ctx)
{
    KASSERT(fn != nullptr, "workpool", "ParallelRows null fn");
    if (begin >= end)
    {
        return;
    }
    const u32 step = (grain == 0u) ? 1u : grain;
    const u32 rows = end - begin;
    const u32 chunks = rows / step + ((rows % step != 0u) ? 1u : 0u);
    u32 helpers = ParallelRowsSlots(p) - 1u;
    helpers = (helpers < chunks - 1u) ? helpers : chunks - 1u;
    auto* job = (helpers == 0u) ? nullptr : static_cast<RowsJob*>(duetos::mm::KMalloc(sizeof(RowsJob)));
    if (job == nullptr)
    {
        fn(ctx, begin, end, 0u);
        return;
    }
    *job = RowsJob{};
    job->fn = fn;
    job->ctx = ctx;
    job->next = begin;
    job->end = end;
    job->grain = step;
    job->rows_left = rows;
    job->next_slot = 1u;
    job->refs = 1u + helpers;

    u32 submitted = 0u;
    while (submitted < helpers && WorkPoolTrySubmit(p, &RowsJobHelper, job))
    {
        ++submitted;
    }
    for (u32 i = submitted; i < helpers; ++i)
    {
        RowsJobRelease(job); // the queue is full: go on with fewer helpers
    }

    RowsJobRun(job, 0u);
    sched::MutexLock(&job->lock);
    while (__atomic_load_n(&job->rows_left, __ATOMIC_ACQUIRE) != 0u)
    {
        sched::CondvarWait(&job->done, &job->lock);
    }
    sched::MutexUnlock(&job->lock);
    RowsJobRelease(job);
}

void SystemWorkPoolInit()
{
    const u64 online = arch::SmpCpusOnline();
    if (online < 2u || SystemWorkPool() != nullptr)
    {
        return;
    }
    const u32 workers =
        (online - 1u < kSystemWorkPoolMaxWorkers) ? static_cast<u32>(online - 1u) : kSystemWorkPoolMaxWorkers;
    // Room for the helpers of four calls at once; a call that finds the queue
    // full runs with fewer.
    __atomic_store_n(&g_system_pool, WorkPoolCreate(workers, workers * 4u, "syswork"), __ATOMIC_RELEASE);
}

WorkPool* SystemWorkPool()
{
    return __atomic_load_n(&g_system_pool, __ATOMIC_ACQUIRE);
}

void SystemWorkPoolLeaveWorkerCpus()
{
    const u32 workers = WorkPoolWorkerCount(SystemWorkPool());
    if (workers == 0u)
    {
        return;
    }
    // WorkPoolCreate pins worker i to CPU i, and the system pool has fewer
    // workers than CPUs, at most kSystemWorkPoolMaxWorkers.
    const u32 worker_cpus = (1u << workers) - 1u;
    if (!SchedSetAffinityMask(CurrentTask(), ~worker_cpus))
    {
        KLOG_WARN("workpool", "no CPU without a pool worker; the caller stays where it is");
    }
}

// ---------------------------------------------------------------------------
// Self-test
// ---------------------------------------------------------------------------

namespace
{

struct SelfTestState
{
    sched::Mutex lock;
    u64 counter;
};

void SelfTestItem(void* arg)
{
    auto* st = static_cast<SelfTestState*>(arg);
    sched::MutexLock(&st->lock);
    ++st->counter;
    sched::MutexUnlock(&st->lock);
}

} // namespace

void WorkPoolSelfTest()
{
    constexpr u32 kWorkers = 4;
    constexpr u32 kCapacity = 8; // intentionally smaller than kItems so Submit blocks
    constexpr u64 kItems = 256;

    WorkPool* p = WorkPoolCreate(kWorkers, kCapacity, "wpool-st");
    KASSERT(p != nullptr, "workpool", "self-test: Create failed");

    SelfTestState st{};
    for (u64 i = 0; i < kItems; ++i)
    {
        WorkPoolSubmit(p, &SelfTestItem, &st);
    }

    WorkPoolDrain(p);

    KASSERT(WorkPoolPending(p) == 0, "workpool", "self-test: pending != 0 after drain");
    KASSERT(WorkPoolActive(p) == 0, "workpool", "self-test: active != 0 after drain");
    KASSERT(st.counter == kItems, "workpool", "self-test: counter mismatch after drain");

    WorkPoolShutdown(p);

#if defined(DUETOS_LOCK_ORDER_AUDIT) && !defined(DUETOS_HOST_TEST)
    KASSERT(sync::LockdepHasEdge(sync::kLockClassWorkPoolLane, sync::kLockClassWorkPoolInner), "workpool",
            "self-test: missing workpool-lane->workpool-inner edge");
    KASSERT(!sync::LockdepHasEdge(sync::kLockClassWorkPoolInner, sync::kLockClassWorkPoolLane), "workpool",
            "self-test: forbidden workpool-inner->workpool-lane edge");
#endif

    KLOG_INFO_V("workpool", "self-test: passed", st.counter);
#if !defined(DUETOS_HOST_TEST)
    arch::SerialWrite("[workpool-selftest] PASS\n");
#endif
}

} // namespace duetos::sched
