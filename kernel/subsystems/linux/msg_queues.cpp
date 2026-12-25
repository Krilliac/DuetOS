/*
 * SysV msg queues + POSIX message queues — v0.
 *
 * Both engines share the same shape: bounded message ring per queue,
 * KMalloc'd on demand, blocking via WaitQueue. Differences:
 *
 *   SysV MQ — keyed by i32 IPC key (or IPC_PRIVATE = 0). Each
 *     message has a `mtype` prefix (long; positive). Receivers can
 *     filter by mtype: 0 = any; > 0 = exact match; < 0 = any
 *     mtype <= |mtype|. New LinuxFd state NOT used; SysV msg
 *     queues use a positive generation-bearing public ID directly, not a
 *     per-process fd. The ID names the family, slot, and exact incarnation.
 *
 *   POSIX MQ — keyed by name string ("/foo"). Each message has an
 *     unsigned priority (0..max); receivers see the highest-priority
 *     pending message. New LinuxFd state 13 = mq_open descriptor.
 *
 * v0 caps: 8 queues per family, 16 messages per queue, 1024-byte
 * messages. Bounded by KMalloc on first use.
 */

#include "subsystems/linux/linux_ipc_scope.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/syscall_internal.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "ipc/kfile.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "util/nospec.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

constexpr u32 kSysvMqPoolCap = 8;
constexpr u32 kPosixMqPoolCap = 8;
constexpr u32 kMqMsgsPerQueue = 16;
constexpr u32 kMqMaxMsgBytes = 1024;
constexpr u32 kPosixMqNameCap = 64;
static_assert(kSysvMqPoolCap == kSysvIpcIdPoolCapacity);

constexpr u64 kIpcCreat = 0x200;
constexpr u64 kIpcExcl = 0x400;
constexpr u64 kIpcNowait = 0x800;
constexpr u64 kIpcRmid = 0;
constexpr u64 kIpcSet = 1;
constexpr u64 kIpcStat = 2;
constexpr u64 kIpc64 = 0x100;
constexpr u64 kSysvMqHardMaxQbytes = static_cast<u64>(kMqMsgsPerQueue) * static_cast<u64>(kMqMaxMsgBytes);
constexpr i64 kSysvMqAllocBusy = -2;
constexpr i64 kSysvMqAllocScopeFull = -3;

static_assert(LinuxIpcAccessErrno(LinuxIpcAccess::Hidden) == kEINVAL, "Hidden must look like a missing id");
static_assert(LinuxIpcAccessErrno(LinuxIpcAccess::Denied) == kEACCES, "Denied is -EACCES");

// A Hidden refusal is a probe for another scope's object: feed the sandbox
// denial counter (after every IPC lock is dropped) so id brute force trips
// kSandboxDenialKillThreshold like any other denied cap.
void LinuxIpcNoteHidden(bool hidden)
{
    // debug-access: not-required (denial accounting for a refused cross-scope IPC probe)
    if (hidden)
        (void)core::RecordSandboxDenial(core::kCapDebug);
}

i64 CurrentUnixSeconds()
{
    return static_cast<i64>(NowNs() / 1'000'000'000ULL);
}

// SysV message: long mtype prefix + payload bytes.
struct SysvMsg
{
    i64 mtype;
    u32 len;
    u32 _pad;
    u8 body[kMqMaxMsgBytes];
};

struct SysvMq
{
    bool in_use;
    bool marked_destroy;
    bool initializing;
    bool closing;
    u32 pins;
    u64 incarnation;
    u64 wait_sequence;
    // Creating process. Only the owner (or a kCapDebug holder) may
    // IPC_RMID / IPC_SET the queue, and IPC_PRIVATE (key == 0) queues
    // refuse cross-process sends/receives/stats, mirroring sysv_ipc.cpp.
    u64 owner_pid;
    // Creator's namespace (linux_ipc_scope.h): key lookup sees only this scope;
    // another scope needs kCapDebug plus 'other' mode bits.
    // GAP: a ResourceDomain is a spawn tree, not a trust boundary: a reduced-cap child shares its launcher's scope with owner-class access - revisit when spawn can mint a fresh domain for reduced-cap children
    ipc::NamedKObjectScope scope;
    i32 key;
    u32 head;
    u32 tail;
    u32 count;
    u32 uid;
    u32 gid;
    u32 cuid;
    u32 cgid;
    u32 mode;
    i32 lspid;
    i32 lrpid;
    u64 max_qbytes;
    u64 cur_bytes;
    i64 stime;
    i64 rtime;
    i64 ctime;
    SysvMsg* ring; // KMalloc'd kMqMsgsPerQueue entries
    sched::WaitQueue read_wq;
    sched::WaitQueue write_wq;
};

// POSIX message: priority + payload.
struct PosixMsg
{
    u32 prio;
    u32 len;
    u8 body[kMqMaxMsgBytes];
};

// Per-queue POSIX mq_notify(2) registration (at most one active registration
// per queue, owned by a specific (owner_pid, owner_mqd, owner_fd_generation)
// descriptor incarnation).
struct PosixMqNotifyReg
{
    bool registered;
    u8 _pad[3];
    u32 sigev_notify; // SIGEV_SIGNAL (0), SIGEV_NONE (1), SIGEV_THREAD (2)
    i32 sigev_signo;
    u32 owner_mqd;
    u32 owner_fd_generation;
    u32 _pad2;
    u64 owner_pid;
};

struct PosixMq
{
    bool in_use;
    bool initializing;
    bool closing;
    u8 _pad;
    u32 refs;
    u32 pins;
    u64 wait_sequence;
    // Creating process. Only the owner (or a kCapDebug holder) may
    // mq_unlink the queue name, preventing cross-process queue removal DoS.
    u64 owner_pid;
    // Creator's namespace: names are per ResourceDomain, so a name in another
    // scope is simply not found. There is no id-based cross-scope path.
    ipc::NamedKObjectScope scope;
    char name[kPosixMqNameCap];
    u32 max_msgs; // current ring cap
    u32 max_msg_bytes;
    u32 count;
    u32 blocked_readers;
    PosixMqNotifyReg notify;
    PosixMsg* ring; // KMalloc'd
    sched::WaitQueue read_wq;
    sched::WaitQueue write_wq;
};

SysvMq g_sysv_pool[kSysvMqPoolCap];
PosixMq g_posix_pool[kPosixMqPoolCap];
constinit sync::SpinLock g_sysv_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};
constinit sync::SpinLock g_posix_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

// Predicate epochs live in the static pool slots and are deliberately never
// reset. Producers serialize through the owning subsystem lock, publish with
// release ordering, and then wake. Once saturated, callers fall back to a
// one-tick cancellable retry rather than risking a permanently lost wake.
void WaitSequencePublishLocked(u64* sequence)
{
    const u64 observed = __atomic_load_n(sequence, __ATOMIC_RELAXED);
    if (observed != ~u64{0})
        __atomic_store_n(sequence, observed + 1, __ATOMIC_RELEASE);
}

u64 WaitSequenceSnapshotLocked(const u64* sequence)
{
    return __atomic_load_n(sequence, __ATOMIC_ACQUIRE);
}

bool WaitForSequenceChangeCancellable(sched::WaitQueue* wq, const u64* sequence, u64 observed_sequence)
{
    const sched::WaitQueueBlockResult result =
        observed_sequence == ~u64{0}
            ? sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(wq, sequence, observed_sequence, 1)
            : sched::WaitQueueBlockIfSequenceUnchangedCancellable(wq, sequence, observed_sequence);
    return result != sched::WaitQueueBlockResult::Cancelled;
}

struct LinuxFdAcquiredGuard
{
    core::LinuxFdAcquired* acquired;

    ~LinuxFdAcquiredGuard() { core::LinuxFdAcquiredRelease(acquired); }
};

struct PosixMqPin
{
    u32 idx;
    PosixMq* queue;

    explicit PosixMqPin(u32 value) : idx(value), queue(nullptr)
    {
        if (value >= kPosixMqPoolCap)
            return;
        sync::SpinLockGuard guard(g_posix_lock);
        PosixMq& q = g_posix_pool[value];
        if (q.in_use && !q.initializing && !q.closing)
        {
            ++q.pins;
            queue = &q;
        }
    }

    ~PosixMqPin()
    {
        if (queue == nullptr)
            return;
        auto flags = sync::SpinLockAcquire(g_posix_lock);
        PosixMq& q = g_posix_pool[idx];
        if (q.pins > 0)
            --q.pins;
        PosixMsg* ring = nullptr;
        if (q.pins == 0 && q.refs == 0 && !q.in_use && q.closing)
        {
            ring = q.ring;
            q.ring = nullptr;
            q.closing = false;
            q.count = 0;
            q.blocked_readers = 0;
            q.notify = PosixMqNotifyReg{};
        }
        sync::SpinLockRelease(g_posix_lock, flags);
        if (ring != nullptr)
            mm::KFree(ring);
    }

    explicit operator bool() const { return queue != nullptr; }
};

struct SysvMqPin
{
    u32 idx;
    SysvMq* queue;

    explicit SysvMqPin(u32 value) : idx(value), queue(nullptr)
    {
        if (value >= kSysvMqPoolCap)
            return;
        sync::SpinLockGuard guard(g_sysv_lock);
        SysvMq& q = g_sysv_pool[value];
        if (q.in_use && !q.initializing && !q.closing)
        {
            ++q.pins;
            queue = &q;
        }
    }

    ~SysvMqPin()
    {
        if (queue == nullptr)
            return;
        auto flags = sync::SpinLockAcquire(g_sysv_lock);
        SysvMq& q = g_sysv_pool[idx];
        if (q.pins > 0)
            --q.pins;
        SysvMsg* ring = nullptr;
        if (q.pins == 0 && !q.in_use && q.closing)
        {
            ring = q.ring;
            q.ring = nullptr;
            q.closing = false;
            q.count = 0;
        }
        sync::SpinLockRelease(g_sysv_lock, flags);
        if (ring != nullptr)
            mm::KFree(ring);
    }

    explicit operator bool() const { return queue != nullptr; }
};

// =========================================================
// SysV MQ helpers
// =========================================================

i64 SysvMqFindByKey(i32 key, const ipc::NamedKObjectScope& scope)
{
    if (key == 0)
        return -1;
    sync::SpinLockGuard guard(g_sysv_lock);
    for (u32 i = 0; i < kSysvMqPoolCap; ++i)
    {
        const SysvMq& q = g_sysv_pool[i];
        if (!q.in_use || q.marked_destroy || q.key != key || !LinuxIpcKeyVisible(q.scope, scope))
            continue;
        if (q.initializing)
            return kSysvMqAllocBusy;
        return SysvIpcEncodeId(SysvIpcIdFamily::MessageQueue, i, q.incarnation);
    }
    return -1;
}

i64 SysvMqAlloc(i32 key, u64 owner_pid, const ipc::NamedKObjectScope& scope)
{
    auto flags = sync::SpinLockAcquire(g_sysv_lock);
    // Close the lookup/reservation race in DoMsgget. Initializing rows are
    // deliberately visible here so two IPC_CREAT callers cannot publish
    // distinct queues for the same key. Only this scope's queues count, for
    // duplicate detection and for the scope's share of the pool.
    u32 live_in_scope = 0;
    for (u32 i = 0; i < kSysvMqPoolCap; ++i)
    {
        const SysvMq& q = g_sysv_pool[i];
        if (!q.in_use || !LinuxIpcKeyVisible(q.scope, scope))
            continue;
        ++live_in_scope;
        if (key != 0 && !q.marked_destroy && q.key == key)
        {
            sync::SpinLockRelease(g_sysv_lock, flags);
            return kSysvMqAllocBusy;
        }
    }
    if (!LinuxIpcScopeHasRoom(live_in_scope))
    {
        sync::SpinLockRelease(g_sysv_lock, flags);
        return kSysvMqAllocScopeFull;
    }
    for (u32 i = 0; i < kSysvMqPoolCap; ++i)
    {
        if (g_sysv_pool[i].in_use || g_sysv_pool[i].closing || g_sysv_pool[i].incarnation >= kSysvIpcIdGenerationMax)
            continue;
        SysvMq& q = g_sysv_pool[i];
        ++q.incarnation;
        q.in_use = true;
        q.initializing = true;
        q.marked_destroy = false;
        q.closing = false;
        q.pins = 0;
        q.owner_pid = owner_pid;
        q.scope = scope;
        q.key = key;
        q.head = 0;
        q.tail = 0;
        q.count = 0;
        q.uid = 0;
        q.gid = 0;
        q.cuid = 0;
        q.cgid = 0;
        q.mode = 0600u;
        q.lspid = 0;
        q.lrpid = 0;
        q.max_qbytes = kSysvMqHardMaxQbytes;
        q.cur_bytes = 0;
        q.stime = 0;
        q.rtime = 0;
        q.ctime = 0;
        // The embedded wait queues are static-slot state, just like the
        // nonwrapping sequence. Do not reset their intrusive links on reuse:
        // at sequence saturation, an old-incarnation waiter may still be in
        // its bounded one-tick enqueue window after RMID's wake-all.
        q.ring = nullptr;
        WaitSequencePublishLocked(&q.wait_sequence);
        sync::SpinLockRelease(g_sysv_lock, flags);
        q.ring = static_cast<SysvMsg*>(mm::KMalloc(sizeof(SysvMsg) * kMqMsgsPerQueue));
        if (q.ring == nullptr)
        {
            flags = sync::SpinLockAcquire(g_sysv_lock);
            q.in_use = false;
            q.initializing = false;
            WaitSequencePublishLocked(&q.wait_sequence);
            sync::SpinLockRelease(g_sysv_lock, flags);
            return -1;
        }
        flags = sync::SpinLockAcquire(g_sysv_lock);
        q.initializing = false;
        WaitSequencePublishLocked(&q.wait_sequence);
        const u32 id = SysvIpcEncodeId(SysvIpcIdFamily::MessageQueue, i, q.incarnation);
        KASSERT(id != 0, "linux/sysvmq", "published queue has unencodable id");
        sync::SpinLockRelease(g_sysv_lock, flags);
        return id;
    }
    sync::SpinLockRelease(g_sysv_lock, flags);
    return -1;
}

i32 SysvFindByMtype(SysvMq& q, i64 mtype_filter)
{
    // Linear scan for the FIRST message matching the filter.
    // mtype_filter == 0    : any message (head)
    // mtype_filter > 0     : exact match
    // mtype_filter < 0     : any message with mtype <= |mtype_filter|
    if (q.count == 0)
        return -1;
    if (mtype_filter == 0)
        return static_cast<i32>(q.tail);
    const u64 negative_limit = (mtype_filter < 0) ? (0ull - static_cast<u64>(mtype_filter)) : 0;
    for (u32 i = 0; i < q.count; ++i)
    {
        const u32 idx = (q.tail + i) % kMqMsgsPerQueue;
        const SysvMsg& m = q.ring[idx];
        if (mtype_filter > 0 && m.mtype == mtype_filter)
            return static_cast<i32>(idx);
        if (mtype_filter < 0 && static_cast<u64>(m.mtype) <= negative_limit)
            return static_cast<i32>(idx);
    }
    return -1;
}

void SysvDrainAt(SysvMq& q, u32 idx)
{
    // Compact: shift entries between [tail, idx) one slot forward,
    // then advance tail. Keeps the ring dense; preserves FIFO.
    u32 cur = idx;
    while (cur != q.tail)
    {
        const u32 prev = (cur + kMqMsgsPerQueue - 1) % kMqMsgsPerQueue;
        q.ring[cur] = q.ring[prev];
        cur = prev;
    }
    q.tail = (q.tail + 1) % kMqMsgsPerQueue;
    --q.count;
}

} // namespace

// =========================================================
// SysV msgget / msgsnd / msgrcv / msgctl
// =========================================================

i64 DoMsgget(u64 key, u64 msgflg)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEINVAL;
    const i32 ikey = static_cast<i32>(key);
    const bool create = (msgflg & kIpcCreat) != 0;
    const bool excl = (msgflg & kIpcExcl) != 0;
    // Computed before g_sysv_lock: no capability lock nests under it.
    const ipc::NamedKObjectScope scope = LinuxIpcRequesterScope(p);
    // A concurrent creator leaves a short-lived initializing row. Both lookup
    // and allocation report that reservation under g_sysv_lock; yield until
    // its synchronous allocator publishes or rolls back so callers never see
    // a non-Linux EAGAIN or create a duplicate queue for the same key.
    while (true)
    {
        if (ikey != 0)
        {
            const i64 existing = SysvMqFindByKey(ikey, scope);
            if (existing == kSysvMqAllocBusy)
            {
                sched::SchedYield();
                continue;
            }
            if (existing >= 0)
            {
                if (create && excl)
                    return -17; // -EEXIST
                return existing;
            }
            if (!create)
                return -2; // -ENOENT
        }

        const i64 id = SysvMqAlloc(ikey, p->pid, scope);
        if (id == kSysvMqAllocBusy)
        {
            sched::SchedYield();
            continue;
        }
        if (id < 0)
            return -28; // -ENOSPC
        {
            SysvIpcDecodedId created{};
            if (SysvIpcDecodeId(static_cast<u64>(id), SysvIpcIdFamily::MessageQueue, &created))
            {
                const i64 now_sec = CurrentUnixSeconds();
                auto stamp_flags = sync::SpinLockAcquire(g_sysv_lock);
                SysvMq& q = g_sysv_pool[created.index];
                if (q.in_use && q.incarnation == created.generation)
                {
                    q.mode = static_cast<u32>(msgflg & kLinuxIpcModeMask);
                    q.ctime = now_sec;
                }
                sync::SpinLockRelease(g_sysv_lock, stamp_flags);
            }
        }
        arch::SerialWrite("[linux/sysvmq] alloc id=");
        arch::SerialWriteHex(static_cast<u64>(id));
        arch::SerialWrite(" key=");
        arch::SerialWriteHex(static_cast<u64>(ikey));
        arch::SerialWrite("\n");
        return id;
    }
}

i64 DoMsgsnd(u64 msqid, u64 user_msg, u64 msgsz, u64 msgflg)
{
    SysvIpcDecodedId decoded{};
    if (!SysvIpcDecodeId(msqid, SysvIpcIdFamily::MessageQueue, &decoded))
        return -22; // -EINVAL
    if (msgsz > kMqMaxMsgBytes)
        return -22;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return -22;
    const u32 idx = decoded.index;
    const bool nowait = (msgflg & kIpcNowait) != 0;
    const ipc::NamedKObjectScope requester_scope = LinuxIpcRequesterScope(p);
    // debug-access: not-required (cross-scope IPC id access is gated by the object's other-class mode bits; no foreign process memory)
    const bool requester_has_debug = core::ProcessHasCap(p, core::kCapDebug);

    // Bind this in-flight operation to the generation carried by the public id
    // before touching user memory. RMID + reuse during CopyFromUser must report
    // EIDRM rather than redirecting the send to the replacement queue.
    SysvMq& q = g_sysv_pool[idx];
    const u64 expected_incarnation = decoded.generation;
    {
        auto lock_flags = sync::SpinLockAcquire(g_sysv_lock);
        if (!q.in_use || q.initializing || q.marked_destroy || q.closing || q.incarnation != expected_incarnation)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return -22;
        }
        const LinuxIpcAccess scope_access =
            LinuxIpcCheckAccess(q.scope, q.mode, requester_scope, requester_has_debug, kLinuxIpcWantWrite);
        if (scope_access != LinuxIpcAccess::Allowed)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            LinuxIpcNoteHidden(scope_access == LinuxIpcAccess::Hidden);
            return LinuxIpcAccessErrno(scope_access);
        }
        if (q.key == 0 && q.owner_pid != p->pid)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return kEACCES;
        }
        sync::SpinLockRelease(g_sysv_lock, lock_flags);
    }

    // First 8 bytes of user_msg are the mtype (long).
    i64 mtype = 0;
    if (!mm::CopyFromUser(&mtype, reinterpret_cast<const void*>(user_msg), sizeof(mtype)))
        return -14; // -EFAULT
    if (mtype <= 0)
        return -22;
    SysvMsg stage;
    stage.mtype = mtype;
    stage.len = static_cast<u32>(msgsz);
    if (msgsz > 0)
    {
        if (!mm::CopyFromUser(stage.body, reinterpret_cast<const void*>(user_msg + sizeof(i64)), msgsz))
            return -14;
    }

    while (true)
    {
        const i64 now_sec = CurrentUnixSeconds();
        auto lock_flags = sync::SpinLockAcquire(g_sysv_lock);
        if (!q.in_use || q.marked_destroy || q.closing || q.incarnation != expected_incarnation)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return kEIDRM;
        }
        // A message larger than the whole queue budget can never fit; refuse
        // it instead of parking the sender on write_wq indefinitely.
        if (LinuxValidateMsgsndSize(stage.len, kMqMaxMsgBytes, q.max_qbytes) != 0)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return -22; // -EINVAL
        }
        if (q.count != kMqMsgsPerQueue && q.cur_bytes <= q.max_qbytes - stage.len)
        {
            q.ring[q.head] = stage;
            q.head = (q.head + 1) % kMqMsgsPerQueue;
            ++q.count;
            q.cur_bytes += stage.len;
            q.stime = now_sec;
            q.lspid = static_cast<i32>(p->pid);
            WaitSequencePublishLocked(&q.wait_sequence);
            // Receivers have heterogeneous mtype predicates. Waking only the
            // FIFO head can strand the matching receiver indefinitely now
            // that the old periodic poll is gone.
            sched::WaitQueueWakeAll(&q.read_wq);
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return 0;
        }
        if (nowait)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return -11; // -EAGAIN
        }
        sched::WaitQueue* wq = &q.write_wq;
        const u64 observed_sequence = WaitSequenceSnapshotLocked(&q.wait_sequence);
        sync::SpinLockRelease(g_sysv_lock, lock_flags);
        if (!WaitForSequenceChangeCancellable(wq, &q.wait_sequence, observed_sequence))
        {
            // RMID wins over cancellation when both became visible while the
            // operation was blocked, matching Linux's EIDRM precedence.
            lock_flags = sync::SpinLockAcquire(g_sysv_lock);
            const bool removed = !q.in_use || q.marked_destroy || q.closing || q.incarnation != expected_incarnation;
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return removed ? kEIDRM : kEINTR;
        }
    }
}

i64 DoMsgrcv(u64 msqid, u64 user_msg, u64 msgsz, u64 mtype_filter, u64 msgflg)
{
    SysvIpcDecodedId decoded{};
    if (!SysvIpcDecodeId(msqid, SysvIpcIdFamily::MessageQueue, &decoded))
        return -22;
    if (msgsz > kMqMaxMsgBytes)
        return -22;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return -22;
    const u32 idx = decoded.index;
    const bool nowait = (msgflg & kIpcNowait) != 0;
    const i64 filter = static_cast<i64>(mtype_filter);
    const ipc::NamedKObjectScope requester_scope = LinuxIpcRequesterScope(p);
    // debug-access: not-required (cross-scope IPC id access is gated by the object's other-class mode bits; no foreign process memory)
    const bool requester_has_debug = core::ProcessHasCap(p, core::kCapDebug);

    SysvMq& q = g_sysv_pool[idx];
    const u64 expected_incarnation = decoded.generation;
    {
        auto lock_flags = sync::SpinLockAcquire(g_sysv_lock);
        if (!q.in_use || q.initializing || q.marked_destroy || q.closing || q.incarnation != expected_incarnation)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return -22;
        }
        const LinuxIpcAccess scope_access =
            LinuxIpcCheckAccess(q.scope, q.mode, requester_scope, requester_has_debug, kLinuxIpcWantRead);
        if (scope_access != LinuxIpcAccess::Allowed)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            LinuxIpcNoteHidden(scope_access == LinuxIpcAccess::Hidden);
            return LinuxIpcAccessErrno(scope_access);
        }
        if (q.key == 0 && q.owner_pid != p->pid)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return kEACCES;
        }
        sync::SpinLockRelease(g_sysv_lock, lock_flags);
    }
    SysvMsg out;
    while (true)
    {
        const i64 now_sec = CurrentUnixSeconds();
        auto lock_flags = sync::SpinLockAcquire(g_sysv_lock);
        if (!q.in_use || q.marked_destroy || q.closing || q.incarnation != expected_incarnation)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return kEIDRM;
        }
        const i32 hit = SysvFindByMtype(q, filter);
        if (hit >= 0)
        {
            out = q.ring[hit];
            SysvDrainAt(q, static_cast<u32>(hit));
            q.cur_bytes = (q.cur_bytes >= out.len) ? (q.cur_bytes - out.len) : 0;
            q.rtime = now_sec;
            q.lrpid = static_cast<i32>(p->pid);
            WaitSequencePublishLocked(&q.wait_sequence);
            // Wake every sender (Linux ss_wakeup): senders wait for different
            // byte counts, so a single woken sender whose message still does
            // not fit would re-park and strand one that now fits.
            sched::WaitQueueWakeAll(&q.write_wq);
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            break;
        }
        if (nowait)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return -42; // -ENOMSG
        }
        sched::WaitQueue* wq = &q.read_wq;
        const u64 observed_sequence = WaitSequenceSnapshotLocked(&q.wait_sequence);
        sync::SpinLockRelease(g_sysv_lock, lock_flags);
        if (!WaitForSequenceChangeCancellable(wq, &q.wait_sequence, observed_sequence))
        {
            lock_flags = sync::SpinLockAcquire(g_sysv_lock);
            const bool removed = !q.in_use || q.marked_destroy || q.closing || q.incarnation != expected_incarnation;
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return removed ? kEIDRM : kEINTR;
        }
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_msg), &out.mtype, sizeof(out.mtype)))
        return -14;
    const u64 to_copy = (out.len < msgsz) ? out.len : msgsz;
    if (to_copy > 0)
    {
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_msg + sizeof(i64)), out.body, to_copy))
            return -14;
    }
    return static_cast<i64>(to_copy);
}

i64 DoMsgctl(u64 msqid, u64 cmd, u64 user_buf)
{
    SysvIpcDecodedId decoded{};
    if (!SysvIpcDecodeId(msqid, SysvIpcIdFamily::MessageQueue, &decoded))
        return -22;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return -22;
    const u64 base_cmd = cmd & ~kIpc64;
    const u32 idx = decoded.index;
    // debug-access: not-required (ipc object ownership override; queue lifetime only, no foreign process memory)
    const bool has_debug = base_cmd == kIpcRmid ? core::ProcessHasCap(p, core::kCapServiceControl)
                                                : core::ProcessHasCap(p, core::kCapDebug);
    // Cross-scope destroy (IPC_RMID) needs kCapServiceControl, not bare kCapDebug: a debug
    // holder must not be able to destroy another domain's object (DoS).
    const ipc::NamedKObjectScope requester_scope = LinuxIpcRequesterScope(p);
    // Mutating ctl needs the owner scope or kCapDebug (want 0); STAT reads.
    const u32 want = base_cmd == kIpcSet ? kLinuxIpcWantSet : (base_cmd == kIpcRmid ? 0u : kLinuxIpcWantRead);
    auto lock_flags = sync::SpinLockAcquire(g_sysv_lock);
    SysvMq& q = g_sysv_pool[idx];
    if (!q.in_use || q.initializing || q.marked_destroy || q.incarnation != decoded.generation)
    {
        sync::SpinLockRelease(g_sysv_lock, lock_flags);
        return -22;
    }
    const LinuxIpcAccess scope_access = LinuxIpcCheckAccess(q.scope, q.mode, requester_scope, has_debug, want);
    if (scope_access != LinuxIpcAccess::Allowed)
    {
        sync::SpinLockRelease(g_sysv_lock, lock_flags);
        LinuxIpcNoteHidden(scope_access == LinuxIpcAccess::Hidden);
        return LinuxIpcAccessErrno(scope_access);
    }
    // Mutating ops (IPC_RMID / IPC_SET) require ownership — a co-resident
    // ELF must not destroy or alter another process's message queue merely
    // by discovering its msqid. IPC_PRIVATE stats are likewise owner-scoped.
    const bool is_owner = (q.owner_pid == p->pid) || has_debug;
    if ((base_cmd == kIpcRmid || base_cmd == kIpcSet) && !is_owner)
    {
        sync::SpinLockRelease(g_sysv_lock, lock_flags);
        return kEPERM;
    }
    if (base_cmd == kIpcRmid)
    {
        q.marked_destroy = true;
        SysvMsg* ring = q.ring;
        q.closing = true;
        q.in_use = false;
        q.count = 0;
        q.cur_bytes = 0;
        WaitSequencePublishLocked(&q.wait_sequence);
        sched::WaitQueueWakeAll(&q.read_wq);
        sched::WaitQueueWakeAll(&q.write_wq);
        if (q.pins == 0)
        {
            q.ring = nullptr;
            q.closing = false;
        }
        else
        {
            ring = nullptr;
        }
        sync::SpinLockRelease(g_sysv_lock, lock_flags);
        if (ring != nullptr)
            mm::KFree(ring);
        return 0;
    }
    if (base_cmd == kIpcStat)
    {
        if (q.key == 0 && !is_owner)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return kEACCES;
        }
        if (user_buf == 0)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return kEFAULT;
        }
        LinuxMsqid64Ds ds{};
        LinuxFillMsqid64Ds(&ds, q.key, q.uid, q.gid, q.cuid, q.cgid, q.mode, static_cast<u16>(q.incarnation & 0xFFFFu),
                           q.stime, q.rtime, q.ctime, q.cur_bytes, q.count, q.max_qbytes, q.lspid, q.lrpid);
        sync::SpinLockRelease(g_sysv_lock, lock_flags);
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), &ds, sizeof(ds)))
            return kEFAULT;
        return 0;
    }
    if (base_cmd == kIpcSet)
    {
        sync::SpinLockRelease(g_sysv_lock, lock_flags);
        if (user_buf == 0)
            return kEFAULT;
        LinuxMsqid64Ds in_ds{};
        if (!mm::CopyFromUser(&in_ds, reinterpret_cast<const void*>(user_buf), sizeof(in_ds)))
            return kEFAULT;
        const i64 val_rc = LinuxValidateMsqidSet(in_ds.msg_qbytes, kSysvMqHardMaxQbytes, has_debug);
        if (val_rc < 0)
            return val_rc;
        const i64 now_sec = CurrentUnixSeconds();
        lock_flags = sync::SpinLockAcquire(g_sysv_lock);
        if (!q.in_use || q.initializing || q.marked_destroy || q.incarnation != decoded.generation)
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return kEIDRM;
        }
        if (!((q.owner_pid == p->pid) || has_debug))
        {
            sync::SpinLockRelease(g_sysv_lock, lock_flags);
            return kEPERM;
        }
        const bool qbytes_grew = in_ds.msg_qbytes > q.max_qbytes;
        LinuxApplyIpcPermSet(&q.uid, &q.gid, &q.mode, in_ds.msg_perm);
        q.max_qbytes = in_ds.msg_qbytes;
        q.ctime = now_sec;
        if (qbytes_grew)
            WaitSequencePublishLocked(&q.wait_sequence);
        sync::SpinLockRelease(g_sysv_lock, lock_flags);
        if (qbytes_grew)
            sched::WaitQueueWakeAll(&q.write_wq);
        return 0;
    }
    sync::SpinLockRelease(g_sysv_lock, lock_flags);
    return -22;
}

// =========================================================
// POSIX MQ — mq_open / mq_unlink / mq_timedsend / mq_timedreceive
// =========================================================

namespace
{

// abs_timeout in mq_timedsend / mq_timedreceive is a struct timespec
// {tv_sec; tv_nsec} interpreted on CLOCK_REALTIME. v0's clock is
// boot-relative (no RTC integration yet — see syscall_time.cpp), so
// the absolute timestamp is treated as "ns-since-boot". A NULL
// pointer means "block forever" (the same shape mq_send / mq_receive
// expose to userland). A timestamp already in the past means
// non-blocking — return -ETIMEDOUT immediately if the queue can't
// service the request.
//
// Returns:
//   true  → out_deadline_ticks valid (or zero if user_timeout == 0,
//           meaning "no deadline; block forever").
//   false → invalid timespec (negative or out-of-range nsec).
constexpr i64 kETimedOut = -110;

// Convert a user-pointed `struct timespec` (or NULL) into an
// absolute scheduler-tick deadline. Caller treats deadline == 0 as
// "no deadline; block indefinitely".
bool LoadDeadline(u64 user_timeout, u64& out_deadline_ticks, bool& out_no_deadline)
{
    out_deadline_ticks = 0;
    out_no_deadline = (user_timeout == 0);
    if (out_no_deadline)
        return true;

    struct
    {
        i64 tv_sec;
        i64 tv_nsec;
    } ts;
    if (!mm::CopyFromUser(&ts, reinterpret_cast<const void*>(user_timeout), sizeof(ts)))
        return false;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1'000'000'000)
        return false;

    constexpr u64 kMax = static_cast<u64>(-1);
    const u64 sec = static_cast<u64>(ts.tv_sec);
    const u64 nsec = static_cast<u64>(ts.tv_nsec);
    if (sec > (kMax - nsec) / 1'000'000'000ull)
        return false;
    const u64 abs_ns = sec * 1'000'000'000ull + nsec;
    const u64 period_ns = ::duetos::time::TickPeriodNs();
    if (period_ns == 0)
        return false;
    // Round up so a sub-tick deadline doesn't immediately fire.
    out_deadline_ticks = abs_ns > kMax - (period_ns - 1) ? kMax / period_ns : (abs_ns + (period_ns - 1)) / period_ns;
    return true;
}

// Sequence-linearized block honoring an absolute deadline. The scheduler APIs
// own interrupt save/restore. Returns 0 to re-check, -EINTR only for explicit
// cancellation, or -ETIMEDOUT once the caller's deadline is actually reached.
// Saturation uses a one-tick retry without exposing that internal poll as a
// user-visible timeout.
i64 WaitWithDeadline(::duetos::sched::WaitQueue* wq, const u64* sequence, u64 observed_sequence, u64 deadline_ticks,
                     bool no_deadline)
{
    if (no_deadline)
        return WaitForSequenceChangeCancellable(wq, sequence, observed_sequence) ? 0 : kEINTR;

    const u64 now = ::duetos::sched::SchedNowTicks();
    // Even an already-expired deadline goes through the scheduler bridge with
    // zero ticks so cancellation and a concurrent sequence publication retain
    // their documented precedence over TimedOut.
    u64 wait_ticks = now >= deadline_ticks ? 0 : deadline_ticks - now;
    if (observed_sequence == ~u64{0} && wait_ticks > 1)
        wait_ticks = 1;
    const sched::WaitQueueBlockResult result =
        sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(wq, sequence, observed_sequence, wait_ticks);
    if (result == sched::WaitQueueBlockResult::Cancelled)
        return kEINTR;
    if (result == sched::WaitQueueBlockResult::TimedOut &&
        !(observed_sequence == ~u64{0} && ::duetos::sched::SchedNowTicks() < deadline_ticks))
        return kETimedOut;
    return 0;
}

} // namespace

namespace
{

bool PosixMqNameEqual(const char* a, const char* b)
{
    while (*a != '\0' && *b != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

i32 PosixMqFindByName(const char* name, const ipc::NamedKObjectScope& scope)
{
    for (u32 i = 0; i < kPosixMqPoolCap; ++i)
        if (g_posix_pool[i].in_use && !g_posix_pool[i].initializing &&
            LinuxIpcKeyVisible(g_posix_pool[i].scope, scope) && PosixMqNameEqual(g_posix_pool[i].name, name))
            return static_cast<i32>(i);
    return -1;
}

i32 PosixMqAlloc(const char* name, u64 oflag, u32 max_msgs, u32 max_bytes, u64 owner_pid,
                 const ipc::NamedKObjectScope& scope)
{
    constexpr u64 kOCreat = 0x40;
    constexpr u64 kOExcl = 0x80;
    if (max_msgs == 0 || max_msgs > kMqMsgsPerQueue)
        max_msgs = kMqMsgsPerQueue;
    if (max_bytes == 0 || max_bytes > kMqMaxMsgBytes)
        max_bytes = kMqMaxMsgBytes;
    auto flags = sync::SpinLockAcquire(g_posix_lock);
    // Atomic lookup + reservation under one g_posix_lock acquisition closes
    // the O_CREAT|O_EXCL TOCTOU race where two threads could both pass the
    // existence check and allocate duplicate queues with the same name.
    for (u32 i = 0; i < kPosixMqPoolCap; ++i)
    {
        PosixMq& existing = g_posix_pool[i];
        if (!existing.in_use || !LinuxIpcKeyVisible(existing.scope, scope) || !PosixMqNameEqual(existing.name, name))
            continue;
        if ((oflag & (kOCreat | kOExcl)) == (kOCreat | kOExcl))
        {
            sync::SpinLockRelease(g_posix_lock, flags);
            return -17; // -EEXIST
        }
        if (existing.initializing || existing.closing)
        {
            sync::SpinLockRelease(g_posix_lock, flags);
            return -11; // -EAGAIN: concurrent create/teardown in flight
        }
        ++existing.refs;
        sync::SpinLockRelease(g_posix_lock, flags);
        return static_cast<i32>(i);
    }
    if ((oflag & kOCreat) == 0)
    {
        sync::SpinLockRelease(g_posix_lock, flags);
        return -2; // -ENOENT
    }
    // One scope may hold only its share of the pool, so per-scope names cannot
    // be used to starve every other domain of queues.
    u32 live_in_scope = 0;
    for (u32 i = 0; i < kPosixMqPoolCap; ++i)
        if (g_posix_pool[i].in_use && LinuxIpcKeyVisible(g_posix_pool[i].scope, scope))
            ++live_in_scope;
    if (!LinuxIpcScopeHasRoom(live_in_scope))
    {
        sync::SpinLockRelease(g_posix_lock, flags);
        return -28; // -ENOSPC
    }
    for (u32 i = 0; i < kPosixMqPoolCap; ++i)
    {
        if (g_posix_pool[i].in_use || g_posix_pool[i].closing)
            continue;
        PosixMq& q = g_posix_pool[i];
        q.in_use = true;
        q.initializing = true;
        q.closing = false;
        q.refs = 1;
        q.pins = 0;
        q.owner_pid = owner_pid;
        q.scope = scope;
        q.max_msgs = max_msgs;
        q.max_msg_bytes = max_bytes;
        q.count = 0;
        q.blocked_readers = 0;
        q.notify = PosixMqNotifyReg{};
        for (u32 j = 0; j < kPosixMqNameCap; ++j)
            q.name[j] = 0;
        for (u32 j = 0; j < kPosixMqNameCap - 1 && name[j] != '\0'; ++j)
            q.name[j] = name[j];
        q.read_wq.head = nullptr;
        q.read_wq.tail = nullptr;
        q.write_wq.head = nullptr;
        q.write_wq.tail = nullptr;
        q.ring = nullptr;
        WaitSequencePublishLocked(&q.wait_sequence);
        sync::SpinLockRelease(g_posix_lock, flags);
        q.ring = static_cast<PosixMsg*>(mm::KMalloc(sizeof(PosixMsg) * max_msgs));
        if (q.ring == nullptr)
        {
            flags = sync::SpinLockAcquire(g_posix_lock);
            q.in_use = false;
            q.initializing = false;
            q.name[0] = '\0';
            WaitSequencePublishLocked(&q.wait_sequence);
            sync::SpinLockRelease(g_posix_lock, flags);
            return -12; // -ENOMEM
        }
        flags = sync::SpinLockAcquire(g_posix_lock);
        q.initializing = false;
        WaitSequencePublishLocked(&q.wait_sequence);
        sync::SpinLockRelease(g_posix_lock, flags);
        return static_cast<i32>(i);
    }
    sync::SpinLockRelease(g_posix_lock, flags);
    return -28; // -ENOSPC
}

} // namespace

void PosixMqRetain(u32 idx)
{
    if (idx >= kPosixMqPoolCap)
        return;
    sync::SpinLockGuard guard(g_posix_lock);
    if (g_posix_pool[idx].in_use && !g_posix_pool[idx].closing)
        ++g_posix_pool[idx].refs;
}

void PosixMqRelease(u32 idx)
{
    if (idx >= kPosixMqPoolCap)
        return;
    auto flags = sync::SpinLockAcquire(g_posix_lock);
    PosixMq& q = g_posix_pool[idx];
    if (!q.in_use || q.refs == 0)
    {
        sync::SpinLockRelease(g_posix_lock, flags);
        return;
    }
    --q.refs;
    PosixMsg* ring = nullptr;
    bool wake = false;
    // mq_unlink + last-handle-close together free the ring.
    if (q.refs == 0 && q.name[0] == '\0')
    {
        q.closing = true;
        q.in_use = false;
        q.notify = PosixMqNotifyReg{};
        WaitSequencePublishLocked(&q.wait_sequence);
        wake = true;
        if (q.pins == 0)
        {
            ring = q.ring;
            q.ring = nullptr;
            q.closing = false;
            q.count = 0;
            q.blocked_readers = 0;
        }
    }
    sync::SpinLockRelease(g_posix_lock, flags);
    if (wake)
    {
        sched::WaitQueueWakeAll(&q.read_wq);
        sched::WaitQueueWakeAll(&q.write_wq);
    }
    if (ring != nullptr)
        mm::KFree(ring);
}

i64 DoMqOpen(u64 user_name, u64 oflag, u64 mode, u64 user_attr)
{
    // Every Linux process is uid 0 and mq names are per ResourceDomain
    // (linux_ipc_scope.h): only the owner class can ever reach a queue, so the
    // creation mode has nothing to gate. Accepted for ABI shape only.
    (void)mode;
    constexpr u64 kOCreat = 0x40;
    constexpr u64 kOCloexec = 0x80000;
    char name[kPosixMqNameCap];
    const auto copy = mm::CopyUserCString(name, sizeof(name), reinterpret_cast<const void*>(user_name));
    if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;
    if (name[0] != '/')
        return -22;

    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return -1;

    // Stage optional mq_attr before taking g_posix_lock so lookup + create
    // execute atomically without a user-copy gap in the middle.
    u64 attr_max_msgs = kMqMsgsPerQueue;
    u64 attr_max_bytes = kMqMaxMsgBytes;
    if ((oflag & kOCreat) != 0 && user_attr != 0)
    {
        u64 attr[4];
        if (!mm::CopyFromUser(attr, reinterpret_cast<const void*>(user_attr), sizeof(attr)))
            return kEFAULT;
        attr_max_msgs = attr[1];
        attr_max_bytes = attr[2];
    }

    const ipc::NamedKObjectScope scope = LinuxIpcRequesterScope(p);
    const i32 idx =
        PosixMqAlloc(name, oflag, static_cast<u32>(attr_max_msgs), static_cast<u32>(attr_max_bytes), p->pid, scope);
    if (idx < 0)
        return idx;

    auto kfile_result = ipc::KFileCreate(ipc::KFileKind::PosixMq, static_cast<u32>(idx), &PosixMqRelease, nullptr, 0);
    if (!kfile_result.has_value())
    {
        PosixMqRelease(static_cast<u32>(idx));
        return -12; // -ENOMEM
    }

    core::Process::LinuxFd payload{};
    payload.state = 13;
    payload.first_cluster = static_cast<u32>(idx);
    core::LinuxFdPrepared prepared{};
    if (!core::LinuxFdPrepare(&prepared, payload, &kfile_result.value()->base, static_cast<u32>(oflag)))
    {
        ipc::KObjectRelease(&kfile_result.value()->base);
        return kENFILE;
    }
    const i32 fd = core::LinuxFdBindLowest(p, 3, &prepared, (oflag & kOCloexec) != 0);
    if (fd < 0)
    {
        core::LinuxFdPreparedRelease(&prepared);
        return kEMFILE;
    }
    arch::SerialWrite("[linux/posixmq] open fd=");
    arch::SerialWriteHex(fd);
    arch::SerialWrite(" idx=");
    arch::SerialWriteHex(static_cast<u64>(idx));
    arch::SerialWrite(" name=\"");
    arch::SerialWriteUntrusted(name);
    arch::SerialWrite("\"\n");
    return static_cast<i64>(fd);
}

i64 DoMqUnlink(u64 user_name)
{
    char name[kPosixMqNameCap];
    const auto copy = mm::CopyUserCString(name, sizeof(name), reinterpret_cast<const void*>(user_name));
    if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    // Destroying a queue the caller did not create needs kCapServiceControl,
    // the same rule as SysV IPC_RMID: kCapDebug alone never destroys another
    // process's IPC object (DoS).
    const bool may_destroy_foreign = core::ProcessHasCap(p, core::kCapServiceControl);
    const ipc::NamedKObjectScope scope = LinuxIpcRequesterScope(p);
    auto lock_flags = sync::SpinLockAcquire(g_posix_lock);
    const i32 idx = PosixMqFindByName(name, scope);
    if (idx < 0)
    {
        sync::SpinLockRelease(g_posix_lock, lock_flags);
        return -2;
    }
    PosixMq& q = g_posix_pool[idx];
    // Only the creating process (or a kCapServiceControl holder) may unlink a
    // named POSIX message queue, preventing cross-process queue removal DoS.
    const bool is_owner = (q.owner_pid == p->pid) || may_destroy_foreign;
    if (!is_owner)
    {
        sync::SpinLockRelease(g_posix_lock, lock_flags);
        return kEPERM;
    }
    // Mark the slot as anonymous so future mq_open(name) gets ENOENT.
    // Holders of the fd see in_use stay true via refcount.
    q.name[0] = '\0';
    if (q.refs == 0)
    {
        // No live fd holders — free immediately.
        PosixMsg* ring = q.ring;
        q.closing = true;
        q.in_use = false;
        q.notify = PosixMqNotifyReg{};
        if (q.pins != 0)
        {
            sync::SpinLockRelease(g_posix_lock, lock_flags);
            return 0;
        }
        q.ring = nullptr;
        q.count = 0;
        q.blocked_readers = 0;
        WaitSequencePublishLocked(&q.wait_sequence);
        sync::SpinLockRelease(g_posix_lock, lock_flags);
        sched::WaitQueueWakeAll(&q.read_wq);
        sched::WaitQueueWakeAll(&q.write_wq);
        if (ring != nullptr)
            mm::KFree(ring);
        return 0;
    }
    sync::SpinLockRelease(g_posix_lock, lock_flags);
    return 0;
}

void PosixMqPollState(u32 idx, bool* readable, bool* writable, u64* token)
{
    *readable = false;
    *writable = false;
    *token = 0;
    if (idx >= kPosixMqPoolCap)
        return;
    sync::SpinLockGuard guard(g_posix_lock);
    const PosixMq& q = g_posix_pool[idx];
    *token = WaitSequenceSnapshotLocked(&q.wait_sequence);
    if (!q.in_use || q.initializing || q.closing)
        return;
    *readable = q.count != 0;
    *writable = q.count < q.max_msgs;
}

i64 DoMqTimedsend(u64 mqdes, u64 user_msg, u64 msg_len, u64 prio, u64 user_timeout)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || mqdes >= 16)
        return -9; // -EBADF
    // Spectre v1 nospec — mask before passing the numeric index into
    // the retained fd-table lookup.
    mqdes = ::duetos::util::MaskedIndex(mqdes, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(mqdes), 13, &acquired))
        return -9;
    // Keep the exact KFile receipt alive across every wait. It prevents the
    // POSIX queue slot from retiring without carrying a subsystem pin or lock
    // through the scheduler boundary.
    LinuxFdAcquiredGuard acquired_guard{&acquired};
    const u32 idx = acquired.snapshot.first_cluster;
    if (idx >= kPosixMqPoolCap)
        return -22;
    u32 ofd_status_flags = 0;
    if (acquired.snapshot.ofd != 0)
    {
        core::LinuxFdIoGuard io_guard{};
        if (core::LinuxFdIoGuardEnter(&acquired, &io_guard))
        {
            (void)core::LinuxFdIoGuardGetStatusFlags(&io_guard, &ofd_status_flags);
            core::LinuxFdIoGuardExit(&io_guard);
        }
    }
    const bool nonblock = (ofd_status_flags & kLinuxONonblock) != 0;
    PosixMq& q = g_posix_pool[idx];
    {
        auto lock_flags = sync::SpinLockAcquire(g_posix_lock);
        if (!q.in_use || q.initializing || q.closing)
        {
            sync::SpinLockRelease(g_posix_lock, lock_flags);
            return -9;
        }
        const u32 max_msg_bytes = q.max_msg_bytes;
        sync::SpinLockRelease(g_posix_lock, lock_flags);
        if (msg_len > max_msg_bytes)
            return -90; // -EMSGSIZE
    }
    u64 deadline_ticks = 0;
    bool no_deadline = true;
    if (!LoadDeadline(user_timeout, deadline_ticks, no_deadline))
        return -22; // -EINVAL
    PosixMsg stage;
    stage.prio = static_cast<u32>(prio);
    stage.len = static_cast<u32>(msg_len);
    if (msg_len > 0)
    {
        if (!mm::CopyFromUser(stage.body, reinterpret_cast<const void*>(user_msg), msg_len))
            return -14;
    }
    while (true)
    {
        auto lock_flags = sync::SpinLockAcquire(g_posix_lock);
        if (!q.in_use || q.closing)
        {
            sync::SpinLockRelease(g_posix_lock, lock_flags);
            return -9;
        }
        if (q.count != q.max_msgs)
        {
            const bool was_empty = (q.count == 0);
            q.ring[q.count] = stage;
            ++q.count;
            PosixMqNotifyReg fire_notify{};
            if (was_empty && q.notify.registered && q.blocked_readers == 0)
            {
                // POSIX mq_notify(2): one-shot notification on empty ->
                // non-empty transition when no receiver is blocked.
                fire_notify = q.notify;
                q.notify = PosixMqNotifyReg{};
            }
            WaitSequencePublishLocked(&q.wait_sequence);
            sync::SpinLockRelease(g_posix_lock, lock_flags);
            sched::WaitQueueWakeOne(&q.read_wq);
            LinuxPollEventWake();
            if (fire_notify.registered && fire_notify.sigev_notify == 0 && fire_notify.sigev_signo > 0 &&
                fire_notify.sigev_signo <= 64)
            {
                core::ScopedProcessRef target(sched::SchedFindProcessByPidRetained(fire_notify.owner_pid));
                if (target)
                {
                    core::ScopedProcessRuntimeAccess target_runtime(target.Get());
                    if (target_runtime && sched::SchedProcessAlive(target->pid))
                    {
                        core::LinuxFdAcquired owner_fd{};
                        bool gen_matches = false;
                        if (core::LinuxFdAcquire(target.Get(), fire_notify.owner_mqd, 13, &owner_fd))
                        {
                            gen_matches = (owner_fd.snapshot.first_cluster == idx &&
                                           owner_fd.snapshot.generation == fire_notify.owner_fd_generation);
                            core::LinuxFdAcquiredRelease(&owner_fd);
                        }
                        if (gen_matches)
                            (void)LinuxSignalDeliver(target.Get(), static_cast<u32>(fire_notify.sigev_signo));
                    }
                }
            }
            return 0;
        }
        if (nonblock)
        {
            sync::SpinLockRelease(g_posix_lock, lock_flags);
            return kEAGAIN;
        }
        sched::WaitQueue* wq = &q.write_wq;
        const u64 observed_sequence = WaitSequenceSnapshotLocked(&q.wait_sequence);
        sync::SpinLockRelease(g_posix_lock, lock_flags);
        const i64 wait_rv = WaitWithDeadline(wq, &q.wait_sequence, observed_sequence, deadline_ticks, no_deadline);
        if (wait_rv != 0)
            return wait_rv;
    }
}

i64 DoMqTimedreceive(u64 mqdes, u64 user_msg, u64 msg_cap, u64 user_prio, u64 user_timeout)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || mqdes >= 16)
        return -9;
    // Spectre v1 nospec — mask before dereference (see DoMqTimedsend).
    mqdes = ::duetos::util::MaskedIndex(mqdes, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(mqdes), 13, &acquired))
        return -9;
    // Same exact-receipt lifetime contract as the send path.
    LinuxFdAcquiredGuard acquired_guard{&acquired};
    const u32 idx = acquired.snapshot.first_cluster;
    if (idx >= kPosixMqPoolCap)
        return -22;
    u32 ofd_status_flags = 0;
    if (acquired.snapshot.ofd != 0)
    {
        core::LinuxFdIoGuard io_guard{};
        if (core::LinuxFdIoGuardEnter(&acquired, &io_guard))
        {
            (void)core::LinuxFdIoGuardGetStatusFlags(&io_guard, &ofd_status_flags);
            core::LinuxFdIoGuardExit(&io_guard);
        }
    }
    const bool nonblock = (ofd_status_flags & kLinuxONonblock) != 0;
    PosixMq& q = g_posix_pool[idx];
    {
        auto lock_flags = sync::SpinLockAcquire(g_posix_lock);
        if (!q.in_use || q.initializing || q.closing)
        {
            sync::SpinLockRelease(g_posix_lock, lock_flags);
            return -9;
        }
        sync::SpinLockRelease(g_posix_lock, lock_flags);
    }
    u64 deadline_ticks = 0;
    bool no_deadline = true;
    if (!LoadDeadline(user_timeout, deadline_ticks, no_deadline))
        return -22;
    PosixMsg out;
    while (true)
    {
        auto lock_flags = sync::SpinLockAcquire(g_posix_lock);
        if (!q.in_use || q.closing)
        {
            sync::SpinLockRelease(g_posix_lock, lock_flags);
            return -9;
        }
        if (q.count != 0)
        {
            // Find highest-priority message.
            u32 best = 0;
            for (u32 i = 1; i < q.count; ++i)
                if (q.ring[i].prio > q.ring[best].prio)
                    best = i;
            // POSIX mq_timedreceive(2): fail with -EMSGSIZE WITHOUT consuming
            // the message if the caller's buffer is smaller than its payload.
            if (msg_cap < q.ring[best].len)
            {
                sync::SpinLockRelease(g_posix_lock, lock_flags);
                return -90; // -EMSGSIZE
            }
            out = q.ring[best];
            // Remove by shifting tail down.
            for (u32 i = best; i + 1 < q.count; ++i)
                q.ring[i] = q.ring[i + 1];
            --q.count;
            WaitSequencePublishLocked(&q.wait_sequence);
            sync::SpinLockRelease(g_posix_lock, lock_flags);
            sched::WaitQueueWakeOne(&q.write_wq);
            LinuxPollEventWake();
            break;
        }
        if (nonblock)
        {
            sync::SpinLockRelease(g_posix_lock, lock_flags);
            return kEAGAIN;
        }
        ++q.blocked_readers;
        sched::WaitQueue* wq = &q.read_wq;
        const u64 observed_sequence = WaitSequenceSnapshotLocked(&q.wait_sequence);
        sync::SpinLockRelease(g_posix_lock, lock_flags);
        const i64 wait_rv = WaitWithDeadline(wq, &q.wait_sequence, observed_sequence, deadline_ticks, no_deadline);
        {
            auto dec_flags = sync::SpinLockAcquire(g_posix_lock);
            if (q.blocked_readers > 0)
                --q.blocked_readers;
            sync::SpinLockRelease(g_posix_lock, dec_flags);
        }
        if (wait_rv != 0)
            return wait_rv;
    }
    if (msg_cap < out.len)
        return -90; // -EMSGSIZE
    if (out.len > 0)
    {
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_msg), out.body, out.len))
            return -14;
    }
    if (user_prio != 0)
    {
        const u32 prio = out.prio;
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_prio), &prio, sizeof(prio)))
            return -14;
    }
    return static_cast<i64>(out.len);
}

void PosixMqClearNotifyForFd(u64 owner_pid, u32 mqd, u32 pool_idx)
{
    if (owner_pid == 0 || pool_idx >= kPosixMqPoolCap)
        return;
    sync::SpinLockGuard guard(g_posix_lock);
    PosixMq& q = g_posix_pool[pool_idx];
    if (q.notify.registered && q.notify.owner_pid == owner_pid && q.notify.owner_mqd == mqd)
        q.notify = PosixMqNotifyReg{};
}

void PosixMqClearNotifyForProcess(u64 owner_pid)
{
    if (owner_pid == 0)
        return;
    sync::SpinLockGuard guard(g_posix_lock);
    for (u32 i = 0; i < kPosixMqPoolCap; ++i)
    {
        PosixMq& q = g_posix_pool[i];
        if (q.notify.registered && q.notify.owner_pid == owner_pid)
            q.notify = PosixMqNotifyReg{};
    }
}

// mq_notify(mqdes, sevp) — register or deregister per-(pid, mqd) asynchronous
// notification when the queue transitions empty -> non-empty with no blocked
// receiver. NULL sevp deregisters if the calling process holds the active
// registration; non-NULL registers (or fails with -EBUSY if another
// registration is already active). Closing the registered mqd or exiting the
// owning process clears the record via PosixMqClearNotifyForFd /
// PosixMqClearNotifyForProcess so no stale registration remains.
i64 DoMqNotify(u64 mqdes, u64 user_notification)
{
    constexpr i64 kEBUSY = -16;
    constexpr i32 kSigevSignal = 0;
    constexpr i32 kSigevNone = 1;
    constexpr i32 kSigevThread = 2;

    core::Process* p = core::CurrentProcess();
    if (p == nullptr || mqdes >= 16)
        return kEBADF;
    // Spectre v1 nospec — mask before dereference (see DoMqTimedsend).
    mqdes = ::duetos::util::MaskedIndex(mqdes, 16);
    // mqd_t is an fd-table index. Retain and validate state 13 so a
    // concurrent close/reuse cannot redirect the check or free the queue.
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(mqdes), 13, &acquired))
        return kEBADF;
    LinuxFdAcquiredGuard acquired_guard{&acquired};
    const u32 idx = acquired.snapshot.first_cluster;
    if (idx >= kPosixMqPoolCap)
        return kEINVAL;

    if (user_notification == 0)
    {
        auto lock_flags = sync::SpinLockAcquire(g_posix_lock);
        PosixMq& q = g_posix_pool[idx];
        if (!q.in_use || q.initializing || q.closing)
        {
            sync::SpinLockRelease(g_posix_lock, lock_flags);
            return kEBADF;
        }
        if (q.notify.registered && q.notify.owner_pid == p->pid && q.notify.owner_mqd == static_cast<u32>(mqdes) &&
            q.notify.owner_fd_generation == acquired.snapshot.generation)
            q.notify = PosixMqNotifyReg{};
        sync::SpinLockRelease(g_posix_lock, lock_flags);
        return 0;
    }

    // Linux x86_64 struct sigevent prefix: { sigval (8B), sigev_signo (4B), sigev_notify (4B) }.
    struct LinuxSigeventHeader
    {
        u64 sigev_value;
        i32 sigev_signo;
        i32 sigev_notify;
    };
    LinuxSigeventHeader sev{};
    if (!mm::CopyFromUser(&sev, reinterpret_cast<const void*>(user_notification), sizeof(sev)))
        return kEFAULT;
    if (sev.sigev_notify != kSigevSignal && sev.sigev_notify != kSigevNone && sev.sigev_notify != kSigevThread)
        return kEINVAL;
    if (sev.sigev_notify == kSigevSignal && (sev.sigev_signo <= 0 || sev.sigev_signo > 64))
        return kEINVAL;

    auto lock_flags = sync::SpinLockAcquire(g_posix_lock);
    PosixMq& q = g_posix_pool[idx];
    if (!q.in_use || q.initializing || q.closing)
    {
        sync::SpinLockRelease(g_posix_lock, lock_flags);
        return kEBADF;
    }
    if (q.notify.registered)
    {
        sync::SpinLockRelease(g_posix_lock, lock_flags);
        return kEBUSY;
    }
    q.notify.registered = true;
    q.notify.sigev_notify = static_cast<u32>(sev.sigev_notify);
    q.notify.sigev_signo = sev.sigev_signo;
    q.notify.owner_mqd = static_cast<u32>(mqdes);
    q.notify.owner_fd_generation = acquired.snapshot.generation;
    q.notify.owner_pid = p->pid;
    sync::SpinLockRelease(g_posix_lock, lock_flags);
    return 0;
}

i64 DoMqGetsetattr(u64 mqdes, u64 user_new, u64 user_old)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || mqdes >= 16)
        return -9;
    LinuxMqAttr new_attr{};
    if (user_new != 0)
    {
        if (!mm::CopyFromUser(&new_attr, reinterpret_cast<const void*>(user_new), sizeof(new_attr)))
            return kEFAULT;
        if (!LinuxMqValidateSetAttrFlags(new_attr.mq_flags))
            return kEINVAL;
    }
    // Spectre v1 nospec — mask before dereference (see DoMqTimedsend).
    mqdes = ::duetos::util::MaskedIndex(mqdes, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(mqdes), 13, &acquired))
        return -9;
    const u32 idx = acquired.snapshot.first_cluster;
    if (idx >= kPosixMqPoolCap)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return -22;
    }
    PosixMqPin pin(idx);
    if (!pin)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return -9;
    }

    u32 old_ofd_flags = 0;
    if (acquired.snapshot.ofd != 0)
    {
        core::LinuxFdIoGuard io_guard{};
        if (!core::LinuxFdIoGuardEnter(&acquired, &io_guard))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return -9;
        }
        const bool got = core::LinuxFdIoGuardGetStatusFlags(&io_guard, &old_ofd_flags);
        core::LinuxFdIoGuardExit(&io_guard);
        if (!got)
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return -9;
        }
    }

    u32 max_msgs = 0;
    u32 max_msg_bytes = 0;
    u32 cur_msgs = 0;
    {
        auto lock_flags = sync::SpinLockAcquire(g_posix_lock);
        PosixMq& q = *pin.queue;
        if (!q.in_use || q.closing)
        {
            sync::SpinLockRelease(g_posix_lock, lock_flags);
            core::LinuxFdAcquiredRelease(&acquired);
            return -9;
        }
        max_msgs = q.max_msgs;
        max_msg_bytes = q.max_msg_bytes;
        cur_msgs = q.count;
        sync::SpinLockRelease(g_posix_lock, lock_flags);
    }

    if (user_old != 0)
    {
        LinuxMqAttr old_attr{};
        LinuxFillMqAttr(&old_attr, old_ofd_flags, max_msgs, max_msg_bytes, cur_msgs);
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_old), &old_attr, sizeof(old_attr)))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEFAULT;
        }
    }

    if (user_new != 0 && acquired.snapshot.ofd != 0)
    {
        core::LinuxFdIoGuard io_guard{};
        if (!core::LinuxFdIoGuardEnter(&acquired, &io_guard))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return -9;
        }
        u32 cur_flags = 0;
        bool updated = core::LinuxFdIoGuardGetStatusFlags(&io_guard, &cur_flags);
        if (updated)
        {
            const u32 next_flags = LinuxMqApplyNonblockFlag(cur_flags, new_attr.mq_flags);
            updated = core::LinuxFdIoGuardSetStatusFlags(&io_guard, next_flags);
        }
        core::LinuxFdIoGuardExit(&io_guard);
        if (!updated)
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return -9;
        }
    }

    core::LinuxFdAcquiredRelease(&acquired);
    return 0;
}

// =========================================================
// Boot self-test: per-ResourceDomain SysV msg / POSIX mq namespaces
// =========================================================

void LinuxIpcScopeSelfTestMq()
{
    const ipc::NamedKObjectScope d1 = ipc::MakeDomainNamedScope(0xFFFFFFF0u, 0x51u);
    const ipc::NamedKObjectScope d2 = ipc::MakeDomainNamedScope(0xFFFFFFF1u, 0x52u);
    const ipc::NamedKObjectScope d3 = ipc::MakeDomainNamedScope(0xFFFFFFF2u, 0x53u);
    constexpr i32 kKey = 0x5EC7E58;
    constexpr u64 kOCreat = 0x40;
    u32 fail = 0;

    // --- SysV msg: key scope ---
    const i64 id = SysvMqAlloc(kKey, 0, d1);
    SysvIpcDecodedId decoded{};
    if (id <= 0 || !SysvIpcDecodeId(static_cast<u64>(id), SysvIpcIdFamily::MessageQueue, &decoded))
    {
        arch::SerialWrite("[linux-ipc-scope-selftest] msg SKIP (pool full)\n");
    }
    else
    {
        if (SysvMqFindByKey(kKey, d2) != -1)
            fail |= 0x01; // another scope must not resolve the key
        if (SysvMqFindByKey(kKey, d1) != id)
            fail |= 0x02;
        // Same key in another scope is a distinct queue, not a duplicate.
        const i64 other = SysvMqAlloc(kKey, 0, d2);
        if (other == kSysvMqAllocBusy)
            fail |= 0x04;
        SysvIpcDecodedId other_decoded{};
        auto retire = [](u32 idx)
        {
            auto flags = sync::SpinLockAcquire(g_sysv_lock);
            SysvMq& q = g_sysv_pool[idx];
            q.marked_destroy = true;
            SysvMsg* ring = q.ring;
            q.closing = true;
            q.in_use = false;
            q.count = 0;
            q.cur_bytes = 0;
            if (q.pins == 0)
            {
                q.ring = nullptr;
                q.closing = false;
            }
            else
            {
                ring = nullptr;
            }
            sync::SpinLockRelease(g_sysv_lock, flags);
            if (ring != nullptr)
                mm::KFree(ring);
        };
        if (other > 0 && SysvIpcDecodeId(static_cast<u64>(other), SysvIpcIdFamily::MessageQueue, &other_decoded))
            retire(other_decoded.index);
        retire(decoded.index);
    }

    // --- POSIX mq: names are per scope ---
    constexpr const char* kName = "/lsec-ipc-scope-selftest";
    const i32 a = PosixMqAlloc(kName, kOCreat, 0, 0, 0, d1);
    if (a < 0)
    {
        arch::SerialWrite("[linux-ipc-scope-selftest] posixmq SKIP (pool full)\n");
    }
    else
    {
        const i32 b = PosixMqAlloc(kName, kOCreat, 0, 0, 0, d2); // distinct queue, same name
        if (b < 0 || b == a)
            fail |= 0x10;
        const i32 same = PosixMqAlloc(kName, 0, 0, 0, 0, d1); // opens d1's queue (refs++)
        if (same != a)
            fail |= 0x20;
        if (PosixMqAlloc(kName, 0, 0, 0, 0, d3) != -2)
            fail |= 0x40; // a third scope sees no such name
        // Unlink by emptying the name, then drop every reference we hold.
        auto retire = [](i32 idx, u32 refs)
        {
            if (idx < 0)
                return;
            auto flags = sync::SpinLockAcquire(g_posix_lock);
            g_posix_pool[idx].name[0] = '\0';
            sync::SpinLockRelease(g_posix_lock, flags);
            for (u32 i = 0; i < refs; ++i)
                PosixMqRelease(static_cast<u32>(idx));
        };
        retire(a, same == a ? 2u : 1u);
        if (b >= 0 && b != a)
            retire(b, 1u);
    }

    if (fail != 0)
    {
        arch::SerialWrite("[linux-ipc-scope-selftest] FAIL mq mask=");
        arch::SerialWriteHex(fail);
        arch::SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2221u);
        return;
    }
    arch::SerialWrite("[linux-ipc-scope-selftest] mq PASS (sysv-key-scope+posix-name-scope)\n");
}


} // namespace duetos::subsystems::linux::internal
