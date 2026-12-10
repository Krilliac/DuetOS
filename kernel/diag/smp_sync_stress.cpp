/*
 * DuetOS — SMP synchronization & IPC concurrency stress self-test
 * (B2-followup Step 4).
 *
 * See `smp_sync_stress.h` for the public contract.
 */

#include "diag/smp_sync_stress.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "debug/probes.h"
#include "ipc/message_abi.h"
#include "ipc/message_ring.h"
#include "ipc/versioned_payload.h"
#include "sched/sched.h"
#include "sync/rwlock.h"
#include "sync/seqlock.h"
#include "sync/spinlock.h"

namespace duetos::diag
{

namespace
{

constexpr u32 kWaitMaxTicks = 1000u;

constinit SmpSyncStressStats g_last_stats{};

bool WaitForAtomicTarget(const u32* counter, u32 target, u32 max_ticks = kWaitMaxTicks)
{
    for (u32 tick = 0; tick < max_ticks; ++tick)
    {
        if (__atomic_load_n(counter, __ATOMIC_ACQUIRE) >= target)
        {
            return true;
        }
        sched::SchedSleepTicks(1);
    }
    return __atomic_load_n(counter, __ATOMIC_ACQUIRE) >= target;
}

// =========================================================================
// Phase 1: sync::RwLock concurrent multi-reader / multi-writer stress
// =========================================================================

constexpr u32 kRwReaders = 2u;
constexpr u32 kRwWriters = 2u;
constexpr u32 kRwOpsPerWorker = 32u;

struct RwStressFixture
{
    sync::RwLock lock;
    u64 field_a;
    u64 field_b;
    u32 reads_done;
    u32 writes_done;
    u32 mismatches;
    u32 workers_finished;
};

RwStressFixture g_rw_fix{};

void RwStressReaderTask(void* arg)
{
    auto* f = static_cast<RwStressFixture*>(arg);
    for (u32 i = 0; i < kRwOpsPerWorker; ++i)
    {
        {
            sync::RwLockSharedGuard g(f->lock);
            const u64 a = __atomic_load_n(&f->field_a, __ATOMIC_RELAXED);
            const u64 b = __atomic_load_n(&f->field_b, __ATOMIC_RELAXED);
            if (a != b)
            {
                __atomic_add_fetch(&f->mismatches, 1u, __ATOMIC_RELAXED);
            }
            __atomic_add_fetch(&f->reads_done, 1u, __ATOMIC_RELAXED);
        }
        if ((i & 3u) == 0u)
        {
            sched::SchedYield();
        }
    }
    __atomic_add_fetch(&f->workers_finished, 1u, __ATOMIC_RELEASE);
}

void RwStressWriterTask(void* arg)
{
    auto* f = static_cast<RwStressFixture*>(arg);
    for (u32 i = 0; i < kRwOpsPerWorker; ++i)
    {
        {
            sync::RwLockExclusiveGuard g(f->lock);
            const u64 next = f->field_a + 1ULL;
            f->field_a = next;
            asm volatile("" ::: "memory");
            f->field_b = next;
            __atomic_add_fetch(&f->writes_done, 1u, __ATOMIC_RELAXED);
        }
        if ((i & 3u) == 0u)
        {
            sched::SchedYield();
        }
    }
    __atomic_add_fetch(&f->workers_finished, 1u, __ATOMIC_RELEASE);
}

bool RunRwLockStress(SmpSyncStressStats* stats)
{
    g_rw_fix.lock.inner = sched::Mutex{};
    g_rw_fix.lock.readers_cv = sched::Condvar{};
    g_rw_fix.lock.writers_cv = sched::Condvar{};
    g_rw_fix.lock.active_readers = 0u;
    g_rw_fix.lock.waiting_writers = 0u;
    g_rw_fix.lock.writer_active = false;
    g_rw_fix.lock.class_id = sync::kLockClassUnclassified;
    g_rw_fix.field_a = 0ULL;
    g_rw_fix.field_b = 0ULL;
    g_rw_fix.reads_done = 0u;
    g_rw_fix.writes_done = 0u;
    g_rw_fix.mismatches = 0u;
    g_rw_fix.workers_finished = 0u;

    u32 spawned = 0u;
    if (sched::SchedCreate(RwStressReaderTask, &g_rw_fix, "smp-rw-r0").created)
        ++spawned;
    if (sched::SchedCreate(RwStressReaderTask, &g_rw_fix, "smp-rw-r1").created)
        ++spawned;
    if (sched::SchedCreate(RwStressWriterTask, &g_rw_fix, "smp-rw-w0").created)
        ++spawned;
    if (sched::SchedCreate(RwStressWriterTask, &g_rw_fix, "smp-rw-w1").created)
        ++spawned;

    const u32 expected_workers = kRwReaders + kRwWriters;
    if (spawned != expected_workers)
    {
        (void)WaitForAtomicTarget(&g_rw_fix.workers_finished, spawned);
        return false;
    }

    const bool finished = WaitForAtomicTarget(&g_rw_fix.workers_finished, expected_workers);
    stats->rwlock_reads = __atomic_load_n(&g_rw_fix.reads_done, __ATOMIC_ACQUIRE);
    stats->rwlock_writes = __atomic_load_n(&g_rw_fix.writes_done, __ATOMIC_ACQUIRE);

    const u32 expected_reads = kRwReaders * kRwOpsPerWorker;
    const u32 expected_writes = kRwWriters * kRwOpsPerWorker;
    const bool counts_ok = (stats->rwlock_reads == expected_reads) && (stats->rwlock_writes == expected_writes);
    const bool invariant_ok = (__atomic_load_n(&g_rw_fix.mismatches, __ATOMIC_ACQUIRE) == 0u) &&
                              (g_rw_fix.field_a == expected_writes) && (g_rw_fix.field_b == expected_writes);
    const bool lock_clean =
        (g_rw_fix.lock.active_readers == 0u) && !g_rw_fix.lock.writer_active && (g_rw_fix.lock.waiting_writers == 0u);
    return finished && counts_ok && invariant_ok && lock_clean;
}

// =========================================================================
// Phase 2: sync::SeqLock concurrent writer + optimistic reader stress
// =========================================================================

constexpr u32 kSeqReaders = 2u;
constexpr u32 kSeqWrites = 48u;
constexpr u32 kSeqReadsPerReader = 48u;
constexpr u64 kSeqXorSalt = 0xA5A5A5A55A5A5A5AULL;

struct SeqStressFixture
{
    sync::SeqLock lock;
    volatile u64 v0;
    volatile u64 v1;
    volatile u64 v2;
    u32 writes_done;
    u32 reads_done;
    u32 retries;
    u32 torn_reads;
    u32 workers_finished;
};

SeqStressFixture g_seq_fix{};

void SeqStressWriterTask(void* arg)
{
    auto* f = static_cast<SeqStressFixture*>(arg);
    for (u32 i = 1u; i <= kSeqWrites; ++i)
    {
        {
            sync::SeqLockWriteGuard g(f->lock);
            const u64 base = static_cast<u64>(i);
            f->v0 = base;
            f->v1 = base * 3ULL + 1ULL;
            f->v2 = base ^ kSeqXorSalt;
            __atomic_add_fetch(&f->writes_done, 1u, __ATOMIC_RELAXED);
        }
        if ((i & 3u) == 0u)
        {
            sched::SchedYield();
        }
    }
    __atomic_add_fetch(&f->workers_finished, 1u, __ATOMIC_RELEASE);
}

void SeqStressReaderTask(void* arg)
{
    auto* f = static_cast<SeqStressFixture*>(arg);
    for (u32 i = 0; i < kSeqReadsPerReader; ++i)
    {
        u64 a = 0;
        u64 b = 0;
        u64 c = 0;
        u32 attempts = 0u;
        bool ok = false;
        while (attempts < 1024u)
        {
            ++attempts;
            const u32 seq = sync::SeqLockBeginRead(f->lock);
            a = f->v0;
            b = f->v1;
            c = f->v2;
            if (sync::SeqLockEndRead(f->lock, seq))
            {
                ok = true;
                break;
            }
            __atomic_add_fetch(&f->retries, 1u, __ATOMIC_RELAXED);
            if ((attempts & 15u) == 0u)
            {
                sched::SchedYield();
            }
        }
        if (!ok || b != (a * 3ULL + 1ULL) || c != (a ^ kSeqXorSalt))
        {
            __atomic_add_fetch(&f->torn_reads, 1u, __ATOMIC_RELAXED);
        }
        __atomic_add_fetch(&f->reads_done, 1u, __ATOMIC_RELAXED);
        if ((i & 3u) == 0u)
        {
            sched::SchedYield();
        }
    }
    __atomic_add_fetch(&f->workers_finished, 1u, __ATOMIC_RELEASE);
}

bool RunSeqLockStress(SmpSyncStressStats* stats)
{
    g_seq_fix.lock.sequence = 0u;
    g_seq_fix.lock.writer.next_ticket = 0u;
    g_seq_fix.lock.writer.now_serving = 0u;
    g_seq_fix.lock.writer.owner_cpu = 0xFFFFFFFFu;
    g_seq_fix.lock.writer.class_id = sync::kLockClassUnclassified;
    g_seq_fix.v0 = 0ULL;
    g_seq_fix.v1 = 1ULL;
    g_seq_fix.v2 = kSeqXorSalt;
    g_seq_fix.writes_done = 0u;
    g_seq_fix.reads_done = 0u;
    g_seq_fix.retries = 0u;
    g_seq_fix.torn_reads = 0u;
    g_seq_fix.workers_finished = 0u;

    u32 spawned = 0u;
    if (sched::SchedCreate(SeqStressWriterTask, &g_seq_fix, "smp-seq-w0").created)
        ++spawned;
    if (sched::SchedCreate(SeqStressReaderTask, &g_seq_fix, "smp-seq-r0").created)
        ++spawned;
    if (sched::SchedCreate(SeqStressReaderTask, &g_seq_fix, "smp-seq-r1").created)
        ++spawned;

    const u32 expected_workers = 1u + kSeqReaders;
    if (spawned != expected_workers)
    {
        (void)WaitForAtomicTarget(&g_seq_fix.workers_finished, spawned);
        return false;
    }

    const bool finished = WaitForAtomicTarget(&g_seq_fix.workers_finished, expected_workers);
    stats->seqlock_writes = __atomic_load_n(&g_seq_fix.writes_done, __ATOMIC_ACQUIRE);
    stats->seqlock_reads = __atomic_load_n(&g_seq_fix.reads_done, __ATOMIC_ACQUIRE);
    stats->seqlock_retries = __atomic_load_n(&g_seq_fix.retries, __ATOMIC_ACQUIRE);

    const bool counts_ok =
        (stats->seqlock_writes == kSeqWrites) && (stats->seqlock_reads == kSeqReaders * kSeqReadsPerReader);
    const bool invariant_ok =
        (__atomic_load_n(&g_seq_fix.torn_reads, __ATOMIC_ACQUIRE) == 0u) && ((g_seq_fix.lock.sequence & 1u) == 0u);
    return finished && counts_ok && invariant_ok;
}

// =========================================================================
// Phase 3: sync::SpinLockTryGuard contention + self-deadlock avoidance
// =========================================================================

constexpr u32 kSpinWorkers = 2u;
constexpr u32 kSpinAcquiresPerWorker = 32u;

struct SpinTryStressFixture
{
    sync::SpinLock lock;
    u32 protected_counter;
    u32 try_acquired;
    u32 try_declined;
    u32 unexpected_errors;
    u32 workers_finished;
};

SpinTryStressFixture g_spin_fix{};

void SpinTryWorkerTask(void* arg)
{
    auto* f = static_cast<SpinTryStressFixture*>(arg);
    u32 acquired = 0u;
    u32 guard_iters = 0u;
    while (acquired < kSpinAcquiresPerWorker && guard_iters < 4096u)
    {
        ++guard_iters;
        if ((guard_iters & 1u) == 0u)
        {
            sync::SpinLockTryGuard g(f->lock);
            if (g.held())
            {
                ++f->protected_counter;
                __atomic_add_fetch(&f->try_acquired, 1u, __ATOMIC_RELAXED);
                ++acquired;
            }
            else
            {
                __atomic_add_fetch(&f->try_declined, 1u, __ATOMIC_RELAXED);
                if (g.reason() != core::ErrorCode::Busy && g.reason() != core::ErrorCode::Timeout)
                {
                    __atomic_add_fetch(&f->unexpected_errors, 1u, __ATOMIC_RELAXED);
                }
            }
        }
        else
        {
            sync::SpinLockTryGuard g(f->lock, 16u);
            if (g.held())
            {
                ++f->protected_counter;
                __atomic_add_fetch(&f->try_acquired, 1u, __ATOMIC_RELAXED);
                ++acquired;
            }
            else
            {
                __atomic_add_fetch(&f->try_declined, 1u, __ATOMIC_RELAXED);
                if (g.reason() != core::ErrorCode::Busy && g.reason() != core::ErrorCode::Timeout)
                {
                    __atomic_add_fetch(&f->unexpected_errors, 1u, __ATOMIC_RELAXED);
                }
            }
        }
        if ((guard_iters & 3u) == 0u)
        {
            sched::SchedYield();
        }
    }
    __atomic_add_fetch(&f->workers_finished, 1u, __ATOMIC_RELEASE);
}

bool RunSpinLockTryGuardStress(SmpSyncStressStats* stats)
{
    g_spin_fix.lock.next_ticket = 0u;
    g_spin_fix.lock.now_serving = 0u;
    g_spin_fix.lock.owner_cpu = 0xFFFFFFFFu;
    g_spin_fix.lock.class_id = sync::kLockClassUnclassified;
    g_spin_fix.protected_counter = 0u;
    g_spin_fix.try_acquired = 0u;
    g_spin_fix.try_declined = 0u;
    g_spin_fix.unexpected_errors = 0u;
    g_spin_fix.workers_finished = 0u;

    // First prove non-blocking self-deadlock avoidance on the calling CPU.
    bool self_deadlock_ok = false;
    {
        const sync::IrqFlags held = sync::SpinLockAcquire(g_spin_fix.lock);
        {
            sync::SpinLockTryGuard nested(g_spin_fix.lock);
            self_deadlock_ok = (!nested.held() && nested.reason() == core::ErrorCode::Deadlock);
        }
        sync::SpinLockRelease(g_spin_fix.lock, held);
    }
    if (!self_deadlock_ok)
    {
        return false;
    }

    u32 spawned = 0u;
    if (sched::SchedCreate(SpinTryWorkerTask, &g_spin_fix, "smp-try-0").created)
        ++spawned;
    if (sched::SchedCreate(SpinTryWorkerTask, &g_spin_fix, "smp-try-1").created)
        ++spawned;
    if (spawned != kSpinWorkers)
    {
        (void)WaitForAtomicTarget(&g_spin_fix.workers_finished, spawned);
        return false;
    }

    // Main thread also participates in try-lock contention.
    u32 main_acquired = 0u;
    for (u32 iter = 0; iter < 4096u && main_acquired < kSpinAcquiresPerWorker; ++iter)
    {
        {
            sync::SpinLockTryGuard g(g_spin_fix.lock);
            if (g.held())
            {
                ++g_spin_fix.protected_counter;
                __atomic_add_fetch(&g_spin_fix.try_acquired, 1u, __ATOMIC_RELAXED);
                ++main_acquired;
            }
            else
            {
                __atomic_add_fetch(&g_spin_fix.try_declined, 1u, __ATOMIC_RELAXED);
            }
        }
        if ((iter & 3u) == 0u)
        {
            sched::SchedYield();
        }
    }

    const bool finished = WaitForAtomicTarget(&g_spin_fix.workers_finished, kSpinWorkers);
    stats->spinlock_try_acquired = __atomic_load_n(&g_spin_fix.try_acquired, __ATOMIC_ACQUIRE);
    stats->spinlock_try_declined = __atomic_load_n(&g_spin_fix.try_declined, __ATOMIC_ACQUIRE);

    const u32 expected_total = (kSpinWorkers + 1u) * kSpinAcquiresPerWorker;
    const bool counts_ok =
        (stats->spinlock_try_acquired == expected_total) && (g_spin_fix.protected_counter == expected_total);
    const bool errors_ok = (__atomic_load_n(&g_spin_fix.unexpected_errors, __ATOMIC_ACQUIRE) == 0u);
    const bool unlocked = (g_spin_fix.lock.next_ticket == g_spin_fix.lock.now_serving);
    return finished && counts_ok && errors_ok && unlocked;
}

// =========================================================================
// Phase 4: ipc::MessageRing + ipc::VersionedPayload concurrent stress
// =========================================================================

constexpr u32 kIpcProducers = 2u;
constexpr u32 kIpcMessagesPerProducer = 24u;
constexpr u32 kIpcTotalMessages = kIpcProducers * kIpcMessagesPerProducer;
constexpr u32 kIpcStorageBytes = 4096u;
constexpr u32 kIpcPayloadBytes = 24u;
constexpr u32 kIpcFrameBytes = ipc::kMessageAbiHeaderV1Bytes + kIpcPayloadBytes;

constexpr ipc::PayloadVersionRule kIpcStressRules[2] = {
    ipc::PayloadVersionRule{.version = 1u, .known_flags = 0x0003u, .minimum_size = 16u, .maximum_size = 64u},
    ipc::PayloadVersionRule{.version = 2u, .known_flags = 0x0007u, .minimum_size = 24u, .maximum_size = 64u},
};

struct IpcStressFixture
{
    ipc::MessageRing ring;
    alignas(16) u8 storage[kIpcStorageBytes];
    u32 enqueued;
    u32 consumed;
    u32 validated;
    u32 errors;
    u32 producers_finished;
    u32 consumer_finished;
};

IpcStressFixture g_ipc_fix{};

struct IpcProducerArg
{
    IpcStressFixture* fix;
    u32 producer_id;
};

IpcProducerArg g_ipc_prod_args[kIpcProducers]{};

void WriteLe64Local(u8* dst, u64 value)
{
    for (u32 i = 0; i < 8u; ++i)
    {
        dst[i] = static_cast<u8>((value >> (i * 8u)) & 0xFFu);
    }
}

u64 ReadLe64Local(const u8* src)
{
    u64 out = 0ULL;
    for (u32 i = 0; i < 8u; ++i)
    {
        out |= static_cast<u64>(src[i]) << (i * 8u);
    }
    return out;
}

void IpcProducerTask(void* arg)
{
    auto* pa = static_cast<IpcProducerArg*>(arg);
    IpcStressFixture* f = pa->fix;
    const u32 pid = pa->producer_id;

    u8 frame[kIpcFrameBytes]{};
    for (u32 i = 0; i < kIpcMessagesPerProducer; ++i)
    {
        const u64 req_id = (static_cast<u64>(pid + 1u) << 16u) | static_cast<u64>(i + 1u);
        const u16 ver = ((i & 1u) == 0u) ? 1u : 2u;
        const u16 pflags = (ver == 1u) ? 0x0001u : 0x0005u;

        const ipc::MessageHeaderV1 hdr{
            .kind = ipc::MessageKind::Request,
            .flags = 0u,
            .service_id = 0x534Du,
            .method_id = pid + 1u,
            .request_id = req_id,
        };
        if (ipc::MessageEncodeHeaderV1(frame, kIpcFrameBytes, hdr) != ipc::MessageValidationError::Ok)
        {
            __atomic_add_fetch(&f->errors, 1u, __ATOMIC_RELAXED);
            break;
        }
        u8* payload = frame + ipc::kMessageAbiHeaderV1Bytes;
        if (ipc::PayloadEncodeHeader(payload, kIpcPayloadBytes, ver, pflags, kIpcStressRules, 2u) !=
            ipc::PayloadValidationError::Ok)
        {
            __atomic_add_fetch(&f->errors, 1u, __ATOMIC_RELAXED);
            break;
        }
        WriteLe64Local(payload + ipc::kVersionedPayloadHeaderBytes, req_id);
        WriteLe64Local(payload + ipc::kVersionedPayloadHeaderBytes + 8u, req_id ^ 0x5A5A5A5A5A5A5A5AULL);

        bool sent = false;
        for (u32 attempt = 0; attempt < 2048u; ++attempt)
        {
            const ipc::MessageRingEnqueueResult r =
                ipc::MessageRingEnqueue(&f->ring, frame, kIpcFrameBytes, kIpcStressRules, 2u);
            if (r.status == ipc::MessageRingStatus::Ok)
            {
                sent = true;
                __atomic_add_fetch(&f->enqueued, 1u, __ATOMIC_RELAXED);
                break;
            }
            if (r.status != ipc::MessageRingStatus::Full && r.status != ipc::MessageRingStatus::Busy)
            {
                __atomic_add_fetch(&f->errors, 1u, __ATOMIC_RELAXED);
                break;
            }
            sched::SchedYield();
        }
        if (!sent)
        {
            __atomic_add_fetch(&f->errors, 1u, __ATOMIC_RELAXED);
            break;
        }
    }
    __atomic_add_fetch(&f->producers_finished, 1u, __ATOMIC_RELEASE);
}

void IpcConsumerTask(void* arg)
{
    auto* f = static_cast<IpcStressFixture*>(arg);
    u8 rx[kIpcFrameBytes]{};
    u32 idle_spins = 0u;

    while (__atomic_load_n(&f->consumed, __ATOMIC_RELAXED) < kIpcTotalMessages && idle_spins < 4096u)
    {
        ipc::MessageRingPeekView view{};
        ipc::MessageRingStatus ps = ipc::MessageRingPeek(&f->ring, &view);
        if (ps == ipc::MessageRingStatus::Empty || ps == ipc::MessageRingStatus::Busy)
        {
            ++idle_spins;
            if (__atomic_load_n(&f->producers_finished, __ATOMIC_ACQUIRE) >= kIpcProducers &&
                ps == ipc::MessageRingStatus::Empty)
            {
                // Re-check once after producers finished to avoid missing final publish;
                // if Ok, fall through with the acquired receive lease rather than leaking it.
                ps = ipc::MessageRingPeek(&f->ring, &view);
                if (ps == ipc::MessageRingStatus::Empty)
                {
                    break;
                }
            }
            if (ps != ipc::MessageRingStatus::Ok)
            {
                sched::SchedYield();
                continue;
            }
        }
        if (ps != ipc::MessageRingStatus::Ok)
        {
            __atomic_add_fetch(&f->errors, 1u, __ATOMIC_RELAXED);
            break;
        }
        idle_spins = 0u;

        u32 copied = 0u;
        const ipc::MessageRingStatus cs =
            ipc::MessageRingCopyOut(&f->ring, view.sequence, view.receive_lease_id, rx, kIpcFrameBytes, &copied);
        if (cs != ipc::MessageRingStatus::Ok || copied != kIpcFrameBytes)
        {
            __atomic_add_fetch(&f->errors, 1u, __ATOMIC_RELAXED);
            (void)ipc::MessageRingCancelReceive(&f->ring, view.sequence, view.receive_lease_id);
            break;
        }

        ipc::MessageView mview{};
        ipc::VersionedPayloadView pview{};
        const bool msg_ok = (ipc::MessageValidate(rx, copied, &mview) == ipc::MessageValidationError::Ok);
        const bool pay_ok =
            msg_ok && (ipc::PayloadValidate(rx + mview.payload_offset, mview.payload_size, kIpcStressRules, 2u,
                                            &pview) == ipc::PayloadValidationError::Ok);
        if (pay_ok)
        {
            const u8* payload = rx + mview.payload_offset;
            const u64 word0 = ReadLe64Local(payload + ipc::kVersionedPayloadHeaderBytes);
            const u64 word1 = ReadLe64Local(payload + ipc::kVersionedPayloadHeaderBytes + 8u);
            if (word0 == mview.request_id && word1 == (word0 ^ 0x5A5A5A5A5A5A5A5AULL) &&
                pview.total_size == kIpcPayloadBytes)
            {
                __atomic_add_fetch(&f->validated, 1u, __ATOMIC_RELAXED);
            }
            else
            {
                __atomic_add_fetch(&f->errors, 1u, __ATOMIC_RELAXED);
            }
        }
        else
        {
            __atomic_add_fetch(&f->errors, 1u, __ATOMIC_RELAXED);
        }

        if (ipc::MessageRingCommit(&f->ring, view.sequence, view.receive_lease_id) != ipc::MessageRingStatus::Ok)
        {
            __atomic_add_fetch(&f->errors, 1u, __ATOMIC_RELAXED);
            break;
        }
        __atomic_add_fetch(&f->consumed, 1u, __ATOMIC_RELAXED);
    }

    __atomic_add_fetch(&f->consumer_finished, 1u, __ATOMIC_RELEASE);
}

bool RunIpcRingStress(SmpSyncStressStats* stats)
{
    auto* ring_bytes = reinterpret_cast<u8*>(&g_ipc_fix.ring);
    for (usize i = 0; i < sizeof(g_ipc_fix.ring); ++i)
    {
        ring_bytes[i] = 0u;
    }
    for (u32 i = 0; i < kIpcStorageBytes; ++i)
    {
        g_ipc_fix.storage[i] = 0u;
    }
    g_ipc_fix.enqueued = 0u;
    g_ipc_fix.consumed = 0u;
    g_ipc_fix.validated = 0u;
    g_ipc_fix.errors = 0u;
    g_ipc_fix.producers_finished = 0u;
    g_ipc_fix.consumer_finished = 0u;
    if (ipc::MessageRingInitialize(&g_ipc_fix.ring, g_ipc_fix.storage, kIpcStorageBytes, 1ULL) !=
        ipc::MessageRingStatus::Ok)
    {
        return false;
    }

    g_ipc_prod_args[0] = IpcProducerArg{.fix = &g_ipc_fix, .producer_id = 0u};
    g_ipc_prod_args[1] = IpcProducerArg{.fix = &g_ipc_fix, .producer_id = 1u};

    u32 prod_spawned = 0u;
    if (sched::SchedCreate(IpcProducerTask, &g_ipc_prod_args[0], "smp-ipc-p0").created)
        ++prod_spawned;
    if (sched::SchedCreate(IpcProducerTask, &g_ipc_prod_args[1], "smp-ipc-p1").created)
        ++prod_spawned;
    const bool cons_spawned = sched::SchedCreate(IpcConsumerTask, &g_ipc_fix, "smp-ipc-c0").created;

    if (prod_spawned != kIpcProducers || !cons_spawned)
    {
        (void)WaitForAtomicTarget(&g_ipc_fix.producers_finished, prod_spawned);
        if (cons_spawned)
        {
            (void)WaitForAtomicTarget(&g_ipc_fix.consumer_finished, 1u);
        }
        return false;
    }

    const bool prod_ok = WaitForAtomicTarget(&g_ipc_fix.producers_finished, kIpcProducers);
    const bool cons_ok = WaitForAtomicTarget(&g_ipc_fix.consumer_finished, 1u);

    stats->ipc_enqueued = __atomic_load_n(&g_ipc_fix.enqueued, __ATOMIC_ACQUIRE);
    stats->ipc_consumed = __atomic_load_n(&g_ipc_fix.consumed, __ATOMIC_ACQUIRE);
    stats->ipc_payload_validated = __atomic_load_n(&g_ipc_fix.validated, __ATOMIC_ACQUIRE);

    ipc::MessageRingSnapshot snap{};
    const bool snap_ok = (ipc::MessageRingInspect(&g_ipc_fix.ring, &snap) == ipc::MessageRingStatus::Ok) &&
                         (snap.queued_frames == 0u) && (snap.used_bytes == 0u);
    const bool counts_ok = (stats->ipc_enqueued == kIpcTotalMessages) && (stats->ipc_consumed == kIpcTotalMessages) &&
                           (stats->ipc_payload_validated == kIpcTotalMessages);
    const bool err_ok = (__atomic_load_n(&g_ipc_fix.errors, __ATOMIC_ACQUIRE) == 0u);
    return prod_ok && cons_ok && snap_ok && counts_ok && err_ok;
}

} // namespace

void SmpSyncStressSelfTest()
{
    SmpSyncStressStats stats{};
    stats.online_cpus = arch::SmpCpuIdLimit();

    const bool rw_ok = RunRwLockStress(&stats);
    const bool seq_ok = RunSeqLockStress(&stats);
    const bool spin_ok = RunSpinLockTryGuardStress(&stats);
    const bool ipc_ok = RunIpcRingStress(&stats);

    stats.passed = rw_ok && seq_ok && spin_ok && ipc_ok;
    g_last_stats = stats;

    if (stats.passed)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[smp-sync-stress] PASS (cpus=");
        arch::SerialWriteHex(stats.online_cpus);
        arch::SerialWrite(" rw=");
        arch::SerialWriteHex(stats.rwlock_reads);
        arch::SerialWrite("/");
        arch::SerialWriteHex(stats.rwlock_writes);
        arch::SerialWrite(" seq=");
        arch::SerialWriteHex(stats.seqlock_reads);
        arch::SerialWrite("/");
        arch::SerialWriteHex(stats.seqlock_writes);
        arch::SerialWrite(" try=");
        arch::SerialWriteHex(stats.spinlock_try_acquired);
        arch::SerialWrite(" ipc=");
        arch::SerialWriteHex(stats.ipc_payload_validated);
        arch::SerialWrite(")\n");
    }
    else
    {
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[smp-sync-stress] FAIL");
            arch::SerialWrite(rw_ok ? "" : " [rwlock]");
            arch::SerialWrite(seq_ok ? "" : " [seqlock]");
            arch::SerialWrite(spin_ok ? "" : " [spinlock-tryguard]");
            arch::SerialWrite(ipc_ok ? "" : " [ipc-ring-payload]");
            arch::SerialWrite("\n");
        }
        const u64 mask = (rw_ok ? 0u : 0x1u) | (seq_ok ? 0u : 0x2u) | (spin_ok ? 0u : 0x4u) | (ipc_ok ? 0u : 0x8u);
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, mask);
    }
}

SmpSyncStressStats SmpSyncStressLastStats()
{
    return g_last_stats;
}

} // namespace duetos::diag
