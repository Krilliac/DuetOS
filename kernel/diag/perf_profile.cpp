/*
 * DuetOS — PMU sample profiler, v0 (plan D3).
 *
 * See `perf_profile.h` for the contract. The sampling source is
 * the NMI watchdog's PMU counter-0 overflow handler
 * (`arch/x86_64/nmi_watchdog.cpp`), which calls
 * `PerfRecord(interrupted_rip)` on every overflow it owns.
 */

#include "diag/perf_profile.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "mm/kheap.h"
#include "time/tick.h"

namespace duetos::diag
{

namespace
{

constinit PerfSample g_ring[kPerfRingCapacity] = {};
constinit u64 g_total = 0;
// Per-slot sequence lock: g_seq[i] is 2*ticket+1 while sample `ticket`
// (the g_total value its writer claimed) is being written into g_ring[i]
// and 2*ticket+2 once published. Readers copy a slot only if it names the
// expected ticket, published, before and after the copy.
constinit u64 g_seq[kPerfRingCapacity] = {};

} // namespace

void PerfRecord(u64 rip)
{
    if (rip == 0)
    {
        // Zero RIP is only ever observed in genuinely broken state;
        // dropping it from the profile is the right call.
        return;
    }
    const u64 ticket = __atomic_fetch_add(&g_total, 1, __ATOMIC_SEQ_CST);
    const u64 idx = ticket % kPerfRingCapacity;
    // Claim the slot from an older published ticket only. Odd means another
    // CPU's NMI is mid-write into this slot a whole lap away; a newer ticket
    // means this writer was overtaken. Drop the sample either way (it still
    // counts in g_total): the PMU NMI never waits.
    u64 cur = __atomic_load_n(&g_seq[idx], __ATOMIC_RELAXED);
    for (;;)
    {
        if ((cur & 1u) != 0 || cur >= 2 * ticket + 2)
        {
            return;
        }
        if (__atomic_compare_exchange_n(&g_seq[idx], &cur, 2 * ticket + 1, /*weak=*/false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_RELAXED))
        {
            break;
        }
    }
    // Odd seq visible before the payload (pairs with the reader's acquire
    // fence ahead of its second seq load).
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&g_ring[idx].tick, ::duetos::time::TickCount(), __ATOMIC_RELAXED);
    __atomic_store_n(&g_ring[idx].rip, rip, __ATOMIC_RELAXED);
    __atomic_store_n(&g_seq[idx], 2 * ticket + 2, __ATOMIC_RELEASE);
}

u64 PerfTotalSamples()
{
    return __atomic_load_n(&g_total, __ATOMIC_SEQ_CST);
}

u32 PerfLiveCount()
{
    const u64 total = PerfTotalSamples();
    return (total < kPerfRingCapacity) ? static_cast<u32>(total) : kPerfRingCapacity;
}

u32 PerfSnapshot(PerfSample* out, u32 out_capacity)
{
    // A fresh cursor means "everything still in the ring": PerfSnapshotSince
    // keeps the newest min(out_capacity, ring) samples, oldest first, read
    // under the same per-slot sequence lock.
    u64 cursor = 0;
    return PerfSnapshotSince(&cursor, out, out_capacity);
}

u32 PerfSnapshotSince(u64* cursor, PerfSample* out, u32 out_capacity)
{
    if (cursor == nullptr || out == nullptr || out_capacity == 0)
    {
        return 0;
    }
    const u64 total = PerfTotalSamples();
    u64 from = *cursor;
    if (from > total)
    {
        from = 0; // PerfReset rewound the ring under this cursor
    }
    *cursor = total;
    const u64 keep = (out_capacity < kPerfRingCapacity) ? out_capacity : kPerfRingCapacity;
    if (total - from > keep)
    {
        from = total - keep; // older ones are gone or do not fit: keep the newest
    }
    u32 copied = 0;
    for (u64 ticket = from; ticket < total; ++ticket)
    {
        // Sequence-lock read: copy sample `ticket` only if its slot holds
        // that ticket, published, before and after the copy. A slot still
        // being written, already overwritten by a newer lap, or rewritten
        // mid-copy is skipped instead of pairing one sample's rip with
        // another's tick.
        const u64 idx = ticket % kPerfRingCapacity;
        const u64 want = 2 * ticket + 2;
        if (__atomic_load_n(&g_seq[idx], __ATOMIC_ACQUIRE) != want)
        {
            continue;
        }
        const u64 rip = __atomic_load_n(&g_ring[idx].rip, __ATOMIC_RELAXED);
        const u64 tick = __atomic_load_n(&g_ring[idx].tick, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&g_seq[idx], __ATOMIC_RELAXED) != want || rip == 0)
        {
            continue;
        }
        out[copied].rip = rip;
        out[copied].tick = tick;
        ++copied;
    }
    return copied;
}

void PerfReset()
{
    __atomic_store_n(&g_total, 0, __ATOMIC_RELEASE);
    for (u32 i = 0; i < kPerfRingCapacity; ++i)
    {
        __atomic_store_n(&g_seq[i], 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_ring[i].rip, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&g_ring[i].tick, 0, __ATOMIC_RELAXED);
    }
}

void PerfProfileSelfTest()
{
    arch::SerialWrite("[perf] self-test: append + snapshot + ordering\n");

    const u64 baseline = PerfTotalSamples();
    PerfRecord(0); // sentinel rejected
    if (PerfTotalSamples() != baseline)
    {
        core::Panic("diag/perf", "self-test: rip=0 advanced total");
    }

    PerfRecord(0xDEAD'BEEF'1111ULL);
    PerfRecord(0xDEAD'BEEF'2222ULL);
    PerfRecord(0xDEAD'BEEF'3333ULL);
    if (PerfTotalSamples() != baseline + 3)
    {
        core::Panic("diag/perf", "self-test: total didn't advance by 3");
    }

    // The full ring is 64 KiB (4096 × 16 B), which equals the
    // kernel-stack budget — a stack-allocated buffer overflows the
    // guard page. Heap-allocate instead.
    auto* buf = static_cast<PerfSample*>(::duetos::mm::KMalloc(sizeof(PerfSample) * kPerfRingCapacity));
    if (buf == nullptr)
    {
        core::Panic("diag/perf", "self-test: KMalloc for snapshot buffer failed");
    }
    const u32 got = PerfSnapshot(buf, kPerfRingCapacity);
    if (got < 3)
    {
        ::duetos::mm::KFree(buf);
        core::Panic("diag/perf", "self-test: snapshot returned fewer than 3 records");
    }
    if (buf[got - 3].rip != 0xDEAD'BEEF'1111ULL || buf[got - 2].rip != 0xDEAD'BEEF'2222ULL ||
        buf[got - 1].rip != 0xDEAD'BEEF'3333ULL)
    {
        ::duetos::mm::KFree(buf);
        core::Panic("diag/perf", "self-test: trailing 3 RIPs don't match in order");
    }
    if (buf[got - 2].tick < buf[got - 3].tick || buf[got - 1].tick < buf[got - 2].tick)
    {
        ::duetos::mm::KFree(buf);
        core::Panic("diag/perf", "self-test: ticks not monotonic");
    }
    ::duetos::mm::KFree(buf);

    arch::SerialWrite("[perf] self-test OK (append + snapshot + ordering verified).\n");
}

} // namespace duetos::diag
