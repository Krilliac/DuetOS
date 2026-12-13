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

} // namespace

void PerfRecord(u64 rip)
{
    if (rip == 0)
    {
        // Treat 0 as the torn-slot gate (matches event_trace's
        // approach). Zero RIP is only ever observed in genuinely
        // broken state; dropping it from the profile is the
        // right call.
        return;
    }
    const u64 idx = __atomic_fetch_add(&g_total, 1, __ATOMIC_SEQ_CST);
    PerfSample& slot = g_ring[idx % kPerfRingCapacity];
    slot.tick = ::duetos::time::TickCount();
    asm volatile("" ::: "memory");
    slot.rip = rip; // last so a torn-slot reader observes rip=0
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
    if (out == nullptr || out_capacity == 0)
    {
        return 0;
    }
    const u64 total = PerfTotalSamples();
    const u32 live = PerfLiveCount();
    const u32 to_copy = (live < out_capacity) ? live : out_capacity;
    if (to_copy == 0)
    {
        return 0;
    }
    const u64 oldest_idx = (total < kPerfRingCapacity) ? 0 : (total % kPerfRingCapacity);
    for (u32 i = 0; i < to_copy; ++i)
    {
        const u32 src = static_cast<u32>((oldest_idx + i) % kPerfRingCapacity);
        const u64 rip = __atomic_load_n(&g_ring[src].rip, __ATOMIC_SEQ_CST);
        if (rip == 0)
        {
            return i; // torn slot — bail with what we have
        }
        out[i] = g_ring[src];
    }
    return to_copy;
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
    for (u64 seq = from; seq < total; ++seq)
    {
        const PerfSample& slot = g_ring[seq % kPerfRingCapacity];
        const u64 rip = __atomic_load_n(&slot.rip, __ATOMIC_SEQ_CST);
        if (rip == 0)
        {
            continue; // claimed but not yet written on the first lap
        }
        out[copied].rip = rip;
        out[copied].tick = __atomic_load_n(&slot.tick, __ATOMIC_RELAXED);
        ++copied;
    }
    return copied;
}

void PerfReset()
{
    for (u32 i = 0; i < kPerfRingCapacity; ++i)
    {
        g_ring[i] = PerfSample{};
    }
    g_total = 0;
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
