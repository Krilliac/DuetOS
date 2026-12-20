/*
 * DuetOS — PMU sample profiler, v0 (plan D3).
 *
 * See `perf_profile.h` for the contract. The sampling source is
 * the NMI watchdog's PMU counter-0 overflow handler
 * (`arch/x86_64/nmi_watchdog.cpp`), which calls
 * `PerfRecord(rip, cpu_id, pid, callers, caller_count)` on every
 * overflow it owns.
 */

#include "diag/perf_profile.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "mm/kheap.h"
#include "time/tick.h"

extern "C" duetos::u8 _text_start[];
extern "C" duetos::u8 _text_end[];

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
// g_total only ever grows (tickets are never reused); PerfReset moves this
// base up to it instead of rewinding (w3s-e4 reset race). The samples visible
// after a reset are tickets [g_perf_base, g_total).
constinit u64 g_perf_base = 0;

// Word-wise relaxed stores / loads so a reader racing a writer on the same
// slot is never a plain data race; the per-slot ticket check around the copy
// decides whether the copy is kept.
void PublishSlotFields(PerfSample* slot, u64 rip, u64 tick, u32 cpu_id, u32 pid, const u64* callers, u32 n)
{
    __atomic_store_n(&slot->tick, tick, __ATOMIC_RELAXED);
    __atomic_store_n(&slot->cpu_id, cpu_id, __ATOMIC_RELAXED);
    __atomic_store_n(&slot->pid, pid, __ATOMIC_RELAXED);
    __atomic_store_n(&slot->caller_count, n, __ATOMIC_RELAXED);
    __atomic_store_n(&slot->reserved, 0u, __ATOMIC_RELAXED);
    for (u32 i = 0; i < kPerfMaxCallers; ++i)
    {
        __atomic_store_n(&slot->callers[i], (i < n) ? callers[i] : 0ULL, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&slot->rip, rip, __ATOMIC_RELAXED);
}

void CopySlotFields(PerfSample* out, const PerfSample* slot)
{
    out->rip = __atomic_load_n(&slot->rip, __ATOMIC_RELAXED);
    out->tick = __atomic_load_n(&slot->tick, __ATOMIC_RELAXED);
    out->cpu_id = __atomic_load_n(&slot->cpu_id, __ATOMIC_RELAXED);
    out->pid = __atomic_load_n(&slot->pid, __ATOMIC_RELAXED);
    out->caller_count = __atomic_load_n(&slot->caller_count, __ATOMIC_RELAXED);
    out->reserved = 0;
    for (u32 i = 0; i < kPerfMaxCallers; ++i)
    {
        out->callers[i] = __atomic_load_n(&slot->callers[i], __ATOMIC_RELAXED);
    }
}

} // namespace

void PerfRecord(u64 rip, u32 cpu_id, u32 pid, const u64* callers, u32 caller_count)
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
    const u32 n = (callers == nullptr) ? 0u : ((caller_count < kPerfMaxCallers) ? caller_count : kPerfMaxCallers);
    PublishSlotFields(&g_ring[idx], rip, ::duetos::time::TickCount(), cpu_id, pid, callers, n);
    __atomic_store_n(&g_seq[idx], 2 * ticket + 2, __ATOMIC_RELEASE);
}

u64 PerfTotalSamples()
{
    // Base first: it is a past value of the monotonic g_total, so the
    // difference never wraps.
    const u64 base = __atomic_load_n(&g_perf_base, __ATOMIC_SEQ_CST);
    const u64 total = __atomic_load_n(&g_total, __ATOMIC_SEQ_CST);
    return (total > base) ? (total - base) : 0;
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
    // The cursor is a raw ticket. Tickets before the last PerfReset are not
    // returned, and one past g_total (never handed out) restarts at the base.
    const u64 base = __atomic_load_n(&g_perf_base, __ATOMIC_SEQ_CST);
    const u64 total = __atomic_load_n(&g_total, __ATOMIC_SEQ_CST);
    u64 from = *cursor;
    if (from > total || from < base)
    {
        from = base;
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
        // mid-copy is skipped instead of mixing two samples' fields.
        const u64 idx = ticket % kPerfRingCapacity;
        const u64 want = 2 * ticket + 2;
        if (__atomic_load_n(&g_seq[idx], __ATOMIC_ACQUIRE) != want)
        {
            continue;
        }
        CopySlotFields(&out[copied], &g_ring[idx]);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&g_seq[idx], __ATOMIC_RELAXED) != want || out[copied].rip == 0)
        {
            continue;
        }
        ++copied;
    }
    return copied;
}

void PerfReset()
{
    // Safe against a live PMU NMI writer. Rewinding g_total and zeroing the
    // seq words raced a writer that had claimed ticket T before the reset: its
    // late publish (2T+2) left the slot dead until g_total passed T again, the
    // reader of post-reset ticket T took the stale sample, and the reused
    // ticket let a before/after seq check match across the reset. Tickets now
    // keep growing; the reset only hides everything claimed before it.
    __atomic_store_n(&g_perf_base, __atomic_load_n(&g_total, __ATOMIC_SEQ_CST), __ATOMIC_SEQ_CST);
}

namespace
{

// Known chain for the live-walk leg: PerfProfileSelfTest -> SelfTestWalkMid
// -> SelfTestWalkLeaf. The leaf walks from its own frame up to the self-test's
// frame record only ([leaf rbp, outer_fp + 16)), which is this task's live
// stack, so every read is mapped. Each helper also reports its own return
// address (__builtin_return_address(0), which needs no frame walk): with frame
// pointers kept, the walk's first two callers are exactly those. A Mid without
// a frame record makes the leaf's saved rbp the self-test's, so callers[1]
// would be the self-test's own return address instead.
[[gnu::noinline]] u32 SelfTestWalkLeaf(u64 outer_fp, u64* out, u32 cap, u64* leaf_ret)
{
    *leaf_ret = reinterpret_cast<u64>(__builtin_return_address(0));
    const u64 rbp = reinterpret_cast<u64>(__builtin_frame_address(0));
    const u32 n = PerfWalkFramePointers(rbp, rbp, outer_fp + 16u, reinterpret_cast<u64>(_text_start),
                                        reinterpret_cast<u64>(_text_end), out, cap);
    asm volatile("" ::: "memory");
    return n;
}

[[gnu::noinline]] u32 SelfTestWalkMid(u64 outer_fp, u64* out, u32 cap, u64* leaf_ret, u64* mid_ret)
{
    *mid_ret = reinterpret_cast<u64>(__builtin_return_address(0));
    const u32 n = SelfTestWalkLeaf(outer_fp, out, cap, leaf_ret);
    asm volatile("" ::: "memory"); // keep the call a call (no tail call): Mid's frame must stay live
    return n;
}

void SelfTestFail(const char* why, u64 value)
{
    arch::SerialWrite("[perf-selftest] FAIL (");
    arch::SerialWrite(why);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, value);
}

} // namespace

void PerfProfileSelfTest()
{
    arch::SerialWrite("[perf] self-test: append + snapshot + ordering\n");

    // rip == 0 is rejected without taking a ticket. A live PMU sample can
    // advance the total inside one measurement window (the watchdog is armed
    // before this runs), so only a total that moves on every one of four
    // back-to-back windows is a failure.
    bool zero_rejected = false;
    for (u32 attempt = 0; attempt < 4 && !zero_rejected; ++attempt)
    {
        const u64 before = PerfTotalSamples();
        PerfRecord(0, 0, 0, nullptr, 0);
        zero_rejected = PerfTotalSamples() == before;
    }
    if (!zero_rejected)
    {
        core::Panic("diag/perf", "self-test: rip=0 advanced total");
    }

    const u64 baseline = PerfTotalSamples();

    PerfRecord(0xDEAD'BEEF'1111ULL, 0, 0, nullptr, 0);
    PerfRecord(0xDEAD'BEEF'2222ULL, 0, 0, nullptr, 0);
    PerfRecord(0xDEAD'BEEF'3333ULL, 0, 0, nullptr, 0);
    if (PerfTotalSamples() < baseline + 3)
    {
        core::Panic("diag/perf", "self-test: total didn't advance by 3");
    }

    // The full ring is 80 KiB (1024 x 80 B), more than half the kernel
    // stack. Heap-allocate the snapshot buffer.
    auto* buf = static_cast<PerfSample*>(::duetos::mm::KMalloc(sizeof(PerfSample) * kPerfRingCapacity));
    if (buf == nullptr)
    {
        core::Panic("diag/perf", "self-test: KMalloc for snapshot buffer failed");
    }
    const u32 got = PerfSnapshot(buf, kPerfRingCapacity);
    // A live PMU sample may land between the three records; find them in
    // order among the snapshot instead of assuming they are the newest.
    u32 matched = 0;
    u64 last_tick = 0;
    const u64 want[3] = {0xDEAD'BEEF'1111ULL, 0xDEAD'BEEF'2222ULL, 0xDEAD'BEEF'3333ULL};
    for (u32 i = 0; i < got && matched < 3; ++i)
    {
        if (buf[i].rip == want[matched])
        {
            if (matched > 0 && buf[i].tick < last_tick)
            {
                ::duetos::mm::KFree(buf);
                core::Panic("diag/perf", "self-test: ticks not monotonic");
            }
            last_tick = buf[i].tick;
            ++matched;
        }
    }
    if (matched != 3)
    {
        ::duetos::mm::KFree(buf);
        core::Panic("diag/perf", "self-test: the 3 synthetic RIPs did not come back in order");
    }

    // Attribution: a sentinel sample's cpu / pid / callers round-trip. Search
    // the newest samples for it; never PerfReset (a live writer may hold a
    // slot) and never assume it is the newest.
    constexpr u64 kSentinelRip = 0xFFFF'FFFF'8000'A77BULL;
    const u64 sentinel_callers[2] = {0xFFFF'FFFF'8000'1111ULL, 0xFFFF'FFFF'8000'2222ULL};
    PerfRecord(kSentinelRip, 3u, 77u, sentinel_callers, 2u);
    const u32 recent = PerfSnapshot(buf, 8u);
    bool attributed = false;
    for (u32 i = 0; i < recent; ++i)
    {
        const PerfSample& s = buf[i];
        if (s.rip == kSentinelRip)
        {
            attributed = s.cpu_id == 3u && s.pid == 77u && s.caller_count == 2u &&
                         s.callers[0] == sentinel_callers[0] && s.callers[1] == sentinel_callers[1] &&
                         s.callers[2] == 0 && s.reserved == 0;
        }
    }
    ::duetos::mm::KFree(buf);
    if (!attributed)
    {
        core::Panic("diag/perf", "self-test: attribution fields did not round-trip");
    }

    // Live walk: needs frame pointers in the kernel build
    // (cmake/toolchains/x86_64-kernel.cmake -fno-omit-frame-pointer).
    u64 live[kPerfMaxCallers] = {};
    u64 leaf_ret = 0;
    u64 mid_ret = 0;
    const u64 outer_fp = reinterpret_cast<u64>(__builtin_frame_address(0));
    const u32 depth = SelfTestWalkMid(outer_fp, live, kPerfMaxCallers, &leaf_ret, &mid_ret);
    asm volatile("" ::: "memory");
    if (depth < 2u || live[0] != leaf_ret || live[1] != mid_ret)
    {
        SelfTestFail("frame-pointer walk of a known chain", depth);
        return;
    }
    arch::SerialWrite("[perf] self-test OK (append + snapshot + ordering + attribution + frame walk).\n");
}

} // namespace duetos::diag
