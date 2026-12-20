/*
 * DuetOS — dynamic event tracer, v1 (plan D2 + B2-followup Step 3b/4).
 *
 * See `event_trace.h` for the public contract. This TU owns the per-CPU ring
 * storage (`kEventMaxCpus` cache-line-aligned single-writer rings), the
 * CPU-routed lockless append path, the tick-sorted K-way merge snapshot
 * walker, and the boot self-test.
 */

#include "diag/event_trace.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "cpu/percpu.h"
#include "mm/kheap.h"
#include "time/tick.h"

namespace duetos::diag
{

namespace
{

static_assert(kEventMaxCpus == static_cast<u32>(::duetos::acpi::kMaxCpus), "kEventMaxCpus must match acpi::kMaxCpus");

constinit EventTraceRingSet g_rings{};

inline u32 CurrentEventTraceCpu()
{
    if (!::duetos::cpu::BspInstalled())
    {
        return 0u;
    }
    const ::duetos::cpu::PerCpu* pcpu = ::duetos::cpu::CurrentCpu();
    if (pcpu == nullptr)
    {
        return 0u;
    }
    return EventTraceClampCpuSlot(pcpu->cpu_id, kEventMaxCpus);
}

} // namespace

void EventTrace(u32 kind, u64 arg0, u64 arg1)
{
    if (kind == kEventNone)
    {
        // Sentinel rejected: kind 0 marks an empty / cleared slot, which the
        // snapshot refuses to return. Publication itself is gated by the
        // per-slot sequence word, not by kind.
        return;
    }
    g_rings.Append(CurrentEventTraceCpu(), ::duetos::time::TickCount(), kind, arg0, arg1);
}

void EventTraceReset()
{
    g_rings.Reset();
}

u64 EventTraceTotalRecords()
{
    return g_rings.TotalRecords();
}

u32 EventTraceLiveCount()
{
    return g_rings.LiveCount();
}

u64 EventTraceCpuTotalRecords(u32 cpu_id)
{
    return g_rings.CpuTotalRecords(cpu_id);
}

u32 EventTraceCpuLiveCount(u32 cpu_id)
{
    return g_rings.CpuLiveCount(cpu_id);
}

u32 EventTraceSnapshot(EventRecord* out, u32 out_capacity)
{
    return g_rings.Snapshot(out, out_capacity);
}

const char* EventKindName(u32 kind)
{
    switch (kind)
    {
    case kEventNone:
        return "(none)";
    case kEventSyscallEnter:
        return "syscall-enter";
    case kEventSyscallExit:
        return "syscall-exit";
    case kEventSchedSwitch:
        return "sched-switch";
    case kEventIrq:
        return "irq";
    case kEventPageFault:
        return "page-fault";
    case kEventMutexAcquire:
        return "mutex-acquire";
    case kEventMutexRelease:
        return "mutex-release";
    case kEventCustom:
        return "custom";
    default:
        return "?";
    }
}

void EventTraceSelfTest()
{
    arch::SerialWrite("[event-trace] self-test: per-CPU append + tick-merge snapshot + ordering\n");

    // Disable local IRQs across baseline -> append -> snapshot so timer ticks
    // on this CPU do not interleave between our 3 explicit appends and the
    // trailing-3 check.
    arch::Cli();

    const u32 self_cpu = CurrentEventTraceCpu();
    const u64 baseline_total = EventTraceTotalRecords();
    const u64 baseline_cpu_total = EventTraceCpuTotalRecords(self_cpu);
    const u32 baseline_cpu_live = EventTraceCpuLiveCount(self_cpu);

    // Reject the sentinel. Neither global nor per-CPU totals may advance.
    EventTrace(kEventNone, 0xdead, 0xbeef);
    if (EventTraceTotalRecords() != baseline_total || EventTraceCpuTotalRecords(self_cpu) != baseline_cpu_total)
    {
        arch::Sti();
        core::Panic("diag/event-trace", "self-test: kEventNone advanced total");
    }

    // Append three records on this CPU and verify per-CPU + aggregate counts.
    EventTrace(kEventCustom, 0x1111, 0x2222);
    EventTrace(kEventCustom, 0x3333, 0x4444);
    EventTrace(kEventCustom, 0x5555, 0x6666);
    if (EventTraceCpuTotalRecords(self_cpu) != baseline_cpu_total + 3)
    {
        arch::Sti();
        core::Panic("diag/event-trace", "self-test: per-CPU total did not advance by 3");
    }
    if (EventTraceTotalRecords() < baseline_total + 3)
    {
        arch::Sti();
        core::Panic("diag/event-trace", "self-test: aggregate total did not advance by at least 3");
    }
    const u32 new_cpu_live = EventTraceCpuLiveCount(self_cpu);
    const u32 expected_cpu_live =
        (baseline_cpu_live + 3u < kEventPerCpuRingCapacity) ? (baseline_cpu_live + 3u) : kEventPerCpuRingCapacity;
    if (new_cpu_live != expected_cpu_live)
    {
        arch::Sti();
        core::Panic("diag/event-trace", "self-test: per-CPU live count not consistent with append count");
    }
    if (EventTraceLiveCount() > kEventRingCapacity)
    {
        arch::Sti();
        core::Panic("diag/event-trace", "self-test: aggregate live count exceeded kEventRingCapacity");
    }

    // Snapshot into a heap buffer (avoiding a 128 KiB stack allocation) while
    // still under Cli so no local timer IRQ slips between our 3 appends and
    // the snapshot.
    EventRecord buf[3] = {};
    auto* all_buf = static_cast<EventRecord*>(::duetos::mm::KMalloc(sizeof(EventRecord) * kEventRingCapacity));
    if (all_buf == nullptr)
    {
        arch::Sti();
        core::Panic("diag/event-trace", "self-test: KMalloc for snapshot buffer failed");
    }
    const u32 got = EventTraceSnapshot(all_buf, kEventRingCapacity);
    if (got < 3)
    {
        ::duetos::mm::KFree(all_buf);
        arch::Sti();
        core::Panic("diag/event-trace", "self-test: snapshot returned fewer than 3 records");
    }
    for (u32 i = 0; i < 3; ++i)
    {
        buf[i] = all_buf[got - 3 + i];
    }
    ::duetos::mm::KFree(all_buf);
    arch::Sti();

    if (buf[0].arg0 != 0x1111 || buf[0].arg1 != 0x2222)
    {
        core::Panic("diag/event-trace", "self-test: record 0 args wrong");
    }
    if (buf[1].arg0 != 0x3333 || buf[1].arg1 != 0x4444)
    {
        core::Panic("diag/event-trace", "self-test: record 1 args wrong");
    }
    if (buf[2].arg0 != 0x5555 || buf[2].arg1 != 0x6666)
    {
        core::Panic("diag/event-trace", "self-test: record 2 args wrong");
    }
    if (buf[0].kind != kEventCustom || buf[1].kind != kEventCustom || buf[2].kind != kEventCustom)
    {
        core::Panic("diag/event-trace", "self-test: recorded kind mismatch");
    }
    if (buf[1].tick < buf[0].tick || buf[2].tick < buf[1].tick)
    {
        core::Panic("diag/event-trace", "self-test: recorded ticks not monotonic");
    }

    // Verify multi-CPU tick-sorted merge on a scratch EventTraceRingSet.
    // EventTraceRingSet requires 64-byte alignment (`alignas(64)` per-CPU rings)
    // whereas KMalloc only guarantees 16-byte alignment; over-allocate slop and
    // align up so UBSan alignment checks and KASAN bounds both hold.
    constexpr usize kRingAlign = alignof(EventTraceRingSet);
    static_assert((kRingAlign & (kRingAlign - 1u)) == 0u, "kRingAlign must be power of two");
    auto* scratch_raw = static_cast<u8*>(::duetos::mm::KMalloc(sizeof(EventTraceRingSet) + (kRingAlign - 1u)));
    if (scratch_raw == nullptr)
    {
        core::Panic("diag/event-trace", "self-test: KMalloc for scratch ring set failed");
    }
    const usize scratch_aligned = (reinterpret_cast<usize>(scratch_raw) + (kRingAlign - 1u)) & ~(kRingAlign - 1u);
    auto* scratch = reinterpret_cast<EventTraceRingSet*>(scratch_aligned);
    scratch->Clear(); // uninitialised heap memory: Reset() only re-bases a live ring
    scratch->Append(2u, 300ULL, kEventCustom, 2u, 300u);
    scratch->Append(0u, 100ULL, kEventCustom, 0u, 100u);
    scratch->Append(3u, 200ULL, kEventCustom, 3u, 200u);
    scratch->Append(1u, 150ULL, kEventCustom, 1u, 150u);
    scratch->Append(0u, 250ULL, kEventCustom, 0u, 250u);
    // Out-of-range CPU id clamps safely to slot 0.
    scratch->Append(999u, 350ULL, kEventCustom, 999u, 350u);

    EventRecord merged[8] = {};
    const u32 merged_n = scratch->Snapshot(merged, 8u);
    const u64 scratch_total = scratch->TotalRecords();
    const u32 scratch_cpu0_live = scratch->CpuLiveCount(0u);
    ::duetos::mm::KFree(scratch_raw);

    if (scratch_total != 6ULL || scratch_cpu0_live != 3u || merged_n != 6u)
    {
        core::Panic("diag/event-trace", "self-test: multi-CPU merge count mismatch");
    }
    constexpr u64 kExpectedTicks[6] = {100ULL, 150ULL, 200ULL, 250ULL, 300ULL, 350ULL};
    for (u32 i = 0; i < 6u; ++i)
    {
        if (merged[i].tick != kExpectedTicks[i] || merged[i].arg1 != kExpectedTicks[i])
        {
            core::Panic("diag/event-trace", "self-test: multi-CPU merge tick order mismatch");
        }
    }

    // Kind-name resolution.
    if (EventKindName(kEventCustom)[0] == '?')
    {
        core::Panic("diag/event-trace", "self-test: kind name for custom resolved to '?'");
    }
    if (EventKindName(0xDEAD'BEEFu)[0] != '?')
    {
        core::Panic("diag/event-trace", "self-test: unknown kind did not resolve to '?'");
    }

    arch::SerialWrite("[event-trace] self-test OK (per-CPU rings + tick-merge + ordering + kind-name).\n");
}

} // namespace duetos::diag
