#include "arch/x86_64/nmi_watchdog.h"

#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"

#include "core/panic.h"
#include "cpu/percpu.h"
#include "diag/perf_profile.h"
#include "log/klog.h"
#include "sched/sched.h"

extern "C" duetos::u8 _text_start[];
extern "C" duetos::u8 _text_end[];

namespace duetos::arch
{

namespace
{

// Approximate watchdog interval, measured in unhalted core
// cycles. The counter is preloaded so it overflows after this
// many cycles of real execution (halted cycles don't count, so
// idle time doesn't burn budget). At 1 GHz this is ~10 s; at
// 4 GHz it's ~2.5 s. The exact period doesn't have to be precise
// — what matters is that NmiWatchdogPet advances between
// consecutive overflows on a healthy kernel.
constexpr u64 kIntervalCycles = 10'000'000'000ULL;

// Number of consecutive watchdog NMIs with NO pet increment
// before we declare the kernel wedged. 3 gives a total
// detection window of 7.5–30 s across the speed range above,
// which comfortably absorbs any legitimate long CLI section
// while still catching a genuine hang before an operator would.
constexpr u32 kUnpettedThreshold = 3;

// Architectural PMU MSRs (Intel SDM Vol 4 — universal on any
// CPU that advertises arch perfmon v1 via CPUID.0Ah).
constexpr u32 kMsrIa32PmC0 = 0x0C1;
constexpr u32 kMsrIa32PerfEvtSel0 = 0x186;
constexpr u32 kMsrIa32PerfGlobalStatus = 0x38E;
constexpr u32 kMsrIa32PerfGlobalCtrl = 0x38F;
constexpr u32 kMsrIa32PerfGlobalOvfCtrl = 0x390;

// PERFEVTSEL0 layout.
constexpr u64 kEvtEventUnhaltedCycles = 0x3C;
constexpr u64 kEvtUmaskNone = 0x00;
constexpr u64 kEvtOs = 1ULL << 17;  // count in ring 0..2
constexpr u64 kEvtInt = 1ULL << 20; // APIC interrupt on overflow
constexpr u64 kEvtEn = 1ULL << 22;  // counter enable (local)

// LAPIC LVT Perfmon delivery-mode bits (bits 10:8).
constexpr u32 kLvtDeliveryNmi = 0b100U << 8;

// State. All writes happen either at init (once) or from the
// NMI handler itself (which blocks further NMI delivery on this
// CPU until iretq). Pet is a simple increment from the timer
// IRQ; a u64 load is atomic on x86_64 so the NMI side gets a
// consistent value.
constinit bool g_enabled = false;
constinit u64 g_counter_preload = 0;
constinit u64 g_pet_counter = 0;
constinit u64 g_pet_last_seen = 0;
constinit u32 g_consecutive_unpetted = 0;

void WriteMsr(u32 msr, u64 value)
{
    const u32 lo = u32(value);
    const u32 hi = u32(value >> 32);
    asm volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}

u64 ReadMsr(u32 msr)
{
    u32 lo, hi;
    asm volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return (u64(hi) << 32) | lo;
}

// Mask a preload value to the counter's bit width. Writing
// bits above the width would #GP on a strict PMU.
u64 MaskToWidth(u64 v, u32 width)
{
    if (width >= 64)
        return v;
    const u64 mask = (1ULL << width) - 1;
    return v & mask;
}

} // namespace

void NmiWatchdogInit()
{
    KLOG_TRACE_SCOPE("arch/nmi-watchdog", "NmiWatchdogInit");
    // Idempotent — multiple calls (early post-TimerInit + the
    // late tail call in main.cpp via RegisterDriverDomain) all
    // arrive at the same configured state without disturbing
    // the running counter. If it's already enabled, return
    // before re-touching the LVT / MSRs so an in-flight overflow
    // doesn't miss its NMI delivery.
    if (g_enabled)
    {
        return;
    }

    // CPUID leaf 0xA: architectural performance monitoring.
    // EAX[7:0]   = version
    // EAX[15:8]  = number of general-purpose counters per logical CPU
    // EAX[23:16] = bit width of general-purpose counters
    u32 eax = 0, ebx = 0, ecx = 0, edx = 0;
    asm volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0xA));
    const u32 version = eax & 0xFF;
    const u32 n_counters = (eax >> 8) & 0xFF;
    const u32 width = (eax >> 16) & 0xFF;
    if (version < 1 || n_counters < 1 || width == 0 || width > 64)
    {
        // NmiWatchdogInit is called twice during boot (BSP early
        // init + post-driver-domain re-arm). When PerfMon is
        // unavailable, g_enabled stays false through both calls so
        // the existing `if (g_enabled) return;` short-circuit at
        // the top of the function does nothing — and without an
        // additional guard, this whole "unavailable" emit path
        // would fire twice. Gate on a one-shot flag so the
        // operator sees one set of FALLBACK lines per boot, not
        // two.
        static bool s_unavail_emitted = false;
        if (s_unavail_emitted)
            return;
        s_unavail_emitted = true;

        // Expected in a VM without a virtual PMU. On real hardware it costs the
        // hard-lockup detector, so it stays a warning there.
        const core::LogLevel level = arch::IsEmulator() ? core::LogLevel::Info : core::LogLevel::Warn;
        core::LogWith2Values(level, "arch/nmi-watchdog", "perfmon unavailable — disabled", "version", u64(version),
                             "width", u64(width), __FILE__, __LINE__);
        SerialWrite("[nmi-watchdog] perfmon unavailable (version=");
        SerialWriteHex(u64(version));
        SerialWrite(" counters=");
        SerialWriteHex(u64(n_counters));
        SerialWrite(" width=");
        SerialWriteHex(u64(width));
        SerialWrite(") — disabled\n");
        // Operator-visible fallback note. Hang detection is now
        // limited to: (a) soft-lockup detector via scheduler-tick
        // poll (catches stuck-task-with-IRQs-on), (b) the panic
        // path's PanicBroadcastNmi (after a different fault
        // surfaces). It does NOT catch "kernel stuck with IRQs
        // off and no scheduler tick" — that needs an
        // asynchronous-NMI source (HPET-routed-to-NMI is the
        // next pillar slice; the HPET driver header lists
        // per-timer comparator + IOAPIC routing as deferred).
        SerialWrite("[nmi-watchdog] FALLBACK: hang detection via soft-lockup tick only.\n");
        SerialWrite("[nmi-watchdog] FALLBACK: kernel-IRQ-off-wedge is NOT detected.\n");
        SerialWrite("[nmi-watchdog] FALLBACK: see wiki/arch/Nmi-Watchdog-Hpet-Fallback for the next slice.\n");
        return;
    }
    KLOG_INFO_2V("arch/nmi-watchdog", "perfmon detected", "version", u64(version), "counters", u64(n_counters));
    // Two's-complement preload so the counter overflows after
    // ~kIntervalCycles of real execution. Writing the masked
    // form keeps us within the counter's declared width.
    const u64 neg = u64(-i64(kIntervalCycles));
    g_counter_preload = MaskToWidth(neg, width);

    // Stop counter 0 before reprogramming (global enable bit 0).
    WriteMsr(kMsrIa32PerfGlobalCtrl, 0);

    // Event select: unhalted core cycles, count in ring 0–2,
    // raise APIC interrupt on overflow, local-enable the counter.
    const u64 sel = kEvtEventUnhaltedCycles | (kEvtUmaskNone << 8) | kEvtOs | kEvtInt | kEvtEn;
    WriteMsr(kMsrIa32PerfEvtSel0, sel);

    // Preload counter. Must be written AFTER PERFEVTSEL0 so the
    // enable/interrupt bits are armed by the time the counter
    // wraps.
    WriteMsr(kMsrIa32PmC0, g_counter_preload);

    // Clear any stale overflow bit for counter 0.
    WriteMsr(kMsrIa32PerfGlobalOvfCtrl, 1ULL << 0);

    // Route LVT Perf → NMI delivery. Mask bit (16) stays clear.
    // Vector bits (7:0) are ignored for NMI delivery but we
    // keep them zero for tidiness.
    LapicWrite(kLapicRegLvtPerf, kLvtDeliveryNmi);

    // Global-enable counter 0.
    WriteMsr(kMsrIa32PerfGlobalCtrl, 1ULL << 0);

    g_pet_last_seen = g_pet_counter;
    g_consecutive_unpetted = 0;
    g_enabled = true;

    KLOG_INFO_V("arch/nmi-watchdog", "armed; interval cycles", kIntervalCycles);
    SerialWrite("[nmi-watchdog] armed: perfmon v");
    SerialWriteHex(u64(version));
    SerialWrite(" width=");
    SerialWriteHex(u64(width));
    SerialWrite(" interval_cycles=");
    SerialWriteHex(kIntervalCycles);
    SerialWrite(" threshold=");
    SerialWriteHex(u64(kUnpettedThreshold));
    SerialWrite("\n");
}

void NmiWatchdogPet()
{
    ++g_pet_counter;
}

void NmiWatchdogDisable()
{
    if (!g_enabled)
        return;
    // Global-disable first so no further overflow-NMI fires.
    WriteMsr(kMsrIa32PerfGlobalCtrl, 0);
    // Mask the LVT Perf slot too in case some other path re-arms
    // the counter.
    LapicWrite(kLapicRegLvtPerf, 1U << 16);
    g_enabled = false;
    KLOG_INFO("arch/nmi-watchdog", "disabled (PerfGlobalCtrl=0, LVT-Perf masked)");
}

namespace
{

// One PMU sample, captured here because nothing later can recover it:
// by the time the heartbeat bridge reads the ring, the CPU, the task and
// its stack have moved on. NMI context: no locks, no logging, no
// allocation, and no read that can fault (a #PF's iretq would unmask
// NMIs mid-handler, the nested-NMI hazard).
void RecordPmuSample(const TrapFrame& frame)
{
    u64 stack_lo = 0;
    u64 stack_hi = 0;
    u64 pid = 0;
    const bool have_task = ::duetos::sched::SchedNmiCurrentTaskSample(&stack_lo, &stack_hi, &pid);
    u64 callers[::duetos::diag::kPerfMaxCallers];
    u32 caller_count = 0;
    // Walk only a ring-0 sample whose RSP is inside the interrupted task's
    // own kernel stack, and only between that RSP and the stack top: that
    // range is mapped for as long as the task is current, so no read can
    // fault. Return addresses must be kernel .text (_text_start/_text_end),
    // so an rbp that is not a frame pointer (asm stub, prologue) stops the
    // walk instead of recording stack garbage.
    // GAP: ring-3 samples and samples taken on an IST / IRQ stack carry only
    // the RIP; a user-stack walk from NMI needs a fault-free user probe.
    // Revisit with user-mode profiling.
    if (have_task && (frame.cs & 3u) == 0 && stack_hi > stack_lo && frame.rsp >= stack_lo && frame.rsp < stack_hi)
    {
        caller_count = ::duetos::diag::PerfWalkFramePointers(
            frame.rbp, frame.rsp, stack_hi, reinterpret_cast<u64>(_text_start), reinterpret_cast<u64>(_text_end),
            callers, ::duetos::diag::kPerfMaxCallers);
    }
    // CurrentCpuIdOrBsp: GSBASE read plus, on a non-kernel GSBASE (an NMI
    // inside a swapgs window), a LAPIC-id lookup; it never locks or logs.
    // GAP: only the CPU that ran NmiWatchdogInit (the BSP at boot) has its
    // PMU armed, so samples come from that CPU until per-CPU arming lands.
    ::duetos::diag::PerfRecord(frame.rip, ::duetos::cpu::CurrentCpuIdOrBsp(), static_cast<u32>(pid), callers,
                               caller_count);
}

} // namespace

bool NmiWatchdogHandleNmi(const TrapFrame& frame)
{
    if (!g_enabled)
        return false;

    // Check overflow status bit 0 for counter 0. If not set,
    // this NMI came from somewhere else (panic-broadcast IPI,
    // external NMI pin, etc.) and is not ours to handle.
    const u64 status = ReadMsr(kMsrIa32PerfGlobalStatus);
    if ((status & (1ULL << 0)) == 0)
        return false;

    // PMU sample (plan D3-followup): RIP, CPU, pid and a bounded caller
    // chain into the perf ring before any other watchdog work. PerfRecord
    // is one fetch_add, one slot-claim CAS and relaxed stores; NMI-safe.
    RecordPmuSample(frame);

    const u64 pet_now = g_pet_counter;
    if (pet_now != g_pet_last_seen)
    {
        // Pet advanced — timer IRQ is alive, kernel is making
        // progress. Reset the strike counter.
        g_pet_last_seen = pet_now;
        g_consecutive_unpetted = 0;
    }
    else
    {
        ++g_consecutive_unpetted;
        if (g_consecutive_unpetted >= kUnpettedThreshold)
        {
            // Kernel is wedged. Disable the watchdog FIRST so
            // the panic path can dump diagnostics without
            // re-entering through a subsequent NMI.
            NmiWatchdogDisable();
            KLOG_CRITICAL_V("arch/nmi-watchdog", "HANG DETECTED — pet counter stuck", pet_now);
            SerialWrite("\n[nmi-watchdog] HANG DETECTED — pet counter stuck at ");
            SerialWriteHex(pet_now);
            SerialWrite(" across ");
            SerialWriteHex(u64(g_consecutive_unpetted));
            SerialWrite(" intervals\n");
            ::duetos::core::Panic("nmi-watchdog", "kernel wedged (timer IRQ not firing)");
            // Panic is [[noreturn]]; unreachable below.
        }
    }

    // Clear overflow + re-preload + return to interrupted code.
    WriteMsr(kMsrIa32PerfGlobalOvfCtrl, 1ULL << 0);
    WriteMsr(kMsrIa32PmC0, g_counter_preload);
    return true;
}

} // namespace duetos::arch
