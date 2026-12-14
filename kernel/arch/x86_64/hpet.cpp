#include "arch/x86_64/hpet.h"

#include "acpi/acpi.h"
#include "log/klog.h"
#include "core/panic.h"
#include "mm/paging.h"
#include "time/timekeeper.h"

namespace duetos::arch
{

namespace
{

// Register offsets within the 1 KiB HPET MMIO block.
constexpr u64 kRegCap = 0x00;           // capabilities + ID (RO)
constexpr u64 kRegGeneralConfig = 0x10; // enable / legacy-replace
constexpr u64 kRegMainCounter = 0xF0;   // main counter (RW when halted)

// General-configuration bits.
constexpr u64 kConfigEnableCnf = 1ULL << 0;

// Capabilities register layout.
constexpr u64 kCapCounterSize64 = 1ULL << 13;
constexpr u64 kCapPeriodShift = 32;

// 1 KiB MMIO window — the HPET spec reserves this amount per block.
constexpr u64 kHpetWindowBytes = 0x400;

// IA-PC HPET spec 1.0a, General Capabilities COUNTER_CLK_PERIOD: nonzero and
// at most 0x05F5E100 fs (100 ns, i.e. a counter of at least 10 MHz).
constexpr u32 kMaxPeriodFs = 0x05F5E100u;

constinit volatile u8* g_mmio = nullptr;
constinit u32 g_period_fs = 0;

inline volatile u64& Reg(u64 offset)
{
    return *reinterpret_cast<volatile u64*>(g_mmio + offset);
}

inline volatile u32& Reg32(u64 offset)
{
    return *reinterpret_cast<volatile u32*>(g_mmio + offset);
}

// Rounds of the hi-lo-hi read before giving up on a consistent pair. The
// high half moves once per 2^32 counts (~300 s at 14.318 MHz), so a second
// round is already rare; four only fail on a broken counter.
constexpr u32 kCounterReadRounds = 4;

void HpetResetAndEnableCounter()
{
    Reg(kRegGeneralConfig) = Reg(kRegGeneralConfig) & ~kConfigEnableCnf;
    Reg(kRegMainCounter) = 0;
    Reg(kRegGeneralConfig) = Reg(kRegGeneralConfig) | kConfigEnableCnf;
}

} // namespace

// The single "no usable HPET" transition. Every consumer gates on
// HpetPeriodFemtoseconds() != 0 (timekeeper, LAPIC calibration, AHCI/NVMe
// deadlines, pcspk), and HpetReadCounter() returns 0 once g_mmio is null, so
// the two must drop TOGETHER: a period left set over a null window reads as
// a counter frozen at 0, and every "wait N ticks" loop above spins forever
// (deep-pass U7).
void HpetDisable()
{
    g_mmio = nullptr;
    g_period_fs = 0;
}

void HpetInit()
{
    KLOG_TRACE_SCOPE("arch/hpet", "HpetInit");
    const u64 phys = acpi::HpetAddress();
    if (phys == 0)
    {
        core::Log(core::LogLevel::Warn, "arch/hpet", "no HPET table from ACPI; skipping init");
        return;
    }

    void* mmio = mm::MapMmio(phys, kHpetWindowBytes);
    if (mmio == nullptr)
    {
        // Debug: panic so the failure surfaces. Release: leave
        // g_mmio null and return — the timekeeper layer already
        // falls back to LAPIC timing when HPET is absent
        // (matches the "no ACPI table" path above). Explicitly
        // null g_mmio before bailing — without this, a previous
        // (re-)init attempt could leave a stale pointer the
        // fallback layer would then poke.
        HpetDisable();
        core::DebugPanicOrWarn("arch/hpet", "MapMmio failed for HPET block");
        return;
    }
    g_mmio = static_cast<volatile u8*>(mmio);

    const u64 cap = Reg(kRegCap);
    const u32 period_fs = static_cast<u32>(cap >> kCapPeriodShift);

    if ((cap & kCapCounterSize64) == 0)
    {
        // 32-bit HPETs are vanishingly rare on x86_64 but the spec
        // allows them. Debug: panic loudly so the unsupported-hw
        // bug report writes itself. Release: disable HPET and skip
        // — same fallback story as the MapMmio-failure case
        // above.
        HpetDisable();
        core::DebugPanicOrWarn("arch/hpet", "32-bit HPET counter unsupported — file a bug");
        return;
    }
    if (period_fs == 0 || period_fs > kMaxPeriodFs)
    {
        // Out-of-spec period (often all-ones from a decoded-but-absent
        // block): every tick-to-time conversion would be garbage.
        HpetDisable();
        KLOG_WARN("arch/hpet", "capabilities report an out-of-spec counter period; HPET disabled");
        KLOG_DEBUG_V("arch/hpet", "  rejected period fs", static_cast<u64>(period_fs));
        return;
    }
    g_period_fs = period_fs;

    // Halt the counter before writing configuration or the counter
    // itself. Reset it to 0 so all deltas are relative to init.
    HpetResetAndEnableCounter();

    core::LogWithValue(core::LogLevel::Info, "arch/hpet", "mmio virt", reinterpret_cast<u64>(g_mmio));
    core::LogWithValue(core::LogLevel::Info, "arch/hpet", "  period fs", static_cast<u64>(g_period_fs));
    core::LogWithValue(core::LogLevel::Info, "arch/hpet", "  timers", static_cast<u64>(acpi::HpetTimerCount()));
    core::Log(core::LogLevel::Info, "arch/hpet", "main counter enabled");
}

void HpetResume()
{
    if (g_mmio != nullptr)
    {
        // The counter register was reset by the S3 power transition.
        // Re-do the halt-zero-enable sequence without touching the MMIO
        // mapping: g_mmio and g_period_fs survive in RAM.
        HpetResetAndEnableCounter();
    }

    // The counter (and the TSC) now restart near zero under every
    // clocksource built on them; the timekeeper rebases them so
    // MonotonicNs() continues above every value it handed out before the
    // sleep instead of stepping back by the whole uptime (deep-pass U15).
    // Runs with or without an HPET: the TSC restarted too. This is the
    // time-source step of ResumePlatform, before anything reads the clock.
    time::TimekeeperResume();
}

#if defined(DUETOS_HOST_TEST)
void HpetResetForHostTest()
{
    HpetDisable();
}
#endif

void HpetSelfTest()
{
    if (g_mmio == nullptr)
    {
        return; // no HPET — nothing to test, not an error
    }

    // Sanity: the counter must advance between two quick reads. Done
    // with a bounded spin cap rather than a sleep because the timer
    // isn't guaranteed to be armed yet (HpetSelfTest runs right
    // after HpetInit, well before the scheduler comes up). The
    // counter ticks at ~14 MHz on QEMU q35, so a few-million-
    // iteration pause should see plenty of increments.
    const u64 before = HpetReadCounter();
    for (u64 i = 0; i < 10'000'000; ++i)
    {
#if !defined(DUETOS_HOST_TEST)
        asm volatile("pause" ::: "memory");
#endif
        if (HpetReadCounter() != before)
        {
            break;
        }
    }
    const u64 after = HpetReadCounter();
    if (after == before)
    {
        // Real-hardware soft-fail: some firmware (Intel C600 errata,
        // some AMD SB7xx, occasional Insyde laptops) report a present
        // HPET whose counter is dead-on-arrival because the chipset
        // gate is held low by an undocumented register. Panicking
        // here would brick boot on those boxes; the rest of the
        // kernel already treats `g_mmio==nullptr` as "no HPET, fall
        // back to LAPIC/TSC". Log a loud WARN and disable HPET
        // instead so the timekeeper layer transparently degrades.
        core::Log(core::LogLevel::Warn, "arch/hpet",
                  "self-test: counter did not advance — disabling HPET, falling back to LAPIC/TSC timing");
        HpetDisable();
        return;
    }
    if (after < before)
    {
        // Same soft-fail reasoning: a 64-bit monotonic counter that
        // went backwards is a firmware bug, but it's the firmware's
        // bug, not ours. Disable HPET and degrade gracefully —
        // panicking here would refuse to boot on a buggy laptop.
        core::LogWithValue(core::LogLevel::Warn, "arch/hpet", "self-test: counter went backwards — disabling HPET",
                           after);
        HpetDisable();
        return;
    }

    core::LogWithValue(core::LogLevel::Info, "arch/hpet", "self-test delta", after - before);
}

u64 HpetReadCounter()
{
    if (g_mmio == nullptr)
    {
        return 0;
    }
    // Tear-safe 64-bit read: the spec does not promise a 64-bit MMIO load
    // is atomic, and a torn read (low half wrapped between the halves) is
    // off by 2^32 counts -- minutes of time in one read. Read hi, lo, hi
    // and accept the pair only if the high half did not move.
    u32 hi = Reg32(kRegMainCounter + 4);
    for (u32 round = 0; round < kCounterReadRounds; ++round)
    {
        const u32 lo = Reg32(kRegMainCounter);
        const u32 hi_again = Reg32(kRegMainCounter + 4);
        if (hi_again == hi)
        {
            return (static_cast<u64>(hi) << 32) | lo;
        }
        hi = hi_again;
    }
    // The high half kept moving: the start of its latest epoch is a value
    // the counter has certainly passed, and never ahead of it.
    return static_cast<u64>(hi) << 32;
}

u32 HpetPeriodFemtoseconds()
{
    return g_period_fs;
}

} // namespace duetos::arch
