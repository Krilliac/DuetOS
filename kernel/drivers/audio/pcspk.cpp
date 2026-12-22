#include "drivers/audio/pcspk.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/hpet.h"
#include "cpu/critical.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::drivers::audio
{

namespace
{

// PIT base clock: 1.193182 MHz (~1193182 Hz). Historical value
// from the 8253 in the original IBM PC — kept for compatibility
// on every x86 since.
constexpr u32 kPitBaseFreq = 1193182;

// I/O ports.
constexpr u16 kPitCh2DataPort = 0x42;
constexpr u16 kPitCmdPort = 0x43;
constexpr u16 kSpeakerPort = 0x61;

// PIT command: channel 2, low-then-high byte access, square-wave
// generator (mode 3), binary counter.
constexpr u8 kPitCmdCh2Squarewave = 0xB6;

// Speaker-gate bits on port 0x61.
constexpr u8 kSpeakerGate = 0x01; // PIT ch2 gate enable
constexpr u8 kSpeakerData = 0x02; // speaker data-line enable

// Guards the PIT channel 2 programming sequence and port 0x61: a cue
// timer in IRQ context can otherwise land between the divider bytes of a
// task's beep.
constinit sync::SpinLock g_speaker_lock{};

// Wait for `ms` milliseconds (clamped to `kPcSpeakerMaxDurationMs`).
// Sleeps on the scheduler when running from an interruptible task
// context, and uses overflow-safe HPET ticks (or pause-spin fallback)
// for early boot or sub-tick remainders.
void WaitMs(u32 ms)
{
    u32 remaining_ms = PcSpeakerClampDurationMs(ms);
    if (remaining_ms == 0)
        return;

    constexpr u32 kMsPerTick = 10; // scheduler runs at 100 Hz
    const bool irqs_on = (arch::ReadRflags() & (1ULL << 9)) != 0;
    if (irqs_on && cpu::CriticalNesting() == 0 && sched::CurrentTask() != nullptr && remaining_ms >= kMsPerTick)
    {
        const u64 ticks = remaining_ms / kMsPerTick;
        sched::SchedSleepTicks(ticks);
        remaining_ms %= kMsPerTick;
        if (remaining_ms == 0)
            return;
    }

    const u64 period_fs = arch::HpetPeriodFemtoseconds();
    if (period_fs != 0)
    {
        const u64 ticks = PcSpeakerComputeHpetTicks(remaining_ms, period_fs);
        const u64 start = arch::HpetReadCounter();
        while ((arch::HpetReadCounter() - start) < ticks)
            asm volatile("pause" ::: "memory");
        return;
    }
    // Fallback: ~3 MHz pause-loop rate on modern CPUs.
    for (u64 i = 0; i < static_cast<u64>(remaining_ms) * 300'000ULL; ++i)
        asm volatile("pause" ::: "memory");
}

} // namespace

bool PcSpeakerBeep(u32 freq_hz, u32 duration_ms)
{
    KLOG_DEBUG_V("drivers/audio/pcspk", "PcSpeakerBeep: freq_hz", freq_hz);
    if (!PcSpeakerFreqInRange(freq_hz))
    {
        KLOG_WARN_V("drivers/audio/pcspk", "PcSpeakerBeep: frequency out of range", freq_hz);
        return false;
    }
    const u32 clamped_duration_ms = PcSpeakerClampDurationMs(duration_ms);
    if (!PcSpeakerStart(freq_hz))
    {
        return false;
    }
    KLOG_INFO_2V("drivers/audio/pcspk", "PcSpeakerBeep: gate on", "freq", freq_hz, "duration_ms", clamped_duration_ms);

    WaitMs(clamped_duration_ms);

    PcSpeakerStop();
    return true;
}

bool PcSpeakerStart(u32 freq_hz)
{
    if (!PcSpeakerFreqInRange(freq_hz))
    {
        return false;
    }
    const u32 divider = kPitBaseFreq / freq_hz;
    if (divider < 1 || divider > 0xFFFFu)
    {
        KLOG_WARN_V("drivers/audio/pcspk", "PcSpeakerStart: divider out of range", divider);
        return false; // frequency out of range
    }

    sync::SpinLockGuard guard(g_speaker_lock);

    // Program PIT channel 2 for a square wave at the target
    // frequency. Mode + access pattern first, then lo-byte +
    // hi-byte of the divider.
    arch::Outb(kPitCmdPort, kPitCmdCh2Squarewave);
    arch::Outb(kPitCh2DataPort, static_cast<u8>(divider & 0xFF));
    arch::Outb(kPitCh2DataPort, static_cast<u8>((divider >> 8) & 0xFF));

    // Enable speaker: read-modify-write port 0x61 to set the
    // gate + data bits without disturbing the other ISA state.
    const u8 prev = arch::Inb(kSpeakerPort);
    arch::Outb(kSpeakerPort, prev | kSpeakerGate | kSpeakerData);
    return true;
}

void PcSpeakerStop()
{
    KLOG_TRACE("drivers/audio/pcspk", "PcSpeakerStop: gate off");
    sync::SpinLockGuard guard(g_speaker_lock);
    const u8 prev = arch::Inb(kSpeakerPort);
    arch::Outb(kSpeakerPort, prev & static_cast<u8>(~(kSpeakerGate | kSpeakerData)));
}

} // namespace duetos::drivers::audio
