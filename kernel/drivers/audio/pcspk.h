#pragma once

#include "util/types.h"

/*
 * DuetOS — PC Speaker driver, v0.
 *
 * Classic 8253/8254 PIT channel 2 driving the motherboard
 * speaker gate at I/O port 0x61. Present on every x86 since
 * 1981; no PCI enumeration, no BAR map, no interrupts. Produces
 * a single tone by programming the PIT divider to divide the
 * 1.193182 MHz base clock down to the target frequency, then
 * enabling the speaker gate.
 *
 * QEMU exposes the speaker only when `-machine pcspk-audiodev=<aud>`
 * is passed; on real hardware it's always wired. Either way the
 * driver programs the PIT correctly — QEMU without a backing
 * audiodev just silently drops the waveform.
 *
 * Scope:
 *   - One-shot `Beep(freq_hz, duration_ms)` — busy-waits for the
 *     duration, then disables the speaker. Blocks the calling
 *     task; don't call from IRQ.
 *   - `Start(freq_hz)` / `Stop()` gate a tone without waiting, for a
 *     caller that times the tone itself (the UI sound cues).
 *   - No channel-1 timer preservation: PC timer is channel 0, so
 *     programming channel 2 doesn't disturb the scheduler tick.
 *
 * Context: kernel. `Beep` is task context only; `Start` and `Stop`
 * are IRQ-safe. One internal spinlock (a leaf) keeps the PIT byte
 * pair and the port 0x61 read-modify-write whole.
 */

namespace duetos::drivers::audio
{

inline constexpr u32 kPcSpeakerMinFreqHz = 20;
inline constexpr u32 kPcSpeakerMaxFreqHz = 20000;
inline constexpr u32 kPcSpeakerMaxDurationMs = 5000;

constexpr bool PcSpeakerFreqInRange(u32 freq_hz)
{
    return freq_hz >= kPcSpeakerMinFreqHz && freq_hz <= kPcSpeakerMaxFreqHz;
}

constexpr u32 PcSpeakerClampDurationMs(u32 duration_ms)
{
    return (duration_ms > kPcSpeakerMaxDurationMs) ? kPcSpeakerMaxDurationMs : duration_ms;
}

constexpr u64 PcSpeakerComputeHpetTicks(u32 duration_ms, u64 period_fs)
{
    if (period_fs == 0)
        return 0;
    const u32 clamped_ms = PcSpeakerClampDurationMs(duration_ms);
    if (clamped_ms == 0)
        return 0;
    // clamped_ms <= 5000, so clamped_ms * 10^12 <= 5e15 < UINT64_MAX (1.84e19).
    constexpr u64 kFemtosecondsPerMs = 1'000'000'000'000ULL;
    return (static_cast<u64>(clamped_ms) * kFemtosecondsPerMs) / period_fs;
}

/// Emit a tone at `freq_hz` (`kPcSpeakerMinFreqHz..kPcSpeakerMaxFreqHz`) for
/// `duration_ms` milliseconds (clamped to `kPcSpeakerMaxDurationMs`). Sleeps
/// via the scheduler when safe and busy-waits only sub-tick remainders using
/// overflow-safe HPET ticks. Returns false if frequency is outside range.
bool PcSpeakerBeep(u32 freq_hz, u32 duration_ms);

/// Start a tone at `freq_hz` and return at once; it sounds until
/// `PcSpeakerStop`. Returns false (speaker untouched) if the frequency
/// is outside range. Safe from IRQ context.
bool PcSpeakerStart(u32 freq_hz);

/// Immediate stop — kills any in-progress beep by clearing the
/// speaker gate bits in port 0x61. Safe from IRQ context.
void PcSpeakerStop();

} // namespace duetos::drivers::audio
