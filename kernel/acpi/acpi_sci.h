#pragma once

#include "util/types.h"

/*
 * DuetOS — ACPI System Control Interrupt (SCI) service, v0.
 *
 * The SCI is the single shared interrupt the ACPI hardware raises
 * for power-management events: the power/sleep button (PM1 event
 * block, PWRBTN_STS) and the General Purpose Events (GPE0/GPE1
 * blocks — lid, AC, thermal, EC `_Qxx`). FADT reports its line in
 * SCI_INT and the register blocks in PM1a/b_EVT + GPE0/1; the
 * accessors live in `acpi.h`.
 *
 * This module:
 *   - hands ACPI ownership from firmware SMM to the OS (write
 *     ACPI_ENABLE to SMI_CMD, poll PM1_CNT.SCI_EN) when the
 *     firmware didn't already (QEMU/SeaBIOS does);
 *   - clears + arms PWRBTN_EN in the PM1 enable register;
 *   - installs an IRQ handler on the SCI vector (IOAPIC-routed,
 *     honouring the MADT override like every other ISA IRQ);
 *   - in the handler (IRQ context — no AML, no allocation) reads
 *     and write-1-clears PM1 / GPE status, records what fired, and
 *     wakes a caller-supplied WaitQueue so a process-context
 *     worker (the `env-monitor` task) can react.
 *
 * Status: GPE0/GPE1 enable bits are armed selectively for known
 * `\_GPE._Lxx`/`\_GPE._Exx` methods and the EC `_GPE` index
 * discovered in the AML namespace / ECDT — unknown GPE bits stay
 * masked so an unhandled level-triggered line can never storm.
 * Fired GPE bits are acked and masked in the ISR, dispatched in
 * process context by `env-monitor` (`AcpiEcDispatchPendingQuery` +
 * `_Lxx`/`_Exx`), and re-armed via `AcpiSciReenableGpes`. Power-
 * button (the one event QEMU can exercise) is handled via PM1.
 *
 * Context: kernel. `AcpiSciInit` runs once at boot after AcpiInit
 * + IOAPIC are up and the scheduler is online (it needs the
 * wake-target WaitQueue). The handler is IRQ context;
 * `AcpiSciTakePending` is process context.
 */

namespace duetos::sched
{
struct WaitQueue;
}

namespace duetos::acpi
{

/// Selective GPE0/GPE1 enable masks computed from known AML
/// `\_GPE._Lxx`/`\_GPE._Exx` methods and EC `_GPE` indices.
struct GpeEnableMasks
{
    u32 gpe0_mask = 0;
    u32 gpe1_mask = 0;
};

namespace detail
{
constexpr bool ParseHexNibble(char c, u8* out)
{
    if (c >= '0' && c <= '9')
    {
        *out = static_cast<u8>(c - '0');
        return true;
    }
    if (c >= 'A' && c <= 'F')
    {
        *out = static_cast<u8>(10 + (c - 'A'));
        return true;
    }
    if (c >= 'a' && c <= 'f')
    {
        *out = static_cast<u8>(10 + (c - 'a'));
        return true;
    }
    return false;
}
} // namespace detail

/// Parse a canonical `\_GPE._Lxx` or `\_GPE._Exx` AML method path.
/// Returns true iff `path` matches `\_GPE._Lhh` or `\_GPE._Ehh` (exact
/// 10-char path with two hex digits).
constexpr bool AcpiSciParseGpeMethodPath(const char* path, u8* out_gpe, bool* out_is_level)
{
    if (path == nullptr || out_gpe == nullptr || out_is_level == nullptr)
        return false;
    const char kPrefix[] = "\\_GPE._";
    for (u32 i = 0; i < 7u; ++i)
    {
        if (path[i] != kPrefix[i])
            return false;
    }
    if (path[7] != 'L' && path[7] != 'E')
        return false;
    u8 hi = 0;
    u8 lo = 0;
    if (!detail::ParseHexNibble(path[8], &hi) || !detail::ParseHexNibble(path[9], &lo) || path[10] != '\0')
        return false;
    *out_gpe = static_cast<u8>((hi << 4u) | lo);
    *out_is_level = (path[7] == 'L');
    return true;
}

/// Add a single known GPE index (`gpe`) into `masks` bounded by the FADT
/// GPE0/GPE1 block sizes (`gpe0_half_bytes`, `gpe1_half_bytes`) and
/// `gpe1_base`. Returns true iff `gpe` maps onto a valid register bit.
constexpr bool AcpiSciAddGpeBit(GpeEnableMasks* masks, u8 gpe, u8 gpe0_half_bytes, u8 gpe1_half_bytes, u8 gpe1_base)
{
    if (masks == nullptr)
        return false;
    const u32 gpe0_bits = (static_cast<u32>(gpe0_half_bytes) * 8u > 32u) ? 32u : static_cast<u32>(gpe0_half_bytes) * 8u;
    if (gpe < gpe0_bits)
    {
        masks->gpe0_mask |= (1u << gpe);
        return true;
    }
    const u32 gpe1_bits = (static_cast<u32>(gpe1_half_bytes) * 8u > 32u) ? 32u : static_cast<u32>(gpe1_half_bytes) * 8u;
    if (gpe1_bits > 0u && gpe >= gpe1_base)
    {
        const u32 rel = static_cast<u32>(gpe - gpe1_base);
        if (rel < gpe1_bits)
        {
            masks->gpe1_mask |= (1u << rel);
            return true;
        }
    }
    return false;
}

/// Re-arm the bits of `reenable_mask` in one GPE register block
/// (`half_bytes` status bytes at `base`, enable bytes right after).
/// ACPI GPE status latches whether or not its enable bit is set, and the
/// SCI handler has already write-1-cleared each fired bit before masking
/// it. So:
///   - an edge bit (`\_GPE._Exx`, EC) keeps its status: a status bit set
///     now is a new edge that arrived while masked, and unmasking it lets
///     the SCI fire again for it instead of dropping it;
///   - a level bit (`\_GPE._Lxx`) is cleared before unmasking, because
///     its status re-latched while the source was still asserted and the
///     handler that just ran has deasserted it (ACPI 6.5 5.6.4).
/// `Io` provides `u8 Inb(u16)` and `void Outb(u16, u8)`. At most 4 bytes
/// (32 bits) of a block are covered, matching the u32 masks.
template <typename Io> void AcpiSciGpeBlockReenable(Io& io, u16 base, u8 half_bytes, u32 reenable_mask, u32 level_mask)
{
    for (u8 i = 0; i < half_bytes && i < 4u; ++i)
    {
        const u8 mask = static_cast<u8>((reenable_mask >> (8u * i)) & 0xFFu);
        if (mask == 0)
            continue;
        const u8 level = static_cast<u8>(mask & ((level_mask >> (8u * i)) & 0xFFu));
        const u16 sp = static_cast<u16>(base + i);
        const u16 ep = static_cast<u16>(base + half_bytes + i);
        if (level != 0)
            io.Outb(sp, level); // write-1-clear only the level bits
        io.Outb(ep, static_cast<u8>(io.Inb(ep) | mask));
    }
}

/// What the SCI handler observed since the last `AcpiSciTakePending`.
struct SciPending
{
    bool power_button; // PWRBTN_STS fired (power or sleep button)
    u32 gpe0_status;   // OR of GPE0 status bytes that fired (acked)
    u32 gpe1_status;   // OR of GPE1 status bytes that fired (acked)
};

/// PM1 fixed events captured as S0ix wake causes while a wake capture is
/// active (AcpiSciBeginWakeCapture ... AcpiSciEndWakeCapture).
struct SciWakeEvents
{
    bool power_button; // PWRBTN_STS fired while the power button was captured
    bool rtc;          // RTC_STS fired (the CMOS alarm wake)
};

/// Route the PM1 fixed events the SCI handler just acked. While a wake
/// capture is active (`capture_pwrbtn`), a power-button press is a wake cause
/// (it lands in `*wake`) and never reaches `pending->power_button`, which
/// env-monitor turns into a shutdown request. Outside a capture it goes to
/// `pending` exactly as before. `rtc` is only ever true while the capture
/// armed RTC_EN, so it always lands in `*wake`. Pure.
inline void AcpiSciRouteFixedEvents(bool capture_pwrbtn, bool pwrbtn, bool rtc, SciPending* pending,
                                    SciWakeEvents* wake)
{
    if (pwrbtn)
    {
        if (capture_pwrbtn)
            wake->power_button = true;
        else
            pending->power_button = true;
    }
    if (rtc)
        wake->rtc = true;
}

/// Enter ACPI mode if needed, arm the power button and known GPEs,
/// install the SCI IRQ handler, and remember `wake` as the WaitQueue
/// to `WaitQueueWakeOne` from the handler. No-op (logs + returns) if
/// the FADT exposed no PM1 event block. Safe once.
void AcpiSciInit(sched::WaitQueue* wake);

/// True iff the SCI handler is installed and live.
bool AcpiSciActive();

/// Atomically read and clear the pending-event record. Call from
/// process context (the woken worker). Returns an all-false record
/// if nothing fired (e.g. a spurious wake).
SciPending AcpiSciTakePending();

/// Start capturing PM1 fixed-event wake causes for the S0ix deep-idle hook.
/// Clears the wake latch. `capture_pwrbtn`: route the power button to the wake
/// latch instead of the shutdown request. `arm_rtc`: clear a stale RTC_STS
/// and set RTC_EN so a CMOS alarm raises the SCI. No-op while the SCI is not
/// serviced. Process context, IRQs on; pair with AcpiSciEndWakeCapture.
void AcpiSciBeginWakeCapture(bool capture_pwrbtn, bool arm_rtc);

/// Atomically read and clear the captured wake events (capture stays on).
SciWakeEvents AcpiSciTakeWakeEvents();

/// Stop capturing (later power-button presses are shutdown requests again),
/// clear RTC_EN and a pending RTC_STS, and return events not yet taken. A
/// press still latched in PM1 STS (its SCI not yet serviced) is acked and
/// returned as a power-button wake.
SciWakeEvents AcpiSciEndWakeCapture();

/// Re-enable previously-armed GPE0/GPE1 bits after the process-context
/// worker finishes draining EC `_Qxx` and `\_GPE._Lxx`/`_Exx` handlers.
/// Only bits present in the selective armed mask are ever unmasked.
void AcpiSciReenableGpes(u32 gpe0_bits, u32 gpe1_bits);

/// Boot self-test: exercises the PM1-status decode predicate on a
/// synthetic status word (no port I/O, never triggers a real
/// shutdown) and asserts the take-pending latch round-trips.
/// Emits one `[acpi/sci-selftest] PASS` line. Panics on regression.
void AcpiSciSelfTest();

} // namespace duetos::acpi
