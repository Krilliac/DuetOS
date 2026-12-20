#pragma once

#include "util/types.h"

/*
 * CMOS real-time clock — v0.
 *
 * Reads wall time from the MC146818-compatible CMOS RTC every
 * chipset in the IBM-PC lineage (and every hypervisor emulating
 * one) exposes on I/O ports 0x70 / 0x71. Single read API —
 * `RtcRead` waits out any in-progress firmware update, reads
 * all six fields, and converts BCD → binary / 12-hour → 24-hour
 * as dictated by the Status-B register the firmware published.
 *
 * Scope limits:
 *   - No periodic-interrupt mode (IRQ 8). The periodic tick
 *     already comes from the LAPIC timer; the RTC IRQ would
 *     just be a second timer source.
 *   - Century register is firmware-specific (ACPI FADT
 *     publishes the offset if present). v0 assumes 20xx —
 *     fine until ~2100.
 *
 * Locking: every 0x70/0x71 index+data transaction holds an
 * internal irqsave spinlock (leaf), and RtcWrite holds it across
 * its whole SET-bit sequence, so concurrent callers on any CPU
 * never read or write each other's CMOS index.
 *
 * Context: kernel. Safe from any task-level or IRQ caller (not
 * NMI); the UIP wait can busy-spin for up to ~2 ms per read with
 * IRQs enabled between polls.
 */

namespace duetos::arch
{

struct RtcTime
{
    u8 hour;   // 0..23
    u8 minute; // 0..59
    u8 second; // 0..59
    u8 day;    // 1..31
    u8 month;  // 1..12
    u16 year;  // e.g. 2026
};

/// Sample the RTC and populate `out` with decoded fields.
/// Safe no-op on nullptr.
void RtcRead(RtcTime* out);

/// Program the RTC's six visible fields. Reads Status-B to
/// determine binary-vs-BCD + 24-hour-vs-12-hour, converts the
/// input to that format, freezes updates via the SET bit,
/// writes the six fields, then clears SET. Year is stored
/// modulo 100 — same century-window convention RtcRead uses.
/// Safe no-op on nullptr or out-of-range fields. Returns true
/// on success.
bool RtcWrite(const RtcTime* in);

/// Encode one RTC field (seconds, minutes, day, month, year-of-century) for
/// the chip's data mode: binary when Status-B bit 2 is set, BCD otherwise.
u8 RtcEncodeField(u8 v, u8 status_b);

/// Encode a 24-hour `hour24` (0..23) for the chip's mode: binary or BCD, and
/// in 12-hour mode (Status-B bit 1 clear) 12 AM / 1..11 / 12 PM / 1..11 PM
/// with the PM flag in bit 7 (0 -> 12 AM, 12 -> 12 PM, 13 -> 1 PM).
u8 RtcEncodeHour(u8 hour24, u8 status_b);

/// Program the CMOS alarm to `seconds` from now (time of day only; 1 to
/// 86399) and enable the alarm interrupt (Status-B AIE). A stale alarm flag is
/// dropped first. The alarm sets AF in Status-C (and RTC_STS on the chipset);
/// it does not raise an interrupt on its own here: wake attribution polls
/// RtcAlarmTakeFired and the ACPI PM1 RTC_STS bit. False for 0 or >= 24 h.
/// Context: any except NMI (takes the leaf CMOS lock; one RtcRead, which
/// may spin up to ~2 ms on UIP).
bool RtcAlarmArmAfterSeconds(u32 seconds);

/// Clear AIE so the alarm cannot fire again. Any context except NMI.
void RtcAlarmDisarm();

/// True once if the alarm fired since the last arm / take. Reads Status-C,
/// which clears AF (and the other flags in it). Any context except NMI.
bool RtcAlarmTakeFired();

/// Read a single CMOS RAM byte via the 0x70 / 0x71 index/data
/// port pair. `index` is a 7-bit address (0..127); bit 7 of the
/// index port controls NMI disable — we always leave it clear.
/// Safe from any task-level caller (same UIP race as `RtcRead`
/// is irrelevant here — non-time bytes are stable).
u8 CmosReadByte(u8 index);

/// Dump the full 128-byte CMOS RAM to the serial console in
/// 16-byte rows, indexed. Intended as a boot-time observability
/// aid: laptop EC firmware often stashes battery / thermal /
/// inventory hints in the non-standard bytes (40..127), and
/// BIOS POST codes live at 0x0E/0x0F. No interpretation — just
/// the raw hex. Safe single-init; a second call just re-dumps.
void CmosDump();

} // namespace duetos::arch
