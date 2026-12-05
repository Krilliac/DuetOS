#pragma once

#include "util/types.h"

/*
 * DuetOS — ACPI Embedded Controller (EC) driver, v0.
 *
 * The EC is the laptop microcontroller behind battery state, AC
 * presence, lid, thermal and Fn-keys. ACPI talks to it through the
 * `EmbeddedControl` OperationRegion: the AML method interpreter
 * (aml_eval.cpp) calls a registered region handler, and THIS driver
 * is that handler.
 *
 * Transport: ACPI EC IO ports discovered in priority order:
 *   1. ACPI ECDT table (`EC_CONTROL` / `EC_DATA` SystemIO ports + GPE)
 *   2. AML `PNP0C09` device `_CRS` I/O port descriptors (port[0] = data,
 *      port[1] = command/status per ACPI 6.5 §12.11) + `_GPE`
 *   3. Fallback de-facto standard ports `0x66` (EC_SC) / `0x62` (EC_DATA)
 *      when an `EmbeddedControl` OperationRegion or `PNP0C09` exists.
 * Single-byte polled transactions (RD_EC / WR_EC / CMD_QUERY) with a
 * bounded busy-wait on the monotonic clock.
 *
 * Presence is firmware-driven: an EC exists iff ECDT, a PNP0C09
 * device, or an `EmbeddedControl` OperationRegion is declared. On
 * platforms without one (e.g. QEMU's default machine) the driver
 * reports absent, registers no handler, and every EC field reads back
 * as Ones — the correct, non-crashing behaviour.
 *
 * Context: kernel, process context only (polled busy-wait). Init
 * runs once after the AML namespace is built.
 */

namespace duetos::acpi
{

/// Overflow-safe bounds check for EmbeddedControl register access in [0, 0x100).
constexpr bool EcAddressInRange(u64 address, u32 width_bits)
{
    if (width_bits == 0)
    {
        return false;
    }
    const u32 nbytes = (width_bits - 1u) / 8u + 1u;
    if (nbytes == 0 || nbytes > 8u)
    {
        return false;
    }
    return address <= 0x100u && static_cast<u64>(nbytes) <= (0x100u - address);
}

/// Detect the EC (EmbeddedControl region present?), latch the IO
/// ports, and — if present — register the EmbeddedControl region
/// handler with the AML interpreter. Idempotent.
void AcpiEcInit();

/// True iff an EC was detected and the region handler is live.
bool AcpiEcPresent();

/// Active EC command/status (EC_SC) and data (EC_DATA) I/O ports
/// resolved from ECDT -> PNP0C09 `_CRS` -> fallback 0x66/0x62.
u16 AcpiEcCmdPort();
u16 AcpiEcDataPort();

/// Returns true and writes `*out_bit` if ECDT or PNP0C09 `_GPE`
/// advertised the EC's GPE index. Consumed by `acpi_sci.cpp` to
/// selectively arm the EC GPE bit.
bool AcpiEcGpeBit(u8* out_bit);

/// Read / write one byte of EC address space (0x00..0xFF). Returns
/// false if the EC is absent or the transaction timed out.
bool AcpiEcRead(u8 addr, u8* value);
bool AcpiEcWrite(u8 addr, u8 value);

/// Boot self-test: asserts init is idempotent and that — when the
/// EC is absent (the QEMU case) — reads fail cleanly rather than
/// hanging or faulting. Emits one `[acpi/ec] selftest PASS` line.
void AcpiEcSelfTest();

/// Read the next pending EC query byte (CMD_QUERY / 0x84). Used by
/// the SCI handler when the EC asserts SCI_EVT — issue CMD_QUERY,
/// poll OBF with the standard deadline, and read EC_DATA.
///
/// Returns true on success with `*query` set to the byte (0 if
/// nothing was pending). Returns false on:
///   - EC absent (no `EmbeddedControl` region declared)
///   - IBF stuck (host write side blocked beyond timeout)
///   - OBF didn't go high within timeout (firmware not responding
///     to CMD_QUERY)
/// The boolean false return is the same shape `AcpiEcRead`/`Write`
/// use; caller should KLOG and move on, not panic.
///
/// Caller context: process / kernel-task only. The polled wait
/// can take tens of microseconds, so don't call from an IRQ
/// handler — queue from the SCI ISR to a worker that calls
/// `AcpiEcDispatchPendingQuery` (below) instead.
bool AcpiEcReadQueryByte(u8* query);

/// Drain one pending EC query: read the query byte via
/// `AcpiEcReadQueryByte`, build the `\_GPE._Qxx` AML method name
/// (or whatever scope the EC's `_GPE` lives in — v0 uses the
/// global `\_GPE` namespace), and evaluate the matching `_Qxx`
/// method via the AML interpreter.
///
/// Returns true if a query was drained AND a matching `_Qxx`
/// method was evaluated. Returns false if no query was pending,
/// the read failed, or no matching method exists in the
/// namespace (the latter is a firmware-bug condition — a real
/// firmware that asserts SCI_EVT always provides a matching
/// query method, but the call is non-fatal because some
/// firmwares emit spurious events).
///
/// Idempotent — safe to call repeatedly while the EC has more
/// queries queued (CMD_QUERY itself acks the event in the EC).
/// Caller should loop until this returns false to drain a
/// full burst from the GPE worker.
bool AcpiEcDispatchPendingQuery();

} // namespace duetos::acpi
