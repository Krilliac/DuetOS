#pragma once

#include "util/types.h"

/*
 * DuetOS — ACPI SLIT (System Locality Distance Information Table) parser.
 *
 * ACPI 6.5 §5.2.17 defines the SLIT as a 36-byte SDT header followed by
 * an 8-byte `Number of System Localities` (N) and an N×N matrix of 8-bit
 * relative distances between proximity domains (NUMA nodes). Diagonal
 * entries are normalized to 10 (local access); off-diagonal entries are
 * >= 10 (typically 16..40 for remote hops).
 *
 * The SLIT is optional — UMA or simple NUMA firmware may omit it.
 * Absence is not an error: SlitPresent() returns false and SlitDistance()
 * falls back to 10 (same node) / 20 (cross node). Malformed tables are
 * rejected non-fatally (SlitCorrupt() returns true) and also fall back to
 * the safe 10 / 20 defaults.
 *
 * Context: kernel. SlitInit runs once from AcpiInit right after SratInit.
 * Lookups are read-only afterwards and safe from any context (including
 * scheduler IRQ ticks).
 */

namespace duetos::acpi::slit
{

/// Maximum proximity domains (NUMA nodes) supported. Matches
/// `acpi::srat::kMaxNumaNodes` so SRAT node indices map 1:1 into SLIT.
inline constexpr u8 kMaxNodes = 16;

/// ACPI 6.5 §5.2.17 normalized same-locality distance.
inline constexpr u8 kLocalDistance = 10;

/// Conservative fallback distance for distinct localities when SLIT is
/// absent, corrupt, or does not cover a requested node index.
inline constexpr u8 kDefaultRemoteDistance = 20;

/// Fixed SLIT prefix length: 36-byte SDT header + 8-byte locality_count.
inline constexpr u32 kSlitHeaderBytes = 44;

/// Parse the SLIT table pointed to by `slit_table`. Pass nullptr when the
/// SDT search found no "SLIT" table — state resets cleanly to absent
/// (SlitPresent() == false, SlitCorrupt() == false). Validates signature,
/// length bounds (`>= 44 + N*N`), checksum, and `locality_count <= kMaxNodes`
/// non-fatally. Idempotent.
void SlitInit(const void* slit_table);

/// True iff a valid SLIT table was parsed.
bool SlitPresent();

/// True iff SlitInit received a non-null table that failed validation
/// (wrong signature, bad checksum, truncated length, or N == 0 / N > kMaxNodes).
bool SlitCorrupt();

/// Number of localities reported by the parsed SLIT (0 when absent/corrupt).
u8 SlitLocalityCount();

/// Relative access distance from `from_node` to `to_node`.
///   - Same node (`from_node == to_node`): always `kLocalDistance` (10).
///   - Valid SLIT and both indices `< SlitLocalityCount()`: matrix entry
///     (clamped to `>= kLocalDistance`).
///   - Otherwise (SLIT absent, corrupt, or out-of-range node):
///     `kDefaultRemoteDistance` (20).
u8 SlitDistance(u8 from_node, u8 to_node);

/// Boot-time self-test covering valid 3x3 SLIT parsing, `< 10` / diagonal
/// normalization, corrupt/truncated/overflow rejection, and absent fallback.
/// Saves and restores live SLIT state so re-runs are idempotent. Panics on
/// mismatch; emits `[acpi/slit-selftest] PASS`.
void SlitSelfTest();

} // namespace duetos::acpi::slit
