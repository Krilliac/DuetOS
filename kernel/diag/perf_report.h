#pragma once

#include "diag/profiler.h"
#include "util/types.h"

/*
 * DuetOS — Folded Flamegraph, Top-K Hotspot Table, & Heartbeat Perf Reporter.
 *
 * Layered strictly on top of `duetos::diag::profiler` (`kernel/diag/profiler.h`)
 * with zero dependencies on heap or floating-point arithmetic:
 *   - `PerfFormatFoldedFlamegraph`: snapshots live samples via
 *     `ProfilerSnapshotSamples`, resolves root-to-leaf call chains (with `0x...`
 *     hex fallback for unresolved PCs), aggregates identical chains, sorts
 *     deterministically by hit count descending then ASCII lexicographical
 *     order, and emits standard folded-flamegraph lines `"a;b;c <hits>\n"`.
 *   - `PerfFormatTopKReport`: emits an aligned fixed-width top-K hotspot table
 *     (`rank`, `self_hits`, `self%`, `incl_hits`, `symbol`) using pure integer
 *     tenths-of-a-percent arithmetic.
 *   - `PerfFormatHeartbeatLine` / `PerfEmitHeartbeatSummary`: formats and emits
 *     a compact single-line `[kheartbeat] perf samples=... top=...` summary
 *     strictly outside any profiler or scratch lock.
 *
 * NOTE: `PerfReportScratch` is ~128 KiB — allocate statically in BSS or on the
 * host test heap, NEVER as a local variable on the kernel stack (< 2 KiB frame
 * budget). Callers passing `scratch = nullptr` automatically use a lock-guarded
 * static BSS scratch buffer.
 *
 * Pure freestanding C++23; safe in both bare-metal kernel and host tests.
 */

namespace duetos::diag::profiler
{

inline constexpr u32 kPerfFoldedKeyCap = kProfilerMaxFrames * kProfilerSymbolNameCap;

struct PerfFoldedEntry
{
    char key[kPerfFoldedKeyCap] = {};
    u32 hits = 0u;
    u32 key_len = 0u;
};

struct PerfReportScratch
{
    ProfilerSample samples[kProfilerMaxSamples] = {};
    ProfilerSymbolEntry symbols[kProfilerMaxSymbols] = {};
    ProfilerHotspot hotspots[kProfilerMaxSymbols + 1u] = {};
    PerfFoldedEntry folded[kProfilerMaxSamples] = {};
    u16 order[kProfilerMaxSamples] = {};
    char key_buf[kPerfFoldedKeyCap] = {};
};

/// Snapshot live samples from `session`, aggregate identical root-to-leaf call
/// chains, sort by hit count descending then ASCII lexicographical order, and
/// write standard folded-flamegraph lines `"root;mid;leaf <hits>\n"` into
/// `out` (with lowercase `0x...` hex fallback for unresolved PCs).
///
/// Always NUL-terminates `out` when `out != nullptr && cap > 0`. Writes the
/// total count of unique aggregated stacks to `*out_unique_stacks` if non-null.
/// Returns the number of bytes written (excluding the NUL terminator).
u32 PerfFormatFoldedFlamegraph(ProfilerSession* session, char* out, u32 cap, u32* out_unique_stacks = nullptr,
                               PerfReportScratch* scratch = nullptr);

/// Format an aligned top-K hotspot table with columns:
///   `rank`, `self_hits`, `self%`, `incl_hits`, `symbol`
/// using integer tenths-of-a-percent math (no float/double).
///
/// Always NUL-terminates `out` when `out != nullptr && cap > 0`.
/// Returns the number of bytes written (excluding the NUL terminator).
u32 PerfFormatTopKReport(ProfilerSession* session, u32 top_k, char* out, u32 cap, PerfReportScratch* scratch = nullptr);

/// Format a compact one-line heartbeat summary:
///   `[kheartbeat] perf samples=<live> total=<total> top=<sym>(<self>/<live>,<pct>%)\n`
/// (or `top=none\n` when no samples are present).
///
/// Always NUL-terminates `out` when `out != nullptr && cap > 0`.
/// Returns the number of bytes written (excluding the NUL terminator).
u32 PerfFormatHeartbeatLine(ProfilerSession* session, char* out, u32 cap, PerfReportScratch* scratch = nullptr);

/// Format and emit the one-line heartbeat profiler summary via `SerialWrite`
/// strictly outside any profiler or scratch lock. No-op if `session == nullptr`.
void PerfEmitHeartbeatSummary(ProfilerSession* session);

} // namespace duetos::diag::profiler
