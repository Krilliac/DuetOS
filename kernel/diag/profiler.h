#pragma once

#include "diag/perf_profile.h"
#include "util/types.h"

#if !defined(DUETOS_HOST_TEST)
#include "sync/spinlock.h"
#endif

/*
 * DuetOS — Multi-Frame Callstack Sampling Profiler & Symbolised Formatter.
 *
 * Completely disjoint from `duetos::diag::Perf*` (`kernel/diag/perf_profile.h`):
 *   - Ring-buffered multi-frame callstack samples (`ProfilerSession`,
 *     `kProfilerMaxSamples = 256`, `kProfilerMaxFrames = 8`,
 *     `kProfilerMaxSymbols = 64`).
 *   - Captures `(cpu_id, pid, tick, frames[depth], depth)` with lock-guarded
 *     write and snapshot (`sync::SpinLockGuard` in kernel builds, atomic spin
 *     guard in host tests). Never logs while holding a lock.
 *   - Embedded symbol resolver table (`ProfilerSymbolEntry`) with tightest-
 *     enclosing address lookup.
 *   - Deterministic hotspot aggregator (`ProfilerFoldTop`) returning entries
 *     sorted by `self_hits` desc, `inclusive_hits` desc, resolved before
 *     unresolved, `symbol_idx` asc.
 *   - Deterministic text stack-frame / folded-flame formatter
 *     (`ProfilerFormatReport`) suitable for shell / kdbg output.
 *
 * NOTE: `ProfilerSession` is ~27 KiB — allocate statically in BSS or on the
 * heap, NEVER as a local variable on the kernel stack (< 2 KiB frame budget).
 *
 * Pure freestanding C++23; safe in both bare-metal kernel and host tests.
 */

namespace duetos::diag::profiler
{

inline constexpr u32 kProfilerMaxSamples = 256u;
inline constexpr u32 kProfilerMaxFrames = 8u;
inline constexpr u32 kProfilerMaxSymbols = 64u;
inline constexpr u32 kProfilerSymbolNameCap = 48u;

struct ProfilerSample
{
    u64 tick = 0u;
    // frames[0] is the innermost (leaf / self) PC; frames[depth - 1] is root.
    u64 frames[kProfilerMaxFrames] = {};
    u32 cpu_id = 0u;
    u32 pid = 0u;
    u8 depth = 0u;
    u8 reserved[7] = {};
};

struct ProfilerSymbolEntry
{
    u64 addr = 0u;
    u64 size = 0u;
    char name[kProfilerSymbolNameCap] = {};
};

struct ProfilerHotspot
{
    i32 symbol_idx = -1; // -1 for unresolved addresses.
    u32 inclusive_hits = 0u;
    u32 self_hits = 0u;
    u32 reserved = 0u;
};

struct ProfilerSession
{
    ProfilerSample ring[kProfilerMaxSamples] = {};
    u64 total_samples = 0u;
    u32 write_head = 0u;
    u32 live_count = 0u;
    ProfilerSymbolEntry symbols[kProfilerMaxSymbols] = {};
    u32 symbol_count = 0u;
    bool active = true;
#if defined(DUETOS_HOST_TEST)
    u32 host_lock_word = 0u;
#else
    ::duetos::sync::SpinLock lock{};
#endif
};

/// Return the default kernel-wide static BSS profiler session.
ProfilerSession* ProfilerDefaultSession();

/// Clear samples, counters, and registered symbols, and mark `session` active.
void ProfilerSessionReset(ProfilerSession* session);

/// Enable or pause sample recording on `session`.
void ProfilerSetActive(ProfilerSession* session, bool active);

/// True iff `session` is non-null and currently active.
bool ProfilerIsActive(ProfilerSession* session);

/// Append one multi-frame callstack sample into `session`'s ring buffer.
/// Wraps on overflow, evicting the oldest sample. Rejects null/inactive
/// sessions, zero depth, or all-zero frame lists. Clamps depth to
/// `kProfilerMaxFrames`.
bool ProfilerRecordSample(ProfilerSession* session, u32 cpu_id, u32 pid, u64 tick, const u64* frames, u32 depth);

/// Record PMU ring samples (diag/perf_profile.h) into `session`: each
/// becomes frames = [rip, callers...] clamped to kProfilerMaxFrames, with
/// its cpu_id, pid and tick passed through. Returns how many the session
/// accepted (0 for a null or inactive session). The heartbeat's PMU
/// bridge calls this once per beat; task context, takes the session lock.
u32 ProfilerIngestPerfSamples(ProfilerSession* session, const ::duetos::diag::PerfSample* samples, u32 count);

/// Monotonic count of all accepted samples recorded since the last reset.
u64 ProfilerTotalSamples(ProfilerSession* session);

/// Number of samples currently retained in the ring (`<= kProfilerMaxSamples`).
u32 ProfilerLiveCount(ProfilerSession* session);

/// Copy up to `out_cap` retained samples oldest-first into `out`.
/// Returns the number of samples copied.
u32 ProfilerSnapshotSamples(ProfilerSession* session, ProfilerSample* out, u32 out_cap);

/// Register a symbol interval `[addr, addr + size)` with a bounded name.
/// Returns false on invalid arguments, address overflow, or full table.
bool ProfilerRegisterSymbol(ProfilerSession* session, u64 addr, u64 size, const char* name);

/// Number of symbols currently registered in `session`.
u32 ProfilerSymbolCount(ProfilerSession* session);

/// Pure lockless symbol lookup over an array of `ProfilerSymbolEntry`.
/// Returns the tightest enclosing symbol index, or -1 if unresolved.
i32 ProfilerLookupSymbol(const ProfilerSymbolEntry* symbols, u32 symbol_count, u64 addr, u64* out_offset = nullptr);

/// Lock-guarded symbol lookup against `session`'s symbol table.
/// Returns symbol index, or -1 if unresolved.
i32 ProfilerResolveAddress(ProfilerSession* session, u64 addr, u64* out_offset = nullptr);

/// Aggregate live ring samples into per-symbol `(symbol_idx, inclusive_hits,
/// self_hits)` hotspots. Recursive occurrences of the same symbol within a
/// single sample count once toward `inclusive_hits`.
///
/// Output is sorted deterministically by:
///   1. `self_hits` descending
///   2. `inclusive_hits` descending
///   3. resolved (`symbol_idx >= 0`) before unresolved (`-1`)
///   4. `symbol_idx` ascending
///
/// Returns the number of hotspot entries written to `out_hotspots`.
u32 ProfilerFoldTop(ProfilerSession* session, ProfilerHotspot* out_hotspots, u32 out_cap);

/// Format a deterministic text report containing a summary header, sorted
/// hotspots, and root-to-leaf folded flamegraph stack lines into `out_buf`.
/// Always NUL-terminates when `out_cap > 0`. Returns bytes written (excluding
/// the NUL terminator).
u32 ProfilerFormatReport(ProfilerSession* session, char* out_buf, u32 out_cap);

/// Boot-time and host-test self-test covering both the checkpoint binary
/// codec and the callstack sampling profiler. Emits
/// `[checkpoint-profiler-selftest] PASS (...)\n` or `FAIL` +
/// `KBP_PROBE_V(ProbeId::kBootSelftestFail, 0x2006u)`.
void CheckpointProfilerSelfTest();

} // namespace duetos::diag::profiler
