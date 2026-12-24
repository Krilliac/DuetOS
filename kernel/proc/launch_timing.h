#pragma once

#include "util/types.h"

/*
 * DuetOS -- per-launch phase clock for the PE spawn path.
 *
 * One LaunchTiming lives on the stack of the task that performs a spawn and is
 * handed down to the loader by pointer. Accounting is EXCLUSIVE: exactly one
 * phase is current at any moment, entering a phase charges the time since the
 * last switch to the phase being left, so the phases always sum to the total
 * and nested work (a file read inside a section map) is never counted twice.
 *
 * Pure: the clock is a function pointer, so tests/host exercises the real class.
 *
 * Ownership / threads: owned by one spawning task, never shared; no locks, no
 * allocation. The finished numbers are copied out for the first-ring-3-entry
 * report (proc/spawn.cpp).
 */

namespace duetos::core
{

enum class LaunchPhase : u8
{
    Other = 0, // validation, address space, Process creation, publication
    Read,      // file bytes off a volume
    Hash,      // SHA-256 over the image
    Map,       // EXE headers, sections, stack, TEB, thunk pages
    Reloc,     // EXE base relocations
    Dll,       // built-in DLL map + relocate
    Sxs,       // side-by-side and /LIB DLL search and load
    Bind,      // import resolution, DLLs and EXE
    Enter,     // runnable -> first ring-3 entry
    Count,
};

inline constexpr u32 kLaunchPhaseCount = static_cast<u32>(LaunchPhase::Count);

inline constexpr const char* LaunchPhaseName(LaunchPhase phase)
{
    switch (phase)
    {
    case LaunchPhase::Other:
        return "other";
    case LaunchPhase::Read:
        return "read";
    case LaunchPhase::Hash:
        return "hash";
    case LaunchPhase::Map:
        return "map";
    case LaunchPhase::Reloc:
        return "reloc";
    case LaunchPhase::Dll:
        return "dll";
    case LaunchPhase::Sxs:
        return "sxs";
    case LaunchPhase::Bind:
        return "bind";
    case LaunchPhase::Enter:
        return "enter";
    case LaunchPhase::Count:
        break;
    }
    return "?";
}

/// Work counters, filled where the work happens.
struct LaunchCounters
{
    u64 bytes_read = 0;   // bytes of the EXE fetched from its volume
    u64 bytes_hashed = 0; // bytes of the EXE fed to SHA-256
};

/// Returns monotonic nanoseconds; must never sleep or allocate.
using LaunchClock = u64 (*)();

class LaunchTiming
{
  public:
    constexpr LaunchTiming() = default;
    explicit LaunchTiming(LaunchClock clock) : m_clock(clock), m_start(clock()), m_last(m_start) {}

    /// Charge the time since the last switch to the current phase and make
    /// `next` current. Returns the phase that was left, for restoring it.
    LaunchPhase Switch(LaunchPhase next)
    {
        if (m_clock == nullptr)
            return next;
        if (m_phase == m_delay_phase && m_delay_ns != 0)
            SpinDelay();
        const u64 now = m_clock();
        // A clock that steps back across a CPU migration must not wrap.
        if (now > m_last)
        {
            m_ns[static_cast<u32>(m_phase)] += now - m_last;
            m_last = now;
        }
        const LaunchPhase previous = m_phase;
        m_phase = next;
        return previous;
    }

    /// Test hook (`launch-delay=<phase>`): the first time `phase` is left,
    /// waste `ns` in it. Proves that a cost shows up in its own phase.
    void InjectDelay(LaunchPhase phase, u64 ns)
    {
        m_delay_phase = phase;
        m_delay_ns = ns;
    }

    u64 Ns(LaunchPhase phase) const { return m_ns[static_cast<u32>(phase)]; }

    /// Sum of all charged phases; equals last switch minus start.
    u64 TotalNs() const { return m_last - m_start; }

    LaunchCounters counters;

  private:
    void SpinDelay()
    {
        const u64 begin = m_clock();
        const u64 length = m_delay_ns;
        m_delay_ns = 0; // once per launch
        for (u64 now = begin; now >= begin && now - begin < length; now = m_clock())
        {
        }
    }

    LaunchClock m_clock = nullptr;
    u64 m_ns[kLaunchPhaseCount] = {};
    u64 m_start = 0;
    u64 m_last = 0;
    u64 m_delay_ns = 0;
    LaunchPhase m_phase = LaunchPhase::Other;
    LaunchPhase m_delay_phase = LaunchPhase::Other;
};

/// RAII phase switch. A null `timing` makes it a no-op, so loader entry points
/// stay usable by callers that measure nothing (LoadLibrary, self-tests).
class LaunchPhaseScope
{
  public:
    LaunchPhaseScope(LaunchTiming* timing, LaunchPhase phase) : m_timing(timing)
    {
        if (m_timing != nullptr)
            m_previous = m_timing->Switch(phase);
    }
    ~LaunchPhaseScope()
    {
        if (m_timing != nullptr)
            (void)m_timing->Switch(m_previous);
    }
    LaunchPhaseScope(const LaunchPhaseScope&) = delete;
    LaunchPhaseScope& operator=(const LaunchPhaseScope&) = delete;

  private:
    LaunchTiming* m_timing;
    LaunchPhase m_previous = LaunchPhase::Other;
};

} // namespace duetos::core
