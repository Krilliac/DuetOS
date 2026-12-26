#pragma once

#include "util/types.h"

/*
 * DuetOS -- idle-state selection and the write-to-wake line.
 *
 * Two pure pieces, both freestanding so tests/host/test_cpu_idle_policy.cpp
 * runs the exact kernel logic:
 *
 *   1. IdlePolicyFromCpuid / IdlePickState: which MWAIT hint an idle CPU may
 *      ask for, and which one a given predicted idle length earns.
 *   2. IdleLine*: the three-state word an idle CPU MONITORs. A waker that
 *      finds the CPU waiting stores to the word, which ends the MWAIT, and
 *      sends no interrupt.
 *
 * The CPUID reads, MONITOR / MWAIT and the counters live in idle.cpp.
 *
 * Sources: Intel SDM Vol. 2A CPUID leaf 05H / 06H, Vol. 2B MONITOR / MWAIT;
 * exit latencies and target residencies from Linux drivers/idle/intel_idle.c.
 */

namespace duetos::sched
{

/// What an idle CPU asks for. The value indexes the per-CPU entry counters.
enum class IdleState : u8
{
    C1 = 0, // HLT, or MWAIT hint 0x00
    C1E,    // MWAIT hint 0x01: C1 at the lowest voltage / frequency point
    C6,     // MWAIT hint 0x20: core power-gated, caches flushed
};
inline constexpr u32 kIdleStateCount = 3;

/// The CPUID facts the policy is decided from.
struct IdleCpuid
{
    bool intel;
    bool hypervisor;       // leaf 1 ECX[31]
    bool monitor;          // leaf 1 ECX[3]
    bool invariant_tsc;    // leaf 0x80000007 EDX[8]
    bool known_deep_model; // model whose C6 behaviour is on record (see idle.cpp)
    u32 family;
    u32 model;
    u32 max_basic_leaf;
    u32 leaf5_ebx; // [15:0] largest monitor line, bytes
    u32 leaf5_ecx; // [0] extensions enumerated, [1] masked interrupt breaks MWAIT
    u32 leaf5_edx; // sub-state counts, 4 bits per MWAIT C-state
    u32 leaf6_eax; // [2] ARAT
};

struct IdlePolicy
{
    bool mwait;        // MONITOR / MWAIT usable at all; false = HLT
    bool store_wake;   // wait with IF=0 on the wake line, wakers may store
    IdleState deepest; // C1 unless store_wake
};

/// Size and alignment of the wake line. Two 64-byte lines, so the adjacent-
/// line prefetcher of a busy neighbour cannot end an MWAIT either.
inline constexpr u32 kIdleWakeLineBytes = 128;

/// Parts whose MONITOR cannot be trusted with a plain store: Goldmont and Lunar
/// Lake miss some stores (Linux X86_BUG_MONITOR); Dunnington, Nehalem-EX and
/// Westmere-EX need a CLFLUSH before MONITOR (X86_BUG_CLFLUSH_MONITOR).
constexpr bool IdleMonitorErratum(u32 family, u32 model)
{
    if (family != 6u)
        return false;
    return model == 0x5Cu || model == 0xBDu || model == 0x1Du || model == 0x2Eu || model == 0x2Fu;
}

/// Decide what this CPU may use. `force_c1` is the `idle=c1` boot switch.
/// Every "no" falls back to the loop DuetOS always had: HLT or MWAIT hint 0
/// with interrupts on, woken by interrupts only.
constexpr IdlePolicy IdlePolicyFromCpuid(const IdleCpuid& c, bool force_c1)
{
    IdlePolicy p{};
    p.mwait = c.monitor && c.max_basic_leaf >= 5u;
    p.deepest = IdleState::C1;
    if (!p.mwait || force_c1 || c.hypervisor)
        return p;

    // The wake line needs the CPU to wait with IF=0, or an interrupt could
    // schedule a task while the line still says "waiting" and the next wake
    // would be stored to a CPU that is not looking. MWAIT ECX[0] makes a
    // masked interrupt end the wait; without leaf 5 ECX[1:0] it faults.
    const u32 largest_line = c.leaf5_ebx & 0xFFFFu;
    if ((c.leaf5_ecx & 0x3u) != 0x3u || largest_line == 0u || largest_line > kIdleWakeLineBytes)
        return p;
    if (c.intel && IdleMonitorErratum(c.family, c.model))
        return p;
    p.store_wake = true;

    // Below C1 the local APIC timer stops without ARAT, and the clock is lost
    // without an invariant TSC. The hint numbers are Intel's.
    // GAP: AMD reaches states below C1 through the ACPI _CST I/O port, not
    // MWAIT -- revisit when _CST is evaluated.
    const bool arat = c.max_basic_leaf >= 6u && (c.leaf6_eax & (1u << 2)) != 0u;
    if (!c.intel || !arat || !c.invariant_tsc)
        return p;
    const u32 c1_substates = (c.leaf5_edx >> 4) & 0xFu;
    const u32 c6_substates = (c.leaf5_edx >> 12) & 0xFu; // MWAIT "C3" column = hint 0x2n
    if (c1_substates >= 2u)
        p.deepest = IdleState::C1E;
    if (c6_substates != 0u && c.known_deep_model)
        p.deepest = IdleState::C6;
    return p;
}

/// Break-even idle lengths. C1E pays from about 20 us. Core C6 needs 200 us
/// (Skylake) to 800 us (Sapphire Rapids) to pay back its entry and wakes in
/// 85 to 290 us; the largest figure keeps short idles, and the wakes that end
/// them, out of it. Package C8 and deeper wake in up to 0.9 ms: never asked for.
inline constexpr u32 kIdleC1eMinUs = 20;
inline constexpr u32 kIdleC6MinUs = 800;

/// Pick the state for a predicted idle length.
constexpr IdleState IdlePickState(const IdlePolicy& p, u32 predicted_us)
{
    IdleState s = IdleState::C1;
    if (predicted_us >= kIdleC6MinUs)
        s = IdleState::C6;
    else if (predicted_us >= kIdleC1eMinUs)
        s = IdleState::C1E;
    return (s > p.deepest) ? p.deepest : s;
}

constexpr u32 IdleMwaitHint(IdleState s)
{
    switch (s)
    {
    case IdleState::C6:
        return 0x20u;
    case IdleState::C1E:
        return 0x01u;
    case IdleState::C1:
        break;
    }
    return 0x00u;
}

/// Whether the idle task asks for a scheduler pass instead of waiting, because a
/// task is queued on its CPU. Not when a task just yielded to it: that one is
/// queued here on purpose, and callers that poll with SchedYield count on the
/// CPU resting between two looks. Not twice in a row either: a task the pass may
/// not pick (RT budget used up) must not make the CPU spin.
constexpr bool IdleAsksForPass(bool asked_last_time, bool work_queued, bool rests_after_yield)
{
    return work_queued && !rests_after_yield && !asked_last_time;
}

/// Recent idle lengths of one CPU. Written only by its owner.
struct IdlePredictor
{
    u32 last_us;
    u32 avg_us;
};

constexpr void IdlePredictorRecord(IdlePredictor& p, u64 slept_us)
{
    const u32 us = (slept_us > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(slept_us);
    p.last_us = us;
    p.avg_us = static_cast<u32>((static_cast<u64>(p.avg_us) * 3u + us) / 4u);
}

/// The smaller of the last idle and the running average, so one short idle
/// is enough to step back to a shallow state.
constexpr u32 IdlePredictUs(const IdlePredictor& p)
{
    return (p.last_us < p.avg_us) ? p.last_us : p.avg_us;
}

inline constexpr u32 kIdleLineAwake = 0;
inline constexpr u32 kIdleLineWaiting = 1;
inline constexpr u32 kIdleLineWakeRequested = 2;

/// The word holds the state in bits 1:0. A waker adds the time of its store in
/// bits 31:2, in units of 64 TSC cycles: that wraps after more than ten
/// seconds, and the tick ends every wait within 10 ms.
inline constexpr u32 kIdleLineStateMask = 0x3;
inline constexpr u32 kIdleStampUnitShift = 6;
inline constexpr u32 kIdleStampMask = 0x3FFFFFFF;

/// A stored wake older than this did not end the MWAIT; the next interrupt
/// did. The slowest state asked for wakes in under 0.3 ms. On bare metal the
/// next interrupt is mostly the 10 ms tick; under KVM the host's own, more
/// frequent tick ends the wait too, so the limit must not be generous.
inline constexpr u32 kIdleLateWakeUs = 500;

constexpr u32 IdleStamp(u64 tsc)
{
    return static_cast<u32>(tsc >> kIdleStampUnitShift) & kIdleStampMask;
}

/// Owner, IF=0, before MONITOR: from here a waker may store instead of
/// sending an interrupt.
inline void IdleLinePublish(u32* line)
{
    __atomic_store_n(line, kIdleLineWaiting, __ATOMIC_SEQ_CST);
}

/// Owner, between MONITOR and MWAIT: false when a waker already stored, in
/// which case MWAIT must be skipped.
inline bool IdleLineStillWaiting(const u32* line)
{
    return __atomic_load_n(line, __ATOMIC_ACQUIRE) == kIdleLineWaiting;
}

/// Owner, still IF=0, after MWAIT: close the line. Returns what it said.
inline u32 IdleLineRetire(u32* line)
{
    return __atomic_exchange_n(line, kIdleLineAwake, __ATOMIC_SEQ_CST);
}

/// True when a waker stored, so the caller must run the scheduler as if the
/// interrupt had arrived.
constexpr bool IdleLineWoken(u32 retired)
{
    return (retired & kIdleLineStateMask) == kIdleLineWakeRequested;
}

/// Whether the store that woke this wait came more than kIdleLateWakeUs before
/// the wait ended. A clock that differs by that much between the two CPUs, in
/// either direction, reads as late too: such a wake cannot be vouched for.
/// Always false while the TSC rate is unknown (`tsc_per_us` 0).
constexpr bool IdleWakeWasLate(u32 retired, u64 now_tsc, u32 tsc_per_us)
{
    if (!IdleLineWoken(retired) || tsc_per_us == 0u)
        return false;
    u32 age = (IdleStamp(now_tsc) - (retired >> 2)) & kIdleStampMask;
    if (age > kIdleStampMask / 2u) // the waker's clock is ahead of ours
        age = kIdleStampMask + 1u - age;
    return (static_cast<u64>(age) << kIdleStampUnitShift) > static_cast<u64>(tsc_per_us) * kIdleLateWakeUs;
}

/// Waker, any CPU, after its work is visible under the scheduler lock. `now_tsc`
/// is the caller's TSC, for IdleWakeWasLate. Returns the state the line had;
/// anything but kIdleLineAwake (0) means the target will notice without an
/// interrupt. kIdleLineWaiting: this store ends its MWAIT.
/// kIdleLineWakeRequested: an earlier store has not been consumed yet, and the
/// scheduler pass that follows it takes the lock and sees this work too.
inline u32 IdleLineRequestWake(u32* line, u64 now_tsc)
{
    u32 expected = kIdleLineWaiting;
    const u32 wake = (IdleStamp(now_tsc) << 2) | kIdleLineWakeRequested;
    (void)__atomic_compare_exchange_n(line, &expected, wake, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected & kIdleLineStateMask;
}

/// What idle-wake-selftest saw.
struct IdleWakeTestResult
{
    u64 rounds;
    u64 rounds_wanted;
    u64 store_wakes;  // wakes by store that ended the wait under test
    bool consumed;    // no stored wake is left on a line
    bool mwait;       // MWAIT was under test: every other block of rounds
    bool timed;       // the TSC rate is known, so late wakes were looked for
    u64 late_wakes;   // see IdleWakeWasLate, in MWAIT blocks
    u64 late_polls;   // the same in the blocks between, which poll the line
    bool out_of_time; // the deadline ended the run, not the last round
};

/// Late wakes a good run may show. A long SMI looks like a missed store, and
/// so does a guest CPU that had lost its host CPU. Polling the line cannot miss
/// a store, so its late wakes measure that noise: none on a quiet machine.
constexpr u64 IdleLateWakesAllowed(u64 late_polls)
{
    return 2u + 4u * late_polls;
}

/// Rounds of the self-test come in blocks of this many.
constexpr u64 kIdleWakeTestBlockRounds = 50;

/// Whether each side holds the ball for a moment in this round (0-based), so
/// that the other CPU has reached its wait before the answer comes. Always with
/// MWAIT under test. A guest polls: every fifth block gives twice the stored
/// wakes that IdleWakeTestPassed asks for even if half of its waits miss, and
/// the rest stays quick (40 us a round).
constexpr bool IdleWakeTestHolds(bool mwait, u64 round)
{
    return mwait || (round / kIdleWakeTestBlockRounds) % 5u == 0u;
}

/// The fewest rounds that a guest out of time is judged on: two blocks that hold
/// the ball (see IdleWakeTestHolds).
constexpr u64 kIdleWakeTestLeastRounds = 6u * kIdleWakeTestBlockRounds;

/// Boot work shares both CPUs, so some hand-offs meet a busy CPU and use the
/// interrupt. A tenth by store proves the path carried real wakes. A guest polls
/// and cannot miss a store, so a slow run only tells how busy its host is: out
/// of time, it is judged on the rounds that ran. With MWAIT a missed store costs
/// a tick, so there every round is asked for.
constexpr bool IdleWakeTestPassed(const IdleWakeTestResult& r)
{
    if (r.mwait && (!r.timed || r.late_wakes > IdleLateWakesAllowed(r.late_polls)))
        return false;
    const bool enough =
        r.rounds == r.rounds_wanted || (!r.mwait && r.out_of_time && r.rounds >= kIdleWakeTestLeastRounds);
    const u64 rounds_under_test = r.mwait ? r.rounds / 2u : r.rounds;
    return enough && r.store_wakes >= rounds_under_test / 10u && r.consumed;
}

} // namespace duetos::sched
