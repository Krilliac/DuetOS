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

/// Decide what this CPU may use. `force_c1` is the `idle=c1` boot switch.
constexpr IdlePolicy IdlePolicyFromCpuid(const IdleCpuid& c, bool force_c1)
{
    IdlePolicy p{};
    p.mwait = c.monitor && c.max_basic_leaf >= 5u;
    p.deepest = IdleState::C1;
    (void)force_c1;
    return p;
}

/// Pick the state for a predicted idle length.
constexpr IdleState IdlePickState(const IdlePolicy& p, u32 predicted_us)
{
    (void)p;
    (void)predicted_us;
    return IdleState::C1;
}

constexpr u32 IdleMwaitHint(IdleState s)
{
    (void)s;
    return 0x00u;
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

/// Owner, still IF=0, after MWAIT: close the line. True when a waker stored,
/// so the caller must run the scheduler as if the interrupt had arrived.
inline bool IdleLineRetire(u32* line)
{
    return __atomic_exchange_n(line, kIdleLineAwake, __ATOMIC_SEQ_CST) == kIdleLineWakeRequested;
}

/// Waker, any CPU, after its work is visible under the scheduler lock. True
/// when the target will notice without an interrupt.
inline bool IdleLineRequestWake(u32* line)
{
    (void)line;
    return false;
}

} // namespace duetos::sched
