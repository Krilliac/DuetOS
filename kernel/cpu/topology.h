#pragma once

#include "acpi/acpi.h"
#include "util/cache.h"
#include "util/types.h"

/*
 * DuetOS — CPU topology + scheduler clustering, v0.
 *
 * Each CPU's package / core / SMT identity is decoded from CPUID
 * leaf 0x1F (preferred) / 0x0B / legacy leaf 4 + leaf 1, paired
 * with its SRAT-reported NUMA node. The two together collapse to
 * a single `cluster_id` per CPU that the scheduler's work-stealing
 * path uses to bias steals toward locality:
 *
 *   - >1 NUMA node -> cluster = NUMA node
 *   - else >1 package -> cluster = package
 *   - else single cluster (every CPU gets cluster_id = 0)
 *
 * This means a UMA single-package desktop sees zero behavioural
 * change vs. the pre-clustering scheduler — the steal path's
 * two-pass scan finds every peer in pass 0 just as before.
 *
 * Init flow:
 *   1. AcpiInit -> SratInit (acpi/srat.cpp): builds APIC -> node table.
 *   2. PerCpuInitBsp -> TopologyInitBsp: BSP decodes its own row.
 *   3. Each AP calls TopologyInitAp(cpu_id) in its CPUHP startup chain,
 *      before publishing the exact ready token. The BSP's
 *      WaitForApReady(attempt_token) poll is therefore the rendezvous on
 *      AP topology decode; a stale generation cannot satisfy it.
 *   4. After SmpStartAps returns, BSP calls TopologyAssignClusters
 *      to pick the collapse rule and write each CPU's cluster_id.
 *   5. TopologyDump emits the per-CPU detail at debug log level.
 *
 * Failure handling: every step is non-fatal. Decode failures fire
 * `debug::ProbeId::kTopologyParseFailed` and leave the affected
 * CPU at cluster_id = 0; locality stealing degrades to round-robin
 * for that CPU but the system keeps running.
 *
 * Context: kernel. Decode runs once per CPU on its own stack;
 * read-only afterwards from any context.
 */

namespace duetos::cpu
{

inline constexpr u16 kTopologyUnknownPackage = 0xFFFF;
inline constexpr u16 kTopologyUnknownCore = 0xFFFF;
inline constexpr u8 kTopologyUnknownSmt = 0xFF;
inline constexpr u8 kTopologyUnknownNode = 0xFF;
inline constexpr u16 kTopologyUnknownCluster = 0xFFFF;
inline constexpr u16 kTopologyUnknownCoreGroup = 0xFFFF;

// ACPI SLIT distance scale (ACPI 6.5 §5.2.17): 10 = local/same-node,
// >= 20 = remote NUMA hop.
inline constexpr u8 kTopologyLocalDistance = 10;
inline constexpr u8 kTopologyDefaultRemoteDistance = 20;

// Hybrid core performance class (Intel hybrid parts; CPUID 0x1A).
// Unknown is the default and the value on every non-hybrid CPU, so
// a uniform machine has all CPUs at kCoreClassUnknown and the
// scheduler's hybrid bias is inert (byte-for-byte legacy path).
inline constexpr u8 kCoreClassUnknown = 0; // non-hybrid or undecoded
inline constexpr u8 kCoreClassPerf = 1;    // P-core (CPUID 0x1A core type 0x40)
inline constexpr u8 kCoreClassEff = 2;     // E-core (CPUID 0x1A core type 0x20)

#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(push)
#pragma warning(disable : 4324)
#endif
struct alignas(util::kCpuCacheLineBytes) Topology
{
    u32 cpu_id;
    u32 apic_id;          // 32-bit value when CPUID 0x0B/0x1F is available
    u16 package_id;       // kTopologyUnknownPackage on decode failure
    u16 core_id;          // index within package
    u8 smt_id;            // index within core
    u8 numa_node;         // dense node index, kTopologyUnknownNode if no SRAT entry
    u16 cluster_id;       // mirrors PerCpu.cluster_id once AssignClusters runs
    u16 core_group;       // dense physical-core index; kTopologyUnknownCoreGroup when SMT unknown/absent
    u8 smt_sibling_count; // other logical CPUs sharing this physical core (0 == non-SMT)
    u8 smt_primary;       // 1 iff this is the lowest cpu_id in its core_group
    u8 core_class;        // kCoreClass* — P/E/unknown (CPUID 0x1A); unknown on non-hybrid
    u8 _pad[1];           // explicit pad to keep cache-line discipline
};
#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(pop)
#endif

static_assert(sizeof(Topology) == util::kCpuCacheLineBytes, "Topology row must remain one cache line");

/// Decode the BSP's own topology and populate slot 0 of the
/// per-CPU topology table. Must run after `PerCpuInitBsp` (so
/// `cpu::CurrentCpu()->lapic_id` is valid) and after `AcpiInit`
/// (so the SRAT parser is ready). Idempotent.
void TopologyInitBsp();

/// Decode the AP's own topology and populate slot `cpu_id` of
/// the per-CPU topology table. Must run on the AP itself, after
/// its GS-base has been programmed and before publishing the exact
/// attempt's ready token to the BSP. That generation-safe rendezvous
/// completes before scheduler admission, so `TopologyAssignClusters`
/// is safe to run on the BSP after `SmpStartAps` returns.
void TopologyInitAp(u32 cpu_id);

/// Walk the per-CPU topology table and pick a cluster-id rule.
/// Writes each `PerCpu(cpu_id)->cluster_id`. Runs once on the
/// BSP after every AP has finished bring-up.
void TopologyAssignClusters();

/// Dump the per-CPU topology to the debug log. Gated by the
/// kernel's klog level; clean release boots stay silent.
void TopologyDump();

/// Read the topology row for a given CPU id. Returns nullptr
/// when `cpu_id >= acpi::kMaxCpus` or that slot was never
/// populated. Plain memory read after `TopologyInitBsp`/Ap
/// returned, safe from any context.
const Topology* TopologyForCpu(u32 cpu_id);

/// Number of distinct cluster IDs after `TopologyAssignClusters`
/// has run. Returns 1 before that (single-cluster default) or
/// when the system collapses to single-cluster.
u8 TopologyClusterCount();

/// Relative NUMA memory-access distance between `cpu_a` and `cpu_b` on the
/// ACPI SLIT scale (10 = same NUMA node / same package on UMA; >= 20 = remote
/// NUMA node from SLIT, defaulting to 20 when SLIT is absent). Read-only
/// after boot topology init; safe from any context (including scheduler IRQs).
u8 TopologyDistance(u32 cpu_a, u32 cpu_b);

/// Distance-weighted imbalance margin required before migrating a task from
/// a peer at `distance` away. Local peers (`distance <= 10`) keep the exact
/// `base_margin` so UMA balancing is unchanged; remote NUMA nodes scale up
/// proportionally (`ceil(base_margin * distance / 10)`) so distant nodes are
/// not drained unless imbalance justifies remote memory latency.
constexpr u32 TopologyBalanceMarginForDistance(u32 base_margin, u8 distance)
{
    const u32 d =
        (distance < kTopologyLocalDistance) ? static_cast<u32>(kTopologyLocalDistance) : static_cast<u32>(distance);
    if (d == kTopologyLocalDistance)
    {
        return base_margin;
    }
    const u64 scaled = (static_cast<u64>(base_margin) * d + static_cast<u64>(kTopologyLocalDistance - 1u)) /
                       static_cast<u64>(kTopologyLocalDistance);
    const u64 clamped = (scaled > 0xFFFFFFFFULL) ? 0xFFFFFFFFULL : scaled;
    return (clamped < base_margin) ? base_margin : static_cast<u32>(clamped);
}

/// Compare two already-qualifying balance victims by distance-weighted excess
/// (`excess / distance`), breaking ties in favor of lower distance (closer
/// NUMA locality) and then larger raw excess.
constexpr bool TopologyBalanceCandidateBeats(u32 cand_excess, u8 cand_dist, u32 best_excess, u8 best_dist)
{
    const u64 cd =
        (cand_dist < kTopologyLocalDistance) ? static_cast<u64>(kTopologyLocalDistance) : static_cast<u64>(cand_dist);
    const u64 bd =
        (best_dist < kTopologyLocalDistance) ? static_cast<u64>(kTopologyLocalDistance) : static_cast<u64>(best_dist);
    const u64 lhs = static_cast<u64>(cand_excess) * bd;
    const u64 rhs = static_cast<u64>(best_excess) * cd;
    if (lhs != rhs)
    {
        return lhs > rhs;
    }
    if (cd != bd)
    {
        return cd < bd;
    }
    return cand_excess > best_excess;
}

} // namespace duetos::cpu
