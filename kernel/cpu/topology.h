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
inline constexpr u16 kTopologyUnknownSubdomain = 0xFFFF;

// ACPI SLIT distance scale (ACPI 6.5 §5.2.17): 10 = local/same-node,
// 12 = same-package cross-CCD/tile hop (e.g. dual-CCD Ryzen 9 X3D),
// >= 20 = remote NUMA hop.
inline constexpr u8 kTopologyLocalDistance = 10;
inline constexpr u8 kTopologyCrossCcdDistance = 12;
inline constexpr u8 kTopologyDefaultRemoteDistance = 20;

// Which CPUID leaf path decoded a CPU's Topology row.
inline constexpr u8 kTopologySourceUnknown = 0;
inline constexpr u8 kTopologySourceCpuid1F = 1;
inline constexpr u8 kTopologySourceCpuid0B = 2;
inline constexpr u8 kTopologySourceAmd1E = 3;
inline constexpr u8 kTopologySourceLegacy = 4;

// CPUID extended-topology level types (leaves 0x0B / 0x1F).
inline constexpr u8 kTopologyLevelInvalid = 0;
inline constexpr u8 kTopologyLevelSmt = 1;
inline constexpr u8 kTopologyLevelCore = 2;
inline constexpr u8 kTopologyLevelModule = 3;
inline constexpr u8 kTopologyLevelTile = 4;
inline constexpr u8 kTopologyLevelDie = 5;
inline constexpr u8 kTopologyLevelDieGrp = 6;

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
    u32 apic_id;             // 32-bit value when CPUID 0x0B/0x1F is available
    u16 package_id;          // kTopologyUnknownPackage on decode failure
    u16 core_id;             // index within package
    u8 smt_id;               // index within core
    u8 numa_node;            // dense node index, kTopologyUnknownNode if no SRAT entry
    u16 cluster_id;          // mirrors PerCpu.cluster_id once AssignClusters runs
    u16 core_group;          // dense physical-core index; kTopologyUnknownCoreGroup when SMT unknown/absent
    u8 smt_sibling_count;    // other logical CPUs sharing this physical core (0 == non-SMT)
    u8 smt_primary;          // 1 iff this is the lowest cpu_id in its core_group
    u8 core_class;           // kCoreClass* — P/E/unknown (CPUID 0x1A); unknown on non-hybrid
    u8 topology_source;      // kTopologySource* — which CPUID path decoded this row
    u16 module_id;           // CPUID 0x1F Module (level 3); kTopologyUnknownSubdomain if absent
    u16 tile_id;             // CPUID 0x1F Tile (level 4); kTopologyUnknownSubdomain if absent
    u16 die_id;              // CPUID 0x1F Die (level 5) or AMD 0x8000001E NodeId; unknown if absent
    u16 ccd_id;              // effective L3/CCD/Tile/Module locality domain; unknown on flat UMA
    u16 amd_compute_unit;    // AMD 0x8000001E EBX[7:0] Core/Compute Unit ID; unknown on non-AMD
    u8 amd_threads_per_core; // AMD 0x8000001E EBX[15:8] + 1 (0 on non-AMD)
    u8 amd_nodes_per_pkg;    // AMD 0x8000001E ECX[10:8] + 1 (0 on non-AMD)
    u8 _pad[30];             // explicit pad to keep exact 64-byte cache-line size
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

/// Raw CPUID leaf register snapshot for pure, host-testable topology decode.
struct CpuidLeafRegs
{
    u32 eax;
    u32 ebx;
    u32 ecx;
    u32 edx;
};

/// Result of decoding CPUID leaf 0x1F (V2 Extended Topology) or leaf 0x0B.
struct DecodedExtTopology
{
    bool valid = false;
    u32 apic_id = 0;
    u16 package_id = kTopologyUnknownPackage;
    u16 core_id = kTopologyUnknownCore;
    u8 smt_id = kTopologyUnknownSmt;
    u8 _pad = 0;
    u16 module_id = kTopologyUnknownSubdomain;
    u16 tile_id = kTopologyUnknownSubdomain;
    u16 die_id = kTopologyUnknownSubdomain;
    u16 ccd_id = kTopologyUnknownSubdomain;
};

/// Result of decoding AMD CPUID 0x8000001E (+ optional 0x8000001D L3 sharing).
struct DecodedAmdTopology
{
    bool valid = false;
    u32 apic_id = 0;
    u16 compute_unit_id = kTopologyUnknownCore;
    u16 node_id = kTopologyUnknownSubdomain;
    u16 ccd_id = kTopologyUnknownSubdomain;
    u8 threads_per_core = 0;
    u8 nodes_per_pkg = 0;
};

namespace detail
{

inline constexpr u32 TopologyCeilLog2(u32 n)
{
    if (n <= 1u)
    {
        return 0u;
    }
    u32 shift = 0u;
    u32 v = n - 1u;
    while (v != 0u)
    {
        v >>= 1u;
        ++shift;
    }
    return shift;
}

inline constexpr u32 TopologyMask32(u32 bits)
{
    if (bits == 0u)
    {
        return 0u;
    }
    if (bits >= 32u)
    {
        return 0xFFFFFFFFu;
    }
    return (1u << bits) - 1u;
}

inline constexpr u32 TopologyShiftRight(u32 val, u32 shift)
{
    if (shift >= 32u)
    {
        return 0u;
    }
    return val >> shift;
}

} // namespace detail

/// Pure decoder for CPUID 0x1F (SMT/Core/Module/Tile/Die/DieGrp) and 0x0B.
/// `core_id` is extracted across `[pkg_shift-1 : smt_shift]` so `(package_id,
/// core_id)` uniquely identifies a physical core even across multiple modules,
/// tiles, or dies within the same socket.
inline constexpr DecodedExtTopology TopologyDecodeCpuid1FOr0B(const CpuidLeafRegs* subleaves, u32 count,
                                                              u32 fallback_apic_id)
{
    DecodedExtTopology out{};
    if (subleaves == nullptr || count == 0u)
    {
        return out;
    }

    u32 smt_shift = 0u;
    u32 core_shift = 0u;
    u32 pkg_shift = 0u;
    u32 prev_shift = 0u;
    bool has_smt = false;
    bool has_core = false;
    bool has_module = false;
    bool has_tile = false;
    bool has_die = false;
    u32 module_lo = 0u;
    u32 module_hi = 0u;
    u32 tile_lo = 0u;
    u32 tile_hi = 0u;
    u32 die_lo = 0u;
    u32 die_hi = 0u;
    u32 last_edx = fallback_apic_id;
    bool any_level = false;

    const u32 capped = (count > 16u) ? 16u : count;
    for (u32 i = 0u; i < capped; ++i)
    {
        const CpuidLeafRegs r = subleaves[i];
        const u8 level_type = static_cast<u8>((r.ecx >> 8u) & 0xFFu);
        if ((r.eax == 0u && r.ebx == 0u) || level_type == kTopologyLevelInvalid)
        {
            break;
        }
        const u32 shift = r.eax & 0x1Fu;
        if (any_level && shift < prev_shift)
        {
            return DecodedExtTopology{};
        }
        switch (level_type)
        {
        case kTopologyLevelSmt:
            smt_shift = shift;
            has_smt = true;
            break;
        case kTopologyLevelCore:
            core_shift = shift;
            has_core = true;
            break;
        case kTopologyLevelModule:
            module_lo = prev_shift;
            module_hi = shift;
            has_module = true;
            break;
        case kTopologyLevelTile:
            tile_lo = prev_shift;
            tile_hi = shift;
            has_tile = true;
            break;
        case kTopologyLevelDie:
            die_lo = prev_shift;
            die_hi = shift;
            has_die = true;
            break;
        case kTopologyLevelDieGrp:
            break;
        default:
            break;
        }
        if (shift > pkg_shift)
        {
            pkg_shift = shift;
        }
        prev_shift = shift;
        last_edx = r.edx;
        any_level = true;
    }

    if (!any_level)
    {
        return DecodedExtTopology{};
    }
    if (has_core && has_smt && core_shift < smt_shift)
    {
        return DecodedExtTopology{};
    }
    if (!has_core && pkg_shift < smt_shift)
    {
        return DecodedExtTopology{};
    }

    const u32 smt_mask = detail::TopologyMask32(smt_shift);
    const u32 core_bits = (pkg_shift >= smt_shift) ? (pkg_shift - smt_shift) : 0u;
    const u32 core_mask = detail::TopologyMask32(core_bits);

    out.valid = true;
    out.apic_id = last_edx;
    out.smt_id = static_cast<u8>(last_edx & smt_mask);
    out.core_id = static_cast<u16>(detail::TopologyShiftRight(last_edx, smt_shift) & core_mask);
    out.package_id = static_cast<u16>(detail::TopologyShiftRight(last_edx, pkg_shift));

    if (has_module && module_hi > module_lo)
    {
        out.module_id = static_cast<u16>(detail::TopologyShiftRight(last_edx, module_lo) &
                                         detail::TopologyMask32(module_hi - module_lo));
    }
    if (has_tile && tile_hi > tile_lo)
    {
        out.tile_id =
            static_cast<u16>(detail::TopologyShiftRight(last_edx, tile_lo) & detail::TopologyMask32(tile_hi - tile_lo));
    }
    if (has_die && die_hi > die_lo)
    {
        out.die_id =
            static_cast<u16>(detail::TopologyShiftRight(last_edx, die_lo) & detail::TopologyMask32(die_hi - die_lo));
    }

    // Derive package-unique CCD/tile/module locality domain when CPUID 0x1F
    // exposes an intermediate level above Core.
    if (has_die && die_hi > die_lo)
    {
        out.ccd_id =
            static_cast<u16>(detail::TopologyShiftRight(last_edx, die_lo) & detail::TopologyMask32(pkg_shift - die_lo));
    }
    else if (has_tile && tile_hi > tile_lo)
    {
        out.ccd_id = static_cast<u16>(detail::TopologyShiftRight(last_edx, tile_lo) &
                                      detail::TopologyMask32(pkg_shift - tile_lo));
    }
    else if (has_module && module_hi > module_lo)
    {
        out.ccd_id = static_cast<u16>(detail::TopologyShiftRight(last_edx, module_lo) &
                                      detail::TopologyMask32(pkg_shift - module_lo));
    }

    return out;
}

/// Pure decoder for AMD CPUID 0x8000001E (Processor Topology Information) plus
/// optional L3 cache-sharing thread count from CPUID 0x8000001D (used on
/// dual-CCD Ryzen 9 X3D / Ryzen 9000 parts where NPS=1 reports NodesPerPkg=1
/// while each CCD owns a separate L3 domain).
inline constexpr DecodedAmdTopology TopologyDecodeAmd1E(CpuidLeafRegs leaf_1e, u32 l3_num_sharing_threads = 0u)
{
    DecodedAmdTopology out{};
    const u32 threads_per_core = ((leaf_1e.ebx >> 8u) & 0xFFu) + 1u;
    const u32 nodes_per_pkg = ((leaf_1e.ecx >> 8u) & 0x7u) + 1u;
    if (threads_per_core == 0u || threads_per_core > 255u)
    {
        return out;
    }

    out.valid = true;
    out.apic_id = leaf_1e.eax;
    out.compute_unit_id = static_cast<u16>(leaf_1e.ebx & 0xFFu);
    out.node_id = static_cast<u16>(leaf_1e.ecx & 0xFFu);
    out.threads_per_core = static_cast<u8>(threads_per_core);
    out.nodes_per_pkg = static_cast<u8>(nodes_per_pkg);

    if (l3_num_sharing_threads >= 1u)
    {
        const u32 l3_shift = detail::TopologyCeilLog2(l3_num_sharing_threads);
        out.ccd_id = static_cast<u16>(detail::TopologyShiftRight(out.apic_id, l3_shift));
    }
    else if (nodes_per_pkg >= 2u)
    {
        out.ccd_id = out.node_id;
    }
    else
    {
        out.ccd_id = kTopologyUnknownSubdomain;
    }

    return out;
}

/// Pure decoder for Intel CPUID 0x1A hybrid core class (P-core vs E-core).
inline constexpr u8 TopologyDecodeHybridCoreClass(bool hybrid_supported, u32 leaf_1a_eax)
{
    if (!hybrid_supported)
    {
        return kCoreClassUnknown;
    }
    const u32 core_type = (leaf_1a_eax >> 24u) & 0xFFu;
    if (core_type == 0x40u)
    {
        return kCoreClassPerf;
    }
    if (core_type == 0x20u)
    {
        return kCoreClassEff;
    }
    return kCoreClassUnknown;
}

/// Pure cluster assignment rule for an array of populated `Topology` rows:
///   1. >= 2 distinct SRAT NUMA nodes  -> cluster = NUMA node
///   2. else >= 2 distinct packages    -> cluster = dense package index
///   3. else >= 2 distinct CCD/tiles   -> cluster = dense (package, ccd) index
///   4. else                           -> single cluster (all cluster_id = 0)
/// Writes `row.cluster_id` in place and returns the distinct cluster count (>= 1).
inline constexpr u8 TopologyAssignClustersForRows(Topology* rows, u32 count)
{
    if (rows == nullptr || count == 0u)
    {
        return 1u;
    }
    const u32 n = (count > static_cast<u32>(acpi::kMaxCpus)) ? static_cast<u32>(acpi::kMaxCpus) : count;

    u8 distinct_nodes = 0u;
    u8 node_vals[acpi::kMaxCpus] = {};
    u8 distinct_pkgs = 0u;
    u16 pkg_vals[acpi::kMaxCpus] = {};
    u8 distinct_ccds = 0u;
    u16 ccd_pkgs[acpi::kMaxCpus] = {};
    u16 ccd_vals[acpi::kMaxCpus] = {};

    for (u32 i = 0u; i < n; ++i)
    {
        const Topology& row = rows[i];
        if (row.numa_node != kTopologyUnknownNode)
        {
            bool seen = false;
            for (u8 d = 0u; d < distinct_nodes; ++d)
            {
                if (node_vals[d] == row.numa_node)
                {
                    seen = true;
                    break;
                }
            }
            if (!seen && distinct_nodes < acpi::kMaxCpus)
            {
                node_vals[distinct_nodes++] = row.numa_node;
            }
        }
        if (row.package_id != kTopologyUnknownPackage)
        {
            bool seen = false;
            for (u8 d = 0u; d < distinct_pkgs; ++d)
            {
                if (pkg_vals[d] == row.package_id)
                {
                    seen = true;
                    break;
                }
            }
            if (!seen && distinct_pkgs < acpi::kMaxCpus)
            {
                pkg_vals[distinct_pkgs++] = row.package_id;
            }
        }
        if (row.ccd_id != kTopologyUnknownSubdomain)
        {
            const u16 eff_pkg = (row.package_id == kTopologyUnknownPackage) ? u16{0} : row.package_id;
            bool seen = false;
            for (u8 d = 0u; d < distinct_ccds; ++d)
            {
                if (ccd_pkgs[d] == eff_pkg && ccd_vals[d] == row.ccd_id)
                {
                    seen = true;
                    break;
                }
            }
            if (!seen && distinct_ccds < acpi::kMaxCpus)
            {
                ccd_pkgs[distinct_ccds] = eff_pkg;
                ccd_vals[distinct_ccds] = row.ccd_id;
                ++distinct_ccds;
            }
        }
    }

    if (distinct_nodes >= 2u)
    {
        for (u32 i = 0u; i < n; ++i)
        {
            rows[i].cluster_id =
                (rows[i].numa_node != kTopologyUnknownNode) ? static_cast<u16>(rows[i].numa_node) : u16{0};
        }
        return distinct_nodes;
    }
    if (distinct_pkgs >= 2u)
    {
        for (u32 i = 0u; i < n; ++i)
        {
            u16 cluster = 0u;
            for (u8 d = 0u; d < distinct_pkgs; ++d)
            {
                if (pkg_vals[d] == rows[i].package_id)
                {
                    cluster = d;
                    break;
                }
            }
            rows[i].cluster_id = cluster;
        }
        return distinct_pkgs;
    }
    if (distinct_ccds >= 2u)
    {
        for (u32 i = 0u; i < n; ++i)
        {
            u16 cluster = 0u;
            if (rows[i].ccd_id != kTopologyUnknownSubdomain)
            {
                const u16 eff_pkg = (rows[i].package_id == kTopologyUnknownPackage) ? u16{0} : rows[i].package_id;
                for (u8 d = 0u; d < distinct_ccds; ++d)
                {
                    if (ccd_pkgs[d] == eff_pkg && ccd_vals[d] == rows[i].ccd_id)
                    {
                        cluster = d;
                        break;
                    }
                }
            }
            rows[i].cluster_id = cluster;
        }
        return distinct_ccds;
    }

    for (u32 i = 0u; i < n; ++i)
    {
        rows[i].cluster_id = 0u;
    }
    return 1u;
}

} // namespace duetos::cpu
