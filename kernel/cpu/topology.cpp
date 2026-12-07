#include "cpu/topology.h"

#include "acpi/slit.h"
#include "acpi/srat.h"
#include "arch/x86_64/smp.h"
#include "cpu/percpu.h"
#include "debug/probes.h"
#include "log/klog.h"

namespace duetos::cpu
{

namespace
{

CpuidLeafRegs DoCpuid(u32 leaf, u32 subleaf = 0)
{
    CpuidLeafRegs r{};
    asm volatile("cpuid" : "=a"(r.eax), "=b"(r.ebx), "=c"(r.ecx), "=d"(r.edx) : "a"(leaf), "c"(subleaf));
    return r;
}

bool VendorIsAmdFromLeaf0(const CpuidLeafRegs& r0)
{
    // "AuthenticAMD": EBX="Auth" (0x68747541), EDX="enti" (0x69746E65), ECX="cAMD" (0x444D4163)
    return r0.ebx == 0x68747541u && r0.edx == 0x69746E65u && r0.ecx == 0x444D4163u;
}

constinit Topology k_topo[acpi::kMaxCpus] = {};
constinit u8 g_cluster_count = 1;
constinit bool g_assigned = false;

bool TryDecodeExtLeaf(u32 leaf, u32 starting_apic_id, DecodedExtTopology* out)
{
    CpuidLeafRegs leaves[16]{};
    u32 count = 0u;
    for (u32 level = 0u; level < 16u; ++level)
    {
        const CpuidLeafRegs r = DoCpuid(leaf, level);
        leaves[count++] = r;
        const u8 level_type = static_cast<u8>((r.ecx >> 8u) & 0xFFu);
        if ((r.eax == 0u && r.ebx == 0u) || level_type == kTopologyLevelInvalid)
        {
            break;
        }
    }
    const DecodedExtTopology decoded = TopologyDecodeCpuid1FOr0B(leaves, count, starting_apic_id);
    if (!decoded.valid)
    {
        return false;
    }
    *out = decoded;
    return true;
}

// Decode using CPUID leaf 0x1F (preferred V2 extended topology: SMT/Core/
// Module/Tile/Die) with clean fallback to leaf 0x0B when 0x1F is unpopulated.
bool DecodeExtTopology(u32 max_basic_leaf, u32 starting_apic_id, DecodedExtTopology* out, u8* out_source)
{
    if (max_basic_leaf >= 0x1Fu && TryDecodeExtLeaf(0x1Fu, starting_apic_id, out))
    {
        *out_source = kTopologySourceCpuid1F;
        return true;
    }
    if (max_basic_leaf >= 0x0Bu && TryDecodeExtLeaf(0x0Bu, starting_apic_id, out))
    {
        *out_source = kTopologySourceCpuid0B;
        return true;
    }
    return false;
}

// Query AMD CPUID 0x8000001D for the L3 cache sharing thread count so dual-CCD
// Zen CPUs (e.g. Ryzen 9 9900X3D running NPS=1) resolve distinct CCD domains.
u32 ProbeAmdL3SharingThreads(u32 max_ext_leaf)
{
    if (max_ext_leaf < 0x8000001Du)
    {
        return 0u;
    }
    for (u32 sub = 0u; sub < 16u; ++sub)
    {
        const CpuidLeafRegs r = DoCpuid(0x8000001Du, sub);
        const u32 cache_type = r.eax & 0x1Fu;
        if (cache_type == 0u)
        {
            break;
        }
        const u32 cache_level = (r.eax >> 5u) & 0x7u;
        if (cache_level == 3u)
        {
            return ((r.eax >> 14u) & 0xFFFu) + 1u;
        }
    }
    return 0u;
}

// Fall-back decode using leaf 0x01 (logical processors per package)
// + leaf 0x04 sub-leaf 0 (cores per package on Intel). Used when
// the extended-topology leaves aren't present (very old CPUs,
// some legacy VM configurations).
bool DecodeLegacyTopology(u32 apic_id, u16* package_id, u16* core_id, u8* smt_id)
{
    const CpuidLeafRegs r1 = DoCpuid(1);
    const u32 logical_per_pkg = (r1.ebx >> 16) & 0xFFu;
    if (logical_per_pkg == 0)
    {
        return false;
    }

    // Leaf 4 is Intel-only. AMD pre-Zen returns zeros — guard the
    // divisor and fall back to "1 core per package, all logicals
    // are SMT" which yields package_id = apic_id, core_id = 0,
    // smt_id = apic_id & smt_mask. That's still a valid (if coarse)
    // grouping for the cluster collapse rule.
    const CpuidLeafRegs r4 = DoCpuid(4, 0);
    const u32 cores_per_pkg_raw = ((r4.eax >> 26) & 0x3Fu);
    const u32 cores_per_pkg = (cores_per_pkg_raw == 0) ? 1u : (cores_per_pkg_raw + 1u);
    const u32 smt_per_core = (cores_per_pkg == 0) ? 1u : (logical_per_pkg / cores_per_pkg);
    const u32 smt_per_core_eff = (smt_per_core == 0) ? 1u : smt_per_core;

    const u32 pkg_shift = detail::TopologyCeilLog2(logical_per_pkg);
    const u32 smt_shift = detail::TopologyCeilLog2(smt_per_core_eff);
    if (pkg_shift < smt_shift)
    {
        return false;
    }
    const u32 smt_mask = detail::TopologyMask32(smt_shift);
    const u32 core_bits = pkg_shift - smt_shift;
    const u32 core_mask = detail::TopologyMask32(core_bits);

    *smt_id = static_cast<u8>(apic_id & smt_mask);
    *core_id = static_cast<u16>(detail::TopologyShiftRight(apic_id, smt_shift) & core_mask);
    *package_id = static_cast<u16>(detail::TopologyShiftRight(apic_id, pkg_shift));
    return true;
}

void PopulateRow(u32 cpu_id, u32 starting_apic_id)
{
    if (cpu_id >= acpi::kMaxCpus)
    {
        KLOG_WARN_V("cpu/topo", "cpu_id out of range, skipping topology decode", cpu_id);
        KBP_PROBE_V(::duetos::debug::ProbeId::kTopologyParseFailed, cpu_id);
        return;
    }
    Topology& row = k_topo[cpu_id];
    row.cpu_id = cpu_id;
    row.apic_id = starting_apic_id;
    row.package_id = kTopologyUnknownPackage;
    row.core_id = kTopologyUnknownCore;
    row.smt_id = kTopologyUnknownSmt;
    row.numa_node = kTopologyUnknownNode;
    row.cluster_id = 0;
    row.core_class = kCoreClassUnknown;
    row.topology_source = kTopologySourceUnknown;
    row.module_id = kTopologyUnknownSubdomain;
    row.tile_id = kTopologyUnknownSubdomain;
    row.die_id = kTopologyUnknownSubdomain;
    row.ccd_id = kTopologyUnknownSubdomain;
    row.amd_compute_unit = kTopologyUnknownCore;
    row.amd_threads_per_core = 0;
    row.amd_nodes_per_pkg = 0;

    const CpuidLeafRegs r0 = DoCpuid(0);
    const u32 max_basic_leaf = r0.eax;
    const bool is_amd = VendorIsAmdFromLeaf0(r0);

    DecodedExtTopology ext{};
    u8 source = kTopologySourceUnknown;
    bool decoded = DecodeExtTopology(max_basic_leaf, starting_apic_id, &ext, &source);
    if (decoded)
    {
        row.apic_id = ext.apic_id;
        row.package_id = ext.package_id;
        row.core_id = ext.core_id;
        row.smt_id = ext.smt_id;
        row.module_id = ext.module_id;
        row.tile_id = ext.tile_id;
        row.die_id = ext.die_id;
        row.ccd_id = ext.ccd_id;
        row.topology_source = source;
    }

    // AMD Zen extended topology (CPUID 0x8000001E + 0x8000001D L3 domain).
    // Enriches CCD/CCX/Compute Unit ID on Zen 1-5 (including dual-CCD
    // Ryzen 9 9900X3D) and also decodes package/core/SMT on Zen 1/2 parts
    // that do not expose leaf 0x0B/0x1F.
    if (is_amd)
    {
        const CpuidLeafRegs r80 = DoCpuid(0x80000000u);
        const u32 max_ext_leaf = r80.eax;
        bool topo_ext = false;
        if (max_ext_leaf >= 0x80000001u)
        {
            const CpuidLeafRegs r81 = DoCpuid(0x80000001u);
            topo_ext = ((r81.ecx >> 22u) & 1u) != 0u;
        }
        if (topo_ext && max_ext_leaf >= 0x8000001Eu)
        {
            const u32 l3_sharing = ProbeAmdL3SharingThreads(max_ext_leaf);
            const DecodedAmdTopology amd = TopologyDecodeAmd1E(DoCpuid(0x8000001Eu), l3_sharing);
            if (amd.valid)
            {
                row.amd_compute_unit = amd.compute_unit_id;
                row.amd_threads_per_core = amd.threads_per_core;
                row.amd_nodes_per_pkg = amd.nodes_per_pkg;
                if (row.die_id == kTopologyUnknownSubdomain)
                {
                    row.die_id = amd.node_id;
                }
                if (amd.ccd_id != kTopologyUnknownSubdomain)
                {
                    row.ccd_id = amd.ccd_id;
                }
                if (!decoded)
                {
                    u32 pkg_shift = detail::TopologyCeilLog2(amd.threads_per_core);
                    if (max_ext_leaf >= 0x80000008u)
                    {
                        const CpuidLeafRegs r88 = DoCpuid(0x80000008u);
                        const u32 apic_bits = (r88.ecx >> 12u) & 0xFu;
                        const u32 nc = (r88.ecx & 0xFFu) + 1u;
                        pkg_shift = (apic_bits != 0u) ? apic_bits : detail::TopologyCeilLog2(nc);
                    }
                    const u32 smt_shift = detail::TopologyCeilLog2(amd.threads_per_core);
                    row.apic_id = amd.apic_id;
                    row.smt_id = static_cast<u8>(amd.apic_id & detail::TopologyMask32(smt_shift));
                    row.core_id = amd.compute_unit_id;
                    row.package_id = static_cast<u16>(detail::TopologyShiftRight(amd.apic_id, pkg_shift));
                    row.topology_source = kTopologySourceAmd1E;
                    decoded = true;
                }
            }
        }
    }

    if (!decoded)
    {
        decoded = DecodeLegacyTopology(starting_apic_id, &row.package_id, &row.core_id, &row.smt_id);
        row.apic_id = starting_apic_id;
        if (decoded)
        {
            row.topology_source = kTopologySourceLegacy;
        }
    }

    if (!decoded)
    {
        // Neither extended nor legacy decode succeeded — leaves
        // package_id/core_id/smt_id at their unknown sentinels.
        // Cluster assignment will collapse to single-cluster, and
        // the steal path keeps round-robin behaviour.
        KLOG_WARN_V("cpu/topo", "CPUID topology decode failed", cpu_id);
        KBP_PROBE_V(::duetos::debug::ProbeId::kTopologyParseFailed, cpu_id);
    }

    // SRAT lookup keyed by the wider x2APIC value when available;
    // it falls through to the LAPIC-ID-keyed entry otherwise. The
    // SRAT parser handles apic_id >= 256 internally (skips +
    // probes) so we don't need a guard here.
    u8 node = kTopologyUnknownNode;
    if (acpi::srat::SratNodeForApic(row.apic_id, &node))
    {
        row.numa_node = node;
    }

    // Hybrid core class. Each CPU runs PopulateRow on itself, so
    // CPUID 0x1A returns THIS logical CPU's core type. Only valid
    // when the part advertises hybrid (CPUID.7.0:EDX[15]) and the
    // leaf exists; otherwise core_class stays Unknown and the
    // scheduler's hybrid bias is inert (uniform machine).
    if (max_basic_leaf >= 0x1Au)
    {
        const CpuidLeafRegs r7 = DoCpuid(7, 0);
        const bool hybrid = ((r7.edx >> 15u) & 1u) != 0u;
        if (hybrid)
        {
            const CpuidLeafRegs r1a = DoCpuid(0x1Au);
            row.core_class = TopologyDecodeHybridCoreClass(true, r1a.eax);
        }
    }
}

u32 ReadCurrentApicId()
{
    PerCpu* self = CurrentCpu();
    if (self == nullptr)
    {
        return 0;
    }
    return self->lapic_id;
}

// Assign a dense physical-core index (core_group) to every
// populated topology row, then derive each row's SMT sibling
// count and "primary thread" flag. Runs once on the BSP at the
// tail of TopologyAssignClusters, after every row is finalized.
// Rows whose SMT identity never decoded (sentinel package / core
// / smt) get core_group = kTopologyUnknownCoreGroup so they can
// never match a sibling — the scheduler's EffectiveLoad then
// treats them as plain non-SMT CPUs (byte-for-byte legacy path).
void AssignCoreGroups()
{
    const u32 limit = arch::SmpCpuIdLimit();

    // Dense (package_id, core_id) -> core_group map, built by
    // walking populated rows in cpu_id order. Same bounded-stack
    // idiom as the pkg_dense[] walk in TopologyAssignClusters;
    // one slot per CPU bounds the distinct-physical-core count.
    struct CoreKey
    {
        u16 package_id;
        u16 core_id;
    };
    CoreKey keys[acpi::kMaxCpus] = {};
    u16 group_n = 0;

    for (u32 i = 0; i < limit && i < acpi::kMaxCpus; ++i)
    {
        Topology& row = k_topo[i];
        if (arch::SmpGetPercpu(i) == nullptr && i != 0)
        {
            continue;
        }
        if (row.smt_id == kTopologyUnknownSmt || row.package_id == kTopologyUnknownPackage ||
            row.core_id == kTopologyUnknownCore)
        {
            row.core_group = kTopologyUnknownCoreGroup;
            row.smt_sibling_count = 0;
            row.smt_primary = 1;
            continue;
        }
        u16 group = kTopologyUnknownCoreGroup;
        for (u16 d = 0; d < group_n; ++d)
        {
            if (keys[d].package_id == row.package_id && keys[d].core_id == row.core_id)
            {
                group = d;
                break;
            }
        }
        if (group == kTopologyUnknownCoreGroup && group_n < acpi::kMaxCpus)
        {
            keys[group_n] = CoreKey{row.package_id, row.core_id};
            group = group_n;
            ++group_n;
        }
        row.core_group = group;
    }

    // Second pass: per core_group, count the other members and
    // flag the lowest cpu_id in the group as the primary thread.
    for (u32 i = 0; i < limit && i < acpi::kMaxCpus; ++i)
    {
        Topology& row = k_topo[i];
        if (arch::SmpGetPercpu(i) == nullptr && i != 0)
        {
            continue;
        }
        if (row.core_group == kTopologyUnknownCoreGroup)
        {
            continue; // finalized in pass 1
        }
        u8 members = 0;
        bool is_lowest = true;
        for (u32 j = 0; j < limit && j < acpi::kMaxCpus; ++j)
        {
            if (j == i)
            {
                continue;
            }
            if (arch::SmpGetPercpu(j) == nullptr && j != 0)
            {
                continue;
            }
            if (k_topo[j].core_group != row.core_group)
            {
                continue;
            }
            ++members;
            if (j < i)
            {
                is_lowest = false;
            }
        }
        row.smt_sibling_count = members;
        row.smt_primary = is_lowest ? 1 : 0;
    }
}

} // namespace

void TopologyInitBsp()
{
    // BSP always lives at slot 0. Read its LAPIC ID off PerCpu so
    // we honour any firmware-assigned identity rather than assuming
    // 0; PerCpuInitBsp programs this from the LAPIC ID register.
    const u32 apic_id = ReadCurrentApicId();
    PopulateRow(0, apic_id);
}

void TopologyInitAp(u32 cpu_id)
{
    const u32 apic_id = ReadCurrentApicId();
    PopulateRow(cpu_id, apic_id);
}

void TopologyAssignClusters()
{
    const u32 limit = arch::SmpCpuIdLimit();
    if (limit == 0)
    {
        g_cluster_count = 1;
        g_assigned = true;
        return;
    }

    // Tally distinct NUMA nodes, packages, and CCD/tile/module domains across populated rows.
    bool nodes_seen[acpi::kMaxCpus] = {};
    bool pkgs_seen[acpi::kMaxCpus] = {};
    u16 ccd_pkgs[acpi::kMaxCpus] = {};
    u16 ccd_vals[acpi::kMaxCpus] = {};
    u8 distinct_nodes = 0;
    u8 distinct_pkgs = 0;
    u8 distinct_ccds = 0;
    for (u32 i = 0; i < limit; ++i)
    {
        if (i >= acpi::kMaxCpus)
        {
            break;
        }
        const Topology& row = k_topo[i];
        // Skip slots for AP IDs that never came online.
        if (arch::SmpGetPercpu(i) == nullptr && i != 0)
        {
            continue;
        }
        if (row.numa_node != kTopologyUnknownNode)
        {
            if (row.numa_node < acpi::kMaxCpus && !nodes_seen[row.numa_node])
            {
                nodes_seen[row.numa_node] = true;
                ++distinct_nodes;
            }
        }
        if (row.package_id != kTopologyUnknownPackage)
        {
            const u32 idx = (row.package_id < acpi::kMaxCpus) ? row.package_id : (acpi::kMaxCpus - 1);
            if (!pkgs_seen[idx])
            {
                pkgs_seen[idx] = true;
                ++distinct_pkgs;
            }
        }
        if (row.ccd_id != kTopologyUnknownSubdomain)
        {
            const u16 eff_pkg = (row.package_id == kTopologyUnknownPackage) ? u16{0} : row.package_id;
            bool seen = false;
            for (u8 d = 0; d < distinct_ccds; ++d)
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

    enum class ClusterMode : u8
    {
        Single,
        ByNode,
        ByPackage,
        ByCcd,
    };
    ClusterMode mode = ClusterMode::Single;
    if (distinct_nodes >= 2)
    {
        mode = ClusterMode::ByNode;
    }
    else if (distinct_pkgs >= 2)
    {
        mode = ClusterMode::ByPackage;
    }
    else if (distinct_ccds >= 2)
    {
        mode = ClusterMode::ByCcd;
    }

    // Assign cluster_id for each populated row + push into PerCpu.
    g_cluster_count = (mode == ClusterMode::Single)      ? u8{1}
                      : (mode == ClusterMode::ByNode)    ? distinct_nodes
                      : (mode == ClusterMode::ByPackage) ? distinct_pkgs
                                                         : distinct_ccds;

    // For ByPackage mode we need a dense 0..N-1 index keyed by
    // package_id. Build it by walking again.
    u16 pkg_dense[acpi::kMaxCpus] = {};
    u8 pkg_dense_n = 0;
    if (mode == ClusterMode::ByPackage)
    {
        for (u32 i = 0; i < limit && i < acpi::kMaxCpus; ++i)
        {
            const Topology& row = k_topo[i];
            if (arch::SmpGetPercpu(i) == nullptr && i != 0)
            {
                continue;
            }
            if (row.package_id == kTopologyUnknownPackage)
            {
                continue;
            }
            bool found = false;
            for (u8 d = 0; d < pkg_dense_n; ++d)
            {
                if (pkg_dense[d] == row.package_id)
                {
                    found = true;
                    break;
                }
            }
            if (!found && pkg_dense_n < acpi::kMaxCpus)
            {
                pkg_dense[pkg_dense_n++] = row.package_id;
            }
        }
    }

    bool any_failed = false;
    for (u32 i = 0; i < limit && i < acpi::kMaxCpus; ++i)
    {
        Topology& row = k_topo[i];
        PerCpu* pcpu = arch::SmpGetPercpu(i);
        if (pcpu == nullptr && i != 0)
        {
            continue;
        }
        u16 cluster = 0;
        switch (mode)
        {
        case ClusterMode::Single:
            cluster = 0;
            break;
        case ClusterMode::ByNode:
            if (row.numa_node != kTopologyUnknownNode)
            {
                cluster = row.numa_node;
            }
            else
            {
                // Fall back to package mapping when SRAT skipped this CPU.
                any_failed = true;
            }
            break;
        case ClusterMode::ByPackage:
            if (row.package_id != kTopologyUnknownPackage)
            {
                for (u8 d = 0; d < pkg_dense_n; ++d)
                {
                    if (pkg_dense[d] == row.package_id)
                    {
                        cluster = d;
                        break;
                    }
                }
            }
            else
            {
                any_failed = true;
            }
            break;
        case ClusterMode::ByCcd:
            if (row.ccd_id != kTopologyUnknownSubdomain)
            {
                const u16 eff_pkg = (row.package_id == kTopologyUnknownPackage) ? u16{0} : row.package_id;
                for (u8 d = 0; d < distinct_ccds; ++d)
                {
                    if (ccd_pkgs[d] == eff_pkg && ccd_vals[d] == row.ccd_id)
                    {
                        cluster = d;
                        break;
                    }
                }
            }
            else
            {
                any_failed = true;
            }
            break;
        }
        row.cluster_id = cluster;
        if (pcpu != nullptr)
        {
            pcpu->cluster_id = cluster;
        }
    }

    g_assigned = true;

    if (any_failed)
    {
        KBP_PROBE_V(::duetos::debug::ProbeId::kTopologyParseFailed, limit);
    }

    if (mode == ClusterMode::ByPackage && !acpi::srat::SratPresent())
    {
        KLOG_WARN_S("cpu/topo", "SRAT absent on multi-package box; clustering by package", "mode", "package");
    }

    // Derive SMT sibling grouping from the now-finalized rows so
    // the scheduler's wake/balance placement can spread across
    // distinct physical cores before packing SMT siblings.
    AssignCoreGroups();

    KLOG_WARN_2V("cpu/topo", "topology summary", "cpus", static_cast<u64>(limit), "clusters",
                 static_cast<u64>(g_cluster_count));
}

void TopologyDump()
{
    const u32 limit = arch::SmpCpuIdLimit();
    for (u32 i = 0; i < limit && i < acpi::kMaxCpus; ++i)
    {
        const Topology& row = k_topo[i];
        // Pack the per-CPU detail into one u64 so a single
        // KLOG_DEBUG_V call covers all of pkg/core/smt/node/cluster.
        // Layout (high -> low):
        //   bits 56..63 reserved (0)
        //   bits 48..55 cluster_id (low byte)
        //   bits 40..47 numa_node
        //   bits 32..39 smt_id
        //   bits 16..31 core_id
        //   bits  0..15 package_id
        const u64 packed = (static_cast<u64>(row.cluster_id & 0xFFu) << 48) | (static_cast<u64>(row.numa_node) << 40) |
                           (static_cast<u64>(row.smt_id) << 32) | (static_cast<u64>(row.core_id) << 16) |
                           static_cast<u64>(row.package_id);
        KLOG_DEBUG_V("cpu/topo", "cpu pkg|core|smt|node|cluster", packed);
    }
}

const Topology* TopologyForCpu(u32 cpu_id)
{
    if (cpu_id >= acpi::kMaxCpus)
    {
        return nullptr;
    }
    return &k_topo[cpu_id];
}

u8 TopologyClusterCount()
{
    return g_cluster_count;
}

u8 TopologyDistance(u32 cpu_a, u32 cpu_b)
{
    if (cpu_a == cpu_b)
    {
        return kTopologyLocalDistance;
    }
    const Topology* a = TopologyForCpu(cpu_a);
    const Topology* b = TopologyForCpu(cpu_b);
    if (a == nullptr || b == nullptr)
    {
        return kTopologyDefaultRemoteDistance;
    }
    if (a->numa_node != kTopologyUnknownNode && b->numa_node != kTopologyUnknownNode)
    {
        const u8 d = acpi::slit::SlitDistance(a->numa_node, b->numa_node);
        if (d > kTopologyLocalDistance)
        {
            return d;
        }
        if (a->ccd_id != kTopologyUnknownSubdomain && b->ccd_id != kTopologyUnknownSubdomain && a->ccd_id != b->ccd_id)
        {
            return kTopologyCrossCcdDistance;
        }
        return d;
    }
    if (a->package_id != kTopologyUnknownPackage && b->package_id != kTopologyUnknownPackage)
    {
        if (a->package_id != b->package_id)
        {
            return kTopologyDefaultRemoteDistance;
        }
        if (a->ccd_id != kTopologyUnknownSubdomain && b->ccd_id != kTopologyUnknownSubdomain && a->ccd_id != b->ccd_id)
        {
            return kTopologyCrossCcdDistance;
        }
        return kTopologyLocalDistance;
    }
    return (a->cluster_id == b->cluster_id) ? kTopologyLocalDistance : kTopologyDefaultRemoteDistance;
}

} // namespace duetos::cpu
