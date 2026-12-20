#include "drivers/iommu/vtd_paging.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/vtd.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sync/spinlock.h"
#endif

namespace duetos::drivers::iommu::vtd_paging
{

namespace
{

constexpr u64 kAgaw39Limit = 1ULL << 39;
constexpr u64 kAgaw48Limit = 1ULL << 48;

constinit VtdPagingState g_state{};
constinit bool g_initialized = false;
#if !defined(DUETOS_HOST_TEST)
constinit VtdDeviceDomain g_domains[kMaxIsolatedDomains]{};
constinit sync::SpinLock g_vtd_paging_lock{};
#endif

inline bool OpsValid(const PageTableMemOps& ops)
{
    return ops.alloc_frame != nullptr && ops.phys_to_virt != nullptr;
}

inline bool PhysOpsValid(const PageTableMemOps& ops)
{
    return ops.phys_to_virt != nullptr;
}

void ZeroPage(const PageTableMemOps& ops, u64 phys)
{
    auto* p = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, phys));
    for (u32 i = 0u; i < kTableEntries; ++i)
        p[i] = 0ULL;
}

inline u64 AgawLimit(u32 agaw_levels)
{
    return (agaw_levels == 4u) ? kAgaw48Limit : kAgaw39Limit;
}

inline u64 AgawCteField(u32 agaw_levels)
{
    return (agaw_levels == 4u) ? kCteHighAw4Level : kCteHighAw3Level;
}

inline u16 EncodeBdf(u8 bus, u8 dev, u8 func)
{
    return static_cast<u16>((static_cast<u16>(bus) << 8u) | (static_cast<u16>(dev & 0x1Fu) << 3u) |
                            static_cast<u16>(func & 0x7u));
}

::duetos::core::Result<u64> EnsureChildTable(const PageTableMemOps& ops, volatile u64* parent, u32 idx)
{
    const u64 entry = parent[idx];
    if ((entry & (kPteRead | kPteWrite)) != 0ULL)
    {
        if ((entry & kPtePageSize) != 0ULL)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
        return entry & kPhysAddrMask;
    }

    const u64 child_phys = ops.alloc_frame(ops.ctx);
    if (child_phys == 0ULL || (child_phys & 0xFFFULL) != 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};

    ZeroPage(ops, child_phys);
    parent[idx] = (child_phys & kPhysAddrMask) | kPteRead | kPteWrite;
    return child_phys;
}

::duetos::core::Result<void> MapLeafPage(const PageTableMemOps& ops, u64 slpt_root_phys, u32 agaw_levels, u64 iova,
                                         u64 phys, u64 page_size, bool read, bool write)
{
    if (!OpsValid(ops) || slpt_root_phys == 0ULL || (agaw_levels != 3u && agaw_levels != 4u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (iova >= AgawLimit(agaw_levels) || phys >= kIommuMaxPhys52)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u64 perm = (read ? kPteRead : 0ULL) | (write ? kPteWrite : 0ULL);
    if (perm == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u64 pdpt_phys = slpt_root_phys;
    if (agaw_levels == 4u)
    {
        const u32 pml4_idx = static_cast<u32>((iova >> 39u) & 0x1FFULL);
        auto* pml4 = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, slpt_root_phys));
        auto pdpt_r = EnsureChildTable(ops, pml4, pml4_idx);
        if (!pdpt_r.has_value())
            return ::duetos::core::Err{pdpt_r.error()};
        pdpt_phys = pdpt_r.value();
    }

    const u32 pdpt_idx = static_cast<u32>((iova >> 30u) & 0x1FFULL);
    auto* pdpt = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, pdpt_phys));
    if (page_size == kGiB)
    {
        pdpt[pdpt_idx] = (phys & ~(kGiB - 1ULL)) | perm | kPtePageSize;
        return {};
    }

    auto pd_r = EnsureChildTable(ops, pdpt, pdpt_idx);
    if (!pd_r.has_value())
        return ::duetos::core::Err{pd_r.error()};
    const u64 pd_phys = pd_r.value();

    const u32 pd_idx = static_cast<u32>((iova >> 21u) & 0x1FFULL);
    auto* pd = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, pd_phys));
    if (page_size == kMiB2)
    {
        pd[pd_idx] = (phys & ~(kMiB2 - 1ULL)) | perm | kPtePageSize;
        return {};
    }

    if (page_size != kPageBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    auto pt_r = EnsureChildTable(ops, pd, pd_idx);
    if (!pt_r.has_value())
        return ::duetos::core::Err{pt_r.error()};
    const u64 pt_phys = pt_r.value();

    const u32 pt_idx = static_cast<u32>((iova >> 12u) & 0x1FFULL);
    auto* pt = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, pt_phys));
    pt[pt_idx] = (phys & kPhysAddrMask) | perm;
    return {};
}

bool UnmapPage4K(const PageTableMemOps& ops, u64 slpt_root_phys, u32 agaw_levels, u64 iova)
{
    if (!PhysOpsValid(ops) || slpt_root_phys == 0ULL || iova >= AgawLimit(agaw_levels))
        return false;

    u64 pdpt_phys = slpt_root_phys;
    if (agaw_levels == 4u)
    {
        const u32 pml4_idx = static_cast<u32>((iova >> 39u) & 0x1FFULL);
        const auto* pml4 = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, slpt_root_phys));
        const u64 pml4e = pml4[pml4_idx];
        if ((pml4e & (kPteRead | kPteWrite)) == 0ULL)
            return false;
        pdpt_phys = pml4e & kPhysAddrMask;
    }

    const u32 pdpt_idx = static_cast<u32>((iova >> 30u) & 0x1FFULL);
    const auto* pdpt = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pdpt_phys));
    const u64 pdpte = pdpt[pdpt_idx];
    if ((pdpte & (kPteRead | kPteWrite)) == 0ULL || (pdpte & kPtePageSize) != 0ULL)
        return false;

    const u64 pd_phys = pdpte & kPhysAddrMask;
    const u32 pd_idx = static_cast<u32>((iova >> 21u) & 0x1FFULL);
    const auto* pd = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pd_phys));
    const u64 pde = pd[pd_idx];
    if ((pde & (kPteRead | kPteWrite)) == 0ULL || (pde & kPtePageSize) != 0ULL)
        return false;

    const u64 pt_phys = pde & kPhysAddrMask;
    const u32 pt_idx = static_cast<u32>((iova >> 12u) & 0x1FFULL);
    auto* pt = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, pt_phys));
    const bool was_present = (pt[pt_idx] & (kPteRead | kPteWrite)) != 0ULL;
    pt[pt_idx] = 0ULL;
    return was_present;
}

#if !defined(DUETOS_HOST_TEST)
u64 KernelAllocFrame(void*)
{
    auto r = mm::AllocateFrame();
    if (!r)
        return 0ULL;
    return r.value();
}

void KernelFreeFrame(void*, u64 phys)
{
    if (phys != 0ULL)
        mm::FreeFrame(phys);
}

void* KernelPhysToVirt(void*, u64 phys)
{
    return mm::PhysToVirt(phys);
}

PageTableMemOps KernelMemOps()
{
    PageTableMemOps ops{};
    ops.alloc_frame = &KernelAllocFrame;
    ops.free_frame = &KernelFreeFrame;
    ops.phys_to_virt = &KernelPhysToVirt;
    ops.ctx = nullptr;
    return ops;
}

PageTableMemOps KernelPhysOnlyOps()
{
    PageTableMemOps ops{};
    ops.alloc_frame = nullptr;
    ops.free_frame = nullptr;
    ops.phys_to_virt = &KernelPhysToVirt;
    ops.ctx = nullptr;
    return ops;
}

// Bounded pre-allocated frame pool so mm::AllocateFrame() / mm::FreeFrame()
// NEVER execute while holding g_vtd_paging_lock.
struct PreallocFramePool
{
    static constexpr u32 kCapacity = 64u;
    u64 frames[kCapacity]{};
    u32 count = 0u;
    u32 used = 0u;

    bool Reserve(u32 needed)
    {
        if (needed > kCapacity)
            return false;
        while (count < needed)
        {
            auto r = mm::AllocateFrame();
            if (!r)
            {
                ReleaseUnused();
                return false;
            }
            frames[count++] = r.value();
        }
        return true;
    }

    void ReleaseUnused()
    {
        while (count > used)
        {
            --count;
            if (frames[count] != 0ULL)
            {
                mm::FreeFrame(frames[count]);
                frames[count] = 0ULL;
            }
        }
    }

    static u64 PopFrame(void* ctx)
    {
        auto* self = static_cast<PreallocFramePool*>(ctx);
        if (self == nullptr || self->used >= self->count)
            return 0ULL;
        return self->frames[self->used++];
    }

    static void NoopFree(void*, u64) {}

    PageTableMemOps Ops()
    {
        PageTableMemOps ops{};
        ops.alloc_frame = &PreallocFramePool::PopFrame;
        ops.free_frame = &PreallocFramePool::NoopFree;
        ops.phys_to_virt = &KernelPhysToVirt;
        ops.ctx = this;
        return ops;
    }
};

u32 ComputeMapFramesNeeded(u64 iova, u32 page_count, u32 agaw_levels)
{
    if (page_count == 0u || (iova & 0xFFFULL) != 0ULL)
        return 0u;
    const u64 bytes = static_cast<u64>(page_count) * kPageBytes;
    const u64 limit = AgawLimit(agaw_levels);
    if (iova > limit || bytes > (limit - iova))
        return 0u;
    const u64 last = iova + bytes - kPageBytes;
    const u64 pt_n = ((last >> 21u) - (iova >> 21u)) + 1ULL;
    const u64 pd_n = ((last >> 30u) - (iova >> 30u)) + 1ULL;
    const u64 pdpt_n = (agaw_levels == 4u) ? (((last >> 39u) - (iova >> 39u)) + 1ULL) : 0ULL;
    const u64 total = pt_n + pd_n + pdpt_n;
    return (total > PreallocFramePool::kCapacity) ? (PreallocFramePool::kCapacity + 1u) : static_cast<u32>(total);
}

u32 ComputeUnityFramesNeeded(const UnityRange* regions, u32 count, u32 agaw_levels)
{
    u64 total = 0ULL;
    const u64 limit = AgawLimit(agaw_levels);
    for (u32 i = 0u; i < count; ++i)
    {
        if (regions[i].phys_end <= regions[i].phys_start || regions[i].phys_end > limit)
            continue;
        const u64 s = regions[i].phys_start;
        const u64 last = regions[i].phys_end - kPageBytes;
        const u64 pdpt_n = (agaw_levels == 4u) ? (((last >> 39u) - (s >> 39u)) + 1ULL) : 0ULL;
        const u64 gib_spans = ((last >> 30u) - (s >> 30u)) + 1ULL;
        const u64 pd_n = (gib_spans > 2ULL) ? 2ULL : gib_spans;
        const u64 mib2_spans = ((last >> 21u) - (s >> 21u)) + 1ULL;
        const u64 pt_n = (mib2_spans > 2ULL) ? 2ULL : mib2_spans;
        total += pdpt_n + pd_n + pt_n;
        if (total > PreallocFramePool::kCapacity)
            return PreallocFramePool::kCapacity + 1u;
    }
    return static_cast<u32>(total);
}

u32 CollectKernelUnityRegions(UnityRange* out, u32 capacity)
{
    u32 count = DmarCollectUnityRegions(out, capacity);
    if (count < capacity)
        count += IommuCopyCriticalUnityRanges(out + count, capacity - count);
    return count;
}
#endif

// Ensure Root[bus] points at a context table owned by `bus` alone, cloning
// the shared table on the first split. `root_changed` reports whether the
// root entry was rewritten (the caller's flush must then be global).
::duetos::core::Result<u64> SplitBusContextTable(const PageTableMemOps& ops, const VtdPagingState& state, u8 bus,
                                                 bool* root_changed)
{
    *root_changed = false;
    auto* root = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, state.root_table_phys));
    const u64 rte_lo = root[static_cast<u32>(bus) * 2u + 0u];
    const u64 bus_ctx_phys = rte_lo & kPhysAddrMask;
    if ((rte_lo & kRteLowPresent) != 0ULL && bus_ctx_phys != 0ULL && bus_ctx_phys != state.context_table_phys)
        return bus_ctx_phys;
    if (ops.alloc_frame == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    const u64 new_ctx_phys = ops.alloc_frame(ops.ctx);
    if (new_ctx_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    const auto* shared_ctx = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, state.context_table_phys));
    auto* new_ctx = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, new_ctx_phys));
    for (u32 i = 0u; i < kContextTableEntries * 2u; ++i)
        new_ctx[i] = shared_ctx[i];

    root[static_cast<u32>(bus) * 2u + 0u] = kRteLowPresent | (new_ctx_phys & kPhysAddrMask);
    root[static_cast<u32>(bus) * 2u + 1u] = 0ULL;
    *root_changed = true;
    return new_ctx_phys;
}

bool DomainIdQuarantined(const VtdPagingState& state, u16 did)
{
    const u32 n =
        (state.quarantined_count < kMaxQuarantinedDomainIds) ? state.quarantined_count : kMaxQuarantinedDomainIds;
    for (u32 i = 0u; i < n; ++i)
    {
        if (state.quarantined_dids[i] == did)
            return true;
    }
    return false;
}

// Round-robin isolated domain id below the CAP.ND limit: an id freed by a
// destroy is reused only after every other id in the space was offered, and
// quarantined ids never are. 0 = exhausted.
u16 AllocIsolatedDomainId(VtdPagingState& state, const VtdDeviceDomain* domains, u32 max_domains)
{
    const u32 limit = (state.did_limit == 0u || state.did_limit > kDomainIdSpace) ? kDomainIdSpace : state.did_limit;
    if (limit <= kFirstIsolatedDomainId || state.quarantined_count > kMaxQuarantinedDomainIds)
        return 0u;
    const u32 span = limit - kFirstIsolatedDomainId;
    u32 cand =
        (state.next_did >= kFirstIsolatedDomainId && state.next_did < limit) ? state.next_did : kFirstIsolatedDomainId;
    for (u32 probe = 0u; probe < span; ++probe)
    {
        const u16 did = static_cast<u16>(cand);
        cand = (cand + 1u >= limit) ? kFirstIsolatedDomainId : cand + 1u;
        if (DomainIdQuarantined(state, did))
            continue;
        bool in_use = false;
        for (u32 i = 0u; i < max_domains; ++i)
        {
            if (domains[i].active && domains[i].domain_id == did)
            {
                in_use = true;
                break;
            }
        }
        if (in_use)
            continue;
        state.next_did = static_cast<u16>(cand);
        return did;
    }
    return 0u;
}

} // namespace

::duetos::core::Result<void> VtdMapIdentityRangeWithOps(const PageTableMemOps& ops, u64 slpt_root_phys, u32 agaw_levels,
                                                        u64 phys_start, u64 phys_end, bool read, bool write,
                                                        bool allow_1g, bool allow_2m)
{
    if (!OpsValid(ops) || slpt_root_phys == 0ULL || (agaw_levels != 3u && agaw_levels != 4u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (phys_end <= phys_start || (phys_start & 0xFFFULL) != 0ULL || (phys_end & 0xFFFULL) != 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (phys_end > AgawLimit(agaw_levels) || phys_end > kIommuMaxPhys52)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u64 cur = phys_start;
    while (cur < phys_end)
    {
        const u64 rem = phys_end - cur;
        u64 step = kPageBytes;
        if (allow_1g && (cur & (kGiB - 1ULL)) == 0ULL && rem >= kGiB)
            step = kGiB;
        else if (allow_2m && (cur & (kMiB2 - 1ULL)) == 0ULL && rem >= kMiB2)
            step = kMiB2;

        auto r = MapLeafPage(ops, slpt_root_phys, agaw_levels, cur, cur, step, read, write);
        if (!r.has_value())
            return r;
        cur += step;
    }
    return {};
}

::duetos::core::Result<VtdPagingState> VtdPagingBuildWithOps(const PageTableMemOps& ops,
                                                             const VtdPagingBuildConfig& cfg)
{
    if (!OpsValid(ops))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    // Without SLLPS 1 GiB the base identity window needs 2 MiB leaves; with neither
    // the window would need 512 GiB of 4 KiB leaves (1 GiB of tables). Fail closed
    // before allocating anything.
    if (!cfg.hw_supports_1g && !cfg.hw_supports_2m)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    UnityRange merged[kMaxMergeUnityInputs]{};
    const u32 merged_count =
        (cfg.unity_regions != nullptr && cfg.unity_region_count > 0u)
            ? MergeUnityRegions(cfg.unity_regions, cfg.unity_region_count, merged, kMaxMergeUnityInputs)
            : 0u;

    bool has_high_unity = false;
    for (u32 i = 0u; i < merged_count; ++i)
    {
        if (merged[i].phys_end > kIdentityWindow512GiB)
        {
            has_high_unity = true;
            break;
        }
    }

    u32 agaw_levels = 3u;
    if (has_high_unity && cfg.hw_supports_48bit)
    {
        agaw_levels = 4u;
    }
    else if (!cfg.hw_supports_39bit && cfg.hw_supports_48bit)
    {
        agaw_levels = 4u;
    }
    else if (cfg.hw_supports_39bit)
    {
        agaw_levels = 3u;
    }
    else
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    const u64 root_phys = ops.alloc_frame(ops.ctx);
    if (root_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};

    const u64 ctx_phys = ops.alloc_frame(ops.ctx);
    if (ctx_phys == 0ULL)
    {
        if (ops.free_frame != nullptr)
            ops.free_frame(ops.ctx, root_phys);
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    }

    const u64 pdpt_phys = ops.alloc_frame(ops.ctx);
    if (pdpt_phys == 0ULL)
    {
        if (ops.free_frame != nullptr)
        {
            ops.free_frame(ops.ctx, ctx_phys);
            ops.free_frame(ops.ctx, root_phys);
        }
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    }

    u64 pml4_phys = 0ULL;
    if (agaw_levels == 4u)
    {
        pml4_phys = ops.alloc_frame(ops.ctx);
        if (pml4_phys == 0ULL)
        {
            if (ops.free_frame != nullptr)
            {
                ops.free_frame(ops.ctx, pdpt_phys);
                ops.free_frame(ops.ctx, ctx_phys);
                ops.free_frame(ops.ctx, root_phys);
            }
            return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
        }
        ZeroPage(ops, pml4_phys);
    }

    ZeroPage(ops, root_phys);
    ZeroPage(ops, ctx_phys);
    ZeroPage(ops, pdpt_phys);

    // Base PDPT: identity map of [0, 512 GiB). A level-3 PS leaf (1 GiB) is
    // reserved unless every unit reports SLLPS 1 GiB support
    // (VtdAllIommusSupport1G): DMA would fault once translation is on. Without
    // it the base window is built from 2 MiB leaves instead (one PD page per
    // GiB); a failure releases every table built so far.
    auto* pdpt = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, pdpt_phys));
    if (cfg.hw_supports_1g)
    {
        for (u32 i = 0u; i < kPdptEntries; ++i)
        {
            const u64 leaf_base = static_cast<u64>(i) * kGiB;
            pdpt[i] = leaf_base | kPteRead | kPteWrite | kPtePageSize;
        }
    }
    else
    {
        auto base_r = VtdMapIdentityRangeWithOps(ops, pdpt_phys, 3u, 0ULL, kIdentityWindow512GiB, true, true, false,
                                                 cfg.hw_supports_2m);
        if (!base_r.has_value())
        {
            if (ops.free_frame != nullptr)
            {
                for (u32 i = 0u; i < kPdptEntries; ++i)
                {
                    const u64 e = pdpt[i];
                    if ((e & (kPteRead | kPteWrite)) != 0ULL && (e & kPtePageSize) == 0ULL)
                        ops.free_frame(ops.ctx, e & kPhysAddrMask);
                }
                ops.free_frame(ops.ctx, pdpt_phys);
                ops.free_frame(ops.ctx, ctx_phys);
                ops.free_frame(ops.ctx, root_phys);
                if (pml4_phys != 0ULL)
                    ops.free_frame(ops.ctx, pml4_phys);
            }
            return ::duetos::core::Err{base_r.error()};
        }
    }

    u32 high_mapped = 0u;
    const u64 default_slpt_root = (agaw_levels == 4u) ? pml4_phys : pdpt_phys;
    if (agaw_levels == 4u)
    {
        auto* pml4 = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, pml4_phys));
        pml4[0] = (pdpt_phys & kPhysAddrMask) | kPteRead | kPteWrite;

        for (u32 i = 0u; i < merged_count; ++i)
        {
            if (merged[i].phys_end <= kIdentityWindow512GiB)
                continue;
            const u64 hi_start =
                (merged[i].phys_start > kIdentityWindow512GiB) ? merged[i].phys_start : kIdentityWindow512GiB;
            const u64 hi_end = (merged[i].phys_end < kAgaw48Limit) ? merged[i].phys_end : kAgaw48Limit;
            if (hi_end <= hi_start)
                continue;
            auto map_r = VtdMapIdentityRangeWithOps(ops, pml4_phys, 4u, hi_start, hi_end, merged[i].read,
                                                    merged[i].write, cfg.hw_supports_1g, cfg.hw_supports_2m);
            if (!map_r.has_value())
                return ::duetos::core::Err{map_r.error()};
            ++high_mapped;
        }
    }

    const bool use_hw_pt = (cfg.policy == IommuPolicyMode::Passthrough) && cfg.hw_supports_pt;
    const bool pt_fallback = (cfg.policy == IommuPolicyMode::Passthrough) && !cfg.hw_supports_pt;

    // Strict unity-only default (DP-20): the identity tree built above
    // becomes the legacy-identity domain, and the default domain gets a
    // fresh root holding only the merged unity regions.
    const bool unity_only = cfg.strict_unity_only && cfg.policy == IommuPolicyMode::Strict;
    const u64 identity_root = default_slpt_root;
    u64 active_default_root = identity_root;
    if (unity_only)
    {
        const u64 unity_root = ops.alloc_frame(ops.ctx);
        if (unity_root == 0ULL)
            return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
        ZeroPage(ops, unity_root);
        const u64 limit = AgawLimit(agaw_levels);
        for (u32 i = 0u; i < merged_count; ++i)
        {
            if (merged[i].phys_start >= limit)
                continue;
            const u64 end = (merged[i].phys_end < limit) ? merged[i].phys_end : limit;
            auto map_r =
                VtdMapIdentityRangeWithOps(ops, unity_root, agaw_levels, merged[i].phys_start, end, merged[i].read,
                                           merged[i].write, cfg.hw_supports_1g, cfg.hw_supports_2m);
            if (!map_r.has_value())
                return ::duetos::core::Err{map_r.error()};
        }
        active_default_root = unity_root;
    }

    const u64 cte_tt = use_hw_pt ? kCteLowTtPassThrough : kCteLowTtUntranslatedSlpt;
    const u64 cte_slpt = use_hw_pt ? 0ULL : (active_default_root & kPhysAddrMask);
    const u64 cte_lo = kCteLowPresent | cte_tt | cte_slpt;
    const u64 cte_hi = AgawCteField(agaw_levels) | (static_cast<u64>(kDefaultSharedDomainId) << kCteHighDomainShift);

    auto* ctx = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, ctx_phys));
    for (u32 i = 0u; i < kContextTableEntries; ++i)
    {
        ctx[i * 2u + 0u] = cte_lo;
        ctx[i * 2u + 1u] = cte_hi;
    }

    auto* root = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, root_phys));
    for (u32 i = 0u; i < kRootTableEntries; ++i)
    {
        root[i * 2u + 0u] = kRteLowPresent | (ctx_phys & kPhysAddrMask);
        root[i * 2u + 1u] = 0ULL;
    }

    VtdPagingState st{};
    st.root_table_phys = root_phys;
    st.context_table_phys = ctx_phys;
    st.pdpt_phys = pdpt_phys;
    st.agaw_levels = agaw_levels;
    st.pml4_phys = pml4_phys;
    st.default_slpt_root = active_default_root;
    st.passthrough_hw = use_hw_pt;
    st.passthrough_fallback_identity = pt_fallback;
    st.unity_region_count = merged_count;
    st.high_unity_region_count = high_mapped;
    st.default_unity_only = unity_only;
    st.legacy_slpt_root = unity_only ? identity_root : 0ULL;
    st.did_limit =
        (cfg.domain_id_limit == 0u || cfg.domain_id_limit > kDomainIdSpace) ? kDomainIdSpace : cfg.domain_id_limit;
    st.next_did = kFirstIsolatedDomainId;
    st.quarantined_count = 0u;
    st.hw_supports_1g = cfg.hw_supports_1g;
    st.hw_supports_2m = cfg.hw_supports_2m;
    return st;
}

::duetos::core::Result<u64> VtdWalkRootWithOps(const PageTableMemOps& ops, u64 slpt_phys, u32 levels, u64 iova,
                                               bool require_write)
{
    if (!PhysOpsValid(ops) || slpt_phys == 0ULL || (levels != 3u && levels != 4u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (iova >= AgawLimit(levels))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    // 3. Optional level-4 PML4 walk.
    u64 pdpt_phys = slpt_phys;
    if (levels == 4u)
    {
        const u32 pml4_idx = static_cast<u32>((iova >> 39u) & 0x1FFULL);
        const auto* pml4 = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, slpt_phys));
        const u64 pml4e = pml4[pml4_idx];
        if ((pml4e & (kPteRead | kPteWrite)) == 0ULL)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        if ((pml4e & kPteRead) == 0ULL || (require_write && (pml4e & kPteWrite) == 0ULL))
            return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
        pdpt_phys = pml4e & kPhysAddrMask;
    }

    // 4. Level-3 PDPT walk (1 GiB leaf or pointer to PD).
    const u32 pdpt_idx = static_cast<u32>((iova >> 30u) & 0x1FFULL);
    const auto* pdpt = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pdpt_phys));
    const u64 pdpte = pdpt[pdpt_idx];
    if ((pdpte & (kPteRead | kPteWrite)) == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if ((pdpte & kPteRead) == 0ULL || (require_write && (pdpte & kPteWrite) == 0ULL))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
    if ((pdpte & kPtePageSize) != 0ULL)
    {
        const u64 leaf_base = pdpte & ~(kGiB - 1ULL);
        return leaf_base + (iova & (kGiB - 1ULL));
    }

    // 5. Level-2 PD walk (2 MiB leaf or pointer to PT).
    const u64 pd_phys = pdpte & kPhysAddrMask;
    const u32 pd_idx = static_cast<u32>((iova >> 21u) & 0x1FFULL);
    const auto* pd = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pd_phys));
    const u64 pde = pd[pd_idx];
    if ((pde & (kPteRead | kPteWrite)) == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if ((pde & kPteRead) == 0ULL || (require_write && (pde & kPteWrite) == 0ULL))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
    if ((pde & kPtePageSize) != 0ULL)
    {
        const u64 leaf_base = pde & ~(kMiB2 - 1ULL);
        return leaf_base + (iova & (kMiB2 - 1ULL));
    }

    // 6. Level-1 PT walk (4 KiB leaf).
    const u64 pt_phys = pde & kPhysAddrMask;
    const u32 pt_idx = static_cast<u32>((iova >> 12u) & 0x1FFULL);
    const auto* pt = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pt_phys));
    const u64 pte = pt[pt_idx];
    if ((pte & (kPteRead | kPteWrite)) == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if ((pte & kPteRead) == 0ULL || (require_write && (pte & kPteWrite) == 0ULL))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};

    return (pte & kPhysAddrMask) + (iova & (kPageBytes - 1ULL));
}

::duetos::core::Result<u64> VtdWalkWithOps(const PageTableMemOps& ops, const VtdPagingState& state, u8 bus, u8 dev,
                                           u8 func, u64 iova, bool require_write)
{
    if (!PhysOpsValid(ops) || state.root_table_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (dev >= 32u || func >= 8u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    // 1. Root[bus] -> Context table.
    const auto* root = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, state.root_table_phys));
    const u64 rte_lo = root[static_cast<u32>(bus) * 2u + 0u];
    if ((rte_lo & kRteLowPresent) == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    const u64 ctx_phys = rte_lo & kPhysAddrMask;

    // 2. Context[(dev<<3)|func] -> TT, AW, SLPT root.
    const u32 ctx_idx = (static_cast<u32>(dev) << 3u) | static_cast<u32>(func);
    const auto* ctx = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, ctx_phys));
    const u64 cte_lo = ctx[ctx_idx * 2u + 0u];
    const u64 cte_hi = ctx[ctx_idx * 2u + 1u];
    if ((cte_lo & kCteLowPresent) == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};

    // Hardware pass-through CTE (TT = 0b10) bypasses SLPT walk.
    if ((cte_lo & kCteLowTtMask) == kCteLowTtPassThrough)
        return iova;

    const u64 aw = cte_hi & 0x7ULL;
    u32 levels = 0u;
    if (aw == kCteHighAw3Level)
        levels = 3u;
    else if (aw == kCteHighAw4Level)
        levels = 4u;
    else
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    if (iova >= AgawLimit(levels))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u64 slpt_phys = cte_lo & kPhysAddrMask;
    if (slpt_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};

    return VtdWalkRootWithOps(ops, slpt_phys, levels, iova, require_write);
}

::duetos::core::Result<u16> VtdAssignDeviceDomainWithOps(const PageTableMemOps& ops, VtdPagingState& state,
                                                         VtdDeviceDomain* domains, u32 max_domains, u16 segment, u8 bus,
                                                         u8 dev, u8 func, const UnityRange* all_unity,
                                                         u32 all_unity_count, VtdContextChange* change_out)
{
    if (!OpsValid(ops) || state.root_table_phys == 0ULL || domains == nullptr || max_domains == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (dev >= 32u || func >= 8u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u16 bdf = EncodeBdf(bus, dev, func);

    // Idempotent if this device already owns an isolated domain.
    u32 free_slot = max_domains;
    for (u32 i = 0u; i < max_domains; ++i)
    {
        if (domains[i].active)
        {
            if (domains[i].segment == segment && domains[i].bdf == bdf)
            {
                if (change_out != nullptr)
                    *change_out = domains[i].attach_change;
                return domains[i].domain_id;
            }
        }
        else if (free_slot == max_domains)
        {
            free_slot = i;
        }
    }
    if (free_slot == max_domains)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};

    // Collect and validate matching RMRR + critical unity regions BEFORE allocating/switching.
    UnityRange dev_unity[kMaxDeviceUnityRegions]{};
    const u32 dev_unity_count = (all_unity != nullptr && all_unity_count > 0u)
                                    ? FilterAndMergeUnityRegionsForDevice(all_unity, all_unity_count, segment, bdf,
                                                                          dev_unity, kMaxDeviceUnityRegions)
                                    : 0u;

    const u64 limit = AgawLimit(state.agaw_levels);
    for (u32 i = 0u; i < dev_unity_count; ++i)
    {
        if (dev_unity[i].phys_end > limit)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    // Allocate dedicated SLPT root frame for the isolated domain.
    const u64 iso_root_phys = ops.alloc_frame(ops.ctx);
    if (iso_root_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    ZeroPage(ops, iso_root_phys);

    // Pre-map all matching unity regions into the isolated SLPT so firmware/GOP/xHCI
    // DMA never faults at the moment the CTE switches over.
    for (u32 i = 0u; i < dev_unity_count; ++i)
    {
        auto map_r = VtdMapIdentityRangeWithOps(ops, iso_root_phys, state.agaw_levels, dev_unity[i].phys_start,
                                                dev_unity[i].phys_end, dev_unity[i].read, dev_unity[i].write,
                                                state.hw_supports_1g, state.hw_supports_2m);
        if (!map_r.has_value())
        {
            VtdFreeSlptTreeWithOps(ops, iso_root_phys, state.agaw_levels);
            return ::duetos::core::Err{map_r.error()};
        }
    }

    // Pick the domain id before touching any table so exhaustion of the
    // CAP.ND space (or a full quarantine) leaves everything unchanged.
    const u16 dom_id = AllocIsolatedDomainId(state, domains, max_domains);
    if (dom_id == 0u)
    {
        VtdFreeSlptTreeWithOps(ops, iso_root_phys, state.agaw_levels);
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    }

    // Ensure Root[bus] points to a dedicated per-bus context table (clone shared CTEs on first split).
    bool root_entry_changed = false;
    auto split_r = SplitBusContextTable(ops, state, bus, &root_entry_changed);
    if (!split_r.has_value())
    {
        VtdFreeSlptTreeWithOps(ops, iso_root_phys, state.agaw_levels);
        return ::duetos::core::Err{split_r.error()};
    }
    const u64 bus_ctx_phys = split_r.value();

    const u32 ctx_idx = (static_cast<u32>(dev) << 3u) | static_cast<u32>(func);
    auto* bus_ctx = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, bus_ctx_phys));

    // Record the outgoing entry: the context cache tags it with the OLD DID,
    // so only a device-selective flush on that DID (or a global one) drops it.
    const u64 old_cte_lo = bus_ctx[ctx_idx * 2u + 0u];
    const u64 old_cte_hi = bus_ctx[ctx_idx * 2u + 1u];
    VtdContextChange change{};
    change.source_id = bdf;
    change.old_present = (old_cte_lo & kCteLowPresent) != 0ULL;
    change.old_domain_id = static_cast<u16>((old_cte_hi >> kCteHighDomainShift) & 0xFFFFULL);
    change.new_domain_id = dom_id;
    change.root_entry_changed = root_entry_changed;

    // Present -> present with a new SSPTPTR and DID: two 8-byte stores could
    // expose (new root, old DID) to a concurrent hardware fetch and tag the
    // isolated tables' translations with the shared DID. Go through
    // not-present instead (Sec. 6.2.2.1 requires each intermediate state to be
    // self-consistent). Volatile stores keep program order; x86 TSO keeps it
    // for the coherent hardware walker.
    bus_ctx[ctx_idx * 2u + 0u] = 0ULL;
    bus_ctx[ctx_idx * 2u + 1u] = AgawCteField(state.agaw_levels) | (static_cast<u64>(dom_id) << kCteHighDomainShift);
    bus_ctx[ctx_idx * 2u + 0u] = kCteLowPresent | kCteLowTtUntranslatedSlpt | (iso_root_phys & kPhysAddrMask);

    VtdDeviceDomain& slot = domains[free_slot];
    slot = VtdDeviceDomain{};
    slot.active = true;
    slot.segment = segment;
    slot.bdf = bdf;
    slot.domain_id = dom_id;
    slot.slpt_root_phys = iso_root_phys;
    slot.agaw_levels = state.agaw_levels;
    slot.unity_count = dev_unity_count;
    for (u32 i = 0u; i < dev_unity_count; ++i)
        slot.unity_regions[i] = dev_unity[i];
    slot.mapped_page_count = 0u;
    slot.attach_change = change;
    if (change_out != nullptr)
        *change_out = change;

    return dom_id;
}

::duetos::core::Result<void> VtdAssignLegacyIdentityWithOps(const PageTableMemOps& ops, VtdPagingState& state, u8 bus,
                                                            u8 dev, u8 func, VtdContextChange* change_out)
{
    if (!OpsValid(ops) || state.root_table_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (dev >= 32u || func >= 8u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!state.default_unity_only || state.legacy_slpt_root == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    bool root_entry_changed = false;
    auto split_r = SplitBusContextTable(ops, state, bus, &root_entry_changed);
    if (!split_r.has_value())
        return ::duetos::core::Err{split_r.error()};
    auto* bus_ctx = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, split_r.value()));
    const u32 ctx_idx = (static_cast<u32>(dev) << 3u) | static_cast<u32>(func);

    const u64 old_cte_lo = bus_ctx[ctx_idx * 2u + 0u];
    const u64 old_cte_hi = bus_ctx[ctx_idx * 2u + 1u];
    VtdContextChange change{};
    change.source_id = EncodeBdf(bus, dev, func);
    change.old_present = (old_cte_lo & kCteLowPresent) != 0ULL;
    change.old_domain_id = static_cast<u16>((old_cte_hi >> kCteHighDomainShift) & 0xFFFFULL);
    change.new_domain_id = kLegacyIdentityDomainId;
    change.root_entry_changed = root_entry_changed;

    // Same not-present transition as the isolated assign (Sec. 6.2.2.1).
    bus_ctx[ctx_idx * 2u + 0u] = 0ULL;
    bus_ctx[ctx_idx * 2u + 1u] =
        AgawCteField(state.agaw_levels) | (static_cast<u64>(kLegacyIdentityDomainId) << kCteHighDomainShift);
    bus_ctx[ctx_idx * 2u + 0u] = kCteLowPresent | kCteLowTtUntranslatedSlpt | (state.legacy_slpt_root & kPhysAddrMask);
    if (change_out != nullptr)
        *change_out = change;
    return {};
}

::duetos::core::Result<void> VtdSetContextFpdWithOps(const PageTableMemOps& ops, VtdPagingState& state, u8 bus, u8 dev,
                                                     u8 func, VtdContextChange* change_out)
{
    if (!OpsValid(ops) || state.root_table_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (dev >= 32u || func >= 8u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    bool root_entry_changed = false;
    auto split_r = SplitBusContextTable(ops, state, bus, &root_entry_changed);
    if (!split_r.has_value())
        return ::duetos::core::Err{split_r.error()};
    auto* bus_ctx = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, split_r.value()));
    const u32 ctx_idx = (static_cast<u32>(dev) << 3u) | static_cast<u32>(func);
    const u64 lo = bus_ctx[ctx_idx * 2u + 0u];
    if ((lo & kCteLowPresent) == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    const u16 did = static_cast<u16>((bus_ctx[ctx_idx * 2u + 1u] >> kCteHighDomainShift) & 0xFFFFULL);

    // A single 8-byte store of the low qword: translation fields unchanged,
    // only FPD flips, so no intermediate state is inconsistent.
    bus_ctx[ctx_idx * 2u + 0u] = lo | kCteLowFpd;

    VtdContextChange change{};
    change.source_id = EncodeBdf(bus, dev, func);
    change.old_present = true;
    change.old_domain_id = did;
    change.new_domain_id = did;
    change.root_entry_changed = root_entry_changed;
    if (change_out != nullptr)
        *change_out = change;
    return {};
}

bool VtdQuarantineDomainId(VtdPagingState& state, u16 domain_id)
{
    if (DomainIdQuarantined(state, domain_id))
        return true;
    if (state.quarantined_count >= kMaxQuarantinedDomainIds)
    {
        // Cannot remember another poisoned id: refuse every future
        // allocation rather than risk reusing it (AllocIsolatedDomainId).
        state.quarantined_count = kMaxQuarantinedDomainIds + 1u;
        return false;
    }
    state.quarantined_dids[state.quarantined_count++] = domain_id;
    return true;
}

::duetos::core::Result<void> VtdMapDevicePagesWithOps(const PageTableMemOps& ops, VtdDeviceDomain& domain, u64 iova,
                                                      u64 phys, u32 page_count, bool read, bool write)
{
    if (!OpsValid(ops) || !domain.active || domain.slpt_root_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (page_count == 0u || (iova & 0xFFFULL) != 0ULL || (phys & 0xFFFULL) != 0ULL || (!read && !write))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u64 bytes = static_cast<u64>(page_count) * kPageBytes;
    const u64 limit = AgawLimit(domain.agaw_levels);
    if (iova > limit || bytes > (limit - iova) || phys > kIommuMaxPhys52 || bytes > (kIommuMaxPhys52 - phys))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    // Preserve RMRR/critical unity regions: fail closed if caller attempts to overwrite them.
    if (UnityRegionsOverlapSpan(domain.unity_regions, domain.unity_count, iova, iova + bytes))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};

    for (u32 i = 0u; i < page_count; ++i)
    {
        const u64 off = static_cast<u64>(i) * kPageBytes;
        auto r = MapLeafPage(ops, domain.slpt_root_phys, domain.agaw_levels, iova + off, phys + off, kPageBytes, read,
                             write);
        if (!r.has_value())
        {
            // Roll back all pages mapped earlier in this call so a partial map never leaks.
            for (u32 k = 0u; k < i; ++k)
            {
                const u64 rollback_off = static_cast<u64>(k) * kPageBytes;
                (void)UnmapPage4K(ops, domain.slpt_root_phys, domain.agaw_levels, iova + rollback_off);
            }
            return r;
        }
    }
    domain.mapped_page_count += page_count;
    return {};
}

::duetos::core::Result<void> VtdUnmapDevicePagesWithOps(const PageTableMemOps& ops, VtdDeviceDomain& domain, u64 iova,
                                                        u32 page_count)
{
    if (!PhysOpsValid(ops) || !domain.active || domain.slpt_root_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (page_count == 0u || (iova & 0xFFFULL) != 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u64 bytes = static_cast<u64>(page_count) * kPageBytes;
    const u64 limit = AgawLimit(domain.agaw_levels);
    if (iova > limit || bytes > (limit - iova))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    // Fail closed before mutating any PTE if the unmap span touches a unity-protected region.
    if (UnityRegionsOverlapSpan(domain.unity_regions, domain.unity_count, iova, iova + bytes))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};

    u32 unmapped = 0u;
    for (u32 i = 0u; i < page_count; ++i)
    {
        const u64 off = static_cast<u64>(i) * kPageBytes;
        if (UnmapPage4K(ops, domain.slpt_root_phys, domain.agaw_levels, iova + off))
            ++unmapped;
    }
    if (domain.mapped_page_count >= unmapped)
        domain.mapped_page_count -= unmapped;
    else
        domain.mapped_page_count = 0u;
    return {};
}

void VtdFreeSlptTreeWithOps(const PageTableMemOps& ops, u64 slpt_root_phys, u32 agaw_levels)
{
    if (!PhysOpsValid(ops) || ops.free_frame == nullptr || slpt_root_phys == 0ULL)
        return;
    if (agaw_levels != 3u && agaw_levels != 4u)
        return;

    auto free_pdpt = [&](u64 pdpt_phys)
    {
        const auto* pdpt = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pdpt_phys));
        for (u32 i = 0u; i < kTableEntries; ++i)
        {
            const u64 pdpte = pdpt[i];
            if ((pdpte & (kPteRead | kPteWrite)) == 0ULL || (pdpte & kPtePageSize) != 0ULL)
                continue;
            const u64 pd_phys = pdpte & kPhysAddrMask;
            if (pd_phys == 0ULL)
                continue;

            const auto* pd = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pd_phys));
            for (u32 j = 0u; j < kTableEntries; ++j)
            {
                const u64 pde = pd[j];
                if ((pde & (kPteRead | kPteWrite)) == 0ULL || (pde & kPtePageSize) != 0ULL)
                    continue;
                const u64 pt_phys = pde & kPhysAddrMask;
                if (pt_phys != 0ULL)
                    ops.free_frame(ops.ctx, pt_phys);
            }
            ops.free_frame(ops.ctx, pd_phys);
        }
        ops.free_frame(ops.ctx, pdpt_phys);
    };

    if (agaw_levels == 4u)
    {
        const auto* pml4 = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, slpt_root_phys));
        for (u32 i = 0u; i < kTableEntries; ++i)
        {
            const u64 pml4e = pml4[i];
            if ((pml4e & (kPteRead | kPteWrite)) == 0ULL)
                continue;
            const u64 pdpt_phys = pml4e & kPhysAddrMask;
            if (pdpt_phys != 0ULL)
                free_pdpt(pdpt_phys);
        }
        ops.free_frame(ops.ctx, slpt_root_phys);
    }
    else
    {
        free_pdpt(slpt_root_phys);
    }
}

::duetos::core::Result<void> VtdDestroyDeviceDomainWithOps(const PageTableMemOps& ops, VtdPagingState& state,
                                                           VtdDeviceDomain* domains, u32 max_domains, u16 domain_id,
                                                           IommuDetachMode detach_mode, u64* detached_root_out,
                                                           u32* detached_agaw_out)
{
    if (detached_root_out != nullptr)
        *detached_root_out = 0ULL;
    if (detached_agaw_out != nullptr)
        *detached_agaw_out = 0u;
    if (!PhysOpsValid(ops) || state.root_table_phys == 0ULL || domains == nullptr || max_domains == 0u ||
        domain_id < kFirstIsolatedDomainId)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    VtdDeviceDomain* target = nullptr;
    for (u32 i = 0u; i < max_domains; ++i)
    {
        if (domains[i].active && domains[i].domain_id == domain_id)
        {
            target = &domains[i];
            break;
        }
    }
    if (target == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};

    const u8 bus = static_cast<u8>((target->bdf >> 8u) & 0xFFu);
    const u8 dev = static_cast<u8>((target->bdf >> 3u) & 0x1Fu);
    const u8 func = static_cast<u8>(target->bdf & 0x7u);
    const u32 ctx_idx = (static_cast<u32>(dev) << 3u) | static_cast<u32>(func);

    const auto* root = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, state.root_table_phys));
    const u64 rte_lo = root[static_cast<u32>(bus) * 2u + 0u];
    const u64 bus_ctx_phys = rte_lo & kPhysAddrMask;
    if ((rte_lo & kRteLowPresent) == 0ULL || bus_ctx_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    auto* bus_ctx = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, bus_ctx_phys));
    if (detach_mode == IommuDetachMode::FailClosed)
    {
        bus_ctx[ctx_idx * 2u + 0u] = 0ULL;
        bus_ctx[ctx_idx * 2u + 1u] = 0ULL;
    }
    else
    {
        if (state.context_table_phys != 0ULL)
        {
            const auto* shared_ctx =
                static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, state.context_table_phys));
            bus_ctx[ctx_idx * 2u + 0u] = shared_ctx[ctx_idx * 2u + 0u];
            bus_ctx[ctx_idx * 2u + 1u] = shared_ctx[ctx_idx * 2u + 1u];
        }
        else
        {
            const u64 cte_tt = state.passthrough_hw ? kCteLowTtPassThrough : kCteLowTtUntranslatedSlpt;
            const u64 cte_slpt = state.passthrough_hw ? 0ULL : (state.default_slpt_root & kPhysAddrMask);
            bus_ctx[ctx_idx * 2u + 0u] = kCteLowPresent | cte_tt | cte_slpt;
            bus_ctx[ctx_idx * 2u + 1u] =
                AgawCteField(state.agaw_levels) | (static_cast<u64>(kDefaultSharedDomainId) << kCteHighDomainShift);
        }
    }

    const u64 old_root = target->slpt_root_phys;
    const u32 old_agaw = target->agaw_levels;
    *target = VtdDeviceDomain{};

    if (detached_root_out != nullptr)
        *detached_root_out = old_root;
    if (detached_agaw_out != nullptr)
        *detached_agaw_out = old_agaw;

    if (ops.free_frame != nullptr && old_root != 0ULL)
        VtdFreeSlptTreeWithOps(ops, old_root, old_agaw);

    return {};
}

::duetos::core::Result<VtdPagingState> VtdPagingInit()
{
#if !defined(DUETOS_HOST_TEST)
    if (g_initialized)
        return g_state;

    UnityRange raw_unity[kMaxMergeUnityInputs]{};
    const u32 raw_unity_count = CollectKernelUnityRegions(raw_unity, kMaxMergeUnityInputs);

    VtdPagingBuildConfig cfg{};
    cfg.policy = IommuGetPolicyMode();
    if (VtdAvailable())
    {
        const u8 sagaw = VtdCommonSagawMask();
        cfg.hw_supports_pt = VtdAllIommusSupportPassthrough();
        cfg.hw_supports_39bit = (sagaw & (1u << 1u)) != 0u;
        cfg.hw_supports_48bit = (sagaw & (1u << 2u)) != 0u;
        cfg.hw_supports_1g = VtdAllIommusSupport1G();
        cfg.hw_supports_2m = VtdAllIommusSupport2M();
    }
    else
    {
        // Self-test fallback when no VT-d hardware is present.
        cfg.hw_supports_pt = false;
        cfg.hw_supports_39bit = true;
        cfg.hw_supports_48bit = false;
        cfg.hw_supports_1g = true;
        cfg.hw_supports_2m = true;
    }
    cfg.unity_regions = raw_unity;
    cfg.unity_region_count = raw_unity_count;
    // DP-20: a Strict kernel boot never identity-maps 512 GiB for devices no
    // driver claimed; unconverted drivers get the legacy identity domain.
    cfg.strict_unity_only = true;
    u32 did_limit = kDomainIdSpace;
    for (u32 i = 0u; i < VtdIommuCount(); ++i)
    {
        if (const VtdIommuInfo* info = VtdGetIommu(i); info != nullptr)
        {
            const u32 unit_limit = VtdDomainIdLimitFromCap(info->cap_raw);
            if (unit_limit < did_limit)
                did_limit = unit_limit;
        }
    }
    cfg.domain_id_limit = did_limit;

    auto built = VtdPagingBuildWithOps(KernelMemOps(), cfg);
    if (!built.has_value())
        return built;

    g_state = built.value();
    g_initialized = true;
    return g_state;
#else
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<VtdPagingState> VtdPagingGet()
{
    if (!g_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    return g_state;
}

::duetos::core::Result<u64> VtdWalk(u8 bus, u8 dev, u8 func, u64 iova)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    return VtdWalkWithOps(KernelMemOps(), g_state, bus, dev, func, iova, /*require_write=*/false);
#else
    (void)bus;
    (void)dev;
    (void)func;
    (void)iova;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<u16> VtdAssignDeviceDomain(u8 bus, u8 dev, u8 func, u16 segment)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (dev >= 32u || func >= 8u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    UnityRange raw_unity[kMaxMergeUnityInputs]{};
    const u32 raw_unity_count = CollectKernelUnityRegions(raw_unity, kMaxMergeUnityInputs);

    UnityRange dev_unity[kMaxDeviceUnityRegions]{};
    const u16 bdf = EncodeBdf(bus, dev, func);
    const u32 dev_unity_count = FilterAndMergeUnityRegionsForDevice(raw_unity, raw_unity_count, segment, bdf, dev_unity,
                                                                    kMaxDeviceUnityRegions);

    // Pre-allocate all frames (isolated root + potential per-bus context split +
    // unity intermediate tables) OUTSIDE g_vtd_paging_lock.
    const u32 unity_frames = ComputeUnityFramesNeeded(dev_unity, dev_unity_count, g_state.agaw_levels);
    const u32 needed =
        (unity_frames > PreallocFramePool::kCapacity - 2u) ? (PreallocFramePool::kCapacity + 1u) : (2u + unity_frames);
    PreallocFramePool pool{};
    if (!pool.Reserve(needed))
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};

    ::duetos::core::Result<u16> assign_r = ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    VtdContextChange change{};
    {
        sync::SpinLockGuard guard(g_vtd_paging_lock);
        assign_r = VtdAssignDeviceDomainWithOps(pool.Ops(), g_state, g_domains, kMaxIsolatedDomains, segment, bus, dev,
                                                func, raw_unity, raw_unity_count, &change);
    }

    pool.ReleaseUnused();
    if (!assign_r.has_value())
        return assign_r;

    // Flush AFTER releasing the spinlock (queued when QI is live): the old
    // entry is cached under its OLD DID, so the flush is device-selective on
    // that DID (or global after a root split / under CM), plus the new DID.
    // A failed flush fails the call; the backend domain is kept and a retry
    // (idempotent per BDF, same recorded change) re-issues the flush.
    auto flush_r = VtdFlushContextChangeAllIommus(change);
    if (!flush_r.has_value())
        return ::duetos::core::Err{flush_r.error()};
    return assign_r.value();
#else
    (void)bus;
    (void)dev;
    (void)func;
    (void)segment;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<void> VtdMapDevicePages(u8 bus, u8 dev, u8 func, u64 iova, u64 phys, u32 page_count, bool read,
                                               bool write)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    const u32 needed = ComputeMapFramesNeeded(iova, page_count, g_state.agaw_levels);
    PreallocFramePool pool{};
    if (needed > 0u && !pool.Reserve(needed))
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};

    const u16 bdf = EncodeBdf(bus, dev, func);
    u16 dom_id = 0u;
    bool attempted = false;
    ::duetos::core::Result<void> map_r = ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    {
        sync::SpinLockGuard guard(g_vtd_paging_lock);
        VtdDeviceDomain* target = nullptr;
        for (u32 i = 0u; i < kMaxIsolatedDomains; ++i)
        {
            if (g_domains[i].active && g_domains[i].bdf == bdf)
            {
                target = &g_domains[i];
                break;
            }
        }
        if (target != nullptr)
        {
            dom_id = target->domain_id;
            attempted = true;
            map_r = VtdMapDevicePagesWithOps(pool.Ops(), *target, iova, phys, page_count, read, write);
        }
    }

    pool.ReleaseUnused();
    // Flush IOTLB on both success and mid-loop rolled-back failure so no stale entries persist.
    if (attempted && dom_id != 0u)
    {
        auto flush_r = VtdFlushAllIommusDomain(dom_id, /*inv_context=*/false);
        if (map_r.has_value() && !flush_r.has_value())
            return flush_r;
    }
    return map_r;
#else
    (void)bus;
    (void)dev;
    (void)func;
    (void)iova;
    (void)phys;
    (void)page_count;
    (void)read;
    (void)write;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<void> VtdUnmapDevicePages(u8 bus, u8 dev, u8 func, u64 iova, u32 page_count)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    const u16 bdf = EncodeBdf(bus, dev, func);
    u16 dom_id = 0u;
    ::duetos::core::Result<void> unmap_r = ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    {
        sync::SpinLockGuard guard(g_vtd_paging_lock);
        VtdDeviceDomain* target = nullptr;
        for (u32 i = 0u; i < kMaxIsolatedDomains; ++i)
        {
            if (g_domains[i].active && g_domains[i].bdf == bdf)
            {
                target = &g_domains[i];
                break;
            }
        }
        if (target != nullptr)
        {
            unmap_r = VtdUnmapDevicePagesWithOps(KernelPhysOnlyOps(), *target, iova, page_count);
            if (unmap_r.has_value())
                dom_id = target->domain_id;
        }
    }

    if (!unmap_r.has_value())
        return unmap_r;
    // A failed IOTLB flush means the device may still reach the unmapped
    // pages: report it so the caller keeps the buffers alive.
    return VtdFlushAllIommusDomain(dom_id, /*inv_context=*/false);
#else
    (void)bus;
    (void)dev;
    (void)func;
    (void)iova;
    (void)page_count;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<void> VtdAssignLegacyIdentity(u8 bus, u8 dev, u8 func)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    PreallocFramePool pool{};
    if (!pool.Reserve(1u)) // possible per-bus context-table split
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    ::duetos::core::Result<void> r = ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    VtdContextChange change{};
    {
        sync::SpinLockGuard guard(g_vtd_paging_lock);
        const u16 bdf = EncodeBdf(bus, dev, func);
        bool isolated = false;
        for (u32 i = 0u; i < kMaxIsolatedDomains; ++i)
            isolated = isolated || (g_domains[i].active && g_domains[i].bdf == bdf);
        if (isolated)
            r = ::duetos::core::Err{::duetos::core::ErrorCode::Busy}; // a driver already isolated it
        else
            r = VtdAssignLegacyIdentityWithOps(pool.Ops(), g_state, bus, dev, func, &change);
    }
    pool.ReleaseUnused();
    if (!r.has_value())
        return r;
    return VtdFlushContextChangeAllIommus(change);
#else
    (void)bus;
    (void)dev;
    (void)func;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<void> VtdSuppressDeviceFaults(u8 bus, u8 dev, u8 func)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    PreallocFramePool pool{};
    if (!pool.Reserve(1u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    ::duetos::core::Result<void> r = ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    VtdContextChange change{};
    {
        sync::SpinLockGuard guard(g_vtd_paging_lock);
        r = VtdSetContextFpdWithOps(pool.Ops(), g_state, bus, dev, func, &change);
    }
    pool.ReleaseUnused();
    if (!r.has_value())
        return r;
    return VtdFlushContextChangeAllIommus(change);
#else
    (void)bus;
    (void)dev;
    (void)func;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

const VtdDeviceDomain* VtdLookupDeviceDomain(u8 bus, u8 dev, u8 func)
{
#if !defined(DUETOS_HOST_TEST)
    const u16 bdf = EncodeBdf(bus, dev, func);
    sync::SpinLockGuard guard(g_vtd_paging_lock);
    for (u32 i = 0u; i < kMaxIsolatedDomains; ++i)
    {
        if (g_domains[i].active && g_domains[i].bdf == bdf)
            return &g_domains[i];
    }
#else
    (void)bus;
    (void)dev;
    (void)func;
#endif
    return nullptr;
}

const VtdDeviceDomain* VtdLookupDeviceDomainById(u16 domain_id)
{
#if !defined(DUETOS_HOST_TEST)
    if (domain_id < kFirstIsolatedDomainId)
        return nullptr;
    sync::SpinLockGuard guard(g_vtd_paging_lock);
    for (u32 i = 0u; i < kMaxIsolatedDomains; ++i)
    {
        if (g_domains[i].active && g_domains[i].domain_id == domain_id)
            return &g_domains[i];
    }
#else
    (void)domain_id;
#endif
    return nullptr;
}

::duetos::core::Result<void> VtdMapDeviceDomainPages(u16 domain_id, u64 iova, u64 phys, u32 page_count, bool read,
                                                     bool write)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (domain_id < kFirstIsolatedDomainId)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 needed = ComputeMapFramesNeeded(iova, page_count, g_state.agaw_levels);
    PreallocFramePool pool{};
    if (needed > 0u && !pool.Reserve(needed))
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};

    bool attempted = false;
    ::duetos::core::Result<void> map_r = ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    {
        sync::SpinLockGuard guard(g_vtd_paging_lock);
        VtdDeviceDomain* target = nullptr;
        for (u32 i = 0u; i < kMaxIsolatedDomains; ++i)
        {
            if (g_domains[i].active && g_domains[i].domain_id == domain_id)
            {
                target = &g_domains[i];
                break;
            }
        }
        if (target != nullptr)
        {
            attempted = true;
            map_r = VtdMapDevicePagesWithOps(pool.Ops(), *target, iova, phys, page_count, read, write);
        }
    }

    pool.ReleaseUnused();
    if (attempted)
    {
        auto flush_r = VtdFlushAllIommusDomain(domain_id, /*inv_context=*/false);
        if (map_r.has_value() && !flush_r.has_value())
            return flush_r;
    }
    return map_r;
#else
    (void)domain_id;
    (void)iova;
    (void)phys;
    (void)page_count;
    (void)read;
    (void)write;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<void> VtdUnmapDeviceDomainPages(u16 domain_id, u64 iova, u32 page_count)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (domain_id < kFirstIsolatedDomainId)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    ::duetos::core::Result<void> unmap_r = ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    {
        sync::SpinLockGuard guard(g_vtd_paging_lock);
        VtdDeviceDomain* target = nullptr;
        for (u32 i = 0u; i < kMaxIsolatedDomains; ++i)
        {
            if (g_domains[i].active && g_domains[i].domain_id == domain_id)
            {
                target = &g_domains[i];
                break;
            }
        }
        if (target != nullptr)
        {
            unmap_r = VtdUnmapDevicePagesWithOps(KernelPhysOnlyOps(), *target, iova, page_count);
        }
    }

    if (!unmap_r.has_value())
        return unmap_r;
    return VtdFlushAllIommusDomain(domain_id, /*inv_context=*/false);
#else
    (void)domain_id;
    (void)iova;
    (void)page_count;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<void> VtdDestroyDeviceDomain(u16 domain_id, IommuDetachMode detach_mode)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (domain_id < kFirstIsolatedDomainId)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u64 detached_root = 0ULL;
    u32 detached_agaw = 0u;
    ::duetos::core::Result<void> destroy_r = ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    {
        sync::SpinLockGuard guard(g_vtd_paging_lock);
        destroy_r = VtdDestroyDeviceDomainWithOps(KernelPhysOnlyOps(), g_state, g_domains, kMaxIsolatedDomains,
                                                  domain_id, detach_mode, &detached_root, &detached_agaw);
    }
    if (!destroy_r.has_value())
        return destroy_r;

    // Flush hardware context cache + IOTLB BEFORE freeing detached page-table
    // frames. If the flush fails the hardware may still walk the detached
    // tree: quarantine (deliberately leak) it and report the error.
    auto flush_r = VtdFlushAllIommusDomain(domain_id, /*inv_context=*/true);
    if (!flush_r.has_value())
    {
        arch::SerialWrite("[vtd] destroy domain flush FAILED -- quarantining detached SLPT and domain id\n");
        sync::SpinLockGuard guard(g_vtd_paging_lock);
        (void)VtdQuarantineDomainId(g_state, domain_id);
        return flush_r;
    }
    if (detached_root != 0ULL)
        VtdFreeSlptTreeWithOps(KernelMemOps(), detached_root, detached_agaw);
    return {};
#else
    (void)domain_id;
    (void)detach_mode;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

void VtdPagingSelfTest()
{
#if !defined(DUETOS_HOST_TEST)
    const bool was_initialized = g_initialized;
    auto init_result = VtdPagingInit();
    if (!init_result.has_value() && init_result.error() == ::duetos::core::ErrorCode::Unsupported)
    {
        // Unsupported covers every unit lacking both SLLPS sizes and a SAGAW
        // with neither 39-bit nor 48-bit support: IommuInit leaves the IOMMU
        // off for this build, so there is nothing to self-test.
        arch::SerialWrite("[vtd-paging] selftest skipped: VtdPagingInit unsupported "
                          "(no SLLPS 2M/1G or no usable AGAW)\n");
        return;
    }
    KASSERT(init_result.has_value(), "drivers/iommu/vtd_paging", "VtdPagingInit failed (frame OOM?)");
    const VtdPagingState state = init_result.value();
    KASSERT(state.agaw_levels == 3u || state.agaw_levels == 4u, "drivers/iommu/vtd_paging",
            "expected 3-level or 4-level AGAW");
    KASSERT(state.root_table_phys != 0ULL, "drivers/iommu/vtd_paging", "root table phys is zero");
    KASSERT(state.context_table_phys != 0ULL, "drivers/iommu/vtd_paging", "context table phys is zero");
    KASSERT(state.pdpt_phys != 0ULL, "drivers/iommu/vtd_paging", "PDPT phys is zero");

    // Identity probes. In a Strict unity-only build the 512 GiB identity
    // tree is the legacy domain's: walk it directly, and require the
    // default domain (every unclaimed device) to translate a probe address
    // only when a unity region covers it.
    const u64 kProbes[] = {0x0ULL, 0x123456ULL, 0x40000000ULL, (511ULL << 30u) | 0xDEADULL};
    UnityRange unity[kMaxMergeUnityInputs]{};
    const u32 unity_count = CollectKernelUnityRegions(unity, kMaxMergeUnityInputs);
    for (const u64 probe : kProbes)
    {
        const u64 identity_root = state.default_unity_only ? state.legacy_slpt_root : state.default_slpt_root;
        if (!state.passthrough_hw)
        {
            auto id_walk = VtdWalkRootWithOps(KernelMemOps(), identity_root, state.agaw_levels, probe);
            KASSERT(id_walk.has_value() && id_walk.value() == probe, "drivers/iommu/vtd_paging",
                    "identity tree does not translate a probe address 1:1");
        }
        auto dev_walk = VtdWalk(1, 5, 3, probe);
        const bool covered =
            UnityRegionsOverlapSpan(unity, unity_count, probe & ~0xFFFULL, (probe & ~0xFFFULL) + 4096u);
        if (state.default_unity_only && !covered)
        {
            KASSERT(!dev_walk.has_value(), "drivers/iommu/vtd_paging",
                    "Strict default domain reaches an address no unity region covers");
        }
        else
        {
            KASSERT(dev_walk.has_value() && dev_walk.value() == probe, "drivers/iommu/vtd_paging",
                    "default domain does not translate a mapped probe address 1:1");
        }
    }

    if (!state.passthrough_hw)
    {
        const u64 oob_iova = AgawLimit(state.agaw_levels);
        auto walk5 = VtdWalk(0, 0, 0, oob_iova);
        KASSERT(!walk5.has_value() && walk5.error() == ::duetos::core::ErrorCode::InvalidArgument,
                "drivers/iommu/vtd_paging", "IOVA beyond AGAW should be InvalidArgument");
    }

    auto walk6 = VtdWalk(0, 32, 0, 0);
    KASSERT(!walk6.has_value() && walk6.error() == ::duetos::core::ErrorCode::InvalidArgument,
            "drivers/iommu/vtd_paging", "dev>=32 should be InvalidArgument");

    arch::SerialWrite("[vtd-paging-selftest] PASS root=");
    char buf[19] = {'0', 'x'};
    for (int i = 0; i < 16; ++i)
    {
        const u8 nibble = static_cast<u8>((state.root_table_phys >> ((15 - i) * 4)) & 0xFu);
        buf[2 + i] = nibble < 10u ? static_cast<char>('0' + nibble) : static_cast<char>('A' + nibble - 10u);
    }
    buf[18] = '\0';
    arch::SerialWrite(buf);
    arch::SerialWrite(" pdpt=");
    for (int i = 0; i < 16; ++i)
    {
        const u8 nibble = static_cast<u8>((state.pdpt_phys >> ((15 - i) * 4)) & 0xFu);
        buf[2 + i] = nibble < 10u ? static_cast<char>('0' + nibble) : static_cast<char>('A' + nibble - 10u);
    }
    arch::SerialWrite(buf);
    arch::SerialWrite("\n");

    (void)was_initialized;
#endif
}

} // namespace duetos::drivers::iommu::vtd_paging
