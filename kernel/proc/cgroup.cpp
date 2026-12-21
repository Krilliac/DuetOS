#include "proc/cgroup.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "sched/rt_policy.h"

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "sync/spinlock.h"
#endif

namespace duetos::proc::cgroup
{

namespace
{

inline constexpr u32 kMaxU32 = 0xFFFFFFFFu;
inline constexpr u64 kMaxU64 = 0xFFFFFFFFFFFFFFFFULL;
inline constexpr u32 kPpmScale = 1000000u;

constinit CgroupTable g_cgroup_table = {};

// Isolated static workspaces for RtCgroupSelfTest() — keeps stack frames well
// below 2 KiB and avoids disturbing live kernel cgroup state.
constinit sched::rt::RtRunqueueState g_selftest_rt_rq = {};
constinit CgroupTable g_selftest_cg_table = {};

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
struct CgroupLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

constinit CgroupLock g_cgroup_lock = {};

class CgroupLockGuard
{
  public:
    explicit CgroupLockGuard(CgroupLock& lock) : m_lock(lock)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(&m_lock.state, 1L) != 0L)
        {
            _mm_pause();
        }
#else
        while (__atomic_exchange_n(&m_lock.state, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
#endif
    }

    ~CgroupLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0L);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    CgroupLockGuard(const CgroupLockGuard&) = delete;
    CgroupLockGuard& operator=(const CgroupLockGuard&) = delete;

  private:
    CgroupLock& m_lock;
};
#else
constinit sync::SpinLock g_cgroup_lock = {
    .next_ticket = 0u,
    .now_serving = 0u,
    .owner_cpu = 0xFFFFFFFFu,
    .class_id = sync::kLockClassCgroup,
};
using CgroupLockGuard = sync::SpinLockGuard;
#endif

u64 SatAddU64(u64 a, u64 b)
{
    if (b > (kMaxU64 - a))
    {
        return kMaxU64;
    }
    return a + b;
}

u64 MinU64(u64 a, u64 b)
{
    return (a < b) ? a : b;
}

bool ValidateName(const char* name)
{
    if (name == nullptr || name[0] == '\0')
    {
        return false;
    }
    u32 len = 0u;
    while (name[len] != '\0')
    {
        const char ch = name[len];
        if (ch == '/' || ch == '\\' || static_cast<u8>(ch) < 0x20u || static_cast<u8>(ch) == 0x7Fu)
        {
            return false;
        }
        ++len;
        if (len >= kCgroupNameMax)
        {
            return false;
        }
    }
    return true;
}

bool NamesEqual(const char* a, const char* b)
{
    for (u32 i = 0u; i < kCgroupNameMax; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
        if (a[i] == '\0')
        {
            return true;
        }
    }
    return true;
}

void CopyName(char* dst, const char* src)
{
    u32 i = 0u;
    while (i + 1u < kCgroupNameMax && src[i] != '\0')
    {
        dst[i] = src[i];
        ++i;
    }
    while (i < kCgroupNameMax)
    {
        dst[i] = '\0';
        ++i;
    }
}

void InitNodeDefaults(CgroupNode* node, u32 id, u32 parent_id, u32 depth, const char* name)
{
    *node = CgroupNode{};
    node->in_use = true;
    node->id = id;
    node->parent_id = parent_id;
    node->depth = depth;
    node->child_count = 0u;
    CopyName(node->name, name);

    node->pids_max = kCgroupUnlimitedPids;
    node->pids_current = 0u;
    node->pids_local = 0u;

    node->memory_high = kCgroupUnlimitedMemory;
    node->memory_max = kCgroupUnlimitedMemory;
    node->memory_current = 0u;
    node->memory_peak = 0u;
    node->memory_high_pressure = false;

    node->cpu_weight = kCgroupCpuWeightDefault;
    node->cpu_quota_us = kCgroupUnlimitedCpuQuota;
    node->cpu_period_us = kCgroupDefaultCpuPeriodUs;
    node->cpu_burst_us = 0u;
    node->cpu_burst_bucket_us = 0u;
    node->cpu_period_start_us = 0u;
    node->cpu_consumed_us = 0u;
    node->cpu_total_usage_us = 0u;
    node->cpu_nr_periods = 0u;
    node->cpu_nr_throttled = 0u;
    node->cpu_period_anchored = false;
    node->cpu_throttled = false;
}

bool IsValidActiveNode(const CgroupTable* table, u32 cgroup_id)
{
    return table != nullptr && table->initialized && cgroup_id < kCgroupMaxNodes && table->nodes[cgroup_id].in_use;
}

bool HasDuplicateSiblingName(const CgroupTable* table, u32 parent_id, const char* name, u32 ignore_id)
{
    for (u32 i = 0u; i < kCgroupMaxNodes; ++i)
    {
        if (i == ignore_id || !table->nodes[i].in_use)
        {
            continue;
        }
        if (table->nodes[i].parent_id == parent_id && NamesEqual(table->nodes[i].name, name))
        {
            return true;
        }
    }
    return false;
}

u32 FindPidSlot(const CgroupTable* table, u32 pid)
{
    for (u32 i = 0u; i < kCgroupMaxPids; ++i)
    {
        if (table->pids[i].in_use && table->pids[i].pid == pid)
        {
            return i;
        }
    }
    return kCgroupMaxPids;
}

u32 AllocPidSlot(const CgroupTable* table)
{
    for (u32 i = 0u; i < kCgroupMaxPids; ++i)
    {
        if (!table->pids[i].in_use)
        {
            return i;
        }
    }
    return kCgroupMaxPids;
}

u32 FindLca(const CgroupTable* table, u32 a, u32 b)
{
    u32 mask = 0u;
    u32 cur = a;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        if (cur >= kCgroupMaxNodes || !table->nodes[cur].in_use)
        {
            return kCgroupInvalidId;
        }
        mask |= (1u << cur);
        if (cur == kCgroupRootId || table->nodes[cur].parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = table->nodes[cur].parent_id;
    }

    cur = b;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        if (cur >= kCgroupMaxNodes || !table->nodes[cur].in_use)
        {
            return kCgroupInvalidId;
        }
        if ((mask & (1u << cur)) != 0u)
        {
            return cur;
        }
        if (cur == kCgroupRootId || table->nodes[cur].parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = table->nodes[cur].parent_id;
    }
    return kCgroupInvalidId;
}

u32 ComputeSubtreeHeight(const CgroupTable* table, u32 sub_root)
{
    u32 max_height = 0u;
    for (u32 i = 0u; i < kCgroupMaxNodes; ++i)
    {
        if (!table->nodes[i].in_use)
        {
            continue;
        }
        u32 cur = i;
        u32 dist = 0u;
        for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
        {
            if (cur == sub_root)
            {
                if (dist > max_height)
                {
                    max_height = dist;
                }
                break;
            }
            if (cur == kCgroupRootId || table->nodes[cur].parent_id == kCgroupInvalidId)
            {
                break;
            }
            cur = table->nodes[cur].parent_id;
            ++dist;
        }
    }
    return max_height;
}

void RecomputeAllDepths(CgroupTable* table)
{
    for (u32 i = 0u; i < kCgroupMaxNodes; ++i)
    {
        if (!table->nodes[i].in_use)
        {
            continue;
        }
        u32 cur = i;
        u32 depth = 0u;
        for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
        {
            if (cur == kCgroupRootId || table->nodes[cur].parent_id == kCgroupInvalidId)
            {
                break;
            }
            cur = table->nodes[cur].parent_id;
            ++depth;
        }
        table->nodes[i].depth = depth;
    }
}

void UpdateMemoryHighPressure(CgroupNode& node)
{
    node.memory_high_pressure =
        (node.memory_high != kCgroupUnlimitedMemory) && (node.memory_current > node.memory_high);
}

bool ReplenishNodeCpu(CgroupTable* table, CgroupNode& node, u64 now_us)
{
    if (node.cpu_quota_us == kCgroupUnlimitedCpuQuota || node.cpu_period_us == 0u)
    {
        node.cpu_throttled = false;
        return false;
    }

    if (!node.cpu_period_anchored)
    {
        node.cpu_period_start_us = now_us;
        node.cpu_period_anchored = true;
        node.cpu_consumed_us = 0u;
        node.cpu_throttled = (node.cpu_quota_us == 0u);
        return false;
    }

    if (now_us < node.cpu_period_start_us)
    {
        return false;
    }

    const u64 elapsed = now_us - node.cpu_period_start_us;
    if (elapsed < node.cpu_period_us)
    {
        return false;
    }

    const u64 periods = elapsed / node.cpu_period_us;

    if (node.cpu_burst_us > 0u)
    {
        if (node.cpu_consumed_us < node.cpu_quota_us)
        {
            const u64 unused = node.cpu_quota_us - node.cpu_consumed_us;
            node.cpu_burst_bucket_us = MinU64(node.cpu_burst_us, SatAddU64(node.cpu_burst_bucket_us, unused));
        }
        else if (node.cpu_consumed_us > node.cpu_quota_us)
        {
            const u64 burst_spent = node.cpu_consumed_us - node.cpu_quota_us;
            if (burst_spent >= node.cpu_burst_bucket_us)
            {
                node.cpu_burst_bucket_us = 0u;
            }
            else
            {
                node.cpu_burst_bucket_us -= burst_spent;
            }
        }

        if (periods > 1u && node.cpu_quota_us > 0u && node.cpu_burst_bucket_us < node.cpu_burst_us)
        {
            const u64 extra_periods = periods - 1u;
            const u64 headroom = node.cpu_burst_us - node.cpu_burst_bucket_us;
            const u64 max_periods_needed = headroom / node.cpu_quota_us;
            if (extra_periods > max_periods_needed)
            {
                node.cpu_burst_bucket_us = node.cpu_burst_us;
            }
            else
            {
                node.cpu_burst_bucket_us =
                    MinU64(node.cpu_burst_us, node.cpu_burst_bucket_us + extra_periods * node.cpu_quota_us);
            }
        }
    }
    else
    {
        node.cpu_burst_bucket_us = 0u;
    }

    node.cpu_period_start_us += periods * node.cpu_period_us;
    node.cpu_consumed_us = 0u;
    node.cpu_nr_periods = SatAddU64(node.cpu_nr_periods, periods);
    node.cpu_throttled = (node.cpu_quota_us == 0u);
    ++table->stats.cpu_replenishes;
    return true;
}

void EnsureGlobalInitLocked()
{
    if (!g_cgroup_table.initialized)
    {
        CgroupTableInit(&g_cgroup_table);
    }
}

void EmitSelftestFail(const char* step)
{
    arch::SerialWrite("[rt-cgroup-selftest] FAIL (");
    arch::SerialWrite(step);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x2005u);
}

void EmitSelftestPass(const char* detail)
{
    arch::SerialWrite("[rt-cgroup-selftest] PASS (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
}

} // namespace

// ===========================================================================
// Pure Table API Implementation
// ===========================================================================

void CgroupTableInit(CgroupTable* table)
{
    if (table == nullptr)
    {
        return;
    }

    for (u32 i = 0u; i < kCgroupMaxNodes; ++i)
    {
        table->nodes[i] = CgroupNode{};
        table->nodes[i].id = i;
        table->nodes[i].parent_id = kCgroupInvalidId;
    }
    for (u32 i = 0u; i < kCgroupMaxPids; ++i)
    {
        table->pids[i] = CgroupPidEntry{};
    }

    table->stats = CgroupStats{};
    InitNodeDefaults(&table->nodes[kCgroupRootId], kCgroupRootId, kCgroupInvalidId, 0u, "/");
    table->stats.active_nodes = 1u;
    table->initialized = true;
}

bool CgroupTableWouldCreateCycle(const CgroupTable* table, u32 cgroup_id, u32 candidate_parent_id)
{
    if (!IsValidActiveNode(table, cgroup_id) || !IsValidActiveNode(table, candidate_parent_id))
    {
        return true;
    }
    if (cgroup_id == candidate_parent_id)
    {
        return true;
    }

    u32 cur = candidate_parent_id;
    for (u32 step = 0u; step <= kCgroupMaxNodes; ++step)
    {
        if (cur == cgroup_id)
        {
            return true;
        }
        if (cur == kCgroupRootId || table->nodes[cur].parent_id == kCgroupInvalidId)
        {
            return false;
        }
        cur = table->nodes[cur].parent_id;
        if (cur >= kCgroupMaxNodes || !table->nodes[cur].in_use)
        {
            return true;
        }
    }
    return true;
}

CgroupStatus CgroupTableCreate(CgroupTable* table, u32 parent_id, const char* name, u32* out_id)
{
    if (table == nullptr || !table->initialized || out_id == nullptr)
    {
        return CgroupStatus::InvalidArg;
    }
    *out_id = kCgroupInvalidId;

    if (!ValidateName(name))
    {
        return CgroupStatus::InvalidArg;
    }
    if (!IsValidActiveNode(table, parent_id))
    {
        return CgroupStatus::NotFound;
    }

    const CgroupNode& parent = table->nodes[parent_id];
    if (parent.depth >= kCgroupMaxDepth)
    {
        ++table->stats.depth_rejects;
        return CgroupStatus::DepthExceeded;
    }
    if (HasDuplicateSiblingName(table, parent_id, name, kCgroupInvalidId))
    {
        return CgroupStatus::AlreadyExists;
    }

    u32 free_slot = kCgroupInvalidId;
    for (u32 i = 1u; i < kCgroupMaxNodes; ++i)
    {
        if (!table->nodes[i].in_use)
        {
            free_slot = i;
            break;
        }
    }
    if (free_slot == kCgroupInvalidId)
    {
        return CgroupStatus::PoolExhausted;
    }

    InitNodeDefaults(&table->nodes[free_slot], free_slot, parent_id, parent.depth + 1u, name);
    ++table->nodes[parent_id].child_count;
    ++table->stats.active_nodes;
    ++table->stats.nodes_created;
    *out_id = free_slot;
    return CgroupStatus::Ok;
}

CgroupStatus CgroupTableDestroy(CgroupTable* table, u32 cgroup_id)
{
    if (table == nullptr || !table->initialized)
    {
        return CgroupStatus::InvalidArg;
    }
    if (cgroup_id == kCgroupRootId)
    {
        return CgroupStatus::ProtectedRoot;
    }
    if (!IsValidActiveNode(table, cgroup_id))
    {
        return CgroupStatus::NotFound;
    }

    CgroupNode& node = table->nodes[cgroup_id];
    if (node.child_count != 0u || node.pids_current != 0u || node.memory_current != 0u)
    {
        return CgroupStatus::NotEmpty;
    }

    const u32 parent_id = node.parent_id;
    if (parent_id < kCgroupMaxNodes && table->nodes[parent_id].in_use && table->nodes[parent_id].child_count > 0u)
    {
        --table->nodes[parent_id].child_count;
    }

    node = CgroupNode{};
    node.id = cgroup_id;
    node.parent_id = kCgroupInvalidId;

    if (table->stats.active_nodes > 0u)
    {
        --table->stats.active_nodes;
    }
    ++table->stats.nodes_destroyed;
    return CgroupStatus::Ok;
}

CgroupStatus CgroupTableReparent(CgroupTable* table, u32 cgroup_id, u32 new_parent_id)
{
    if (table == nullptr || !table->initialized)
    {
        return CgroupStatus::InvalidArg;
    }
    if (cgroup_id == kCgroupRootId)
    {
        return CgroupStatus::ProtectedRoot;
    }
    if (!IsValidActiveNode(table, cgroup_id) || !IsValidActiveNode(table, new_parent_id))
    {
        return CgroupStatus::NotFound;
    }

    const u32 old_parent_id = table->nodes[cgroup_id].parent_id;
    if (old_parent_id == new_parent_id)
    {
        return CgroupStatus::Ok;
    }

    if (CgroupTableWouldCreateCycle(table, cgroup_id, new_parent_id))
    {
        ++table->stats.cycle_rejects;
        return CgroupStatus::CycleDetected;
    }

    const u32 subtree_height = ComputeSubtreeHeight(table, cgroup_id);
    if (table->nodes[new_parent_id].depth + 1u + subtree_height > kCgroupMaxDepth)
    {
        ++table->stats.depth_rejects;
        return CgroupStatus::DepthExceeded;
    }

    if (HasDuplicateSiblingName(table, new_parent_id, table->nodes[cgroup_id].name, cgroup_id))
    {
        return CgroupStatus::AlreadyExists;
    }

    const u32 lca = FindLca(table, old_parent_id, new_parent_id);
    if (lca == kCgroupInvalidId)
    {
        return CgroupStatus::InvalidArg;
    }

    const u32 sub_pids = table->nodes[cgroup_id].pids_current;
    const u64 sub_mem = table->nodes[cgroup_id].memory_current;

    // Atomic fail-closed pre-check along new_parent_id -> lca (exclusive).
    u32 cur = new_parent_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u && cur != lca; ++step)
    {
        const CgroupNode& anc = table->nodes[cur];
        if (sub_pids > 0u)
        {
            if (sub_pids > (kMaxU32 - anc.pids_current))
            {
                ++table->stats.pids_limit_rejects;
                return CgroupStatus::PidsLimitExceeded;
            }
            if (anc.pids_max != kCgroupUnlimitedPids && (anc.pids_current + sub_pids) > anc.pids_max)
            {
                ++table->stats.pids_limit_rejects;
                return CgroupStatus::PidsLimitExceeded;
            }
        }
        if (sub_mem > 0u)
        {
            if (sub_mem > (kMaxU64 - anc.memory_current))
            {
                ++table->stats.memory_oom_rejects;
                return CgroupStatus::MemoryLimitExceeded;
            }
            if (anc.memory_max != kCgroupUnlimitedMemory && (anc.memory_current + sub_mem) > anc.memory_max)
            {
                ++table->stats.memory_oom_rejects;
                return CgroupStatus::MemoryLimitExceeded;
            }
        }
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }

    // Roll off old_parent_id -> lca (exclusive).
    cur = old_parent_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u && cur != lca; ++step)
    {
        CgroupNode& anc = table->nodes[cur];
        anc.pids_current -= sub_pids;
        anc.memory_current -= sub_mem;
        UpdateMemoryHighPressure(anc);
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }

    // Roll onto new_parent_id -> lca (exclusive).
    bool any_high = false;
    cur = new_parent_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u && cur != lca; ++step)
    {
        CgroupNode& anc = table->nodes[cur];
        anc.pids_current += sub_pids;
        anc.memory_current += sub_mem;
        if (anc.memory_current > anc.memory_peak)
        {
            anc.memory_peak = anc.memory_current;
        }
        UpdateMemoryHighPressure(anc);
        if (anc.memory_high_pressure)
        {
            any_high = true;
        }
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }
    if (any_high)
    {
        ++table->stats.memory_high_events;
    }

    if (table->nodes[old_parent_id].child_count > 0u)
    {
        --table->nodes[old_parent_id].child_count;
    }
    ++table->nodes[new_parent_id].child_count;
    table->nodes[cgroup_id].parent_id = new_parent_id;
    RecomputeAllDepths(table);
    return CgroupStatus::Ok;
}

CgroupStatus CgroupTableSetPidsMax(CgroupTable* table, u32 cgroup_id, u32 pids_max)
{
    if (!IsValidActiveNode(table, cgroup_id))
    {
        return (table == nullptr || !table->initialized) ? CgroupStatus::InvalidArg : CgroupStatus::NotFound;
    }
    table->nodes[cgroup_id].pids_max = pids_max;
    return CgroupStatus::Ok;
}

CgroupStatus CgroupTableSetMemoryLimits(CgroupTable* table, u32 cgroup_id, u64 memory_high, u64 memory_max)
{
    if (!IsValidActiveNode(table, cgroup_id))
    {
        return (table == nullptr || !table->initialized) ? CgroupStatus::InvalidArg : CgroupStatus::NotFound;
    }
    CgroupNode& node = table->nodes[cgroup_id];
    node.memory_high = memory_high;
    node.memory_max = memory_max;
    UpdateMemoryHighPressure(node);
    return CgroupStatus::Ok;
}

CgroupStatus CgroupTableSetCpuWeight(CgroupTable* table, u32 cgroup_id, u32 weight)
{
    if (table == nullptr || !table->initialized)
    {
        return CgroupStatus::InvalidArg;
    }
    if (weight < kCgroupCpuWeightMin || weight > kCgroupCpuWeightMax)
    {
        return CgroupStatus::InvalidArg;
    }
    if (!IsValidActiveNode(table, cgroup_id))
    {
        return CgroupStatus::NotFound;
    }
    table->nodes[cgroup_id].cpu_weight = weight;
    return CgroupStatus::Ok;
}

CgroupStatus CgroupTableSetCpuMax(CgroupTable* table, u32 cgroup_id, u64 quota_us, u64 period_us, u64 burst_us)
{
    if (table == nullptr || !table->initialized || period_us == 0u)
    {
        return CgroupStatus::InvalidArg;
    }
    if (quota_us == kCgroupUnlimitedCpuQuota && burst_us > 0u)
    {
        return CgroupStatus::InvalidArg;
    }
    if (quota_us != kCgroupUnlimitedCpuQuota && burst_us > quota_us)
    {
        return CgroupStatus::InvalidArg;
    }
    // Linux cpu.max: period 1ms..1s, finite quota >= 1ms (bounds the
    // return-to-user park in SchedCgroupCpuThrottleCheckpoint).
    if (period_us < 1000u || period_us > 1000000u || (quota_us != kCgroupUnlimitedCpuQuota && quota_us < 1000u))
    {
        return CgroupStatus::InvalidArg;
    }
    if (!IsValidActiveNode(table, cgroup_id))
    {
        return CgroupStatus::NotFound;
    }

    CgroupNode& node = table->nodes[cgroup_id];
    node.cpu_quota_us = quota_us;
    node.cpu_period_us = period_us;
    node.cpu_burst_us = burst_us;
    if (node.cpu_burst_bucket_us > burst_us)
    {
        node.cpu_burst_bucket_us = burst_us;
    }
    node.cpu_consumed_us = 0u;
    node.cpu_period_anchored = false;
    node.cpu_throttled = (quota_us == 0u);
    return CgroupStatus::Ok;
}

CgroupStatus CgroupTableAttachPid(CgroupTable* table, u32 cgroup_id, u32 pid)
{
    if (table == nullptr || !table->initialized || pid == 0u)
    {
        return CgroupStatus::InvalidArg;
    }
    if (!IsValidActiveNode(table, cgroup_id))
    {
        return CgroupStatus::NotFound;
    }
    if (FindPidSlot(table, pid) != kCgroupMaxPids)
    {
        return CgroupStatus::AlreadyExists;
    }

    const u32 slot = AllocPidSlot(table);
    if (slot == kCgroupMaxPids)
    {
        return CgroupStatus::PoolExhausted;
    }

    // Fail-closed hierarchical pids.max pre-check up the full ancestor chain.
    u32 cur = cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        const CgroupNode& anc = table->nodes[cur];
        if (anc.pids_current == kMaxU32)
        {
            ++table->stats.pids_limit_rejects;
            return CgroupStatus::PidsLimitExceeded;
        }
        if (anc.pids_max != kCgroupUnlimitedPids && anc.pids_current >= anc.pids_max)
        {
            ++table->stats.pids_limit_rejects;
            return CgroupStatus::PidsLimitExceeded;
        }
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }

    // Commit attach across ancestor chain.
    cur = cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        CgroupNode& anc = table->nodes[cur];
        ++anc.pids_current;
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }

    ++table->nodes[cgroup_id].pids_local;
    table->pids[slot].in_use = true;
    table->pids[slot].pid = pid;
    table->pids[slot].cgroup_id = cgroup_id;
    table->pids[slot].memory_bytes = 0u;
    table->pids[slot].extra_tasks = 0u;
    ++table->stats.active_pids;
    ++table->stats.pid_attaches;
    return CgroupStatus::Ok;
}

bool CgroupTableCanForkPid(const CgroupTable* table, u32 parent_pid)
{
    if (table == nullptr || !table->initialized || parent_pid == 0u)
    {
        return true;
    }
    const u32 parent_slot = FindPidSlot(table, parent_pid);
    if (parent_slot == kCgroupMaxPids)
    {
        return true; // unattached parent is not constrained by a cgroup pids.max
    }
    if (table->stats.active_pids >= kCgroupMaxPids)
    {
        return false;
    }

    u32 cur = table->pids[parent_slot].cgroup_id;
    if (!IsValidActiveNode(table, cur))
    {
        return true;
    }
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        const CgroupNode& anc = table->nodes[cur];
        if (anc.pids_current == kMaxU32)
        {
            return false;
        }
        if (anc.pids_max != kCgroupUnlimitedPids && anc.pids_current >= anc.pids_max)
        {
            return false;
        }
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }
    return true;
}

CgroupStatus CgroupTableForkPid(CgroupTable* table, u32 parent_pid, u32 child_pid)
{
    if (table == nullptr || !table->initialized || parent_pid == 0u || child_pid == 0u)
    {
        return CgroupStatus::InvalidArg;
    }
    const u32 parent_slot = FindPidSlot(table, parent_pid);
    if (parent_slot == kCgroupMaxPids)
    {
        return CgroupStatus::NotFound;
    }
    return CgroupTableAttachPid(table, table->pids[parent_slot].cgroup_id, child_pid);
}

CgroupStatus CgroupTableDetachPid(CgroupTable* table, u32 pid)
{
    if (table == nullptr || !table->initialized || pid == 0u)
    {
        return CgroupStatus::InvalidArg;
    }
    const u32 slot = FindPidSlot(table, pid);
    if (slot == kCgroupMaxPids)
    {
        return CgroupStatus::NotFound;
    }

    const u32 cgroup_id = table->pids[slot].cgroup_id;
    const u64 pid_mem = table->pids[slot].memory_bytes;
    // The process itself plus every thread still charged against it.
    const u32 task_units = 1u + table->pids[slot].extra_tasks;

    if (pid_mem > 0u)
    {
        (void)CgroupTableUnchargeMemory(table, cgroup_id, pid_mem);
    }

    u32 cur = cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        CgroupNode& anc = table->nodes[cur];
        anc.pids_current = (anc.pids_current > task_units) ? (anc.pids_current - task_units) : 0u;
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }

    if (table->nodes[cgroup_id].pids_local > 0u)
    {
        --table->nodes[cgroup_id].pids_local;
    }

    table->pids[slot] = CgroupPidEntry{};
    if (table->stats.active_pids > 0u)
    {
        --table->stats.active_pids;
    }
    ++table->stats.pid_detaches;
    return CgroupStatus::Ok;
}

CgroupStatus CgroupTableMigratePid(CgroupTable* table, u32 pid, u32 dst_cgroup_id)
{
    if (table == nullptr || !table->initialized || pid == 0u)
    {
        return CgroupStatus::InvalidArg;
    }
    const u32 slot = FindPidSlot(table, pid);
    if (slot == kCgroupMaxPids || !IsValidActiveNode(table, dst_cgroup_id))
    {
        return CgroupStatus::NotFound;
    }

    const u32 src_cgroup_id = table->pids[slot].cgroup_id;
    if (src_cgroup_id == dst_cgroup_id)
    {
        return CgroupStatus::Ok;
    }

    const u32 lca = FindLca(table, src_cgroup_id, dst_cgroup_id);
    if (lca == kCgroupInvalidId)
    {
        return CgroupStatus::InvalidArg;
    }

    const u64 pid_mem = table->pids[slot].memory_bytes;
    // A process migrates with all of its charged threads (cgroup v2 moves the
    // whole thread group on a `cgroup.procs` write).
    const u32 task_units = 1u + table->pids[slot].extra_tasks;

    // Atomic pre-check along dst_cgroup_id -> lca (exclusive).
    // LCA and ancestors above it already account for this PID and its memory.
    u32 cur = dst_cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u && cur != lca; ++step)
    {
        const CgroupNode& anc = table->nodes[cur];
        if (task_units > (kMaxU32 - anc.pids_current))
        {
            ++table->stats.pids_limit_rejects;
            return CgroupStatus::PidsLimitExceeded;
        }
        if (anc.pids_max != kCgroupUnlimitedPids && (anc.pids_current + task_units) > anc.pids_max)
        {
            ++table->stats.pids_limit_rejects;
            return CgroupStatus::PidsLimitExceeded;
        }
        if (pid_mem > 0u)
        {
            if (pid_mem > (kMaxU64 - anc.memory_current))
            {
                ++table->stats.memory_oom_rejects;
                return CgroupStatus::MemoryLimitExceeded;
            }
            if (anc.memory_max != kCgroupUnlimitedMemory && (anc.memory_current + pid_mem) > anc.memory_max)
            {
                ++table->stats.memory_oom_rejects;
                return CgroupStatus::MemoryLimitExceeded;
            }
        }
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }

    // Roll off src_cgroup_id -> lca (exclusive).
    cur = src_cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u && cur != lca; ++step)
    {
        CgroupNode& anc = table->nodes[cur];
        anc.pids_current = (anc.pids_current > task_units) ? (anc.pids_current - task_units) : 0u;
        anc.memory_current = (anc.memory_current > pid_mem) ? (anc.memory_current - pid_mem) : 0ULL;
        UpdateMemoryHighPressure(anc);
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }

    // Roll onto dst_cgroup_id -> lca (exclusive).
    bool any_high = false;
    cur = dst_cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u && cur != lca; ++step)
    {
        CgroupNode& anc = table->nodes[cur];
        anc.pids_current += task_units;
        anc.memory_current += pid_mem;
        if (anc.memory_current > anc.memory_peak)
        {
            anc.memory_peak = anc.memory_current;
        }
        UpdateMemoryHighPressure(anc);
        if (anc.memory_high_pressure)
        {
            any_high = true;
        }
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }

    if (any_high)
    {
        ++table->stats.memory_high_events;
    }
    if (table->nodes[src_cgroup_id].pids_local > 0u)
    {
        --table->nodes[src_cgroup_id].pids_local;
    }
    ++table->nodes[dst_cgroup_id].pids_local;
    table->pids[slot].cgroup_id = dst_cgroup_id;
    ++table->stats.pid_migrations;
    return CgroupStatus::Ok;
}

u32 CgroupTableLookupPid(const CgroupTable* table, u32 pid)
{
    if (table == nullptr || !table->initialized || pid == 0u)
    {
        return kCgroupInvalidId;
    }
    const u32 slot = FindPidSlot(table, pid);
    if (slot == kCgroupMaxPids)
    {
        return kCgroupInvalidId;
    }
    return table->pids[slot].cgroup_id;
}

CgroupStatus CgroupTableChargePidTask(CgroupTable* table, u32 pid)
{
    if (table == nullptr || !table->initialized || pid == 0u)
    {
        return CgroupStatus::InvalidArg;
    }
    const u32 slot = FindPidSlot(table, pid);
    if (slot == kCgroupMaxPids)
    {
        return CgroupStatus::NotFound;
    }
    const u32 cgroup_id = table->pids[slot].cgroup_id;
    if (!IsValidActiveNode(table, cgroup_id) || table->pids[slot].extra_tasks == kMaxU32)
    {
        return CgroupStatus::InvalidArg;
    }

    // Fail-closed hierarchical pids.max pre-check (same rule as a fork: one
    // more task must fit under every ancestor's limit).
    u32 cur = cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        const CgroupNode& anc = table->nodes[cur];
        if (anc.pids_current == kMaxU32 || (anc.pids_max != kCgroupUnlimitedPids && anc.pids_current >= anc.pids_max))
        {
            ++table->stats.pids_limit_rejects;
            return CgroupStatus::PidsLimitExceeded;
        }
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }

    cur = cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        CgroupNode& anc = table->nodes[cur];
        ++anc.pids_current;
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }
    ++table->pids[slot].extra_tasks;
    return CgroupStatus::Ok;
}

CgroupStatus CgroupTableUnchargePidTask(CgroupTable* table, u32 pid)
{
    if (table == nullptr || !table->initialized || pid == 0u)
    {
        return CgroupStatus::InvalidArg;
    }
    const u32 slot = FindPidSlot(table, pid);
    if (slot == kCgroupMaxPids)
    {
        return CgroupStatus::NotFound;
    }
    if (table->pids[slot].extra_tasks == 0u)
    {
        return CgroupStatus::InvalidArg;
    }
    u32 cur = table->pids[slot].cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        CgroupNode& anc = table->nodes[cur];
        if (anc.pids_current > 0u)
        {
            --anc.pids_current;
        }
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }
    --table->pids[slot].extra_tasks;
    return CgroupStatus::Ok;
}

CgroupStatus CgroupTableChargeMemory(CgroupTable* table, u32 cgroup_id, u64 bytes, bool* out_high_pressure)
{
    if (out_high_pressure != nullptr)
    {
        *out_high_pressure = false;
    }
    if (!IsValidActiveNode(table, cgroup_id))
    {
        return (table == nullptr || !table->initialized) ? CgroupStatus::InvalidArg : CgroupStatus::NotFound;
    }

    // Fail-closed hard memory.max pre-check along the entire ancestor chain.
    u32 cur = cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        const CgroupNode& anc = table->nodes[cur];
        if (bytes > (kMaxU64 - anc.memory_current))
        {
            ++table->stats.memory_oom_rejects;
            return CgroupStatus::MemoryLimitExceeded;
        }
        if (anc.memory_max != kCgroupUnlimitedMemory && (anc.memory_current + bytes) > anc.memory_max)
        {
            ++table->stats.memory_oom_rejects;
            return CgroupStatus::MemoryLimitExceeded;
        }
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }

    // Commit charge and evaluate soft memory.high pressure across chain.
    bool any_high = false;
    cur = cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        CgroupNode& anc = table->nodes[cur];
        anc.memory_current += bytes;
        if (anc.memory_current > anc.memory_peak)
        {
            anc.memory_peak = anc.memory_current;
        }
        UpdateMemoryHighPressure(anc);
        if (anc.memory_high_pressure)
        {
            any_high = true;
        }
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }

    if (any_high)
    {
        ++table->stats.memory_high_events;
    }
    if (out_high_pressure != nullptr)
    {
        *out_high_pressure = any_high;
    }
    ++table->stats.memory_charges;
    return CgroupStatus::Ok;
}

CgroupStatus CgroupTableUnchargeMemory(CgroupTable* table, u32 cgroup_id, u64 bytes)
{
    if (!IsValidActiveNode(table, cgroup_id))
    {
        return (table == nullptr || !table->initialized) ? CgroupStatus::InvalidArg : CgroupStatus::NotFound;
    }

    // Pre-check against underflow along the entire ancestor chain.
    u32 cur = cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        if (table->nodes[cur].memory_current < bytes)
        {
            return CgroupStatus::InvalidArg;
        }
        if (cur == kCgroupRootId || table->nodes[cur].parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = table->nodes[cur].parent_id;
    }

    cur = cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        CgroupNode& anc = table->nodes[cur];
        anc.memory_current -= bytes;
        UpdateMemoryHighPressure(anc);
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }

    ++table->stats.memory_uncharges;
    return CgroupStatus::Ok;
}

CgroupStatus CgroupTableChargePidMemory(CgroupTable* table, u32 pid, u64 bytes, bool* out_high_pressure)
{
    if (out_high_pressure != nullptr)
    {
        *out_high_pressure = false;
    }
    if (table == nullptr || !table->initialized || pid == 0u)
    {
        return CgroupStatus::InvalidArg;
    }
    const u32 slot = FindPidSlot(table, pid);
    if (slot == kCgroupMaxPids)
    {
        return CgroupStatus::NotFound;
    }
    if (bytes > (kMaxU64 - table->pids[slot].memory_bytes))
    {
        ++table->stats.memory_oom_rejects;
        return CgroupStatus::MemoryLimitExceeded;
    }

    const CgroupStatus st = CgroupTableChargeMemory(table, table->pids[slot].cgroup_id, bytes, out_high_pressure);
    if (st == CgroupStatus::Ok)
    {
        table->pids[slot].memory_bytes += bytes;
    }
    return st;
}

CgroupStatus CgroupTableUnchargePidMemory(CgroupTable* table, u32 pid, u64 bytes)
{
    if (table == nullptr || !table->initialized || pid == 0u)
    {
        return CgroupStatus::InvalidArg;
    }
    const u32 slot = FindPidSlot(table, pid);
    if (slot == kCgroupMaxPids)
    {
        return CgroupStatus::NotFound;
    }
    if (table->pids[slot].memory_bytes < bytes)
    {
        return CgroupStatus::InvalidArg;
    }

    const CgroupStatus st = CgroupTableUnchargeMemory(table, table->pids[slot].cgroup_id, bytes);
    if (st == CgroupStatus::Ok)
    {
        table->pids[slot].memory_bytes -= bytes;
    }
    return st;
}

CgroupStatus CgroupTableUnchargePidMemoryClamped(CgroupTable* table, u32 pid, u64 bytes, u64* out_uncharged)
{
    if (out_uncharged != nullptr)
    {
        *out_uncharged = 0u;
    }
    if (table == nullptr || !table->initialized || pid == 0u)
    {
        return CgroupStatus::InvalidArg;
    }
    const u32 slot = FindPidSlot(table, pid);
    if (slot == kCgroupMaxPids)
    {
        return CgroupStatus::NotFound;
    }
    const u64 actual = MinU64(bytes, table->pids[slot].memory_bytes);
    if (actual == 0u)
    {
        return CgroupStatus::Ok;
    }
    const CgroupStatus st = CgroupTableUnchargeMemory(table, table->pids[slot].cgroup_id, actual);
    if (st == CgroupStatus::Ok)
    {
        table->pids[slot].memory_bytes -= actual;
        if (out_uncharged != nullptr)
        {
            *out_uncharged = actual;
        }
    }
    return st;
}

CgroupStatus CgroupTableChargeCpu(CgroupTable* table, u32 cgroup_id, u64 delta_us, u64 now_us)
{
    if (!IsValidActiveNode(table, cgroup_id))
    {
        return (table == nullptr || !table->initialized) ? CgroupStatus::InvalidArg : CgroupStatus::NotFound;
    }

    bool any_throttled = false;
    u32 cur = cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        CgroupNode& anc = table->nodes[cur];
        (void)ReplenishNodeCpu(table, anc, now_us);

        anc.cpu_total_usage_us = SatAddU64(anc.cpu_total_usage_us, delta_us);
        anc.cpu_consumed_us = SatAddU64(anc.cpu_consumed_us, delta_us);

        if (anc.cpu_quota_us != kCgroupUnlimitedCpuQuota)
        {
            const u64 effective_limit = SatAddU64(anc.cpu_quota_us, anc.cpu_burst_bucket_us);
            if (anc.cpu_consumed_us >= effective_limit)
            {
                if (!anc.cpu_throttled)
                {
                    anc.cpu_throttled = true;
                    ++anc.cpu_nr_throttled;
                    ++table->stats.cpu_throttles;
                }
                any_throttled = true;
            }
        }

        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }

    ++table->stats.cpu_charges;
    return any_throttled ? CgroupStatus::CpuThrottled : CgroupStatus::Ok;
}

bool CgroupTableIsCpuThrottled(CgroupTable* table, u32 cgroup_id, u64 now_us)
{
    if (!IsValidActiveNode(table, cgroup_id))
    {
        return false;
    }

    bool any_throttled = false;
    u32 cur = cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        CgroupNode& anc = table->nodes[cur];
        (void)ReplenishNodeCpu(table, anc, now_us);
        if (anc.cpu_quota_us != kCgroupUnlimitedCpuQuota && anc.cpu_throttled)
        {
            any_throttled = true;
        }
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }
    return any_throttled;
}

bool CgroupTableReplenishCpu(CgroupTable* table, u32 cgroup_id, u64 now_us)
{
    if (!IsValidActiveNode(table, cgroup_id))
    {
        return false;
    }

    bool any_replenished = false;
    u32 cur = cgroup_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        CgroupNode& anc = table->nodes[cur];
        if (ReplenishNodeCpu(table, anc, now_us))
        {
            any_replenished = true;
        }
        if (cur == kCgroupRootId || anc.parent_id == kCgroupInvalidId)
        {
            break;
        }
        cur = anc.parent_id;
    }
    return any_replenished;
}

u32 CgroupTableEffectiveCpuSharePpm(const CgroupTable* table, u32 cgroup_id)
{
    if (!IsValidActiveNode(table, cgroup_id))
    {
        return 0u;
    }
    if (cgroup_id == kCgroupRootId)
    {
        return kPpmScale;
    }

    const u32 parent_id = table->nodes[cgroup_id].parent_id;
    u64 total_weight = 0u;
    for (u32 i = 1u; i < kCgroupMaxNodes; ++i)
    {
        if (table->nodes[i].in_use && table->nodes[i].parent_id == parent_id)
        {
            total_weight += static_cast<u64>(table->nodes[i].cpu_weight);
        }
    }
    if (total_weight == 0u)
    {
        return 0u;
    }

    const u64 num = static_cast<u64>(table->nodes[cgroup_id].cpu_weight) * static_cast<u64>(kPpmScale);
    return static_cast<u32>(num / total_weight);
}

bool CgroupTableGetNodeSnapshot(const CgroupTable* table, u32 cgroup_id, CgroupNodeSnapshot* out)
{
    if (out == nullptr || !IsValidActiveNode(table, cgroup_id))
    {
        return false;
    }

    const CgroupNode& n = table->nodes[cgroup_id];
    *out = CgroupNodeSnapshot{};
    out->id = n.id;
    out->parent_id = n.parent_id;
    out->depth = n.depth;
    out->child_count = n.child_count;
    CopyName(out->name, n.name);

    out->pids_max = n.pids_max;
    out->pids_current = n.pids_current;
    out->pids_local = n.pids_local;

    out->memory_high = n.memory_high;
    out->memory_max = n.memory_max;
    out->memory_current = n.memory_current;
    out->memory_peak = n.memory_peak;
    out->memory_high_pressure = n.memory_high_pressure;

    out->cpu_weight = n.cpu_weight;
    out->cpu_quota_us = n.cpu_quota_us;
    out->cpu_period_us = n.cpu_period_us;
    out->cpu_burst_us = n.cpu_burst_us;
    out->cpu_burst_bucket_us = n.cpu_burst_bucket_us;
    out->cpu_consumed_us = n.cpu_consumed_us;
    out->cpu_total_usage_us = n.cpu_total_usage_us;
    out->cpu_nr_periods = n.cpu_nr_periods;
    out->cpu_nr_throttled = n.cpu_nr_throttled;
    out->cpu_throttled = n.cpu_throttled;
    return true;
}

CgroupStats CgroupTableGetStats(const CgroupTable* table)
{
    if (table == nullptr || !table->initialized)
    {
        return CgroupStats{};
    }
    return table->stats;
}

// ===========================================================================
// Global Lock-Protected Kernel Facade
// ===========================================================================

void CgroupInit()
{
    CgroupLockGuard guard(g_cgroup_lock);
    CgroupTableInit(&g_cgroup_table);
}

CgroupStatus CgroupCreate(u32 parent_id, const char* name, u32* out_id)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableCreate(&g_cgroup_table, parent_id, name, out_id);
}

CgroupStatus CgroupDestroy(u32 cgroup_id)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableDestroy(&g_cgroup_table, cgroup_id);
}

CgroupStatus CgroupReparent(u32 cgroup_id, u32 new_parent_id)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableReparent(&g_cgroup_table, cgroup_id, new_parent_id);
}

CgroupStatus CgroupSetPidsMax(u32 cgroup_id, u32 pids_max)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableSetPidsMax(&g_cgroup_table, cgroup_id, pids_max);
}

CgroupStatus CgroupSetMemoryLimits(u32 cgroup_id, u64 memory_high, u64 memory_max)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableSetMemoryLimits(&g_cgroup_table, cgroup_id, memory_high, memory_max);
}

CgroupStatus CgroupSetCpuWeight(u32 cgroup_id, u32 weight)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableSetCpuWeight(&g_cgroup_table, cgroup_id, weight);
}

CgroupStatus CgroupSetCpuMax(u32 cgroup_id, u64 quota_us, u64 period_us, u64 burst_us)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableSetCpuMax(&g_cgroup_table, cgroup_id, quota_us, period_us, burst_us);
}

namespace
{
#if defined(_MSC_VER) && !defined(__clang__)
volatile long g_cpu_accounting_armed = 0;
#else
constinit u32 g_cpu_accounting_armed = 0u;
#endif

// Caller holds g_cgroup_lock. Latched, never cleared.
void ArmCpuAccountingIfAttachedLocked()
{
    if (g_cgroup_table.stats.active_pids == 0u)
    {
        return;
    }
#if defined(_MSC_VER) && !defined(__clang__)
    (void)_InterlockedExchange(&g_cpu_accounting_armed, 1L);
#else
    __atomic_store_n(&g_cpu_accounting_armed, 1u, __ATOMIC_RELEASE);
#endif
}
} // namespace

CgroupStatus CgroupAttachPid(u32 cgroup_id, u32 pid)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    const CgroupStatus st = CgroupTableAttachPid(&g_cgroup_table, cgroup_id, pid);
    ArmCpuAccountingIfAttachedLocked();
    return st;
}

bool CgroupCanForkPid(u32 parent_pid)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableCanForkPid(&g_cgroup_table, parent_pid);
}

CgroupStatus CgroupForkPid(u32 parent_pid, u32 child_pid)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    const CgroupStatus st = CgroupTableForkPid(&g_cgroup_table, parent_pid, child_pid);
    ArmCpuAccountingIfAttachedLocked();
    return st;
}

CgroupStatus CgroupDetachPid(u32 pid)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableDetachPid(&g_cgroup_table, pid);
}

CgroupStatus CgroupMigratePid(u32 pid, u32 dst_cgroup_id)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    const CgroupStatus st = CgroupTableMigratePid(&g_cgroup_table, pid, dst_cgroup_id);
    ArmCpuAccountingIfAttachedLocked();
    return st;
}

u32 CgroupLookupPid(u32 pid)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableLookupPid(&g_cgroup_table, pid);
}

CgroupStatus CgroupChargePidTask(u32 pid)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableChargePidTask(&g_cgroup_table, pid);
}

CgroupStatus CgroupUnchargePidTask(u32 pid)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableUnchargePidTask(&g_cgroup_table, pid);
}

CgroupStatus CgroupChargeMemory(u32 cgroup_id, u64 bytes, bool* out_high_pressure)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableChargeMemory(&g_cgroup_table, cgroup_id, bytes, out_high_pressure);
}

CgroupStatus CgroupUnchargeMemory(u32 cgroup_id, u64 bytes)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableUnchargeMemory(&g_cgroup_table, cgroup_id, bytes);
}

CgroupStatus CgroupChargePidMemory(u32 pid, u64 bytes, bool* out_high_pressure)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableChargePidMemory(&g_cgroup_table, pid, bytes, out_high_pressure);
}

CgroupStatus CgroupUnchargePidMemory(u32 pid, u64 bytes)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableUnchargePidMemory(&g_cgroup_table, pid, bytes);
}

CgroupStatus CgroupUnchargePidMemoryClamped(u32 pid, u64 bytes, u64* out_uncharged)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableUnchargePidMemoryClamped(&g_cgroup_table, pid, bytes, out_uncharged);
}

// GAP: cpu.weight is stored and reported (EffectiveCpuSharePpm) but the
// per-CPU MLFQ has no proportional-share pick — revisit with a CFS-style
// weighted vruntime design. cpu.max IS enforced: the scheduler tick charges
// CgroupChargePidCpu and a throttled task parks at its next return to ring 3
// (sched::SchedCgroupCpuThrottleCheckpoint) until CgroupPidCpuResumeUs.
CgroupStatus CgroupChargeCpu(u32 cgroup_id, u64 delta_us, u64 now_us)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableChargeCpu(&g_cgroup_table, cgroup_id, delta_us, now_us);
}

CgroupStatus CgroupTableChargePidCpu(CgroupTable* table, u32 pid, u64 delta_us, u64 now_us)
{
    if (table == nullptr || pid == 0u)
    {
        return CgroupStatus::InvalidArg;
    }
    // GAP: linear pid lookup on every tick while armed — revisit with a cgroup
    // id cached on the Process, kept coherent by attach/migrate/detach.
    const u32 cgroup_id = CgroupTableLookupPid(table, pid);
    if (cgroup_id == kCgroupInvalidId)
    {
        return CgroupStatus::NotFound;
    }
    const CgroupStatus st = CgroupTableChargeCpu(table, cgroup_id, delta_us, now_us);
    if (st == CgroupStatus::Ok && CgroupTableIsCpuThrottled(table, cgroup_id, now_us))
    {
        return CgroupStatus::CpuThrottled;
    }
    return st;
}

u64 CgroupTablePidCpuResumeUs(CgroupTable* table, u32 pid, u64 now_us)
{
    if (table == nullptr || pid == 0u)
    {
        return 0u;
    }
    const u32 cgroup_id = CgroupTableLookupPid(table, pid);
    if (cgroup_id == kCgroupInvalidId || !CgroupTableIsCpuThrottled(table, cgroup_id, now_us))
    {
        return 0u;
    }
    u64 resume_us = now_us;
    u32 cur = cgroup_id;
    for (u32 hop = 0u; hop <= kCgroupMaxDepth && cur < kCgroupMaxNodes; ++hop)
    {
        const CgroupNode& node = table->nodes[cur];
        if (!node.in_use)
        {
            break;
        }
        if (node.cpu_throttled && node.cpu_period_us != 0u)
        {
            const u64 period_end = (node.cpu_period_start_us > ~u64{0} - node.cpu_period_us)
                                       ? ~u64{0}
                                       : node.cpu_period_start_us + node.cpu_period_us;
            if (period_end > resume_us)
            {
                resume_us = period_end;
            }
        }
        if (cur == kCgroupRootId)
        {
            break;
        }
        cur = node.parent_id;
    }
    // Throttled must never read as "not throttled" (0) or as "now".
    return (resume_us > now_us) ? resume_us : ((now_us < ~u64{0}) ? (now_us + 1u) : ~u64{0});
}

CgroupStatus CgroupChargePidCpu(u32 pid, u64 delta_us, u64 now_us)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableChargePidCpu(&g_cgroup_table, pid, delta_us, now_us);
}

u64 CgroupPidCpuResumeUs(u32 pid, u64 now_us)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTablePidCpuResumeUs(&g_cgroup_table, pid, now_us);
}

bool CgroupCpuAccountingArmed()
{
#if defined(_MSC_VER) && !defined(__clang__)
    return _InterlockedCompareExchange(&g_cpu_accounting_armed, 0L, 0L) != 0L;
#else
    return __atomic_load_n(&g_cpu_accounting_armed, __ATOMIC_ACQUIRE) != 0u;
#endif
}

bool CgroupIsCpuThrottled(u32 cgroup_id, u64 now_us)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableIsCpuThrottled(&g_cgroup_table, cgroup_id, now_us);
}

bool CgroupReplenishCpu(u32 cgroup_id, u64 now_us)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableReplenishCpu(&g_cgroup_table, cgroup_id, now_us);
}

u32 CgroupEffectiveCpuSharePpm(u32 cgroup_id)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableEffectiveCpuSharePpm(&g_cgroup_table, cgroup_id);
}

bool CgroupGetNodeSnapshot(u32 cgroup_id, CgroupNodeSnapshot* out)
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableGetNodeSnapshot(&g_cgroup_table, cgroup_id, out);
}

CgroupStats CgroupGetStats()
{
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    return CgroupTableGetStats(&g_cgroup_table);
}

const CgroupTable* CgroupDefaultTableIdentity()
{
    return &g_cgroup_table;
}

i64 CgroupWithDefaultTableLocked(CgroupTableVisitorFn fn, void* ctx)
{
    if (fn == nullptr)
    {
        return -22; // -EINVAL
    }
    CgroupLockGuard guard(g_cgroup_lock);
    EnsureGlobalInitLocked();
    const i64 rc = fn(&g_cgroup_table, ctx);
    // The /sys/fs/cgroup bridge attaches/migrates through this visitor.
    ArmCpuAccountingIfAttachedLocked();
    return rc;
}

// ===========================================================================
// Combined Wave 20 Boot & Host Self-Test
// ===========================================================================

void RtCgroupSelfTest()
{
    using namespace duetos::sched::rt;

    // 1. RT priority bitmap 1..99 + FIFO vs RR + RT bandwidth throttle/replenish.
    RtRunqueueInit(&g_selftest_rt_rq, 0u);

    if (RtEnqueue(&g_selftest_rt_rq, 1u, RtClass::Fifo, 0u) != RtStatus::InvalidParam ||
        RtEnqueue(&g_selftest_rt_rq, 1u, RtClass::Fifo, 100u) != RtStatus::InvalidParam ||
        RtEnqueue(&g_selftest_rt_rq, 1u, RtClass::None, 50u) != RtStatus::InvalidParam)
    {
        EmitSelftestFail("rt-invalid-param");
        return;
    }

    if (RtEnqueue(&g_selftest_rt_rq, 10u, RtClass::Fifo, 1u) != RtStatus::Ok ||
        RtEnqueue(&g_selftest_rt_rq, 20u, RtClass::Fifo, 63u) != RtStatus::Ok ||
        RtEnqueue(&g_selftest_rt_rq, 30u, RtClass::Rr, 64u, 2u) != RtStatus::Ok ||
        RtEnqueue(&g_selftest_rt_rq, 31u, RtClass::Rr, 64u, 2u) != RtStatus::Ok ||
        RtEnqueue(&g_selftest_rt_rq, 40u, RtClass::Fifo, 99u) != RtStatus::Ok)
    {
        EmitSelftestFail("rt-enqueue");
        return;
    }

    // Strictly highest priority (99) wins; FIFO stays front across ticks until dequeued.
    const RtPickResult p99 = RtPickNext(&g_selftest_rt_rq, 1000u);
    if (p99.status != RtStatus::Ok || p99.task_id != 40u || p99.priority != 99u)
    {
        EmitSelftestFail("rt-pick-99");
        return;
    }
    const RtTickResult t_fifo = RtOnTick(&g_selftest_rt_rq, 40u, 10000u, 11000u);
    if (t_fifo.status != RtStatus::Ok || t_fifo.rotated || t_fifo.preempt_needed)
    {
        EmitSelftestFail("rt-fifo-stay");
        return;
    }
    if (RtDequeue(&g_selftest_rt_rq, 40u) != RtStatus::Ok)
    {
        EmitSelftestFail("rt-dequeue-99");
        return;
    }

    // RR at priority 64 rotates from 30 -> 31 after 2 ticks.
    const RtPickResult p64a = RtPickNext(&g_selftest_rt_rq, 12000u);
    if (p64a.status != RtStatus::Ok || p64a.task_id != 30u || p64a.priority != 64u)
    {
        EmitSelftestFail("rt-pick-64");
        return;
    }
    const RtTickResult tr1 = RtOnTick(&g_selftest_rt_rq, 30u, 10000u, 22000u);
    const RtTickResult tr2 = RtOnTick(&g_selftest_rt_rq, 30u, 10000u, 32000u);
    const RtPickResult p64b = RtPickNext(&g_selftest_rt_rq, 33000u);
    if (tr1.rotated || !tr2.quantum_expired || !tr2.rotated || p64b.task_id != 31u)
    {
        EmitSelftestFail("rt-rr-rotate");
        return;
    }

    // Bandwidth validation rejects runtime > period and period == 0.
    const RtBandwidthConfig bad_over{1000000ULL, 1000001ULL, true};
    const RtBandwidthConfig bad_zero{0ULL, 0ULL, true};
    if (RtSetBandwidthConfig(&g_selftest_rt_rq, bad_over, 40000u) != RtStatus::InvalidParam ||
        RtSetBandwidthConfig(&g_selftest_rt_rq, bad_zero, 40000u) != RtStatus::InvalidParam)
    {
        EmitSelftestFail("rt-bw-invalid");
        return;
    }

    // Exhaust 950ms/1000ms budget -> throttled -> replenish cleanly at period rollover.
    if (!RtBandwidthCharge(&g_selftest_rt_rq, 950000ULL, 500000ULL))
    {
        EmitSelftestFail("rt-bw-throttle");
        return;
    }
    if (RtPickNext(&g_selftest_rt_rq, 600000ULL).status != RtStatus::Throttled)
    {
        EmitSelftestFail("rt-bw-pick-blocked");
        return;
    }
    const RtPickResult p_after = RtPickNext(&g_selftest_rt_rq, 1000000ULL);
    if (p_after.status != RtStatus::Ok || p_after.task_id != 31u || RtIsThrottled(g_selftest_rt_rq))
    {
        EmitSelftestFail("rt-bw-replenish");
        return;
    }

    // 2. Hierarchical cgroup v2 controllers (pids.max, memory.high/.max, cpu.max, migration, cycle).
    CgroupTableInit(&g_selftest_cg_table);

    u32 team_id = kCgroupInvalidId;
    u32 svc_a = kCgroupInvalidId;
    u32 svc_b = kCgroupInvalidId;
    if (CgroupTableCreate(&g_selftest_cg_table, kCgroupRootId, "team", &team_id) != CgroupStatus::Ok ||
        CgroupTableCreate(&g_selftest_cg_table, team_id, "svc-a", &svc_a) != CgroupStatus::Ok ||
        CgroupTableCreate(&g_selftest_cg_table, team_id, "svc-b", &svc_b) != CgroupStatus::Ok)
    {
        EmitSelftestFail("cg-create");
        return;
    }

    // Cycle rejection: reparenting team under its own child svc-a must fail.
    if (CgroupTableReparent(&g_selftest_cg_table, team_id, svc_a) != CgroupStatus::CycleDetected)
    {
        EmitSelftestFail("cg-cycle");
        return;
    }

    // Hierarchical pids.max=2 on team, plus LCA sibling migration under full parent.
    if (CgroupTableSetPidsMax(&g_selftest_cg_table, team_id, 2u) != CgroupStatus::Ok ||
        CgroupTableAttachPid(&g_selftest_cg_table, svc_a, 101u) != CgroupStatus::Ok ||
        CgroupTableForkPid(&g_selftest_cg_table, 101u, 102u) != CgroupStatus::Ok ||
        CgroupTableAttachPid(&g_selftest_cg_table, svc_b, 103u) != CgroupStatus::PidsLimitExceeded)
    {
        EmitSelftestFail("cg-pids-max");
        return;
    }

    // Hierarchical memory.high + memory.max + cross-cgroup PID memory migration.
    if (CgroupTableSetMemoryLimits(&g_selftest_cg_table, team_id, 4096u, 8192u) != CgroupStatus::Ok)
    {
        EmitSelftestFail("cg-mem-limits");
        return;
    }
    bool high_p = false;
    if (CgroupTableChargePidMemory(&g_selftest_cg_table, 101u, 6144u, &high_p) != CgroupStatus::Ok || !high_p)
    {
        EmitSelftestFail("cg-mem-high");
        return;
    }
    if (CgroupTableChargePidMemory(&g_selftest_cg_table, 102u, 4096u, &high_p) != CgroupStatus::MemoryLimitExceeded)
    {
        EmitSelftestFail("cg-mem-oom");
        return;
    }
    // Migrate PID 101 (6144 bytes) from svc-a to svc-b under full team (pids=2, mem=6144).
    if (CgroupTableMigratePid(&g_selftest_cg_table, 101u, svc_b) != CgroupStatus::Ok)
    {
        EmitSelftestFail("cg-migrate");
        return;
    }

    CgroupNodeSnapshot snap_a{};
    CgroupNodeSnapshot snap_b{};
    CgroupNodeSnapshot snap_team{};
    if (!CgroupTableGetNodeSnapshot(&g_selftest_cg_table, svc_a, &snap_a) ||
        !CgroupTableGetNodeSnapshot(&g_selftest_cg_table, svc_b, &snap_b) ||
        !CgroupTableGetNodeSnapshot(&g_selftest_cg_table, team_id, &snap_team) || snap_a.pids_current != 1u ||
        snap_a.memory_current != 0u || snap_b.pids_current != 1u || snap_b.memory_current != 6144u ||
        snap_team.pids_current != 2u || snap_team.memory_current != 6144u)
    {
        EmitSelftestFail("cg-migrate-rollup");
        return;
    }

    // pids.max counts tasks: a thread of 102 is refused while team is full,
    // admitted once the limit grows, migrates with its process, and is
    // released with it on detach.
    if (CgroupTableChargePidTask(&g_selftest_cg_table, 102u) != CgroupStatus::PidsLimitExceeded ||
        CgroupTableSetPidsMax(&g_selftest_cg_table, team_id, 3u) != CgroupStatus::Ok ||
        CgroupTableChargePidTask(&g_selftest_cg_table, 102u) != CgroupStatus::Ok ||
        CgroupTableMigratePid(&g_selftest_cg_table, 102u, svc_b) != CgroupStatus::Ok ||
        !CgroupTableGetNodeSnapshot(&g_selftest_cg_table, svc_b, &snap_b) || snap_b.pids_current != 3u ||
        CgroupTableDetachPid(&g_selftest_cg_table, 102u) != CgroupStatus::Ok ||
        !CgroupTableGetNodeSnapshot(&g_selftest_cg_table, team_id, &snap_team) || snap_team.pids_current != 1u)
    {
        EmitSelftestFail("cg-pids-threads");
        return;
    }

    // cpu.weight + hierarchical cpu.max throttle & burst replenish.
    if (CgroupTableSetCpuWeight(&g_selftest_cg_table, svc_a, 300u) != CgroupStatus::Ok ||
        CgroupTableSetCpuWeight(&g_selftest_cg_table, svc_b, 100u) != CgroupStatus::Ok ||
        CgroupTableEffectiveCpuSharePpm(&g_selftest_cg_table, svc_a) != 750000u ||
        CgroupTableSetCpuMax(&g_selftest_cg_table, team_id, 20000u, 100000u, 10000u) != CgroupStatus::Ok)
    {
        EmitSelftestFail("cg-cpu-cfg");
        return;
    }
    if (CgroupTableChargeCpu(&g_selftest_cg_table, svc_b, 10000u, 0u) != CgroupStatus::Ok ||
        CgroupTableIsCpuThrottled(&g_selftest_cg_table, svc_a, 10000u))
    {
        EmitSelftestFail("cg-cpu-under");
        return;
    }
    // Period 2 starts at t=100000 with 10000us burst saved -> 30000us total limit.
    if (CgroupTableChargeCpu(&g_selftest_cg_table, svc_a, 25000u, 100000u) != CgroupStatus::Ok ||
        CgroupTableChargeCpu(&g_selftest_cg_table, svc_b, 5000u, 125000u) != CgroupStatus::CpuThrottled ||
        !CgroupTableIsCpuThrottled(&g_selftest_cg_table, svc_a, 130000u) ||
        CgroupTableIsCpuThrottled(&g_selftest_cg_table, svc_a, 200000u))
    {
        EmitSelftestFail("cg-cpu-burst-throttle");
        return;
    }

    EmitSelftestPass("rt-bitmap+fifo/rr+bw-throttle+cgroup-pids/threads/mem/cpu");
}

} // namespace duetos::proc::cgroup
