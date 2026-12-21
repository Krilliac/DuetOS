#pragma once

#include "util/types.h"

/*
 * DuetOS — Hierarchical cgroup v2 Resource Controller (Wave 20).
 *
 * Pure, freestanding fixed-capacity cgroup v2 hierarchy with zero heap
 * allocation and zero `std::*` dependencies. Implements:
 *   1. Fixed node pool (`kCgroupMaxNodes = 32`, root cgroup ID `0`),
 *      cycle-free parent-child hierarchy bounded to depth `<= kCgroupMaxDepth`
 *      (`8`), and fixed PID membership table (`kCgroupMaxPids = 128`) with
 *      atomic LCA-aware cross-cgroup PID migration.
 *   2. Hierarchical controllers enforced up the entire ancestor chain
 *      (fail-closed if ANY ancestor limit would be breached):
 *      - `pids.max`: hierarchical active PID count <= `pids_max`, with atomic
 *        pre-check before fork/attach/migrate/reparent.
 *      - `memory.high` (soft pressure signal) & `memory.max` (hard OOM/ENOMEM
 *        rejection), with hierarchical rollup on charge, uncharge, detach, and
 *        migration.
 *      - `cpu.weight` (`1..10000`, default `100`) & `cpu.max` (`quota_us` /
 *        `period_us` + optional `burst_us` bandwidth throttle & replenish).
 *   3. Exported telemetry counters (`CgroupStats`) and a boot/host self-test
 *      `RtCgroupSelfTest()` exercising both `sched::rt` and `proc::cgroup`.
 *
 * Threading:
 *   - Global facade functions (`Cgroup*`) synchronize via an internal IRQ-safe
 *     spinlock (`sync::SpinLockGuard` in kernel builds; atomic spinlock in
 *     hosted tests). Logging is NEVER performed while any spinlock is held.
 *   - `g_cgroup_lock` (`kLockClassCgroup`) is a leaf relative to scheduler,
 *     process, and Linux-bridge locks: it is taken from the scheduler tick
 *     (after `g_sched_lock` is released) and nothing taken while holding it
 *     may acquire `g_sched_lock`, a runqueue lock, a process lock, or
 *     `g_ext_lock` (only `g_sidecar_lock` may nest inside it).
 *   - Pure table functions (`CgroupTable*`) operate on a caller-owned
 *     `CgroupTable*` (must live in static or heap storage — not on a small
 *     kernel stack).
 */

namespace duetos::proc::cgroup
{

inline constexpr u32 kCgroupMaxNodes = 32u;
inline constexpr u32 kCgroupRootId = 0u;
inline constexpr u32 kCgroupInvalidId = 0xFFFFFFFFu;
inline constexpr u32 kCgroupMaxDepth = 8u;
inline constexpr u32 kCgroupMaxPids = 128u;
inline constexpr u32 kCgroupNameMax = 32u;

inline constexpr u32 kCgroupUnlimitedPids = 0xFFFFFFFFu;
inline constexpr u64 kCgroupUnlimitedMemory = 0xFFFFFFFFFFFFFFFFULL;
inline constexpr u64 kCgroupUnlimitedCpuQuota = 0xFFFFFFFFFFFFFFFFULL;

inline constexpr u32 kCgroupCpuWeightMin = 1u;
inline constexpr u32 kCgroupCpuWeightMax = 10000u;
inline constexpr u32 kCgroupCpuWeightDefault = 100u;
inline constexpr u64 kCgroupDefaultCpuPeriodUs = 100000ULL;

static_assert(kCgroupMaxNodes == 32u, "kCgroupMaxNodes must be 32 (fits 32-bit ancestor bitmask)");
static_assert(kCgroupRootId == 0u, "root cgroup ID must be 0");
static_assert(kCgroupMaxDepth == 8u, "kCgroupMaxDepth must be 8");
static_assert(kCgroupMaxPids == 128u, "kCgroupMaxPids must be 128");

enum class CgroupStatus : u8
{
    Ok = 0,
    InvalidArg = 1,
    NotFound = 2,
    AlreadyExists = 3,
    PoolExhausted = 4,
    DepthExceeded = 5,
    CycleDetected = 6,
    NotEmpty = 7,
    PidsLimitExceeded = 8,
    MemoryLimitExceeded = 9,
    CpuThrottled = 10,
    ProtectedRoot = 11,
};

struct CgroupNode
{
    bool in_use;
    u32 id;
    u32 parent_id;
    u32 depth;
    u32 child_count;
    char name[kCgroupNameMax];

    // pids controller
    u32 pids_max;
    u32 pids_current; // hierarchical (self + all descendants)
    u32 pids_local;   // directly attached to this node

    // memory controller
    u64 memory_high;
    u64 memory_max;
    u64 memory_current; // hierarchical (self + all descendants)
    u64 memory_peak;
    bool memory_high_pressure;

    // cpu controller
    u32 cpu_weight;
    u64 cpu_quota_us;
    u64 cpu_period_us;
    u64 cpu_burst_us;
    u64 cpu_burst_bucket_us;
    u64 cpu_period_start_us;
    u64 cpu_consumed_us;
    u64 cpu_total_usage_us;
    u64 cpu_nr_periods;
    u64 cpu_nr_throttled;
    bool cpu_period_anchored;
    bool cpu_throttled;
};

struct CgroupPidEntry
{
    bool in_use;
    u32 pid;
    u32 cgroup_id;
    u64 memory_bytes;
    // Additional same-process tasks (Linux CLONE_THREAD siblings) charged
    // against `pids.max` on top of the process itself. `pids.current` counts
    // tasks, so detach and migration move `1 + extra_tasks` units.
    u32 extra_tasks;
};

struct CgroupStats
{
    u32 active_nodes;
    u32 active_pids;
    u64 nodes_created;
    u64 nodes_destroyed;
    u64 pid_attaches;
    u64 pid_detaches;
    u64 pid_migrations;
    u64 pids_limit_rejects;
    u64 memory_charges;
    u64 memory_uncharges;
    u64 memory_high_events;
    u64 memory_oom_rejects;
    u64 cpu_charges;
    u64 cpu_throttles;
    u64 cpu_replenishes;
    u64 cycle_rejects;
    u64 depth_rejects;
};

struct CgroupNodeSnapshot
{
    u32 id;
    u32 parent_id;
    u32 depth;
    u32 child_count;
    char name[kCgroupNameMax];

    u32 pids_max;
    u32 pids_current;
    u32 pids_local;

    u64 memory_high;
    u64 memory_max;
    u64 memory_current;
    u64 memory_peak;
    bool memory_high_pressure;

    u32 cpu_weight;
    u64 cpu_quota_us;
    u64 cpu_period_us;
    u64 cpu_burst_us;
    u64 cpu_burst_bucket_us;
    u64 cpu_consumed_us;
    u64 cpu_total_usage_us;
    u64 cpu_nr_periods;
    u64 cpu_nr_throttled;
    bool cpu_throttled;
};

struct CgroupTable
{
    CgroupNode nodes[kCgroupMaxNodes];
    CgroupPidEntry pids[kCgroupMaxPids];
    CgroupStats stats;
    bool initialized;
};

// ===========================================================================
// Pure Table API (caller-synchronized, no internal locks)
// ===========================================================================

void CgroupTableInit(CgroupTable* table);

CgroupStatus CgroupTableCreate(CgroupTable* table, u32 parent_id, const char* name, u32* out_id);
CgroupStatus CgroupTableDestroy(CgroupTable* table, u32 cgroup_id);
CgroupStatus CgroupTableReparent(CgroupTable* table, u32 cgroup_id, u32 new_parent_id);
bool CgroupTableWouldCreateCycle(const CgroupTable* table, u32 cgroup_id, u32 candidate_parent_id);

CgroupStatus CgroupTableSetPidsMax(CgroupTable* table, u32 cgroup_id, u32 pids_max);
CgroupStatus CgroupTableSetMemoryLimits(CgroupTable* table, u32 cgroup_id, u64 memory_high, u64 memory_max);
CgroupStatus CgroupTableSetCpuWeight(CgroupTable* table, u32 cgroup_id, u32 weight);
CgroupStatus CgroupTableSetCpuMax(CgroupTable* table, u32 cgroup_id, u64 quota_us, u64 period_us, u64 burst_us = 0u);

CgroupStatus CgroupTableAttachPid(CgroupTable* table, u32 cgroup_id, u32 pid);
bool CgroupTableCanForkPid(const CgroupTable* table, u32 parent_pid);
CgroupStatus CgroupTableForkPid(CgroupTable* table, u32 parent_pid, u32 child_pid);
CgroupStatus CgroupTableDetachPid(CgroupTable* table, u32 pid);
CgroupStatus CgroupTableMigratePid(CgroupTable* table, u32 pid, u32 dst_cgroup_id);
u32 CgroupTableLookupPid(const CgroupTable* table, u32 pid);
/// Charge one extra task (a thread of an attached process) against `pids.max`
/// up the ancestor chain of `pid`'s cgroup. `NotFound` when `pid` is not
/// attached (unconstrained); `PidsLimitExceeded` with zero mutation when any
/// ancestor is at its limit.
CgroupStatus CgroupTableChargePidTask(CgroupTable* table, u32 pid);
/// Release one task charged by `CgroupTableChargePidTask`. `NotFound` when
/// `pid` is unattached; `InvalidArg` when it holds no extra task charge.
CgroupStatus CgroupTableUnchargePidTask(CgroupTable* table, u32 pid);

CgroupStatus CgroupTableChargeMemory(CgroupTable* table, u32 cgroup_id, u64 bytes, bool* out_high_pressure = nullptr);
CgroupStatus CgroupTableUnchargeMemory(CgroupTable* table, u32 cgroup_id, u64 bytes);
CgroupStatus CgroupTableChargePidMemory(CgroupTable* table, u32 pid, u64 bytes, bool* out_high_pressure = nullptr);
CgroupStatus CgroupTableUnchargePidMemory(CgroupTable* table, u32 pid, u64 bytes);
/// Clamped pid memory uncharge: releases `min(bytes, pid_entry.memory_bytes)`
/// up the ancestor chain. Returns `NotFound` when `pid` is unattached; `Ok`
/// otherwise (never fails with `InvalidArg` when `bytes` exceeds the current
/// charge). Writes the actual bytes released to `*out_uncharged` if non-null.
CgroupStatus CgroupTableUnchargePidMemoryClamped(CgroupTable* table, u32 pid, u64 bytes, u64* out_uncharged = nullptr);

CgroupStatus CgroupTableChargeCpu(CgroupTable* table, u32 cgroup_id, u64 delta_us, u64 now_us);
bool CgroupTableIsCpuThrottled(CgroupTable* table, u32 cgroup_id, u64 now_us);
bool CgroupTableReplenishCpu(CgroupTable* table, u32 cgroup_id, u64 now_us);
u32 CgroupTableEffectiveCpuSharePpm(const CgroupTable* table, u32 cgroup_id);
/// Charge `delta_us` of CPU time run by `pid` at `now_us` against its cgroup
/// (cpu.max accounting up the ancestor chain). `NotFound` when `pid` is not
/// attached; `CpuThrottled` when any ancestor is throttled after the charge
/// (including one that was already throttled); `Ok` otherwise.
CgroupStatus CgroupTableChargePidCpu(CgroupTable* table, u32 pid, u64 delta_us, u64 now_us);
/// 0 when `pid` is unattached or its cgroup chain is not throttled at
/// `now_us` (lazily replenishing due periods); otherwise the earliest time
/// (> now_us) at which every throttled ancestor's current period has ended.
u64 CgroupTablePidCpuResumeUs(CgroupTable* table, u32 pid, u64 now_us);

bool CgroupTableGetNodeSnapshot(const CgroupTable* table, u32 cgroup_id, CgroupNodeSnapshot* out);
CgroupStats CgroupTableGetStats(const CgroupTable* table);

// ===========================================================================
// Global Lock-Protected Kernel Facade
// ===========================================================================

void CgroupInit();

CgroupStatus CgroupCreate(u32 parent_id, const char* name, u32* out_id);
CgroupStatus CgroupDestroy(u32 cgroup_id);
CgroupStatus CgroupReparent(u32 cgroup_id, u32 new_parent_id);

CgroupStatus CgroupSetPidsMax(u32 cgroup_id, u32 pids_max);
CgroupStatus CgroupSetMemoryLimits(u32 cgroup_id, u64 memory_high, u64 memory_max);
CgroupStatus CgroupSetCpuWeight(u32 cgroup_id, u32 weight);
CgroupStatus CgroupSetCpuMax(u32 cgroup_id, u64 quota_us, u64 period_us, u64 burst_us = 0u);

CgroupStatus CgroupAttachPid(u32 cgroup_id, u32 pid);
bool CgroupCanForkPid(u32 parent_pid);
CgroupStatus CgroupForkPid(u32 parent_pid, u32 child_pid);
CgroupStatus CgroupDetachPid(u32 pid);
CgroupStatus CgroupMigratePid(u32 pid, u32 dst_cgroup_id);
u32 CgroupLookupPid(u32 pid);
CgroupStatus CgroupChargePidTask(u32 pid);
CgroupStatus CgroupUnchargePidTask(u32 pid);

CgroupStatus CgroupChargeMemory(u32 cgroup_id, u64 bytes, bool* out_high_pressure = nullptr);
CgroupStatus CgroupUnchargeMemory(u32 cgroup_id, u64 bytes);
CgroupStatus CgroupChargePidMemory(u32 pid, u64 bytes, bool* out_high_pressure = nullptr);
CgroupStatus CgroupUnchargePidMemory(u32 pid, u64 bytes);
CgroupStatus CgroupUnchargePidMemoryClamped(u32 pid, u64 bytes, u64* out_uncharged = nullptr);

CgroupStatus CgroupChargeCpu(u32 cgroup_id, u64 delta_us, u64 now_us);
bool CgroupIsCpuThrottled(u32 cgroup_id, u64 now_us);
bool CgroupReplenishCpu(u32 cgroup_id, u64 now_us);
u32 CgroupEffectiveCpuSharePpm(u32 cgroup_id);
CgroupStatus CgroupChargePidCpu(u32 pid, u64 delta_us, u64 now_us);
u64 CgroupPidCpuResumeUs(u32 pid, u64 now_us);
/// Lock-free: true once any pid has been attached to the global table through
/// any path (facades or CgroupWithDefaultTableLocked). Latched, never cleared;
/// lets the scheduler tick skip the cgroup lock on systems that never use cgroups.
bool CgroupCpuAccountingArmed();

bool CgroupGetNodeSnapshot(u32 cgroup_id, CgroupNodeSnapshot* out);
CgroupStats CgroupGetStats();

/// Canonical pointer identity of the unified global kernel cgroup table
/// (for sidecar metadata keying only; callers must never dereference without
/// holding the global cgroup lock via `CgroupWithDefaultTableLocked`).
const CgroupTable* CgroupDefaultTableIdentity();

/// Execute `fn` against the single unified global kernel cgroup table while
/// holding the global cgroup spinlock (auto-initializing the table on first
/// use). `fn` must never block, allocate, log, or touch user memory.
using CgroupTableVisitorFn = i64 (*)(CgroupTable* table, void* ctx);
i64 CgroupWithDefaultTableLocked(CgroupTableVisitorFn fn, void* ctx);

// ===========================================================================
// Combined Wave 20 Boot & Host Self-Test
// ===========================================================================

/// Verify RT scheduler policy (O(1) 1..99 bitmap, FIFO/RR, RT bandwidth cap)
/// and hierarchical cgroup v2 controllers (`pids.max`, `memory.high`/`.max`,
/// `cpu.weight`/`.max` + burst replenish, LCA migration, cycle/depth guards).
/// Uses isolated static workspaces (stack frame < 2 KiB, leaves live global
/// cgroup state untouched) and emits `[rt-cgroup-selftest] PASS (...)\n` or
/// `FAIL` + `KBP_PROBE_V(ProbeId::kBootSelftestFail, 0x2005u)`.
void RtCgroupSelfTest();

} // namespace duetos::proc::cgroup
