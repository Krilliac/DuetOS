#pragma once

#include "proc/cgroup.h"
#include "sched/rt_policy.h"
#include "util/types.h"

/*
 * DuetOS — `/sys/fs/cgroup` Pseudo-Filesystem Control-File Engine &
 * Linux RT Scheduler Syscall Policy Adapter (Wave 21 Track 5).
 *
 * Pure, freestanding C++23 module layered directly over `duetos::proc::cgroup`
 * and `duetos::sched::rt` with zero heap allocation, zero `std::*`
 * dependencies, and < 2 KiB stack frames:
 *
 *   1. Virtual cgroup v2 directory/file engine (`CgroupFsRead`,
 *      `CgroupFsWrite`, `CgroupFsMkdir`, `CgroupFsRmdir`, `CgroupFsListDir`,
 *      `CgroupFsStat`, `CgroupFsResolvePath`):
 *      - Operates on a caller-supplied `CgroupTable*` (caller-synchronized) or
 *        on the lock-protected default kernel cgroupfs table when `table` is
 *        `nullptr`.
 *      - Strict path resolver mapping `""`/`"/"` -> root cgroup and
 *        `"/grp/sub"` -> child lookup while rejecting `".."`, `"."`, `"//"`,
 *        backslashes, control/whitespace characters, trailing slashes on
 *        control files, traversal past files, and unknown cgroups.
 *      - Control files:
 *          * `cgroup.procs`           (RW, 0644) — local PID list / attach+migrate
 *          * `cgroup.subtree_control` (RW, 0644) — `+/-cpu|memory|pids` atomic
 *            delegation toggle (root defaults to `cpu memory pids`; non-root
 *            defaults to empty and enforces availability in descendants)
 *          * `cgroup.controllers`     (RO, 0444) — controllers delegated by parent
 *          * `cgroup.stat`            (RO, 0444) — `nr_descendants` / `nr_dying_descendants`
 *          * `cpu.max`                (RW, 0644) — `"<quota> <period>\n"` / `"max <period>\n"`
 *          * `cpu.weight`             (RW, 0644) — `1..10000`
 *          * `cpu.stat`               (RO, 0444) — `usage_usec`, `nr_periods`, `nr_throttled`
 *          * `memory.max`             (RW, 0644) — `"max"` or bytes (u64)
 *          * `memory.high`            (RW, 0644) — `"max"` or bytes (u64)
 *          * `memory.current`         (RO, 0444) — hierarchical memory bytes
 *          * `pids.max`               (RW, 0644) — `"max"` or count (u32)
 *          * `pids.current`           (RO, 0444) — hierarchical active PID count
 *      - Strict bounded integer parsing rejecting negative numbers, overflow,
 *        embedded NULs, trailing junk, and writes to read-only files (`-EACCES`).
 *
 *   2. Linux RT Scheduler Syscall Policy Adapter (`RtPolicyAdapter` +
 *      `LinuxSchedSetScheduler`, `LinuxSchedGetScheduler`,
 *      `LinuxSchedSetParam`, `LinuxSchedGetParam`, `LinuxSchedGetPriorityMin`,
 *      `LinuxSchedGetPriorityMax`, `LinuxSchedRrGetInterval`) over
 *      `duetos::sched::rt::RtRunqueueState*`:
 *      - Enforces `SCHED_FIFO`/`SCHED_RR` priority bounds `1..99` (`-EINVAL`),
 *        requires `caller_has_nice_cap` to configure RT scheduling (`-EPERM`),
 *        and allows lowering back to `SCHED_OTHER` (priority `0`) via
 *        `RtDequeue` without privilege.
 *
 *   3. Boot & host self-test `CgroupFsSelfTest()` using isolated static
 *      workspaces and emitting `[cgroup-fs-selftest] PASS (...)\n` (or FAIL +
 *      `KBP_PROBE_V(ProbeId::kBootSelftestFail, 0x2105u)`).
 */

namespace duetos::proc::cgroup
{

// ===========================================================================
// Canonical Linux Negative Errno Constants
// ===========================================================================

inline constexpr i64 kCgroupFsErrPerm = -1;         // -EPERM
inline constexpr i64 kCgroupFsErrNoEnt = -2;        // -ENOENT
inline constexpr i64 kCgroupFsErrSrch = -3;         // -ESRCH
inline constexpr i64 kCgroupFsErrAgain = -11;       // -EAGAIN
inline constexpr i64 kCgroupFsErrNoMem = -12;       // -ENOMEM
inline constexpr i64 kCgroupFsErrAcces = -13;       // -EACCES
inline constexpr i64 kCgroupFsErrBusy = -16;        // -EBUSY
inline constexpr i64 kCgroupFsErrExist = -17;       // -EEXIST
inline constexpr i64 kCgroupFsErrNotDir = -20;      // -ENOTDIR
inline constexpr i64 kCgroupFsErrIsDir = -21;       // -EISDIR
inline constexpr i64 kCgroupFsErrInval = -22;       // -EINVAL
inline constexpr i64 kCgroupFsErrNoSpc = -28;       // -ENOSPC
inline constexpr i64 kCgroupFsErrRoFs = -30;        // -EROFS
inline constexpr i64 kCgroupFsErrRange = -34;       // -ERANGE
inline constexpr i64 kCgroupFsErrNameTooLong = -36; // -ENAMETOOLONG
inline constexpr i64 kCgroupFsErrNotEmpty = -39;    // -ENOTEMPTY

// ===========================================================================
// Virtual cgroup v2 Filesystem Types & Constants
// ===========================================================================

inline constexpr u32 kCgroupFsMaxPath = 256u;
inline constexpr u32 kCgroupFsMaxWriteLen = 256u;
inline constexpr u32 kCgroupFsControlFileCount = 12u;
inline constexpr u32 kCgroupFsMaxDirEntries = kCgroupMaxNodes + kCgroupFsControlFileCount;

inline constexpr u32 kCgroupFsModeDir = 0755u;
inline constexpr u32 kCgroupFsModeRwFile = 0644u;
inline constexpr u32 kCgroupFsModeRoFile = 0444u;

inline constexpr u8 kCgroupCtrlCpu = 1u << 0u;
inline constexpr u8 kCgroupCtrlMemory = 1u << 1u;
inline constexpr u8 kCgroupCtrlPids = 1u << 2u;
inline constexpr u8 kCgroupCtrlAll = kCgroupCtrlCpu | kCgroupCtrlMemory | kCgroupCtrlPids;

enum class CgroupFsNodeType : u8
{
    None = 0,
    Directory = 1,
    File = 2,
};

enum class CgroupFsControlFile : u8
{
    None = 0,
    CgroupProcs = 1,
    CgroupSubtreeControl = 2,
    CgroupControllers = 3,
    CgroupStat = 4,
    CpuMax = 5,
    CpuWeight = 6,
    CpuStat = 7,
    MemoryMax = 8,
    MemoryHigh = 9,
    MemoryCurrent = 10,
    PidsMax = 11,
    PidsCurrent = 12,
};

struct CgroupFsResolvedPath
{
    CgroupFsNodeType type;
    CgroupFsControlFile control_file;
    u32 cgroup_id;
};

struct CgroupFsStatInfo
{
    CgroupFsNodeType type;
    CgroupFsControlFile control_file;
    u32 cgroup_id;
    u32 mode;
    u32 size;
    bool writable;
};

struct CgroupFsDirEntry
{
    char name[kCgroupNameMax];
    CgroupFsNodeType type;
    u32 mode;
    u32 cgroup_id;
};

// ===========================================================================
// Virtual cgroup v2 Filesystem API
// ===========================================================================

/// Ensure the default kernel cgroupfs table is initialized.
void CgroupFsInit();

/// Reset sidecar control metadata (e.g. `cgroup.subtree_control` masks) for
/// `table` (or for the default kernel cgroupfs table when `table == nullptr`).
void CgroupFsResetMetadata(const CgroupTable* table);

/// Resolve a cgroup v2 virtual path (`""`/`"/"` -> root, `"/grp/sub"` -> child
/// directory, `"/grp/cpu.max"` -> control file).
/// Returns 0 on success or negative Linux errno.
i64 CgroupFsResolvePath(CgroupTable* table, const char* path, CgroupFsResolvedPath* out);

/// Read a cgroup v2 control file starting at byte `offset` into
/// `out_buf[0..buf_len)`. Returns bytes read (`>= 0`, `0` on EOF) or negative
/// Linux errno.
i64 CgroupFsRead(CgroupTable* table, const char* path, u64 offset, char* out_buf, usize buf_len);

/// Write `data[0..data_len)` to a writable cgroup v2 control file at `path`.
/// Returns `static_cast<i64>(data_len)` on success or negative Linux errno
/// (`-EACCES` on RO control files, `-EISDIR` on directories, `-EINVAL`/`-ERANGE`
/// on malformed or out-of-range values).
i64 CgroupFsWrite(CgroupTable* table, const char* path, const char* data, usize data_len);

/// Create a child cgroup directory at `path`. Returns 0 on success (optionally
/// storing the created cgroup ID in `out_id`) or negative Linux errno.
i64 CgroupFsMkdir(CgroupTable* table, const char* path, u32* out_id = nullptr);

/// Remove an empty non-root cgroup directory at `path`. Returns 0 on success
/// or negative Linux errno (`-EBUSY` on root, `-ENOTEMPTY` if populated,
/// `-ENOTDIR` on control files).
i64 CgroupFsRmdir(CgroupTable* table, const char* path);

/// List control files and direct child cgroup directories under `path`.
/// Writes up to `max_entries` into `out_entries`, optionally reports total
/// directory entry count in `out_total`, and returns entries written (`>= 0`)
/// or negative Linux errno.
i64 CgroupFsListDir(CgroupTable* table, const char* path, CgroupFsDirEntry* out_entries, u32 max_entries,
                    u32* out_total = nullptr);

/// Populate `out_stat` for the cgroup directory or control file at `path`.
/// Returns 0 on success or negative Linux errno.
i64 CgroupFsStat(CgroupTable* table, const char* path, CgroupFsStatInfo* out_stat);

// ===========================================================================
// Linux RT Scheduler Syscall Policy Adapter (`sched_*`)
// ===========================================================================

inline constexpr i32 kLinuxSchedOther = 0;
inline constexpr i32 kLinuxSchedFifo = 1;
inline constexpr i32 kLinuxSchedRr = 2;
inline constexpr i32 kLinuxSchedBatch = 3;
inline constexpr i32 kLinuxSchedIdle = 5;

/// Default scheduler tick period in nanoseconds (100 Hz -> 10 ms/tick).
inline constexpr u64 kLinuxDefaultTickNs = 10000000ULL;

/// Configure a task's Linux scheduling policy and static priority against `rq`.
///   - `kLinuxSchedFifo`/`kLinuxSchedRr`: priority must be in `[1..99]`
///     (`-EINVAL`), requires `caller_has_nice_cap` (`-EPERM`), and enqueues
///     (or updates) the task in `rq`.
///   - `kLinuxSchedOther`/`kLinuxSchedBatch`/`kLinuxSchedIdle`: priority must
///     be `0` (`-EINVAL`), allowed without privilege, and removes any existing
///     RT runqueue entry via `RtDequeue`.
/// Returns 0 on success or negative Linux errno.
i64 LinuxSchedSetScheduler(sched::rt::RtRunqueueState* rq, u32 task_id, i32 policy, i32 priority,
                           bool caller_has_nice_cap, u32 rr_quantum_ticks = sched::rt::kRtDefaultRrQuantumTicks);

/// Query a task's current Linux scheduling policy (`kLinuxSchedOther`,
/// `kLinuxSchedFifo`, or `kLinuxSchedRr`), or negative Linux errno on invalid
/// arguments.
i64 LinuxSchedGetScheduler(const sched::rt::RtRunqueueState* rq, u32 task_id);

/// Update a task's static scheduling priority without changing its policy.
/// Requires `caller_has_nice_cap` for RT tasks (`-EPERM`) and validates bounds
/// (`1..99` for RT, `0` for `SCHED_OTHER`, returning `-EINVAL` otherwise).
i64 LinuxSchedSetParam(sched::rt::RtRunqueueState* rq, u32 task_id, i32 priority, bool caller_has_nice_cap);

/// Query a task's static scheduling priority (`0` for `SCHED_OTHER`, `1..99`
/// for RT tasks). Returns 0 on success or negative Linux errno.
i64 LinuxSchedGetParam(const sched::rt::RtRunqueueState* rq, u32 task_id, i32* out_priority);

/// Return minimum static priority for `policy` (`0` for non-RT, `1` for
/// FIFO/RR) or `-EINVAL` for unknown policies.
i64 LinuxSchedGetPriorityMin(i32 policy);

/// Return maximum static priority for `policy` (`0` for non-RT, `99` for
/// FIFO/RR) or `-EINVAL` for unknown policies.
i64 LinuxSchedGetPriorityMax(i32 policy);

/// Query the `SCHED_RR` timeslice in nanoseconds for `task_id` (`0` for
/// `SCHED_FIFO`, `rr_quantum_ticks * tick_ns` for `SCHED_RR`, or default RR
/// quantum for `SCHED_OTHER`). Returns 0 on success or negative Linux errno.
i64 LinuxSchedRrGetInterval(const sched::rt::RtRunqueueState* rq, u32 task_id, u64* out_ns,
                            u64 tick_ns = kLinuxDefaultTickNs);

/// Stateful convenience adapter binding an `RtRunqueueState*` and tick period
/// for Linux `sched_*` syscall handlers.
class RtPolicyAdapter
{
  public:
    constexpr explicit RtPolicyAdapter(sched::rt::RtRunqueueState* rq = nullptr, u64 tick_ns = kLinuxDefaultTickNs)
        : m_rq(rq), m_tick_ns(tick_ns)
    {
    }

    void BindRunqueue(sched::rt::RtRunqueueState* rq) { m_rq = rq; }

    sched::rt::RtRunqueueState* Runqueue() const { return m_rq; }

    u64 TickNs() const { return m_tick_ns; }

    i64 SetScheduler(u32 task_id, i32 policy, i32 priority, bool caller_has_nice_cap,
                     u32 rr_quantum_ticks = sched::rt::kRtDefaultRrQuantumTicks) const;
    i64 GetScheduler(u32 task_id) const;
    i64 SetParam(u32 task_id, i32 priority, bool caller_has_nice_cap) const;
    i64 GetParam(u32 task_id, i32* out_priority) const;
    i64 GetPriorityMin(i32 policy) const;
    i64 GetPriorityMax(i32 policy) const;
    i64 RrGetInterval(u32 task_id, u64* out_ns) const;

  private:
    sched::rt::RtRunqueueState* m_rq;
    u64 m_tick_ns;
};

// ===========================================================================
// Wave 21 Track 5 Boot & Host Self-Test
// ===========================================================================

/// Verify the `/sys/fs/cgroup` pseudo-filesystem engine (hierarchy mkdir/rmdir,
/// path traversal rejection, all 12 control files, strict bounded parsing,
/// RO enforcement, PID migration) and the Linux RT scheduler policy adapter
/// (capability gating, priority bounds, FIFO/RR enqueue/dequeue, RR interval).
/// Uses isolated static workspaces and emits `[cgroup-fs-selftest] PASS (...)\n`
/// or `FAIL` + `KBP_PROBE_V(ProbeId::kBootSelftestFail, 0x2105u)`.
void CgroupFsSelfTest();

} // namespace duetos::proc::cgroup
