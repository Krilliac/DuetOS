#pragma once

#include "proc/cgroup_fs.h"
#include "proc/process.h"
#include "util/types.h"

/*
 * DuetOS — Linux `/sys/fs/cgroup` VFS Bridge & Live RT Scheduler Syscall
 * Helpers (Wave 22).
 *
 * Bridges Linux-ABI file/directory syscalls (`openat`, `mkdir`/`mkdirat`,
 * `rmdir`/`unlinkat(AT_REMOVEDIR)`, `stat`/`newfstatat`, `fstat`, `read`,
 * `write`, `getdents64`) onto the unified freestanding cgroup v2 engine
 * (`kernel/proc/cgroup.{h,cpp}` + `kernel/proc/cgroup_fs.{h,cpp}`).
 *
 * FD encoding inside `core::Process::LinuxFd` (`state == 2`):
 *   - `vfs_backing == kLinuxFdBackingCgroup` (`10`)
 *   - `vfs_subkind == kLinuxCgroupSubkindFile` (`0`) for control files
 *   - `vfs_subkind == kLinuxCgroupSubkindDir` (`1`) for cgroup directories
 *   - `first_cluster == cgroup_id`
 *   - `path` holds the NUL-terminated full canonical `/sys/fs/cgroup` or
 *     `/sys/fs/cgroup/...` path (so `/proc/self/fd/<fd>` reflects the true
 *     virtual mount path; internal ops strip the prefix via
 *     `LinuxCgroupToRelativePath`).
 *
 * Capability policy:
 *   - Reading/listing requires `kCapFsRead`, `kCapServiceControl`, or `kCapDebug`.
 *   - Mutating opens (`O_WRONLY`/`O_RDWR`/`O_TRUNC`/`O_CREAT`), `write`,
 *     `mkdir`, and `rmdir` strictly require `kCapServiceControl` or `kCapDebug`
 *     (ordinary `kCapFsWrite` is NEVER sufficient to reconfigure cgroup v2).
 *   - Read-only control files (`cgroup.controllers`, `cgroup.stat`, `cpu.stat`,
 *     `memory.current`, `pids.current`) reject mutating opens and writes with
 *     `-EACCES`.
 *   - Writing `cgroup.procs` validates live target PID existence (`-ESRCH` for
 *     nonexistent/dead PIDs).
 */

namespace duetos::subsystems::linux
{

inline constexpr u8 kLinuxFdBackingCgroup = 10u;
inline constexpr u8 kLinuxCgroupSubkindFile = 0u;
inline constexpr u8 kLinuxCgroupSubkindDir = 1u;

/// Return true iff `canon_path` is `"/sys/fs/cgroup"` or under `"/sys/fs/cgroup/"`.
bool LinuxCgroupIsPath(const char* canon_path);

/// Strip the `"/sys/fs/cgroup"` mount prefix into a cgroup-relative path
/// (`"/sys/fs/cgroup"` -> `"/"`, `"/sys/fs/cgroup/app/cpu.max"` -> `"/app/cpu.max"`).
/// Returns false if `canon_path` is not under `/sys/fs/cgroup` or does not fit `out_cap`.
bool LinuxCgroupToRelativePath(const char* canon_path, char* out_rel, usize out_cap);

/// Return true iff `snap` is a live Linux cgroup file or directory descriptor.
bool LinuxCgroupIsFd(const core::Process::LinuxFd& snap);

/// Return true iff `snap` is a live Linux cgroup directory descriptor.
bool LinuxCgroupIsDirFd(const core::Process::LinuxFd& snap);

/// Open a cgroup v2 directory or control file under `/sys/fs/cgroup`.
/// Allocates and binds a lowest free Linux FD (`>= 3`) on `p`.
/// Returns allocated fd (`>= 3`) or negative Linux errno.
i64 LinuxCgroupOpen(core::Process* p, const char* canon_path, u64 flags);

/// Create a child cgroup directory under `/sys/fs/cgroup`.
/// Enforces `kCapServiceControl` or `kCapDebug`. Returns 0 or negative Linux errno.
i64 LinuxCgroupMkdir(core::Process* p, const char* canon_path);

/// Remove an empty non-root cgroup directory under `/sys/fs/cgroup`.
/// Enforces `kCapServiceControl` or `kCapDebug`. Returns 0 or negative Linux errno.
i64 LinuxCgroupRmdir(core::Process* p, const char* canon_path);

/// Populate a 144-byte Linux x86_64 `struct stat` from `CgroupFsStatInfo`.
bool LinuxCgroupFillStatBuffer(const proc::cgroup::CgroupFsStatInfo& info, u8* out_stat_144);

/// Fill a 144-byte kernel `struct stat` buffer for `canon_path` under `/sys/fs/cgroup`.
/// Returns 0 on success or negative Linux errno.
i64 LinuxCgroupStatToBuf(const char* canon_path, u8* out_stat_144);

/// Fill a 144-byte kernel `struct stat` buffer for an open cgroup FD snapshot.
/// Returns 0 on success or negative Linux errno.
i64 LinuxCgroupFstatToBuf(const core::Process::LinuxFd& snap, u8* out_stat_144);

/// Linux `stat`/`newfstatat` hook for `/sys/fs/cgroup` paths (delegates to
/// `LinuxCgroupStatToBuf` + `CopyToUser`). Returns 0 or negative Linux errno.
i64 LinuxCgroupStat(const char* canon_path, u64 user_stat_buf);

/// Linux `fstat` hook for open cgroup FDs (delegates to `LinuxCgroupFstatToBuf`
/// + `CopyToUser`). Returns 0 or negative Linux errno.
i64 LinuxCgroupFstat(const core::Process::LinuxFd& snap, u64 user_stat_buf);

/// Kernel-buffer read helper for cgroup control files (used by `LinuxCgroupRead`
/// and `LinuxReadRegularVfsBytes`). Returns bytes read (`>= 0`, `0` on EOF) or
/// negative Linux errno.
i64 LinuxCgroupReadKernel(const core::Process::LinuxFd& snap, u64 offset, void* kernel_dst, u64 count);

/// Linux `read`/`pread64` hook for open cgroup control-file FDs.
/// Delegates chunk reads to `LinuxCgroupReadKernel`, copies to `user_buf`,
/// optionally writes the advanced offset to `out_new_offset`, and returns bytes
/// read (`>= 0`) or negative Linux errno.
i64 LinuxCgroupRead(const core::Process::LinuxFd& snap, u64 user_buf, u64 count, u64 offset, u64* out_new_offset);

/// Kernel-buffer write helper for open cgroup control-file FDs (used by
/// `LinuxCgroupWrite` and kernel-sourced `sendfile`/`copy_file_range` writes
/// in `syscall_io.cpp`). Rejects directories (`-EISDIR`), invalid/oversized
/// payloads (`-EINVAL`), read-only control files (`-EACCES`), and enforces
/// live target PID existence (`-ESRCH`) when writing `cgroup.procs`.
/// Caller is responsible for enforcing `kCapServiceControl` or `kCapDebug`;
/// `caller` (the writing process, never null) is checked here against the
/// processes the write would constrain: without `kCapServiceControl`, a
/// `cgroup.procs` target and every member of a limit write's subtree must pass
/// `core::ProcessMayDebug` (`-EACCES` otherwise).
i64 LinuxCgroupWriteKernel(const core::Process* caller, const core::Process::LinuxFd& snapshot, const char* kernel_src,
                           usize len);

/// Linux `write`/`pwrite64` hook for open writable cgroup control-file FDs.
/// Enforces `kCapServiceControl` or `kCapDebug`, rejects RO control files
/// (`-EACCES`) and directories (`-EISDIR`), and validates live target PID
/// existence (`-ESRCH`) for `cgroup.procs`.
i64 LinuxCgroupWrite(core::Process* p, const core::Process::LinuxFd& snap, u64 user_buf, u64 count);

/// Linux `getdents64` hook for open cgroup directory FDs.
/// Emits `.`, `..`, control files (`DT_REG`), and direct child cgroup directories
/// (`DT_DIR`), advancing `*cursor` on successful user copy.
i64 LinuxCgroupGetdents64(const core::Process::LinuxFd& snap, u64 user_dirp, u64 count, u64* cursor);

/// Process-exit teardown hook: detaches `pid` from the unified global cgroup
/// table so exited processes never leak `pids[]` slots or leave cgroups stuck
/// `-ENOTEMPTY`. IRQ-safe spinlock, zero logging, zero heap.
void LinuxCgroupOnProcessExit(u32 pid);

/// Pre-fork admission check: returns false if admitting a child into
/// `parent_pid`'s cgroup would breach `pids.max` anywhere up its ancestor chain
/// (or if the cgroup PID pool is exhausted). Returns true for unattached parents.
bool LinuxCgroupCheckForkAllowed(u32 parent_pid);

/// Fork-inheritance hook: if `parent_pid` is attached to a cgroup, atomically
/// attaches `child_pid` to that same cgroup (enforcing `pids.max`). Returns true
/// on attach success or when `parent_pid` is unattached; returns false on limit
/// or capacity failure.
bool LinuxCgroupAttachChildOnFork(u32 parent_pid, u32 child_pid);

/// Sentinel `LinuxCgroupReserveThreadCharge` stores when the creating process
/// is not attached to any cgroup (nothing was charged, nothing to bind).
inline constexpr u32 kLinuxCgroupNoThreadCharge = 0xFFFFFFFFu;

/// Ledger capacity for live CLONE_THREAD tasks charged against `pids.max`.
inline constexpr u32 kLinuxCgroupMaxThreadCharges = 512u;

/// CLONE_THREAD admission (the thread-side twin of the fork hooks above).
/// Charges one task against `pids.max` up the ancestor chain of `pid`'s
/// cgroup and reserves a ledger slot that the new Task's tid is bound to
/// before it can run. Returns 0 (with `*out_slot` set, or
/// `kLinuxCgroupNoThreadCharge` for an unattached process) or `-EAGAIN` when a
/// limit is hit (counted in `pids.events`) or the ledger is full; nothing
/// stays charged on failure. IRQ-safe spinlocks, zero logging, zero heap.
i64 LinuxCgroupReserveThreadCharge(u32 pid, u32* out_slot);

/// Bind the reserved `slot` to the new Task's `tid`. Call while the Task is
/// still private (a `SchedCreateUserPrepared` initializer) so the exit hook
/// can always find it. No-op for `kLinuxCgroupNoThreadCharge`.
void LinuxCgroupBindThreadCharge(u32 slot, u64 tid);

/// Roll back a reservation whose Task was never published (creation failed).
/// Releases the slot and the `pids.max` charge. No-op for
/// `kLinuxCgroupNoThreadCharge`.
void LinuxCgroupCancelThreadCharge(u32 slot);

/// Per-task exit hook: if `tid` holds a thread charge, release it. Idempotent
/// (a second call for the same tid finds nothing). Lock-free no-op when no
/// ledger row is Bound (the common case).
void LinuxCgroupOnTaskExit(u64 tid);

/// Number of live thread-charge ledger slots (bound or pending) for `pid`.
/// Intended for tests and diagnostics.
u32 LinuxCgroupThreadChargeCount(u32 pid);

/// Thread-charge ledger diagnostics: `bound_rows` is the counter the exit
/// hook's lock-free fast path reads, `bound_rows_recount` is a locked recount
/// of Bound rows (must equal `bound_rows`), `exit_scans` counts exit-hook
/// slow-path ledger scans. Intended for tests and diagnostics.
struct LinuxCgroupThreadChargeStats
{
    u32 bound_rows;
    u32 bound_rows_recount;
    u64 exit_scans;
};
void LinuxCgroupGetThreadChargeStats(LinuxCgroupThreadChargeStats* out);

/// Dequeue an exiting Linux task from the live RT scheduler policy table
/// (`syscall_sched.cpp`) and clear any non-RT policy record (`SCHED_BATCH` /
/// `SCHED_IDLE`). Safe to call from `SchedExitTerminal` (IRQ-safe spinlock,
/// zero logging, zero heap).
void LinuxSchedOnTaskExit(u64 tid);

/// Reset the live RT scheduler policy table (`syscall_sched.cpp`). Intended for
/// isolated host tests.
void LinuxSchedResetRtStateForTest();

/// Self-test step exported by `syscall_sched.cpp` verifying RT scheduler policy
/// wiring without mutating live task state.
bool LinuxSchedRtSelfTestStep();

/// Boot and host self-test covering the Linux `/sys/fs/cgroup` VFS bridge and
/// live RT scheduler syscall policy wiring. Emits a single line
/// `[cgroup-linux-selftest] PASS (...)\n` on success or `FAIL` +
/// `KBP_PROBE_V(ProbeId::kBootSelftestFail, 0x2203u)` on failure.
void CgroupLinuxSelfTest();

// ===========================================================================
// Wave 24 Depth: cgroup v2 `memory.events`, `pids.events`, & `io.max`
// ===========================================================================

inline constexpr u32 kLinuxCgroupIoMaxRules = 4u;
/// Control files the Linux bridge adds on top of `proc::cgroup`'s table
/// (`memory.events`, `pids.events`, `io.max`); every cgroup directory lists them.
inline constexpr u32 kLinuxCgroupExtControlFileCount = 3u;
inline constexpr u64 kLinuxCgroupIoUnlimited = 0xFFFFFFFFFFFFFFFFULL;

struct LinuxCgroupMemoryEvents
{
    u64 low;
    u64 high;
    u64 max;
    u64 oom;
    u64 oom_kill;
};

struct LinuxCgroupPidsEvents
{
    u64 max;
};

struct LinuxCgroupIoRule
{
    bool in_use;
    u32 dev_major;
    u32 dev_minor;
    u64 rbps;  // bytes/sec read limit (kLinuxCgroupIoUnlimited == "max")
    u64 wbps;  // bytes/sec write limit
    u64 riops; // read IOPS limit
    u64 wiops; // write IOPS limit
    u64 throttled_ops;
};

/// Reset the sidecar `memory.events` / `pids.events` / `io.max` accounting
/// tables. Intended for isolated host tests.
void LinuxCgroupResetExtendedStateForTest();

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
/// Host tests only: `hook` runs inside LinuxCgroupRmdir after the directory is
/// gone and before its sidecar state is cleared, where another CPU could run.
void LinuxCgroupSetRmdirMidpointHookForTest(void (*hook)());
#endif

/// Charge `bytes` against `cgroup_id` in the unified global cgroup table and
/// update hierarchical `memory.events` counters (`high` on admitted charges
/// while any ancestor is above `memory.high`; `max` + `oom` on `memory.max`
/// hard rejections).
/// Returns 0 on success or negative Linux errno (`-ENOMEM`, `-ENOENT`, `-EINVAL`).
i64 LinuxCgroupChargeMemoryChecked(u32 cgroup_id, u64 bytes, bool* out_high_pressure = nullptr);

/// Uncharge `bytes` from `cgroup_id` in the unified global cgroup table.
/// Returns 0 on success or negative Linux errno.
i64 LinuxCgroupUnchargeMemory(u32 cgroup_id, u64 bytes);

/// Charge `bytes` of user memory against `pid`'s cgroup chain (if attached).
/// Returns 0 when admitted or when `pid` is unattached; returns `-ENOMEM`
/// (recording `memory.events` `max`+`oom` up the ancestor chain) when any
/// ancestor's `memory.max` would be exceeded. Records `high` up the chain on
/// admitted charges above `memory.high`.
i64 LinuxCgroupChargePidMemoryChecked(u32 pid, u64 bytes, bool* out_high_pressure = nullptr);

/// Clamped uncharge of `bytes` against `pid`'s cgroup chain (no-op if unattached).
void LinuxCgroupUnchargePidMemoryClamped(u32 pid, u64 bytes);

/// Reconcile a pre-charged VM operation against the exact number of charged
/// owned pages THAT operation freed (`freed_pages`) and mapped (`mapped_pages`).
/// Any excess pre-charge (partial brk, OOM rollback, MAP_FIXED replacement) or
/// net decrease (`freed_pages > mapped_pages`) is released via clamped uncharge;
/// an unmapped hole, borrowed mapping, or file-VMA drop (`freed_pages ==
/// mapped_pages == 0`) uncharges 0 bytes and is immune to concurrent demand
/// faults or truncate revocations.
void LinuxCgroupReconcilePidMemory(u32 pid, u64 precharged_bytes, u64 freed_pages, u64 mapped_pages, u64 page_size);

/// Snapshot accumulated `memory.events` pressure/OOM counters for `cgroup_id`.
bool LinuxCgroupGetMemoryEvents(u32 cgroup_id, LinuxCgroupMemoryEvents* out);

/// Snapshot accumulated `pids.events` limit-hit counters for `cgroup_id`.
bool LinuxCgroupGetPidsEvents(u32 cgroup_id, LinuxCgroupPidsEvents* out);

/// Map a Linux regular-file backing (`Process::kLinuxFdBacking*`) and volume
/// index to the stable `(dev_major, dev_minor)` pair used by `stat().st_dev`
/// and `io.max`. Returns false for virtual / non-storage backings.
bool LinuxCgroupBackingToDev(u8 vfs_backing, u32 vfs_volume, u32* out_major, u32* out_minor);

/// Lock-free check: true iff at least one `io.max` rule exists anywhere in the
/// cgroup hierarchy. Callers skip OFD guard drop/re-acquire when false.
bool LinuxCgroupHasActiveIoRules();

/// Per-ancestor window receipt emitted by `LinuxCgroupChargePidIo` so a later
/// `LinuxCgroupRefundPidIoBytes` refunds ONLY the exact `(cg_id, rule_idx,
/// window_gen)` windows that were charged — never erasing sibling charges in a
/// rolled-over window or a cgroup the process later migrated into.
inline constexpr u32 kLinuxCgroupIoReceiptCap = 12u;

struct LinuxCgroupIoChargeEntry
{
    u32 cg_id;
    u32 rule_idx;
    u64 window_gen;
};

struct LinuxCgroupIoChargeReceipt
{
    u32 count;
    bool is_write;
    u64 charged_bytes;
    LinuxCgroupIoChargeEntry entries[kLinuxCgroupIoReceiptCap];
};

/// Charge one storage I/O operation of `bytes` (`is_write` = write vs read) by
/// `pid` against `(dev_major, dev_minor)` at monotonic time `now_us` (1-second
/// rolling windows per matching ancestor rule). Lock-free fast-skip returning 0
/// when no `io.max` rule exists anywhere. Returns 0 when admitted (populating
/// `*receipt_out` if non-null); otherwise returns wait microseconds (> 0,
/// <= 1,000,000) until the throttling ancestor window rolls over and increments
/// `throttled_ops`.
u64 LinuxCgroupChargePidIo(u32 pid, u32 dev_major, u32 dev_minor, bool is_write, u64 bytes, u64 now_us,
                           LinuxCgroupIoChargeReceipt* receipt_out = nullptr);

/// Refund unused `refund_bytes` strictly against the exact ancestor windows
/// captured in `receipt` (matching `cg_id`, `rule_idx`, and `window_gen`).
/// Clamped at `receipt.charged_bytes` and at 0 per window; silently skips any
/// entry whose window rolled over or rule was removed.
void LinuxCgroupRefundPidIoBytes(const LinuxCgroupIoChargeReceipt& receipt, u64 refund_bytes);

/// Snapshot an `io.max` rule on `cgroup_id` for `(dev_major, dev_minor)`.
bool LinuxCgroupGetIoRule(u32 cgroup_id, u32 dev_major, u32 dev_minor, LinuxCgroupIoRule* out);

/// Evaluate an I/O request against `cgroup_id` and its entire ancestor chain's
/// `io.max` rules for device `(dev_major, dev_minor)`. Returns true if within
/// configured bandwidth/IOPS limits, or false (recording a throttle event) if
/// any ancestor rule is exceeded.
bool LinuxCgroupEvaluateIoThrottle(u32 cgroup_id, u32 dev_major, u32 dev_minor, bool is_write, u64 bytes_in_window,
                                   u64 iops_in_window);

// ===========================================================================
// Wave 24 Depth: Bounded Zero-Copy Pipe `splice` / `tee` / `vmsplice` Policy
// ===========================================================================

inline constexpr u64 kLinuxSpliceFlagMove = 0x01ULL;
inline constexpr u64 kLinuxSpliceFlagNonblock = 0x02ULL;
inline constexpr u64 kLinuxSpliceFlagMore = 0x04ULL;
inline constexpr u64 kLinuxSpliceFlagGift = 0x08ULL;
inline constexpr u64 kLinuxSpliceValidFlagsMask = 0x0FULL;
inline constexpr u64 kLinuxSpliceMaxTransferBytes = 64ULL * 1024ULL;
inline constexpr u32 kLinuxFdStatePipeRead = 3u;
inline constexpr u32 kLinuxFdStatePipeWrite = 4u;
inline constexpr u32 kLinuxFdStatusNonblock = 0x800u;

enum class LinuxSpliceOp : u8
{
    Splice = 0,
    Tee = 1,
    VmspliceToPipe = 2,
    VmspliceFromPipe = 3,
};

struct LinuxSpliceValidationInput
{
    LinuxSpliceOp op;
    u32 in_state;
    u32 out_state;
    u32 src_pipe_idx;
    u32 dst_pipe_idx;
    u64 user_off_in;
    u64 user_off_out;
    u64 len;
    u64 flags;
    u32 in_status_flags;
    u32 out_status_flags;
    bool src_read_ready;
    bool dst_write_ready;
};

struct LinuxSplicePlan
{
    i64 error_code; // 0 = proceed; negative Linux errno otherwise
    u64 bounded_len;
    bool nonblocking;
    bool zero_length_noop;
};

/// Pure, freestanding validator for Linux `splice(2)`, `tee(2)`, and
/// `vmsplice(2)` bounded ring transfers. Enforces valid `SPLICE_F_*` flags,
/// pipe-offset `-ESPIPE` rejection, self-pipe `-EINVAL` rejection, non-blocking
/// `-EAGAIN` checks (`SPLICE_F_NONBLOCK` or `O_NONBLOCK`), and per-call
/// transfer length capping (`kLinuxSpliceMaxTransferBytes`).
constexpr LinuxSplicePlan LinuxValidateSpliceTransfer(const LinuxSpliceValidationInput& in)
{
    constexpr i64 kErrBadf = -9;
    constexpr i64 kErrAgain = -11;
    constexpr i64 kErrInval = -22;
    constexpr i64 kErrSpipe = -29;

    LinuxSplicePlan plan{};
    if ((in.flags & ~kLinuxSpliceValidFlagsMask) != 0ULL)
    {
        plan.error_code = kErrInval;
        return plan;
    }

    const bool nonblock = ((in.flags & kLinuxSpliceFlagNonblock) != 0ULL) ||
                          ((in.in_status_flags & kLinuxFdStatusNonblock) != 0u) ||
                          ((in.out_status_flags & kLinuxFdStatusNonblock) != 0u);
    plan.nonblocking = nonblock;

    switch (in.op)
    {
    case LinuxSpliceOp::Splice:
        if ((in.in_state == kLinuxFdStatePipeRead || in.in_state == kLinuxFdStatePipeWrite) && in.user_off_in != 0ULL)
        {
            plan.error_code = kErrSpipe;
            return plan;
        }
        if ((in.out_state == kLinuxFdStatePipeRead || in.out_state == kLinuxFdStatePipeWrite) &&
            in.user_off_out != 0ULL)
        {
            plan.error_code = kErrSpipe;
            return plan;
        }
        if (in.in_state != kLinuxFdStatePipeRead || in.out_state != kLinuxFdStatePipeWrite)
        {
            plan.error_code = kErrInval;
            return plan;
        }
        if (in.src_pipe_idx == in.dst_pipe_idx)
        {
            plan.error_code = kErrInval;
            return plan;
        }
        if (in.len == 0ULL)
        {
            plan.zero_length_noop = true;
            return plan;
        }
        if (nonblock && (!in.src_read_ready || !in.dst_write_ready))
        {
            plan.error_code = kErrAgain;
            return plan;
        }
        plan.bounded_len = (in.len > kLinuxSpliceMaxTransferBytes) ? kLinuxSpliceMaxTransferBytes : in.len;
        return plan;

    case LinuxSpliceOp::Tee:
        if (in.in_state != kLinuxFdStatePipeRead || in.out_state != kLinuxFdStatePipeWrite)
        {
            plan.error_code = kErrInval;
            return plan;
        }
        if (in.src_pipe_idx == in.dst_pipe_idx)
        {
            plan.error_code = kErrInval;
            return plan;
        }
        if (in.len == 0ULL)
        {
            plan.zero_length_noop = true;
            return plan;
        }
        if (nonblock && (!in.src_read_ready || !in.dst_write_ready))
        {
            plan.error_code = kErrAgain;
            return plan;
        }
        plan.bounded_len = (in.len > kLinuxSpliceMaxTransferBytes) ? kLinuxSpliceMaxTransferBytes : in.len;
        return plan;

    case LinuxSpliceOp::VmspliceToPipe:
        if (in.out_state != kLinuxFdStatePipeWrite)
        {
            plan.error_code = kErrBadf;
            return plan;
        }
        if (in.len == 0ULL)
        {
            plan.zero_length_noop = true;
            return plan;
        }
        if (nonblock && !in.dst_write_ready)
        {
            plan.error_code = kErrAgain;
            return plan;
        }
        plan.bounded_len = (in.len > kLinuxSpliceMaxTransferBytes) ? kLinuxSpliceMaxTransferBytes : in.len;
        return plan;

    case LinuxSpliceOp::VmspliceFromPipe:
        if (in.in_state != kLinuxFdStatePipeRead)
        {
            plan.error_code = kErrBadf;
            return plan;
        }
        if (in.len == 0ULL)
        {
            plan.zero_length_noop = true;
            return plan;
        }
        if (nonblock && !in.src_read_ready)
        {
            plan.error_code = kErrAgain;
            return plan;
        }
        plan.bounded_len = (in.len > kLinuxSpliceMaxTransferBytes) ? kLinuxSpliceMaxTransferBytes : in.len;
        return plan;
    }

    plan.error_code = kErrInval;
    return plan;
}

} // namespace duetos::subsystems::linux
