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
/// Caller is responsible for enforcing `kCapServiceControl` or `kCapDebug`.
i64 LinuxCgroupWriteKernel(const core::Process::LinuxFd& snapshot, const char* kernel_src, usize len);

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

} // namespace duetos::subsystems::linux
