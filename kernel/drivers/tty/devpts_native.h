#pragma once

#include "drivers/tty/devpts.h"
#include "util/types.h"

/*
 * DuetOS -- native-ABI bridge onto `/dev/ptmx` and `/dev/pts/<N>`.
 *
 * The Linux ABI reaches devpts through `subsystems/linux/devpts_linux`. This
 * is the same service for the native int-0x80 ABI: `SYS_FILE_OPEN` resolves the
 * two device paths here, the resulting `FsBackingKind::DevPts` row in the
 * Win32-band handle table carries a `DevPtsHandle`, and `SYS_FILE_READ` /
 * `SYS_FILE_WRITE` / `SYS_FILE_CLOSE` / `SYS_PTY_IOCTL` land in the helpers
 * below (called from `fs/file_route.cpp`).
 *
 * Contract of the byte I/O helpers (they never block; the libc does the
 * waiting with `kIoctlDuetPtyPoll`):
 *   - `DevPtsNativeRead`  returns bytes read (> 0), 0 for end of file (a VEOF
 *     record on a slave, a drained ring after the peer side closed), or
 *     u64(-1) when nothing is readable yet or the handle is dead.
 *   - `DevPtsNativeWrite` returns bytes consumed (> 0), 0 when the peer ring
 *     has no room yet (retry), or u64(-1) on hangup / a dead handle.
 * Both results stay inside the route layer's "byte count or u64(-1)" domain,
 * so no kernel caller can mistake an errno for a length.
 *
 * Ownership: a `DevPtsHandle` is a counted reference owned by exactly one
 * handle-table row. `DevPtsNativeOpen` creates it, `DevPtsNativeDup` adds a
 * reference for an inherited row, `DevPtsNativeClose` drops one. Thread
 * affinity: any task context; devpts and the PTY core take their own
 * spinlocks. No allocation. Host-tested by `tests/host/test_devpts_native_lg.cpp`;
 * the live proof is the `pty_probe` boot service (`[pty-probe] PASS`).
 */

namespace duetos::drivers::tty
{

/// DuetOS-private ioctl: readiness mask (`kDevPtsPollIn` / `Out` / `Err` /
/// `Hup`) of the endpoint as a `u32`. Not a Linux request code ('D','P').
inline constexpr u32 kIoctlDuetPtyPoll = 0x80044450u;

/// Largest argument any native PTY ioctl carries.
inline constexpr usize kDevPtsNativeIoctlArgMax = 32u;

enum class DevPtsNativePathKind : u8
{
    None = 0u,
    Ptmx = 1u,
    Pts = 2u,
};

/// Classify `path`: exactly `/dev/ptmx`, or `/dev/pts/<N>` with a strict
/// decimal `<N>` (the `DevPtsParsePath` rules). Anything else, including the
/// `/dev/pts` directory itself, is `None`.
DevPtsNativePathKind DevPtsNativeMatchPath(const char* path, u32* out_pts_idx);

/// Open `/dev/ptmx` (a new locked pair, master end) or `/dev/pts/<N>` (a slave
/// end of an existing unlocked pair owned by `owner_pid`). Unprivileged: the
/// per-PID PTY quota and the owner check of `DevPtsOpenPts` apply. Returns
/// `kDevPtsOk` or a negative `kDevPtsErr*`.
i64 DevPtsNativeOpen(const char* path, u32 owner_pid, DevPtsHandle* out_handle);

/// Add one reference to `handle` for a second handle-table row (spawn stdio
/// inheritance). Returns false for a stale or invalid handle.
bool DevPtsNativeDup(DevPtsHandle handle);

/// Drop one reference; the last one closes the endpoint.
void DevPtsNativeClose(DevPtsHandle handle);

/// Non-blocking read / write, see the contract above.
u64 DevPtsNativeRead(DevPtsHandle handle, u8* out, u64 cap);
u64 DevPtsNativeWrite(DevPtsHandle handle, const u8* data, u64 len);

/// Exact argument size of `request`, and whether the kernel reads it from the
/// caller (`*out_in`) and/or writes it back (`*out_out`). Returns 0 for a
/// request the native ABI does not carry.
usize DevPtsNativeIoctlArgSize(u32 request, bool* out_in, bool* out_out);

/// `DevPtsIoctl` plus `kIoctlDuetPtyPoll`. `arg` is a kernel buffer of
/// `arg_len` bytes. Returns `kDevPtsOk` or a negative `kDevPtsErr*`.
i64 DevPtsNativeIoctl(DevPtsHandle handle, u32 request, void* arg, usize arg_len);

} // namespace duetos::drivers::tty
