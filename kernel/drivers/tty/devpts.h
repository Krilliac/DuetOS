#pragma once

#include "drivers/tty/pty.h"
#include "drivers/video/console_mux.h"
#include "util/types.h"

/*
 * DuetOS — `/dev/ptmx` + `/dev/pts/<N>` VFS/FD/Ioctl Bridge & Terminal Connector.
 *
 * Bridges Linux-compatible pseudo-terminal allocation (`/dev/ptmx`), slave
 * device path parsing and directory listing (`/dev/pts`, `/dev/pts/<N>`),
 * bounded generation-tagged handle management, Linux TTY/PTY ioctls, and
 * `ConsoleMux` windowed-terminal output pumping over the freestanding PTY core
 * (`kernel/drivers/tty/pty.h`).
 *
 * Security and lifecycle invariants:
 *   - `DevPtsOpenPtmx` allocates a fresh PTY pair via `PtyOpen`, releases the
 *     implicit initial slave ref so `slave_open_count` starts at 0, and
 *     defaults the slave node to LOCKED (`pts_locked = true`) until unlocked
 *     by the master via `kIoctlTiocsptlck` (`TIOCSPTLCK(0)`).
 *   - `DevPtsOpenPts` rejects locked pairs (`kDevPtsErrAcces` / `-EACCES`),
 *     nonexistent indices (`kDevPtsErrNoent` / `-ENOENT`), and hungup pairs
 *     (`kDevPtsErrIo` / `-EIO`), then acquires a slave ref via `PtyOpenSlave`.
 *   - Every `DevPtsHandle` is generation-tagged (`generation >= 1`). Dropping
 *     the final reference increments the slot's generation (wrapping `0 -> 1`)
 *     so stale / ABA handles are deterministically rejected with `-EBADF`.
 *   - `DevPtsParsePath` enforces strict unsigned decimal parsing for
 *     `/dev/pts/<N>`, rejecting leading zeros (`01`), signed values (`-1`,
 *     `+1`), traversal (`.`, `..`), duplicate/trailing slashes, non-digits,
 *     and `u32` overflow.
 *
 * Pure freestanding C++23 with zero heap allocations and small (< 2 KiB)
 * stack frames; safe in both bare-metal kernel and hosted CTest builds.
 */

namespace duetos::drivers::tty
{

inline constexpr u32 kMaxDevPtsHandles = 64u;
inline constexpr u32 kMaxPtysPerPid = 4u;
inline constexpr u32 kInvalidDevPtsSlot = 0xFFFFFFFFu;

// POSIX-compatible negative error return codes.
inline constexpr i64 kDevPtsOk = 0;
inline constexpr i64 kDevPtsErrNoent = -2;  // -ENOENT
inline constexpr i64 kDevPtsErrIo = -5;     // -EIO
inline constexpr i64 kDevPtsErrBadf = -9;   // -EBADF
inline constexpr i64 kDevPtsErrAgain = -11; // -EAGAIN
inline constexpr i64 kDevPtsErrAcces = -13; // -EACCES
inline constexpr i64 kDevPtsErrBusy = -16;  // -EBUSY
inline constexpr i64 kDevPtsErrInval = -22; // -EINVAL
inline constexpr i64 kDevPtsErrNfile = -23; // -ENFILE
inline constexpr i64 kDevPtsErrMfile = -24; // -EMFILE
inline constexpr i64 kDevPtsErrNotty = -25; // -ENOTTY
inline constexpr i64 kDevPtsErrNospc = -28; // -ENOSPC

// Linux x86_64 ABI TTY/PTY ioctl request codes.
inline constexpr u32 kIoctlTcgets = 0x5401u;
inline constexpr u32 kIoctlTcsets = 0x5402u;
inline constexpr u32 kIoctlTcsetsw = 0x5403u;
inline constexpr u32 kIoctlTcsetsf = 0x5404u;
inline constexpr u32 kIoctlTiocgwinsz = 0x5413u;
inline constexpr u32 kIoctlTiocswinsz = 0x5414u;
inline constexpr u32 kIoctlFionread = 0x541Bu;
inline constexpr u32 kIoctlTiocgptn = 0x80045430u;
inline constexpr u32 kIoctlTiocsptlck = 0x40045431u;

// Linux-compatible readiness mask bits returned by `DevPtsPollEvents`.
inline constexpr u32 kDevPtsPollIn = 0x0001u;
inline constexpr u32 kDevPtsPollOut = 0x0004u;
inline constexpr u32 kDevPtsPollErr = 0x0008u;
inline constexpr u32 kDevPtsPollHup = 0x0010u;

// Linux 8-byte `struct winsize` ABI payload for TIOCGWINSZ / TIOCSWINSZ.
struct DevPtsWinsize
{
    u16 ws_row = 24u;
    u16 ws_col = 80u;
    u16 ws_xpixel = 0u;
    u16 ws_ypixel = 0u;
};
static_assert(sizeof(DevPtsWinsize) == 8u, "DevPtsWinsize must match Linux 8-byte winsize ABI");

enum class DevPtsHandleKind : u8
{
    None = 0u,
    Master = 1u,
    Slave = 2u,
};

struct DevPtsHandle
{
    u32 slot = kInvalidDevPtsSlot;
    u32 generation = 0u;

    constexpr bool IsValid() const { return slot < kMaxDevPtsHandles && generation != 0u; }

    constexpr bool operator==(const DevPtsHandle& other) const = default;
};

inline constexpr DevPtsHandle kInvalidDevPtsHandle{kInvalidDevPtsSlot, 0u};

struct DevPtsHandleInfo
{
    DevPtsHandleKind kind = DevPtsHandleKind::None;
    PtyId pty_id = kInvalidPtyId;
    u32 owner_pid = 0u;
    u32 refcount = 0u;
    bool pts_locked = false;
    bool hangup = false;
    video::ConsoleSessionId console_session = video::kConsoleSessionInvalid;
};

/// Reset the devpts handle registry and close any PTY pairs and ConsoleMux
/// sessions managed by devpts. Intended for host tests and clean bring-up.
void DevPtsResetAll();

/// Open `/dev/ptmx`: allocates a fresh PTY pair via `PtyOpen` with its slave
/// node initially LOCKED (`pts_locked = true`) until unlocked via
/// `kIoctlTiocsptlck` (`0`). Non-privileged callers are capped at
/// `kMaxPtysPerPid` active master pairs (`kDevPtsErrNfile`).
i64 DevPtsOpenPtmx(u32 owner_pid, DevPtsHandle* out_master_fd, bool privileged = false);

/// Open `/dev/pts/<pts_idx>`: rejects locked (`kDevPtsErrAcces`), nonexistent
/// (`kDevPtsErrNoent`), hungup/master-closed (`kDevPtsErrIo`), and unauthorized
/// foreign-PID opens (`!privileged && meta.owner_pid != 0 && owner_pid !=
/// meta.owner_pid` -> `kDevPtsErrAcces`). Opens a slave ref via `PtyOpenSlave`.
i64 DevPtsOpenPts(u32 pts_idx, u32 owner_pid, DevPtsHandle* out_slave_fd, bool privileged = false);

/// Parse `/dev/pts`, `/dev/pts/`, `/dev/pts/<N>`, or mount-relative subpaths
/// (`""`, `"/"`, `"<N>"`, `"/<N>"`). Enforces strict unsigned decimal `<N>`:
/// rejects leading zeros (`01`), negative/signed strings, `.`/`..` traversal,
/// duplicate/trailing slashes, non-digits, and `u32` overflow.
bool DevPtsParsePath(const char* subpath, bool* is_dir, u32* out_pts_idx);

/// Enumerate active `/dev/pts/<N>` indices (pairs whose master is still open)
/// in ascending order. If `out_ids == nullptr && cap == 0u`, reports the total
/// active count in `*out_count`. Otherwise writes up to `cap` IDs into
/// `out_ids` and stores the count written in `*out_count`.
i64 DevPtsListDir(u32* out_ids, u32 cap, u32* out_count);

/// Duplicate a live handle by incrementing its per-handle reference count.
/// If `out_dup != nullptr`, writes the duplicated handle there. Rejects
/// invalid or stale-generation handles with `kDevPtsErrBadf`.
i64 DevPtsDupHandle(DevPtsHandle handle, DevPtsHandle* out_dup = nullptr);

/// Drop one reference on `handle`. When the final reference drops, invalidates
/// the slot (bumping its generation for ABA protection), tears down any owned
/// terminal session on master close, and invokes `PtyCloseMaster` /
/// `PtyCloseSlave`. Rejects invalid or stale handles with `kDevPtsErrBadf`.
i64 DevPtsCloseHandle(DevPtsHandle handle);

/// Atomically pin a live handle by incrementing its refcount under
/// `g_devpts_lock`. Returns false for invalid, stale-generation, or saturated
/// handles. Must be balanced by `DevPtsReleaseRef`.
bool DevPtsAddRef(DevPtsHandle handle);

/// Atomically drop one pinned reference on `handle`, performing full teardown
/// and generation bump only when refcount reaches zero.
void DevPtsReleaseRef(DevPtsHandle handle);

/// Query Linux-compatible poll readiness (`kDevPtsPollIn`/`Out`/`Err`/`Hup`)
/// while holding a refcount pin so concurrent `close` cannot recycle `pty_id`.
u32 DevPtsPollEvents(DevPtsHandle handle);

/// Read from a master or slave handle (`PtyMasterRead` / `PtySlaveRead`).
/// Rejects stale/invalid handles with `kDevPtsErrBadf`.
i64 DevPtsRead(DevPtsHandle handle, u8* out, usize cap);

/// Write to a master or slave handle (`PtyMasterWrite` / `PtySlaveWrite`).
/// Rejects stale/invalid handles with `kDevPtsErrBadf`.
i64 DevPtsWrite(DevPtsHandle handle, const u8* data, usize len);

/// Linux ABI ioctl dispatcher for master and slave handles:
///   - `kIoctlTiocgptn`   (master only, `u32` pts_id)
///   - `kIoctlTiocsptlck` (master only, `u32` lock bit: 0=unlock, nonzero=lock)
///   - `kIoctlTiocgwinsz` / `kIoctlTiocswinsz` (`DevPtsWinsize`, triggers SIGWINCH)
///   - `kIoctlTcgets` / `kIoctlTcsets` / `kIoctlTcsetsw` (`PtyTermios`)
///   - `kIoctlTcsetsf`    (`PtyTermios`; first discards all unread slave input
///     via `PtyFlushInput`)
///   - `kIoctlFionread`   (`u32` readable byte count for this endpoint)
/// Rejects stale handles (`kDevPtsErrBadf`), wrong handle kind or unknown
/// request (`kDevPtsErrNotty`), and null/undersized/invalid args (`kDevPtsErrInval`).
i64 DevPtsIoctl(DevPtsHandle handle, u32 request, void* arg, usize arg_len);

/// Windowed-Terminal Connector: create a `ConsoleMux` session and bind the
/// master PTY handle's output stream to it via `PtyBindConsoleMuxSession`.
i64 DevPtsCreateTerminalSession(DevPtsHandle master_handle, const char* session_name,
                                video::ConsoleSessionId* out_session_id);

/// Pump buffered master-read bytes from the bound PTY into its `ConsoleMux`
/// session via `PtyPumpToConsoleMux`. Returns bytes pumped (`>= 0`) or a
/// negative error code.
i64 DevPtsPumpSessionOutput(DevPtsHandle master_handle);

/// Unbind and close the `ConsoleMux` session owned by `master_handle`.
i64 DevPtsDestroyTerminalSession(DevPtsHandle master_handle);

/// Diagnostics and inspection helpers.
u32 DevPtsActiveHandleCount();
bool DevPtsGetHandleInfo(DevPtsHandle handle, DevPtsHandleInfo* out_info);
bool DevPtsIsLocked(u32 pts_idx);

/// Boot-time and hosted self-test. Emits `[devpts-selftest] PASS (...)\n` or
/// `[devpts-selftest] FAIL (...)\n` + `KBP_PROBE_V(kBootSelftestFail, 0x210Eu)`.
void DevPtsSelfTest();

} // namespace duetos::drivers::tty
