#pragma once

#include "drivers/tty/devpts.h"
#include "drivers/tty/pty.h"
#include "util/types.h"

#if !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)
#include "proc/process.h"
#endif

/*
 * DuetOS — Linux `/dev/ptmx` & `/dev/pts/<N>` VFS/FD/Ioctl Bridge (Wave 22).
 *
 * Bridges the freestanding `duetos::drivers::tty` devpts handle registry into
 * the Linux x86_64 syscall subsystem (`syscall_file.cpp`, `syscall_io.cpp`,
 * `syscall_fd.cpp`, `syscall_misc.cpp`, and `proc/process.cpp`):
 *
 *   - Encodes a generation-tagged `DevPtsHandle` into `core::Process::LinuxFd`
 *     using `state = 2`, `vfs_backing = kLinuxFdBackingDevPts (9)`,
 *     `vfs_subkind = Master(1) | Slave(2) | Dir(3)`,
 *     `first_cluster = handle.slot`, and `vfs_volume = handle.generation`.
 *   - Translates between DuetOS `PtyTermios` and the Linux x86_64 36-byte
 *     `struct termios` ABI (`TCGETS`, `TCSETS`, `TCSETSW`, `TCSETSF`), plus
 *     the 8-byte `struct winsize` ABI (`TIOCGWINSZ`, `TIOCSWINSZ`), `FIONREAD`,
 *     `TIOCGPTN`, and `TIOCSPTLCK`.
 *   - Provides Linux `stat` (144-byte x86_64 layout), `fstat`, and `getdents64`
 *     (`. `, `..`, and active `/dev/pts/<N>` char-device entries).
 *   - Exposes `LinuxDevPtsOnFdDup` / `LinuxDevPtsOnFdClose` hooks so dup, dup2,
 *     dup3, fcntl(F_DUPFD*), fork inheritance, close, CLOEXEC, and process
 *     teardown keep `DevPtsHandle` refcounts exact and leak-free.
 *
 * Pure freestanding C++23 with zero heap allocations and small (< 2 KiB) stack
 * frames; core ABI/bridge helpers and `DevPtsLinuxSelfTest()` compile cleanly
 * in both bare-metal kernel and hosted CTest builds.
 */

namespace duetos::subsystems::linux
{

// LinuxFd::vfs_backing value for /dev/ptmx, /dev/pts, and /dev/pts/<N>.
inline constexpr u8 kLinuxFdBackingDevPts = 9u;

// LinuxFd::vfs_subkind values when vfs_backing == kLinuxFdBackingDevPts.
inline constexpr u8 kDevPtsSubkindMaster = 1u;
inline constexpr u8 kDevPtsSubkindSlave = 2u;
inline constexpr u8 kDevPtsSubkindDir = 3u;

// Linux x86_64 ABI TTY/PTY ioctl request codes.
inline constexpr u32 kLinuxIoctlTcgets = 0x5401u;
inline constexpr u32 kLinuxIoctlTcsets = 0x5402u;
inline constexpr u32 kLinuxIoctlTcsetsw = 0x5403u;
inline constexpr u32 kLinuxIoctlTcsetsf = 0x5404u;
inline constexpr u32 kLinuxIoctlTiocgwinsz = 0x5413u;
inline constexpr u32 kLinuxIoctlTiocswinsz = 0x5414u;
inline constexpr u32 kLinuxIoctlFionread = 0x541Bu;
inline constexpr u32 kLinuxIoctlTiocgptn = 0x80045430u;
inline constexpr u32 kLinuxIoctlTiocsptlck = 0x40045431u;

// Linux x86_64 `struct termios` bit flags (asm-generic/termbits.h).
inline constexpr u32 kLinuxInlcr = 0x0040u; // 0000100
inline constexpr u32 kLinuxIgncr = 0x0080u; // 0000200
inline constexpr u32 kLinuxIcrnl = 0x0100u; // 0000400

inline constexpr u32 kLinuxOpost = 0x0001u; // 0000001
inline constexpr u32 kLinuxOnlcr = 0x0004u; // 0000004

inline constexpr u32 kLinuxB38400 = 0x000Fu; // 0000017
inline constexpr u32 kLinuxCs8 = 0x0030u;    // 0000060
inline constexpr u32 kLinuxCread = 0x0080u;  // 0000200
inline constexpr u32 kLinuxDefaultCflag = kLinuxCs8 | kLinuxCread | kLinuxB38400;

inline constexpr u32 kLinuxIsig = 0x0001u;   // 0000001
inline constexpr u32 kLinuxIcanon = 0x0002u; // 0000002
inline constexpr u32 kLinuxEcho = 0x0008u;   // 0000010
inline constexpr u32 kLinuxEchoe = 0x0010u;  // 0000020
inline constexpr u32 kLinuxEchok = 0x0020u;  // 0000040

// Linux x86_64 `c_cc[]` control-character indices (NCCS == 19).
inline constexpr usize kLinuxCcVintr = 0u;
inline constexpr usize kLinuxCcVquit = 1u;
inline constexpr usize kLinuxCcVerase = 2u;
inline constexpr usize kLinuxCcVkill = 3u;
inline constexpr usize kLinuxCcVeof = 4u;
inline constexpr usize kLinuxCcVtime = 5u;
inline constexpr usize kLinuxCcVmin = 6u;
inline constexpr usize kLinuxCcVstart = 8u;
inline constexpr usize kLinuxCcVstop = 9u;
inline constexpr usize kLinuxCcVsusp = 10u;

// Linux x86_64 kernel-ABI `struct termios` (36 bytes).
struct LinuxTermiosAbi
{
    u32 c_iflag;
    u32 c_oflag;
    u32 c_cflag;
    u32 c_lflag;
    u8 c_line;
    u8 c_cc[19];
};
static_assert(sizeof(LinuxTermiosAbi) == 36u, "Linux x86_64 termios ABI must be 36 bytes");

// Linux x86_64 kernel-ABI `struct winsize` (8 bytes).
struct LinuxWinsizeAbi
{
    u16 ws_row;
    u16 ws_col;
    u16 ws_xpixel;
    u16 ws_ypixel;
};
static_assert(sizeof(LinuxWinsizeAbi) == 8u, "Linux x86_64 winsize ABI must be 8 bytes");

enum class LinuxDevPtsPathKind : u8
{
    None = 0u,
    Ptmx = 1u,
    PtsDir = 2u,
    PtsSlave = 3u,
};

// ===========================================================================
// Pure / Host-Testable Path, ABI, Encoding, and Kernel-Buffer Bridge Helpers
// ===========================================================================

/// Match canonical Linux devpts paths: `/dev/ptmx`, `/dev/pts`, `/dev/pts/`,
/// and strictly parsed `/dev/pts/<N>` (rejects leading zeros, signs, traversal,
/// non-digits, overflow, and non-`/dev/pts` paths).
bool LinuxDevPtsIsPath(const char* canon_path);

/// Classify a canonical path into None / Ptmx / PtsDir / PtsSlave.
/// When returning `PtsSlave`, stores the parsed index in `*out_pts_idx`.
LinuxDevPtsPathKind LinuxDevPtsClassifyPath(const char* canon_path, u32* out_pts_idx = nullptr);

/// Convert between DuetOS `PtyTermios` and the 36-byte Linux x86_64 ABI struct.
void LinuxDevPtsTermiosFromPty(const drivers::tty::PtyTermios& src, LinuxTermiosAbi* dst);
void LinuxDevPtsTermiosToPty(const LinuxTermiosAbi& src, drivers::tty::PtyTermios* dst);

/// Low-level `LinuxFd` field encode/decode helpers shared by the kernel
/// syscall adapters and host regression tests.
bool LinuxDevPtsIsFdRaw(u8 state, u8 vfs_backing, u8 vfs_subkind);
drivers::tty::DevPtsHandle LinuxDevPtsDecodeHandleRaw(u8 state, u8 vfs_backing, u8 vfs_subkind, u32 first_cluster,
                                                      u32 vfs_volume);
void LinuxDevPtsEncodeHandleRaw(u8 subkind, drivers::tty::DevPtsHandle handle, u8* out_state, u8* out_vfs_backing,
                                u8* out_vfs_subkind, u32* out_first_cluster, u32* out_vfs_volume);

/// Kernel-buffer devpts operations underlying the Linux syscall wrappers.
i64 LinuxDevPtsOpenRaw(u32 owner_pid, const char* canon_path, u64 flags, u8* out_subkind,
                       drivers::tty::DevPtsHandle* out_handle, bool privileged = false);
i64 LinuxDevPtsReadRaw(u8 subkind, drivers::tty::DevPtsHandle handle, u8* out_buf, u64 count);
i64 LinuxDevPtsWriteRaw(u8 subkind, drivers::tty::DevPtsHandle handle, const u8* in_buf, u64 count);
i64 LinuxDevPtsIoctlRaw(u8 subkind, drivers::tty::DevPtsHandle handle, u64 cmd, void* arg_buf, usize arg_len);
i64 LinuxDevPtsStatRaw(const char* canon_path, u8* out_stat_144);
i64 LinuxDevPtsFstatRaw(u8 subkind, drivers::tty::DevPtsHandle handle, u8* out_stat_144);
i64 LinuxDevPtsGetdents64Raw(u8 subkind, u8* out_buf, u64 count, u64* cursor);
u32 LinuxDevPtsPollMaskRaw(u8 subkind, drivers::tty::DevPtsHandle handle);
bool LinuxDevPtsOnFdDupRaw(u8 subkind, drivers::tty::DevPtsHandle handle);
void LinuxDevPtsOnFdCloseRaw(u8 subkind, drivers::tty::DevPtsHandle handle);

// ===========================================================================
// Bare-Metal Kernel Linux Syscall Adapters
// ===========================================================================

#if !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)

/// Open `/dev/ptmx`, `/dev/pts`, or an unlocked `/dev/pts/<N>`, binding the
/// lowest available Linux FD (>= 3) via `LinuxFdPrepare` + `LinuxFdBindLowest`.
/// Respects `O_DIRECTORY` (required-not-set on char devices -> `-ENOTDIR`),
/// `O_WRONLY`/`O_RDWR` on `/dev/pts` (`-EISDIR`), and `O_CLOEXEC`.
i64 LinuxDevPtsOpen(core::Process* p, const char* canon_path, u64 flags);

/// True iff `snap` represents a devpts-backed Linux FD (master, slave, or dir).
bool LinuxDevPtsIsFd(const core::Process::LinuxFd& snap);

/// Decode the generation-tagged `DevPtsHandle` stored in `snap` (returns
/// `kInvalidDevPtsHandle` for dir or non-devpts snapshots).
drivers::tty::DevPtsHandle LinuxDevPtsDecodeHandle(const core::Process::LinuxFd& snap);

/// Bounded ring-3 read/write/ioctl adapters using `mm::CopyToUser` /
/// `mm::CopyFromUser` while preserving `-EFAULT`, `-EAGAIN`, `-EIO`, `-EBADF`,
/// `-EISDIR`, and `-ENOTTY`.
i64 LinuxDevPtsRead(const core::Process::LinuxFd& snap, u64 user_buf, u64 count);
i64 LinuxDevPtsWrite(const core::Process::LinuxFd& snap, u64 user_buf, u64 count);
i64 LinuxDevPtsIoctl(const core::Process::LinuxFd& snap, u64 cmd, u64 user_arg);

/// Fill Linux x86_64 144-byte `struct stat` and copy to `user_stat_buf`.
i64 LinuxDevPtsStat(const char* canon_path, u64 user_stat_buf);
i64 LinuxDevPtsFstat(const core::Process::LinuxFd& snap, u64 user_stat_buf);

/// Emit `linux_dirent64` records (`.`, `..`, and active `/dev/pts/<N>`) into
/// `user_dirp` and advance `*cursor` only after `CopyToUser` succeeds.
i64 LinuxDevPtsGetdents64(const core::Process::LinuxFd& snap, u64 user_dirp, u64 count, u64* cursor);

/// Return Linux poll/epoll readiness bitmask (`POLLIN`/`POLLOUT`/`POLLERR`/
/// `POLLHUP`) for a devpts descriptor (`0x001` for `/dev/pts` directory).
u32 LinuxDevPtsPollMask(const core::Process::LinuxFd& snap);

/// FD lifecycle hooks for `dup`/`dup2`/`dup3`/`F_DUPFD*`/`fork`/`close`/teardown.
/// Must be called outside `Process::linux_fd_lock`.
bool LinuxDevPtsOnFdDup(const core::Process::LinuxFd& snap);
void LinuxDevPtsOnFdClose(const core::Process::LinuxFd& snap);

#endif // !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)

/// Boot-time and hosted self-test. Emits `[devpts-linux-selftest] PASS (...)\n`
/// or `[devpts-linux-selftest] FAIL (<stage>)\n` + `KBP_PROBE_V(..., 0x2202u)`.
void DevPtsLinuxSelfTest();

} // namespace duetos::subsystems::linux
