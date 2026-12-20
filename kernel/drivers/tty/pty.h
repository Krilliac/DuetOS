#pragma once

#include "drivers/video/console_mux.h"
#include "util/types.h"

/*
 * DuetOS — Freestanding POSIX PTY Master/Slave Pair Subsystem.
 *
 * Manages a bounded static pool of up to `kMaxPtyPairs` (16) pseudo-terminal
 * pairs addressed by `PtyId` (0..15, formatted as `/dev/pts/<id>`).
 *
 * Capabilities:
 *   - Master/slave lifecycle with refcounted slave opens, hangup (`SIGHUP` +
 *     `-EIO`) when the master closes, and drained-ring EOF (`0`) on master read
 *     once all slave references close.
 *   - POSIX `PtyTermios` line discipline:
 *       * Input flags:  `ICRNL`, `IGNCR`, `INLCR`
 *       * Output flags: `ONLCR` (`\n` -> `\r\n`)
 *       * Local flags:  `ICANON`, `ECHO`, `ECHOE`, `ISIG`, `ECHOK`
 *       * Control chars: `VERASE` (`0x7F` / `\b`), `VEOF` (`Ctrl-D`),
 *         `VINTR` (`Ctrl-C`), `VKILL` (`Ctrl-U`), `VQUIT` (`Ctrl-\`),
 *         `VSUSP` (`Ctrl-Z`)
 *       * Canonical line editing with bounded line buffer, backspace erase,
 *         line kill, `VEOF` flush / zero-byte wake, `ECHO` back to master,
 *         and `ISIG` signal dispatch (`SigInt`/`SigQuit`/`SigTstp`).
 *       * Canonical input is record-structured: a slave read returns one
 *         line, and a `VEOF` keeps its place between the lines it was typed
 *         between. A full slave ring back-pressures the master (short write
 *         or `-EAGAIN`); committed input is never dropped.
 *       * Raw (`!ICANON`) immediate byte pass-through.
 *   - Terminal window geometry (`PtyWinsize`, `TIOCSWINSZ` / `TIOCGWINSZ`)
 *     with change-gated `SIGWINCH` callback dispatch.
 *   - Bridge helpers binding a PTY master output stream to a
 *     `duetos::drivers::video::ConsoleSessionId` in `ConsoleMux`.
 *
 * Pure freestanding C++23 with zero heap allocations and small (< 2 KiB)
 * stack frames; safe in both bare-metal kernel and hosted CTest builds.
 */

namespace duetos::drivers::tty
{

using PtyId = u32;

inline constexpr u32 kMaxPtyPairs = 16u;
inline constexpr PtyId kInvalidPtyId = 0xFFFFFFFFu;

inline constexpr u32 kPtyRingCapacity = 2048u;
inline constexpr u32 kPtyCanonLineCap = 512u;
inline constexpr u32 kPtyPtsNameMinCap = 16u; // "/dev/pts/15\0" = 12 bytes

// POSIX-compatible negative error return codes for read/write helpers.
inline constexpr i64 kPtyErrIo = -5;     // -EIO
inline constexpr i64 kPtyErrBadf = -9;   // -EBADF
inline constexpr i64 kPtyErrAgain = -11; // -EAGAIN
inline constexpr i64 kPtyErrInval = -22; // -EINVAL

// Input mode flags (`PtyTermios::iflag`).
inline constexpr u32 kPtyIcrnl = 1u << 0; // Map CR ('\r') to NL ('\n') on input
inline constexpr u32 kPtyIgncr = 1u << 1; // Ignore CR ('\r') on input
inline constexpr u32 kPtyInlcr = 1u << 2; // Map NL ('\n') to CR ('\r') on input

// Output mode flags (`PtyTermios::oflag`).
inline constexpr u32 kPtyOnlcr = 1u << 0; // Map NL ('\n') to CR-NL ("\r\n") on output

// Local mode flags (`PtyTermios::lflag`).
inline constexpr u32 kPtyIcanon = 1u << 0; // Canonical line-buffered input editing
inline constexpr u32 kPtyEcho = 1u << 1;   // Echo input characters back to master
inline constexpr u32 kPtyEchoe = 1u << 2;  // Visually erase characters via "\b \b"
inline constexpr u32 kPtyIsig = 1u << 3;   // Generate signals on VINTR/VQUIT/VSUSP
inline constexpr u32 kPtyEchok = 1u << 4;  // Echo newline after VKILL when !ECHOE

// Default POSIX control characters (0 disables a control character).
inline constexpr u8 kPtyCtrlIntr = 0x03u;  // Ctrl-C (VINTR)
inline constexpr u8 kPtyCtrlEof = 0x04u;   // Ctrl-D (VEOF)
inline constexpr u8 kPtyCtrlKill = 0x15u;  // Ctrl-U (VKILL)
inline constexpr u8 kPtyCtrlSusp = 0x1Au;  // Ctrl-Z (VSUSP)
inline constexpr u8 kPtyCtrlQuit = 0x1Cu;  // Ctrl-\ (VQUIT)
inline constexpr u8 kPtyCtrlErase = 0x7Fu; // DEL (VERASE; '\b'/0x08 also accepted)

struct PtyTermios
{
    u32 iflag = kPtyIcrnl;
    u32 oflag = kPtyOnlcr;
    u32 lflag = kPtyIcanon | kPtyEcho | kPtyEchoe | kPtyIsig;
    u8 verase = kPtyCtrlErase;
    u8 veof = kPtyCtrlEof;
    u8 vintr = kPtyCtrlIntr;
    u8 vkill = kPtyCtrlKill;
    u8 vquit = kPtyCtrlQuit;
    u8 vsusp = kPtyCtrlSusp;
};

struct PtyWinsize
{
    u16 rows = 24u;
    u16 cols = 80u;
    u16 xpixel = 0u;
    u16 ypixel = 0u;
};

enum class PtySignalEvent : u8
{
    SigInt = 1u,
    SigQuit = 2u,
    SigTstp = 3u,
    SigHup = 4u,
};

using PtySignalCallback = void (*)(PtyId id, PtySignalEvent sig, void* user_ctx);
using PtyWinchCallback = void (*)(PtyId id, const PtyWinsize& winsize, void* user_ctx);

struct PtyStats
{
    bool master_open = false;
    u32 slave_open_count = 0u;
    bool hangup = false;
    u32 master_rx_avail = 0u;
    u32 slave_rx_avail = 0u;    // unread slave data bytes (VEOF markers excluded)
    u32 canon_pending = 0u;     // bytes in the uncommitted canonical line
    u32 eof_pending = 0u;       // VEOF markers queued in the slave ring
    u32 master_write_room = 0u; // ordinary input bytes a master write accepts now
    u64 sigint_count = 0u;
    u64 sigquit_count = 0u;
    u64 sigtstp_count = 0u;
    u64 sighup_count = 0u;
    u64 winch_count = 0u;
    u64 master_bytes_in = 0u;
    u64 slave_bytes_in = 0u;
};

/// Reset all PTY slots to a clean closed state. Intended for unit tests.
void PtyResetAll();

/// Allocate a new PTY master/slave pair (initial master_open=true,
/// slave_open_count=1, default cooked termios, 24x80 winsize).
/// Returns false if `out_id == nullptr` or the pool of `kMaxPtyPairs` is full.
bool PtyOpen(PtyId* out_id);

/// Open an additional slave reference on an existing pair whose master is open.
bool PtyOpenSlave(PtyId id);

/// Close the master side of `id`. Marks hangup and dispatches `SigHup` if any
/// slave reference is still open; releases the slot once all slaves are closed.
bool PtyCloseMaster(PtyId id);

/// Close one slave reference on `id`. Once all slave references reach zero,
/// master reads drain remaining buffered output and then return `0` (EOF).
/// Releases the slot if the master is also closed.
bool PtyCloseSlave(PtyId id);

/// Lifecycle queries.
bool PtyIsOpen(PtyId id);
bool PtyIsMasterOpen(PtyId id);
u32 PtySlaveOpenCount(PtyId id);
bool PtyIsHangup(PtyId id);
u32 PtyActiveCount();

/// Format the slave device path `"/dev/pts/<id>"` into `buf` (NUL-terminated).
/// Returns false if `id` is not an active pair, `buf == nullptr`, or `cap` is
/// too small to hold the path plus its NUL terminator.
bool PtyPtsName(PtyId id, char* buf, usize cap);

/// Write bytes from master -> slave through the line discipline.
/// Returns bytes consumed (`>= 0`), or negative `kPtyErr*` (`kPtyErrBadf` if
/// master is closed/invalid, `kPtyErrIo` if no slave is open, `kPtyErrInval`
/// if `data == nullptr && len > 0`, `kPtyErrAgain` if nothing was consumed).
/// The count is short, and the caller retries the rest, when:
///   - the slave ring has no room (raw mode: for the byte; canonical mode: for
///     the pending line plus its delimiter, so a commit never drops input);
///   - a signal callback is registered and one write carries more signal
///     characters than the 16 callbacks it can deliver after the lock drops.
/// A canonical line longer than `kPtyCanonLineCap - 1` bytes still has its
/// excess bytes consumed and discarded.
i64 PtyMasterWrite(PtyId id, const u8* data, usize len);

/// Read bytes from the master-read ring (slave output + input echo).
/// Returns bytes read (`> 0`), `0` (EOF) after all slaves close and the ring is
/// drained, `kPtyErrAgain` if empty while a slave is still open, `kPtyErrBadf`
/// if master is closed/invalid, or `kPtyErrInval` if `out == nullptr && cap > 0`.
i64 PtyMasterRead(PtyId id, u8* out, usize cap);

/// Write bytes from slave -> master, applying `ONLCR` (`\n` -> `\r\n`) without
/// overflowing the master-read ring.
/// Returns source bytes consumed (`>= 0`), `kPtyErrIo` if master hung up,
/// `kPtyErrBadf` if slave is closed/invalid, `kPtyErrAgain` if master ring has
/// no room, or `kPtyErrInval` if `data == nullptr && len > 0`.
i64 PtySlaveWrite(PtyId id, const u8* data, usize len);

/// Read one record from the slave-read ring: bytes up to and including the
/// first line end, or up to a `VEOF` marker (consumed, never copied), or up to
/// `cap`. Bytes committed in raw mode carry no record marks, so a raw read
/// returns everything buffered up to `cap`.
/// Returns bytes read (`> 0`), `0` when the read starts on a `VEOF` marker or
/// after master hangup once drained, `kPtyErrAgain` when empty and master is
/// open, `kPtyErrBadf` if slave is closed/invalid, or `kPtyErrInval` on null
/// output.
i64 PtySlaveRead(PtyId id, u8* out, usize cap);

/// Query currently buffered readable byte counts (data bytes only; `VEOF`
/// markers are not counted).
usize PtyMasterReadableBytes(PtyId id);
usize PtySlaveReadableBytes(PtyId id);

/// Termios configuration (`TCGETS` / `TCSETS`) and raw-mode helper.
bool PtyGetTermios(PtyId id, PtyTermios* out_termios);
bool PtySetTermios(PtyId id, const PtyTermios& termios);
PtyTermios PtyMakeRawTermios();

/// Discard all unread slave input under the PTY lock: committed lines, queued
/// `VEOF` markers and the uncommitted canonical line (`TCSETSF` / `TCIFLUSH`).
/// Returns false if `id` is not an active pair.
bool PtyFlushInput(PtyId id);

/// Register (or clear with `cb == nullptr`) a signal notification callback.
/// Invoked outside the PTY spinlock on `ISIG` signals and master-close `SigHup`.
bool PtyRegisterSignalCallback(PtyId id, PtySignalCallback cb, void* user_ctx = nullptr);

/// Terminal window size (`TIOCSWINSZ` / `TIOCGWINSZ`).
/// `PtySetWinsize` rejects zero `rows` or `cols` and invokes the registered
/// `PtyWinchCallback` (outside the spinlock) ONLY when dimensions change.
bool PtySetWinsize(PtyId id, const PtyWinsize& winsize);
bool PtyGetWinsize(PtyId id, PtyWinsize* out_winsize);
bool PtyRegisterWinchCallback(PtyId id, PtyWinchCallback cb, void* user_ctx = nullptr);

/// ConsoleMux bridge: bind a PTY master output stream to an open ConsoleMux
/// session (pass `video::kConsoleSessionInvalid` to unbind), query the binding,
/// and pump buffered master-read bytes into the bound ConsoleMux session.
bool PtyBindConsoleMuxSession(PtyId id, video::ConsoleSessionId sid);
video::ConsoleSessionId PtyGetConsoleMuxSession(PtyId id);
usize PtyPumpToConsoleMux(PtyId id);

/// Snapshot diagnostics and counters for an active PTY pair.
bool PtyGetStats(PtyId id, PtyStats* out_stats);

/// Boot-time and hosted self-test. Emits `[pty-selftest] PASS (...)\n` or
/// `[pty-selftest] FAIL (...)\n` + `KBP_PROBE_V(..., 0x200Eu)` via serial.
void PtySelfTest();

} // namespace duetos::drivers::tty
