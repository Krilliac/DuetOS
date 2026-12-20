#pragma once

#include "drivers/tty/devpts.h"
#include "drivers/video/console_mux.h"
#include "drivers/video/widget.h"
#include "util/types.h"

/*
 * DuetOS Terminal — windowed view of the kernel shell.
 *
 * A windowed terminal emulator that hosts a character-cell grid,
 * parses VT/ANSI escape sequences via `kernel/util/vt_parser`,
 * and mirrors the live kernel shell session by attaching to the
 * framebuffer console's mirror hook (see
 * `kernel/drivers/video/console.h`). Sister surface to the
 * framebuffer console — they show the SAME shell I/O byte-for-
 * byte, by design.
 *
 * The merge:
 *   - The framebuffer console (`kernel/drivers/video/console.cpp`)
 *     is the kernel shell's output sink. Slice 1 of the ToaruOS
 *     port built this Terminal as a windowed mirror; slice 3a
 *     completed the merge by routing keystrokes here through
 *     `ShellFeedChar` / `ShellSubmit` / `ShellHistoryPrev/Next` so
 *     this window is a fully-functional shell session.
 *   - The framebuffer console region is hidden by default once
 *     this window is up (paint toggle off, set by main.cpp).
 *     Ctrl+Alt+L (or a shell `console show` command) flips it
 *     visible again on demand for debugging.
 *
 * Cell-grid model:
 *   - Fixed-size character cells (up to kMaxCols × kMaxRows,
 *     clamped to whatever fits the window's client rect).
 *   - Each cell stores a UTF-32 codepoint plus an attribute byte.
 *   - The painter walks every cell on every compose (the
 *     compositor's WindowContentFn already only runs on
 *     repaint).
 *
 * What this slice handles:
 *   - Plain print of codepoints (UTF-8 input via the parser).
 *   - C0 controls: BS, HT, LF (with implicit CR), CR (BEL is
 *     ignored).
 *   - CSI 'H' / 'f' (CUP), 'A'/'B'/'C'/'D' (cursor motion),
 *     'J' (ED), 'K' (EL), 'm' (SGR; bold / underline / reverse;
 *     16-colour fg/bg via SGR 30..37 / 40..47 / 90..97 / 100..107
 *     and 38;5;N / 38;2;R;G;B consumption so trailing attrs aren't
 *     mis-parsed; 256-colour and 24-bit rendering remain deferred).
 *   - Live mirror of shell output via
 *     `ConsoleRegisterMirror(&MirrorFromConsole)`.
 *   - Keystroke → shell input via `ShellFeedChar` /
 *     `ShellBackspace` / `ShellSubmit`. Up/Down cycle shell
 *     history.
 *   - Scrollback ring (128 retired rows): PgUp / PgDn move the
 *     viewport by one screen, Home / End jump to oldest / live,
 *     wheel notches scroll one row each. Any shell input snaps
 *     back to the live viewport.
 *   - Viewport-to-clipboard copy via `TerminalCopyVisibleViewport`
 *     (Ctrl+Shift+C from the kernel keyboard dispatcher). Whatever
 *     the painter would render right now lands in the clipboard,
 *     trailing whitespace trimmed per row.
 *
 * Out of scope (recorded in Toaru-Port-Plan, not as `// GAP:`
 * markers — no callers today):
 *   - Routing Win32 console PEs through the widget. Slice 3+.
 *   - Drag-selection. The widget layer has no per-window in-content
 *     mouse-press hook yet; landing one is a kernel-wide plumbing
 *     change. The Ctrl+Shift+C "copy visible viewport" path above
 *     is the substitute until that hook exists.
 *   - 256-colour and 24-bit SGR colour rendering (params are
 *     consumed so they don't corrupt trailing SGR codes, but
 *     the cell only stores the 16-colour palette index today).
 *   - ESC ( / ) charset switching, DCS, OSC 52 clipboard.
 *
 * Context: kernel. DrawFn runs under the compositor lock from
 * WindowDrawAllOrdered. Keyboard handlers are called from the
 * kernel keyboard dispatcher in core/main.cpp.
 */

namespace duetos::apps::terminal
{

/// Default grid dimensions. The widget clamps cells to whatever
/// fits the current window's client rect; these are the maxima
/// the backing store can hold.
inline constexpr duetos::u32 kMaxCols = 100;
inline constexpr duetos::u32 kMaxRows = 36;
inline constexpr duetos::u32 kMaxTerminalSessions = 4u;

/// Install Terminal state on `handle`. Seeds the grid from the
/// current framebuffer-console shell buffer (boot log + the most
/// recent prompt) and registers a mirror so subsequent shell
/// output is replayed here. Keystrokes routed in via
/// `TerminalFeedChar` / `TerminalFeedArrow` drive the kernel
/// shell directly (`ShellFeedChar` / `ShellBackspace` /
/// `ShellSubmit` / `ShellHistoryPrev` / `ShellHistoryNext`).
void TerminalInit(duetos::drivers::video::WindowHandle handle);

/// Handle of the Terminal window, or `kWindowInvalid` until Init.
duetos::drivers::video::WindowHandle TerminalWindow();

/// True once TerminalInit has been called (the terminal window is
/// open and mirroring the shell). Used by ShellRedrawAfterLogLine
/// to suppress the legacy console-line redraw — the terminal's own
/// VT mirror already shows the correct state, so re-echoing the
/// prompt+buffer just creates visible artifacts (F-036).
bool TerminalIsOpen();

/// Keyboard handlers — return true iff consumed. Mirrors the
/// (FeedChar, FeedArrow) shape used by the other in-kernel apps
/// so the dispatcher in core/main.cpp routes uniformly.
bool TerminalFeedChar(char c);
bool TerminalFeedArrow(duetos::u16 keycode);

/// Public byte-feed for future producers (kernel shell output,
/// Win32 WriteConsoleA, network shell server). Each byte goes
/// through the VT parser; printable codepoints land in the grid
/// at the current cursor and trigger a recompose by the
/// painter's next pass.
void TerminalFeedBytes(const duetos::u8* bytes, duetos::u32 len);

/// Reset the grid + cursor to a fresh state. Useful when an
/// upstream session restarts (slice-2 will call this on shell
/// re-launch). Currently exposed for the self-test only.
void TerminalReset();

/// Desktop handover scrub: wipe every session's cell grid and scrollback
/// ring (every byte), reset cursor, attributes and the VT parser. The shell
/// history, edit line and session env are wiped by login.cpp
/// (ShellHistorySecureWipe), not here. The shell task keeps its cwd, and a
/// PTY / usershell bound to a session stays attached (GAPs in terminal.cpp).
/// Caller holds the compositor lock.
void TerminalResetForLogout();

/// Clear the visible terminal grid, home the cursor to (0, 0), and
/// snap any scrollback offset back to the live prompt without
/// discarding scrollback history or pending shell input (Ctrl+L).
void TerminalClearScreen();

/// Snapshot the currently visible viewport (live grid mixed with
/// any active scrollback) into the system clipboard via
/// `WindowClipboardSetText`. Trailing whitespace per row is
/// trimmed before the row is appended; rows are joined with '\n'.
/// Bound to Ctrl+Shift+C in the kernel keyboard dispatcher — the
/// stop-gap until the widget API grows a per-window in-content
/// mouse-press hook for true drag-selection.
void TerminalCopyVisibleViewport();

/// Boot self-test. Drives the parser through the FeedBytes
/// path and verifies cursor placement + cell contents. Also
/// binds + paints the Pass D chrome header / footer labels and
/// confirms the buffers are non-empty (cell grid is the carve-
/// out and stays raw paint). Pure compute, no I/O side effects
/// beyond serial on failure.
void TerminalSelfTest();

/// Pass D umbrella accessor — true iff the most recent
/// TerminalSelfTest() invocation ran every check (including the
/// chrome header / footer bind + paint) without error.
bool TerminalSelfTestPassed();

/// Snapshot up to `max_lines` most recent terminal lines (trimmed of
/// trailing spaces, NUL-terminated) into `out_buf`, where row `i` sits at
/// `out_buf + i * line_stride`. Safe to call from Quake Shell overlay even
/// before the windowed Terminal has been drawn. Returns rows written.
duetos::u32 TerminalSnapshotRecentLines(char* out_buf, duetos::u32 max_lines, duetos::u32 line_stride);

/// Direct character and navigation-key input hooks for the Win+` Quake
/// Shell overlay (routes cleanly to the same live kernel shell session).
bool TerminalFeedCharDirect(char c);
bool TerminalFeedKeyDirect(duetos::u16 keycode);

/// Count of shell commands submitted through Terminal / Quake Shell.
duetos::u32 TerminalCommandCount();

/// Query current live terminal cursor column/row when available.
bool TerminalGetCursor(duetos::u32* out_col, duetos::u32* out_row);

// ---------------------------------------------------------------
// Multi-session Terminal multiplexing (Wave 19).
//
// Each Terminal session binds a distinct `ConsoleSessionId` from
// `console_mux` with its own VT parser, character-cell grid, and
// 128-line scrollback ring. Switching sessions atomically rebinds
// both the rendered viewport and the kernel shell's active session.
// ---------------------------------------------------------------

/// Active `ConsoleSessionId` currently displayed by the Terminal.
duetos::drivers::video::ConsoleSessionId TerminalActiveSession();

/// Count of currently open Terminal sessions (1..kMaxTerminalSessions).
duetos::u32 TerminalSessionCount();

/// Create a new independent Terminal session backed by a fresh
/// `ConsoleMux` session. Returns its `ConsoleSessionId` or
/// `kConsoleSessionInvalid` if full.
duetos::drivers::video::ConsoleSessionId TerminalCreateSession(const char* name = nullptr);

/// Switch the displayed Terminal viewport and active kernel shell
/// session to `sid`. Returns false if `sid` is not an open Terminal session.
bool TerminalSwitchSession(duetos::drivers::video::ConsoleSessionId sid);

/// Close a secondary Terminal session (`sid != kConsoleSessionDefault`),
/// releasing its mux sink and falling back to session 0 if active.
bool TerminalCloseSession(duetos::drivers::video::ConsoleSessionId sid);

/// Cycle forward / backward through currently open Terminal sessions.
bool TerminalNextSession();
bool TerminalPrevSession();

/// Feed raw VT bytes into a specific open Terminal session's parser
/// regardless of whether it is currently foregrounded.
bool TerminalFeedBytesSession(duetos::drivers::video::ConsoleSessionId sid, const duetos::u8* bytes, duetos::u32 len);

// ---------------------------------------------------------------
// `/dev/pts` PTY master binding, resize & output pump (Wave 22).
//
// Any open Terminal session may optionally bind a `/dev/ptmx` master
// `DevPtsHandle`. When PTY-backed:
//   - Grid / window resizes forward `DevPtsWinsize` via
//     `DevPtsIoctl(handle, kIoctlTiocswinsz, &ws, sizeof(ws))`.
//   - `TerminalPumpPtySession` / `TerminalPumpPtySessions` drain master
//     output (`DevPtsRead`) directly into the session's VT cell grid
//     (`TerminalFeedBytesSession`).
//   - User keystrokes (`TerminalFeedChar` / `TerminalFeedArrow`) write to
//     the PTY master (`DevPtsWrite`) instead of the kernel shell.
// Non-PTY sessions keep boot `ConsoleMux` + kernel shell routing intact.
// ---------------------------------------------------------------

/// Bind a live `/dev/ptmx` master handle to an existing open Terminal
/// session `sid`. If `owns_handle` is true, `TerminalCloseSession` or
/// `TerminalUnbindDevPtsSession` closes `master_handle` via
/// `DevPtsCloseHandle`. Immediately forwards the session's current grid
/// dimensions via `kIoctlTiocswinsz`. Returns false if `sid` is not an
/// open Terminal session or `master_handle` is not a live Master handle.
bool TerminalBindDevPtsSession(duetos::drivers::video::ConsoleSessionId sid,
                               duetos::drivers::tty::DevPtsHandle master_handle, bool owns_handle = false);

/// Detach any PTY master handle bound to `sid`. Closes the handle if owned
/// by the session. Returns true iff a bound handle was detached.
bool TerminalUnbindDevPtsSession(duetos::drivers::video::ConsoleSessionId sid);

/// Allocate a fresh `/dev/ptmx` pair (`DevPtsOpenPtmx`), unlock its slave
/// via `kIoctlTiocsptlck(0)`, open a new Terminal session via
/// `TerminalCreateSession(name)`, and bind the master handle (owned by the
/// session). Optionally writes the master handle and `/dev/pts/<N>` index.
/// Returns the new `ConsoleSessionId` or `kConsoleSessionInvalid` on failure.
duetos::drivers::video::ConsoleSessionId TerminalOpenPtySession(
    const char* name = nullptr, duetos::u32 owner_pid = 0u,
    duetos::drivers::tty::DevPtsHandle* out_master_handle = nullptr, duetos::u32* out_pts_id = nullptr);

/// Return the bound PTY master handle for `sid`, or `kInvalidDevPtsHandle`
/// if `sid` is invalid or not PTY-backed.
duetos::drivers::tty::DevPtsHandle TerminalGetSessionDevPts(duetos::drivers::video::ConsoleSessionId sid);

/// True iff `sid` is an open Terminal session bound to a live PTY master.
bool TerminalSessionIsPtyBacked(duetos::drivers::video::ConsoleSessionId sid);

/// Resize an open Terminal session's grid to `(cols, rows)` (clamped to
/// `[1..kMaxCols] x [1..kMaxRows]`) and forward `kIoctlTiocswinsz` with
/// `(xpixel, ypixel)` when PTY-backed.
bool TerminalResizeSession(duetos::drivers::video::ConsoleSessionId sid, duetos::u32 cols, duetos::u32 rows,
                           duetos::u16 xpixel = 0u, duetos::u16 ypixel = 0u);

/// Pump buffered master PTY output for a single open PTY-backed session
/// (`DevPtsRead` -> `TerminalFeedBytesSession`). Returns total bytes pumped.
duetos::u32 TerminalPumpPtySession(duetos::drivers::video::ConsoleSessionId sid);

/// Pump buffered master PTY output across all open PTY-backed Terminal
/// sessions (`DevPtsRead` -> `TerminalFeedBytesSession`). Returns total bytes pumped.
duetos::u32 TerminalPumpPtySessions();

// ---------------------------------------------------------------
// Direct Usershell PTY Slave Attachment (Wave 23).
//
// Coordinates attaching a `usershell` slave endpoint to a PTY-backed
// Terminal session:
//   - Prevents master/slave double-echo by coordinating `PtyTermios`
//     (`TerminalEchoMode::ShellLocalEcho` disables PTY ECHO/ICANON so
//     `usershell` is the sole echoer; `PtyLineDisciplineEcho` keeps PTY
//     ECHO active and instructs `usershell` to suppress local echo).
//   - Exposes live `TIOCGWINSZ` geometry queries and `SIGWINCH` resize
//     notifications whenever `TerminalResizeSession` updates the grid.
//   - Restores pre-attach termios and releases owned slave handles cleanly
//     on explicit detach, session close, or master-read EOF.
// ---------------------------------------------------------------

enum class TerminalEchoMode : duetos::u8
{
    /// Disable PTY ECHO/ICANON/ISIG while keeping ONLCR/ICRNL so `usershell`
    /// owns interactive line editing and echoes each character exactly once.
    ShellLocalEcho = 0u,
    /// Keep PTY canonical line discipline + ECHO enabled; `usershell` suppresses
    /// local character echo so only the PTY echoes.
    PtyLineDisciplineEcho = 1u,
};

using TerminalResizeNotifyFn = void (*)(duetos::drivers::video::ConsoleSessionId sid,
                                        const duetos::drivers::tty::DevPtsWinsize& winsize, void* user_ctx);

struct TerminalUsershellAttachment
{
    bool attached = false;
    bool eof_detached = false;
    bool pty_echo_enabled = false;
    bool shell_local_echo = true;
    duetos::u32 pts_id = duetos::drivers::tty::kInvalidPtyId;
    duetos::u32 shell_pid = 0u;
    duetos::drivers::tty::DevPtsHandle slave_handle = duetos::drivers::tty::kInvalidDevPtsHandle;
    duetos::drivers::tty::DevPtsWinsize winsize{};
    duetos::u32 resize_generation = 0u;
    bool resize_pending = false;
};

/// Attach a `usershell` PTY slave endpoint to an existing PTY-backed Terminal
/// session `sid`. Unlocks the slave if locked, opens `/dev/pts/<N>` for
/// `shell_pid` (unless `existing_slave` is already a valid Slave handle on the
/// same PTY pair), coordinates termios per `echo_mode` to prevent double-echo,
/// queries initial `TIOCGWINSZ`, and registers a `SIGWINCH` resize observer.
bool TerminalAttachUsershellSlave(
    duetos::drivers::video::ConsoleSessionId sid, duetos::u32 shell_pid = 0u,
    TerminalEchoMode echo_mode = TerminalEchoMode::ShellLocalEcho,
    TerminalUsershellAttachment* out_attachment = nullptr,
    duetos::drivers::tty::DevPtsHandle existing_slave = duetos::drivers::tty::kInvalidDevPtsHandle,
    bool owns_slave = true);

/// Register (or clear with `cb == nullptr`) a resize notification callback for
/// an attached usershell slave on session `sid`.
bool TerminalSetUsershellResizeCallback(duetos::drivers::video::ConsoleSessionId sid, TerminalResizeNotifyFn cb,
                                        void* user_ctx = nullptr);

/// Query the attached usershell slave's live window geometry via `TIOCGWINSZ`
/// and optionally return the current resize generation counter.
bool TerminalGetUsershellWinsize(duetos::drivers::video::ConsoleSessionId sid,
                                 duetos::drivers::tty::DevPtsWinsize* out_ws, duetos::u32* out_resize_gen = nullptr);

/// Consume a pending resize notification for an attached usershell slave on
/// `sid`. Returns true iff a resize occurred since the previous consumption
/// and populates `*out_ws` from live `TIOCGWINSZ`.
bool TerminalConsumeUsershellResize(duetos::drivers::video::ConsoleSessionId sid,
                                    duetos::drivers::tty::DevPtsWinsize* out_ws);

/// Snapshot the usershell attachment status for open session `sid` (including
/// `eof_detached` after an automatic EOF detach).
bool TerminalGetUsershellAttachment(duetos::drivers::video::ConsoleSessionId sid,
                                    TerminalUsershellAttachment* out_attachment);

/// Detach an attached usershell slave from `sid`, clearing its `SIGWINCH`
/// callback, restoring pre-attach termios when the master is still live, and
/// closing the slave handle if owned by the session.
bool TerminalDetachUsershellSlave(duetos::drivers::video::ConsoleSessionId sid);

/// Return the current localized Terminal header chrome buffer.
const char* TerminalHeaderText();

/// Refresh localized Terminal chrome text from `duetos::i18n` and update
/// the Terminal window's bound `A11yCompositorBridge` labels.
void TerminalRefreshLocalization(duetos::u32 locale_session_id = 0u);

} // namespace duetos::apps::terminal
