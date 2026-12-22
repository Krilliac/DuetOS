#pragma once

#include "crypto/wipe.h"
#include "drivers/video/console_mux.h"
#include "util/types.h"

/*
 * DuetOS shell — v0.
 *
 * A minimal Linux/macOS-flavoured command prompt on top of the
 * framebuffer console. Accepts printable chars into a line-edit
 * buffer, backspace to rub out, Enter to submit. Dispatches the
 * submitted line to a small built-in command table. Commands:
 *
 *   help      — list available commands
 *   about     — project banner
 *   version   — DuetOS version tag
 *   clear     — wipe the console and show a fresh prompt
 *   uptime    — wall time, duration, session count, load averages
 *   date      — current wall time + date from the CMOS RTC
 *   windows   — list every registered window + alive flag
 *   echo ...  — print the remainder of the line
 *
 * Everything else prints "command not found: <first token>".
 *
 * Scope limits:
 *   - Single global line buffer (64 chars). No multi-line
 *     editing, no cursor navigation inside the line, no
 *     history (arrow-up recall).
 *   - No argv tokenisation. Commands see the raw string after
 *     the first word; `echo` prints it verbatim.
 *   - No piping / redirection / environment. This is the
 *     smallest thing that reads as a shell.
 *   - Output goes to the framebuffer console via ConsoleWrite.
 *     Serial gets a copy because the klog tee is established.
 *   - Not thread-safe. The kbd reader is the single caller.
 *
 * Context: kernel. Called from the keyboard reader task.
 */

namespace duetos::core
{

/// Print the welcome banner + first prompt. Called once after
/// ConsoleInit + ShellInit is ready to accept input.
void ShellInit();

/// Feed a printable ASCII character. Echoes to the console and
/// appends to the edit buffer if it fits.
void ShellFeedChar(char c);

/// Handle the Backspace key — remove the last character from
/// the edit buffer and back up the console's cursor.
void ShellBackspace();

/// Handle the Enter key — terminate the buffer, dispatch to the
/// command table, print output, reset the buffer, show a fresh
/// prompt. A line that COM1 edited (ShellSerialEditScope), or that recalls
/// a history entry COM1 typed, runs bound as Serial input whoever presses
/// Enter (security/auth.h AuthChannel). A line that Remote desktop input
/// edited (ShellRemoteEditScope) runs bound as Remote input and is not
/// stored in history; a line with both origins, or whose bind fails, is not
/// run. The line is snapshotted and the
/// shared buffer reset before its origin is read.
void ShellSubmit();

/// Brackets every edit the serial-input pump makes to the shared line
/// buffer (character, backspace, tab, history recall). The keyboard and COM1
/// share one buffer, so a line any COM1 byte touched is treated as Serial
/// (the lower trust) even when a local Enter submits it. Begin counts an
/// open edit and marks the line before the edit; End marks it again after
/// (the edit may have landed in the next line) and closes the count. A
/// submit or switch reads the open count BEFORE it takes the mark, so a
/// count of 0 means End's mark (stored before its decrement) precedes the
/// take, and a line holding any COM1 byte is seen as Serial. The mark is
/// cleared only in the same g_history_lock hold that takes, drops or swaps
/// its line (submit, Ctrl+C discard, wipe, session switch). Edits never
/// take that lock, so one can land, or end, anywhere inside the hold:
/// Ctrl+C and the wipe clear the mark before they drop the line; submit
/// re-marks the next line after the take if text or an open edit is left;
/// a switch parks a mark taken before the ring swap with the outgoing line
/// and marks both lines for one raised during it. Those are the
/// interleavings the host hold-point tests cover; each leaves COM1 text
/// marked, over-marking a local line at worst. The feeder's edits run under
/// g_input_lock, whose release orders them before the End mark on any
/// architecture (LOCKING at ShellFeedChar).
/// Any task context; lock-free (seq_cst atomics).
void ShellSerialEditBegin();
void ShellSerialEditEnd();
struct ShellSerialEditScope
{
    ShellSerialEditScope() { ShellSerialEditBegin(); }
    ~ShellSerialEditScope() { ShellSerialEditEnd(); }
    ShellSerialEditScope(const ShellSerialEditScope&) = delete;
    ShellSerialEditScope& operator=(const ShellSerialEditScope&) = delete;
};

/// The same bracket for a Remote line: input the drsh desktop channel
/// injected, dispatched by a reader task bound to the Remote line
/// (core::DesktopInputLine). ShellFeedChar, ShellBackspace, ShellHistoryPrev,
/// ShellHistoryNext and ShellTabComplete open it themselves, so every feed
/// site (keyboard reader, Terminal, Quake shell, on-screen keyboard, paste,
/// Quick Launcher run-command) is covered without its own call. Begin is a
/// no-op returning false on a Local or Serial line; on any other line it
/// counts an open edit, marks the line and returns true, and the caller must
/// then call End. A line with the Remote mark runs bound as Remote input when
/// a local Enter submits it, is never stored in history, and is refused when
/// it also has a Serial origin. The mark is taken, dropped, parked and
/// re-raised by the same g_history_lock holds, in the same order, as the
/// serial mark above. Any task context; lock-free (seq_cst atomics).
bool ShellRemoteEditBegin();
void ShellRemoteEditEnd();
struct ShellRemoteEditScope
{
    ShellRemoteEditScope() : open_(ShellRemoteEditBegin()) {}
    ~ShellRemoteEditScope()
    {
        if (open_)
        {
            ShellRemoteEditEnd();
        }
    }
    ShellRemoteEditScope(const ShellRemoteEditScope&) = delete;
    ShellRemoteEditScope& operator=(const ShellRemoteEditScope&) = delete;

  private:
    bool open_;
};

/// Recall the previous history entry into the edit buffer,
/// rewriting the visible line to match. No-op at the oldest
/// entry or when history is empty. Wired to Up arrow.
void ShellHistoryPrev();

/// Move forward through history (towards the live prompt).
/// Past the newest entry, clears the line. Wired to Down arrow.
void ShellHistoryNext();

/// Tab completion: if the current edit buffer has a unique
/// command-name prefix among the built-ins, extend the line to
/// the full name + a trailing space. Ambiguous prefix prints
/// the list of candidates beneath the prompt then redraws the
/// prompt with the partial. Empty buffer is a no-op.
void ShellTabComplete();

/// Keyboard reader calls this when Ctrl+C is pressed. Sets
/// a latched flag that long-running commands poll via
/// ShellInterruptRequested. ShellSubmit drops one that is still
/// latched, so it never stops a command started after it.
/// GAP: one flag for all consoles, so an Enter on another console also drops
/// a Ctrl+C that the running command has not polled yet; it then has to be
/// pressed again -- needs a flag per running command.
void ShellInterrupt();

/// Cancel the current input line (readline-style Ctrl+C): prints
/// "^C", clears the edit buffer, and re-draws a fresh prompt.
/// Called when Ctrl+C fires and no long-running command is holding
/// the shell (i.e. at the idle prompt). Always safe to call from
/// the keyboard reader task.
void ShellInterruptLine();

/// Re-arm the ShellRedrawAfterLogLine suppressor. Called by Prompt()
/// each time a fresh prompt is drawn so exactly one async klog
/// interruption is allowed to re-echo the prompt+buffer per prompt.
/// Not intended for external callers outside the shell TU family.
void ShellRedrawRearm();

/// True if Ctrl+C was pressed: a command that can run long checks this
/// in its loop. Also looks at the input the calling task itself has not
/// read yet (shell/shell_interrupt.h). Inside a line submitted there it
/// stays true until the line ends; for any other task one call takes it.
bool ShellInterruptRequested();

/// Number of entries currently stored in the active session's command
/// history ring (bounded by `kMuxHistoryDepth`).
u32 ShellHistoryCount();

/// Zero every byte of the live shell command history ring, the live edit
/// buffer (`g_input`), and every open console session's saved history ring
/// and saved `edit_buf`; reset their lengths/counters and serial-origin
/// marks (`g_line_from_serial` and per-session parked marks); and advance
/// `g_history_wipe_gen` so an in-flight `ShellHistoryPrev`/`Next` recall
/// cannot reinstate a pre-wipe entry. Called when a session ends (shell
/// `logout`, desktop and switch-user logout via `LoginDesktopLogout`, and
/// Ctrl+Alt+K) so the next user cannot read the previous user's command
/// lines. Acquires the leaf history spinlock (`g_history_lock`, lockdep
/// class `kLockClassShellHistory`, order `CompositorLock -> g_history_lock`),
/// which synchronizes history ring operations, recalls, session switches,
/// and wipes; `ShellSubmit` and `ShellInterruptLine` take or drop the line
/// together with its serial mark under it, while live keystroke writers
/// (`ShellFeedChar`, `ShellBackspace`) edit `g_input`/`g_len` under the leaf
/// `g_input_lock` only, outside `g_history_lock` (they never clear the
/// mark), and closed mux slots are
/// skipped (unreachable via recall because `ResetSlot` clears counts and
/// first bytes, though prior bytes remain as memory residue until the slot
/// is reused).
void ShellHistorySecureWipe();

/// Close the boot window in which a no-session Local line seeds global
/// env / alias entries (/etc/profile, boot self-tests). After this only a
/// line that owns the session may change shell configuration
/// (opus-sec-authz:1). Idempotent; never reopens. Any context.
void ShellConfigSealBootSeeds();

/// klog post-emit hook — register at boot via
/// `core::SetPostEmitHook(&ShellRedrawAfterLogLine)` so that a log
/// line interrupting the operator's typing redraws the prompt +
/// current input buffer on a fresh line. Without this, fast log
/// chatter scrolls partially-typed commands off the visible
/// surface and the operator can't tell what they have entered.
/// No-op when the input buffer is empty (idle).
void ShellRedrawAfterLogLine();

// ---------------------------------------------------------------
// Per-session console/shell multiplexing (Wave 19).
//
// Each open `ConsoleSessionId` owns an independent line-edit buffer,
// command history ring, and output sink inside `console_mux`. Switching
// sessions snapshots the outgoing session's live input + history and
// restores the incoming session's state, then rebinds `Console` output
// to `sid` so every existing shell command emits into the active session.
// ---------------------------------------------------------------

/// Active `ConsoleSessionId` currently bound to the kernel shell.
duetos::drivers::video::ConsoleSessionId ShellActiveSession();

/// Switch the shell's active session (saving the current session's live
/// line-edit buffer + command history ring and restoring `sid`'s state).
/// Returns false if `sid` is not an open session.
bool ShellSwitchSession(duetos::drivers::video::ConsoleSessionId sid);

/// Execute a single command line in session `sid` (emitting all output to
/// `sid`'s sink) and restore the previously active session afterwards.
bool ShellExecuteInSession(duetos::drivers::video::ConsoleSessionId sid, const char* line);

/// Boot self-test exercising per-session shell state isolation and output
/// routing without disturbing session 0.
void ShellSelfTest();
bool ShellSelfTestPassed();

// ---------------------------------------------------------------
// Pure freestanding session-state sync bridge shared by `shell.cpp`
// and host unit tests (`test_terminal_osk_imageview_wave19.cpp`).
// ---------------------------------------------------------------
struct ShellSessionLiveView
{
    char* input;
    u32* len;
    char (*history)[duetos::drivers::video::kMuxLineEditCap];
    u32* history_head;
    u32* history_count;
    u32* history_cursor;
    duetos::drivers::video::ConsoleSessionId* active_session;
    bool* redraw_suppressed;
};

inline void ShellMuxSaveLive(duetos::drivers::video::ConsoleSessionId sid, const ShellSessionLiveView& view) noexcept
{
    using namespace duetos::drivers::video;
    ConsoleMuxSession* sess = ConsoleMuxGetSession(sid);
    if (sess == nullptr)
    {
        return;
    }
    const u32 copy_len = (*view.len < kMuxLineEditCap) ? *view.len : (kMuxLineEditCap - 1u);
    for (u32 i = 0u; i < copy_len; ++i)
    {
        sess->edit_buf[i] = view.input[i];
    }
    sess->edit_buf[copy_len] = '\0';
    sess->edit_len = copy_len;

    sess->history_head = *view.history_head;
    sess->history_count = *view.history_count;
    sess->history_cursor = *view.history_cursor;
    for (u32 h = 0u; h < kMuxHistoryDepth; ++h)
    {
        for (u32 c = 0u; c < kMuxLineEditCap; ++c)
        {
            sess->history[h][c] = view.history[h][c];
            if (view.history[h][c] == '\0')
            {
                break;
            }
        }
        sess->history[h][kMuxLineEditCap - 1u] = '\0';
    }
}

inline void ShellMuxLoadLive(duetos::drivers::video::ConsoleSessionId sid, const ShellSessionLiveView& view) noexcept
{
    using namespace duetos::drivers::video;
    const ConsoleMuxSession* sess = ConsoleMuxGetSession(sid);
    if (sess == nullptr)
    {
        *view.len = 0u;
        view.input[0] = '\0';
        return;
    }
    const u32 copy_len = (sess->edit_len < kMuxLineEditCap) ? sess->edit_len : (kMuxLineEditCap - 1u);
    for (u32 i = 0u; i < copy_len; ++i)
    {
        view.input[i] = sess->edit_buf[i];
    }
    view.input[copy_len] = '\0';
    *view.len = copy_len;

    *view.history_head = sess->history_head % kMuxHistoryDepth;
    *view.history_count = (sess->history_count <= kMuxHistoryDepth) ? sess->history_count : kMuxHistoryDepth;
    *view.history_cursor = (sess->history_cursor <= *view.history_count) ? sess->history_cursor : 0u;
    for (u32 h = 0u; h < kMuxHistoryDepth; ++h)
    {
        for (u32 c = 0u; c < kMuxLineEditCap; ++c)
        {
            view.history[h][c] = sess->history[h][c];
            if (sess->history[h][c] == '\0')
            {
                break;
            }
        }
        view.history[h][kMuxLineEditCap - 1u] = '\0';
    }
}

/// Resolve the active session id; if `*view.active_session` was closed externally,
/// fall back to `kConsoleSessionDefault` AND restore session 0's saved edit buffer
/// and history ring into `view` so live buffers never carry stale closed-session state.
/// `*fell_back` (optional) reports whether this call took that fallback: the
/// one open-check that decided it, so callers keyed to the ring swap (the
/// shell's origin marks) never re-check and race a concurrent close.
inline duetos::drivers::video::ConsoleSessionId ShellMuxResolveActive(const ShellSessionLiveView& view,
                                                                      bool* fell_back = nullptr) noexcept
{
    using namespace duetos::drivers::video;
    const bool closed = !ConsoleMuxIsSessionOpen(*view.active_session);
    if (fell_back != nullptr)
    {
        *fell_back = closed;
    }
    if (closed)
    {
        *view.active_session = kConsoleSessionDefault;
        (void)ConsoleMuxSetActiveSession(kConsoleSessionDefault);
        ShellMuxLoadLive(kConsoleSessionDefault, view);
        if (view.redraw_suppressed != nullptr)
        {
            *view.redraw_suppressed = false;
        }
    }
    return *view.active_session;
}

/// Switch `*view.active_session` to `sid`, saving the outgoing session if still open
/// and loading `sid`'s saved edit buffer + history ring. `*fell_back` (optional)
/// as for ShellMuxResolveActive: set when the outgoing session had been closed
/// and session 0 was restored first (false if `sid` itself is not open).
inline bool ShellMuxSwitchLive(duetos::drivers::video::ConsoleSessionId sid, const ShellSessionLiveView& view,
                               bool* fell_back = nullptr) noexcept
{
    using namespace duetos::drivers::video;
    if (fell_back != nullptr)
    {
        *fell_back = false;
    }
    if (!ConsoleMuxIsSessionOpen(sid))
    {
        return false;
    }
    const ConsoleSessionId cur = ShellMuxResolveActive(view, fell_back);
    if (sid == cur)
    {
        (void)ConsoleMuxSetActiveSession(sid);
        return true;
    }
    ShellMuxSaveLive(cur, view);
    if (!ConsoleMuxSetActiveSession(sid))
    {
        return false;
    }
    *view.active_session = sid;
    ShellMuxLoadLive(sid, view);
    if (view.redraw_suppressed != nullptr)
    {
        *view.redraw_suppressed = false;
    }
    return true;
}

/// The body of ShellHistorySecureWipe over an explicit live view (host
/// tests drive it against the real console_mux). Caller must hold
/// `g_history_lock`. Zeroes every byte of the live history ring, the live
/// edit buffer (`view.input`), and every open console session's saved
/// history ring and saved `edit_buf` through volatile stores so the zeroing
/// is never dead-store eliminated, then resets their lengths and counters.
/// Also zeroes each open session's console output ring (`out_ring`).
/// Closed mux slots are skipped because `ConsoleMuxGetSession` returns null
/// for closed slots; `ResetSlot` zeroes the whole slot when it closes, so a
/// closed slot holds no residue.
inline void ShellMuxWipeAllHistory(const ShellSessionLiveView& view) noexcept
{
    using namespace duetos::drivers::video;
    duetos::crypto::VolatileZero(view.history, u64{kMuxHistoryDepth} * kMuxLineEditCap);
    *view.history_head = 0u;
    *view.history_count = 0u;
    *view.history_cursor = 0u;
    duetos::crypto::VolatileZero(view.input, kMuxLineEditCap);
    *view.len = 0u;
    for (ConsoleSessionId sid = 0u; sid < kMaxMuxSessions; ++sid)
    {
        ConsoleMuxSession* sess = ConsoleMuxGetSession(sid);
        if (sess == nullptr)
        {
            continue;
        }
        duetos::crypto::VolatileZero(sess->history, sizeof(sess->history));
        sess->history_head = 0u;
        sess->history_count = 0u;
        sess->history_cursor = 0u;
        duetos::crypto::VolatileZero(sess->edit_buf, sizeof(sess->edit_buf));
        sess->edit_len = 0u;
        // Terminal output can echo what the ended user typed or read; drop it with the history.
        duetos::crypto::VolatileZero(sess->out_ring, sizeof(sess->out_ring));
        sess->out_head = 0u;
        sess->out_len = 0u;
    }
}

} // namespace duetos::core
