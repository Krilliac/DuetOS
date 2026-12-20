#pragma once

#include "security/auth.h"
#include "util/types.h"

/*
 * DuetOS — login gate (terminal + GUI), v0.
 *
 * Sits between boot-time subsystem bring-up and the interactive
 * shell. While the gate is active, the kbd-reader thread routes
 * every keystroke to `LoginFeedKey` instead of the shell. On
 * successful authentication the gate deactivates, triggers a
 * repaint (so the login background is replaced with the desktop
 * or TTY shell), and the shell resumes normal input handling.
 *
 * Two UI flavours, selected at activation time:
 *
 *   LoginMode::Tty     — simple `username:` / `password:` prompt
 *                        drawn into the framebuffer console.
 *                        Password echo is masked.
 *
 *   LoginMode::Gui     — full-screen welcome panel (winlogon-
 *                        flavour) with centered login box, mock
 *                        user avatar, Tab-navigated fields.
 *                        Drawn directly to the framebuffer.
 *
 * Scope limits:
 *   - Single concurrent session (see auth.h). `LoginStart` after
 *     another session is active simply replaces it.
 *   - No lockout after N failed attempts; v0 just re-prompts.
 *   - No reboot / shutdown buttons on the GUI — those are shell
 *     commands today (`reboot`, `halt`).
 *   - TTY login doesn't hide the echo of "username:" input; only
 *     the password field is masked.
 *
 * Context: kernel. Activation from main.cpp after the compositor
 * + console are up; mutation from the kbd-reader thread under
 * the compositor lock (same discipline as every GUI call).
 */

namespace duetos::core
{

enum class LoginMode : u8
{
    Tty = 0,
    Gui = 1,
};

/// Activate the login gate in the chosen mode and paint the
/// initial UI. After this returns the gate is "up" — the kbd
/// reader should route keys to LoginFeedKey instead of the
/// shell. Must be called with the compositor lock held.
void LoginStart(LoginMode mode);

/// True iff the gate is currently blocking input (no user
/// authenticated yet OR explicitly reactivated by `logout`).
bool LoginIsActive();

/// Per-user desktop state follows the Local session (E-S7). When the auth
/// session slot was written since the desktop state (Notes document, undo
/// ring, find query, browser cookie jar) was bound to a session (a shell
/// `su` / `login` in the desktop Terminal, a logout, a role change), drop
/// that state and bind it to the current session. Returns true when it
/// dropped the state: the caller must not act on what it held. No-op
/// (false) while the gate is up; the first call with no gate admission
/// since boot (boot self-tests, an autologin=1 boot) binds without
/// dropping. Must be called with the compositor lock held; may do FAT32
/// I/O (the cookie jar rewrite).
bool LoginDesktopFollowSession();

/// The auth session generation the desktop state is currently bound to
/// (BindDesktopToSession). False when the desktop was never bound. Compare
/// it with the generation AuthCurrentSessionUser returned to know a name
/// snapshot still belongs to the session the desktop state came from.
bool LoginDesktopBoundGeneration(u64* out_generation);

/// Boot self-test: the desktop handover scrub table has a hook for every
/// app that keeps session state (notes, files, calendar, browser, terminal,
/// calculator, notify, clipboard). Emits `[login-scrub-selftest] PASS|FAIL`;
/// FAIL fires kBootSelftestFail. Non-destructive; any task context.
void LoginDesktopScrubSelfTest();

/// Boot self-test: a Remote desktop event is a Remote line. Logs a throwaway
/// Admin account (random password, deleted afterwards) in at the console (Local), binds the task to Remote and
/// checks DesktopInputChannel(), AuthLocalConsoleIsAdmin() and
/// LoginDesktopLogout() refuse; then unbinds and checks they act as Local
/// again. Skips when the account cannot be created or a session
/// is already open. Emits `[login-channel-selftest] PASS|FAIL|SKIP`; FAIL fires
/// kBootSelftestFail. Task context (after SchedInit), before any login surface.
void LoginDesktopChannelSelfTest();

/// Which UI flavour is currently active. Meaningless when
/// !LoginIsActive().
LoginMode LoginCurrentMode();

/// Feed one keystroke to the login gate. `code` is the PS/2
/// key-event code (same enum the main kbd reader uses —
/// printable ASCII for regular chars, kKeyEnter / kKeyBackspace
/// / kKeyTab / kKeyEscape for special keys). Returns true if
/// the login gate is still active after processing, false if
/// the keystroke completed authentication and the gate
/// deactivated. Must be called with the compositor lock held;
/// performs its own framebuffer drawing for the updated field
/// state.
bool LoginFeedKey(u16 code);

/// Same as LoginFeedKey, for input from the COM1 serial-input pump. When
/// the keystroke opens a session, the session is marked as a COM1 session
/// (AuthMarkSessionSerialConsole), so only COM1 may answer its guard prompts.
bool LoginFeedKeyFromSerial(u16 code);

/// Re-paint the login UI from scratch (call after any
/// framebuffer state change that might have clobbered the
/// background — screen mode flip, window drag, etc.). No-op
/// when !LoginIsActive(). Caller holds the compositor lock.
void LoginRepaint();

/// Returns true if (cx, cy) is inside the sign-in button rect of the
/// active GUI login layout. No-op (returns false) when LoginIsActive
/// is false or LoginCurrentMode is not Gui. Used by the mouse reader
/// to turn a click on the button into the same submit path as Enter.
bool LoginHitTestSignInButton(u32 cx, u32 cy);

/// Returns true if (cx, cy) is inside the username row of the login
/// card (avatar circle + name + role hint text band). No-op (returns
/// false) when LoginIsActive is false or LoginCurrentMode is not Gui.
/// Used by the mouse reader to route a click on the username row to
/// LoginFocusUsername.
bool LoginHitTestUsernameField(u32 cx, u32 cy);

/// Returns true if (cx, cy) is inside the password input rect.
/// Same gating as LoginHitTestUsernameField.
bool LoginHitTestPasswordField(u32 cx, u32 cy);

/// Move keyboard focus to the username field and repaint the card
/// so the focus indicator follows. No-op if the gate is not up in
/// Gui mode, and no-op on a non-Local input line (DesktopInputChannel):
/// a drsh client must not steer where the local user's keys land (the
/// username field is drawn in clear text).
void LoginFocusUsername();

/// Move keyboard focus to the password field and repaint the card.
/// No-op if the gate is not up in Gui mode or the input line is not Local.
void LoginFocusPassword();

/// Re-open the gate for a caller that has already ended the session itself:
/// clears the fields and the lock policy and raises the gate in the mode the
/// display is in (Desktop: GUI gate; Tty: TTY banner), re-paints. Never the
/// stored mode, which is the zero value Tty after an autologin=1 boot. Shell
/// `logout` uses it (it ends the session with AuthLogoutIfGeneration and
/// calls this only when that succeeded); desktop logouts name their mode
/// (LoginDesktopLogout). Leaves the auth session untouched. Caller holds the
/// compositor lock.
void LoginReopenGate();

/// Lock the screen: re-engage the gate WITHOUT clearing the auth session,
/// in the mode the display is in (Desktop: the GUI gate, the only one that
/// holds back desktop mouse input; Tty: the TTY banner), never the stored
/// mode, which is stale after an autologin=1 boot. Captures the active user
/// at lock time and rejects unlock attempts with any other username —
/// Windows-style "only the same user can unlock". A different user must use
/// the "switch user" affordance (Ctrl+Alt+S on the locked gate, or
/// `LoginSwitchUser()`) to log the locker out and reach a fresh login.
/// Unlike a logout, the session stays. Caller holds the compositor lock.
void LoginLock();

/// True iff the gate is up specifically because of LoginLock
/// (vs. LoginReopenGate / LoginStart on a fresh boot). Used by
/// the kbd reader to recognise the locked state and intercept
/// Ctrl+Alt+S before LoginFeedKey routes the keystroke into
/// the form fields.
bool LoginIsLocked();

/// Switch user from a locked screen: through LoginDesktopLogout, end the
/// captured user's session if it was opened at the local console, clear the
/// lock policy and re-open the login gate so any account can authenticate.
/// The gate re-opens in the mode of the locked gate the chord was pressed on
/// (it is up, so its stored mode is the one on screen). A COM1 / drsh
/// session, or one that changed under the gate, is refused: the gate stays
/// locked and its status line says why. Caller MUST hold the compositor
/// lock — this paints.
void LoginSwitchUser();

/// The line the desktop input being dispatched arrived on: Local (the
/// machine's own keyboard and mouse) unless the dispatching task is bound to
/// another line (DesktopInputLine, below). One lookup in the per-task channel
/// ledger; any task context.
AuthChannel DesktopInputChannel();

/// RAII line for one desktop input event. The kbd and mouse reader tasks
/// construct it with `remote` set when the event's source is Remote (injected
/// by the drsh desktop channel); it binds the task to the Remote line in the
/// per-task channel ledger and unbinds in the destructor. A Local event binds
/// nothing. `ok()` is false when a Remote bind failed (ledger full): the
/// caller must drop the event (fail closed), never dispatch it as Local.
/// Bind takes the auth lock and then g_sched_lock (two spinlocks, one after
/// the other), so it may run under the compositor lock (a mutex) as well as
/// before it: ShellSubmit, the Terminal paste and the popup menu dispatch
/// bind under it. Never construct it with a spinlock held.
/// Non-copyable; thread affinity: the constructing task.
class DesktopInputLine
{
  public:
    explicit DesktopInputLine(bool remote);
    ~DesktopInputLine();
    DesktopInputLine(const DesktopInputLine&) = delete;
    DesktopInputLine& operator=(const DesktopInputLine&) = delete;
    bool ok() const { return ok_; }

  private:
    u64 task_id_;
    bool bound_;
    bool ok_;
};

/// What a desktop logout did (LoginDesktopLogout).
enum class DesktopLogoutResult : u8
{
    Ended,          // the local-console session the UI saw ended; the gate is up
    NoSession,      // no session was open: nothing ended; the gate is up
    NotLocal,       // the session was opened on COM1 or drsh: refused, nothing changed
    SessionChanged, // the session changed after the check: refused, nothing changed
};

/// Logout requested by the desktop (Settings "Log out", the menu LOG OUT,
/// the Aero Start lock, the locked gate's switch-user chord). Local desktop
/// input is the local console; Remote input (drsh) is refused earlier, by
/// DesktopInputChannel. It may end only a session
/// that was opened at the local console, and only the session it checked:
/// one AuthCurrentSession snapshot; a Serial / Remote session is refused
/// (DEBUG log, nothing changes); a Local one is ended with
/// AuthLogoutIfGeneration on that snapshot's generation, then the gate goes
/// up in `gate_mode`. With no session open nothing ends and the gate goes
/// up in `gate_mode`. A login landing after the snapshot moves the
/// generation, so it survives and nothing changes. `gate_mode` is explicit
/// because the stored mode can be stale: a desktop caller passes
/// LoginMode::Gui (only the GUI gate holds back desktop mouse input);
/// LoginSwitchUser passes the mode of the gate on screen. The secure
/// attention chord (Ctrl+Alt+K) does NOT go through here: it ends any
/// session. Caller holds the compositor lock (the gate paints); task
/// context; no allocation.
DesktopLogoutResult LoginDesktopLogout(LoginMode gate_mode);

/// The user-visible reason a desktop logout changed nothing, or nullptr when
/// it went through (Ended / NoSession). Callers show it as a notification.
constexpr const char* DesktopLogoutRefusalText(DesktopLogoutResult result)
{
    switch (result)
    {
    case DesktopLogoutResult::NotLocal:
        return "log out refused: session was opened on COM1 or the network";
    case DesktopLogoutResult::SessionChanged:
        return "log out refused: session changed; nothing ended";
    case DesktopLogoutResult::Ended:
    case DesktopLogoutResult::NoSession:
        break;
    }
    return nullptr;
}

// ---------------------------------------------------------------
// Idle-timeout auto-lock.
//
// Every local kbd / mouse ingest path stamps `InputActivityStamp` at
// receive time (input the drsh desktop channel injects does not: a
// remote client must not hold off the lock of the local session). A dedicated `idle-lock` task wakes once a second,
// computes `now - last_activity`, and if the gap exceeds the
// configured threshold and a session is currently active, calls
// `LoginLock()` so the box re-prompts when the operator returns.
// Threshold defaults to 600 s (10 minutes) and is overridable via
// the kernel cmdline `idlelock=<seconds>` token (set to 0 to
// disable auto-lock entirely).
//
// Stamping is deliberately Cli-bracketed in the input drivers so
// the value is observed atomically; reads use a single 64-bit
// load (which is naturally atomic on x86_64 for aligned 8-byte
// memory). No lock is needed for the read path.
// ---------------------------------------------------------------

/// Note an input event for the idle-lock heuristic. Cheap —
/// stores the current tick into a global. Safe to call from
/// any context.
void InputActivityStamp();

/// Last-activity timestamp in scheduler ticks. Initialised at
/// boot to NowTicks() so the first idle window is the full
/// threshold rather than "since 1970".
u64 InputLastActivityTicks();

/// Configure the idle-lock threshold. Seconds of input idleness
/// after which `LoginLock` fires. 0 disables auto-lock entirely.
void IdleLockSetThresholdSeconds(u32 seconds);
u32 IdleLockThresholdSeconds();

/// Spawn the periodic `idle-lock` watcher task. Idempotent —
/// subsequent calls are no-ops. Wired from `kernel/core/main.cpp`
/// after the scheduler is online.
void IdleLockTaskStart();

/// Cooperative one-shot check used by tests + the watcher loop.
/// Returns true if it triggered a LoginLock call. The caller
/// must hold no compositor lock — the helper takes it itself
/// when locking.
bool IdleLockCheckOnce();

/// Boot self-test: verifies the threshold accessor, the
/// activity stamp ordering, and that `IdleLockCheckOnce`
/// triggers when the synthetic clock crosses the threshold
/// without firing for sub-threshold gaps. Does NOT actually
/// lock the screen — the test runs before any session opens.
void IdleLockSelfTest();

/// Re-paint ONLY the clock + date region of the GUI login. Called by
/// WallpaperTick when the wall-clock minute advances. No-op if the
/// login gate is not active or not in GUI mode. Caller holds the
/// compositor lock.
void LoginRefreshClock();

/// Boot-time self-test for the GUI login layout.
/// Asserts the corner-card coordinates compute correctly at the
/// canonical 1024×768 framebuffer baseline, and that the format
/// helpers produce non-empty output.
/// Emits `[login-gui-selftest] PASS` on success or a FAIL line +
/// probe fire on failure.
void LoginGuiSelfTest();
bool LoginGuiSelfTestPassed();

} // namespace duetos::core
