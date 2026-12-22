#pragma once

#include "proc/process.h"
#include "security/rbac.h"
#include "util/types.h"

/*
 * DuetOS — elevation broker, v0.
 *
 * The broker is the kernel-owned authority that turns "this caller
 * doesn't hold cap X right now" into "they typed the password, the
 * role table says they may, so grant X for the configured grace
 * window." It is the only path that adds capabilities to a running
 * `Process` after spawn — the cap gate (`SyscallGate`) is otherwise
 * a closed door.
 *
 * The broker NEVER:
 *   - mutates published capability storage directly. It installs a
 *     generation-tagged, positive-duration Process lease through the
 *     locked capability helpers, subject to the monotonic ceiling.
 *   - trusts user-mode to draw the prompt UI or capture keystrokes.
 *     The prompt is drawn by `BrokerPrompt`, which reads keys
 *     directly from `Ps2KeyboardReadEvent` (same input ring the
 *     login gate uses). Ctrl+Alt+Del (the Secure Attention Key,
 *     security/secure_attention.h) moves the prompt onto the
 *     kernel's full-screen secure screen and restarts the entry.
 *   - elevates an account past the cap mask its role grants. Even
 *     "type the right password" does not grant a cap the account's
 *     role does not list. See wiki/security/RBAC-and-Elevation.md
 *     for the full design.
 *
 * Context: kernel. Called from shell-command dispatch (synchronous
 * — the dispatch thread blocks on `Ps2KeyboardReadEvent` inside the
 * broker until the user finishes typing). Cap-gate denial-path
 * callers are out of scope for v0 (would require async continuation
 * support that doesn't exist yet); see Roadmap for the v1 plan.
 */

namespace duetos::security
{

enum class BrokerOutcome : u8
{
    Granted = 0,    ///< Authority already effective or a bounded lease was installed.
    Denied,         ///< Role table refused (no role grants this cap).
    BadPassword,    ///< Verify failed N times; broker gives up.
    Cancelled,      ///< User pressed Escape, the login gate is up, nobody answered in time, or the caller was killed.
    NotInteractive, ///< No keyboard ready (e.g. headless boot smoke).
    NoSession,      ///< No user is currently logged in.
    InvalidCap,     ///< Bad cap argument (kCapNone, out of range).
    NoLease,        ///< Zero-grace policy cannot back an ambient grant.
    CeilingDenied,  ///< Process permanently removed this capability.
    RateLimited,    ///< Same pid cancelled / failed a prompt recently; no prompt shown.
    Busy,           ///< Another task's request is waiting for the keyboard; no prompt shown.
};

/// Bytes the broker keeps of BrokerRequest::origin (including NUL) when a
/// prompt is deferred to the kbd reader. Callers sizing an origin buffer use this.
constexpr u32 kBrokerOriginMax = 32;

struct BrokerRequest
{
    duetos::core::Process* proc; ///< Target process to receive the cap on Granted.
    duetos::core::Cap cap;       ///< Capability to elevate to.
    const char* reason;          ///< Short string shown in the prompt ("FILE WRITE", etc.).
    /// Console that asked, shown in the prompt so whoever answers at the
    /// local keyboard knows which console the lease is for ("COM1 SERIAL
    /// CONSOLE"). nullptr: no origin line (the caller is a local process).
    const char* origin;
    /// Guest-originated requests (Win32 token path) set this: after a
    /// Cancelled or BadPassword outcome the same pid cannot raise another
    /// prompt for kBrokerPromptCooldownNs (security/broker_cooldown.h). The
    /// kernel shell leaves it false: operator typos are not penalised.
    bool rate_limit = false;
};

/// Durable authority and live cached leases return immediately.
/// Otherwise the broker resolves the role, rejects zero grace, prompts
/// through the trusted input path, and installs a bounded Process lease.
/// A permanently lowered Process ceiling always wins.
BrokerOutcome BrokerRequestElevation(const BrokerRequest& req);

/// Result of BrokerConfirmLocalAdminPassword.
enum class LocalAdminResult : u8
{
    Confirmed = 0,   ///< The signed-in user's password was typed on the local keyboard.
    NoSession,       ///< No user is signed in.
    Cancelled,       ///< Escape / no prompt available.
    BadPassword,     ///< kBrokerMaxAttempts wrong passwords.
    RemoteKeystroke, ///< A key of the prompt carried the remote source tag (drsh desktop): refused.
};

/// Physical-presence password check for owner-authority commands (`tpm baseline
/// reseal confirm`, `update floor-reset confirm`). Prompts for the CURRENT
/// session user's password and verifies it with AuthVerify, but refuses with
/// RemoteKeystroke when any key event of the prompt came from a remote injector
/// (drivers/input/ps2kbd.h kKeySourceRemote): the admin password must be typed
/// on the hardware keyboard at command time, not merely at login. Grants no
/// capability and installs no lease. Same threading rules as
/// BrokerRequestElevation (works from the kbd-reader thread or deferred).
LocalAdminResult BrokerConfirmLocalAdminPassword(const char* reason);

/// Diagnostic helper: convert a BrokerOutcome to a short string.
const char* BrokerOutcomeName(BrokerOutcome o);

/// Per-attempt password-prompt budget. Three tries, then BadPassword.
constexpr u32 kBrokerMaxAttempts = 3;

/// Boot self-test — exercises the role-table integration without
/// actually prompting (calls a hook that injects a fake-password
/// path). Verifies that the cache + role gate behave correctly when
/// the prompt is short-circuited. Panics on regression.
void BrokerSelfTest();

/// Boot self-test: a second rate-limited request from the same pid within
/// the cooldown is refused with RateLimited and never reaches the prompt.
void BrokerRateLimitSelfTest();

/// Boot self-test: a broker lease dies with the session that granted it, and a
/// grace row never bypasses the role gate. Needs the boot self-test credential
/// window; prints SKIP outside it. Ends with no test account, row or lease.
void BrokerSessionBindingSelfTest();

/// Test hook: install a function the prompt path calls instead of
/// reading from the keyboard. Used by `BrokerSelfTest`. nullptr
/// restores the real prompt. Callers outside the self-test should
/// leave this alone.
using BrokerPromptHook = bool (*)(const char* reason, char* out_pw, u32 out_pw_cap);
void BrokerSetPromptHook(BrokerPromptHook hook);

// --------------------------------------------------------------------
// Deferred-prompt mechanism.
//
// `Ps2KeyboardReadEvent` is single-consumer by contract — two
// concurrent readers race for bytes. A shell-driven elevation works
// because the shell IS the kbd-reader thread (the dispatcher runs
// inline on it), so the direct-read in `BrokerRequestElevation` is
// safe. A Win32 PE syscall (or any future user-mode broker request)
// runs in a different task and would race the shell.
//
// The deferred path closes that gap: the broker, on detecting that
// it is NOT running on the kbd-reader thread, posts the request to
// a single-slot mailbox, injects a wakeup event so the kbd reader
// notices, and blocks on a wait queue. The kbd reader, on each
// loop iteration, calls `BrokerKbdReaderPumpDeferred()`; on a
// pending request it runs the prompt UI itself (safe — the kbd
// reader IS the legal Ps2KeyboardReadEvent consumer) and wakes the
// blocked broker task.
//
// Single-flight: a second concurrent deferred request returns Busy
// immediately. A request ends by itself: it is withdrawn when its task is
// killed and after two minutes without an answer. Its prompt closes with it,
// except within ten seconds of the prompt's opening or of the last key: then
// it stays, answers nothing, and keeps the keyboard until Enter, Esc or ten
// seconds without a key (wiki/security/RBAC-and-Elevation.md). The local
// shell's `elevate` uses the direct-read fast path (no mailbox traversal).
// --------------------------------------------------------------------

/// Record the kbd-reader task ID so the broker can pick fast-path
/// vs deferred-path. Called once from the kbd-reader bring-up in
/// `kernel/core/main.cpp`. A zero `tid` disables the fast path —
/// every broker request becomes deferred (this is the configured
/// state until the kbd reader registers itself).
void BrokerSetKbdReaderTid(u64 tid);

/// Run any pending deferred prompt from the kbd-reader thread. No-op
/// when no request is pending. Called by the kbd-reader loop after
/// each `Ps2KeyboardReadEvent` returns. Returns true if a prompt
/// ran (so the caller can skip its usual routing for the event that
/// arrived alongside). False also for a request that was refused because
/// the sign-in gate is up: the event the caller holds may be a key the
/// user typed into the gate, and goes on.
bool BrokerKbdReaderPumpDeferred();

/// True while the graphical password prompt is up. It owns the screen:
/// DesktopCompose paints it instead of the desktop and the mouse reader gives
/// nothing on the desktop behind it a click. Single-byte atomic read, any
/// context.
bool BrokerPromptActive();

/// Paint that prompt again. For DesktopCompose, compositor lock held; nothing
/// happens while the prompt is only just opening or closing.
void BrokerPromptRepaint();

/// True when a deferred elevation request is waiting for the keyboard reader
/// to run its prompt; then `reason` / `origin` (each optional, NUL-terminated,
/// truncated to its cap) receive what the prompt will show. The Secure
/// Attention screen (security/secure_attention.h) shows this so the user can
/// tell a real pending request from a spoofed prompt. Any task context;
/// takes the broker's deferred-slot spinlock briefly.
bool BrokerPendingPromptInfo(char* reason, u32 reason_cap, char* origin, u32 origin_cap);

} // namespace duetos::security
