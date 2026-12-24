#pragma once

#include "util/types.h"

/*
 * DuetOS — user accounts + authentication, v1.
 *
 * Fixed-size in-memory account table. Passwords are stored as
 * `duetos::security::PasswordHashRecord` (PBKDF2-HMAC-SHA256 over
 * a 16-byte random salt drawn from the kernel entropy pool, with
 * the default iteration count locked in `password_hash.h`). The
 * record is the same 56-byte shape that will eventually serialise
 * to disk once a persistent user table lands — at that point this
 * file's only change is to read the records from disk instead of
 * deriving them at boot. Every verify path runs a full PBKDF2
 * derivation (against either the stored record or a decoy) so the
 * wall-clock bound is uniform across "user not found", "user found
 * with wrong password", "user found with right password", and
 * "user found but locked out".
 *
 * Each account row carries metadata alongside the hash:
 *   - created_ns      — MonotonicNs at AuthAddUser / AuthInit time
 *   - last_login_ns   — MonotonicNs of most recent successful auth
 *   - last_attempt_ns — MonotonicNs of most recent verify (any leaf)
 *   - failed_attempts — consecutive bad-password count since last
 *                       success or unlock
 *   - total_logins    — lifetime count of successful logins
 *   - locked_until_ns — 0 if unlocked; otherwise the MonotonicNs at
 *                       which the lockout expires
 *
 * Brute-force lockout: after `kAuthLockoutThreshold` consecutive
 * failed attempts (default 5) an account is locked for
 * `kAuthLockoutDurationNs` (default 60 s). Locked accounts reject
 * AuthVerify even with the correct password until the lockout
 * expires; a successful verify resets the failed-attempt counter.
 * Admins can clear lockout immediately via AuthUnlockUser.
 *
 * Auth events publish to the security event ring (see event_ring.h):
 *   - AuthLoginSuccess     on successful AuthLogin
 *   - AuthLoginFailure     on rejected AuthVerify (any leaf)
 *   - AuthAccountLocked    when threshold crosses
 *   - AuthAccountUnlocked  when admin clears or lockout expires
 *   - AuthAccountCreated   on AuthAddUser
 *   - AuthAccountDeleted   on AuthDeleteUser
 *   - AuthPasswordChanged  on AuthChangePassword
 *
 * Session model: a single currently-logged-in user (session id +
 * username + admin flag). Terminal and GUI login both flip this
 * one slot; `logout` clears it; the shell's login gate refuses
 * to accept input when no session is active.
 *
 * Scope limits (spelled out so the next slice knows what to fix):
 *   - 16 accounts max (fits the "demo + family + admin" scale).
 *   - 31-char username cap, 63-char password cap.
 *   - Sealed persistence at `/system/secrets/auth.duet` (Argon2id KEK +
 *     ChaCha20-Poly1305 AEAD envelope over RamVol/ramfs + fallback mirror).
 *     Accounts added/mutated at runtime auto-persist; `AuthInit` seeds
 *     built-in defaults first and adopts any valid persisted snapshot.
 *   - No per-user home dirs, no UID/GID mapping into the VFS.
 *     Admin-gated shell commands use `AuthCurrentSession()` +
 *     `AuthSnapshotAdminOnLine()` with the line's channel.
 *   - Lockout policy is global; no per-account override.
 *
 * Init ordering: `AuthInit` calls `PasswordHashCreate` while
 * seeding the built-in admin account, which draws salt bytes from
 * the kernel entropy pool. `RandomInit` therefore MUST have run
 * before `AuthInit`. The boot sequence in `kernel/core/main.cpp`
 * already enforces this ordering. The security event ring storage
 * is `constinit` so AuthInit is also free to publish before the
 * event ring's own Init runs.
 *
 * Context: kernel. Mutated from the login and shell paths (both
 * in task context under the compositor lock or serialised by
 * kbd-reader sequencing). Never called from IRQ.
 */

namespace duetos::core
{

constexpr u32 kAuthMaxAccounts = 16;
constexpr u32 kAuthNameMax = 32;
constexpr u32 kAuthPasswordMax = 64;

// Brute-force lockout policy. After this many consecutive failed
// AuthVerify calls against a given account, the account is locked
// for kAuthLockoutDurationNs. A successful verify or an explicit
// AuthUnlockUser zeros the failed-attempts counter.
constexpr u32 kAuthLockoutThreshold = 5;
constexpr u64 kAuthLockoutDurationNs = 60ull * 1000ull * 1000ull * 1000ull; // 60 s

enum class AuthRole : u8
{
    Guest = 0, // login only
    User = 1,  // login + non-admin commands
    Admin = 2, // full privilege
};

struct AccountView
{
    const char* username;
    AuthRole role;
    bool has_password;
    bool locked;         // locked_until_ns is in the future
    u64 created_ns;      // when AuthAddUser / AuthInit allocated the row
    u64 last_login_ns;   // 0 if never logged in
    u64 last_attempt_ns; // 0 if never attempted
    u64 locked_until_ns; // 0 if not locked
    u32 failed_attempts; // consecutive failures since last success / unlock
    u32 total_logins;    // lifetime successful logins
};

/// Seed the account table with the two built-in accounts (deep-pass A-S3:
/// there is no well-known default credential):
///   admin  (role=Admin) - a random one-time password (16 chars, ~80 bits)
///                         drawn from the kernel RNG, written once to COM1
///                         (never klog, never the framebuffer console grid)
///                         and shown on the local login screen until it is
///                         changed. It cannot open a session: AuthLogin
///                         refuses it and the login gate forces a password
///                         change first (`AuthPasswordChangeRequired`). See
///                         `AuthFirstBootAdminPassword`.
///   guest  (role=Guest) - disabled: its record matches no password. An
///                         admin enables it with `passwd guest <pw>`.
/// Boot self-test builds (`kBootSelfTests`) instead seed admin with the
/// self-test credential `kAuthBootSelfTestPassword` so the in-kernel boot
/// self-tests can authenticate. That credential lives only until
/// `AuthEndBootSelfTestWindow` (called by boot bringup right after the last
/// auth self-test, before any input, network or login surface starts; the
/// idle-lock watcher starts, before user input reaches the shell), which
/// replaces it with a one-time password exactly as above.
/// Then attempt to load and authenticate any persisted sealed snapshot from
/// `/system/secrets/auth.duet` (or an installed `AuthPersistenceBackend`).
/// If a valid non-empty snapshot is present, adopt it cleanly (an adopted
/// admin record that still holds the self-test credential is rotated
/// outside the self-test window); otherwise keep and seal the seeded
/// accounts. Call during boot after `RandomInit` and before any login gate
/// runs.
void AuthInit();

/// Boot self-test credential for `admin`, valid only inside the boot
/// self-test window of a `kBootSelfTests` build. Never valid in a build
/// without boot self-tests, and never after the window closes.
inline constexpr const char* kAuthBootSelfTestPassword = "admin";

/// Close the boot self-test credential window. Replaces admin's password
/// with a fresh one-time password (written to COM1), marks the window
/// closed in the same critical section that installs the new record, and
/// ends any session opened while the window was open. Logins that verified
/// against the window credential are refused. Idempotent; once closed the
/// window never reopens for the life of the boot, even across a later
/// AuthInit. Called from boot bringup right after the last auth self-test;
/// LoginStart and IdleLockTaskStart call it again as no-op backstops.
/// Task context; runs one KDF.
void AuthEndBootSelfTestWindow();

/// True while `username` holds the first-boot one-time password, which
/// cannot open a session. The login gate (TTY and GUI) and the shell
/// `login` command must then collect a new password and call
/// `AuthChangePassword(username, one_time, new)` before `AuthLogin`.
/// Cheap (no KDF); does not reveal anything the login screen does not show.
bool AuthPasswordChangeRequired(const char* username);

/// Verify a one-time password (an account with AuthPasswordChangeRequired).
/// Succeeds only for such an account; AuthVerify refuses these passwords
/// and this refuses ordinary ones. Same KDF, failure counting and lockout
/// as AuthVerify. For the forced-change paths (login gate, shell `login
/// <user> <old> <new>`) and in-kernel self-tests only.
bool AuthVerifyOneTimePassword(const char* username, const char* password);

/// Which console a session was opened from, or a command arrived on.
/// Local: the machine's own keyboard (PS/2 / HID, the desktop). Serial: COM1
/// (the serial-input pump; IPMI SOL / a BMC look like this). Remote: a
/// network shell (drsh). The guard prompt answers only on the session's own
/// console; destroying the kept auth store needs Local or Serial, never
/// Remote (AuthReplaceUnreadableStore).
enum class AuthChannel : u8
{
    Local = 0,
    Serial = 1,
    Remote = 2,
};

/// The login gate calls this right after a session opens from input that
/// arrived on COM1 (the serial-input pump): the session's channel becomes
/// Serial. Shell `login` / `su` pass the line's channel to AuthLoginOn.
void AuthMarkSessionSerialConsole();

/// One consistent view of the session slot. Every field comes from the same
/// g_auth_lock hold, so a logout / login racing the caller can never mix the
/// role of one session with the console of another. This is the only way to
/// read the session's console: there is deliberately no separate channel
/// getter to pair with AuthIsAdmin().
/// `generation` changes on every write to the session slot (login, logout,
/// any forced session end, the COM1 gate re-marking the console, a live role
/// change): two snapshots with equal generations describe the same session
/// in the same state. Consumers: the guard prompt (the session that answers
/// is the one it was shown for) and shell elevation leases (honoured only
/// for the session and line that elevated). Monotonic for the life of the
/// boot (u64, never wraps in practice); 0 only before AuthInit runs.
struct AuthSessionSnapshot
{
    bool active;         // a session is open
    AuthRole role;       // Guest when !active
    AuthChannel channel; // Local when !active
    u64 generation;
};

/// Snapshot of the session slot under a single acquisition of the auth lock.
/// Any context except IRQ; no allocation, no logging. Value type, no
/// ownership.
AuthSessionSnapshot AuthCurrentSession();

/// AuthCurrentSession plus the session user's name, copied under the same
/// acquisition of the auth lock so the name and the generation describe one
/// session. `out_user` receives "" when no session is open. Same context rules.
AuthSessionSnapshot AuthCurrentSessionUser(char* out_user, u32 out_cap);

/// The line owns the session: one is open AND it was opened on the console
/// this line arrived on. Commands that act on the session's own authority
/// (shell `elevate`, which may prompt for the session user's password and
/// drops the shell elevation leases) require it, so a COM1 or drsh line
/// typed while a keyboard session is open cannot act for that session.
constexpr bool AuthSnapshotOwnedByLine(const AuthSessionSnapshot& snapshot, AuthChannel line)
{
    return snapshot.active && snapshot.channel == line;
}

/// The admin rule for a command line (kernel shell gates, the installer):
/// the line owns the session (AuthSnapshotOwnedByLine) AND its role is Admin.
/// A Serial line never acts for a Local admin, a keyboard line never
/// acts for a Serial admin, and a Remote (drsh) line acts only for a session
/// that was itself opened over drsh (`login` typed on that drsh line, which
/// re-entered the password over the authenticated channel). Callers that
/// must refuse every network shell (the disk installer, destroying the kept
/// auth store) additionally require `snapshot.channel != Remote`.
constexpr bool AuthSnapshotAdminOnLine(const AuthSessionSnapshot& snapshot, AuthChannel line)
{
    return AuthSnapshotOwnedByLine(snapshot, line) && snapshot.role == AuthRole::Admin;
}

/// Admin gate for desktop actions (GUI apps, menus, the Control Center,
/// desktop icons): the input came from the machine's own keyboard and mouse,
/// so it is a Local line, unless the dispatching task is bound to another line
/// (input the drsh desktop channel injected: DesktopInputLine). A COM1 or drsh
/// admin session does not give whoever sits at the local desktop admin rights,
/// and a drsh desktop client does not act as the local admin. One snapshot, same contract as
/// AuthCurrentSession.
bool AuthLocalConsoleIsAdmin();

/// The rule for restarting and shutting down: whoever is signed in at the
/// machine may, admin or not (they can reach its power button). A session
/// opened over COM1 or drsh gives the Local line nothing, and a COM1 or drsh
/// line still needs an Admin session of its own. `autologin_desktop`: the
/// desktop was opened by `autologin=1` with no session at all. `admin_only`:
/// AuthRestrictPowerToAdmin ran.
constexpr bool AuthSnapshotMayPowerOnLine(const AuthSessionSnapshot& snapshot, AuthChannel line, bool autologin_desktop,
                                          bool admin_only)
{
    if (AuthSnapshotAdminOnLine(snapshot, line))
        return true;
    if (admin_only || line != AuthChannel::Local)
        return false;
    return snapshot.active ? AuthSnapshotOwnedByLine(snapshot, line) : autologin_desktop;
}

/// AuthSnapshotMayPowerOnLine for the current session. Task context; takes the
/// auth lock once.
bool AuthLineMayPower(AuthChannel line);

/// AuthLineMayPower for desktop actions, on the line AuthLocalConsoleIsAdmin
/// uses (Remote while a drsh desktop event is dispatched). A locked session is
/// still active: call it only from input that the login gate holds back.
bool AuthLocalConsoleMayPower();

/// Boot: `autologin=1` opened the desktop without a session. No-op unless this
/// is a lab kernel (kLabBuild). Ends for good at the first session change or
/// login gate.
void AuthMarkAutologinDesktop();
void AuthEndAutologinDesktop();

/// One-way until reboot: restarting and shutting down need an admin again. For
/// the GUI fuzzer, whose random clicks must not switch the machine off.
void AuthRestrictPowerToAdmin();

/// Per-task input channel. A kernel task that runs shell lines for a
/// non-local input (a drsh session task: Remote, the serial pump or a line
/// COM1 edited: Serial) binds its task id for the duration of the line, so a
/// command can tell where it was typed. False when the table is full or
/// (kernel build) `task_id` is not the calling task's: then the caller must
/// not run the line. A binding sits on the task's abandonable-ownership
/// ledger, so the reaper releases it if the task dies mid-line. Unbind is
/// idempotent and frees the slot only when called by the bound task.
/// Lookup returns `fallback` for an unbound task.
/// Thread affinity: task context (Bind/Unbind take g_sched_lock outside
/// g_auth_lock); Lookup any context. IRQ-safe spinlock inside.
bool AuthTaskChannelBind(u64 task_id, AuthChannel channel);
void AuthTaskChannelUnbind(u64 task_id);
AuthChannel AuthTaskChannelOr(u64 task_id, AuthChannel fallback);

/// True when the first-boot one-time password was drawn while the kernel
/// entropy pool was unseeded (`core::RandomIsSeeded()` false: no CPU RNG
/// seed and no TPM / virtio-rng credit yet). The login screen shows a
/// warning; the forced change at first login replaces it.
bool AuthFirstBootPasswordWeak();

/// Copy the first-boot one-time admin password into `out` (NUL-terminated)
/// for display on the LOCAL login UI only. Returns false (and writes an
/// empty string when `cap > 0`) once the admin has changed the password
/// (forced at the first login), or when no one-time password was provisioned (for
/// example a restored account store). Never expose this through a
/// syscall, the network, or klog.
bool AuthFirstBootAdminPassword(char* out, u32 cap);

/// For in-kernel self-tests and pentest probes only: the admin password
/// usable right now - `kAuthBootSelfTestPassword` while the boot self-test
/// window is open, otherwise the still-unchanged first-boot one-time password
/// (verify-only: AuthLogin refuses it until it is changed). Returns false
/// (empty `out`) when neither is known, e.g. after the first admin password
/// change or on a restored store holding an operator password. Same exposure rules as
/// `AuthFirstBootAdminPassword`: never a syscall, the network, or klog.
bool AuthSelfTestAdminPassword(char* out, u32 cap);

/// True iff a session is currently active (someone is logged in).
bool AuthIsAuthenticated();

/// NUL-terminated username of the active session, or "" if none.
/// Display and diagnostics only: the pointer aliases the live session slot,
/// which a later login rewrites, so it may change after return. An authority
/// decision (role gate, password re-entry, per-user path) must use
/// AuthCurrentSessionUser and re-check the snapshot generation before acting.
const char* AuthCurrentUserName();

/// Role of the active session. Returns Guest if no session.
AuthRole AuthCurrentRole();

/// Convenience: role of the active session is Admin, on whichever console.
/// Display and diagnostics only: an authority gate must name the line the
/// request came from (AuthSnapshotAdminOnLine / AuthLocalConsoleIsAdmin).
bool AuthIsAdmin();

/// Verify credentials against the table without mutating session.
/// Returns true on exact username + password match against an
/// account that is not currently locked out. Internally runs a
/// full PBKDF2-HMAC-SHA256 derivation against either the stored
/// hash record or a decoy record (when the username does not
/// exist) so the wall-clock cost is independent of which leaf of
/// the lookup the caller landed on; the final compare is
/// constant-time across the digest. Updates per-account metadata
/// (last_attempt_ns, failed_attempts, locked_until_ns) and
/// publishes the matching event-ring entry.
bool AuthVerify(const char* username, const char* password);

/// Verify credentials AND set the session to the matched user.
/// Returns false (leaves session untouched) on bad credentials or
/// a locked account.
bool AuthLogin(const char* username, const char* password);

/// AuthLogin, opening the session on `channel` in the same locked step
/// (AuthLogin opens a Local session).
bool AuthLoginOn(const char* username, const char* password, AuthChannel channel);

/// Clear the session slot. Idempotent — no-op when nothing is
/// active.
void AuthLogout();

/// End the session only if it is still the one a caller checked: in one
/// g_auth_lock hold, when a session is open and the session generation still
/// equals `generation` (from that caller's AuthCurrentSession snapshot), end
/// it and return true. Otherwise change nothing and return false: a login,
/// logout, COM1 re-mark or role change since the snapshot moved the
/// generation, so a session another console opened in between survives.
/// For a check-then-logout (shell `logout` checks the line owns the session
/// first). On true and when `ended_user` is non-null, the ended session's
/// user name is copied there under the same hold (NUL-terminated, truncated
/// to `ended_user_cap`); on false the buffer is untouched. Task context; no
/// allocation; logs after the lock drops.
bool AuthLogoutIfGeneration(u64 generation, char* ended_user, u32 ended_user_cap);

/// Session-change notification. `hook` runs in task context with no auth lock
/// held, after any write to the session slot (login, logout, role change of the
/// session user, self-test window close, deletion of the session user), with the
/// session generation current at delivery. Several changes may coalesce into one
/// call; generations only grow. The elevation grace cache uses it to revoke
/// broker leases granted under an earlier session (security/grace.h).
/// Last writer wins; nullptr disables.
using AuthSessionChangeHook = void (*)(u64 session_generation);
void AuthSetSessionChangeHook(AuthSessionChangeHook hook);

/// Desktop-end notification. `hook` runs in task context with no auth lock held
/// after a turn at the desktop ended (proc/desktop_turn.h): another account
/// signed in at the local console, the account was deleted, the account store
/// was replaced, or AuthEndDesktopTurn. It wakes the worker that ends the
/// programs of that turn; it must not wait for them. Last writer wins.
using AuthDesktopEndHook = void (*)();
void AuthSetDesktopEndHook(AuthDesktopEndHook hook);

/// The desktop goes to nobody: end `turn` (the DesktopTurnNow() that the caller
/// read before it ended the session). For LOG OUT and shell `logout` only.
/// AuthLogout and AuthLogoutIfGeneration alone keep the programs, because the
/// locks that end a session use them too. No-op when `turn` is over already, so
/// a late call never reaches the next user's programs. Task context.
void AuthEndDesktopTurn(u64 turn);

/// Session-wipe notification. `hook` runs in task context with no auth lock
/// held, after AuthDeleteUser ended the session of the account it deleted (a
/// deletion ends the session without a logout, so no logout path wipes the
/// ended user's shell history and console output). The shell registers
/// ShellHistorySecureWipe plus the console-output scrub here. Last writer
/// wins; nullptr disables.
using AuthSessionWipeHook = void (*)();
void AuthSetSessionWipeHook(AuthSessionWipeHook hook);

/// True when the most recent AuthSavePersisted failed (allocation, entropy,
/// backend write, blocked or locked store); cleared by the next success. The
/// account mutators (AuthAddUser, AuthDeleteUser, AuthChangePassword, ...)
/// keep their RAM change when the save fails and cannot report it through
/// their own bool, so a caller that wants to tell the user "not saved" asks
/// this after the mutation. Takes g_auth_lock; any task context.
bool AuthLastSaveFailed();

/// Number of AuthSavePersisted failures since boot (monotonic).
u32 AuthSaveFailureCount();

/// Create a new account. Returns false if the table is full, the
/// username already exists (or another AuthAddUser is creating it), the
/// name is empty, exceeds the length cap, or contains a non-printable /
/// whitespace character; while AuthAccountTableBlocked(); and when the
/// name's stale RBAC rows cannot be purged from the store. The purge runs
/// before the account exists, so nothing sees or saves it until then.
/// Caller-side policy (only Admin may call this) is enforced by
/// the shell command, not here — the kernel API is pure data.
bool AuthAddUser(const char* username, const char* password, AuthRole role);

/// True while an account named `username` exists. Cheap (no KDF), takes
/// g_auth_lock briefly; never call it while holding g_auth_lock. RBAC uses
/// it so role memberships only ever name current accounts.
bool AuthAccountExists(const char* username);

/// Identity of the account named `username`: a non-zero in-RAM id, unique for
/// the boot, assigned each time a slot becomes an account (seed, create,
/// snapshot import) and never sealed. A name that is deleted and created again
/// gets a new id, so a caller that captures it, works outside g_auth_lock and
/// reads it again can tell "still the same account" from "same name". Returns
/// false (and leaves `*out_id`) when no such account exists. Same locking as
/// AuthAccountExists.
bool AuthAccountIdentity(const char* username, u64* out_id);

/// Delete an account by name. Returns false if the user doesn't
/// exist or is the last admin. Deleting the currently-logged-in
/// user succeeds but also clears the session.
bool AuthDeleteUser(const char* username);

/// Change an account's password. If `old_password` is non-null,
/// it must match (self-service flow). Admins may pass nullptr
/// for `old_password` to force-reset another user's password.
/// A successful change clears any existing lockout on the account
/// and auto-persists the updated table.
bool AuthChangePassword(const char* username, const char* old_password, const char* new_password);

/// Change an account's role (`Guest`, `User`, or `Admin`).
/// Returns false if the user doesn't exist, `role` is out of range,
/// or demoting the account would leave zero Admins. Updates the live
/// session role if the target user is currently logged in, and
/// auto-persists the updated table.
bool AuthSetRole(const char* username, AuthRole role);

/// Clear lockout state on an account: zeroes the failed-attempts
/// counter and lifts any active timed lockout. Returns false if
/// the user does not exist. Caller-side policy (admin-only) is
/// enforced by the shell command. Publishes AuthAccountUnlocked
/// only when the account was actually locked at call time.
bool AuthUnlockUser(const char* username);

/// True iff the named account is currently locked out (verify
/// would refuse). False for unknown users.
bool AuthIsLocked(const char* username);

/// Total number of active accounts (<= kAuthMaxAccounts).
u32 AuthAccountCount();

/// Read-only view of the `idx`-th account (0-based). `view` is
/// populated on success. Returns false on out-of-range.
bool AuthAccountAt(u32 idx, AccountView* view);

/// Look up an account by name. Populates `view` on hit. Returns
/// false on miss.
bool AuthAccountByName(const char* username, AccountView* view);

/// Boot-time self-test — verifies the seeded admin/guest accounts
/// accept their default creds and reject a wrong password,
/// exercises the lockout state machine end-to-end, and confirms
/// auth events make it onto the security event ring. Panics on
/// failure (the auth path is a security primitive; silent
/// breakage is unacceptable).
void AuthSelfTest();

// ---------------------------------------------------------------------
// Persistence bridge (wiki/security/Persistence.md).
//
// Encodes the current in-memory account table into a single
// encrypted blob via the security/persistence.h envelope
// (Argon2id KEK + ChaCha20-Poly1305 AEAD). The reverse path
// imports a previously-encoded blob, replacing the in-memory
// table on success.
//
// Today these run against caller-provided buffers — there is no
// writable system FS yet, so the kernel doesn't actually persist
// across reboots. The slice that brings up `/system/secrets/`
// will call AuthExportSnapshot after every mutation and feed the
// blob to the VFS; the boot path will call AuthImportSnapshot
// before AuthInit's hardcoded-seed fallback. The shape of those
// callers is pinned by the API here.
//
// Both calls take the encrypting password (typically the admin's
// password at the time of write / read) and Argon2id KDF params.
// They are kernel-mediated like every other auth API — no
// subsystem code calls them directly.
// ---------------------------------------------------------------------

struct AuthSnapshotParams
{
    u32 memory_kib;
    u32 time_cost;
    u32 parallelism;
};

/// Compute the maximum encoded size of the current account table.
/// Caller uses this to size the buffer passed to
/// AuthExportSnapshot. Returns 0 if the table is empty.
u32 AuthSnapshotEncodedSize();

/// Encode the current account table into `out`. On success
/// `*out_len` carries the bytes written. Returns false on
/// validation failure (null buffers, capacity too small, password
/// empty, Argon2id derive failure).
bool AuthExportSnapshot(const char* password, const AuthSnapshotParams& params, u8* out, u32 out_capacity,
                        u32* out_len);

/// Decode an envelope and replace the in-memory account table
/// with its contents. Returns false on header malformation,
/// MAC mismatch, version mismatch, or wrong password — the table
/// is NOT touched in any of those cases (the import is atomic).
/// Returns true on a successful import; the live session (if any)
/// is logged out as a side effect.
bool AuthImportSnapshot(const char* password, const u8* in, u32 in_len);

/// Boot self-test for the snapshot round-trip: exports the seeded
/// admin/guest table, mutates one slot in the live table, imports
/// the snapshot back, verifies the mutation was reverted. Panics
/// on regression.
void AuthSnapshotSelfTest();

/// Boot self-test for lazy-migration of legacy PBKDF2 V2 records
/// to Argon2id. Injects a PBKDF2-tagged record into a probe slot,
/// drives one successful AuthVerify against it, then checks the
/// stored record's algorithm tag has flipped to Argon2id. Panics
/// on regression.
void AuthLazyMigrationSelfTest();

// ---------------------------------------------------------------------
// Sealed boot-persistence store (/system/secrets/auth.duet).
//
// Mirrors `rbac.h`'s sealed persistence backend: mutations (`AuthAddUser`,
// `AuthDeleteUser`, `AuthChangePassword`, `AuthSetRole`) seal the live
// account table with Argon2id + ChaCha20-Poly1305 (`persistence.h`) and
// write the envelope to `/system/secrets/auth.duet` (RamVol + in-memory
// fallback mirror, or a caller-installed `AuthPersistenceBackend`).
// ---------------------------------------------------------------------

inline constexpr const char* kAuthPersistedPath = "/system/secrets/auth.duet";

struct AuthPersistenceBackend
{
    bool (*read)(const char* path, u8* out, u32 cap, u32* out_len, void* ctx);
    bool (*write)(const char* path, const u8* data, u32 len, void* ctx);
    const char* (*seal_key)(void* ctx);
    void* ctx;
};

/// Install (or reset with nullptr) a custom persistence backend for the
/// sealed account-table snapshot store.
void AuthSetPersistenceBackend(const AuthPersistenceBackend* backend);

/// Seal and write the live account table to the active persistence backend.
/// Returns true on success.
bool AuthSavePersisted();

/// Explicit sync alias for `AuthSavePersisted()`.
bool AuthSyncPersisted();

/// Read, authenticate, and atomically import the persisted sealed account
/// table snapshot. Returns false (leaving the live table untouched) if
/// absent, tampered, wrong-key, or malformed.
bool AuthLoadPersisted();

/// True when AuthInit found a sealed store it could not read (wrong key,
/// tampered, unknown version or flag bits). That boot runs on RAM-only
/// default accounts, the store is kept untouched, and AuthSavePersisted
/// refuses until an admin calls AuthReplaceUnreadableStore.
bool AuthPersistenceBlocked();

/// True while the attached sealed AUTH.DUE exists but is unusable this boot
/// (AuthSealedAttach::Blocked: unreadable, rolled back, counter or I/O error)
/// and no admin has replaced it: the account table is RAM-only seeded defaults
/// while durable accounts exist, so AuthAddUser refuses every create and
/// RbacSavePersisted refuses every write (RBAC.DUE rows are keyed by name; RBAC
/// changes stay in RAM). False for a locked (Unavailable) store and for
/// MigrationFailed (no AUTH.DUE yet). Boot self-tests skip account legs.
/// Takes g_auth_lock; never call it with g_auth_lock or g_rbac_lock held.
bool AuthAccountTableBlocked();

/// Outcome of AuthReplaceUnreadableStore.
enum class AuthReplaceResult : u8
{
    Replaced,       // store overwritten, persistence resumed
    NotBlocked,     // the store is readable: nothing to replace
    NotAdmin,       // no active admin session
    WrongChannel,   // the request did not come from the console owning the session
    RemoteRefused,  // the request or the session is Remote (drsh): never allowed
    BadPassword,    // the admin's password re-entry failed (counts toward lockout)
    SessionChanged, // the session ended / changed while the password was checked
    SaveFailed,     // the write failed; persistence stays blocked, store intact
    // Store overwritten and persistence resumed, but the RBAC changes held in
    // RAM while the account table was blocked could not be written (RBAC.DUE
    // blocked or unavailable this boot, or a write error): RBAC.DUE still holds
    // the pre-block roles, and the purge marks stay set for the next save.
    ReplacedRbacUnsaved,
};

/// Admin recovery for an unreadable store: overwrite it with the current
/// (RAM-only) account table and resume persistence. This destroys the kept
/// store, so it requires, checked together under the auth lock: an active
/// admin session, persistence blocked, neither `from` nor the session
/// Remote, and `from` (the console the request came in on) equal to the
/// session's channel (the GuardPromptAcceptsChannel rule: a serial line can
/// never act for a local admin, nor the reverse). Then the session's admin
/// must re-enter `password`. The session is re-checked unchanged under the
/// persist mutex, in the same locked step that commits to the write. When the
/// replaced store was an unusable attached AUTH.DUE (AuthAccountTableBlocked),
/// the RBAC changes held in RAM meanwhile are then written (RbacSyncPersisted);
/// when that write fails the result is ReplacedRbacUnsaved, not Replaced.
AuthReplaceResult AuthReplaceUnreadableStore(AuthChannel from, const char* password);

// ---------------------------------------------------------------------
// Durable sealed store (sealing slice 4; security/seal_key.h, bound by
// security/seal_boot.cpp to AUTH.DUE on the install-recorded system volume).
// Once attached it is the ONLY place the account table is saved to or
// loaded from: the public-key RamVol store above is never used again that
// boot, in either direction.
// ---------------------------------------------------------------------

/// What the sealed store's load found.
enum class AuthSealedLoad : u8
{
    NoStore,      // nothing committed yet: migrate the live table into it
    Ok,           // authenticated plaintext payload returned
    Unreadable,   // a store exists and does not authenticate
    RolledBack,   // a store exists but its epoch is not the TPM counter's
    CounterError, // the store is counter-bound and the counter failed
    IoError,      // the volume failed
};

/// The sealed store as auth sees it: plaintext in, plaintext out. The
/// callbacks run under auth's persist mutex, never under g_auth_lock.
struct AuthSealedStore
{
    AuthSealedLoad (*load)(void* ctx, u8* plain, u32 cap, u32* out_len);
    bool (*save)(void* ctx, const u8* plain, u32 len);
    void* ctx;
};

enum class AuthSealedAttach : u8
{
    Restored,        // the sealed store was adopted
    Migrated,        // no store yet: the live table was written into it
    Blocked,         // a store exists but cannot be used: RAM-only, kept
    MigrationFailed, // the first write failed: RAM-only
};

/// Attach the sealed store (boot, once a key is unlocked). Restored: the
/// table is replaced (the session, if any, ends) and a still-unchanged
/// one-time admin password is re-issued, as AuthInit does for a restored
/// store. Migrated: when the live table came from the public-key store,
/// every admin with a password is flagged must-change first (that store
/// was forgeable). Blocked / MigrationFailed: persistence is blocked
/// (AuthPersistenceBlocked), the store is never written except through
/// AuthReplaceUnreadableStore. Task context.
AuthSealedAttach AuthAttachSealedStore(const AuthSealedStore& store);

/// A sealed store exists but its key could not be unlocked this boot
/// (unseal refused, wrong passphrase, tampered or foreign key file):
/// RAM-only, every save refused, nothing written anywhere - never the
/// unsealed fallback. Task context.
void AuthSealedStoreUnavailable();

#if defined(DUETOS_HOST_TEST)
/// Host tests only: forget the sealed attach (a simulated power cycle).
/// Deliberately absent from kernel builds - a running kernel never
/// detaches the sealed store (that would reopen the public-key fallback).
void AuthSealedResetForTest();

/// Host tests only: copy the RAM-only default store (the sealed envelope the
/// default backend keeps in memory) into `out`; returns its length, 0 when
/// empty or `cap` is too small.
u32 AuthRamStoreCopyForTest(u8* out, u32 cap);

/// Host tests only: replace the RAM-only default store with `data` (a
/// pre-existing store from an earlier boot). False if it does not fit.
bool AuthRamStoreSetForTest(const u8* data, u32 len);
#endif

/// Clear the built-in persisted sealed store (test helper for simulating a
/// clean first boot).
void AuthClearPersistedForTest();

/// Boot self-test for sealed account-table persistence: exercises default
/// store round-trip across simulated reboot (`AuthInit`), role/password
/// persistence, and wrong-key / tampered-ciphertext fail-closed rejection.
/// Emits `[auth-persist-selftest] PASS (...)` or `FAIL (...)` + probe 0x2209.
void AuthPersistSelfTest();

} // namespace duetos::core
