#pragma once

#include "util/types.h"

/*
 * DuetOS — Multi-user fast session switching & credential isolation.
 *
 * Manages up to `kMaxUserSessions` (8) concurrent user sessions with strict
 * per-session credential, capability, and virtual-desktop isolation:
 *   - Each session owns its own `uid`, `gid`, `username[32]`, `cap_mask`,
 *     monotonic `cap_ceiling`, `desktop_id`, `SessionState`, and monotonic
 *     `auth_generation` counter.
 *   - `cap_ceiling` is strictly monotonic: it can only be lowered (never
 *     raised), and `cap_mask` can never exceed `cap_ceiling`.
 *   - Switching into a `Locked` session, switching when no unlocked `Active`
 *     session exists, or switching across different UIDs REQUIRES
 *     `auth_token_verified == true`.
 *   - Switching away from an `Active` session demotes it to `Background`;
 *     switching away from a `Locked` session keeps it `Locked`.
 *   - Active credential projection (`GetActiveCredentials`) succeeds ONLY
 *     when a session is `Active` (unlocked) and copies strictly that
 *     session's isolated fields, never leaking prior session state.
 *   - `LogoutSession` cryptographically wipes (`crypto::VolatileZero`) the
 *     session slot before returning it to `LoggedOut`.
 */

namespace duetos::security::session
{

inline constexpr u32 kMaxUserSessions = 8u;
inline constexpr u32 kMaxUsernameLen = 32u;
inline constexpr u32 kInvalidSessionId = 0u;

// Standard capability bitmask constants.
inline constexpr u64 kCapNone = 0ull;
inline constexpr u64 kCapNet = 1ull << 0u;
inline constexpr u64 kCapFsWrite = 1ull << 1u;
inline constexpr u64 kCapPkgInstall = 1ull << 2u;
inline constexpr u64 kCapRemoteDesktop = 1ull << 3u;
inline constexpr u64 kCapSessionSwitch = 1ull << 4u;
inline constexpr u64 kCapAdmin = 1ull << 5u;

enum class SessionState : u8
{
    LoggedOut = 0u,
    Active = 1u,
    Locked = 2u,
    Background = 3u,
};

enum class SessionStatus : u8
{
    Ok = 0u,
    InvalidArgs = 1u,
    TableFull = 2u,
    NotFound = 3u,
    AuthRequired = 4u,
    InvalidState = 5u,
    CapExceedsCeiling = 6u,
    CapCeilingEscalation = 7u,
    DesktopInUse = 8u,
};

struct UserSession
{
    u32 sid;
    u32 uid;
    u32 gid;
    u32 desktop_id;
    u64 cap_mask;
    u64 priv_ceiling;
    u64 auth_generation;
    char username[kMaxUsernameLen];
    SessionState state;
};

struct SessionCredentials
{
    u32 sid;
    u32 uid;
    u32 gid;
    u32 desktop_id;
    u64 cap_mask;
    u64 priv_ceiling;
    u64 auth_generation;
    char username[kMaxUsernameLen];
};

struct SessionManager
{
    UserSession slots[kMaxUserSessions];
    u32 foreground_sid;
    u32 next_sid;
    u32 next_desktop_id;
    u64 global_auth_gen;
};

/// Reset a `SessionManager` instance, wiping all session slots.
void InitSessionManager(SessionManager& mgr);

/// Create a new user session. If `desktop_id == 0`, an isolated desktop ID is
/// auto-assigned; if non-zero, it must not collide with any live session.
/// The first live session starts `Active`; subsequent sessions start
/// `Background` so switching into them passes through `SwitchToSession`.
SessionStatus CreateSession(SessionManager& mgr, u32 uid, u32 gid, const char* username, u64 cap_mask, u64 cap_ceiling,
                            u32 desktop_id, u32* out_sid);

/// Lock the currently `Active` session, bumping its `auth_generation`.
/// While locked, `GetActiveCredentials` fails closed and unlocking requires
/// `SwitchToSession(sid, /*auth_token_verified=*/true)`.
SessionStatus LockActiveSession(SessionManager& mgr);

/// Switch foreground control to `target_sid`.
/// Requires `auth_token_verified == true` whenever:
///   - `target_sid` is in `SessionState::Locked`, OR
///   - there is no currently `Active` (unlocked) foreground session, OR
///   - `target_sid`'s UID differs from the currently `Active` session's UID, OR
///   - `target_sid` holds any `priv_ceiling` or `cap_mask` bit not held by the
///     currently `Active` session (prevents same-UID privilege escalation).
/// Demotes a prior `Active` session to `Background` (preserving a prior
/// `Locked` session in `Locked`).
SessionStatus SwitchToSession(SessionManager& mgr, u32 target_sid, bool auth_token_verified);

/// Terminate and wipe (`VolatileZero`) the session identified by `sid`.
/// If `sid` was the foreground session, foreground becomes `kInvalidSessionId`
/// (never silently activating another user's background session).
SessionStatus LogoutSession(SessionManager& mgr, u32 sid);

/// Monotonically lower `sid`'s capability ceiling (`new_ceiling` must be a
/// subset of the current `cap_ceiling`). Automatically masks `cap_mask` to
/// `new_ceiling` and increments `auth_generation`.
SessionStatus LowerCapCeiling(SessionManager& mgr, u32 sid, u64 new_ceiling);

/// Update `sid`'s `cap_mask` within its current `cap_ceiling`. Rejects any bit
/// outside `cap_ceiling`.
SessionStatus SetSessionCaps(SessionManager& mgr, u32 sid, u64 new_cap_mask);

/// Copy isolated credentials of the currently `Active` (unlocked) session.
/// Returns false (and wipes `*out`) if no session is `Active` or the foreground
/// session is `Locked`.
bool GetActiveCredentials(const SessionManager& mgr, SessionCredentials* out);

/// Copy a read-only view of a live session slot by `sid`.
bool GetSessionView(const SessionManager& mgr, u32 sid, UserSession* out);

/// Return true iff an unlocked `Active` session exists and holds all bits in
/// `required_caps` within its `cap_ceiling`.
bool HasActiveCapability(const SessionManager& mgr, u64 required_caps);

/// Return the SID of the currently `Active` (unlocked) session, or
/// `kInvalidSessionId` if none or locked.
u32 ActiveSessionId(const SessionManager& mgr);

/// Return the SID of the foreground session (`Active` or `Locked`), or
/// `kInvalidSessionId` if none.
u32 ForegroundSessionId(const SessionManager& mgr);

/// Count live (`state != LoggedOut`) sessions.
u32 CountLiveSessions(const SessionManager& mgr);

// ---------------------------------------------------------------------------
// Global kernel-synchronized session manager wrappers (never log under lock)
// ---------------------------------------------------------------------------
void GlobalSessionReset();
SessionStatus GlobalCreateSession(u32 uid, u32 gid, const char* username, u64 cap_mask, u64 cap_ceiling, u32 desktop_id,
                                  u32* out_sid);
SessionStatus GlobalLockActiveSession();
SessionStatus GlobalSwitchToSession(u32 target_sid, bool auth_token_verified);
SessionStatus GlobalLogoutSession(u32 sid);
SessionStatus GlobalLowerCapCeiling(u32 sid, u64 new_ceiling);
SessionStatus GlobalSetSessionCaps(u32 sid, u64 new_cap_mask);
bool GlobalGetActiveCredentials(SessionCredentials* out);
bool GlobalGetSessionView(u32 sid, UserSession* out);
bool GlobalHasActiveCapability(u64 required_caps);

/// Wave 20 Track 16 boot self-test covering multi-user session switching,
/// `duet-pkg` signed index + SemVer solver, and RDP tile/input codecs.
void MultiuserPkgRdpSelfTest();

} // namespace duetos::security::session
