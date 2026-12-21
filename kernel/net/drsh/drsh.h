#pragma once

#include "util/types.h"

/*
 * DuetOS — DRSH (DuetOS Remote SHell + desktop) service, v0.
 *
 * A from-scratch encrypted remote-access protocol for DuetOS. Plays the
 * role SSH plays elsewhere — a single authenticated, encrypted carrier
 * that multiplexes interactive shell access and full-desktop access —
 * but is NOT bit-compatible with SSH-2:
 *
 *   - v3 handshake uses RFC 9383 SPAKE2+ (P-256, SHA-256, HKDF-SHA256,
 *     HMAC-SHA256) so passive eavesdroppers and active MITMs have no
 *     offline dictionary oracle, and the server holds only a verifier
 *     { salt, iterations, w0, L = w1 * G } instead of the plaintext password
 *     (or w1). Legacy v2 (0x0002) is disabled by default and requires an
 *     explicit DrshSetLegacyV2Enabled(true) opt-in.
 *   - One channel per accepted session. The TCP v1 stack and DRSH
 *     service can host several bounded, independent authenticated
 *     sessions; each accepted connection gets its own task and key
 *     record. The shell and desktop channel remain mutually exclusive
 *     within one session.
 *
 * Wire protocol (after handshake):
 *
 *   Every record on the wire is a `DrshFrame`:
 *
 *     u8  type        — kDrshFrame*
 *     u8  channel     — 0 = control, 1..N = open channels
 *     u16 length      — big-endian, length of `payload` (0..kDrshMaxPayload)
 *     u8  payload[length]
 *     u8  mac[16]     — HMAC-SHA256(mac_key_<dir>, dir || seq_be64 || hdr || payload)[:16]
 *
 *   Payload is encrypted with AES-128-CTR under session_enc_key with a
 *   per-direction monotonic counter; the header (type/channel/length)
 *   is in the clear so the receiver can frame-parse, but is fed into
 *   the MAC so it can't be tampered with. The MAC also covers an implicit
 *   direction label and frame sequence number (never on the wire), so replay,
 *   reflection and drop end the session. This is straightforward
 *   encrypt-then-MAC framing — same shape used by IPsec / SSH BCS.
 *
 * Handshake v3 (RFC 9383 SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256):
 *
 *     C -> S : DrshHello    { magic, version=0x0003, nonce_c[16] }
 *     S -> C : DrshHello    { magic, version=0x0003, nonce_s[16] }
 *     S -> C : DrshSpake2pS { salt[16], iters_be32, shareV[65] }
 *     C -> S : DrshSpake2pC { shareP[65] }
 *     C -> S : DrshAuth     { confirmP[32] }
 *     S verifies confirmP (constant-time); on mismatch sends AuthFail.
 *     On success derives session keys from K_shared (via DeriveSessionKeys)
 *     and sends authenticated AuthOk { confirmV[32] } at s2c seq 0.
 *
 *     Legacy v2 (disabled by default): HelloC(0x0002) -> HelloS ->
 *     Challenge -> Auth(HMAC(PBKDF2(pw, salt, 100000), ...)) -> AuthOk.
 *
 * Channels (after auth):
 *
 *     ChannelOpen { type } -> ChannelOpenAck { channel_id } | ChannelDenied
 *     ChannelType: 0 = kDrshChShell      — line-buffered terminal
 *                  1 = kDrshChDesktop    — framebuffer tiles + input
 *     ChannelData carries channel-specific payload; ChannelClose tears down.
 *
 * Threat model: protocol assumes an attacker on the wire (passive +
 * active), but TRUSTS the local host. The pre-shared key lives in
 * kernel state (via `drshd passwd`) and is rotated by the admin. A
 * compromised admin shell trivially defeats this — that's outside the
 * model and consistent with how SSH treats /etc/shadow.
 *
 * Context: kernel. The service runs as a kernel task spawned by
 * `DrshServerStart`; channels execute in that task's context. Auth
 * + crypto are wholly kernel-resident (no userland trampoline).
 */

namespace duetos::net::drsh
{

// ---------------------------------------------------------------
// Protocol constants.
// ---------------------------------------------------------------

inline constexpr u32 kDrshMagic = 0x44525348; // "DRSH"
// v3: RFC 9383 SPAKE2+ augmented PAKE over P-256 (OD #8). Legacy v2 (0x0002)
// is disabled by default; v1 (0x0001) is always rejected.
inline constexpr u16 kDrshVersion = 0x0003;
inline constexpr u16 kDrshVersionLegacyV2 = 0x0002;
inline constexpr u16 kDrshDefaultPort = 4322;
inline constexpr u32 kDrshMaxSessions = 8;

inline constexpr u32 kDrshMaxPayload = 4096; // per-frame ciphertext cap
inline constexpr u32 kDrshNonceBytes = 16;
inline constexpr u32 kDrshChallengeBytes = 32; // legacy v2 only
inline constexpr u32 kDrshHmacTagBytes = 16;   // truncated HMAC-SHA256 for frame MAC
inline constexpr u32 kDrshEncKeyBytes = 16;    // AES-128
inline constexpr u32 kDrshMacKeyBytes = 32;
inline constexpr u32 kDrshCtrBytes = 16; // AES-CTR initial counter

inline constexpr u32 kDrshPbkdfIters = 100000;
inline constexpr u32 kDrshMinPbkdfIters = 100000;
inline constexpr u32 kDrshSpake2pSaltBytes = 16;
inline constexpr u32 kDrshSpake2pPointBytes = 65;
inline constexpr u32 kDrshSpake2pConfirmBytes = 32;
inline constexpr u32 kDrshPmkBytes = 32;

inline constexpr u32 kDrshMaxPasswordBytes = 64;

// Brute-force lockout policy, keyed PER PEER IPv4 address (see
// net/drsh/drsh_lockout.h). After kDrshLockoutThreshold consecutive
// handshakes from one address that complete AUTH with a WRONG password,
// that address is refused (no crypto run) for kDrshLockoutDurationNs; other
// addresses are unaffected. A looser global cap bounds guessing spread over
// many addresses: kDrshGlobalLockoutThreshold bad credentials inside one
// kDrshGlobalWindowNs window refuse every address that has NOT completed a
// good handshake under the current password, for kDrshLockoutDurationNs.
// An address that authenticated is never subject to the global lock (only
// to its own per-address lock), so a flood cannot lock the admin out.
//
// Only genuine bad-credential handshakes feed the counters: malformed
// frames, version mismatches, and bare TCP connects that drop before
// AUTH do NOT count.
inline constexpr u32 kDrshLockoutThreshold = 5;
inline constexpr u32 kDrshGlobalLockoutThreshold = 20;
inline constexpr u64 kDrshGlobalWindowNs = 60ull * 1000ull * 1000ull * 1000ull;    // 60 s
inline constexpr u64 kDrshLockoutDurationNs = 60ull * 1000ull * 1000ull * 1000ull; // 60 s
inline constexpr u32 kDrshLockoutPeerSlots = 16;

// Channel identifiers — 0 reserved for control.
inline constexpr u8 kDrshChannelControl = 0;
inline constexpr u8 kDrshChannelShell = 1;
inline constexpr u8 kDrshChannelDesktop = 2;

// Frame types (the `type` byte on the wire).
enum DrshFrameType : u8
{
    kDrshFrameHelloC = 1,    // client hello
    kDrshFrameHelloS = 2,    // server hello
    kDrshFrameChallenge = 3, // legacy v2 only
    kDrshFrameAuth = 4,
    kDrshFrameAuthOk = 5,
    kDrshFrameAuthFail = 6,
    kDrshFrameSpake2pC = 7, // client SPAKE2+ shareP[65]
    kDrshFrameSpake2pS = 8, // server salt[16] || iters_be32 || shareV[65]
    kDrshFrameChannelOpen = 10,
    kDrshFrameChannelOpenAck = 11,
    kDrshFrameChannelDenied = 12,
    kDrshFrameChannelData = 13,
    kDrshFrameChannelClose = 14,
    kDrshFrameDisconnect = 20,
    kDrshFramePing = 30,
    kDrshFramePong = 31,
};

// Channel "type" tag carried in ChannelOpen payload.
enum DrshChannelKind : u8
{
    kDrshKindShell = 0,
    kDrshKindDesktop = 1,
};

// ---------------------------------------------------------------
// Service control API — what the shell + initcalls call.
// ---------------------------------------------------------------

struct DrshStatus
{
    bool running;
    bool listening;
    bool session_active;
    bool authenticated;
    bool allow_external; // false = loopback peers only
    u8 password_set;     // 0 = no password configured, 1 = set
    u8 _pad[2];
    u16 listen_port;
    u16 _pad2;
    u32 active_sessions;
    u32 authenticated_sessions;
    u32 max_sessions;
    u32 _pad3;
    u64 connections_total;
    u64 auth_failures_total;
    u64 policy_rejections_total;
    u64 capacity_rejections_total;
    u64 frames_rx;
    u64 frames_tx;
    u64 bytes_rx;
    u64 bytes_tx;
    // Brute-force throttle state (see kDrshLockoutThreshold).
    u64 throttled_total; // connections refused while a peer or global lockout was armed
    u64 locked_until_ns; // 0 = global lock not armed; else MonotonicNs at which it lifts
    u32 failed_streak;   // bad-credential handshakes in the current global window
    u32 locked_peers;    // peers currently holding a per-address lock
};

/// One-time module init. Idempotent. Wires the service into the
/// kernel without starting it (no listener, no password). Safe to
/// call from boot.
void DrshInit();

/// Set / replace the pre-shared password. Empty string clears it
/// (after which connect attempts are rejected outright). Caps at
/// kDrshMaxPasswordBytes; returns false on overflow.
bool DrshSetPassword(const char* password);

/// Enable or disable legacy DRSH v2 (0x0002) compatibility. Disabled by default
/// per OD #8. Refuses while the listener or a session is active, and refuses
/// enabling if a password is already stored without plaintext (call
/// DrshSetPassword after enabling if legacy v2 is intentionally required).
bool DrshSetLegacyV2Enabled(bool enabled);

/// Start the listener on `port` (or kDrshDefaultPort if 0). By default
/// only loopback peers are admitted. `allow_external=true` opts into
/// admitting peers arriving through a non-loopback interface. Returns
/// false if the service is already running, workers are still draining,
/// no password is set, or the underlying socket layer refuses the bind.
bool DrshServerStart(u16 port, bool allow_external = false);

/// Stop the listener and tear down any active session. Idempotent.
void DrshServerStop();

/// Clear an active brute-force lockout: zero the consecutive-failure
/// streak and lift any timed lockout immediately. Idempotent. Caller-
/// side policy (admin-only) is enforced by the `drshd unlock` shell
/// command, mirroring AuthUnlockUser. Publishes an unlock event only
/// when a lockout was actually armed at call time.
void DrshUnlock();

/// Snapshot status for `drshd status` + diag.
DrshStatus DrshServerStatus();

/// True while any drsh desktop channel is open. Its input is injected into the
/// same ring as the hardware keyboard, so owner-authority commands that need
/// physical presence refuse while it is open (security/local_presence.h).
bool DrshDesktopChannelOpen();

/// Boot-time self-test. Exercises framing, crypto round-trip, and
/// HMAC equality. Emits a single "PASS" line on success (via
/// arch::SerialWrite, like the other selftests).
void DrshSelfTest();

} // namespace duetos::net::drsh
