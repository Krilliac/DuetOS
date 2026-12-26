#pragma once

#include "net/drsh/drsh.h"
#include "net/drsh/drsh_lockout.h"
#include "net/stack.h"
#include "crypto/aes.h"
#include "crypto/spake2plus.h"
#include "sync/spinlock.h"
#include "util/types.h"

/*
 * DRSH — TU-private surface. Only files inside kernel/net/drsh/ may
 * include this header. The public surface lives in drsh.h.
 *
 * Frame layout (re-used by drsh_proto.cpp on both sides):
 *
 *     offset  size   field
 *     0       1      type           (cleartext)
 *     1       1      channel        (cleartext)
 *     2       2      length (BE)    (cleartext, == ciphertext bytes)
 *     4       length payload        (AES-CTR ciphertext)
 *     4+len   16     mac            (HMAC-SHA256(mac_key_<dir>, dir|seq_be64|type|channel|length|ciphertext)[:16];
 *                                    dir and seq are implicit, never on the wire -- see below)
 *
 * Total on-wire bytes = 4 + length + 16. Maximum = 4 + kDrshMaxPayload + 16.
 *
 * Per direction the session holds an AES-CTR counter, a MAC key and a
 * u64 frame sequence number. Each CTR counter advances by
 * ceil(length / 16) AES blocks per frame, so encryption keystreams never
 * overlap. The MAC key is derived separately for each direction
 * ("DRSH-MSC" server->client, "DRSH-MCS" client->server), and the MAC input
 * starts with a direction label ('S' / 'C') and the 64-bit sequence number
 * of the frame within its direction. The sequence advances on EVERY
 * authenticated frame, zero-length ones included (their tag would
 * otherwise be a per-session constant). A replayed, reflected, dropped or
 * reordered frame therefore fails the MAC, RecvFrame returns false, and the
 * caller tears the session down.
 */

namespace duetos::net::drsh::internal
{

inline constexpr u32 kDrshFrameHdrBytes = 4;
inline constexpr u32 kDrshFrameMacBytes = kDrshHmacTagBytes;
inline constexpr u32 kDrshFrameMaxBytes = kDrshFrameHdrBytes + kDrshMaxPayload + kDrshFrameMacBytes;

// Session key material — populated by drsh_auth.cpp after a
// successful handshake. Stays alive for the duration of the
// session; zeroed on disconnect.
// Which end of the connection a DrshSession belongs to. Fixes which
// derived key / counter is "tx" and which "rx", and the direction labels
// bound into the frame MAC.
enum class DrshRole : u8
{
    Server = 0,
    Client = 1,
};

struct DrshSession
{
    bool authenticated;
    u8 role; // DrshRole
    u8 _pad[2];
    crypto::AesCtx aes_enc;          // AES-128 expanded key, both directions share
    u8 tx_mac_key[kDrshMacKeyBytes]; // MAC key for frames this end sends
    u8 rx_mac_key[kDrshMacKeyBytes]; // MAC key for frames this end receives
    u8 tx_ctr[kDrshCtrBytes];        // current AES-CTR counter, frames this end sends
    u8 rx_ctr[kDrshCtrBytes];        // current AES-CTR counter, frames this end receives
    u64 tx_seq;                      // sequence of the next authenticated frame sent
    u64 rx_seq;                      // sequence expected on the next authenticated frame received
    u64 frames_tx;
    u64 frames_rx;
    u64 bytes_tx;
    u64 bytes_rx;
};

// One independently-owned connection. The slot is reserved before a
// worker task is published and released only after its transport and key
// material have been torn down.
struct DrshClientSession
{
    bool in_use;
    bool authenticated;
    u8 _pad[2];
    u32 socket_idx;
    Ipv4Address peer_ip;
    volatile bool stop_requested;
    u8 _pad2[3];
    DrshSession session;
};

// Transport callbacks — the protocol layer is transport-agnostic so
// the same framer can drive a TCP socket today and a kernel-pipe
// loopback tomorrow. Both calls block until len bytes have been
// read/written or the link drops; partial reads/writes are converted
// to a single failure return.
// What WriteSoon holds at most: a frame without payload.
inline constexpr u32 kDrshSoonBytes = kDrshFrameHdrBytes + kDrshHmacTagBytes;

struct DrshTransport
{
    // ReadExact reads exactly `len` bytes into `buf`. Returns true on
    // success, false on EOF / link drop / configured cap exceeded.
    bool (*ReadExact)(void* ctx, u8* buf, u32 len);
    // WriteAll writes exactly `len` bytes from `buf`. Returns false
    // on link drop.
    bool (*WriteAll)(void* ctx, const u8* buf, u32 len);
    // Hint that the peer should be torn down — best effort.
    void (*Close)(void* ctx);
    // Non-blocking: has the peer gone? May be null (never).
    bool (*PeerClosed)(void* ctx);
    // Non-blocking: has the peer stopped sending (its FIN arrived) on a link
    // that is still up? It may have closed or only half-closed. May be null.
    bool (*PeerFinished)(void* ctx);
    // Non-blocking: take `len` bytes (at most kDrshSoonBytes) to go out behind
    // everything written so far; a later WriteAll sends what is left of them
    // first. False, with nothing taken, while an earlier call's bytes have
    // not left or when the link is gone. Spinlocks only. May be null.
    bool (*WriteSoon)(void* ctx, const u8* buf, u32 len);
    void* ctx;
};

// Pre-encryption helper: build the cleartext header byte stream and
// fill `out_hdr[4]`. Caller supplies type/channel/payload-length.
void BuildFrameHeader(u8 type, u8 channel, u16 payload_len, u8 out_hdr[kDrshFrameHdrBytes]);

// drsh_crypto.cpp — apply AES-CTR keystream to `buf` in place using
// the session's enc context and the counter pointed to by `ctr`.
// `ctr` is advanced past the keystream that was consumed. Length
// must be <= kDrshMaxPayload.
void ApplyAesCtr(crypto::AesCtx& ctx, u8 ctr[kDrshCtrBytes], u8* buf, u32 len);

// Direction labels bound into the frame MAC: the sender's role.
inline constexpr u8 kDrshDirServerToClient = 'S';
inline constexpr u8 kDrshDirClientToServer = 'C';

// drsh_crypto.cpp — compute
// HMAC-SHA256(mac_key, direction || seq_be64 || hdr || ciphertext)[:tag_bytes]
// into out_tag. tag_bytes <= 32; we always pass kDrshHmacTagBytes (16).
void ComputeFrameMac(const u8 mac_key[kDrshMacKeyBytes], u8 direction, u64 seq, const u8 hdr[kDrshFrameHdrBytes],
                     const u8* payload, u32 payload_len, u8* out_tag, u32 tag_bytes);

// drsh_crypto.cpp — constant-time compare for two byte buffers.
bool ConstantTimeEquals(const u8* a, const u8* b, u32 len);

// drsh_proto.cpp / drsh_server.cpp — send + receive a frame over the
// transport. Caller supplies (type, channel, plaintext, plaintext_len);
// SendFrame encrypts, MACs, and pushes it. RecvFrame reads + verifies
// + decrypts and returns plaintext in `out_payload` (caller-supplied
// buffer of capacity kDrshMaxPayload). The TLS-style "decryption MUST
// happen before MAC verification" trap doesn't apply — we encrypt-
// then-MAC and verify the MAC before touching the ciphertext.
bool SendFrame(DrshTransport& t, DrshSession& s, u8 type, u8 channel, const u8* payload, u32 payload_len);
// One empty ChannelData frame through WriteSoon: never waits. The sequence
// number is spent only when the transport took the frame, so the stream stays
// whole when it did not. For the shell channel's stop hook (drsh_shell.cpp).
bool SendEmptyDataSoon(DrshTransport& t, DrshSession& s, u8 channel);
bool RecvFrame(DrshTransport& t, DrshSession& s, u8* out_type, u8* out_channel, u8* out_payload, u32* out_payload_len);

// Outcome of a server-side handshake. The caller (drsh_server.cpp)
// needs to tell a genuine wrong-password attempt apart from wire
// noise so the brute-force lockout only counts real credential
// failures — see the kDrshLockoutThreshold rationale in drsh.h.
enum class HandshakeOutcome : u8
{
    Ok = 0,             // authenticated; out_session is populated
    BadCredentials = 1, // client completed AUTH but the response was wrong
    ProtocolError = 2,  // malformed frame, bad magic/version, transport drop
};

// drsh_auth.cpp — server-side handshake. Drives the wire flow on top
// of the unauthenticated transport, fills `out_session` on success.
// Returns BadCredentials only when the client reached the AUTH step
// and presented a wrong response; every other deviation (wrong magic,
// version mismatch, short frame, link drop) returns ProtocolError so
// the caller can refuse to count it against the lockout streak.
// Primary v3 SPAKE2+ server handshake. Legacy v2 (0x0002) is rejected with
// ProtocolError unless allow_legacy_v2 is explicitly true and legacy_pw is set;
// v1 (0x0001) is always rejected.
HandshakeOutcome ServerHandshake(DrshTransport& t, const crypto::Spake2pVerifier& verifier, DrshSession& out_session,
                                 const u8* legacy_pw = nullptr, u32 legacy_pw_len = 0, bool allow_legacy_v2 = false);

// Compatibility / test wrapper taking a plaintext password. Computes a v3
// verifier on the fly only if a client sends HelloC(v3); rejects v2 by default.
HandshakeOutcome ServerHandshake(DrshTransport& t, const u8* password, u32 password_len, DrshSession& out_session,
                                 bool allow_legacy_v2 = false);

// drsh_auth.cpp -- boot self-test exercising RFC 9383 SPAKE2+ round trip and
// wrong-password rejection with low iteration count.
bool RunSpake2pSelfTest();

// drsh_auth.cpp — derive the session key material (enc, one MAC key and one
// CTR counter per direction) into `out_session` from the negotiated nonces
// + the PMK the handshake already computed. `role` picks which direction is
// tx and which rx and zeroes both sequence numbers. The server and client
// derivations interoperate: server tx == client rx and vice versa. Visible
// to the unit test so a host-side fuzzer can replay the KDF.
void DeriveSessionKeys(const u8 pmk[kDrshPmkBytes], const u8 nonce_s[kDrshNonceBytes],
                       const u8 nonce_c[kDrshNonceBytes], DrshRole role, DrshSession& out_session);

// drsh_shell.cpp — service the shell channel. Reads frames until
// the channel is closed, stop_requested is raised, or the transport
// drops. Returns false iff the transport died (caller tears the whole
// session down).
bool ShellChannelService(DrshTransport& t, DrshSession& s, u8 channel_id, volatile bool* stop_requested);

// drsh_desktop.cpp — service the desktop channel.
// `open_flags` are the desktop_wire::kOpenFlag* capability bits the client
// advertised in ChannelOpen (0 = legacy client: complete frames only).
bool DesktopChannelService(DrshTransport& t, DrshSession& s, u8 channel_id, u16 requested_width, u16 requested_height,
                           volatile bool* stop_requested, u8 open_flags = 0);

// drsh_server.cpp — accept loop, handshake invocation, channel demux.
// Spawned as a kernel task by DrshServerStart. Returns when the
// listener is torn down or the kernel asks the task to exit.
void ServerMainLoop();

// drsh_transport.cpp — build a transport over the kernel socket pool.
// Returns false if no listener can be opened. The transport's ctx is
// allocated from the heap; Close() frees it.
bool MakeSocketTransport(u32 socket_idx, volatile bool* stop_requested, DrshTransport& out);

// Mark the transport authenticated so a receive timeout becomes a periodic
// idle poll instead of a handshake deadline.
void TransportMarkAuthenticated(DrshTransport& transport);

// Global state accessors — drsh_server.cpp owns the singleton, but
// shell_drsh.cpp (status command) needs a peek.
struct DrshGlobal
{
    sync::SpinLock state_lock;
    bool initialized;
    bool password_set;
    bool listener_running;
    bool allow_external;
    bool allow_legacy_v2;
    u8 _pad_legacy;
    u16 listen_port;
    crypto::Spake2pVerifier verifier;
    u8 password[kDrshMaxPasswordBytes]; // populated only when allow_legacy_v2 == true
    u32 password_len;
    u32 active_sessions;
    u32 authenticated_sessions;
    u64 connections_total;
    u64 auth_failures_total;
    u64 policy_rejections_total;
    u64 capacity_rejections_total;
    u64 frames_rx_total;
    u64 frames_tx_total;
    u64 bytes_rx_total;
    u64 bytes_tx_total;
    // Brute-force throttle (per-peer + global cap; see drsh_lockout.h).
    lockout::State lockout;
    u64 throttled_total;       // connections refused without crypto while locked out
    bool shell_channel_active; // serializes ShellChannelService / ConsoleBeginCapture / Dispatch
    u8 _pad_shell[7];
    DrshClientSession sessions[kDrshMaxSessions];
};

DrshGlobal& Globals();

// drsh_server.cpp — exercise the brute-force lockout state machine
// (threshold arm, timed auto-thaw, manual clear) against the live
// DrshGlobal, saving and restoring its lockout fields so the boot
// self-test leaves no residue. Returns true on success. Lives in the
// named internal namespace so it can reach the anonymous-namespace
// lockout helpers in the same TU.
bool RunLockoutSelfTest();

} // namespace duetos::net::drsh::internal
