#pragma once

#include "net/rdp_server.h"
#include "util/types.h"

/*
 * DuetOS - RDP TCP listener (owner decision 12: "implement it, off by default").
 *
 * Carries the RDP PDU stream of net/rdp_server.h (X.224 / MCS / channel joins, fast-path input,
 * dirty-tile output) over one TCP connection. Nothing listens until an admin runs
 * `rdp listen start`; the default is loopback-only, `--external` opens it to the network.
 *
 * Wire, in order:
 *   1. server -> client  hello: "DRDP" 0x01 nonce[32]
 *   2. client -> server  HMAC-SHA256(access_key, "duetos-rdp-auth-v1" || nonce)   (32 bytes)
 *   3. server -> client  0x01 (accepted), or 0x00 and close
 *   4. the RDP PDU stream. Client: TPKT PDUs and fast-path input PDUs. Server: TPKT responses,
 *      and, once Active, tile envelopes: 0xD7, 24-bit big-endian length, one RdpTileHeader tile.
 *
 * The access key is 32 random bytes minted by every `rdp listen start` and shown once to the
 * admin who started it. A wrong MAC closes the connection; kMaxAuthFailures in a row lock the
 * listener for kLockoutTicks. The session itself still needs `rdp init` + `rdp bind`: a client
 * that authenticates while no unlocked, verified login session is bound is refused at Activate.
 *
 * GAP: the stream is not encrypted or integrity-protected after the handshake (no server-side TLS
 *      in the tree), so the pre-handshake above is DuetOS-specific and a stock mstsc/FreeRDP client
 *      cannot connect; SSL/HYBRID requests are answered with RDP_NEG_FAILURE. Keep the listener
 *      on loopback or a trusted link - revisit when a TLS server handshake and CredSSP land.
 * GAP: tile output is the DuetOS tile codec, not MS-RDPBCGR bitmap updates, and pointer input is
 *      turned into relative mouse motion - revisit with the standard graphics pipeline.
 *
 * Layering: this header's Connection* functions are pure (no sockets, no globals) and are what
 * the host test drives byte by byte. The Listener* functions are the service: one listening
 * socket, one client at a time, one worker task; platform access (session bridge, framebuffer,
 * input injection) goes through ListenerPlatform so the service links on a host.
 */

namespace duetos::net::rdp::listener
{

inline constexpr u32 kAuthNonceBytes = 32;
inline constexpr u32 kAuthMacBytes = 32;
inline constexpr u32 kAccessKeyBytes = 32;
inline constexpr u32 kHelloBytes = 4 + 1 + kAuthNonceBytes;
inline constexpr u8 kHelloVersion = 0x01;
inline constexpr u8 kAuthAccepted = 0x01;
inline constexpr u8 kAuthRejected = 0x00;
inline constexpr u8 kTileEnvelope = 0xD7;
inline constexpr u32 kTileEnvelopeBytes = 4;
inline constexpr usize kMaxPduBytes = 16384;

inline constexpr u16 kDefaultPort = 3389;
inline constexpr u32 kMaxAuthFailures = 5;
inline constexpr u64 kLockoutTicks = 3000;     ///< 30 s at 100 Hz
inline constexpr u64 kAuthDeadlineTicks = 500; ///< a client has 5 s to authenticate
inline constexpr u64 kTileIntervalTicks = 5;

/// Byte transport of one connection. `read`: >0 bytes read, 0 nothing available now, <0 closed.
/// `write`: true when every byte was accepted.
struct Transport
{
    i64 (*read)(void* ctx, u8* buf, u32 cap);
    bool (*write)(void* ctx, const u8* buf, u32 len);
    void* ctx;
};

/// The session a connection drives (the global bridge in the kernel, a local session in tests).
struct SessionOps
{
    void (*begin)(void* ctx); ///< new transport connection: reset the handshake
    RdpServerStatus (*process)(void* ctx, const u8* in, usize in_len, u8* out, usize out_cap, usize* out_len);
    RdpServerStatus (*activate)(void* ctx);
    RdpServerState (*state)(void* ctx);
    void* ctx;
};

enum class ConnPhase : u8
{
    SendHello,
    AwaitAuth,
    Rdp,
    Closed,
};

enum class ConnClose : u8
{
    None,
    PeerClosed,
    AuthFailed,
    Malformed,      ///< bytes that are neither TPKT nor fast-path input, or a bad length
    SessionRefused, ///< the session rejected a PDU or refused to activate
    WriteFailed,
};

/// One connection's state. ~32 KiB: lives in static storage or on a heap, never on a kernel stack.
struct Connection
{
    ConnPhase phase = ConnPhase::Closed;
    ConnClose reason = ConnClose::None;
    RdpServerStatus last_status = RdpServerStatus::Ok;
    bool authenticated = false; ///< the access-key MAC verified on this connection
    bool activated = false;
    u64 pdus = 0;
    usize rx_len = 0;
    u8 nonce[kAuthNonceBytes] = {};
    u8 rx[kMaxPduBytes] = {};
    u8 tx[kMaxPduBytes] = {};
};

enum class PumpResult : u8
{
    Idle,     ///< nothing to do until more bytes arrive
    Progress, ///< bytes were consumed or sent
    Closed,   ///< the connection is finished; see Connection::reason
};

/// Start a connection with a fresh random `nonce`.
void ConnectionBegin(Connection* conn, const u8 nonce[kAuthNonceBytes]);

/// Advance the connection: send the hello, check the MAC, then frame and process PDUs.
PumpResult ConnectionPump(Connection* conn, const u8 access_key[kAccessKeyBytes], const Transport& transport,
                          const SessionOps& session);

/// The MAC a client must present for `nonce`.
void ComputeAuthMac(const u8 access_key[kAccessKeyBytes], const u8 nonce[kAuthNonceBytes], u8 out[kAuthMacBytes]);

/// Total length of the PDU that starts at `buf`: 0 = need more bytes, <0 = malformed.
i32 PduLength(const u8* buf, usize len);

/// Decoded client input turned into device events. `x`/`y` state lives in the caller.
struct InputState
{
    bool have_pos = false;
    u16 x = 0;
    u16 y = 0;
    u8 buttons = 0;   ///< kMouseButton* bits
    u8 modifiers = 0; ///< KeyModifier bits held by this client
};

struct KeyOut
{
    bool valid;
    u16 code;
    u8 modifiers;
    bool release;
};

struct MouseOut
{
    bool valid;
    i32 dx;
    i32 dy;
    i32 dz;
    u8 buttons;
};

/// Set-1 scancode (US layout) to the kernel key event. Modifier keys update `st` and yield no event.
KeyOut MapKey(InputState* st, u8 scancode, u8 key_flags);

/// RDP pointer event (absolute position, button edges, wheel) to a relative mouse packet.
MouseOut MapPointer(InputState* st, u16 ptr_flags, u16 x, u16 y, i16 wheel_delta);

// ---------------------------------------------------------------------------
// Service (rdp_listener_service.cpp)
// ---------------------------------------------------------------------------

struct FramebufferView
{
    const u8* pixels;
    u16 width;
    u16 height;
    u32 stride_bytes;
    u8 bpp;
};

/// Everything the service needs from the rest of the kernel.
struct ListenerPlatform
{
    SessionOps session;
    void (*set_input_sink)(RdpInputSink sink, void* ctx);
    RdpServerStatus (*scan_tiles)(u8* prev_fb, const u8* curr_fb, u16 w, u16 h, u32 stride, RdpTileSink sink,
                                  void* sink_ctx);
    bool (*framebuffer)(FramebufferView* out); ///< false when there is no framebuffer
    void (*inject_key)(u16 code, u8 modifiers, bool release);
    void (*inject_mouse)(i32 dx, i32 dy, i32 dz, u8 buttons);
};

struct ListenerStatus
{
    bool available; ///< a platform is registered
    bool listening;
    bool allow_external;
    bool client_connected;
    bool client_active; ///< the connected client reached Active
    bool locked_out;
    u16 port;
    u64 accepted;
    u64 refused_external; ///< non-loopback peers dropped while loopback-only
    u64 refused_lockout;
    u64 auth_failures;
    u64 sessions_served; ///< connections that authenticated
    u64 pdus;
    u64 tile_bytes;
    u64 input_events;
};

enum class StartResult : u8
{
    Ok,
    NoPlatform,
    AlreadyListening,
    Stopping, ///< a previous stop has not finished releasing its sockets yet
    BadPort,
    NoEntropy, ///< the RNG is not seeded: no access key can be minted
    NoWorker,
    BindFailed,
};

/// Register the platform (boot, once). The pointer must stay valid forever.
void ListenerSetPlatform(const ListenerPlatform* platform);

/// Open the listener. On Ok, `out_key` receives the new access key (show it to the admin once).
StartResult ListenerStart(u16 port, bool allow_external, u8 out_key[kAccessKeyBytes]);

/// Stop listening and drop the connected client. Idempotent.
void ListenerStop();

ListenerStatus ListenerStatusRead();

const char* StartResultName(StartResult r);

/// Kernel only (rdp_listener_platform.cpp): register the real platform (global session bridge,
/// framebuffer, input injection) and the shell's listener verbs. Opens nothing.
void ListenerInit();

#if defined(DUETOS_HOST_TEST)
/// Host tests only: one pass of the worker loop body on the calling thread.
void ListenerHostTestWorkerPass();
/// Host tests only: change the peer policy of a running listener without rebinding it, so the
/// accept-time peer check can be exercised against a wire peer on a wildcard-bound socket.
void ListenerHostTestSetAllowExternal(bool allow_external);
#endif

} // namespace duetos::net::rdp::listener
