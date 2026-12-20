#pragma once

#include "net/rdp_proto.h"
#include "security/session_switch.h"
#include "util/types.h"

/*
 * DuetOS — Authenticated RDP Tile-Delta & Input-Replay Server.
 *
 * Freestanding, zero-allocation server session built over `duetos::net::rdp`
 * wire codecs and `duetos::security::session` lock-screen / capability gates:
 *   - Strict protocol FSM:
 *       Disconnected -> X224Negotiated -> McsConnected -> ChannelsJoined ->
 *       Active -> Closed
 *   - Fail-closed session/auth gate (`BindSession` + live `SessionManager`
 *     re-validation on every activation, tile export, and input PDU):
 *       * Refuses `Active` streaming and input replay whenever the bound
 *         session is `Locked`, logged out, backgrounded, unverified, or lacks
 *         `kCapRemoteDesktop` (`AuthRequired` / `CapDenied`).
 *       * Immediately latches `suspended` and blocks frame export if
 *         `LockActiveSession` fires mid-session.
 *   - Dirty-tile scanner (`ScanAndEncodeDirtyTiles`) diffing `prev_fb` vs
 *     `curr_fb` across tiles (`<= 32x32` or `<= kRdpMaxTileDim`), encoding via
 *     `EncodeRdpTile` (RLE or raw) and synchronizing `prev_fb` only for tiles
 *     accepted by `RdpTileSink`.
 *   - Decoded Fast-Path keyboard scancode and pointer event forwarding via
 *     `RdpInputSink`.
 */

namespace duetos::net::rdp
{

inline constexpr u16 kRdpDefaultServerRef = 0x5244u;
inline constexpr u16 kRdpDefaultUserId = 1007u;
inline constexpr u16 kRdpDefaultIoChannelId = 1003u;
inline constexpr u16 kRdpDefaultTileDim = 32u;

enum class RdpServerState : u8
{
    Disconnected = 0u,
    X224Negotiated = 1u,
    McsConnected = 2u,
    ChannelsJoined = 3u,
    Active = 4u,
    Closed = 5u,
};

enum class RdpServerStatus : u8
{
    Ok = 0u,
    InvalidArgs = 1u,
    InvalidState = 2u,
    MalformedPdu = 3u,
    BufferTooSmall = 4u,
    AuthRequired = 5u,
    CapDenied = 6u,
    ChannelMismatch = 7u,
    SinkRejected = 8u,
};

using RdpInputSink = void (*)(const RdpInputEvent& ev, void* ctx);
using RdpTileSink = bool (*)(const u8* wire_tile, usize wire_len, void* ctx);

struct DirtyScanStats
{
    u32 tiles_scanned;
    u32 dirty_tiles;
    u32 tiles_emitted;
    u64 wire_bytes_emitted;
};

class RdpServerSession
{
  public:
    /// Initialize / reset the server session for a desktop geometry and pixel format.
    RdpServerStatus Init(u16 desktop_width, u16 desktop_height, RdpPixelFormat pixel_format);

    /// Bind (or re-authenticate) this RDP session to a kernel `SessionManager` slot.
    /// Returns `Ok` iff the session is currently `Active` (unlocked), `auth_verified`
    /// is true, and its effective capability mask includes `kCapRemoteDesktop`.
    /// Otherwise fails closed with `AuthRequired` or `CapDenied`.
    RdpServerStatus BindSession(const security::session::SessionManager* mgr, u32 sid, bool auth_verified);

    /// Register the input sink that receives decoded Fast-Path keyboard & pointer events.
    void SetInputSink(RdpInputSink sink, void* ctx);

    /// Refuse TLS/CredSSP at X.224 negotiation. A transport with no server-side TLS (the TCP
    /// listener, net/rdp_listener.h) sets this so a client asking for SSL or HYBRID gets
    /// RDP_NEG_FAILURE (SSL_NOT_ALLOWED_BY_SERVER) instead of a selection nothing will honour.
    void SetPlainTransportOnly(bool plain_only) { plain_transport_only_ = plain_only; }

    /// Forget the connection-level handshake (X.224 / MCS / channel joins) so the next transport
    /// connection starts from Disconnected. The bound login session, its auth state and the
    /// counters are kept. No-op once Closed (Init is required again).
    void ResetTransport();

    /// Advance the RDP protocol FSM on one client PDU and emit any server response PDU.
    /// In `Active` state, parses Fast-Path Input PDUs and forwards events to `RdpInputSink`
    /// (with `*out_len = 0`), failing closed if the bound session became locked or lost
    /// `kCapRemoteDesktop`.
    RdpServerStatus ProcessClientPdu(const u8* in_pdu, usize in_len, u8* out_resp, usize out_cap, usize* out_len);

    /// Transition `ChannelsJoined` -> `Active` after enforcing the live auth, lock-screen,
    /// and `kCapRemoteDesktop` gate.
    RdpServerStatus Activate();

    /// Close the server session permanently (until `Init` is called again).
    void Close();

    /// Live-check whether the bound session is currently authorized to stream frames
    /// and accept input. Latches `suspended_` if a mid-session lock or logout occurs.
    RdpServerStatus CheckSessionAccess();

    /// Scan `curr_fb` against `prev_fb` across tiles of `tile_dim x tile_dim`
    /// (`1 <= tile_dim <= kRdpMaxTileDim`), encode dirty tiles with `EncodeRdpTile`,
    /// emit each wire tile to `sink`, and synchronize `prev_fb` for accepted tiles.
    /// Optional caller-owned `tile_scratch` / `wire_scratch` allow emitting full
    /// `tile_dim x tile_dim` tiles (e.g. 32x32) without stack growth; when omitted,
    /// an internal stack-safe sub-tile buffer (< 1.2 KiB) is used automatically.
    RdpServerStatus ScanAndEncodeDirtyTiles(u8* prev_fb, const u8* curr_fb, u16 fb_w, u16 fb_h, u32 fb_stride_bytes,
                                            u16 tile_dim, bool use_rle, RdpTileSink sink, void* sink_ctx,
                                            DirtyScanStats* out_stats = nullptr, u8* tile_scratch = nullptr,
                                            usize tile_scratch_cap = 0u, u8* wire_scratch = nullptr,
                                            usize wire_scratch_cap = 0u);

    RdpServerState State() const { return state_; }
    bool IsSuspended() const { return suspended_; }
    u16 DesktopWidth() const { return desktop_width_; }
    u16 DesktopHeight() const { return desktop_height_; }
    RdpPixelFormat PixelFormat() const { return pixel_format_; }
    u16 AssignedUserId() const { return assigned_user_id_; }
    u32 SelectedProtocol() const { return selected_protocol_; }
    u8 NegotiatedChannelCount() const { return channel_count_; }
    u16 NegotiatedChannelId(u8 index) const { return (index < channel_count_) ? channels_[index] : 0u; }
    u64 PdusProcessed() const { return pdus_processed_; }
    u64 TilesSent() const { return tiles_sent_; }
    u64 InputEventsForwarded() const { return input_events_forwarded_; }
    u64 FrameExportsBlocked() const { return frame_exports_blocked_; }

  private:
    RdpServerStatus EvaluateBoundSession(bool allow_clear_suspend);
    RdpServerStatus HandleX224ConnReq(const u8* in_pdu, usize in_len, u8* out_resp, usize out_cap, usize* out_len);
    RdpServerStatus HandleMcsConnectInitial(const u8* in_pdu, usize in_len, u8* out_resp, usize out_cap,
                                            usize* out_len);
    RdpServerStatus HandleMcsChannelPdu(const u8* in_pdu, usize in_len, u8* out_resp, usize out_cap, usize* out_len);
    RdpServerStatus HandleFastPathInput(const u8* in_pdu, usize in_len);

    RdpServerState state_ = RdpServerState::Disconnected;
    RdpPixelFormat pixel_format_ = RdpPixelFormat::Bgra32;
    u8 channel_count_ = 0u;
    bool user_attached_ = false;
    bool user_channel_joined_ = false;
    bool auth_verified_ = false;
    bool suspended_ = false;
    bool plain_transport_only_ = false;

    u16 desktop_width_ = 0u;
    u16 desktop_height_ = 0u;
    u16 server_ref_ = kRdpDefaultServerRef;
    u16 client_ref_ = 0u;
    u16 assigned_user_id_ = kRdpDefaultUserId;
    u16 channels_[kRdpMaxChannels] = {};

    u32 joined_mask_ = 0u;
    u32 selected_protocol_ = kRdpProtoRdp;
    u32 bound_sid_ = security::session::kInvalidSessionId;
    u64 bound_auth_gen_ = 0u;

    const security::session::SessionManager* session_mgr_ = nullptr;
    RdpInputSink input_sink_ = nullptr;
    void* input_sink_ctx_ = nullptr;

    u64 pdus_processed_ = 0u;
    u64 tiles_sent_ = 0u;
    u64 input_events_forwarded_ = 0u;
    u64 frame_exports_blocked_ = 0u;
};

} // namespace duetos::net::rdp
