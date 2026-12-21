#pragma once

#include "util/types.h"

/*
 * DuetOS -- Bluetooth SCO / eSCO synchronous links, HCI level (Core 5.4
 * Vol 4 Part E sections 5.4.3, 7.1.26-28, 7.7.4, 7.7.35-36).
 *
 * What exists here:
 *   - Setup / Accept / Reject Synchronous Connection command builders.
 *   - Connection Request (link type SCO / eSCO), Synchronous Connection
 *     Complete / Changed and Disconnection Complete handling.
 *   - SCO data packet codec (12-bit handle, packet status flag, 8-bit
 *     length) and an audio sink callback for inbound voice data.
 *   - ScoUsbAltSetting: the btusb interface-1 alternate setting a voice
 *     stream needs (Bluetooth Core Vol 4 Part B section 2.1.1 table).
 *   - ScoIsochReassembler / ScoIsochSegment: USB isochronous framing for
 *     btusb interface-1 IN/OUT transfers (Vol 4 Part B section 2.1).
 *
 * GAP: btusb carries SCO on interface 1 isochronous endpoints
 * (`BtusbScoRequestAlt`, `BtusbSendSco`, `BtusbSetScoIngressHook`), and
 * ScoManager provides `SendAudio` / `HandleData`, but the Bluetooth host
 * glue (`bt_host.cpp`) and an HFP audio-pipeline bridge (CVSD/mSBC codec
 * <-> audio_backend) are not wired yet.
 *
 * Threading: ScoManager has no lock; Bluetooth host task only.
 */

namespace duetos::net::bluetooth
{

inline constexpr u8 kEvtConnectionRequest = 0x04u;
inline constexpr u8 kEvtSyncConnectionComplete = 0x2Cu;
inline constexpr u8 kEvtSyncConnectionChanged = 0x2Du;
inline constexpr u8 kEvtScoDisconnectionComplete = 0x05u;

inline constexpr u8 kLinkTypeSco = 0x00u;
inline constexpr u8 kLinkTypeAcl = 0x01u;
inline constexpr u8 kLinkTypeEsco = 0x02u;

/// Voice setting: CVSD air coding, 16-bit 2's-complement linear input
/// (0x0060, Vol 4 Part E 6.12).
inline constexpr u16 kScoVoiceCvsd16 = 0x0060u;
/// Transparent air mode (mSBC wideband speech is carried this way).
inline constexpr u16 kScoVoiceTransparent = 0x0063u;

inline constexpr u8 kScoAirModeCvsd = 0x02u;
inline constexpr u8 kScoAirModeTransparent = 0x03u;

inline constexpr u8 kHciReasonRejectLimitedResources = 0x0Du;
inline constexpr u8 kHciReasonRejectSecurity = 0x0Eu;
inline constexpr u8 kHciReasonRejectUnacceptableAddr = 0x0Fu;

inline constexpr u32 kScoMaxLinks = 2u;
inline constexpr u32 kScoHeaderBytes = 3u;
inline constexpr u32 kScoMaxPayload = 255u;

struct ScoParams
{
    u32 tx_bandwidth; // bytes/s (8000 for 64 kb/s CVSD)
    u32 rx_bandwidth;
    u16 max_latency; // ms, 0xFFFF = don't care
    u16 voice_setting;
    u8 retransmission_effort; // 0 none, 1 power, 2 quality, 0xFF don't care
    u16 packet_types;         // Vol 4 Part E 7.1.26 bit field
};

/// 64 kb/s CVSD, EV3 (HV3 fallback for SCO-only peers), retransmission
/// for power, max latency 7 ms (HFP "S1"-style); EDR eSCO packet types
/// disabled via their "may not be used" bits.
ScoParams ScoDefaultParams();

u32 HciBuildSetupSyncConnection(u8* out, u32 cap, u16 acl_handle, const ScoParams& p);
u32 HciBuildAcceptSyncConnection(u8* out, u32 cap, const u8 addr[6], const ScoParams& p);
u32 HciBuildRejectSyncConnection(u8* out, u32 cap, const u8 addr[6], u8 reason);

struct ScoDataPacket
{
    u16 handle;
    u8 status; // packet status flag (0 = correctly received)
    u8 len;
    const u8* data;
};

/// HCI SCO data packet: {handle | status << 12 (LE16), length, data}.
bool ScoDecodeData(const u8* pkt, u32 len, ScoDataPacket* out);
u32 ScoEncodeData(u8* out, u32 cap, u16 handle, const u8* data, u32 len);

/// btusb interface-1 alternate setting for `links` simultaneous voice
/// links (1..3) with 8- or 16-bit samples, or transparent (mSBC) air
/// mode. Returns 0 (no isoch bandwidth) for 0 links or out-of-range.
u8 ScoUsbAltSetting(u32 links, bool sixteen_bit, bool transparent);

/// Reassemble HCI SCO data packets from USB isochronous IN payloads (Core
/// 5.4 Vol 4 Part B §2.1: one SCO packet may span multiple isoch packets,
/// and one isoch packet may carry multiple SCO packets). Resynchronises
/// one byte at a time if the 2-bit RFU field in the SCO header is non-zero.
class ScoIsochReassembler
{
  public:
    using PacketFn = void (*)(void* ctx, const u8* pkt, u32 len);

    void Reset();
    void Feed(const u8* bytes, u32 len, PacketFn on_pkt, void* ctx);
    u32 Dropped() const { return dropped_; }

  private:
    u8 buf_[kScoHeaderBytes + kScoMaxPayload] = {};
    u32 have_ = 0u;
    u32 want_ = 0u;
    u32 dropped_ = 0u;
};

/// Copy the next USB isochronous OUT slice of an encoded HCI SCO packet
/// starting at `offset`, bounded by `isoch_mps` and `cap`. Returns bytes
/// written (0 when `offset >= len` or arguments are invalid).
u32 ScoIsochSegment(const u8* sco_pkt, u32 len, u32 isoch_mps, u32 offset, u8* out, u32 cap);

struct ScoLink
{
    bool live;
    u16 handle;
    u8 addr[6];
    u8 link_type;
    u8 tx_interval;
    u8 retransmission_window;
    u16 rx_packet_len;
    u16 tx_packet_len;
    u8 air_mode;
};

struct ScoHost
{
    void* ctx;
    bool (*send_cmd)(void* ctx, const u8* cmd, u32 len);
    /// Decide whether an incoming SCO/eSCO request from `addr` is
    /// accepted (e.g. a paired headset). Null -> reject all.
    bool (*accept)(void* ctx, const u8 addr[6], u8 link_type);
    void (*on_link)(void* ctx, const ScoLink& l, bool up); // may be null
    /// Inbound voice samples. May be null.
    void (*audio)(void* ctx, u16 handle, const u8* data, u32 len, u8 status);
    /// Outbound HCI SCO packet sink (e.g. btusb isoch OUT). May be null.
    bool (*send_sco)(void* ctx, const u8* pkt, u32 len) = nullptr;
};

class ScoManager
{
  public:
    void Init(const ScoHost& host, const ScoParams& params);
    bool Connect(u16 acl_handle);
    /// Feed one HCI event. Returns true if consumed.
    bool HandleEvent(const u8* evt, u32 len);
    /// Feed one HCI SCO data packet.
    bool HandleData(const u8* pkt, u32 len);
    /// Encode and send voice samples on a live SCO/eSCO handle via `host_.send_sco`.
    bool SendAudio(u16 handle, const u8* data, u32 len);
    const ScoLink* Find(u16 handle) const;
    u32 LinkCount() const;
    u32 RejectedRequests() const { return rejected_; }

  private:
    bool Send(const u8* cmd, u32 len);
    ScoHost host_{};
    ScoParams params_{};
    ScoLink links_[kScoMaxLinks] = {};
    u32 rejected_ = 0u;
};

} // namespace duetos::net::bluetooth
