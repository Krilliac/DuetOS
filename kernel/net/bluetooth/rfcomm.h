#pragma once

#include "util/types.h"

/*
 * DuetOS — Bluetooth RFCOMM / ETSI TS 07.10 Multiplexer & Serial Sessions
 *          (Bluetooth RFCOMM v1.2 / ETSI TS 07.10).
 *
 * Implements:
 *   - Frame codec: Address (EA/CR/DLCI), Control (SABM/UA/DM/DISC/UIH + P/F),
 *     1/2-byte EA Length, optional credit byte on UIH with P/F=1 (DLCI != 0),
 *     and CRC-8 FCS (x^8 + x^2 + x + 1, reversed poly 0xE0) over exact spec
 *     byte subsets (UIH: Address+Control; non-UIH: Address+Control+Length).
 *   - MUX Control channel (DLCI 0) Parameter Negotiation (PN) & Modem Status
 *     Command (MSC) codecs.
 *   - Zero-heap bounded serial session manager (`RfcommMux`, kMaxRfcommSessions = 8).
 *
 * Context: freestanding kernel-safe (zero heap, no exceptions, no floats).
 */

namespace duetos::net::bluetooth
{

// ---------------------------------------------------------------------------
// RFCOMM / ETSI TS 07.10 Constants
// ---------------------------------------------------------------------------

inline constexpr u32 kMaxRfcommSessions = 8u;
inline constexpr u32 kRfcommRxBufBytes = 512u;
inline constexpr u16 kRfcommDefaultMtu = 127u;
inline constexpr u16 kRfcommMaxMtu = 660u;
inline constexpr u16 kRfcommMaxLengthField = 32767u;
inline constexpr u8 kRfcommDlciMuxControl = 0u;
inline constexpr u8 kRfcommMaxDlci = 61u;

// Address byte bits: [DLCI: 6 bits (7:2)][C/R: bit 1][EA: bit 0 = 1]
inline constexpr u8 kRfcommEaBit = 0x01u;
inline constexpr u8 kRfcommCrBit = 0x02u;

// Control byte base values (without P/F bit 0x10)
inline constexpr u8 kRfcommCtrlSabm = 0x2Fu;
inline constexpr u8 kRfcommCtrlUa = 0x63u;
inline constexpr u8 kRfcommCtrlDm = 0x0Fu;
inline constexpr u8 kRfcommCtrlDisc = 0x43u;
inline constexpr u8 kRfcommCtrlUih = 0xEFu;
inline constexpr u8 kRfcommPfBit = 0x10u;

// MUX Control channel (DLCI 0) command types (bits 7:2 before shift)
inline constexpr u8 kRfcommMuxTypeNsc = 0x04u;
inline constexpr u8 kRfcommMuxTypeTest = 0x08u;
inline constexpr u8 kRfcommMuxTypePn = 0x20u;
inline constexpr u8 kRfcommMuxTypeRpn = 0x24u;
inline constexpr u8 kRfcommMuxTypeMsc = 0x38u;

// PN convergence layer values for credit-based flow control (RFCOMM §5.5.3)
inline constexpr u8 kRfcommPnClCreditReq = 0x0Fu;
inline constexpr u8 kRfcommPnClCreditRsp = 0x0Eu;

// MSC V.24 signal bits (ETSI TS 07.10 §5.4.6.3.7)
inline constexpr u8 kRfcommV24Ea = 0x01u;
inline constexpr u8 kRfcommV24Fc = 0x02u;  // Flow Control
inline constexpr u8 kRfcommV24Rtc = 0x04u; // Ready To Communicate (DTR/DSR)
inline constexpr u8 kRfcommV24Rtr = 0x08u; // Ready To Receive (RTS/CTS)
inline constexpr u8 kRfcommV24Ic = 0x40u;  // Incoming Call (RI)
inline constexpr u8 kRfcommV24Dv = 0x80u;  // Data Valid (DCD)

// ---------------------------------------------------------------------------
// FCS (ETSI TS 07.10 Annex B, poly x^8+x^2+x+1, reversed 0xE0)
// ---------------------------------------------------------------------------

/// Compute the 1-byte RFCOMM FCS for `data[0..len)` (init 0xFF, inverted output).
u8 RfcommComputeFcs(const u8* data, u32 len);

/// Verify `data[0..len)` against trailing `fcs` byte (table remainder == 0xCF).
bool RfcommVerifyFcs(const u8* data, u32 len, u8 fcs);

// ---------------------------------------------------------------------------
// Frame Structures & Codecs
// ---------------------------------------------------------------------------

enum class RfcommFrameType : u8
{
    Unknown = 0,
    Sabm,
    Ua,
    Dm,
    Disc,
    Uih,
};

struct RfcommFrame
{
    u8 dlci;              // 0..61
    bool cr;              // Command/Response bit
    RfcommFrameType type; // SABM / UA / DM / DISC / UIH
    bool pf;              // Poll/Final bit
    bool has_credits;     // true on UIH with P/F=1 and DLCI != 0
    u8 credits;           // credit grant byte when has_credits == true
    const u8* info;       // payload bytes (length == info_len)
    u16 info_len;
};

constexpr u8 RfcommMakeAddress(u8 dlci, bool cr)
{
    return static_cast<u8>(((dlci & 0x3Fu) << 2) | (cr ? kRfcommCrBit : 0u) | kRfcommEaBit);
}

constexpr u8 RfcommMakeDlci(u8 server_channel, u8 direction)
{
    return static_cast<u8>(((server_channel & 0x1Fu) << 1) | (direction & 0x01u));
}

bool RfcommEncodeFrame(const RfcommFrame& frame, u8* out, u32 out_cap, u32* out_len);
bool RfcommDecodeFrame(const u8* buf, u32 buf_len, RfcommFrame* out);

// ---------------------------------------------------------------------------
// MUX Control Channel (DLCI 0) Codecs: PN & MSC
// ---------------------------------------------------------------------------

struct RfcommMuxHeader
{
    u8 cmd_type; // e.g. kRfcommMuxTypePn / kRfcommMuxTypeMsc
    bool cr;     // 1 = command, 0 = response
    u16 length;
    const u8* value;
};

struct RfcommPnMsg
{
    u8 dlci;            // 6-bit DLCI (1..61)
    u8 frame_type;      // bits 3:0 (0 = UIH)
    u8 convergence;     // bits 7:4 (0xF req / 0xE rsp for credit-based flow)
    u8 priority;        // 6-bit priority (0..63)
    u8 ack_timer;       // T1 in 10ms units (0 in RFCOMM)
    u16 max_frame_size; // LE u16
    u8 max_retrans;     // N2 (0 in RFCOMM)
    u8 initial_credits; // K (0..7)
};

struct RfcommMscMsg
{
    u8 dlci;          // 6-bit DLCI
    u8 v24_signals;   // V.24 signal octet (EA=1)
    bool has_break;   // optional 3rd byte present
    u8 break_signals; // optional break octet
};

bool RfcommDecodeMuxHeader(const u8* buf, u32 buf_len, RfcommMuxHeader* out);

bool RfcommEncodePn(bool is_cmd, const RfcommPnMsg& msg, u8* out, u32 out_cap, u32* out_len);
bool RfcommDecodePn(const u8* value, u16 value_len, RfcommPnMsg* out);

bool RfcommEncodeMsc(bool is_cmd, const RfcommMscMsg& msg, u8* out, u32 out_cap, u32* out_len);
bool RfcommDecodeMsc(const u8* value, u16 value_len, RfcommMscMsg* out);

// ---------------------------------------------------------------------------
// Bounded Serial Session Manager (`RfcommMux`)
// ---------------------------------------------------------------------------

enum class RfcommDlcState : u8
{
    Closed = 0,
    SabmSent,
    Open,
    DiscSent,
};

struct RfcommSession
{
    bool live;
    u8 dlci;
    RfcommDlcState state;
    u16 max_frame_size;
    bool credit_flow_enabled;
    u16 local_credits;
    u16 remote_credits;
    u8 peer_v24;
    u8 local_v24;
    u64 rx_bytes_total;
    u64 tx_bytes_total;
    u64 rx_overruns;

    // Bounded circular RX byte buffer (zero heap).
    u8 rx_ring[kRfcommRxBufBytes];
    u32 rx_head;
    u32 rx_count;
};

using RfcommTxCallback = bool (*)(void* ctx, const u8* frame, u32 frame_len);
using RfcommDataCallback = void (*)(void* ctx, u8 dlci, const u8* data, u32 len);

class RfcommMux
{
  public:
    void Reset(bool initiator);

    void SetTxCallback(RfcommTxCallback cb, void* ctx);
    void SetDataCallback(RfcommDataCallback cb, void* ctx);

    bool IsMuxOpen() const { return mux_open_; }
    bool IsInitiator() const { return initiator_; }
    u64 FcsErrorCount() const { return fcs_errors_; }
    u64 MalformedCount() const { return malformed_frames_; }

    /// Send SABM on DLCI 0 to start the RFCOMM multiplexer session.
    bool StartMux();

    /// Send Parameter Negotiation (PN) command on DLCI 0 for `dlci`.
    bool SendPn(const RfcommPnMsg& pn);

    /// Open a serial DLC by sending SABM on `dlci` (1..61).
    bool OpenDlc(u8 dlci);

    /// Send Modem Status Command (MSC) for `dlci`.
    bool SendMsc(u8 dlci, u8 v24_signals);

    /// Send serial payload over an Open `dlci` (UIH frame; respects MTU & credits).
    bool SendData(u8 dlci, const u8* data, u16 len, u8 grant_credits = 0u);

    /// Grant additional RX credits on an Open credit-flow DLC (0-byte UIH with P/F=1).
    bool SendCredits(u8 dlci, u8 credits);

    /// Close a serial DLC by sending DISC.
    bool CloseDlc(u8 dlci);

    /// Feed one L2CAP SDU (one RFCOMM frame) into the multiplexer.
    bool HandleRxFrame(const u8* buf, u32 len);

    /// Read buffered RX bytes from a session into `out`. Returns bytes read.
    u32 ReadSessionData(u8 dlci, u8* out, u32 max_len);

    u32 SessionCount() const;
    const RfcommSession* FindSession(u8 dlci) const;

  private:
    RfcommSession* FindSessionMut(u8 dlci);
    RfcommSession* FindOrAllocSession(u8 dlci);
    bool TransmitFrame(const RfcommFrame& f);
    bool HandleMuxControl(const u8* info, u16 info_len);

    bool initiator_ = true;
    bool mux_open_ = false;
    RfcommTxCallback tx_cb_ = nullptr;
    void* tx_ctx_ = nullptr;
    RfcommDataCallback data_cb_ = nullptr;
    void* data_ctx_ = nullptr;
    u64 fcs_errors_ = 0;
    u64 malformed_frames_ = 0;
    RfcommSession sessions_[kMaxRfcommSessions] = {};
};

} // namespace duetos::net::bluetooth
