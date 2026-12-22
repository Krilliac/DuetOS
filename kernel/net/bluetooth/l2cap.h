#pragma once

#include "util/types.h"

/*
 * DuetOS — Bluetooth L2CAP Channel Multiplexer & Signaling Codec
 *          (Bluetooth Core Specification 5.4, Vol 3 Part A).
 *
 * Implements:
 *   - Basic Frame (B-frame) and LE Credit-Based Frame (K-frame) codecs
 *     with strict MTU/MPS and buffer-length bounds checking.
 *   - Fixed CIDs (0x0001 ACL-U Signaling, 0x0004 ATT, 0x0005 LE Signaling,
 *     0x0006 SMP) and dynamic channel table (CID >= 0x0040).
 *   - ACL-U Signaling packets: COMMAND_REJECT_RSP, CONNECTION_REQ/RSP,
 *     CONFIGURATION_REQ/RSP (MTU option), DISCONNECTION_REQ/RSP,
 *     INFORMATION_REQ/RSP.
 *   - LE Signaling packets: LE_CREDIT_BASED_CONNECTION_REQ/RSP,
 *     FLOW_CONTROL_CREDIT_IND.
 *   - Zero-heap channel state machine & per-CID/per-PSM RX dispatch
 *     table (`L2capMux`).
 *
 * Context: freestanding kernel-safe (zero heap, no exceptions, no floats).
 */

namespace duetos::net::bluetooth
{

// ---------------------------------------------------------------------------
// L2CAP Fixed CIDs & Dynamic Range (Vol 3 Part A §2.1)
// ---------------------------------------------------------------------------

inline constexpr u16 kL2capCidNull = 0x0000u;
inline constexpr u16 kL2capCidSignaling = 0x0001u;
inline constexpr u16 kL2capCidConnectionless = 0x0002u;
inline constexpr u16 kL2capCidAtt = 0x0004u;
inline constexpr u16 kL2capCidLeSignaling = 0x0005u;
inline constexpr u16 kL2capCidSmp = 0x0006u;
inline constexpr u16 kL2capCidDynamicMin = 0x0040u;
inline constexpr u16 kL2capCidDynamicMax = 0xFFFFu;

// Well-known PSMs (BR/EDR & LE SPSM)
inline constexpr u16 kL2capPsmSdp = 0x0001u;
inline constexpr u16 kL2capPsmRfcomm = 0x0003u;
inline constexpr u16 kL2capPsmHidControl = 0x0011u;
inline constexpr u16 kL2capPsmHidInterrupt = 0x0013u;
inline constexpr u16 kL2capPsmAvctp = 0x0017u;
inline constexpr u16 kL2capPsmAvdtp = 0x0019u;
inline constexpr u16 kL2capPsmAtt = 0x001Fu;

// Framing & MTU limits
inline constexpr u32 kL2capHeaderBytes = 4u;
inline constexpr u32 kL2capSigHeaderBytes = 4u;
inline constexpr u16 kL2capLeMinMtu = 23u;
inline constexpr u16 kL2capLeMinMps = 23u;
inline constexpr u16 kL2capBrEdrMinMtu = 48u;
inline constexpr u16 kL2capDefaultMtu = 672u;
inline constexpr u16 kL2capMaxMtu = 1024u;

inline constexpr u32 kL2capMaxDynamicChannels = 16u;
inline constexpr u32 kL2capMaxFixedHandlers = 8u;
inline constexpr u32 kL2capMaxPsmHandlers = 8u;
inline constexpr u32 kL2capMaxLeReasmSlots = 4u;

// Configuration Option Types for ERTM & FCS (Vol 3 Part A §5.4, §5.5)
inline constexpr u8 kL2capOptRfc = 0x04u;
inline constexpr u8 kL2capOptFcs = 0x05u;

inline constexpr u8 kL2capModeBasic = 0x00u;
inline constexpr u8 kL2capModeErtm = 0x03u;
inline constexpr u8 kL2capModeStreaming = 0x04u;

inline constexpr u8 kL2capFcsNone = 0x00u;
inline constexpr u8 kL2capFcs16Bit = 0x01u;

// ERTM sliding-window & framing bounds (Vol 3 Part A §3.3, §8.6)
inline constexpr u8 kL2capErtmSeqMod = 64u;
inline constexpr u8 kL2capErtmSeqMask = 0x3Fu;
inline constexpr u8 kL2capErtmMaxTxWindow = 8u;
inline constexpr u16 kL2capErtmMaxPduPayload = 256u;
inline constexpr u16 kL2capErtmMaxSduBytes = 1024u;
inline constexpr u16 kL2capCrc16ReflectedPoly = 0xA001u; // CRC-16/IBM (0x8005 reflected)

// ---------------------------------------------------------------------------
// Signaling Command Codes (Vol 3 Part A §4)
// ---------------------------------------------------------------------------

inline constexpr u8 kL2capSigCommandRejectRsp = 0x01u;
inline constexpr u8 kL2capSigConnectionReq = 0x02u;
inline constexpr u8 kL2capSigConnectionRsp = 0x03u;
inline constexpr u8 kL2capSigConfigurationReq = 0x04u;
inline constexpr u8 kL2capSigConfigurationRsp = 0x05u;
inline constexpr u8 kL2capSigDisconnectionReq = 0x06u;
inline constexpr u8 kL2capSigDisconnectionRsp = 0x07u;
inline constexpr u8 kL2capSigEchoReq = 0x08u;
inline constexpr u8 kL2capSigEchoRsp = 0x09u;
inline constexpr u8 kL2capSigInformationReq = 0x0Au;
inline constexpr u8 kL2capSigInformationRsp = 0x0Bu;
inline constexpr u8 kL2capSigConnParamUpdateReq = 0x12u;
inline constexpr u8 kL2capSigConnParamUpdateRsp = 0x13u;
inline constexpr u8 kL2capSigLeCreditBasedConnReq = 0x14u;
inline constexpr u8 kL2capSigLeCreditBasedConnRsp = 0x15u;
inline constexpr u8 kL2capSigFlowControlCreditInd = 0x16u;

/// Largest signalling packet accepted on CID 0x0001 (MTUsig, §4). 48 octets
/// is the minimum every BR/EDR device must support, and all we need.
inline constexpr u16 kL2capSignalingMtu = 48u;

// Command Reject Reasons (§4.1)
inline constexpr u16 kL2capRejectNotUnderstood = 0x0000u;
inline constexpr u16 kL2capRejectMtuExceeded = 0x0001u;
inline constexpr u16 kL2capRejectInvalidCid = 0x0002u;

// Connection Response Results (§4.3)
inline constexpr u16 kL2capConnResultSuccess = 0x0000u;
inline constexpr u16 kL2capConnResultPending = 0x0001u;
inline constexpr u16 kL2capConnResultPsmNotSupported = 0x0002u;
inline constexpr u16 kL2capConnResultSecurityBlock = 0x0003u;
inline constexpr u16 kL2capConnResultNoResources = 0x0004u;
inline constexpr u16 kL2capConnResultInvalidSourceCid = 0x0006u;
inline constexpr u16 kL2capConnResultSourceCidAllocated = 0x0007u;

// Configuration Option Types & Results (§4.4, §4.5, §5)
inline constexpr u8 kL2capOptMtu = 0x01u;
inline constexpr u8 kL2capOptFlushTimeout = 0x02u;
inline constexpr u8 kL2capOptHintMask = 0x80u;

inline constexpr u16 kL2capConfigResultSuccess = 0x0000u;
inline constexpr u16 kL2capConfigResultUnacceptableParams = 0x0001u;
inline constexpr u16 kL2capConfigResultRejected = 0x0002u;
inline constexpr u16 kL2capConfigResultUnknownOptions = 0x0003u;

// Information Request / Response (§4.10, §4.11)
inline constexpr u16 kL2capInfoTypeConnectionlessMtu = 0x0001u;
inline constexpr u16 kL2capInfoTypeExtendedFeatures = 0x0002u;
inline constexpr u16 kL2capInfoTypeFixedChannels = 0x0003u;

inline constexpr u16 kL2capInfoResultSuccess = 0x0000u;
inline constexpr u16 kL2capInfoResultNotSupported = 0x0001u;

// Extended features & fixed channels masks advertised in INFORMATION_RSP
inline constexpr u32 kL2capExtFeatFixedChannels = 0x00000080u;
inline constexpr u64 kL2capFixedChannelsMask =
    (1ULL << kL2capCidSignaling) | (1ULL << kL2capCidAtt) | (1ULL << kL2capCidLeSignaling) | (1ULL << kL2capCidSmp);

// LE Credit-Based Connection Response Results (§4.23)
inline constexpr u16 kL2capLeConnResultSuccess = 0x0000u;
inline constexpr u16 kL2capLeConnResultSpsmNotSupported = 0x0002u;
inline constexpr u16 kL2capLeConnResultNoResources = 0x0004u;
inline constexpr u16 kL2capLeConnResultInsufficientAuth = 0x0005u;
inline constexpr u16 kL2capLeConnResultInvalidSourceCid = 0x0009u;
inline constexpr u16 kL2capLeConnResultSourceCidAllocated = 0x000Au;
inline constexpr u16 kL2capLeConnResultUnacceptableParams = 0x000Bu;

// ---------------------------------------------------------------------------
// Frame Structures & Codecs
// ---------------------------------------------------------------------------

struct L2capBasicFrame
{
    u16 cid;
    u16 length;
    const u8* payload;
};

struct L2capLeKFrame
{
    u16 cid;
    u16 pdu_length;
    u16 sdu_length; // valid when is_first == true
    bool is_first;
    const u8* payload;
    u16 payload_length;
};

bool L2capEncodeBasicFrame(u16 cid, const u8* payload, u16 payload_len, u16 max_mtu, u8* out, u32 out_cap,
                           u32* out_len);
bool L2capDecodeBasicFrame(const u8* buf, u32 buf_len, u16 max_mtu, L2capBasicFrame* out);

bool L2capEncodeLeKFrameFirst(u16 cid, u16 sdu_len, const u8* payload, u16 payload_len, u16 max_mps, u16 max_mtu,
                              u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeLeKFrameFirst(const u8* buf, u32 buf_len, u16 max_mps, u16 max_mtu, L2capLeKFrame* out);

bool L2capEncodeLeKFrameCont(u16 cid, const u8* payload, u16 payload_len, u16 max_mps, u8* out, u32 out_cap,
                             u32* out_len);
bool L2capDecodeLeKFrameCont(const u8* buf, u32 buf_len, u16 max_mps, L2capLeKFrame* out);

/// Compute the number of LE K-frames required to send `sdu_len` bytes under `mps` (returns 0 if mps < 23).
u32 L2capLeCreditFramesNeeded(u16 sdu_len, u16 mps);

// ---------------------------------------------------------------------------
// Standalone LE Credit-Based SDU Reassembler (Vol 3 Part A §3.4.3, §10.1)
// ---------------------------------------------------------------------------

enum class L2capLeReasmStatus : u8
{
    NeedMore = 0,
    Complete,
    ErrorProtocol, // MPS/MTU/length violation -> peer channel MUST disconnect
    ErrorNoCredit, // Received K-frame with 0 local credits -> MUST disconnect
};

class L2capLeCreditReassembler
{
  public:
    void Reset(u16 local_cid, u16 local_mtu, u16 local_mps, u16 initial_credits);

    /// Add peer flow-control credits. Returns false if total would exceed 65535 (credit overflow).
    bool AddLocalCredits(u16 credits);

    /// Ingest one L2CAP LE K-frame PDU. On `Complete`, `SduData()`/`SduLength()` hold the reassembled SDU.
    L2capLeReasmStatus IngestPdu(const u8* pdu, u32 pdu_len);

    bool InProgress() const { return active_; }
    u16 LocalCredits() const { return local_credits_; }
    const u8* SduData() const { return buf_; }
    u16 SduLength() const { return completed_len_; }

  private:
    u16 local_cid_ = 0u;
    u16 local_mtu_ = kL2capLeMinMtu;
    u16 local_mps_ = kL2capLeMinMps;
    u16 local_credits_ = 0u;
    bool active_ = false;
    u16 expected_len_ = 0u;
    u16 received_len_ = 0u;
    u16 completed_len_ = 0u;
    u8 buf_[kL2capMaxMtu] = {};
};

// ---------------------------------------------------------------------------
// Enhanced Retransmission Mode (ERTM) Codecs & Sliding-Window State Machine
// (Vol 3 Part A §3.3, §5.4, §8.6)
// ---------------------------------------------------------------------------

enum class L2capErtmSar : u8
{
    Unsegmented = 0x00u,
    Start = 0x01u,
    End = 0x02u,
    Continuation = 0x03u,
};

enum class L2capErtmSuperFunc : u8
{
    Rr = 0x00u,
    Rej = 0x01u,
    Rnr = 0x02u,
    Srej = 0x03u,
};

struct L2capRfcOption
{
    u8 mode;
    u8 tx_window_size;
    u8 max_transmit;
    u16 retransmit_timeout_ms;
    u16 monitor_timeout_ms;
    u16 max_pdu_size;
};

struct L2capErtmIFrame
{
    u16 cid;
    u8 tx_seq;  // 0..63
    u8 req_seq; // 0..63
    bool final_bit;
    L2capErtmSar sar;
    u16 sdu_length; // valid when sar == Start
    const u8* payload;
    u16 payload_length;
    bool has_fcs;
    u16 fcs;
};

struct L2capErtmSFrame
{
    u16 cid;
    L2capErtmSuperFunc func;
    bool poll_bit;
    bool final_bit;
    u8 req_seq; // 0..63
    bool has_fcs;
    u16 fcs;
};

/// 16-bit L2CAP FCS: CRC-16/IBM (poly 0x8005 reflected 0xA001, init 0x0000).
u16 L2capCrc16Fcs(const u8* data, u32 len);

bool L2capEncodeRfcOption(const L2capRfcOption& opt, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeRfcOption(const u8* buf, u32 buf_len, L2capRfcOption* out);

bool L2capEncodeErtmIFrame(const L2capErtmIFrame& frame, u16 max_mps, u16 max_mtu, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeErtmIFrame(const u8* buf, u32 buf_len, u16 max_mps, u16 max_mtu, bool expect_fcs, L2capErtmIFrame* out);

bool L2capEncodeErtmSFrame(const L2capErtmSFrame& frame, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeErtmSFrame(const u8* buf, u32 buf_len, bool expect_fcs, L2capErtmSFrame* out);

struct L2capErtmConfig
{
    u16 local_cid;
    u16 remote_cid;
    u8 tx_window;
    u8 max_transmit;
    u16 mps;
    u16 mtu;
    bool use_fcs;
    bool use_srej;
    bool auto_ack;
};

using L2capErtmTxCallback = bool (*)(void* ctx, const u8* pdu, u32 pdu_len);
using L2capErtmSduCallback = void (*)(void* ctx, const u8* sdu, u32 sdu_len);

class L2capErtmChannel
{
  public:
    bool Init(const L2capErtmConfig& cfg);
    void Reset();

    void SetTxCallback(L2capErtmTxCallback cb, void* ctx);
    void SetSduCallback(L2capErtmSduCallback cb, void* ctx);

    /// Segment (if > MPS) and transmit an SDU into the sliding TX window.
    bool SendSdu(const u8* sdu, u16 sdu_len);

    /// Transmit an explicit S-frame (RR / RNR / REJ / SREJ) carrying current ReqSeq.
    bool SendSFrame(L2capErtmSuperFunc func, bool poll_bit, bool final_bit);

    /// Toggle local flow-control busy state (emits RNR when true, RR when false).
    bool SetLocalBusy(bool busy);

    /// Retransmit oldest unacknowledged I-frame on retransmission timer expiry.
    /// Marks channel failed and returns false when `max_transmit` is exceeded.
    bool OnRetransmitTimeout();

    /// Process one incoming ERTM L2CAP PDU (I-frame or S-frame) with FCS verification.
    bool HandleRxPdu(const u8* pdu, u32 pdu_len);

    u8 NextTxSeq() const { return next_tx_seq_; }
    u8 ExpectedAckSeq() const { return expected_ack_seq_; }
    u8 ExpectedTxSeq() const { return expected_tx_seq_; }
    u8 UnackedCount() const;
    bool IsRemoteBusy() const { return remote_busy_; }
    bool IsLocalBusy() const { return local_busy_; }
    bool IsFailed() const { return failed_; }

    u64 FcsErrors() const { return fcs_errors_; }
    u64 Retransmits() const { return retransmits_; }
    u64 DuplicateFrames() const { return duplicate_frames_; }
    u64 OutOfOrderFrames() const { return out_of_order_frames_; }
    u64 TxFrames() const { return tx_frames_; }
    u64 RxFrames() const { return rx_frames_; }

  private:
    struct TxSlot
    {
        bool live;
        u8 tx_seq;
        L2capErtmSar sar;
        u16 sdu_len;
        u16 payload_len;
        u8 tx_count;
        u8 payload[kL2capErtmMaxPduPayload];
    };

    TxSlot* FindTxSlot(u8 seq);
    TxSlot* AllocTxSlot();
    bool TransmitSlot(TxSlot& slot);
    bool ProcessAckSeq(u8 req_seq);
    bool RetransmitFrom(u8 start_seq, bool single_only);

    bool configured_ = false;
    bool failed_ = false;
    L2capErtmConfig cfg_ = {};

    L2capErtmTxCallback tx_cb_ = nullptr;
    void* tx_ctx_ = nullptr;
    L2capErtmSduCallback sdu_cb_ = nullptr;
    void* sdu_ctx_ = nullptr;

    u8 next_tx_seq_ = 0u;
    u8 expected_ack_seq_ = 0u;
    u8 expected_tx_seq_ = 0u;
    bool remote_busy_ = false;
    bool local_busy_ = false;
    bool rej_sent_ = false;

    TxSlot tx_slots_[kL2capErtmMaxTxWindow] = {};

    bool rx_reasm_active_ = false;
    u16 rx_reasm_expected_ = 0u;
    u16 rx_reasm_received_ = 0u;
    u8 rx_reasm_buf_[kL2capErtmMaxSduBytes] = {};

    u64 fcs_errors_ = 0u;
    u64 retransmits_ = 0u;
    u64 duplicate_frames_ = 0u;
    u64 out_of_order_frames_ = 0u;
    u64 tx_frames_ = 0u;
    u64 rx_frames_ = 0u;
};

// ---------------------------------------------------------------------------
// Signaling Packet Structures & Codecs
// ---------------------------------------------------------------------------

struct L2capSigHeader
{
    u8 code;
    u8 identifier;
    u16 length;
    const u8* data;
};

/// LE Connection Parameter Update Request (§4.20), values as sent.
struct L2capConnParamUpdateReq
{
    u16 interval_min; // 1.25 ms units
    u16 interval_max;
    u16 latency;
    u16 timeout; // 10 ms units
};

struct L2capCommandRejectRsp
{
    u16 reason;
    u8 data_len; // 0, 2 (MTU), or 4 (local_cid + remote_cid)
    u16 mtu;
    u16 local_cid;
    u16 remote_cid;
};

struct L2capConnectionReq
{
    u16 psm;
    u16 source_cid;
};

struct L2capConnectionRsp
{
    u16 dest_cid;
    u16 source_cid;
    u16 result;
    u16 status;
};

struct L2capConfigurationReq
{
    u16 dest_cid;
    u16 flags;
    bool has_mtu;
    u16 mtu;
    bool has_unknown_mandatory_opt;
    u8 unknown_opt_type;
};

struct L2capConfigurationRsp
{
    u16 source_cid;
    u16 flags;
    u16 result;
    bool has_mtu;
    u16 mtu;
};

struct L2capDisconnectionReq
{
    u16 dest_cid;
    u16 source_cid;
};

struct L2capDisconnectionRsp
{
    u16 dest_cid;
    u16 source_cid;
};

struct L2capInformationReq
{
    u16 info_type;
};

struct L2capInformationRsp
{
    u16 info_type;
    u16 result;
    u8 data_len; // up to 8 bytes (MTU=2, ExtFeat=4, FixedChans=8)
    u8 data[8];
};

struct L2capLeCreditConnReq
{
    u16 spsm;
    u16 source_cid;
    u16 mtu;
    u16 mps;
    u16 initial_credits;
};

struct L2capLeCreditConnRsp
{
    u16 dest_cid;
    u16 mtu;
    u16 mps;
    u16 initial_credits;
    u16 result;
};

struct L2capFlowControlCreditInd
{
    u16 cid;
    u16 credits;
};

bool L2capDecodeSigHeader(const u8* buf, u32 buf_len, L2capSigHeader* out, u32* consumed);
bool L2capEncodeSigPacket(u8 code, u8 identifier, const u8* data, u16 data_len, u8* out, u32 out_cap, u32* out_len);

bool L2capEncodeCommandRejectRsp(u8 id, const L2capCommandRejectRsp& msg, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeCommandRejectRsp(const u8* data, u16 len, L2capCommandRejectRsp* out);

bool L2capEncodeConnectionReq(u8 id, const L2capConnectionReq& msg, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeConnectionReq(const u8* data, u16 len, L2capConnectionReq* out);

bool L2capEncodeConnectionRsp(u8 id, const L2capConnectionRsp& msg, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeConnectionRsp(const u8* data, u16 len, L2capConnectionRsp* out);

bool L2capEncodeConfigurationReq(u8 id, const L2capConfigurationReq& msg, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeConfigurationReq(const u8* data, u16 len, L2capConfigurationReq* out);

bool L2capEncodeConfigurationRsp(u8 id, const L2capConfigurationRsp& msg, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeConfigurationRsp(const u8* data, u16 len, L2capConfigurationRsp* out);

bool L2capEncodeDisconnectionReq(u8 id, const L2capDisconnectionReq& msg, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeDisconnectionReq(const u8* data, u16 len, L2capDisconnectionReq* out);

bool L2capEncodeDisconnectionRsp(u8 id, const L2capDisconnectionRsp& msg, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeDisconnectionRsp(const u8* data, u16 len, L2capDisconnectionRsp* out);

bool L2capEncodeInformationReq(u8 id, const L2capInformationReq& msg, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeInformationReq(const u8* data, u16 len, L2capInformationReq* out);

bool L2capEncodeInformationRsp(u8 id, const L2capInformationRsp& msg, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeInformationRsp(const u8* data, u16 len, L2capInformationRsp* out);

bool L2capEncodeLeCreditConnReq(u8 id, const L2capLeCreditConnReq& msg, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeLeCreditConnReq(const u8* data, u16 len, L2capLeCreditConnReq* out);

bool L2capEncodeLeCreditConnRsp(u8 id, const L2capLeCreditConnRsp& msg, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeLeCreditConnRsp(const u8* data, u16 len, L2capLeCreditConnRsp* out);

bool L2capEncodeFlowControlCreditInd(u8 id, const L2capFlowControlCreditInd& msg, u8* out, u32 out_cap, u32* out_len);
bool L2capDecodeFlowControlCreditInd(const u8* data, u16 len, L2capFlowControlCreditInd* out);

// ---------------------------------------------------------------------------
// L2CAP Channel State Machine & Multiplexer (`L2capMux`)
// ---------------------------------------------------------------------------

enum class L2capChannelState : u8
{
    Closed = 0,
    WaitConnectRsp,
    Config,
    Open,
    WaitDisconnectRsp,
};

struct L2capChannel
{
    bool live;
    bool is_le_credit;
    L2capChannelState state;
    u16 acl_handle;
    u16 psm;
    u16 local_cid;
    u16 remote_cid;
    u16 local_mtu;
    u16 remote_mtu;
    u16 local_mps;
    u16 remote_mps;
    u16 local_credits;
    u16 remote_credits;
    u8 pending_sig_id;
    bool local_config_done;
    bool remote_config_done;
    u64 rx_frames;
    u64 rx_bytes;
    u64 tx_frames;
    bool le_reasm_active;
    u8 le_reasm_slot;
};

using L2capSduCallback = void (*)(void* ctx, u16 acl_handle, u16 local_cid, u16 psm, const u8* sdu, u32 sdu_len);
using L2capTxCallback = bool (*)(void* ctx, u16 acl_handle, const u8* l2cap_pdu, u32 pdu_len);

/// The peripheral on `acl_handle` asks for new link settings. True: they are
/// valid and are being applied. The peer gets the answer either way.
using L2capConnParamCallback = bool (*)(void* ctx, u16 acl_handle, const L2capConnParamUpdateReq& req);

class L2capMux
{
  public:
    void Reset();

    void SetTxCallback(L2capTxCallback cb, void* ctx);
    void SetMaxMtu(u16 max_mtu);
    u16 MaxMtu() const { return max_mtu_; }

    /// Enable multi-segment LE Credit-Based K-frame TX segmentation and RX reassembly.
    /// Defaults to false on Reset() to preserve single-PDU strict rejection behavior.
    void SetLeCreditSegmentationEnabled(bool enabled) { le_credit_seg_enabled_ = enabled; }
    bool LeCreditSegmentationEnabled() const { return le_credit_seg_enabled_; }

    /// Without a callback the request is rejected as not understood.
    void SetConnParamCallback(L2capConnParamCallback cb, void* ctx);

    /// Register a handler for a fixed CID (< 0x0040, excluding 0x0001/0x0005 signaling).
    bool RegisterFixedHandler(u16 cid, L2capSduCallback cb, void* ctx);
    void UnregisterFixedHandler(u16 cid);

    /// Register a handler for dynamic channels opened on `psm`.
    bool RegisterPsmHandler(u16 psm, L2capSduCallback cb, void* ctx);
    void UnregisterPsmHandler(u16 psm);

    /// Initiate a BR/EDR dynamic L2CAP channel (sends CONNECTION_REQ).
    bool OpenChannel(u16 acl_handle, u16 psm, u16 local_mtu, u16* out_local_cid);

    /// Initiate an LE Credit-Based dynamic channel (sends LE_CREDIT_BASED_CONNECTION_REQ).
    bool OpenLeCreditChannel(u16 acl_handle, u16 spsm, u16 local_mtu, u16 local_mps, u16 initial_credits,
                             u16* out_local_cid);

    /// Replenish credits to the peer on an open LE Credit-Based channel.
    bool SendFlowControlCredits(u16 acl_handle, u16 local_cid, u16 credits);

    /// Initiate disconnection of a dynamic channel (sends DISCONNECTION_REQ).
    bool CloseChannel(u16 acl_handle, u16 local_cid);

    /// Send an SDU on an Open dynamic channel (B-frame or single-PDU LE K-frame).
    bool SendSdu(u16 acl_handle, u16 local_cid, const u8* sdu, u16 sdu_len);

    /// Send an SDU on a fixed CID (e.g., ATT 0x0004).
    bool SendFixedSdu(u16 acl_handle, u16 fixed_cid, const u8* sdu, u16 sdu_len);

    /// Process one reassembled L2CAP PDU arriving over `acl_handle`.
    /// Returns true if well-formed and handled; false on truncated/oversized/malformed frame.
    bool HandleRxPdu(u16 acl_handle, const u8* pdu, u32 pdu_len);

    /// Drop all dynamic channels belonging to `acl_handle` (on HCI Disconnection_Complete).
    void DropAclConnection(u16 acl_handle);

    const L2capChannel* FindChannel(u16 acl_handle, u16 local_cid) const;
    u32 ChannelCount() const;
    const L2capChannel* ChannelAt(u32 index) const;
    u64 DroppedFrames() const { return dropped_frames_; }
    u64 LeCreditOverflowDisconnects() const { return le_credit_overflow_disconnects_; }

  private:
    struct LeReasmSlot
    {
        bool live;
        u16 acl_handle;
        u16 local_cid;
        u16 expected_len;
        u16 received_len;
        u8 buf[kL2capMaxMtu];
    };

    struct FixedEntry
    {
        bool live;
        u16 cid;
        L2capSduCallback cb;
        void* ctx;
    };

    struct PsmEntry
    {
        bool live;
        u16 psm;
        L2capSduCallback cb;
        void* ctx;
    };

    u8 NextSigId();
    u16 AllocLocalCid(u16 acl_handle) const;
    L2capChannel* AllocChannelSlot();
    L2capChannel* FindChannelMut(u16 acl_handle, u16 local_cid);
    /// FindChannelMut for a signalling command: a channel is managed only on the
    /// signalling channel of its own kind (LE credit-based on CID 0x0005, all
    /// others on 0x0001). Null for a channel of the other kind.
    L2capChannel* FindSignaledChannel(u16 acl_handle, u16 local_cid, bool le_signaling);
    L2capChannel* FindChannelBySigId(u16 acl_handle, u8 sig_id);
    const PsmEntry* FindPsmHandler(u16 psm) const;
    const FixedEntry* FindFixedHandler(u16 cid) const;
    bool AllocLeReasmSlot(u16 acl_handle, u16 local_cid, u8* out_slot);
    void ReleaseLeReasmSlot(L2capChannel& ch);

    bool SendSignaling(u16 acl_handle, u16 sig_cid, const u8* sig_pkt, u32 sig_len);
    bool HandleAclSignaling(u16 acl_handle, const u8* payload, u16 len);
    bool HandleLeSignaling(u16 acl_handle, const u8* payload, u16 len);

    L2capTxCallback tx_cb_ = nullptr;
    void* tx_ctx_ = nullptr;
    L2capConnParamCallback param_cb_ = nullptr;
    void* param_ctx_ = nullptr;
    u16 max_mtu_ = kL2capMaxMtu;
    u8 next_sig_id_ = 1u;
    bool le_credit_seg_enabled_ = false;
    u64 dropped_frames_ = 0;
    u64 le_credit_overflow_disconnects_ = 0;

    L2capChannel channels_[kL2capMaxDynamicChannels] = {};
    FixedEntry fixed_handlers_[kL2capMaxFixedHandlers] = {};
    PsmEntry psm_handlers_[kL2capMaxPsmHandlers] = {};
    LeReasmSlot le_reasm_slots_[kL2capMaxLeReasmSlots] = {};
};

/// Global kernel L2CAP multiplexer singleton (zero-initialized in BSS).
L2capMux& BtL2capGlobalMux();

} // namespace duetos::net::bluetooth
