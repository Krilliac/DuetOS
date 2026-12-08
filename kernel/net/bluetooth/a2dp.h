#pragma once

#include "util/types.h"

/*
 * DuetOS — Bluetooth A2DP v1.3.2 / AVDTP v1.3 Signaling & SBC Media Codec
 *          (AVDTP 1.3 §8, A2DP 1.3.2 §4.3 & §12, RFC 3550 RTP).
 *
 * Implements:
 *   - AVDTP v1.3 signaling packet codec (Transaction Label, Packet Type
 *     Single/Start/Continue/End, Message Type Command/GeneralReject/Accept/Reject,
 *     Signal IDs DISCOVER / GET_CAPABILITIES / SET_CONFIGURATION / OPEN / START /
 *     CLOSE / SUSPEND / ABORT / GET_ALL_CAPABILITIES).
 *   - Service Category Media Transport (0x01) + Media Codec (0x07) SBC (0x00)
 *     capabilities & configuration IE codec.
 *   - RTP media packet header codec (RFC 3550) + SBC media payload header codec.
 *   - SBC 4-byte syncword (0x9C) frame header parser, frame-byte-length &
 *     integer bitrate calculator, and CRC-8 (x^8+x^4+x^3+x^2+1, poly 0x1D,
 *     init 0x0F) header verification.
 *   - Stream Endpoint state machine (`A2dpStreamEndpoint`:
 *     Idle -> Configured -> Open -> Streaming -> Suspended -> Closing)
 *     queueing validated SBC frames into a bounded zero-heap ring.
 *
 * Context: freestanding kernel-safe (zero heap, no exceptions, no floats).
 */

namespace duetos::net::bluetooth
{

// ---------------------------------------------------------------------------
// AVDTP v1.3 Constants (§8)
// ---------------------------------------------------------------------------

enum class AvdtpPacketType : u8
{
    Single = 0x00u,
    Start = 0x01u,
    Continue = 0x02u,
    End = 0x03u,
};

enum class AvdtpMessageType : u8
{
    Command = 0x00u,
    GeneralReject = 0x01u,
    ResponseAccept = 0x02u,
    ResponseReject = 0x03u,
};

inline constexpr u8 kAvdtpSigDiscover = 0x01u;
inline constexpr u8 kAvdtpSigGetCapabilities = 0x02u;
inline constexpr u8 kAvdtpSigSetConfiguration = 0x03u;
inline constexpr u8 kAvdtpSigGetConfiguration = 0x04u;
inline constexpr u8 kAvdtpSigReconfigure = 0x05u;
inline constexpr u8 kAvdtpSigOpen = 0x06u;
inline constexpr u8 kAvdtpSigStart = 0x07u;
inline constexpr u8 kAvdtpSigClose = 0x08u;
inline constexpr u8 kAvdtpSigSuspend = 0x09u;
inline constexpr u8 kAvdtpSigAbort = 0x0Au;
inline constexpr u8 kAvdtpSigGetAllCapabilities = 0x0Cu;
inline constexpr u8 kAvdtpSigDelayReport = 0x0Du;

// Service Categories (§8.21)
inline constexpr u8 kAvdtpCatMediaTransport = 0x01u;
inline constexpr u8 kAvdtpCatReporting = 0x02u;
inline constexpr u8 kAvdtpCatRecovery = 0x03u;
inline constexpr u8 kAvdtpCatContentProtection = 0x04u;
inline constexpr u8 kAvdtpCatHeaderCompression = 0x05u;
inline constexpr u8 kAvdtpCatMultiplexing = 0x06u;
inline constexpr u8 kAvdtpCatMediaCodec = 0x07u;
inline constexpr u8 kAvdtpCatDelayReporting = 0x08u;

// AVDTP Error Codes (§8.20.6.2)
inline constexpr u8 kAvdtpErrBadHeaderFormat = 0x01u;
inline constexpr u8 kAvdtpErrBadLength = 0x11u;
inline constexpr u8 kAvdtpErrBadAcpSeid = 0x12u;
inline constexpr u8 kAvdtpErrSepInUse = 0x13u;
inline constexpr u8 kAvdtpErrSepNotInUse = 0x14u;
inline constexpr u8 kAvdtpErrBadServCategory = 0x17u;
inline constexpr u8 kAvdtpErrBadPayloadFormat = 0x18u;
inline constexpr u8 kAvdtpErrNotSupportedCmd = 0x19u;
inline constexpr u8 kAvdtpErrInvalidCapabilities = 0x1Au;
inline constexpr u8 kAvdtpErrBadState = 0x31u;

// A2DP Media Type & Codec Type
inline constexpr u8 kA2dpMediaTypeAudio = 0x00u;
inline constexpr u8 kA2dpTsepSource = 0x00u;
inline constexpr u8 kA2dpTsepSink = 0x01u;
inline constexpr u8 kA2dpCodecSbc = 0x00u;
inline constexpr u8 kA2dpCodecMpeg24Aac = 0x02u;

// MPEG-2,4 AAC Capabilities / Configuration IE Bitmasks (A2DP v1.3.2 §4.5.2)
inline constexpr u8 kAacObjMpeg2Lc = 0x80u;
inline constexpr u8 kAacObjMpeg4Lc = 0x40u;
inline constexpr u8 kAacObjMpeg4Ltp = 0x20u;
inline constexpr u8 kAacObjMpeg4Scalable = 0x10u;
inline constexpr u8 kAacObjAll = 0xF0u;

inline constexpr u16 kAacFreq8000 = 0x0800u;
inline constexpr u16 kAacFreq11025 = 0x0400u;
inline constexpr u16 kAacFreq12000 = 0x0200u;
inline constexpr u16 kAacFreq16000 = 0x0100u;
inline constexpr u16 kAacFreq22050 = 0x0080u;
inline constexpr u16 kAacFreq24000 = 0x0040u;
inline constexpr u16 kAacFreq32000 = 0x0020u;
inline constexpr u16 kAacFreq44100 = 0x0010u;
inline constexpr u16 kAacFreq48000 = 0x0008u;
inline constexpr u16 kAacFreq64000 = 0x0004u;
inline constexpr u16 kAacFreq88200 = 0x0002u;
inline constexpr u16 kAacFreq96000 = 0x0001u;
inline constexpr u16 kAacFreqAll = 0x0FFFu;

inline constexpr u8 kAacChannels1 = 0x08u;
inline constexpr u8 kAacChannels2 = 0x04u;
inline constexpr u8 kAacChannelsAll = 0x0Cu;
inline constexpr u32 kAacMaxBitrateBps = 0x007FFFFFu;

// SBC Capabilities / Configuration IE Bitmasks (A2DP §4.3.2)
inline constexpr u8 kSbcFreq16000 = 0x80u;
inline constexpr u8 kSbcFreq32000 = 0x40u;
inline constexpr u8 kSbcFreq44100 = 0x20u;
inline constexpr u8 kSbcFreq48000 = 0x10u;
inline constexpr u8 kSbcFreqAll = 0xF0u;

inline constexpr u8 kSbcModeMono = 0x08u;
inline constexpr u8 kSbcModeDual = 0x04u;
inline constexpr u8 kSbcModeStereo = 0x02u;
inline constexpr u8 kSbcModeJointStereo = 0x01u;
inline constexpr u8 kSbcModeAll = 0x0Fu;

inline constexpr u8 kSbcBlocks4 = 0x80u;
inline constexpr u8 kSbcBlocks8 = 0x40u;
inline constexpr u8 kSbcBlocks12 = 0x20u;
inline constexpr u8 kSbcBlocks16 = 0x10u;
inline constexpr u8 kSbcBlocksAll = 0xF0u;

inline constexpr u8 kSbcSubbands4 = 0x08u;
inline constexpr u8 kSbcSubbands8 = 0x04u;
inline constexpr u8 kSbcSubbandsAll = 0x0Cu;

inline constexpr u8 kSbcAllocSnr = 0x02u;
inline constexpr u8 kSbcAllocLoudness = 0x01u;
inline constexpr u8 kSbcAllocAll = 0x03u;

inline constexpr u8 kSbcMinBitpoolLimit = 2u;
inline constexpr u8 kSbcMaxBitpoolLimit = 250u;

inline constexpr u8 kSbcSyncword = 0x9Cu;
inline constexpr u8 kSbcCrcPoly = 0x1Du; // x^8 + x^4 + x^3 + x^2 + 1
inline constexpr u8 kSbcCrcInit = 0x0Fu;

// ---------------------------------------------------------------------------
// AVDTP Signaling Structures & Codecs
// ---------------------------------------------------------------------------

struct AvdtpSignalHeader
{
    u8 tx_label; // 0..15
    AvdtpPacketType packet_type;
    AvdtpMessageType message_type;
    u8 num_signal_packets; // Start packets only
    u8 signal_id;          // Single & Start packets only (0..63)
    const u8* payload;
    u32 payload_len;
};

struct AvdtpSeidInfo
{
    u8 seid; // 1..62
    bool in_use;
    u8 media_type; // 0 = audio
    u8 tsep;       // 0 = source, 1 = sink
};

struct SbcCodecIe
{
    u8 freq_mask;     // kSbcFreq*
    u8 mode_mask;     // kSbcMode*
    u8 blocks_mask;   // kSbcBlocks*
    u8 subbands_mask; // kSbcSubbands*
    u8 alloc_mask;    // kSbcAlloc*
    u8 min_bitpool;   // 2..250
    u8 max_bitpool;   // min_bitpool..250
};

struct AvdtpSetConfigCmd
{
    u8 acp_seid;
    u8 int_seid;
    bool has_media_transport;
    bool has_sbc;
    SbcCodecIe sbc;
};

enum class A2dpCodecKind : u8
{
    None = 0,
    Sbc,
    Aac,
};

struct AacCodecIe
{
    u8 object_type_mask;  // kAacObj*
    u16 sample_rate_mask; // 12-bit kAacFreq*
    u8 channels_mask;     // kAacChannels*
    bool vbr;
    u32 bit_rate_bps; // 23-bit max (<= kAacMaxBitrateBps), 0 = unknown
};

struct AvdtpCapabilities
{
    bool has_media_transport;
    bool has_delay_reporting;
    bool has_sbc;
    SbcCodecIe sbc;
    bool has_aac;
    AacCodecIe aac;
};

struct AvdtpFullSetConfigCmd
{
    u8 acp_seid;
    u8 int_seid;
    AvdtpCapabilities avdtp_caps;
};

struct AvdtpReconfigureCmd
{
    u8 acp_seid;
    AvdtpCapabilities avdtp_caps;
};

bool AvdtpEncodeSignalPacket(const AvdtpSignalHeader& hdr, const u8* payload, u32 payload_len, u8* out, u32 out_cap,
                             u32* out_len);
bool AvdtpDecodeSignalPacket(const u8* buf, u32 buf_len, AvdtpSignalHeader* out);

bool AvdtpEncodeDiscoverRsp(u8 tx_label, const AvdtpSeidInfo* seps, u32 count, u8* out, u32 out_cap, u32* out_len);
bool AvdtpDecodeDiscoverRsp(const u8* payload, u32 payload_len, AvdtpSeidInfo* out_seps, u32 max_seps, u32* out_count);

bool AvdtpEncodeSbcCapabilities(const SbcCodecIe& sbc, u8* out, u32 out_cap, u32* out_len);
bool AvdtpDecodeSbcCapabilities(const u8* payload, u32 payload_len, bool* has_media_transport, bool* has_sbc,
                                SbcCodecIe* out_sbc);

bool AvdtpEncodeSetConfigurationCmd(u8 tx_label, const AvdtpSetConfigCmd& cmd, u8* out, u32 out_cap, u32* out_len);
bool AvdtpDecodeSetConfigurationCmd(const u8* payload, u32 payload_len, AvdtpSetConfigCmd* out);

bool AvdtpEncodeSeidPacket(u8 tx_label, AvdtpMessageType msg_type, u8 signal_id, u8 acp_seid, u8* out, u32 out_cap,
                           u32* out_len);
bool AvdtpDecodeSeid(const u8* payload, u32 payload_len, u8* out_seid);

bool AvdtpEncodeReject(u8 tx_label, u8 signal_id, u8 error_code, bool has_category, u8 category, u8* out, u32 out_cap,
                       u32* out_len);
bool AvdtpDecodeReject(const u8* payload, u32 payload_len, bool has_category, u8* out_category, u8* out_error_code);

/// True iff `cfg` selects exactly one valid choice for every SBC field and fits inside `caps`.
bool SbcConfigCompatible(const SbcCodecIe& caps, const SbcCodecIe& cfg);

/// True iff `cfg` selects exactly one valid choice for every AAC field and fits inside `caps`.
bool AacConfigCompatible(const AacCodecIe& caps, const AacCodecIe& cfg);

bool AvdtpEncodeAacCapabilities(const AacCodecIe& aac, bool include_media_transport, bool include_delay_reporting,
                                u8* out, u32 out_cap, u32* out_len);
bool AvdtpEncodeCapabilities(const AvdtpCapabilities& caps, bool include_v13_caps, u8* out, u32 out_cap, u32* out_len);
bool AvdtpDecodeCapabilities(const u8* payload, u32 payload_len, AvdtpCapabilities* out);

bool AvdtpEncodeFullSetConfigurationCmd(u8 tx_label, const AvdtpFullSetConfigCmd& cmd, u8* out, u32 out_cap,
                                        u32* out_len);
bool AvdtpDecodeFullSetConfigurationCmd(const u8* payload, u32 payload_len, AvdtpFullSetConfigCmd* out);

bool AvdtpEncodeReconfigureCmd(u8 tx_label, const AvdtpReconfigureCmd& cmd, u8* out, u32 out_cap, u32* out_len);
bool AvdtpDecodeReconfigureCmd(const u8* payload, u32 payload_len, AvdtpReconfigureCmd* out);

bool AvdtpEncodeDelayReportCmd(u8 tx_label, u8 acp_seid, u16 delay_tenths_ms, u8* out, u32 out_cap, u32* out_len);
bool AvdtpDecodeDelayReportCmd(const u8* payload, u32 payload_len, u8* out_seid, u16* out_delay_tenths_ms);

// ---------------------------------------------------------------------------
// RTP Media Header, SBC Payload Header, & SBC Frame Header + CRC-8
// ---------------------------------------------------------------------------

struct RtpHeader
{
    u8 version; // must be 2
    bool padding;
    bool extension;
    u8 csrc_count;
    bool marker;
    u8 payload_type;
    u16 sequence_number;
    u32 timestamp;
    u32 ssrc;
    const u8* payload;
    u32 payload_len;
};

struct SbcMediaPayloadHeader
{
    bool fragmented;
    bool starting;
    bool last;
    u8 num_frames; // 1..15 (when !fragmented)
    const u8* data;
    u32 data_len;
};

enum class SbcChannelMode : u8
{
    Mono = 0,
    DualChannel = 1,
    Stereo = 2,
    JointStereo = 3,
};

enum class SbcAllocMethod : u8
{
    Loudness = 0,
    Snr = 1,
};

struct SbcFrameHeader
{
    u32 sample_rate_hz; // 16000, 32000, 44100, 48000
    u8 blocks;          // 4, 8, 12, 16
    SbcChannelMode channel_mode;
    u8 channels; // 1 (Mono) or 2
    SbcAllocMethod alloc_method;
    u8 subbands; // 4 or 8
    u8 bitpool;
    u8 crc8;
    u32 frame_bytes;
    u32 bitrate_bps;
};

bool RtpEncodeHeader(const RtpHeader& hdr, const u8* payload, u32 payload_len, u8* out, u32 out_cap, u32* out_len);
bool RtpDecodePacket(const u8* buf, u32 buf_len, RtpHeader* out);

bool SbcEncodeMediaPayloadHeader(bool fragmented, bool starting, bool last, u8 num_frames, u8* out_byte);
bool SbcDecodeMediaPayloadHeader(const u8* buf, u32 buf_len, SbcMediaPayloadHeader* out);

/// Pack 1..15 complete SBC frames into one aggregated RTP + SBC media packet.
bool A2dpPackSbcMultiFrameRtp(u8 payload_type, u16 seq, u32 timestamp, u32 ssrc, const u8* const* frames,
                              const u16* frame_lens, u8 frame_count, u8* out, u32 out_cap, u32* out_len);

/// Pack one fragment of an oversized SBC frame into a fragmented RTP + SBC media packet.
bool A2dpBuildSbcFragmentRtp(u8 payload_type, u16 seq, u32 timestamp, u32 ssrc, bool starting, bool last,
                             u8 remaining_fragments, const u8* frag_data, u32 frag_len, u8* out, u32 out_cap,
                             u32* out_len);

/// Compute SBC CRC-8 (poly x^8+x^4+x^3+x^2+1, init 0x0F, MSB-first) over `num_bits` of `data`.
u8 SbcCrc8Bits(const u8* data, u32 num_bits);

/// Compute the expected SBC header CRC-8 for a complete or header+scalefactor SBC frame.
bool SbcComputeFrameCrc8(const u8* frame, u32 frame_len, u8* out_crc);

/// Compute SBC frame byte length from decoded parameters (returns 0 on invalid params).
u32 SbcCalcFrameBytes(SbcChannelMode mode, u8 blocks, u8 subbands, u8 bitpool);

/// Compute integer SBC bitrate in bits/sec (returns 0 on invalid params).
u32 SbcCalcBitrateBps(u32 sample_rate_hz, u8 blocks, u8 subbands, u32 frame_bytes);

/// Parse 4-byte SBC frame header (syncword 0x9C) and compute frame length & bitrate.
/// If `verify_crc` is true, also verifies CRC-8 against header + join/scalefactor bits.
bool SbcParseFrameHeader(const u8* frame, u32 frame_len, bool verify_crc, SbcFrameHeader* out);

// ---------------------------------------------------------------------------
// A2DP Stream Endpoint State Machine (`A2dpStreamEndpoint`)
// ---------------------------------------------------------------------------

inline constexpr u32 kA2dpMaxQueuedFrames = 16u;
inline constexpr u32 kA2dpMaxFrameBytes = 256u;
inline constexpr u32 kA2dpPacerMaxFrames = 32u;

enum class A2dpSepState : u8
{
    Idle = 0,
    Configured,
    Open,
    Streaming,
    Suspended,
    Closing,
};

struct A2dpQueuedSbcFrame
{
    u16 rtp_seq;
    u32 rtp_timestamp;
    SbcFrameHeader header;
    u16 frame_len;
    u8 bytes[kA2dpMaxFrameBytes];
};

class A2dpStreamEndpoint
{
  public:
    void Init(u8 local_seid, u8 tsep, const SbcCodecIe& capabilities);
    void InitAac(u8 local_seid, u8 tsep, const AacCodecIe& aac_capabilities, bool delay_reporting = true);
    void SetAacCapabilities(const AacCodecIe& aac_capabilities);
    void SetDelayReportingSupported(bool enabled) { delay_reporting_supported_ = enabled; }
    void Reset();

    A2dpSepState State() const { return state_; }
    u8 LocalSeid() const { return local_seid_; }
    u8 RemoteSeid() const { return remote_seid_; }
    A2dpCodecKind ActiveCodec() const { return active_codec_; }
    const SbcCodecIe& ActiveConfig() const { return active_config_; }
    const AacCodecIe& ActiveAacConfig() const { return active_aac_config_; }

    bool DelayReportingConfigured() const { return delay_reporting_configured_; }
    bool HasDelayReport() const { return has_delay_report_; }
    u16 ReportedDelayTenthsMs() const { return reported_delay_tenths_ms_; }
    u64 DelayReportsRx() const { return delay_reports_rx_; }

    /// Handle an incoming AVDTP signaling command PDU and write the response into `rsp`.
    bool HandleSignalingCommand(const u8* cmd, u32 cmd_len, u8* rsp, u32 rsp_cap, u32* rsp_len);

    /// Complete closing transition (Closing -> Idle) once media transport detaches.
    bool FinalizeClose();

    /// Handle an incoming RTP + SBC media packet while in `Streaming` state.
    /// Supports both multi-frame aggregation (F=0) and fragmented SBC reassembly (F=1).
    /// Validates RTP header, SBC payload header, each SBC frame's syncword/length/CRC-8,
    /// and queues valid frames into the bounded ring. Returns number of frames queued.
    u32 HandleMediaPacket(const u8* pkt, u32 pkt_len);

    u32 QueuedFrameCount() const { return ring_count_; }
    bool PopSbcFrame(A2dpQueuedSbcFrame* out);

    u64 MediaPacketsRx() const { return media_pkts_rx_; }
    u64 MediaFramesQueued() const { return frames_queued_total_; }
    u64 MediaFramesDropped() const { return frames_dropped_; }
    u64 CrcErrors() const { return crc_errors_; }
    u64 FragmentedFramesReassembled() const { return fragmented_reassembled_; }

  private:
    void ClearRing();
    void ClearFragmentState();
    bool EnqueueValidatedSbcFrame(u16 rtp_seq, u32 rtp_timestamp, const u8* frame_data, u32 frame_len);

    u8 local_seid_ = 1u;
    u8 remote_seid_ = 0u;
    u8 tsep_ = kA2dpTsepSink;
    A2dpSepState state_ = A2dpSepState::Idle;

    bool sbc_supported_ = true;
    bool aac_supported_ = false;
    bool delay_reporting_supported_ = true;
    bool delay_reporting_configured_ = false;
    SbcCodecIe capabilities_ = {};
    AacCodecIe aac_capabilities_ = {};

    A2dpCodecKind active_codec_ = A2dpCodecKind::None;
    SbcCodecIe active_config_ = {};
    AacCodecIe active_aac_config_ = {};

    bool has_delay_report_ = false;
    u16 reported_delay_tenths_ms_ = 0u;
    u64 delay_reports_rx_ = 0u;

    bool frag_active_ = false;
    u16 frag_expected_seq_ = 0u;
    u32 frag_timestamp_ = 0u;
    u32 frag_len_ = 0u;
    u8 frag_buf_[kA2dpMaxFrameBytes] = {};

    u32 ring_head_ = 0u;
    u32 ring_count_ = 0u;
    A2dpQueuedSbcFrame ring_[kA2dpMaxQueuedFrames] = {};

    u64 media_pkts_rx_ = 0u;
    u64 frames_queued_total_ = 0u;
    u64 frames_dropped_ = 0u;
    u64 crc_errors_ = 0u;
    u64 fragmented_reassembled_ = 0u;
};

// ---------------------------------------------------------------------------
// Bounded Jitter / Pacing Ring Buffer (`A2dpMediaPacer`)
// ---------------------------------------------------------------------------

struct A2dpPacerConfig
{
    u32 sample_rate_hz;
    u32 target_buffer_frames; // 1..kA2dpPacerMaxFrames
    u16 presentation_delay_tenths_ms;
};

struct A2dpPacedFrame
{
    u16 rtp_seq;
    u32 rtp_timestamp;
    u64 presentation_time_us;
    u32 sample_count;
    u16 frame_len;
    u8 bytes[kA2dpMaxFrameBytes];
};

class A2dpMediaPacer
{
  public:
    bool Init(const A2dpPacerConfig& cfg);
    void Reset();

    /// Update presentation delay (in 1/10 ms units, e.g., from AVDTP DELAYREPORT).
    void SetPresentationDelayTenthsMs(u16 delay_tenths_ms);

    /// Enqueue a decoded/validated media frame with its RTP sequence, timestamp, sample count,
    /// and local arrival clock `rx_time_us`. Returns false and increments Overruns() if full.
    bool PushFrame(u16 rtp_seq, u32 rtp_timestamp, u32 sample_count, u64 rx_time_us, const u8* data, u16 len);

    /// Pop the next frame if the buffer is primed and `now_us >= head.presentation_time_us`.
    /// Records an underrun and re-primes if the buffer empties while primed.
    bool PollNextFrame(u64 now_us, A2dpPacedFrame* out);

    u32 BufferedFrames() const { return count_; }
    bool IsPrimed() const { return primed_; }
    u16 PresentationDelayTenthsMs() const { return delay_tenths_ms_; }
    u64 NextPresentationTimeUs() const;

    u64 Underruns() const { return underruns_; }
    u64 Overruns() const { return overruns_; }
    u64 SeqGaps() const { return seq_gaps_; }
    u64 FramesPlayed() const { return frames_played_; }
    u64 FramesPushed() const { return frames_pushed_; }

  private:
    bool initialized_ = false;
    u32 sample_rate_hz_ = 44100u;
    u32 target_buffer_frames_ = 3u;
    u16 delay_tenths_ms_ = 0u;

    bool has_base_ = false;
    u32 base_rtp_ts_ = 0u;
    u64 base_pts_us_ = 0u;
    u16 last_seq_ = 0u;
    bool primed_ = false;

    u32 head_ = 0u;
    u32 count_ = 0u;
    A2dpPacedFrame ring_[kA2dpPacerMaxFrames] = {};

    u64 underruns_ = 0u;
    u64 overruns_ = 0u;
    u64 seq_gaps_ = 0u;
    u64 frames_played_ = 0u;
    u64 frames_pushed_ = 0u;
};

} // namespace duetos::net::bluetooth
