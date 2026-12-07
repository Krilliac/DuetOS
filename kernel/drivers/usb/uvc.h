#pragma once

#include "util/types.h"

/*
 * DuetOS — USB Video Class (UVC 1.1 / 1.5) descriptor walker,
 * VS_PROBE_CONTROL / VS_COMMIT_CONTROL (26/34/48-byte) wire codec,
 * and payload frame header parser.
 *
 * Freestanding: depends only on `util/types.h` so both the bare-metal
 * kernel and hosted ASan+UBSan / MSVC unit tests exercise the exact
 * same parser and wire codec.
 */

namespace duetos::drivers::usb::uvc
{

// USB Video Class interface identification (UVC 1.1 / 1.5 §A.1-A.3).
inline constexpr u8 kClassVideo = 0x0Eu;
inline constexpr u8 kSubClassUndefined = 0x00u;
inline constexpr u8 kSubClassVideoControl = 0x01u;
inline constexpr u8 kSubClassVideoStreaming = 0x02u;
inline constexpr u8 kSubClassVideoInterfaceCollection = 0x03u;
inline constexpr u8 kProtocolUvc11 = 0x00u;
inline constexpr u8 kProtocolUvc15 = 0x01u;

// Standard & class-specific USB descriptor types (distinct namespace from usb_class_desc.h).
inline constexpr u8 kDescTypeConfig = 0x02u;
inline constexpr u8 kDescTypeInterface = 0x04u;
inline constexpr u8 kDescTypeEndpoint = 0x05u;
inline constexpr u8 kDescTypeIad = 0x0Bu;
inline constexpr u8 kDescTypeCsInterface = 0x24u;
inline constexpr u8 kDescTypeCsEndpoint = 0x25u;

// VideoControl (VC) CS_INTERFACE descriptor subtypes (UVC §A.5).
inline constexpr u8 kVcHeader = 0x01u;
inline constexpr u8 kVcInputTerminal = 0x02u;
inline constexpr u8 kVcOutputTerminal = 0x03u;
inline constexpr u8 kVcSelectorUnit = 0x04u;
inline constexpr u8 kVcProcessingUnit = 0x05u;
inline constexpr u8 kVcExtensionUnit = 0x06u;
inline constexpr u8 kVcEncodingUnit = 0x07u;

// VideoStreaming (VS) CS_INTERFACE descriptor subtypes (UVC §A.6).
inline constexpr u8 kVsInputHeader = 0x01u;
inline constexpr u8 kVsOutputHeader = 0x02u;
inline constexpr u8 kVsStillImageFrame = 0x03u;
inline constexpr u8 kVsFormatUncompressed = 0x04u;
inline constexpr u8 kVsFrameUncompressed = 0x05u;
inline constexpr u8 kVsFormatMjpeg = 0x06u;
inline constexpr u8 kVsFrameMjpeg = 0x07u;
inline constexpr u8 kVsColorFormat = 0x0Du;

// Common UVC terminal types (UVC §B).
inline constexpr u16 kTermUsbStreaming = 0x0101u;
inline constexpr u16 kTermCamera = 0x0201u;
inline constexpr u16 kTermMediaTransportInput = 0x0202u;

// UVC BCD versions.
inline constexpr u16 kBcdUvc10 = 0x0100u;
inline constexpr u16 kBcdUvc11 = 0x0110u;
inline constexpr u16 kBcdUvc15 = 0x0150u;

// Probe/Commit wire lengths for UVC 1.0, 1.1, and 1.5.
inline constexpr usize kProbeCommitSizeUvc10 = 26u;
inline constexpr usize kProbeCommitSizeUvc11 = 34u;
inline constexpr usize kProbeCommitSizeUvc15 = 48u;

// Payload header `bmHeaderInfo` bit masks (UVC §2.4.3.3).
inline constexpr u8 kPayloadHdrFid = 1u << 0; // Frame Identifier toggle
inline constexpr u8 kPayloadHdrEof = 1u << 1; // End of Frame
inline constexpr u8 kPayloadHdrPts = 1u << 2; // Presentation Time Stamp present (4 B)
inline constexpr u8 kPayloadHdrScr = 1u << 3; // Source Clock Reference present (6 B)
inline constexpr u8 kPayloadHdrRes = 1u << 4; // Reserved
inline constexpr u8 kPayloadHdrSti = 1u << 5; // Still Image
inline constexpr u8 kPayloadHdrErr = 1u << 6; // Error bit
inline constexpr u8 kPayloadHdrEoh = 1u << 7; // End of Header

// Format kind flags exposed in `UvcVsInputHeader::bm_formats`.
inline constexpr u32 kFormatFlagUncompressed = 1u << 0;
inline constexpr u32 kFormatFlagMjpeg = 1u << 1;

// Bounded table capacities (keeps `UvcDescriptorInfo` well under 1 KiB).
inline constexpr u32 kMaxVsInterfaces = 4u;
inline constexpr u32 kMaxFormats = 4u;
inline constexpr u32 kMaxFrames = 8u;
inline constexpr u32 kMaxDiscreteIntervals = 4u;

enum class UvcFormatKind : u8
{
    Unknown = 0,
    Uncompressed = 1,
    Mjpeg = 2,
};

struct UvcVcHeader
{
    bool present;
    u16 bcd_uvc;
    u16 total_length;
    u32 clock_frequency_hz;
    u8 in_collection;
    u8 vs_interface_nrs[kMaxVsInterfaces];
};

struct UvcCameraTerminal
{
    bool present;
    u8 terminal_id;
    u16 terminal_type;
    u8 assoc_terminal;
    u16 focal_length_min;
    u16 focal_length_max;
    u16 ocular_focal_length;
    u8 control_size;
    u32 bm_controls;
};

struct UvcProcessingUnit
{
    bool present;
    u8 unit_id;
    u8 source_id;
    u16 max_multiplier;
    u8 control_size;
    u32 bm_controls;
    u8 video_standards;
};

struct UvcOutputTerminal
{
    bool present;
    u8 terminal_id;
    u16 terminal_type;
    u8 assoc_terminal;
    u8 source_id;
};

struct UvcVsInputHeader
{
    bool present;
    u8 num_formats;
    u16 total_length;
    u8 endpoint_address;
    u8 bm_info;
    u8 terminal_link;
    u8 still_capture_method;
    u8 trigger_support;
    u8 trigger_usage;
    u8 control_size;
    u32 bm_formats; // Bitmask of discovered format indices / format kinds
    u32 bma_controls[kMaxFormats];
};

struct UvcFormatDesc
{
    UvcFormatKind kind;
    u8 format_index;
    u8 num_frame_descriptors;
    u8 bits_per_pixel; // Uncompressed only (0 for MJPEG)
    u8 default_frame_index;
    u8 aspect_ratio_x;
    u8 aspect_ratio_y;
    u8 interlace_flags;
    u8 copy_protect;
    u8 flags; // MJPEG bmFlags
    u8 guid_format[16];
};

struct UvcFrameDesc
{
    UvcFormatKind kind;
    u8 format_index;
    u8 frame_index;
    u8 capabilities;
    u16 width;
    u16 height;
    u32 min_bit_rate;
    u32 max_bit_rate;
    u32 max_video_frame_size;
    u32 default_frame_interval; // 100 ns units
    u8 interval_type;           // 0 = continuous, >0 = discrete count
    u32 min_interval;
    u32 max_interval;
    u32 interval_step;
    u8 discrete_interval_count;
    u32 discrete_intervals[kMaxDiscreteIntervals];
};

struct UvcDescriptorInfo
{
    bool valid;
    u8 config_value;
    u8 vc_interface_num;
    u8 vc_protocol;
    u8 vc_interrupt_ep;
    u8 vs_interface_num;
    u8 vs_active_alt_setting;
    u8 vs_stream_ep;
    u16 vs_stream_max_packet;
    bool vs_stream_is_bulk;
    UvcVcHeader vc_header;
    UvcCameraTerminal camera_terminal;
    UvcProcessingUnit processing_unit;
    UvcOutputTerminal output_terminal;
    UvcVsInputHeader vs_input_header;
    u8 format_count;
    UvcFormatDesc formats[kMaxFormats];
    u8 frame_count;
    UvcFrameDesc frames[kMaxFrames];
};

/// UVC VS_PROBE_CONTROL / VS_COMMIT_CONTROL parameter block covering
/// UVC 1.0 (26 B), UVC 1.1 (34 B), and UVC 1.5 (48 B).
struct UvcProbeCommitControl
{
    u8 wire_size; // 26, 34, or 48
    u16 bm_hint;
    u8 format_index;
    u8 frame_index;
    u32 frame_interval;
    u16 key_frame_rate;
    u16 p_frame_rate;
    u16 comp_quality;
    u16 comp_window_size;
    u16 delay;
    u32 max_video_frame_size;
    u32 max_payload_transfer_size;
    // UVC 1.1+ fields (bytes 26..33)
    u32 clock_frequency;
    u8 framing_info;
    u8 preferred_version;
    u8 min_version;
    u8 max_version;
    // UVC 1.5 fields (bytes 34..47)
    u8 usage;
    u8 bit_depth_luma;
    u8 bm_settings;
    u8 max_ref_frames_plus1;
    u16 bm_rate_control_modes;
    u64 bm_layout_per_stream;
};

/// Decoded UVC payload header (UVC §2.4.3.3).
struct UvcPayloadHeader
{
    u8 header_length;
    u8 bm_header_info;
    bool fid;
    bool eof;
    bool has_pts;
    bool has_scr;
    bool still_image;
    bool error;
    bool end_of_header;
    u32 pts;
    u32 scr_stc;
    u16 scr_sof; // 11-bit SOF token counter
    usize payload_offset;
    usize payload_length;
};

/// Lightweight stream-level frame boundary and error tracker driven by
/// decoded payload headers.
struct UvcFrameTracker
{
    bool initialized;
    bool current_fid;
    bool current_frame_errored;
    u32 current_frame_bytes;
    u32 frames_completed;
    u32 frames_dropped_error;
    u32 fid_toggles;
    u32 last_completed_bytes;
};

/// Parse a USB Configuration Descriptor tree for UVC 1.1/1.5 VideoControl and
/// VideoStreaming descriptors. Performs strict `bLength` and total-length
/// bounds checking and rejects truncated or malformed descriptors cleanly.
bool ParseConfigDescriptor(const u8* buf, usize len, UvcDescriptorInfo* out);

/// Encode `ctrl` into wire format (`wire_len` must be 26, 34, or 48).
bool EncodeProbeCommit(const UvcProbeCommitControl& ctrl, usize wire_len, u8* out, usize out_cap, usize* out_written);

/// Decode a 26-, 34-, or 48-byte `VS_PROBE_CONTROL` / `VS_COMMIT_CONTROL`
/// wire buffer into `out`.
bool DecodeProbeCommit(const u8* buf, usize len, UvcProbeCommitControl* out);

/// Parse a UVC stream payload packet header (`bHeaderLength`, `bmHeaderInfo`,
/// optional 4-byte PTS and 6-byte SCR) and validate all length bounds.
bool ParsePayloadHeader(const u8* pkt, usize pkt_len, UvcPayloadHeader* out);

/// Reset a `UvcFrameTracker` to its initial idle state.
void FrameTrackerReset(UvcFrameTracker* tracker);

/// Advance `tracker` with one parsed UVC payload packet header. Returns false
/// if `tracker == nullptr` or `hdr.error` is set (after accounting the error).
bool FrameTrackerIngest(UvcFrameTracker* tracker, const UvcPayloadHeader& hdr);

// ---------------------------------------------------------------------------
// Wave 23: Freestanding UVC Isochronous Microframe Payload Reassembler
// ---------------------------------------------------------------------------

/// Metadata accompanying one reassembled video frame delivered to a frame ring
/// or consumer callback (decoupled from `xhci*` and `print_spooler.h`).
struct UvcCompletedFrameMeta
{
    bool fid;
    bool has_pts;
    bool has_scr;
    bool still_image;
    u32 frame_seq;
    u32 pts;
    u32 scr_stc;
    u16 scr_sof;
    u32 byte_length;
};

/// Outcome of ingesting one UVC isochronous microframe payload packet.
enum class UvcIsoIngestResult : u8
{
    Ok = 0,
    FrameCommitted = 1,
    ZeroLength = 2,
    ErrorDropped = 3,
    OverflowDropped = 4,
    Malformed = 5,
};

/// Consumer callback invoked when a clean frame is flushed via EOF or FID toggle.
using UvcFrameCommitFn = void (*)(void* ctx, const u8* frame_data, u32 frame_len, const UvcCompletedFrameMeta& meta);

/// Decoupled isochronous microframe polling callback (implemented by xHCI iso
/// ring adapter or synthetic host test without coupling `uvc` to `xhci*`).
using UvcIsoPollFn = bool (*)(void* ctx, u8 ep_addr, u8* out_buf, usize out_cap, usize* out_len);

struct UvcIsoTransportOps
{
    void* ctx;
    UvcIsoPollFn poll_microframe;
};

/// Freestanding UVC isochronous microframe payload reassembler using a
/// caller-owned staging buffer (`staging_buf[0..staging_cap)`).
struct UvcIsoReassembler
{
    u8* staging_buf;
    usize staging_cap;
    UvcFrameTracker tracker;
    bool staging_active;
    bool staging_errored;
    bool staging_oversized;
    UvcCompletedFrameMeta staging_meta;
    u32 next_frame_seq;

    // Telemetry counters.
    u32 microframes_ingested;
    u32 zero_length_microframes;
    u32 microframes_malformed;
    u32 frames_committed;
    u32 frames_dropped_err;
    u32 frames_dropped_overflow;

    // Decoupled frame-ring sink & iso transport hooks.
    UvcFrameCommitFn commit_fn;
    void* commit_ctx;
    UvcIsoTransportOps transport_ops;
    u8 iso_ep_addr;
};

/// Bind `r` to a caller-owned staging buffer and optional frame-commit sink.
void IsoReassemblerInit(UvcIsoReassembler* r, u8* staging_buf, usize staging_cap, UvcFrameCommitFn commit_fn,
                        void* commit_ctx);

/// Reset staging state and counters while preserving buffer/callback bindings.
void IsoReassemblerReset(UvcIsoReassembler* r);

/// Register a decoupled isochronous microframe transport callback for `iso_ep_addr`.
void IsoReassemblerSetTransport(UvcIsoReassembler* r, u8 iso_ep_addr, const UvcIsoTransportOps& ops);

/// Ingest one raw UVC isochronous microframe packet (`pkt[0..pkt_len)`):
///   - `pkt_len == 0` is treated as a valid idle microframe (`ZeroLength`).
///   - FID toggle flushes any completed prior frame and begins a new frame.
///   - ERR flag drops the current frame cleanly without poisoning future frames.
///   - EOF flushes the current frame to `commit_fn` (or drops if errored/overflowed).
UvcIsoIngestResult IsoReassemblerIngestMicroframe(UvcIsoReassembler* r, const u8* pkt, usize pkt_len);

/// Pull up to `max_microframes` packets from the registered `transport_ops`
/// into `scratch_pkt[0..scratch_cap)` and ingest each one. Returns microframes pulled.
u32 IsoReassemblerPollTransport(UvcIsoReassembler* r, u8* scratch_pkt, usize scratch_cap, u32 max_microframes);

} // namespace duetos::drivers::usb::uvc
