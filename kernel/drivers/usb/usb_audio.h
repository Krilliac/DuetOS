#pragma once

#include "util/types.h"

/*
 * DuetOS — USB Audio Class (UAC 1.0 / UAC 2.0) descriptor parser,
 * bounded stereo S16LE ring transport, and device registry.
 *
 * Freestanding: depends only on `util/types.h` so both the bare-metal
 * kernel (`xhci_enum.cpp`, `usb_class_desc.cpp`, `audio_backend.cpp`)
 * and hosted ASan+UBSan/MSVC tests exercise the exact same parser and
 * ring transport implementation.
 */

namespace duetos::drivers::usb
{

// Standard USB Audio Class constants (UAC 1.0 §A / UAC 2.0 §A).
inline constexpr u8 kUsbAudioClass = 0x01u;
inline constexpr u8 kUsbAudioSubClassControl = 0x01u;
inline constexpr u8 kUsbAudioSubClassStreaming = 0x02u;
inline constexpr u8 kUsbAudioProtocolUac1 = 0x00u;
inline constexpr u8 kUsbAudioProtocolUac2 = 0x20u;

inline constexpr u8 kUsbDescTypeConfig = 0x02u;
inline constexpr u8 kUsbDescTypeInterface = 0x04u;
inline constexpr u8 kUsbDescTypeEndpoint = 0x05u;
inline constexpr u8 kUsbDescTypeIad = 0x0Bu;
inline constexpr u8 kUsbDescTypeCsInterface = 0x24u;
inline constexpr u8 kUsbDescTypeCsEndpoint = 0x25u;

// Audio Control (AC) class-specific interface descriptor subtypes.
inline constexpr u8 kUacAcHeader = 0x01u;
inline constexpr u8 kUacAcInputTerminal = 0x02u;
inline constexpr u8 kUacAcOutputTerminal = 0x03u;
inline constexpr u8 kUacAcFeatureUnit = 0x06u;
inline constexpr u8 kUacAcClockSource = 0x0Au;     // UAC 2.0
inline constexpr u8 kUacAcClockSelector = 0x0Bu;   // UAC 2.0
inline constexpr u8 kUacAcClockMultiplier = 0x0Cu; // UAC 2.0

// Audio Streaming (AS) class-specific interface descriptor subtypes.
inline constexpr u8 kUacAsGeneral = 0x01u;
inline constexpr u8 kUacAsFormatType = 0x02u;
inline constexpr u8 kUacFormatTypeI = 0x01u;
inline constexpr u16 kUacFormatTagPcm = 0x0001u;
inline constexpr u32 kUac2FormatPcmBit = 0x00000001u;

// Common USB Audio terminal types.
inline constexpr u16 kUacTermUsbStreaming = 0x0101u;
inline constexpr u16 kUacTermMicrophone = 0x0201u;
inline constexpr u16 kUacTermSpeaker = 0x0301u;
inline constexpr u16 kUacTermHeadphones = 0x0302u;
inline constexpr u16 kUacTermHeadset = 0x0402u;
inline constexpr u16 kUacTermLineConnector = 0x0603u;
inline constexpr u16 kUacTermSpdif = 0x0605u;

// Realtek ALC4080 / ALC4082 OEM USB Audio 2.0 motherboard vendor IDs.
inline constexpr u16 kUsbVidRealtek = 0x0BDAu;
inline constexpr u16 kUsbVidAsus = 0x0B05u;
inline constexpr u16 kUsbVidMsi = 0x0DB0u;
inline constexpr u16 kUsbVidMsiAlt = 0x1462u;
inline constexpr u16 kUsbVidGigabyte = 0x0414u;

inline constexpr u32 kUsbAudioMaxTerminals = 16u;
inline constexpr u32 kUsbAudioMaxClockSources = 8u;
inline constexpr u32 kUsbAudioMaxClockSelectors = 4u;
inline constexpr u32 kUsbAudioMaxClockSelectorPins = 8u;
inline constexpr u32 kUsbAudioMaxDiscreteRates = 8u;
inline constexpr u32 kUsbAudioMaxClockSubRanges = 16u;
inline constexpr u32 kUsbAudioMaxDevices = 4u;
inline constexpr u32 kUsbAudioRingFrames = 4096u; // stereo S16, 85 ms: as long as the HDA ring

// UAC 2.0 Class-Specific Control Request constants (§5.2.2, §A.14, §A.17).
inline constexpr u8 kUac2ReqTypeOut = 0x21u; // Host-to-device, Class, Interface
inline constexpr u8 kUac2ReqTypeIn = 0xA1u;  // Device-to-host, Class, Interface
inline constexpr u8 kUac2ReqCur = 0x01u;     // CUR request
inline constexpr u8 kUac2ReqRange = 0x02u;   // RANGE request
inline constexpr u8 kUac2ReqMem = 0x03u;     // MEM request

// UAC 2.0 Clock Source / Clock Selector / Feature Unit Control Selectors.
inline constexpr u8 kUac2CsSamFreqControl = 0x01u;       // CS_SAM_FREQ_CONTROL
inline constexpr u8 kUac2CsClockValidControl = 0x02u;    // CS_CLOCK_VALID_CONTROL
inline constexpr u8 kUac2CxClockSelectorControl = 0x01u; // CX_CLOCK_SELECTOR_CONTROL
inline constexpr u8 kUac2FuMuteControl = 0x01u;          // FU_MUTE_CONTROL
inline constexpr u8 kUac2FuVolumeControl = 0x02u;        // FU_VOLUME_CONTROL

// UAC 2.0 Feature Unit Volume Q8.8 fixed-point bounds (1/256 dB per LSB).
inline constexpr i16 kUac2VolSilenceQ8_8 = static_cast<i16>(-32768);    // 0x8000 = -inf dB
inline constexpr i16 kUac2VolMinDbQ8_8 = static_cast<i16>(-32767);      // 0x8001 = -127.9961 dB
inline constexpr i16 kUac2VolMaxDbQ8_8 = static_cast<i16>(32767);       // 0x7FFF = +127.9961 dB
inline constexpr i16 kUac2DefaultVolMinQ8_8 = static_cast<i16>(-16384); // -64.0 dB default floor
inline constexpr i16 kUac2DefaultVolMaxQ8_8 = static_cast<i16>(0);      //   0.0 dB default ceiling
inline constexpr u16 kUac2DefaultVolResQ8_8 = 128u;                     //   0.5 dB default step

/// Standard 8-byte USB Control Transfer SETUP packet (USB 2.0 §9.3).
struct UsbAudioSetupPacket
{
    u8 bm_request_type;
    u8 b_request;
    u16 w_value;
    u16 w_index;
    u16 w_length;
};

/// Staged UAC 2.0 Class-Specific Control Transfer request (SETUP packet +
/// up to 4-byte LE data payload) ready for xHCI EP0 dispatch and diagnostics.
struct UsbAudioControlRequest
{
    bool valid;
    UsbAudioSetupPacket setup;
    u8 payload_len;
    u8 payload[4];
};

/// Single UAC 2.0 Layout-3 sample-frequency sub-range (`dMIN`, `dMAX`, `dRES`).
struct UsbAudioClockSubRange
{
    u32 min_hz;
    u32 max_hz;
    u32 res_hz;
};

/// Parsed UAC 2.0 `CS_SAM_FREQ_CONTROL` `RANGE` parameter block.
struct UsbAudioClockRangeList
{
    bool valid;
    u16 total_sub_ranges;
    u8 stored_count;
    UsbAudioClockSubRange ranges[kUsbAudioMaxClockSubRanges];
};

/// USB bus speed class for isochronous audio pacing & feedback encoding.
enum class UsbAudioIsochSpeed : u8
{
    FullSpeed1000Hz = 0, // 1 ms frames, 10.14 Q-format 3-byte feedback
    HighSpeed8000Hz = 1, // 125 us microframes, 16.16 Q-format 4-byte feedback
};

/// Single planned isochronous packet size for one USB frame / microframe.
struct UsbAudioIsochPacketPlan
{
    u32 frame_count;
    u32 byte_count;
    bool clamped_to_mps;
    bool underrun_guard_active;
    bool overrun_guard_active;
};

/// Isochronous microframe pacer + asynchronous feedback tracker (`10.14` FS
/// and `16.16` HS) with ring watermark underrun/overrun protection.
struct UsbAudioIsochPacer
{
    bool initialized;
    UsbAudioIsochSpeed speed;
    u32 sample_rate_hz;
    u8 channels;
    u8 bytes_per_sample;
    u16 ep_max_packet_bytes;
    u32 packets_per_sec;
    u32 bytes_per_frame;
    u32 nominal_q16_16;
    u32 active_q16_16;
    u32 min_q16_16;
    u32 max_q16_16;
    u64 active_q32_32;
    u64 frac_accum_q32;
    u32 nominal_rem;
    bool using_feedback;
    u64 packets_planned;
    u64 total_frames_planned;
    u64 feedback_updates;
    u32 feedback_rejected;
    i32 last_drift_ppm;
    u32 underrun_adjustments;
    u32 overrun_adjustments;
};

enum class UsbAudioVersion : u8
{
    Unknown = 0,
    Uac1 = 1,
    Uac2 = 2,
};

struct UsbAudioTerminal
{
    u8 id;
    u16 type;
    u8 channels;
    u8 source_id;
    bool is_output;
    u8 assoc_terminal;
    u8 clock_source_id; // UAC 2.0 bCSourceID (Clock Source or Clock Selector ID)
    u32 channel_config; // bmChannelConfig
    u16 controls;       // UAC 2.0 bmControls
};

struct UsbAudioClockSource
{
    u8 id;
    u8 attributes;      // bmAttributes (bits 1:0 = clock type, bit 2 = SOF sync)
    u8 controls;        // bmControls (bits 1:0 = freq, bits 3:2 = validity)
    u8 assoc_terminal;  // bAssocTerminal
    bool freq_readable; // Clock Frequency Control readable
    bool freq_writable; // Clock Frequency Control writable
    bool validity_readable;
};

struct UsbAudioClockSelector
{
    u8 id;
    u8 pin_count;
    u8 source_ids[kUsbAudioMaxClockSelectorPins];
    u8 controls;
    bool selector_writable; // (controls & 0x03) == 0x03
};

struct UsbAudioFeatureUnit
{
    bool present;
    u8 unit_id;
    u8 source_id;
    u8 control_iface;
    bool has_mute;
    bool has_volume;
};

struct UsbAudioFormatDesc
{
    bool valid;
    u8 iface_num;
    u8 alt_setting;
    bool is_capture; // false = Isochronous OUT (playback), true = Isochronous IN (capture)
    u8 ep_addr;
    u16 ep_max_packet;
    u8 ep_interval;
    u8 channels;       // 1 (mono) or 2 (stereo)
    u8 bit_resolution; // 16, 24, or 32 bits
    u8 subslot_bytes;  // 2, 3, or 4 bytes per sample slot
    u8 terminal_link;
    bool continuous_rates;
    u32 min_sample_rate_hz;
    u32 max_sample_rate_hz;
    u8 discrete_rate_count;
    u32 discrete_rates_hz[kUsbAudioMaxDiscreteRates];
    u8 format_type;     // kUacFormatTypeI (0x01)
    u32 bm_formats;     // UAC 2.0 AS_GENERAL bmFormats (bit 0 = PCM)
    u32 channel_config; // UAC 2.0 AS_GENERAL bmChannelConfig
    u8 clock_source_id; // resolved UAC 2.0 Clock Source ID for this stream
};

struct UsbAudioDescriptorInfo
{
    bool valid;
    UsbAudioVersion version;
    u16 bcd_adc;
    u8 config_value;
    u8 control_iface;
    u8 clock_source_id;
    u8 terminal_count;
    UsbAudioTerminal terminals[kUsbAudioMaxTerminals];
    UsbAudioFeatureUnit feature_unit;
    UsbAudioFormatDesc playback;
    UsbAudioFormatDesc capture;
    u8 ac_category; // UAC 2.0 AC Header bCategory
    u8 clock_source_count;
    UsbAudioClockSource clock_sources[kUsbAudioMaxClockSources];
    u8 clock_selector_count;
    UsbAudioClockSelector clock_selectors[kUsbAudioMaxClockSelectors];
};

/// Bounded USB Audio device instance with stereo S16LE ring transport and
/// Feature Unit volume/mute state.
struct UsbAudioDevice
{
    bool attached;
    bool streaming;
    u8 slot_id;
    u8 volume_pct; // 0..100
    bool muted;
    u32 sample_rate_hz;
    u8 channels;
    u8 bit_resolution;
    UsbAudioDescriptorInfo info;

    // Bounded cyclic FIFO of interleaved stereo S16LE frames `[L0, R0, ...]`.
    u32 read_idx;
    u32 write_idx;
    u32 buffered_frames;
    u64 head_abs; // frames that ever left the ring, played or dropped: the position of read_idx
    u64 frames_pushed;
    u64 frames_popped;
    u32 overrun_count;
    u32 underrun_count;
    i16 pcm_ring[kUsbAudioRingFrames * 2u];

    // UAC 2.0 live control state: parsed clock ranges, Feature Unit Q8.8
    // volume range, staged EP0 control transfer requests, and live
    // isochronous packet pacer synchronized with `sample_rate_hz`.
    UsbAudioClockRangeList clock_ranges;
    i16 volume_min_q8_8;
    i16 volume_max_q8_8;
    u16 volume_res_q8_8;
    i16 volume_q8_8;
    UsbAudioControlRequest last_volume_req;
    UsbAudioControlRequest last_mute_req;
    UsbAudioControlRequest last_rate_req;
    u32 control_requests_staged;
    UsbAudioIsochPacer isoch_pacer;

    // Isochronous playback drain state (usb_audio_isoch.cpp). A registered
    // device is an audible output only while `isoch_drain_online` is true.
    bool isoch_drain_online;
    u64 isoch_packets_filled;
    u64 isoch_underrun_frames;
};

/// Parse a USB Configuration descriptor tree for UAC 1.0 / UAC 2.0 Audio
/// Control (Header, Input/Output Terminals, Feature Unit, Clock Source 0x0A,
/// Clock Selector 0x0B) and Audio Streaming (AS_GENERAL, Type-I FORMAT_TYPE,
/// Isochronous IN/OUT endpoints). Rejects truncated or malformed descriptor
/// chains cleanly.
bool UsbAudioParseConfigDescriptor(const u8* buf, u32 len, UsbAudioDescriptorInfo* out);

/// True iff `vendor_id` is a known Realtek ALC4080 / ALC4082 motherboard USB
/// Audio 2.0 OEM vendor ID (Realtek 0x0BDA, ASUS 0x0B05, MSI 0x0DB0/0x1462,
/// Gigabyte 0x0414).
inline constexpr bool UsbAudioIsAlc4080Vendor(u16 vendor_id)
{
    return vendor_id == kUsbVidRealtek || vendor_id == kUsbVidAsus || vendor_id == kUsbVidMsi ||
           vendor_id == kUsbVidMsiAlt || vendor_id == kUsbVidGigabyte;
}

/// True iff `(vendor_id, product_id)` matches a known Realtek ALC4080/4082
/// onboard USB Audio 2.0 bridge (AM5 / Intel 600-800 series motherboards).
bool UsbAudioIsKnownAlc4080Device(u16 vendor_id, u16 product_id);

/// Lookup helpers over a parsed `UsbAudioDescriptorInfo`.
const UsbAudioTerminal* UsbAudioFindTerminal(const UsbAudioDescriptorInfo& info, u8 terminal_id);
const UsbAudioClockSource* UsbAudioFindClockSource(const UsbAudioDescriptorInfo& info, u8 clock_id);
const UsbAudioClockSelector* UsbAudioFindClockSelector(const UsbAudioDescriptorInfo& info, u8 selector_id);

/// Resolve a UAC 2.0 `bCSourceID` (which on Realtek ALC4080 often references a
/// Clock Selector 0x0B rather than a Clock Source 0x0A directly) to its
/// underlying Clock Source ID. Cycle-safe (bounded hops); returns 0 if none.
u8 UsbAudioResolveClockSourceId(const UsbAudioDescriptorInfo& info, u8 clock_entity_id);

/// True iff `fmt` advertises support for `rate_hz` (via continuous range or
/// discrete frequency list).
bool UsbAudioFormatSupportsRate(const UsbAudioFormatDesc& fmt, u32 rate_hz);

/// Pick the best supported sample rate from `fmt`, preferring `preferred_hz`
/// (default 48000 Hz), then 44100 Hz, then the first advertised rate.
u32 UsbAudioSelectBestRate(const UsbAudioFormatDesc& fmt, u32 preferred_hz = 48000u);

/// Reset a `UsbAudioDevice` instance to a clean detached state.
void UsbAudioDeviceReset(UsbAudioDevice* dev);

/// Bind `dev` to xHCI `slot_id` using a parsed `UsbAudioDescriptorInfo`.
/// Requires at least one valid playback or capture format descriptor.
bool UsbAudioDeviceAttach(UsbAudioDevice* dev, u8 slot_id, const UsbAudioDescriptorInfo& info);

/// Detach `dev`, clearing streaming/ring state cleanly.
void UsbAudioDeviceDetach(UsbAudioDevice* dev);

/// Push `frame_count` interleaved S16LE stereo frames into `dev`'s bounded
/// output ring, applying `dev->volume_pct` and `dev->muted`. When the ring
/// fills, drops the oldest unread frames and increments `overrun_count` so
/// playback stays bounded without blocking. Returns frames accepted.
u32 UsbAudioPushPcmS16Stereo(UsbAudioDevice* dev, const i16* samples, u32 frame_count);

/// Push `frame_count` interleaved S16LE stereo frames into `dev`'s bounded
/// output ring using an explicit per-call `volume_pct` (0..100, clamped) and
/// `muted` flag without mutating `dev->volume_pct` or `dev->muted`.
u32 UsbAudioPushPcmS16StereoScaled(UsbAudioDevice* dev, const i16* samples, u32 frame_count, u8 volume_pct, bool muted);

/// Pop up to `max_frames` interleaved S16LE stereo frames from `dev`'s output
/// ring (consumed by the isochronous transfer pump or host verification).
u32 UsbAudioPopPcmS16Stereo(UsbAudioDevice* dev, i16* out_samples, u32 max_frames);

/// Number of unread stereo frames currently buffered in `dev`.
u32 UsbAudioAvailableFrames(const UsbAudioDevice* dev);

/// Set/query software/Feature-Unit master volume (0..100, clamped) and mute.
bool UsbAudioSetVolume(UsbAudioDevice* dev, u8 volume_pct);
u8 UsbAudioGetVolume(const UsbAudioDevice* dev);
bool UsbAudioSetMute(UsbAudioDevice* dev, bool muted);
bool UsbAudioIsMuted(const UsbAudioDevice* dev);

// -------------------------------------------------------------------
// Global USB Audio device registry (consumed by xHCI hotplug + audio_backend).
// -------------------------------------------------------------------

/// Parse a raw USB Configuration descriptor for `slot_id` and register it if
/// it exposes a valid UAC 1.0/2.0 audio function.
bool UsbAudioAttachFromConfig(u8 slot_id, const u8* cfg_buf, u32 cfg_len);

/// Detach any registered USB Audio device bound to xHCI `slot_id`.
bool UsbAudioDetachSlot(u8 slot_id);

/// Number of currently attached USB Audio devices.
u32 UsbAudioDeviceCount();

/// True iff the primary attached USB Audio device exposes a playback stream
/// AND its isochronous OUT drain (usb_audio_isoch.cpp) is online.
bool UsbAudioHasActiveOutput();

/// Playback isochronous endpoint metadata for a registered USB Audio slot.
struct UsbAudioIsochEndpointInfo
{
    u8 ep_addr;       // isochronous OUT bEndpointAddress
    u16 w_max_packet; // raw wMaxPacketSize (bits 12:11 = HS extra transactions)
    u8 b_interval;    // raw bInterval
    u8 as_iface;      // AudioStreaming interface number
    u8 alt_setting;   // streaming alternate setting carrying the endpoint
    u32 sample_rate_hz;
    bool s16_stereo; // alt is 2 channels x 2-byte subslots (the PCM ring format)
};

/// Lock-protected value snapshot of the primary attached USB Audio device's
/// playback capabilities (avoids raw UsbAudioDevice* dereferences outside
/// g_usb_audio_lock).
struct UsbAudioPrimaryInfo
{
    bool attached;
    bool isoch_drain_online;
    u8 slot_id;
    u32 sample_rate_hz;
    u8 channels;
    u8 bit_resolution;
    UsbAudioVersion version;
    bool has_volume;
    bool has_mute;
    bool has_uac2_clock;
};

/// Populate `*out` with a lock-protected snapshot of the primary attached
/// playback-capable USB Audio device. Returns false when none is attached.
bool UsbAudioPrimaryGetInfo(UsbAudioPrimaryInfo* out);

/// Slot ID of the primary attached playback-capable USB Audio device under
/// the registry lock, or 0 when none is attached.
u8 UsbAudioPrimarySlot();

/// Snapshot playback isochronous endpoint metadata for `slot_id`.
bool UsbAudioPlaybackEndpoint(u8 slot_id, UsbAudioIsochEndpointInfo* out);

/// Mark the isochronous playback drain of `slot_id` online / offline. Only a
/// device whose drain is online counts as an audible output. Returns false if
/// no device is registered on `slot_id`.
bool UsbAudioSetIsochDrainOnline(u8 slot_id, bool online);

/// Fill one isochronous OUT packet for `slot_id` covering `interval_us` of
/// audio using the device's `UsbAudioIsochPacer`: pops S16LE stereo frames
/// from the PCM ring, zero-fills any shortfall, and clamps to `out_cap / 4`
/// frames rather than failing on a tight MPS. Returns bytes written, or 0
/// when no device is attached or `out_cap < 4`.
u32 UsbAudioIsochFillPacket(u8 slot_id, u8* out, u32 out_cap, u32 interval_us);

/// Read cumulative isochronous drain counters for `slot_id`.
bool UsbAudioIsochStats(u8 slot_id, u64* out_packets_filled, u64* out_underrun_frames);

/// Primary attached USB Audio device (first attached output-capable device),
/// or nullptr when none is connected.
UsbAudioDevice* UsbAudioPrimaryDevice();

/// Convenience wrappers operating on the primary USB Audio output device.
/// Unlike the per-device calls above, these two take only the frames that fit
/// into the ring and return how many that were; the caller tries the rest again
/// once the device has played some.
/// They append: what separate callers push is played one after the other. The
/// writers of the audio mixer use UsbAudioPrimaryMixPcmS16Stereo below instead.
u32 UsbAudioPrimaryPushPcmS16Stereo(const i16* samples, u32 frame_count);
u32 UsbAudioPrimaryPushPcmS16StereoScaled(const i16* samples, u32 frame_count, u8 volume_pct, bool muted);
/// Mix frames into the primary device's ring at `*cursor`, one writer's own
/// position on the `head_abs` time line, and move it on. A cursor that has been
/// overtaken, or that belongs to an earlier device, starts at the head. Takes
/// only what fits (never drops queued sound) and returns that count. The caller
/// serialises the writers of one cursor.
u32 UsbAudioPrimaryMixPcmS16Stereo(u64* cursor, const i16* samples, u32 frame_count, u8 volume_pct, bool muted);
/// Frames between the primary device's head and `cursor`: what this writer has
/// queued and not been heard of yet. 0 when there is no device.
u32 UsbAudioPrimaryQueuedFrames(u64 cursor);
void UsbAudioPrimarySetVolume(u8 volume_pct);
void UsbAudioPrimarySetMute(bool muted);
void UsbAudioPrimaryClearRing();

/// Live UAC 2.0 control request builders operating on a `UsbAudioDevice`.
/// Maps percentage `[0..100]` to Q8.8 dB clamped to the device's volume range
/// and builds `FU_VOLUME_CONTROL` / `FU_MUTE_CONTROL` / `CS_SAM_FREQ_CONTROL`
/// `SET CUR` control-transfer requests.
bool UsbAudioBuildSetVolumeRequest(const UsbAudioDevice* dev, u8 volume_pct, UsbAudioControlRequest* out_req,
                                   u8 channel = 0u, i16* out_vol_q8_8 = nullptr);
bool UsbAudioBuildSetMuteRequest(const UsbAudioDevice* dev, bool muted, UsbAudioControlRequest* out_req,
                                 u8 channel = 0u);
bool UsbAudioBuildSetSampleRateRequest(const UsbAudioDevice* dev, u32 sample_rate_hz, UsbAudioControlRequest* out_req);

/// Parse and cache a UAC 2.0 `CS_SAM_FREQ_CONTROL` `RANGE` or
/// `FU_VOLUME_CONTROL` `RANGE` response block on `dev`.
bool UsbAudioApplyClockFreqRange(UsbAudioDevice* dev, const u8* range_buf, u32 len);
bool UsbAudioApplyVolumeRange(UsbAudioDevice* dev, const u8* range_buf, u32 len);

/// Request a sample rate on `dev`, clamping/selecting the closest supported
/// rate from `dev->clock_ranges` (or format descriptor), staging a UAC 2.0
/// `CS_SAM_FREQ_CONTROL` `SET CUR` request, and re-synchronizing
/// `dev->isoch_pacer`. Writes the actually applied rate to `*out_applied_rate_hz`.
bool UsbAudioSetSampleRate(UsbAudioDevice* dev, u32 requested_rate_hz, u32* out_applied_rate_hz = nullptr);

/// Plan the next isochronous packet for `dev` against its live ring watermark
/// and apply asynchronous feedback samples to `dev->isoch_pacer`.
bool UsbAudioPlanIsochPacket(UsbAudioDevice* dev, UsbAudioIsochPacketPlan* out_plan);
bool UsbAudioApplyIsochFeedback(UsbAudioDevice* dev, const u8* fb_bytes, u32 fb_len);

/// Lock-protected primary-device UAC 2.0 control & isoch-pacer helpers.
bool UsbAudioPrimarySetSampleRate(u32 requested_rate_hz, u32* out_applied_rate_hz = nullptr);
bool UsbAudioPrimaryApplyClockFreqRange(const u8* range_buf, u32 len);
bool UsbAudioPrimaryApplyVolumeRange(const u8* range_buf, u32 len);
bool UsbAudioPrimaryPlanIsochPacket(UsbAudioIsochPacketPlan* out_plan);
bool UsbAudioPrimaryApplyIsochFeedback(const u8* fb_bytes, u32 fb_len);
bool UsbAudioPrimaryGetLastControlRequests(UsbAudioControlRequest* out_vol, UsbAudioControlRequest* out_mute,
                                           UsbAudioControlRequest* out_rate);
void UsbAudioResetAll();

/// Boot-time and hosted self-test exercising UAC1 + UAC2 descriptor parsing,
/// Feature Unit mute/volume discovery, sample-rate selection, bounded ring
/// push/pop/wrap/overrun, and attach/detach lifecycle.
void UsbAudioSelfTest();

// -------------------------------------------------------------------
// UAC 2.0 Clock Control, Feature Unit Q8.8 Volume/Mute, & Isoch Pacer.
// -------------------------------------------------------------------

/// Build `SET CUR` for `CS_SAM_FREQ_CONTROL` (4-byte LE sample rate in Hz).
bool UsbAudioBuildClockFreqSetCur(u8 control_iface, u8 clock_source_id, u32 sample_rate_hz,
                                  UsbAudioSetupPacket* out_setup, u8 out_payload[4]);

/// Build `GET CUR` for `CS_SAM_FREQ_CONTROL` (expects 4-byte LE response).
bool UsbAudioBuildClockFreqGetCur(u8 control_iface, u8 clock_source_id, UsbAudioSetupPacket* out_setup);

/// Decode a 4-byte LE `CS_SAM_FREQ_CONTROL` `CUR` response. Rejects 0 Hz.
bool UsbAudioDecodeClockFreqCur(const u8* payload, u32 len, u32* out_rate_hz);

/// Build `GET RANGE` for `CS_SAM_FREQ_CONTROL` (Layout 3 sub-range block).
bool UsbAudioBuildClockFreqGetRange(u8 control_iface, u8 clock_source_id, u16 max_len, UsbAudioSetupPacket* out_setup);

/// Parse a UAC 2.0 `CS_SAM_FREQ_CONTROL` `RANGE` Layout-3 parameter block
/// fail-closed with zero OOB reads.
bool UsbAudioParseClockFreqRange(const u8* buf, u32 len, UsbAudioClockRangeList* out);

/// Return the closest supported sample rate to `target_hz` from a parsed
/// `UsbAudioClockRangeList` (returns 0 if `list` is invalid/empty).
u32 UsbAudioClockRangeSelectClosest(const UsbAudioClockRangeList& list, u32 target_hz);

/// Parse a `CS_SAM_FREQ_CONTROL` `RANGE` block and return the closest
/// supported rate to `target_hz` in `*out_best_hz`.
bool UsbAudioParseClockFreqRangeAndSelect(const u8* buf, u32 len, u32 target_hz, u32* out_best_hz);

/// Build `GET CUR` for `CS_CLOCK_VALID_CONTROL` (expects 1-byte boolean).
bool UsbAudioBuildClockValidGetCur(u8 control_iface, u8 clock_source_id, UsbAudioSetupPacket* out_setup);

/// Decode a 1-byte `CS_CLOCK_VALID_CONTROL` `CUR` response (`0`=invalid, `1`=valid).
bool UsbAudioDecodeClockValidCur(const u8* payload, u32 len, bool* out_valid);

/// Build `SET CUR` for `CX_CLOCK_SELECTOR_CONTROL` (1-based input pin index).
bool UsbAudioBuildClockSelectorSetCur(u8 control_iface, u8 clock_selector_id, u8 pin_index_1based,
                                      UsbAudioSetupPacket* out_setup, u8 out_payload[1]);

/// Encode millidecibels (e.g. `-6000` = `-6.0 dB`) into UAC 2.0 Q8.8 (1/256 dB)
/// with safe clamping to `[kUac2VolMinDbQ8_8, kUac2VolMaxDbQ8_8]`.
i16 UsbAudioEncodeVolumeQ8_8(i32 db_milli);

/// Decode UAC 2.0 Q8.8 volume (1/256 dB) to millidecibels (returns `-128000`
/// for `kUac2VolSilenceQ8_8`).
i32 UsbAudioDecodeVolumeMilliDb(i16 vol_q8_8);

/// Clamp a Q8.8 volume value safely to `[min_q8_8, max_q8_8]` and snap to the
/// nearest `res_q8_8` step when `res_q8_8 > 0`.
i16 UsbAudioClampVolumeQ8_8(i16 vol_q8_8, i16 min_q8_8, i16 max_q8_8, u16 res_q8_8 = 0u);

/// Map percentage `[0..100]` (clamped) linearly into `[min_q8_8, max_q8_8]`
/// with optional `res_q8_8` step snapping.
i16 UsbAudioPercentToVolumeQ8_8(u8 volume_pct, i16 min_q8_8, i16 max_q8_8, u16 res_q8_8 = 0u);

/// Build `SET CUR` / `GET CUR` for Feature Unit `FU_MUTE_CONTROL` (1 byte).
bool UsbAudioBuildFeatureMuteSetCur(u8 control_iface, u8 feature_unit_id, u8 channel, bool muted,
                                    UsbAudioSetupPacket* out_setup, u8 out_payload[1]);
bool UsbAudioBuildFeatureMuteGetCur(u8 control_iface, u8 feature_unit_id, u8 channel, UsbAudioSetupPacket* out_setup);

/// Build `SET CUR` / `GET CUR` / `GET RANGE` for `FU_VOLUME_CONTROL` (Q8.8).
bool UsbAudioBuildFeatureVolumeSetCur(u8 control_iface, u8 feature_unit_id, u8 channel, i16 vol_q8_8, i16 min_q8_8,
                                      i16 max_q8_8, u16 res_q8_8, UsbAudioSetupPacket* out_setup, u8 out_payload[2]);
bool UsbAudioBuildFeatureVolumeGetCur(u8 control_iface, u8 feature_unit_id, u8 channel, UsbAudioSetupPacket* out_setup);
bool UsbAudioBuildFeatureVolumeGetRange(u8 control_iface, u8 feature_unit_id, u8 channel, u16 max_len,
                                        UsbAudioSetupPacket* out_setup);

/// Parse a UAC 2.0 Layout-2 `FU_VOLUME_CONTROL` `RANGE` block (min/max/res).
bool UsbAudioParseFeatureVolumeRange(const u8* buf, u32 len, i16* out_min_q8_8, i16* out_max_q8_8, u16* out_res_q8_8);

/// Initialize an isochronous frame/microframe pacer for Full-Speed (1000 Hz,
/// `10.14` feedback) or High-Speed (8000 Hz, `16.16` feedback).
bool UsbAudioIsochPacerInit(UsbAudioIsochPacer* pacer, UsbAudioIsochSpeed speed, u32 sample_rate_hz, u8 channels,
                            u8 bytes_per_sample, u16 ep_max_packet_bytes = 0u);

/// Decode USB 2.0 Full-Speed `10.14` (3-byte LE) feedback into Q16.16.
bool UsbAudioIsochDecodeFeedback10_14(const u8* buf, u32 len, u32* out_q16_16);

/// Decode USB 2.0 High-Speed `16.16` (4-byte LE) feedback into Q16.16.
bool UsbAudioIsochDecodeFeedback16_16(const u8* buf, u32 len, u32* out_q16_16);

/// Apply an asynchronous feedback endpoint sample (`10.14` for FS, `16.16` for
/// HS) to `pacer`, rejecting out-of-band (±5%) or truncated feedback fail-closed.
bool UsbAudioIsochApplyFeedback(UsbAudioIsochPacer* pacer, const u8* fb_bytes, u32 fb_len);

/// Plan the exact frame & byte count for the next isochronous packet, applying
/// ring watermark underrun/overrun protection when `ring_capacity_frames > 0`.
bool UsbAudioIsochPlanPacket(UsbAudioIsochPacer* pacer, u32 ring_buffered_frames, u32 ring_capacity_frames,
                             UsbAudioIsochPacketPlan* out_plan);

} // namespace duetos::drivers::usb
