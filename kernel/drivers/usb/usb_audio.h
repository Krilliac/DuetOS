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
inline constexpr u32 kUsbAudioMaxDevices = 4u;
inline constexpr u32 kUsbAudioRingFrames = 1024u; // 1024 stereo S16 frames = 4096 B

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
    u64 frames_pushed;
    u64 frames_popped;
    u32 overrun_count;
    u32 underrun_count;
    i16 pcm_ring[kUsbAudioRingFrames * 2u];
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

/// True iff at least one attached USB Audio device exposes a playback stream.
bool UsbAudioHasActiveOutput();

/// Primary attached USB Audio device (first attached output-capable device),
/// or nullptr when none is connected.
UsbAudioDevice* UsbAudioPrimaryDevice();

/// Convenience wrappers operating on the primary USB Audio output device.
u32 UsbAudioPrimaryPushPcmS16Stereo(const i16* samples, u32 frame_count);
u32 UsbAudioPrimaryPushPcmS16StereoScaled(const i16* samples, u32 frame_count, u8 volume_pct, bool muted);
void UsbAudioPrimarySetVolume(u8 volume_pct);
void UsbAudioPrimarySetMute(bool muted);
void UsbAudioPrimaryClearRing();

/// Boot-time and hosted self-test exercising UAC1 + UAC2 descriptor parsing,
/// Feature Unit mute/volume discovery, sample-rate selection, bounded ring
/// push/pop/wrap/overrun, and attach/detach lifecycle.
void UsbAudioSelfTest();

} // namespace duetos::drivers::usb
