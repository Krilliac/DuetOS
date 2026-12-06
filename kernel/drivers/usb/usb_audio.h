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
inline constexpr u8 kUsbDescTypeCsInterface = 0x24u;
inline constexpr u8 kUsbDescTypeCsEndpoint = 0x25u;

// Audio Control (AC) class-specific interface descriptor subtypes.
inline constexpr u8 kUacAcHeader = 0x01u;
inline constexpr u8 kUacAcInputTerminal = 0x02u;
inline constexpr u8 kUacAcOutputTerminal = 0x03u;
inline constexpr u8 kUacAcFeatureUnit = 0x06u;
inline constexpr u8 kUacAcClockSource = 0x0Au; // UAC 2.0

// Audio Streaming (AS) class-specific interface descriptor subtypes.
inline constexpr u8 kUacAsGeneral = 0x01u;
inline constexpr u8 kUacAsFormatType = 0x02u;
inline constexpr u8 kUacFormatTypeI = 0x01u;
inline constexpr u16 kUacFormatTagPcm = 0x0001u;

// Common USB Audio terminal types.
inline constexpr u16 kUacTermUsbStreaming = 0x0101u;
inline constexpr u16 kUacTermMicrophone = 0x0201u;
inline constexpr u16 kUacTermSpeaker = 0x0301u;
inline constexpr u16 kUacTermHeadphones = 0x0302u;
inline constexpr u16 kUacTermHeadset = 0x0402u;

inline constexpr u32 kUsbAudioMaxTerminals = 8u;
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
    u8 bit_resolution; // 16 or 24 bits
    u8 subslot_bytes;  // 2, 3, or 4 bytes per sample slot
    u8 terminal_link;
    bool continuous_rates;
    u32 min_sample_rate_hz;
    u32 max_sample_rate_hz;
    u8 discrete_rate_count;
    u32 discrete_rates_hz[kUsbAudioMaxDiscreteRates];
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
/// Control (Header, Input/Output Terminals, Feature Unit, Clock Source) and
/// Audio Streaming (AS_GENERAL, Type-I FORMAT_TYPE, Isochronous IN/OUT
/// endpoints). Rejects truncated or malformed descriptor chains cleanly.
bool UsbAudioParseConfigDescriptor(const u8* buf, u32 len, UsbAudioDescriptorInfo* out);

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
