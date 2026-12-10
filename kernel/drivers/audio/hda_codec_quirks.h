#pragma once

#include "drivers/audio/audio.h"
#include "drivers/audio/hda_jack.h"
#include "util/types.h"

/*
 * DuetOS — HDA multi-controller prioritization, commodity codec quirk table,
 * EAPD/VREF/pin-control computation, and jack-sense output/input routing.
 *
 * Freestanding header-only module (no MMIO, no globals, no kernel-only deps)
 * so both `kernel/drivers/audio/hda.cpp` and hosted Clang-18 / MSVC unit
 * tests exercise the exact same selection and routing rules.
 *
 * Motivation (real desktop hardware):
 *   1. PCI enumeration frequently discovers discrete GPU HDMI/DP HDA
 *      controllers (AMD/ATI `0x1002`, NVIDIA `0x10DE`, e.g. RX 9060 XT or
 *      RTX 5070 Ti) BEFORE motherboard onboard analog HDA controllers
 *      (Intel PCH `0x8086`, AMD FCH/SoC `0x1022`). `HdaSelectPreferredController`
 *      ranks onboard analog controllers ahead of GPU HDMI/DP controllers.
 *   2. Realtek ALC887/892/897/1150/1200/1220, Conexant, and Cirrus analog
 *      codecs require explicit D0 power-up, EAPD assertion (`SET_EAPD_BTLENABLE`
 *      verb `0x70C` bit 1) on speaker/headphone pins, HP amp + VREF pin widget
 *      control, amp unmuting, and `GET_PIN_SENSE` bit-31 jack-sense routing.
 *   3. Unconnected GPU HDMI/DP digital audio codecs must be classified and
 *      skipped cleanly without wedging verb polling or hijacking analog audio.
 */

namespace duetos::drivers::audio::hda
{

// ---------------------------------------------------------------------------
// HDA verb & parameter constants (Intel HDA Spec rev 1.0a §7.3).
// ---------------------------------------------------------------------------

inline constexpr u32 kHdaVerbSetConnectionSelect = 0x701u;
inline constexpr u32 kHdaVerbSetPowerState = 0x705u;
inline constexpr u32 kHdaVerbGetPowerState = 0xF05u;
inline constexpr u32 kHdaVerbSetConverterStream = 0x706u;
inline constexpr u32 kHdaVerbSetPinWidgetControl = 0x707u;
inline constexpr u32 kHdaVerbGetPinWidgetControl = 0xF07u;
inline constexpr u32 kHdaVerbSetEapdBtlEnable = 0x70Cu;
inline constexpr u32 kHdaVerbGetEapdBtlEnable = 0xF0Cu;

inline constexpr u32 kHdaParamPinCaps = 0x0Cu;

// Power states for SET_POWER_STATE (verb 0x705).
inline constexpr u8 kHdaPowerStateD0 = 0x00u;

// SET_EAPD_BTLENABLE (verb 0x70C) payload bits (§7.3.3.16).
inline constexpr u8 kHdaEapdBtlBit = 1u << 0; // BTL enable
inline constexpr u8 kHdaEapdBit = 1u << 1;    // EAPD enable (bit 1 = 0x02)
inline constexpr u8 kHdaEapdLrSwap = 1u << 2; // L-R swap

// Pin Capabilities (GET_PARAMETER 0x0C, §7.3.4.9).
inline constexpr u32 kHdaPinCapPresenceDetect = 1u << 2;
inline constexpr u32 kHdaPinCapHpDrive = 1u << 3;
inline constexpr u32 kHdaPinCapOut = 1u << 4;
inline constexpr u32 kHdaPinCapIn = 1u << 5;
inline constexpr u32 kHdaPinCapVrefHiz = 1u << 8;
inline constexpr u32 kHdaPinCapVref50 = 1u << 9;
inline constexpr u32 kHdaPinCapVrefGnd = 1u << 10;
inline constexpr u32 kHdaPinCapVref80 = 1u << 12;
inline constexpr u32 kHdaPinCapVref100 = 1u << 13;
inline constexpr u32 kHdaPinCapEapd = 1u << 16;

// SET_PIN_WIDGET_CONTROL (verb 0x707) payload bits (§7.3.3.13).
inline constexpr u8 kHdaPinCtlVrefHiz = 0x00u;
inline constexpr u8 kHdaPinCtlVref50 = 0x01u;
inline constexpr u8 kHdaPinCtlVrefGnd = 0x02u;
inline constexpr u8 kHdaPinCtlVref80 = 0x04u;
inline constexpr u8 kHdaPinCtlVref100 = 0x05u;
inline constexpr u8 kHdaPinCtlInEnable = 0x20u;
inline constexpr u8 kHdaPinCtlOutEnable = 0x40u;
inline constexpr u8 kHdaPinCtlHpEnable = 0x80u;

// ---------------------------------------------------------------------------
// Multi-controller PCI classification & prioritization.
// ---------------------------------------------------------------------------

inline constexpr u16 kPciVendorAtiAmdGpu = 0x1002u; // AMD/ATI Radeon GPU HDMI/DP HDA
inline constexpr u16 kPciVendorAmdFch = 0x1022u;    // AMD FCH / Ryzen SoC onboard analog HDA
inline constexpr u16 kPciVendorNvidia = 0x10DEu;    // NVIDIA GeForce/RTX GPU HDMI/DP HDA
inline constexpr u16 kPciVendorIntel = 0x8086u;     // Intel PCH onboard HDA (or discrete Arc HDMI)

inline constexpr u64 kHdaNoControllerIndex = ~0ULL;

enum class HdaControllerClass : u8
{
    Unknown = 0,
    GpuHdmiDp = 1,
    GenericAnalog = 2,
    OnboardAnalog = 3,
};

inline constexpr bool HdaIsIntelDiscreteGpuAudio(u16 device_id)
{
    // Intel Arc Alchemist / Battlemage discrete GPU HDMI/DP HDA device IDs.
    return device_id == 0x4F90u || device_id == 0x4F91u || device_id == 0x4F92u || device_id == 0xE2F7u;
}

/// Classify a PCI HDA controller as onboard analog PCH/FCH, generic analog, or
/// GPU HDMI/DP digital audio.
inline constexpr HdaControllerClass HdaClassifyController(u16 vendor_id, u16 device_id)
{
    if (vendor_id == 0x0000u || vendor_id == 0xFFFFu)
        return HdaControllerClass::Unknown;
    if (vendor_id == kPciVendorAtiAmdGpu || vendor_id == kPciVendorNvidia)
        return HdaControllerClass::GpuHdmiDp;
    if (vendor_id == kPciVendorIntel)
    {
        if (HdaIsIntelDiscreteGpuAudio(device_id))
            return HdaControllerClass::GpuHdmiDp;
        return HdaControllerClass::OnboardAnalog;
    }
    if (vendor_id == kPciVendorAmdFch)
        return HdaControllerClass::OnboardAnalog;
    return HdaControllerClass::GenericAnalog;
}

inline constexpr const char* HdaControllerClassName(HdaControllerClass c)
{
    switch (c)
    {
    case HdaControllerClass::OnboardAnalog:
        return "onboard-analog";
    case HdaControllerClass::GenericAnalog:
        return "generic-analog";
    case HdaControllerClass::GpuHdmiDp:
        return "gpu-hdmi-dp";
    case HdaControllerClass::Unknown:
        break;
    }
    return "unknown";
}

/// Rank a candidate PCI HDA controller. Higher score wins.
/// Onboard Intel PCH / AMD FCH analog HDA always outranks discrete GPU HDMI/DP
/// controllers (RX 9060 XT / RTX 5070 Ti).
inline constexpr u32 HdaControllerPriority(u16 vendor_id, u16 device_id, u8 bus)
{
    const HdaControllerClass cls = HdaClassifyController(vendor_id, device_id);
    switch (cls)
    {
    case HdaControllerClass::OnboardAnalog:
        // On Intel platforms with both PCH (bus 0) and a discrete Intel HDA
        // endpoint on a higher bus, prefer bus 0. AMD Ryzen FCH HDA lives on
        // an internal PCIe root bus (bus > 0), so do not penalize AMD FCH.
        if (vendor_id == kPciVendorIntel && bus == 0u)
            return 310u;
        return 300u;
    case HdaControllerClass::GenericAnalog:
        return 200u;
    case HdaControllerClass::GpuHdmiDp:
        return 100u;
    case HdaControllerClass::Unknown:
        break;
    }
    return 0u;
}

/// Select the preferred HDA controller index from `controllers[0..count-1]`.
/// Prefers onboard analog PCH/FCH HDA (`0x8086`/`0x1022`) over GPU HDMI/DP
/// controllers (`0x1002`/`0x10DE`), falling back to GPU HDMI/DP only when no
/// analog controller is present.
///
/// When `require_mmio` is true, controllers with `mmio_virt == nullptr` are
/// ineligible; when false (host unit tests), mapped controllers still break
/// ties ahead of unmapped ones. Returns `kHdaNoControllerIndex` if none match.
inline constexpr u64 HdaSelectPreferredController(const AudioControllerInfo* controllers, u64 count,
                                                  bool require_mmio = false)
{
    if (controllers == nullptr || count == 0ULL)
        return kHdaNoControllerIndex;

    u64 best_idx = kHdaNoControllerIndex;
    u32 best_score = 0u;
    bool best_mapped = false;

    for (u64 i = 0ULL; i < count; ++i)
    {
        const AudioControllerInfo& c = controllers[i];
        if (c.kind != AudioKind::Hda)
            continue;
        const bool mapped = (c.mmio_virt != nullptr);
        if (require_mmio && !mapped)
            continue;

        const u32 score = HdaControllerPriority(c.vendor_id, c.device_id, c.bus);
        if (score == 0u)
            continue;

        if (best_idx == kHdaNoControllerIndex || score > best_score || (score == best_score && mapped && !best_mapped))
        {
            best_idx = i;
            best_score = score;
            best_mapped = mapped;
        }
    }
    return best_idx;
}

// ---------------------------------------------------------------------------
// Commodity HDA codec quirk table (Realtek, Conexant, Cirrus, GPU HDMI/DP).
// ---------------------------------------------------------------------------

inline constexpr u16 kHdaCodecVendorCirrus = 0x1013u;
inline constexpr u16 kHdaCodecVendorAtiAmd = 0x1002u;
inline constexpr u16 kHdaCodecVendorNvidia = 0x10DEu;
inline constexpr u16 kHdaCodecVendorRealtek = 0x10ECu;
inline constexpr u16 kHdaCodecVendorConexant = 0x14F1u;
inline constexpr u16 kHdaCodecVendorIntel = 0x8086u;
inline constexpr u16 kHdaCodecVendorIdt = 0x111Du;      // IDT (ex-SigmaTel) 92HDxx
inline constexpr u16 kHdaCodecVendorSigmatel = 0x8384u; // SigmaTel STAC9xxx
inline constexpr u16 kHdaCodecVendorQemu = 0x1AF4u;     // QEMU hda-output / hda-duplex / hda-micro

inline constexpr u32 kHdaQuirkNone = 0u;
inline constexpr u32 kHdaQuirkEapdEnable = 1u << 0;          // SET_EAPD_BTLENABLE (0x70C) bit 1
inline constexpr u32 kHdaQuirkHpAmpEnable = 1u << 1;         // SET_PIN_WIDGET_CONTROL HP_EN (bit 7)
inline constexpr u32 kHdaQuirkMicVref80 = 1u << 2;           // 80% VREF bias on MicIn pin
inline constexpr u32 kHdaQuirkMicVref50 = 1u << 3;           // 50% VREF bias on MicIn pin
inline constexpr u32 kHdaQuirkPowerUpD0 = 1u << 4;           // Explicit SET_POWER_STATE(D0) on AFG/widgets
inline constexpr u32 kHdaQuirkHdmiDigitalOnly = 1u << 5;     // GPU HDMI/DP digital codec
inline constexpr u32 kHdaQuirkJackSenseAutoSwitch = 1u << 6; // Prefer plugged HpOut over Speaker
inline constexpr u32 kHdaQuirkExplicitUnmutePins = 1u << 7;  // Explicitly unmute DAC/ADC and Pin amps

inline constexpr u32 kHdaRealtekAnalogFlags = kHdaQuirkEapdEnable | kHdaQuirkHpAmpEnable | kHdaQuirkMicVref80 |
                                              kHdaQuirkPowerUpD0 | kHdaQuirkJackSenseAutoSwitch |
                                              kHdaQuirkExplicitUnmutePins;

inline constexpr u32 kHdaConexantAnalogFlags = kHdaQuirkEapdEnable | kHdaQuirkHpAmpEnable | kHdaQuirkMicVref80 |
                                               kHdaQuirkPowerUpD0 | kHdaQuirkJackSenseAutoSwitch |
                                               kHdaQuirkExplicitUnmutePins;

inline constexpr u32 kHdaCirrusAnalogFlags = kHdaQuirkEapdEnable | kHdaQuirkHpAmpEnable | kHdaQuirkMicVref50 |
                                             kHdaQuirkPowerUpD0 | kHdaQuirkJackSenseAutoSwitch |
                                             kHdaQuirkExplicitUnmutePins;

// IDT / SigmaTel: EAPD is asserted per pin (pin caps bit 16 decides in the
// graph planner); D0 power-up and HP amp like the Realtek parts.
inline constexpr u32 kHdaIdtAnalogFlags = kHdaQuirkEapdEnable | kHdaQuirkHpAmpEnable | kHdaQuirkMicVref80 |
                                          kHdaQuirkPowerUpD0 | kHdaQuirkJackSenseAutoSwitch |
                                          kHdaQuirkExplicitUnmutePins;

// QEMU's emulated codecs (hw/audio/hda-codec.c) have no EAPD, no power
// control and a single DAC -> line-out pin route; amps are honoured through
// SET_AMP_GAIN_MUTE so they are still unmuted explicitly.
inline constexpr u32 kHdaQemuFlags = kHdaQuirkExplicitUnmutePins;

struct HdaCodecQuirkEntry
{
    u32 codec_vendor_id; // 32-bit HDA vendor/device ID (0xVVVVDDDD)
    const char* name;
    u32 flags;
    u8 default_out_gain; // 7-bit output amp gain index (0..0x7F)
    u8 default_in_gain;  // 7-bit input amp gain index (0..0x7F)
    bool is_hdmi_dp_codec;
};

inline constexpr HdaCodecQuirkEntry kHdaCodecQuirkTable[] = {
    // Realtek desktop & laptop commodity analog codecs (0x10EC*)
    {0x10EC0887u, "Realtek ALC887", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC0888u, "Realtek ALC888", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC0892u, "Realtek ALC892", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC0897u, "Realtek ALC897", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC0900u, "Realtek ALC1150", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC0B00u, "Realtek ALCS1200A", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC1200u, "Realtek ALC1200", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC1168u, "Realtek ALC1220-VB", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC1220u, "Realtek ALC1220", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC0256u, "Realtek ALC256", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC0295u, "Realtek ALC295", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC0255u, "Realtek ALC255", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC0269u, "Realtek ALC269", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC0662u, "Realtek ALC662", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    {0x10EC0883u, "Realtek ALC883", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false},
    // Conexant analog codecs (0x14F1*)
    {0x14F15069u, "Conexant CX20585", kHdaConexantAnalogFlags, 0x40u, 0x20u, false},
    {0x14F1510Fu, "Conexant CX20751/2", kHdaConexantAnalogFlags, 0x40u, 0x20u, false},
    {0x14F15111u, "Conexant CX20753/4", kHdaConexantAnalogFlags, 0x40u, 0x20u, false},
    {0x14F15115u, "Conexant CX20757", kHdaConexantAnalogFlags, 0x40u, 0x20u, false},
    {0x14F12008u, "Conexant CX8200", kHdaConexantAnalogFlags, 0x40u, 0x20u, false},
    // Cirrus Logic analog codecs (0x1013*)
    {0x10134206u, "Cirrus CS4206", kHdaCirrusAnalogFlags, 0x40u, 0x20u, false},
    {0x10134207u, "Cirrus CS4207", kHdaCirrusAnalogFlags, 0x40u, 0x20u, false},
    {0x10134208u, "Cirrus CS4208", kHdaCirrusAnalogFlags, 0x40u, 0x20u, false},
    {0x10138409u, "Cirrus CS8409", kHdaCirrusAnalogFlags, 0x40u, 0x20u, false},
};

/// Look up codec-specific quirks by 32-bit HDA Vendor/Device ID (`0xVVVVDDDD`).
/// Falls back cleanly to vendor-level analog quirks (Realtek/Conexant/Cirrus),
/// GPU HDMI/DP digital classification (NVIDIA/AMD/Intel Display Audio), or a
/// safe generic HDA profile.
inline constexpr HdaCodecQuirkEntry HdaLookupCodecQuirk(u32 codec_vendor_id)
{
    for (u32 i = 0u; i < sizeof(kHdaCodecQuirkTable) / sizeof(kHdaCodecQuirkTable[0]); ++i)
    {
        if (kHdaCodecQuirkTable[i].codec_vendor_id == codec_vendor_id)
            return kHdaCodecQuirkTable[i];
    }

    const u16 vendor = static_cast<u16>((codec_vendor_id >> 16u) & 0xFFFFu);
    const u16 device = static_cast<u16>(codec_vendor_id & 0xFFFFu);

    if (vendor == kHdaCodecVendorRealtek)
        return {codec_vendor_id, "Realtek HDA (generic)", kHdaRealtekAnalogFlags, 0x40u, 0x20u, false};
    if (vendor == kHdaCodecVendorConexant)
        return {codec_vendor_id, "Conexant HDA (generic)", kHdaConexantAnalogFlags, 0x40u, 0x20u, false};
    if (vendor == kHdaCodecVendorCirrus)
        return {codec_vendor_id, "Cirrus HDA (generic)", kHdaCirrusAnalogFlags, 0x40u, 0x20u, false};
    if (vendor == kHdaCodecVendorIdt)
        return {codec_vendor_id, "IDT 92HD (generic)", kHdaIdtAnalogFlags, 0x40u, 0x20u, false};
    if (vendor == kHdaCodecVendorSigmatel)
        return {codec_vendor_id, "SigmaTel STAC (generic)", kHdaIdtAnalogFlags, 0x40u, 0x20u, false};
    if (vendor == kHdaCodecVendorQemu)
        return {codec_vendor_id, "QEMU hda-codec", kHdaQemuFlags, 0x40u, 0x20u, false};

    if (vendor == kHdaCodecVendorNvidia)
        return {codec_vendor_id, "NVIDIA HDMI/DP Audio", kHdaQuirkHdmiDigitalOnly, 0x00u, 0x00u, true};
    if (vendor == kHdaCodecVendorAtiAmd)
        return {codec_vendor_id, "AMD/ATI HDMI/DP Audio", kHdaQuirkHdmiDigitalOnly, 0x00u, 0x00u, true};
    if (vendor == kHdaCodecVendorIntel && (device & 0xFF00u) == 0x2800u)
        return {codec_vendor_id, "Intel Display HDMI/DP Audio", kHdaQuirkHdmiDigitalOnly, 0x00u, 0x00u, true};

    return {
        codec_vendor_id, "Generic HDA", kHdaQuirkPowerUpD0 | kHdaQuirkJackSenseAutoSwitch | kHdaQuirkExplicitUnmutePins,
        0x40u,           0x20u,         false};
}

/// True iff `codec_vendor_id` identifies a GPU or Display HDMI/DP digital-only
/// audio codec.
inline constexpr bool HdaIsGpuHdmiCodec(u32 codec_vendor_id)
{
    return HdaLookupCodecQuirk(codec_vendor_id).is_hdmi_dp_codec;
}

// ---------------------------------------------------------------------------
// EAPD, Pin Widget Control (HP_EN / VREF), and Amp Gain/Mute helpers.
// ---------------------------------------------------------------------------

/// Encode the 16-bit payload for `SET_AMP_GAIN_MUTE` (verb `0x3`).
inline constexpr u16 HdaEncodeAmpGainMute(bool set_output, bool set_input, bool mute, u8 gain, u8 index = 0u)
{
    u16 payload = 0x3000u; // set both Left (bit 13) and Right (bit 12)
    if (set_output)
        payload = static_cast<u16>(payload | 0x8000u);
    if (set_input)
        payload = static_cast<u16>(payload | 0x4000u);
    payload = static_cast<u16>(payload | (static_cast<u16>(index & 0x0Fu) << 8u));
    if (mute)
        payload = static_cast<u16>(payload | 0x0080u);
    payload = static_cast<u16>(payload | static_cast<u16>(gain & 0x7Fu));
    return payload;
}

/// True iff `dev` is a standard analog output pin type.
inline constexpr bool HdaIsAnalogOutputDevice(HdaDefaultDevice dev)
{
    return dev == HdaDefaultDevice::Speaker || dev == HdaDefaultDevice::HpOut || dev == HdaDefaultDevice::LineOut;
}

/// True iff `dev` is a digital output pin type (HDMI/DP or S/PDIF).
inline constexpr bool HdaIsDigitalOutputDevice(HdaDefaultDevice dev)
{
    return dev == HdaDefaultDevice::SpdifOut || dev == HdaDefaultDevice::DigitalOtherOut;
}

/// True iff `dev` is a standard analog capture/input pin type.
inline constexpr bool HdaIsAnalogInputDevice(HdaDefaultDevice dev)
{
    return dev == HdaDefaultDevice::MicIn || dev == HdaDefaultDevice::LineIn || dev == HdaDefaultDevice::Aux;
}

/// Compute `SET_PIN_WIDGET_CONTROL` (verb `0x707`) payload for an output pin.
/// Enables `OUT_EN` (bit 6) and also `HP_EN` (bit 7) on headphone pins when
/// supported by the codec quirk or pin capabilities.
inline constexpr u8 HdaComputeOutputPinControl(HdaDefaultDevice dev, u32 codec_vendor_id, u32 pin_caps = 0u)
{
    u8 ctl = kHdaPinCtlOutEnable;
    const HdaCodecQuirkEntry quirk = HdaLookupCodecQuirk(codec_vendor_id);
    if (dev == HdaDefaultDevice::HpOut &&
        ((quirk.flags & kHdaQuirkHpAmpEnable) != 0u || (pin_caps & kHdaPinCapHpDrive) != 0u))
    {
        ctl = static_cast<u8>(ctl | kHdaPinCtlHpEnable);
    }
    return ctl;
}

/// True iff EAPD (`SET_EAPD_BTLENABLE`, verb `0x70C` bit 1) should be asserted
/// on this output pin to power up the external speaker/headphone amplifier.
inline constexpr bool HdaShouldEnableEapd(HdaDefaultDevice dev, u32 codec_vendor_id, u32 pin_caps = 0u)
{
    if (!HdaIsAnalogOutputDevice(dev))
        return false;
    const HdaCodecQuirkEntry quirk = HdaLookupCodecQuirk(codec_vendor_id);
    if (quirk.is_hdmi_dp_codec)
        return false;
    return ((quirk.flags & kHdaQuirkEapdEnable) != 0u) || ((pin_caps & kHdaPinCapEapd) != 0u);
}

/// Compute the 8-bit payload for `SET_EAPD_BTLENABLE` (verb `0x70C`).
/// Bit 1 (`0x02`) enables the External Amplifier Power Down pin (active-high).
inline constexpr u8 HdaComputeEapdPayload(bool enable_eapd)
{
    return enable_eapd ? kHdaEapdBit : 0x00u;
}

/// Compute `SET_PIN_WIDGET_CONTROL` (verb `0x707`) payload for an input/capture
/// pin. Enables `IN_EN` (bit 5) plus an appropriate electret microphone VREF
/// bias on `MicIn` pins, while leaving VREF at Hi-Z on `LineIn`/`Aux` pins.
inline constexpr u8 HdaComputeInputPinControl(HdaDefaultDevice dev, u32 codec_vendor_id, u32 pin_caps = 0u)
{
    u8 ctl = kHdaPinCtlInEnable;
    if (dev != HdaDefaultDevice::MicIn)
        return ctl;

    const HdaCodecQuirkEntry quirk = HdaLookupCodecQuirk(codec_vendor_id);
    const bool prefer_vref50 = (quirk.flags & kHdaQuirkMicVref50) != 0u;

    if (pin_caps != 0u)
    {
        if (prefer_vref50 && (pin_caps & kHdaPinCapVref50) != 0u)
            return static_cast<u8>(ctl | kHdaPinCtlVref50);
        if ((pin_caps & kHdaPinCapVref80) != 0u)
            return static_cast<u8>(ctl | kHdaPinCtlVref80);
        if ((pin_caps & kHdaPinCapVref50) != 0u)
            return static_cast<u8>(ctl | kHdaPinCtlVref50);
        if ((pin_caps & kHdaPinCapVref100) != 0u)
            return static_cast<u8>(ctl | kHdaPinCtlVref100);
        return ctl;
    }

    if (prefer_vref50)
        return static_cast<u8>(ctl | kHdaPinCtlVref50);
    return static_cast<u8>(ctl | kHdaPinCtlVref80);
}

// ---------------------------------------------------------------------------
// Jack-sense output (headphone-vs-speaker) & input (Mic-In) auto-selection.
// ---------------------------------------------------------------------------

struct HdaPinCandidate
{
    u8 codec_slot;
    u8 pin_node;
    u8 converter_node; // DAC node (output) or ADC node (input)
    u32 codec_vendor_id;
    HdaPinConfigDefault config;
    bool jack_present_known;
    bool jack_present;
    bool eld_valid; // bit 30 of GET_PIN_SENSE for HDMI/DP digital pins
};

/// True iff the pin candidate represents a wired HDMI/DisplayPort digital
/// audio output pin (either on a GPU HDMI/DP codec or a DigitalOtherOut/SpdifOut
/// pin with a physical connection).
inline constexpr bool HdaIsHdmiDpPin(const HdaPinConfigDefault& cfg, u32 codec_vendor_id)
{
    if (cfg.port_connectivity == HdaPortConnectivity::NoPhysicalConn)
        return false;
    if (HdaIsGpuHdmiCodec(codec_vendor_id))
        return HdaIsDigitalOutputDevice(cfg.default_device) || cfg.default_device == HdaDefaultDevice::LineOut;
    return cfg.default_device == HdaDefaultDevice::DigitalOtherOut;
}

/// Select the best connected HDMI/DisplayPort digital output pin from
/// `candidates[0..count-1]`. Requires `jack_present_known && jack_present`
/// (PD=1), prefers pins with `eld_valid == true` (ELDV=1) and `DigitalOtherOut`
/// over S/PDIF, and skips analog or disconnected pins.
/// Returns index in `[0, count)` or `-1` when no connected HDMI/DP sink exists.
inline constexpr i32 HdaSelectHdmiOutputCandidate(const HdaPinCandidate* candidates, u32 count)
{
    if (candidates == nullptr || count == 0u)
        return -1;

    i32 best_idx = -1;
    u32 best_score = 0u;

    for (u32 i = 0u; i < count; ++i)
    {
        const HdaPinCandidate& c = candidates[i];
        if (c.converter_node == 0u || c.pin_node == 0u)
            continue;
        if (!HdaIsHdmiDpPin(c.config, c.codec_vendor_id))
            continue;
        if (!c.jack_present_known || !c.jack_present)
            continue;

        u32 score = c.eld_valid ? 200u : 100u;
        if (c.config.default_device == HdaDefaultDevice::DigitalOtherOut)
            score += 20u;
        if (HdaIsGpuHdmiCodec(c.codec_vendor_id))
            score += 10u;

        if (score > best_score)
        {
            best_score = score;
            best_idx = static_cast<i32>(i);
        }
    }

    return best_idx;
}

/// Select the best output pin from `candidates[0..count-1]` using jack-sense
/// (`GET_PIN_SENSE` bit 31) and codec classification:
///
///   1. Plugged-in analog `HpOut` (jack-sense auto-switch to headphones).
///   2. Plugged-in analog `LineOut` (desktop rear green speaker jack).
///   3. Internal/fixed `Speaker` (or Speaker not known-unplugged).
///   4. Fallback wired analog `Speaker` > `HpOut` > `LineOut` when jack sense
///      is unsupported/unknown (preserves QEMU / v0 bootstrap behavior).
///   5. Last resort: connected GPU HDMI/DP digital output ONLY when
///      `jack_present_known && jack_present`. Unconnected GPU HDMI/DP pins are
///      always skipped.
///
/// Returns index in `[0, count)` or `-1` when no usable output exists.
inline constexpr i32 HdaSelectOutputCandidate(const HdaPinCandidate* candidates, u32 count)
{
    if (candidates == nullptr || count == 0u)
        return -1;

    i32 best_idx = -1;
    u32 best_score = 0u;

    for (u32 i = 0u; i < count; ++i)
    {
        const HdaPinCandidate& c = candidates[i];
        if (c.converter_node == 0u || c.pin_node == 0u)
            continue;
        if (c.config.port_connectivity == HdaPortConnectivity::NoPhysicalConn)
            continue;

        const bool is_hdmi = HdaIsGpuHdmiCodec(c.codec_vendor_id);
        const bool plugged = c.jack_present_known && c.jack_present;
        const bool fixed = (c.config.port_connectivity == HdaPortConnectivity::FixedFunction) ||
                           (c.config.port_connectivity == HdaPortConnectivity::JackAndInternal);
        const HdaDefaultDevice dev = c.config.default_device;

        u32 score = 0u;
        if (is_hdmi || HdaIsDigitalOutputDevice(dev))
        {
            // Never select an unconnected GPU HDMI/DP digital output pin.
            if (plugged && (HdaIsDigitalOutputDevice(dev) || dev == HdaDefaultDevice::LineOut))
                score = 50u;
        }
        else if (dev == HdaDefaultDevice::HpOut)
        {
            if (plugged)
                score = 500u; // Jack-sense auto-switch: plugged headphones win!
            else if (!c.jack_present_known || c.config.jack_detect_override)
                score = 220u;
            else
                score = 120u; // Known unplugged: keep as fallback if nothing else exists
        }
        else if (dev == HdaDefaultDevice::LineOut)
        {
            if (plugged)
                score = 400u; // Desktop rear/front green Line-Out with speakers plugged
            else if (!c.jack_present_known || c.config.jack_detect_override)
                score = 210u;
            else
                score = 110u;
        }
        else if (dev == HdaDefaultDevice::Speaker)
        {
            if (fixed || plugged)
                score = 350u; // Internal/fixed speakers win when headphones are unplugged
            else if (!c.jack_present_known || c.config.jack_detect_override)
                score = 250u;
            else
                score = 130u;
        }

        if (score > best_score)
        {
            best_score = score;
            best_idx = static_cast<i32>(i);
        }
    }

    return best_idx;
}

/// Select the best analog capture/input pin (Mic-In > Line-In > Aux),
/// preferring a plugged-in microphone jack over internal/unplugged pins and
/// skipping `NoPhysicalConn` and GPU HDMI/DP codecs.
/// Returns index in `[0, count)` or `-1` when no usable input exists.
inline constexpr i32 HdaSelectInputCandidate(const HdaPinCandidate* candidates, u32 count)
{
    if (candidates == nullptr || count == 0u)
        return -1;

    i32 best_idx = -1;
    u32 best_score = 0u;

    for (u32 i = 0u; i < count; ++i)
    {
        const HdaPinCandidate& c = candidates[i];
        if (c.converter_node == 0u || c.pin_node == 0u)
            continue;
        if (c.config.port_connectivity == HdaPortConnectivity::NoPhysicalConn)
            continue;
        if (HdaIsGpuHdmiCodec(c.codec_vendor_id))
            continue;

        const bool plugged = c.jack_present_known && c.jack_present;
        const bool fixed = (c.config.port_connectivity == HdaPortConnectivity::FixedFunction) ||
                           (c.config.port_connectivity == HdaPortConnectivity::JackAndInternal);
        const HdaDefaultDevice dev = c.config.default_device;

        u32 score = 0u;
        if (dev == HdaDefaultDevice::MicIn)
        {
            if (plugged)
                score = 500u;
            else if (fixed)
                score = 400u;
            else if (!c.jack_present_known || c.config.jack_detect_override)
                score = 300u;
            else
                score = 150u;
        }
        else if (dev == HdaDefaultDevice::LineIn)
        {
            if (plugged)
                score = 350u;
            else if (!c.jack_present_known || c.config.jack_detect_override)
                score = 200u;
            else
                score = 120u;
        }
        else if (dev == HdaDefaultDevice::Aux)
        {
            if (plugged)
                score = 250u;
            else if (!c.jack_present_known || c.config.jack_detect_override)
                score = 180u;
            else
                score = 100u;
        }

        if (score > best_score)
        {
            best_score = score;
            best_idx = static_cast<i32>(i);
        }
    }

    return best_idx;
}

} // namespace duetos::drivers::audio::hda
