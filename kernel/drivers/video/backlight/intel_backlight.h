#pragma once

#include "drivers/video/backlight/backlight_core.h"
#include "util/types.h"

/*
 * DuetOS -- Intel native panel backlight (Gen9+ display): pure half.
 *
 * Sources (Linux, torvalds/master):
 *   - drivers/gpu/drm/i915/display/intel_backlight_regs.h: register offsets
 *     and bits quoted below by name.
 *   - drivers/gpu/drm/i915/display/intel_backlight.c:
 *       intel_backlight_init_funcs()   -> IntelSelectBlcVariant
 *       lpt_setup_backlight() (SPT)    -> IntelDecodeSptPch
 *       lpt_set/get_backlight()        -> IntelSptComposeCtl2 / duty field
 *       bxt/cnp_setup_backlight()      -> IntelDecodeBxt
 *       bxt/cnp_set/get_backlight()    -> BXT_BLC_PWM_DUTY(controller)
 *       cnp_num_backlight_controllers(), cnp_backlight_controller_is_valid()
 *                                      -> IntelCnpControllerCount / Valid
 *   - drivers/gpu/drm/i915/display/intel_pch.c: ISA-bridge device-ID table
 *     (INTEL_PCH_*_DEVICE_ID_TYPE, mask 0xff80) and intel_pch_type();
 *     intel_pch_fake_for_south_display() for MTL/LNL/BMG/DG1/DG2.
 *   - drivers/gpu/drm/i915/display/intel_display_regs.h: SOUTH_CHICKEN1
 *     (0xc2000), ICP_SECOND_PPS_IO_SELECT (bit 2).
 *   - include/drm/intel/pciids.h: INTEL_BXT_IDS / INTEL_GLK_IDS.
 *
 * Policy differences from i915 (no VBT parsing in DuetOS):
 *   - The VBT backlight controller index is unknown. DuetOS takes the first
 *     controller whose CTL has the enable bit set and a non-zero max, starting
 *     at controller 0 (i915's own fallback for an invalid VBT controller).
 *   - The VBT minimum duty is unknown. The floor is ceil(1% of max).
 *   - DuetOS never runs the enable sequences (lpt/bxt/cnp_enable_backlight):
 *     it only adjusts the duty of a PWM that firmware (GOP) already enabled.
 *   - PWM polarity (BLM_PCH_POLARITY / BXT_BLC_PWM_POLARITY) is applied by
 *     the hardware; i915 writes the duty uninverted (inversion only exists as
 *     the invert_brightness quirk), so DuetOS does not invert either.
 *   - BLC_PWM_CPU_CTL/CTL2 (0x48254/0x48250) are only used by i915 for
 *     IBX/CPT (pch_*_backlight) and the LPT CPU->PCH handover; neither exists
 *     on Gen9+, so they are not touched.
 */

namespace duetos::drivers::video::backlight
{

// ---- intel_backlight_regs.h -------------------------------------------
inline constexpr u32 kIntelBlcPwmPchCtl1 = 0xC8250u;         // BLC_PWM_PCH_CTL1
inline constexpr u32 kIntelBlmPchPwmEnable = 1u << 31;       // BLM_PCH_PWM_ENABLE
inline constexpr u32 kIntelBlmPchOverrideEnable = 1u << 30;  // BLM_PCH_OVERRIDE_ENABLE
inline constexpr u32 kIntelBlmPchPolarity = 1u << 29;        // BLM_PCH_POLARITY
inline constexpr u32 kIntelBlcPwmPchCtl2 = 0xC8254u;         // BLC_PWM_PCH_CTL2 ([31:16] max, [15:0] duty)
inline constexpr u32 kIntelBacklightDutyCycleMask = 0xFFFFu; // BACKLIGHT_DUTY_CYCLE_MASK

inline constexpr u32 kIntelBxtBlcPwmCtl1 = 0xC8250u;     // _BXT_BLC_PWM_CTL1
inline constexpr u32 kIntelBxtBlcPwmFreq1 = 0xC8254u;    // _BXT_BLC_PWM_FREQ1
inline constexpr u32 kIntelBxtBlcPwmDuty1 = 0xC8258u;    // _BXT_BLC_PWM_DUTY1
inline constexpr u32 kIntelBxtBlcPwmCtl2 = 0xC8350u;     // _BXT_BLC_PWM_CTL2
inline constexpr u32 kIntelBxtBlcPwmFreq2 = 0xC8354u;    // _BXT_BLC_PWM_FREQ2
inline constexpr u32 kIntelBxtBlcPwmDuty2 = 0xC8358u;    // _BXT_BLC_PWM_DUTY2
inline constexpr u32 kIntelBxtBlcPwmEnable = 1u << 31;   // BXT_BLC_PWM_ENABLE
inline constexpr u32 kIntelBxtBlcPwmPolarity = 1u << 29; // BXT_BLC_PWM_POLARITY

inline constexpr u32 kIntelUtilPinCtl = 0x48400u;        // UTIL_PIN_CTL
inline constexpr u32 kIntelUtilPinEnable = 1u << 31;     // UTIL_PIN_ENABLE
inline constexpr u32 kIntelUtilPinModeMask = 0xFu << 24; // UTIL_PIN_MODE_MASK
inline constexpr u32 kIntelUtilPinModePwm = 1u << 24;    // UTIL_PIN_MODE_PWM

// ---- intel_display_regs.h ---------------------------------------------
inline constexpr u32 kIntelSouthChicken1 = 0xC2000u;       // SOUTH_CHICKEN1
inline constexpr u32 kIntelIcpSecondPpsIoSelect = 1u << 2; // ICP_SECOND_PPS_IO_SELECT

// ---- intel_pch.c ------------------------------------------------------
inline constexpr u16 kIntelPchDeviceIdMask = 0xFF80u; // INTEL_PCH_DEVICE_ID_MASK

// Ordered like i915 `enum intel_pch` so >= comparisons match i915.
enum class IntelPchType : u16
{
    None = 0,
    Ibx,
    Cpt,
    LptH,
    LptLp,
    Spt,
    Cnp,
    Icp,
    Tgp,
    Adp,
    // Fake PCHs (south display on the GPU PCI device).
    Dg1 = 1024,
    Dg2,
    Mtl,
    Lnl,
};

constexpr const char* IntelPchTypeName(IntelPchType p)
{
    switch (p)
    {
    case IntelPchType::None:
        return "none";
    case IntelPchType::Ibx:
        return "ibx";
    case IntelPchType::Cpt:
        return "cpt";
    case IntelPchType::LptH:
        return "lpt-h";
    case IntelPchType::LptLp:
        return "lpt-lp";
    case IntelPchType::Spt:
        return "spt";
    case IntelPchType::Cnp:
        return "cnp";
    case IntelPchType::Icp:
        return "icp";
    case IntelPchType::Tgp:
        return "tgp";
    case IntelPchType::Adp:
        return "adp";
    case IntelPchType::Dg1:
        return "dg1";
    case IntelPchType::Dg2:
        return "dg2";
    case IntelPchType::Mtl:
        return "mtl";
    case IntelPchType::Lnl:
        return "lnl";
    }
    return "unknown";
}

/// intel_pch_type(): map an Intel ISA bridge (class 0x0601) device ID to the
/// south-display PCH type. Unknown IDs (and the QEMU/virtual P2X/P3X/0x2900
/// bridges, which i915 resolves from the GPU instead) map to None.
constexpr IntelPchType IntelPchTypeFromIsaDeviceId(u16 device_id)
{
    switch (static_cast<u16>(device_id & kIntelPchDeviceIdMask))
    {
    case 0x3B00u: // INTEL_PCH_IBX_DEVICE_ID_TYPE
        return IntelPchType::Ibx;
    case 0x1C00u: // INTEL_PCH_CPT_DEVICE_ID_TYPE
    case 0x1E00u: // INTEL_PCH_PPT_DEVICE_ID_TYPE
        return IntelPchType::Cpt;
    case 0x8C00u: // INTEL_PCH_LPT_DEVICE_ID_TYPE
    case 0x8C80u: // INTEL_PCH_WPT_DEVICE_ID_TYPE
        return IntelPchType::LptH;
    case 0x9C00u: // INTEL_PCH_LPT_LP_DEVICE_ID_TYPE
    case 0x9C80u: // INTEL_PCH_WPT_LP_DEVICE_ID_TYPE
        return IntelPchType::LptLp;
    case 0xA100u: // INTEL_PCH_SPT_DEVICE_ID_TYPE
    case 0x9D00u: // INTEL_PCH_SPT_LP_DEVICE_ID_TYPE
    case 0xA280u: // INTEL_PCH_KBP_DEVICE_ID_TYPE (SPT compatible)
    case 0xA380u: // INTEL_PCH_CMP_V_DEVICE_ID_TYPE (KBP based)
        return IntelPchType::Spt;
    case 0xA300u: // INTEL_PCH_CNP_DEVICE_ID_TYPE
    case 0x9D80u: // INTEL_PCH_CNP_LP_DEVICE_ID_TYPE
    case 0x0280u: // INTEL_PCH_CMP_DEVICE_ID_TYPE
    case 0x0680u: // INTEL_PCH_CMP2_DEVICE_ID_TYPE
        return IntelPchType::Cnp;
    case 0x3480u: // INTEL_PCH_ICP_DEVICE_ID_TYPE
    case 0x3880u: // INTEL_PCH_ICP2_DEVICE_ID_TYPE
    case 0x4D80u: // INTEL_PCH_JSP_DEVICE_ID_TYPE (ICP compatible)
        return IntelPchType::Icp;
    case 0x4B00u: // INTEL_PCH_MCC_DEVICE_ID_TYPE (TGP compatible)
    case 0xA080u: // INTEL_PCH_TGP_DEVICE_ID_TYPE
    case 0x4380u: // INTEL_PCH_TGP2_DEVICE_ID_TYPE
        return IntelPchType::Tgp;
    case 0x7A80u: // INTEL_PCH_ADP_DEVICE_ID_TYPE
    case 0x5180u: // INTEL_PCH_ADP2_DEVICE_ID_TYPE
    case 0x7A00u: // INTEL_PCH_ADP3_DEVICE_ID_TYPE
    case 0x5480u: // INTEL_PCH_ADP4_DEVICE_ID_TYPE
        return IntelPchType::Adp;
    default:
        return IntelPchType::None;
    }
}

/// include/drm/intel/pciids.h INTEL_BXT_IDS + INTEL_GLK_IDS.
constexpr bool IntelIsBxtOrGlk(u16 gpu_device_id)
{
    switch (gpu_device_id)
    {
    case 0x0A84u:
    case 0x1A84u:
    case 0x1A85u:
    case 0x5A84u:
    case 0x5A85u:
    case 0x3184u:
    case 0x3185u:
        return true;
    default:
        return false;
    }
}

enum class IntelBlcVariant : u8
{
    None = 0, // unsupported / refused
    SptPch,   // lpt_setup_backlight() on SPT/KBP: BLC_PWM_PCH_CTL1/CTL2
    Cnp,      // cnp_*: BXT register layout on CNP+ south display
    Bxt,      // bxt_*: BXT/GLK SoC, controller 1 = utility pin
};

constexpr const char* IntelBlcVariantName(IntelBlcVariant v)
{
    switch (v)
    {
    case IntelBlcVariant::SptPch:
        return "spt-pch";
    case IntelBlcVariant::Cnp:
        return "cnp";
    case IntelBlcVariant::Bxt:
        return "bxt";
    case IntelBlcVariant::None:
        break;
    }
    return "none";
}

/// intel_backlight_init_funcs() PWM selection restricted to Gen9+:
///   GLK/BXT -> bxt; PCH >= CNP (incl. fake MTL/LNL) -> cnp; SPT -> spt.
/// LPT (HSW/BDW), IBX/CPT and discrete DG1/DG2 (no internal panel) are
/// refused. `pch` must come from IntelPchTypeFromIsaDeviceId or the fake-PCH
/// rule for display version >= 14.
constexpr IntelBlcVariant IntelSelectBlcVariant(u16 gpu_device_id, IntelPchType pch)
{
    if (IntelIsBxtOrGlk(gpu_device_id))
        return IntelBlcVariant::Bxt;
    if (pch == IntelPchType::Dg1 || pch == IntelPchType::Dg2)
        return IntelBlcVariant::None;
    if (static_cast<u16>(pch) >= static_cast<u16>(IntelPchType::Cnp))
        return IntelBlcVariant::Cnp;
    if (pch == IntelPchType::Spt)
        return IntelBlcVariant::SptPch;
    return IntelBlcVariant::None;
}

/// cnp_num_backlight_controllers().
constexpr u32 IntelCnpControllerCount(IntelPchType pch)
{
    const u16 p = static_cast<u16>(pch);
    if (p >= static_cast<u16>(IntelPchType::Mtl))
        return 2u;
    if (p >= static_cast<u16>(IntelPchType::Dg1))
        return 1u;
    if (p >= static_cast<u16>(IntelPchType::Icp))
        return 2u;
    return 1u;
}

/// cnp_backlight_controller_is_valid(): controller 1 on ICP..ADP needs the
/// second PPS pin muxed in (SOUTH_CHICKEN1.ICP_SECOND_PPS_IO_SELECT).
constexpr bool IntelCnpControllerValid(IntelPchType pch, u32 controller, u32 south_chicken1)
{
    if (controller >= IntelCnpControllerCount(pch))
        return false;
    const u16 p = static_cast<u16>(pch);
    if (controller == 1u && p >= static_cast<u16>(IntelPchType::Icp) && p <= static_cast<u16>(IntelPchType::Adp))
        return (south_chicken1 & kIntelIcpSecondPpsIoSelect) != 0u;
    return true;
}

struct IntelBlcRegSet
{
    u32 ctl;
    u32 freq; // SPT: same as ctl2 (BLC_PWM_PCH_CTL2)
    u32 duty; // SPT: same as ctl2
};

/// Register addresses for `variant` / `controller` (BXT_BLC_PWM_*(c)
/// expands via _MMIO_PIPE to the CTL1/CTL2 pair). Returns all-zero for an
/// invalid combination.
constexpr IntelBlcRegSet IntelBlcRegs(IntelBlcVariant variant, u32 controller)
{
    switch (variant)
    {
    case IntelBlcVariant::SptPch:
        if (controller != 0u)
            return IntelBlcRegSet{};
        return IntelBlcRegSet{kIntelBlcPwmPchCtl1, kIntelBlcPwmPchCtl2, kIntelBlcPwmPchCtl2};
    case IntelBlcVariant::Cnp:
    case IntelBlcVariant::Bxt:
        if (controller == 0u)
            return IntelBlcRegSet{kIntelBxtBlcPwmCtl1, kIntelBxtBlcPwmFreq1, kIntelBxtBlcPwmDuty1};
        if (controller == 1u)
            return IntelBlcRegSet{kIntelBxtBlcPwmCtl2, kIntelBxtBlcPwmFreq2, kIntelBxtBlcPwmDuty2};
        return IntelBlcRegSet{};
    case IntelBlcVariant::None:
        break;
    }
    return IntelBlcRegSet{};
}

struct IntelBlcState
{
    u32 max;  // pwm_level_max
    u32 duty; // current duty
    bool enabled;
    bool active_low;
    bool usable; // enabled, live (no all-ones), max > 0, duty <= max
};

/// lpt_setup_backlight()/lpt_get_backlight() on SPT: max = CTL2 >> 16,
/// duty = CTL2 & BACKLIGHT_DUTY_CYCLE_MASK, enable/polarity from CTL1.
constexpr IntelBlcState IntelDecodeSptPch(u32 pch_ctl1, u32 pch_ctl2)
{
    IntelBlcState s{};
    if (pch_ctl1 == 0xFFFFFFFFu || pch_ctl2 == 0xFFFFFFFFu)
        return s;
    s.max = pch_ctl2 >> 16u;
    s.duty = pch_ctl2 & kIntelBacklightDutyCycleMask;
    s.enabled = (pch_ctl1 & kIntelBlmPchPwmEnable) != 0u;
    s.active_low = (pch_ctl1 & kIntelBlmPchPolarity) != 0u;
    s.usable = s.enabled && s.max != 0u && s.duty <= s.max;
    return s;
}

/// bxt/cnp_setup_backlight(): max = BXT_BLC_PWM_FREQ(c) (full 32 bits),
/// duty = BXT_BLC_PWM_DUTY(c), enable/polarity from BXT_BLC_PWM_CTL(c).
constexpr IntelBlcState IntelDecodeBxt(u32 ctl, u32 freq, u32 duty)
{
    IntelBlcState s{};
    if (ctl == 0xFFFFFFFFu || freq == 0xFFFFFFFFu || duty == 0xFFFFFFFFu)
        return s;
    s.max = freq;
    s.duty = duty;
    s.enabled = (ctl & kIntelBxtBlcPwmEnable) != 0u;
    s.active_low = (ctl & kIntelBxtBlcPwmPolarity) != 0u;
    s.usable = s.enabled && s.max != 0u && s.duty <= s.max;
    return s;
}

/// bxt_enable_backlight() routes controller 1 through the utility pin in PWM
/// mode; only a pin firmware left enabled in PWM mode is driven.
constexpr bool IntelUtilPinIsPwm(u32 util_pin_ctl)
{
    return util_pin_ctl != 0xFFFFFFFFu && (util_pin_ctl & kIntelUtilPinEnable) != 0u &&
           (util_pin_ctl & kIntelUtilPinModeMask) == kIntelUtilPinModePwm;
}

/// lpt_set_backlight(): keep CTL2[31:16] (max), replace the duty field.
constexpr u32 IntelSptComposeCtl2(u32 cur_ctl2, u32 level)
{
    return (cur_ctl2 & ~kIntelBacklightDutyCycleMask) | (level & kIntelBacklightDutyCycleMask);
}

/// Which native Intel control to use when both may exist. i915
/// (intel_dp_aux_init_backlight_funcs) decides from the VBT backlight type,
/// except that eDP 1.5+ panels always try the VESA AUX interface. Without a
/// VBT DuetOS approximates: eDP >= 1.5 -> AUX; otherwise the firmware-enabled
/// PWM; AUX only as a fallback (some panels optimistically advertise AUX
/// caps while the PWM pin is the real control, per the i915 comment there).
constexpr BacklightProvider IntelPickNativeProvider(bool pwm_ready, bool aux_ready, bool edp_rev_ge_15)
{
    if (aux_ready && edp_rev_ge_15)
        return BacklightProvider::EdpDpcdAux;
    if (pwm_ready)
        return BacklightProvider::IntelPwm;
    if (aux_ready)
        return BacklightProvider::EdpDpcdAux;
    return BacklightProvider::None;
}

/// Clamp a requested duty into [floor, max] (DuetOS never writes 0 duty).
constexpr u32 IntelClampDuty(u32 level, u32 max, u32 floor)
{
    u32 v = (level > max) ? max : level;
    if (v < floor)
        v = floor;
    return v;
}

// ---------------------------------------------------------------------------
// Runtime (kernel only; implemented in intel_backlight.cpp)
// ---------------------------------------------------------------------------

struct IntelBacklightProbeInfo
{
    IntelPchType pch;
    IntelBlcVariant variant;
    u32 controller;
    bool pwm_ready;     // PWM descriptor filled
    bool edp_dpcd_seen; // DDI-A answered the eDP DPCD caps read
    bool edp_aux_ready; // VESA AUX descriptor filled
    bool edp_rev_ge_15; // eDP DPCD rev >= 1.5 (i915 always tries VESA)
};

/// Probe the first verified Intel iGPU: classify the PCH, decode the PWM
/// registers, and probe eDP DPCD AUX backlight on DDI-A. Fills up to two
/// descriptors (PWM and/or DPCD AUX). Process context; touches MMIO only on
/// a live, verified-generation Intel BAR0 and never in intel_safe mode.
bool IntelBacklightProbe(BacklightDeviceDesc* out_pwm, BacklightDeviceDesc* out_aux, IntelBacklightProbeInfo* out_info);

void IntelBacklightReset();

} // namespace duetos::drivers::video::backlight
