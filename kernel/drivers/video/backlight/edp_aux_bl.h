#pragma once

#include "drivers/video/backlight/backlight_core.h"
#include "util/types.h"

/*
 * DuetOS -- VESA eDP DPCD AUX backlight (vendor-neutral).
 *
 * Register map: Linux include/drm/display/drm_dp.h (VESA eDP 1.2..2.0 DPCD
 * 0x700..0x72F). Control logic mirrors Linux
 * drivers/gpu/drm/display/drm_dp_helper.c:
 *   drm_edp_backlight_supported()     -> EdpBacklightSupported
 *   drm_edp_backlight_init()          -> EdpAuxBacklight::Probe
 *   drm_edp_backlight_probe_max()     -> EdpResolvePwmgenBits
 *   drm_edp_backlight_probe_state()   -> EdpAuxBacklight::Probe / Get
 *   drm_edp_backlight_enable()        -> EdpAuxBacklight::Enable
 *   drm_edp_backlight_set_level()     -> EdpAuxBacklight::Set
 * and i915 intel_dp_aux_backlight.c check_if_vesa_backlight_possible().
 *
 * Not implemented (deliberately): driver-chosen PWM frequency
 * (DP_EDP_BACKLIGHT_FREQ_SET, driver_pwm_freq_hz == 0 path only), luminance
 * (nits) control via DP_EDP_PANEL_TARGET_LUMINANCE_VALUE, and the Intel
 * proprietary HDR backlight interface.
 *
 * The AUX transport is abstracted by `DpAuxOps` so the logic is host-testable
 * with a mock DPCD and any GPU (Intel today; AMD/NVIDIA once their AUX
 * engines exist) can bind it.
 */

namespace duetos::drivers::video::backlight
{

// include/drm/display/drm_dp.h
inline constexpr u32 kDpDpcdRev = 0x000u;                       // DP_DPCD_REV
inline constexpr u32 kDpEdpDpcdRev = 0x700u;                    // DP_EDP_DPCD_REV
inline constexpr u8 kDpEdp15 = 0x06u;                           // DP_EDP_15
inline constexpr u32 kDpEdpGeneralCap1 = 0x701u;                // DP_EDP_GENERAL_CAP_1
inline constexpr u8 kDpEdpTconBacklightAdjustmentCap = 1u << 0; // DP_EDP_TCON_BACKLIGHT_ADJUSTMENT_CAP
inline constexpr u8 kDpEdpBacklightPinEnableCap = 1u << 1;      // DP_EDP_BACKLIGHT_PIN_ENABLE_CAP
inline constexpr u8 kDpEdpBacklightAuxEnableCap = 1u << 2;      // DP_EDP_BACKLIGHT_AUX_ENABLE_CAP
inline constexpr u32 kDpEdpBacklightAdjustmentCap = 0x702u;     // DP_EDP_BACKLIGHT_ADJUSTMENT_CAP
inline constexpr u8 kDpEdpBrightnessPwmPinCap = 1u << 0;        // DP_EDP_BACKLIGHT_BRIGHTNESS_PWM_PIN_CAP
inline constexpr u8 kDpEdpBrightnessAuxSetCap = 1u << 1;        // DP_EDP_BACKLIGHT_BRIGHTNESS_AUX_SET_CAP
inline constexpr u8 kDpEdpBrightnessByteCount = 1u << 2;        // DP_EDP_BACKLIGHT_BRIGHTNESS_BYTE_COUNT
inline constexpr u32 kDpEdpDisplayControlRegister = 0x720u;     // DP_EDP_DISPLAY_CONTROL_REGISTER
inline constexpr u8 kDpEdpBacklightEnable = 1u << 0;            // DP_EDP_BACKLIGHT_ENABLE
inline constexpr u32 kDpEdpBacklightModeSetRegister = 0x721u;   // DP_EDP_BACKLIGHT_MODE_SET_REGISTER
inline constexpr u8 kDpEdpBacklightControlModeMask = 3u << 0;   // DP_EDP_BACKLIGHT_CONTROL_MODE_MASK
inline constexpr u8 kDpEdpBacklightControlModePwm = 0u << 0;    // DP_EDP_BACKLIGHT_CONTROL_MODE_PWM
inline constexpr u8 kDpEdpBacklightControlModeDpcd = 2u << 0;   // DP_EDP_BACKLIGHT_CONTROL_MODE_DPCD
inline constexpr u32 kDpEdpBacklightBrightnessMsb = 0x722u;     // DP_EDP_BACKLIGHT_BRIGHTNESS_MSB
inline constexpr u32 kDpEdpBacklightBrightnessLsb = 0x723u;     // DP_EDP_BACKLIGHT_BRIGHTNESS_LSB
inline constexpr u32 kDpEdpPwmgenBitCount = 0x724u;             // DP_EDP_PWMGEN_BIT_COUNT
inline constexpr u32 kDpEdpPwmgenBitCountCapMin = 0x725u;       // DP_EDP_PWMGEN_BIT_COUNT_CAP_MIN
inline constexpr u32 kDpEdpPwmgenBitCountCapMax = 0x726u;       // DP_EDP_PWMGEN_BIT_COUNT_CAP_MAX
inline constexpr u8 kDpEdpPwmgenBitCountMask = 0x1Fu;           // DP_EDP_PWMGEN_BIT_COUNT_MASK
inline constexpr u32 kEdpDisplayCtlCapSize = 5u;                // EDP_DISPLAY_CTL_CAP_SIZE (0x700..0x704)

struct DpAuxOps
{
    // Native AUX DPCD read/write. Return true only when every byte transferred.
    bool (*read)(void* ctx, u32 dpcd_addr, u8* buf, u32 len);
    bool (*write)(void* ctx, u32 dpcd_addr, const u8* buf, u32 len);
    void* ctx;
};

struct EdpBacklightCaps
{
    u8 edp_rev;
    bool tcon_adjust;  // GENERAL_CAP_1 bit 0
    bool aux_enable;   // GENERAL_CAP_1 bit 2
    bool aux_set;      // ADJUSTMENT_CAP bit 1
    bool pwm_pin;      // ADJUSTMENT_CAP bit 0
    bool lsb_reg_used; // ADJUSTMENT_CAP bit 2 (16-bit brightness)
};

/// Decode the cached 5-byte eDP DPCD block at 0x700.
constexpr EdpBacklightCaps EdpParseBacklightCaps(const u8* edp_dpcd)
{
    EdpBacklightCaps c{};
    if (edp_dpcd == nullptr)
        return c;
    c.edp_rev = edp_dpcd[0];
    c.tcon_adjust = (edp_dpcd[1] & kDpEdpTconBacklightAdjustmentCap) != 0u;
    c.aux_enable = (edp_dpcd[1] & kDpEdpBacklightAuxEnableCap) != 0u;
    c.pwm_pin = (edp_dpcd[2] & kDpEdpBrightnessPwmPinCap) != 0u;
    c.aux_set = (edp_dpcd[2] & kDpEdpBrightnessAuxSetCap) != 0u;
    c.lsb_reg_used = (edp_dpcd[2] & kDpEdpBrightnessByteCount) != 0u;
    return c;
}

/// drm_edp_backlight_supported(): TCON backlight adjustment capability.
constexpr bool EdpBacklightSupported(const EdpBacklightCaps& c)
{
    return c.tcon_adjust;
}

/// i915 check_if_vesa_backlight_possible(): AUX brightness set + a sane
/// PWMGEN bit-count capability range (min >= 1, max >= min).
constexpr bool EdpVesaBacklightPossible(const EdpBacklightCaps& c, u8 cap_min_raw, u8 cap_max_raw)
{
    if (!c.aux_set)
        return false;
    const u8 mn = static_cast<u8>(cap_min_raw & kDpEdpPwmgenBitCountMask);
    const u8 mx = static_cast<u8>(cap_max_raw & kDpEdpPwmgenBitCountMask);
    return mn >= 1u && mx >= mn;
}

struct EdpPwmgen
{
    u8 pn;           // effective PWMGEN bit count
    u32 max;         // (1 << pn) - 1, clamped to the brightness register width
    bool write_back; // pn != programmed bit count: write DP_EDP_PWMGEN_BIT_COUNT
    bool valid;
};

/// drm_edp_backlight_probe_max() with driver_pwm_freq_hz == 0: clamp the
/// programmed bit count into [cap_min, cap_max] when below min (VESA eDP
/// v1.4b 3.3.10.2), max = 2^pn - 1. DuetOS additionally clamps `max` to the
/// brightness register width (8 bits without BYTE_COUNT, 16 bits with it);
/// Linux writes `level` into an 8-bit register unclamped.
constexpr EdpPwmgen EdpResolvePwmgenBits(u8 bit_count_raw, u8 cap_min_raw, u8 cap_max_raw, bool lsb_reg_used)
{
    EdpPwmgen r{};
    const u8 bc = static_cast<u8>(bit_count_raw & kDpEdpPwmgenBitCountMask);
    const u8 mn = static_cast<u8>(cap_min_raw & kDpEdpPwmgenBitCountMask);
    const u8 mx = static_cast<u8>(cap_max_raw & kDpEdpPwmgenBitCountMask);
    if (mn > mx)
        return r; // Linux: -EINVAL
    u8 pn = bc;
    if (bc < mn)
        pn = mn; // clamp(bit_count, pn_min, pn_max) with bit_count < pn_min
    if (pn == 0u)
        return r; // max would be 0: unusable
    u32 max = (pn >= 31u) ? 0x7FFFFFFFu : ((1u << pn) - 1u);
    const u32 reg_max = lsb_reg_used ? 0xFFFFu : 0xFFu;
    if (max > reg_max)
        max = reg_max;
    r.pn = pn;
    r.max = max;
    r.write_back = (pn != bc);
    r.valid = true;
    return r;
}

/// drm_edp_backlight_set_level() byte layout: MSB first; 1 byte without
/// BYTE_COUNT cap. Returns the byte count (1 or 2).
constexpr u32 EdpEncodeLevel(u32 level, bool lsb_reg_used, u8* out2)
{
    if (out2 == nullptr)
        return 0u;
    if (lsb_reg_used)
    {
        out2[0] = static_cast<u8>((level >> 8u) & 0xFFu);
        out2[1] = static_cast<u8>(level & 0xFFu);
        return 2u;
    }
    out2[0] = static_cast<u8>(level & 0xFFu);
    return 1u;
}

constexpr u32 EdpDecodeLevel(const u8* buf, bool lsb_reg_used)
{
    if (buf == nullptr)
        return 0u;
    if (lsb_reg_used)
        return (static_cast<u32>(buf[0]) << 8u) | static_cast<u32>(buf[1]);
    return buf[0];
}

/// DP_EDP_BACKLIGHT_MODE_SET_REGISTER value written by
/// drm_edp_backlight_enable() (no luminance, no driver frequency).
constexpr u8 EdpModeSetValue(bool aux_set)
{
    return aux_set ? kDpEdpBacklightControlModeDpcd : kDpEdpBacklightControlModePwm;
}

/// One eDP panel's AUX backlight state. Owner: the GPU binding (static
/// storage). Not synchronised: callers hold the backlight I/O mutex.
struct EdpAuxBacklight
{
    DpAuxOps aux;
    EdpBacklightCaps caps;
    u32 max;
    u32 current;  // last level read/written
    u8 mode;      // DP_EDP_BACKLIGHT_CONTROL_MODE_* at probe
    bool enabled; // we programmed DPCD mode (Enable() ran)
    bool ready;   // Probe() succeeded
    // PWMGEN bit count (DPCD 0x724) Probe() resolved but did NOT write: the
    // write-back is deferred to the first Set(), i.e. until this AUX device is
    // the selected backlight, so probing a panel the policy then drives by
    // PWM (or ACPI) never reprograms its TCON.
    bool pwmgen_pending;
    u8 pwmgen_pn;

    /// drm_edp_backlight_init(): read caps (0x700..0x704), validate, resolve
    /// the PWMGEN bit count, read the mode and the current level. Read-only:
    /// a clamped bit count is remembered (pwmgen_pending) and written back by
    /// the first Set(), not here. Returns false and leaves `ready == false` on
    /// any AUX failure or a panel without usable VESA AUX brightness.
    bool Probe(const DpAuxOps& ops)
    {
        *this = EdpAuxBacklight{};
        aux = ops;
        if (aux.read == nullptr || aux.write == nullptr)
            return false;
        u8 edp_dpcd[kEdpDisplayCtlCapSize]{};
        if (!aux.read(aux.ctx, kDpEdpDpcdRev, edp_dpcd, kEdpDisplayCtlCapSize))
            return false;
        caps = EdpParseBacklightCaps(edp_dpcd);
        if (!EdpBacklightSupported(caps))
            return false;
        u8 cap_min = 0u;
        u8 cap_max = 0u;
        if (!aux.read(aux.ctx, kDpEdpPwmgenBitCountCapMin, &cap_min, 1u) ||
            !aux.read(aux.ctx, kDpEdpPwmgenBitCountCapMax, &cap_max, 1u))
            return false;
        if (!EdpVesaBacklightPossible(caps, cap_min, cap_max))
            return false;
        u8 bit_count = 0u;
        if (!aux.read(aux.ctx, kDpEdpPwmgenBitCount, &bit_count, 1u))
            return false;
        const EdpPwmgen pg = EdpResolvePwmgenBits(bit_count, cap_min, cap_max, caps.lsb_reg_used);
        if (!pg.valid)
            return false;
        if (pg.write_back)
        {
            // Linux writes 0x724 here; DuetOS defers it to the first Set().
            pwmgen_pending = true;
            pwmgen_pn = pg.pn;
        }
        max = pg.max;
        u8 mode_reg = 0u;
        if (!aux.read(aux.ctx, kDpEdpBacklightModeSetRegister, &mode_reg, 1u))
            return false;
        mode = static_cast<u8>(mode_reg & kDpEdpBacklightControlModeMask);
        enabled = (mode == kDpEdpBacklightControlModeDpcd);
        u32 lvl = max;
        if (enabled && !ReadLevel(&lvl))
            return false;
        current = (lvl > max) ? max : lvl;
        ready = true;
        return true;
    }

    /// drm_edp_backlight_probe_state() semantics: outside DPCD mode the
    /// programmed value is meaningless, report max.
    bool Get(u32* out)
    {
        if (!ready || out == nullptr)
            return false;
        if (!enabled)
        {
            *out = current;
            return true;
        }
        u32 lvl = 0u;
        if (!ReadLevel(&lvl))
            return false;
        current = (lvl > max) ? max : lvl;
        *out = current;
        return true;
    }

    /// drm_edp_backlight_enable(): mode register -> DPCD, level, then the
    /// DISPLAY_CONTROL backlight-enable bit when the panel takes AUX enable.
    bool Enable(u32 level)
    {
        if (!ready)
            return false;
        const u8 mode_val = EdpModeSetValue(caps.aux_set);
        if (!aux.write(aux.ctx, kDpEdpBacklightModeSetRegister, &mode_val, 1u))
            return false;
        if (!WriteLevel(level))
            return false;
        if (caps.aux_enable)
        {
            u8 ctl = 0u;
            if (!aux.read(aux.ctx, kDpEdpDisplayControlRegister, &ctl, 1u))
                return false;
            ctl = static_cast<u8>(ctl | kDpEdpBacklightEnable);
            if (!aux.write(aux.ctx, kDpEdpDisplayControlRegister, &ctl, 1u))
                return false;
        }
        enabled = true;
        return true;
    }

    /// Set the level; the first call performs Enable() (DuetOS never switches
    /// the panel to DPCD mode until the user actually changes brightness).
    bool Set(u32 level)
    {
        if (!ready)
            return false;
        const u32 lv = (level > max) ? max : level;
        if (pwmgen_pending)
        {
            // `max` assumes this bit count: program it before any level.
            const u8 pn = pwmgen_pn;
            if (!aux.write(aux.ctx, kDpEdpPwmgenBitCount, &pn, 1u))
                return false;
            pwmgen_pending = false;
        }
        if (!enabled)
            return Enable(lv);
        return WriteLevel(lv);
    }

  private:
    bool ReadLevel(u32* out)
    {
        u8 buf[2]{};
        const u32 n = caps.lsb_reg_used ? 2u : 1u;
        if (!aux.read(aux.ctx, kDpEdpBacklightBrightnessMsb, buf, n))
            return false;
        *out = EdpDecodeLevel(buf, caps.lsb_reg_used);
        return true;
    }

    bool WriteLevel(u32 level)
    {
        u8 buf[2]{};
        const u32 n = EdpEncodeLevel(level, caps.lsb_reg_used, buf);
        if (!aux.write(aux.ctx, kDpEdpBacklightBrightnessMsb, buf, n))
            return false;
        current = level;
        return true;
    }
};

} // namespace duetos::drivers::video::backlight
