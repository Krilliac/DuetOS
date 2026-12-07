#pragma once

#include "util/types.h"

/*
 * DuetOS — CPU thermal readouts, v2 (strictly READ-ONLY).
 *
 * THREE vendor/fallback paths:
 *
 * 1. Intel (6th–15th Gen, family 0x06) — MSRs via `arch::ReadMsrSafe`:
 *      IA32_THERM_STATUS (0x19C), MSR_TEMPERATURE_TARGET (0x1A2),
 *      IA32_PACKAGE_THERM_STATUS (0x1B1).
 *
 * 2. AMD Zen 1–5 (families 17h / 19h / 1Ah) — System Management Network:
 *      - `THM_TCON_CUR_TMP` at SMN 0x00059800 (bits 31:21 = 0.125 C/LSB,
 *        bit 19 `CurTmpTjSel` = -49 C range offset).
 *      - Per-CCD `THM_DIE_TEMP` read-only SMN offsets:
 *          * Zen 2 / Zen 3: 0x00059954 + ccd * 4
 *          * Zen 4 (19h M10h/M60h/M70h/MA0h) / Zen 5 (1Ah): 0x00059B08 + ccd * 4
 *        (bit 11 = valid, bits 10:0 = 0.125 C/LSB with fixed -49 C offset).
 *
 * 3. ACPI ThermalZone fallback (`ThermalSource::AcpiZone`):
 *      - Read-only AML evaluation of `_TZ` / `_TMP` (tenths of degrees Kelvin
 *        converted to Celsius via `(deci_k - 2732) * 100` mC).
 *
 * HARDWARE-SAFETY & HONESTY CONTRACT:
 *   - Strictly READ-ONLY: zero voltage, fan, SMU mailbox, NVRAM, or firmware
 *     writes.
 *   - `valid == false` (`source == ThermalSource::None`) means "this machine
 *     has no readable CPU/ACPI thermal sensor" (e.g. QEMU) and is NEVER
 *     collapsed into 0 C. `tj_max_valid` stays false on AMD SMN and ACPI paths.
 */

namespace duetos::arch
{

inline constexpr u32 kThermalMaxCcds = 8u;

// Read-only AMD SMN thermal register offsets & bit masks.
inline constexpr u32 kSmnZenCurTmpOffset = 0x00059800u;
inline constexpr u32 kSmnZen23CcdTempBase = 0x00059954u;
inline constexpr u32 kSmnZen45CcdTempBase = 0x00059B08u;
inline constexpr u32 kZenCurTmpShift = 21u;
inline constexpr u32 kZenCurTmpRangeSelBit = 1u << 19; // CurTmpTjSel: -49 C offset
inline constexpr u32 kZenCcdTempValidBit = 1u << 11;   // bit 11: CCD temp valid
inline constexpr u32 kZenCcdTempMask = 0x000007FFu;    // bits 10:0: 0.125 C/LSB

// Read-only Intel thermal MSR addresses (6th–15th Gen Core / Xeon).
inline constexpr u32 kMsrIntelThermStatus = 0x19Cu;
inline constexpr u32 kMsrIntelTempTarget = 0x1A2u;
inline constexpr u32 kMsrIntelPkgThermStatus = 0x1B1u;

enum class ThermalSource : u8
{
    None = 0,     // no readable sensor on this machine
    IntelMsr = 1, // IA32_THERM_STATUS family (Intel 6th–15th Gen)
    AmdSmn = 2,   // Zen THM_TCON_CUR_TMP / THM_DIE_TEMP via SMN
    AcpiZone = 3, // ACPI ThermalZone `_TMP` (deci-Kelvin) fallback
};

struct ThermalReading
{
    bool valid;           // true iff a real reading was obtained
    ThermalSource source; // which path answered
    bool core_valid;      // per-core figure present (AMD: Tctl; ACPI: zone)
    bool package_valid;   // package figure present (Intel pkg or AMD max-CCD)
    bool tj_max_valid;    // `tj_max_c` carries a real junction limit
    u8 tj_max_c;          // junction-max temp (C) — Intel only
    u8 core_temp_c;       // current core temperature (AMD: Tctl)
    u8 package_temp_c;    // package temperature (Intel pkg / AMD max CCD)
    bool thermal_throttle_hit;
    u8 ccd_count;                   // valid AMD Zen CCD sensors read (0..kThermalMaxCcds)
    u8 ccd_temp_c[kThermalMaxCcds]; // per-CCD temperatures in whole C (AMD Zen)
    i32 raw_milli_c;                // signed millidegrees C for primary reading
};

// ---------------------------------------------------------------------------
// Freestanding constexpr thermal decode helpers (kernel + host unit tests).
// ---------------------------------------------------------------------------

/// Decode AMD Zen `THM_TCON_CUR_TMP` (SMN 0x00059800) into signed millidegrees
/// Celsius, honouring `CurTmpTjSel` bit 19 (-49 C range select).
inline constexpr i32 DecodeZenCurTmpMilliC(u32 regval)
{
    i32 milli = static_cast<i32>((regval >> kZenCurTmpShift) * 125u);
    if ((regval & kZenCurTmpRangeSelBit) != 0u)
        milli -= 49000;
    return milli;
}

/// True iff `(family, model)` uses the Zen 4 / Zen 5 CCD `THM_DIE_TEMP` SMN
/// base (`0x00059B08`). Covers Family 19h Zen 4 (Genoa 0x10..0x1F, Raphael/
/// Phoenix/Dragon Range 0x60..0x7F, Bergamo 0xA0..0xAF) and all Family 1Ah
/// Zen 5 (Granite Ridge / Turin / Strix).
inline constexpr bool ZenUsesZen45CcdLayout(u32 family, u32 model)
{
    if (family == 0x1Au)
        return true;
    if (family == 0x19u)
    {
        return (model >= 0x10u && model <= 0x1Fu) || (model >= 0x60u && model <= 0x7Fu) ||
               (model >= 0xA0u && model <= 0xAFu);
    }
    return false;
}

/// Read-only SMN offset for AMD Zen per-CCD `THM_DIE_TEMP[ccd_index]`, or 0
/// when the family/model does not expose per-CCD SMN registers or `ccd_index`
/// is out of range.
inline constexpr u32 ZenCcdTempSmnOffset(u32 family, u32 model, u32 ccd_index)
{
    if (ccd_index >= kThermalMaxCcds)
        return 0u;
    if (ZenUsesZen45CcdLayout(family, model))
        return kSmnZen45CcdTempBase + ccd_index * 4u;
    if (family == 0x19u)
        return kSmnZen23CcdTempBase + ccd_index * 4u;
    if (family == 0x17u && model >= 0x30u)
        return kSmnZen23CcdTempBase + ccd_index * 4u;
    return 0u;
}

/// Decode one AMD Zen `THM_DIE_TEMP` (CCD) SMN dword into signed millidegrees
/// Celsius. Bit 11 must be set; bits 10:0 carry 0.125 C/LSB with a fixed
/// -49 C offset. Returns false when the CCD slot is unpopulated or invalid.
inline constexpr bool DecodeZenCcdTempMilliC(u32 raw, i32* out_milli_c)
{
    if (out_milli_c == nullptr || raw == 0u || raw == 0xFFFFFFFFu)
        return false;
    if ((raw & kZenCcdTempValidBit) == 0u)
        return false;
    const i32 milli = static_cast<i32>((raw & kZenCcdTempMask) * 125u) - 49000;
    *out_milli_c = milli;
    return true;
}

/// True iff Intel CPU family supports `IA32_THERM_STATUS` (all Intel 6th–15th
/// Gen Core / Xeon parts report family 0x06).
inline constexpr bool IntelThermalFamilySupported(u32 family)
{
    return family == 0x06u;
}

/// Decode Intel `MSR_TEMPERATURE_TARGET` (0x1A2) bits 23:16 (TjMax in C).
/// Falls back to architectural default 100 C and sets `*valid_out = false`
/// when absent or outside plausible silicon bounds [50..125] C.
inline constexpr u8 DecodeIntelTjMax(u64 temp_target_msr, bool* valid_out)
{
    const u8 reported = static_cast<u8>((temp_target_msr >> 16u) & 0xFFu);
    if (reported >= 50u && reported <= 125u)
    {
        if (valid_out != nullptr)
            *valid_out = true;
        return reported;
    }
    if (valid_out != nullptr)
        *valid_out = false;
    return 100u;
}

struct IntelThermDecoded
{
    bool valid;
    u8 temp_c;
    u8 distance_c;
    bool throttling;
    bool critical;
};

/// Decode Intel `IA32_THERM_STATUS` (0x19C) or `IA32_PACKAGE_THERM_STATUS`
/// (0x1B1) against `tj_max_c`.
inline constexpr IntelThermDecoded DecodeIntelThermStatus(u64 msr_val, u8 tj_max_c)
{
    IntelThermDecoded out{};
    if ((msr_val & (1ULL << 31u)) == 0ULL)
        return out;
    out.valid = true;
    out.distance_c = static_cast<u8>((msr_val >> 16u) & 0x7Fu);
    out.temp_c = (tj_max_c > out.distance_c) ? static_cast<u8>(tj_max_c - out.distance_c) : 0u;
    out.throttling = (msr_val & 0x1ULL) != 0ULL;
    out.critical = (msr_val & (1ULL << 10u)) != 0ULL;
    return out;
}

/// Convert an ACPI ThermalZone `_TMP` deci-Kelvin reading to signed
/// millidegrees Celsius (`0 C = 2732` dK). Rejects values outside [-100..+200] C.
inline constexpr bool DecodeAcpiThermalZoneMilliC(u64 deci_k, i32* out_milli_c)
{
    if (out_milli_c == nullptr || deci_k < 1732ULL || deci_k > 4732ULL)
        return false;
    *out_milli_c = (static_cast<i32>(deci_k) - 2732) * 100;
    return true;
}

/// Sample the thermal sensors. Returns a zeroed record with
/// `source == None` when this machine exposes none. The vendor probe
/// runs once and is cached, so a repeated call costs one register read
/// and never re-takes a recovered #GP.
ThermalReading ThermalRead();

/// Sample once + log a one-line summary. Runs at boot so the boot log
/// shows current thermals, and prints an explicit "unsupported" line
/// (never a zero) when there is no sensor.
void ThermalProbe();

/// Boot self-test for the decode math and the unsupported-vs-zero
/// invariant. Panics on mismatch; emits one PASS line. Touches the
/// sensor only through `ThermalRead`, so it runs identically on QEMU
/// (where the answer is "unsupported") and on bare metal.
void ThermalSelfTest();

} // namespace duetos::arch
