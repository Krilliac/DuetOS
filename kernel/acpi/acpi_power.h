#pragma once

#include "acpi/ec.h"
#include "drivers/power/power_events.h"
#include "util/types.h"

/*
 * DuetOS — ACPI power-device & read-only telemetry evaluators, v1.
 *
 * Thin wrappers that locate the firmware's power and thermal devices in the
 * AML namespace and run their read-only control methods through the AML
 * interpreter (aml_eval.cpp), surfacing decoded state to the power shell
 * (drivers/power) and CPU thermal fallback (arch/x86_64/thermal):
 *
 *   - Battery     — `_STA` (presence) + `_BIF` or ACPI 5.0+ `_BIX` + `_BST`
 *   - AC adapter  — `_PSR` (1 = online)
 *   - Lid switch  — `_LID` (1 = open)
 *   - ThermalZone — `_TMP` (tenths of degrees Kelvin, read-only fallback)
 *   - FADT flags  — `LOW_POWER_S0_IDLE_CAPABLE` (S0ix), `HW_REDUCED_ACPI`,
 *                   fixed vs control-method power/sleep button readiness
 *   - Backlight   — `_BCL` (levels) / `_BQC` (current) / `_BCM` (set)
 *
 * HARDWARE-SAFETY CONTRACT:
 *   All thermal, battery, lid, AC, and FADT capability helpers are strictly
 *   READ-ONLY (zero voltage/fan/NVRAM/firmware writes). On QEMU (no battery,
 *   AC, lid, or thermal-zone AML) every reader returns false so callers keep
 *   their honest "absent / unsupported" answer.
 *
 * Context: kernel, process context (the interpreter busy-waits). Pure decode
 * helpers in this header are freestanding and host-testable.
 */

namespace duetos::acpi
{

enum class AcpiBatStatus : u8
{
    Unknown = 0,
    NotPresent,
    Charging,
    Discharging,
    Full,
};

inline constexpr u32 kAcpiBatteryUnknown32 = 0xFFFFFFFFu;

// ACPI 6.5 §11.4.14: ThermalZone `_TMP` returns tenths of degrees Kelvin
// (0 C = 273.15 K ≈ 2732 deci-Kelvin). Reject sentinel/implausible firmware
// values outside [-100 C, +200 C].
inline constexpr u32 kAcpiZeroCelsiusDeciK = 2732u;
inline constexpr u32 kAcpiThermalMinDeciK = 1732u; // -100.0 C
inline constexpr u32 kAcpiThermalMaxDeciK = 4732u; // +200.0 C

// ACPI 6.5 §5.2.9 (Table 5.9 / 5.10): FADT PM profile & fixed feature flags.
inline constexpr u32 kAcpiFadtOffsetPmProfile = 45u;
inline constexpr u32 kAcpiFadtOffsetFlags = 112u;
inline constexpr u32 kAcpiFadtMinFlagsLen = 116u;
inline constexpr u32 kAcpiFadtFlagPwrButtonControlMethod = 1u << 4;
inline constexpr u32 kAcpiFadtFlagSlpButtonControlMethod = 1u << 5;
inline constexpr u32 kAcpiFadtFlagHwReducedAcpi = 1u << 20;
inline constexpr u32 kAcpiFadtFlagLowPowerS0Idle = 1u << 21;

struct AcpiBatteryReading
{
    AcpiBatStatus status;
    u8 percent;     // 0..100; 255 = unknown
    i32 rate_mw;    // signed: negative = discharging
    u32 voltage_mv; // 0 = unknown
    u32 design_mwh; // design capacity (mWh)
    u32 full_mwh;   // last-full-charge capacity (mWh)
    bool from_bix;  // true if populated from ACPI 5.0+ `_BIX`
    bool cycle_count_valid;
    u32 cycle_count; // `_BIX[8]` cycle count when `cycle_count_valid` is true
};

struct AcpiBatteryInfoDecoded
{
    bool valid;
    bool from_bix;
    u32 revision;          // `_BIX[0]`; 0 for `_BIF`
    u32 power_unit;        // 0 = mW(h), 1 = mA(h)
    u32 design_cap;        // raw mWh or mAh (kAcpiBatteryUnknown32 = unknown)
    u32 last_full_cap;     // raw mWh or mAh (kAcpiBatteryUnknown32 = unknown)
    u32 design_voltage_mv; // mV (kAcpiBatteryUnknown32 = unknown)
    u32 cycle_count;       // `_BIX[8]` (kAcpiBatteryUnknown32 = unknown)
};

struct AcpiPowerCapabilities
{
    bool fadt_valid;
    u8 preferred_pm_profile;       // FADT offset 45 (1=Desktop, 2=Mobile, ...)
    u32 fadt_flags;                // FADT offset 112
    bool s0ix_capable;             // FADT flags bit 21 (LOW_POWER_S0_IDLE_CAPABLE)
    bool hw_reduced_acpi;          // FADT flags bit 20 (HW_REDUCED_ACPI)
    bool fixed_power_button_ready; // !hw_reduced && !PWR_BUTTON_CM && PM1_EVT present
    bool fixed_sleep_button_ready; // !hw_reduced && !SLP_BUTTON_CM && PM1_EVT present
    bool control_method_pwr_btn;   // PWR_BUTTON bit 4 set
    bool lid_method_present;       // AML namespace declares `._LID`
    bool thermal_zone_present;     // AML namespace declares `._TMP`
    bool battery_present;          // AML namespace declares `._BST`
    bool ac_adapter_present;       // AML namespace declares `._PSR`
};

// ---------------------------------------------------------------------------
// Pure freestanding decoders (shared with kernel + host unit tests).
// ---------------------------------------------------------------------------

/// True iff an ACPI `_TMP` deci-Kelvin value lies within the plausible
/// physical thermal range [-100 C .. +200 C].
inline constexpr bool AcpiThermalDeciKelvinValid(u64 deci_k)
{
    return deci_k >= static_cast<u64>(kAcpiThermalMinDeciK) && deci_k <= static_cast<u64>(kAcpiThermalMaxDeciK);
}

/// Convert ACPI `_TMP` deci-Kelvin into signed millidegrees Celsius.
/// Returns false on out-of-range / sentinel values (0, 0xFFFFFFFF, etc.).
inline constexpr bool AcpiDeciKelvinToMilliC(u64 deci_k, i32* out_milli_c)
{
    if (out_milli_c == nullptr || !AcpiThermalDeciKelvinValid(deci_k))
        return false;
    *out_milli_c = (static_cast<i32>(deci_k) - static_cast<i32>(kAcpiZeroCelsiusDeciK)) * 100;
    return true;
}

/// Convert ACPI `_TMP` deci-Kelvin into whole degrees Celsius (truncating
/// toward zero). Returns false on out-of-range / sentinel values.
inline constexpr bool AcpiDeciKelvinToWholeC(u64 deci_k, i32* out_c)
{
    if (out_c == nullptr || !AcpiThermalDeciKelvinValid(deci_k))
        return false;
    *out_c = (static_cast<i32>(deci_k) - static_cast<i32>(kAcpiZeroCelsiusDeciK)) / 10;
    return true;
}

/// Decode a flattened `_BIF` integer package (`count >= 5`).
inline constexpr bool AcpiDecodeBatteryBif(const u64* pkg, u32 count, AcpiBatteryInfoDecoded* out)
{
    if (pkg == nullptr || out == nullptr || count < 5u)
        return false;
    *out = AcpiBatteryInfoDecoded{};
    out->valid = true;
    out->from_bix = false;
    out->revision = 0u;
    out->power_unit = static_cast<u32>(pkg[0]);
    out->design_cap = static_cast<u32>(pkg[1]);
    out->last_full_cap = static_cast<u32>(pkg[2]);
    out->design_voltage_mv = static_cast<u32>(pkg[4]);
    out->cycle_count = kAcpiBatteryUnknown32;
    return true;
}

/// Decode a flattened ACPI 5.0+ `_BIX` extended battery info package
/// (`count >= 6`). `_BIX[0]` is Revision, shifting PowerUnit/DesignCap/
/// LastFullCap/DesignVoltage by +1 relative to `_BIF`, and `_BIX[8]` carries
/// Cycle Count when `count > 8`.
inline constexpr bool AcpiDecodeBatteryBix(const u64* pkg, u32 count, AcpiBatteryInfoDecoded* out)
{
    if (pkg == nullptr || out == nullptr || count < 6u)
        return false;
    *out = AcpiBatteryInfoDecoded{};
    out->valid = true;
    out->from_bix = true;
    out->revision = static_cast<u32>(pkg[0]);
    out->power_unit = static_cast<u32>(pkg[1]);
    out->design_cap = static_cast<u32>(pkg[2]);
    out->last_full_cap = static_cast<u32>(pkg[3]);
    out->design_voltage_mv = static_cast<u32>(pkg[5]);
    out->cycle_count = (count > 8u) ? static_cast<u32>(pkg[8]) : kAcpiBatteryUnknown32;
    return true;
}

/// Combine decoded `_BIF`/`_BIX` static info with a flattened `_BST` package
/// (`bst_count >= 4`) into an `AcpiBatteryReading`.
inline constexpr bool AcpiComposeBatteryReading(const AcpiBatteryInfoDecoded& info, const u64* bst, u32 bst_count,
                                                AcpiBatteryReading* out)
{
    if (!info.valid || bst == nullptr || bst_count < 4u || out == nullptr)
        return false;

    *out = AcpiBatteryReading{};
    out->status = AcpiBatStatus::Unknown;
    out->percent = 255u;
    out->from_bix = info.from_bix;
    if (info.from_bix && info.cycle_count != kAcpiBatteryUnknown32)
    {
        out->cycle_count_valid = true;
        out->cycle_count = info.cycle_count;
    }

    const u64 bst_state = bst[0];     // bit 0 = discharging, bit 1 = charging
    const u64 bst_rate = bst[1];      // mW or mA
    const u64 bst_remaining = bst[2]; // mWh or mAh
    const u64 bst_voltage = bst[3];   // mV

    const u32 volt_mv = (bst_voltage != 0ULL && bst_voltage != kAcpiBatteryUnknown32) ? static_cast<u32>(bst_voltage)
                                                                                      : info.design_voltage_mv;
    out->voltage_mv = (volt_mv == kAcpiBatteryUnknown32) ? 0u : volt_mv;

    auto to_mwh = [&](u64 v) -> u32
    {
        if (v == kAcpiBatteryUnknown32 || v == 0ULL)
            return 0u;
        if (info.power_unit == 1u)
            return static_cast<u32>((v * static_cast<u64>(out->voltage_mv)) / 1000ULL);
        return static_cast<u32>(v);
    };

    out->design_mwh = to_mwh(info.design_cap);
    out->full_mwh = to_mwh(info.last_full_cap);

    const u32 rem_mwh = to_mwh(bst_remaining);
    if (out->full_mwh != 0u)
    {
        const u64 pct = (static_cast<u64>(rem_mwh) * 100ULL) / static_cast<u64>(out->full_mwh);
        out->percent = static_cast<u8>((pct > 100ULL) ? 100ULL : pct);
    }

    i64 rate_mw = 0;
    if (bst_rate != kAcpiBatteryUnknown32)
    {
        rate_mw = (info.power_unit == 1u) ? static_cast<i64>((bst_rate * static_cast<u64>(out->voltage_mv)) / 1000ULL)
                                          : static_cast<i64>(bst_rate);
    }

    if ((bst_state & 0x01ULL) != 0ULL)
    {
        out->status = AcpiBatStatus::Discharging;
        out->rate_mw = static_cast<i32>(-rate_mw);
    }
    else if ((bst_state & 0x02ULL) != 0ULL)
    {
        out->status = AcpiBatStatus::Charging;
        out->rate_mw = static_cast<i32>(rate_mw);
    }
    else if (out->percent != 255u && out->percent >= 95u)
    {
        out->status = AcpiBatStatus::Full;
        out->rate_mw = 0;
    }
    else
    {
        out->status = AcpiBatStatus::Unknown;
        out->rate_mw = 0;
    }
    return true;
}

/// Decode FADT `preferred_pm_profile` (offset 45) and fixed feature `flags`
/// (offset 112) into `AcpiPowerCapabilities` (strictly read-only).
inline constexpr bool AcpiDecodeFadtPowerFlags(const u8* fadt_bytes, u32 fadt_len, bool pm1_evt_present,
                                               AcpiPowerCapabilities* out)
{
    if (fadt_bytes == nullptr || out == nullptr || fadt_len < kAcpiFadtMinFlagsLen)
        return false;

    const u32 flags = static_cast<u32>(fadt_bytes[kAcpiFadtOffsetFlags]) |
                      (static_cast<u32>(fadt_bytes[kAcpiFadtOffsetFlags + 1u]) << 8u) |
                      (static_cast<u32>(fadt_bytes[kAcpiFadtOffsetFlags + 2u]) << 16u) |
                      (static_cast<u32>(fadt_bytes[kAcpiFadtOffsetFlags + 3u]) << 24u);

    out->fadt_valid = true;
    out->preferred_pm_profile = fadt_bytes[kAcpiFadtOffsetPmProfile];
    out->fadt_flags = flags;
    out->s0ix_capable = (flags & kAcpiFadtFlagLowPowerS0Idle) != 0u;
    out->hw_reduced_acpi = (flags & kAcpiFadtFlagHwReducedAcpi) != 0u;
    out->control_method_pwr_btn = (flags & kAcpiFadtFlagPwrButtonControlMethod) != 0u;
    out->fixed_power_button_ready = !out->hw_reduced_acpi && !out->control_method_pwr_btn && pm1_evt_present;
    out->fixed_sleep_button_ready =
        !out->hw_reduced_acpi && ((flags & kAcpiFadtFlagSlpButtonControlMethod) == 0u) && pm1_evt_present;
    return true;
}

// ---------------------------------------------------------------------------
// Kernel read-only ACPI power & thermal queries.
// ---------------------------------------------------------------------------

/// Evaluate the first battery device's `_STA` + (`_BIF` or `_BIX` fallback) +
/// `_BST`. Returns false if no battery method is declared or evaluation failed.
bool AcpiReadBattery(AcpiBatteryReading* out);

/// Evaluate the first ACPI ThermalZone's `_TMP` method/object (tenths of
/// degrees Kelvin, strictly read-only). Returns false if no valid thermal zone
/// exists (e.g. QEMU) or the returned value is out of range.
bool AcpiReadThermalZoneDeciK(u32* out_deci_k);

/// Evaluate the AC adapter's `_PSR`. `*online` <- (result != 0).
bool AcpiReadAcOnline(bool* online);

/// Evaluate the lid switch's `_LID`. `*open` <- (result != 0).
bool AcpiReadLid(bool* open);

/// Which laptop power device the namespace path of a Notify() names, from its
/// `_HID` (then `_CID`). Evaluates AML: process context only.
drivers::power::PowerEventKind AcpiPowerClassifyDevice(const char* dev_path);

/// Query read-only FADT power capabilities (`LOW_POWER_S0_IDLE_CAPABLE` / S0ix,
/// fixed power/sleep button readiness) and AML `_LID`/`_TMP`/`_BST`/`_PSR`
/// presence. Never writes to hardware or firmware registers.
bool AcpiQueryPowerCapabilities(AcpiPowerCapabilities* out);

/// Read-only convenience predicates backed by `AcpiQueryPowerCapabilities`.
bool AcpiIsS0ixCapable();
bool AcpiFixedPowerButtonReady();
bool AcpiHasLidSwitch();

/// Backlight via the ACPI video methods. Levels: `_BCL` package
/// (the leading two AC/battery defaults are skipped — only the
/// real level list is returned). Get/Set: `_BQC`/`_BCM`.
bool AcpiBacklightLevels(u32* levels, u32 cap, u32* count);
bool AcpiBacklightGet(u32* level);
bool AcpiBacklightSet(u32 level);

// ---------------------------------------------------------------------------
// ACPI EC `_Qxx` -> Power-Policy Routing.
// ---------------------------------------------------------------------------

enum class AcpiPowerActionKind : u8
{
    None = 0,
    RefreshBattery,
    RefreshAcAdapter,
    RefreshLidAndWake,
    EvaluateThermalTrip,
    StepBrightnessUp,
    StepBrightnessDown,
    DispatchHotkey,
};

constexpr const char* AcpiPowerActionName(AcpiPowerActionKind action)
{
    switch (action)
    {
    case AcpiPowerActionKind::RefreshBattery:
        return "refresh-battery";
    case AcpiPowerActionKind::RefreshAcAdapter:
        return "refresh-ac";
    case AcpiPowerActionKind::RefreshLidAndWake:
        return "refresh-lid";
    case AcpiPowerActionKind::EvaluateThermalTrip:
        return "thermal-trip";
    case AcpiPowerActionKind::StepBrightnessUp:
        return "brightness-up";
    case AcpiPowerActionKind::StepBrightnessDown:
        return "brightness-down";
    case AcpiPowerActionKind::DispatchHotkey:
        return "hotkey";
    case AcpiPowerActionKind::None:
        break;
    }
    return "none";
}

constexpr AcpiPowerActionKind AcpiMapEcEventToPowerAction(EcQueryEventKind kind)
{
    switch (kind)
    {
    case EcQueryEventKind::BatteryThreshold:
        return AcpiPowerActionKind::RefreshBattery;
    case EcQueryEventKind::AcAdapterChange:
        return AcpiPowerActionKind::RefreshAcAdapter;
    case EcQueryEventKind::LidStateChange:
        return AcpiPowerActionKind::RefreshLidAndWake;
    case EcQueryEventKind::ThermalTrip:
        return AcpiPowerActionKind::EvaluateThermalTrip;
    case EcQueryEventKind::BrightnessUp:
        return AcpiPowerActionKind::StepBrightnessUp;
    case EcQueryEventKind::BrightnessDown:
        return AcpiPowerActionKind::StepBrightnessDown;
    case EcQueryEventKind::Hotkey:
        return AcpiPowerActionKind::DispatchHotkey;
    case EcQueryEventKind::Unknown:
        break;
    }
    return AcpiPowerActionKind::None;
}

// Bit positions intentionally match duetos::power::kS0ixWake* constants so
// EC `_Qxx` wake causes route directly into S0ix wake-source matching.
inline constexpr u32 kAcpiPowerWakeNone = 0u;
inline constexpr u32 kAcpiPowerWakeRtc = 1u << 0;
inline constexpr u32 kAcpiPowerWakePowerButton = 1u << 1;
inline constexpr u32 kAcpiPowerWakeLid = 1u << 2;
inline constexpr u32 kAcpiPowerWakeKeyboardHid = 1u << 3;
inline constexpr u32 kAcpiPowerWakeNetworkWol = 1u << 4;
inline constexpr u32 kAcpiPowerWakeEcQuery = 1u << 5;

constexpr u32 AcpiEcEventToWakeSourceMask(EcQueryEventKind kind)
{
    switch (kind)
    {
    case EcQueryEventKind::LidStateChange:
        return kAcpiPowerWakeLid | kAcpiPowerWakeEcQuery;
    case EcQueryEventKind::Hotkey:
        return kAcpiPowerWakeKeyboardHid | kAcpiPowerWakeEcQuery;
    case EcQueryEventKind::BatteryThreshold:
    case EcQueryEventKind::AcAdapterChange:
    case EcQueryEventKind::ThermalTrip:
        return kAcpiPowerWakeEcQuery;
    case EcQueryEventKind::BrightnessUp:
    case EcQueryEventKind::BrightnessDown:
    case EcQueryEventKind::Unknown:
        break;
    }
    return kAcpiPowerWakeNone;
}

struct AcpiPowerEventRoutingStats
{
    u64 total_routed = 0ULL;
    u64 battery_refreshes = 0ULL;
    u64 ac_refreshes = 0ULL;
    u64 lid_refreshes = 0ULL;
    u64 thermal_trips = 0ULL;
    u64 brightness_up = 0ULL;
    u64 brightness_down = 0ULL;
    u64 hotkeys = 0ULL;
    u64 unknown_events = 0ULL;
    u8 last_query_code = 0u;
    AcpiPowerActionKind last_action = AcpiPowerActionKind::None;
    u64 wake_causes_signaled = 0ULL;
    u32 last_wake_mask = kAcpiPowerWakeNone;
    u8 last_wake_query_code = 0u;
};

struct AcpiPowerRouteCallbacks
{
    void (*on_battery)(u8 query_code, void* ctx) = nullptr;
    void (*on_ac)(u8 query_code, void* ctx) = nullptr;
    void (*on_lid)(u8 query_code, void* ctx) = nullptr;
    void (*on_thermal)(u8 query_code, void* ctx) = nullptr;
    void (*on_brightness)(i32 delta_steps, u8 query_code, void* ctx) = nullptr;
    void (*on_hotkey)(u8 query_code, void* ctx) = nullptr;
    void* ctx = nullptr;
    void (*on_wake_cause)(u8 query_code, u32 wake_source_mask, void* ctx) = nullptr;
};

/// Pure freestanding router mapping an EC `_Qxx` event into an ACPI power
/// action, updating counters and invoking any registered policy callback.
inline AcpiPowerActionKind AcpiPowerRouteEcEvent(const EcQueryEvent& ev, AcpiPowerEventRoutingStats* stats,
                                                 const AcpiPowerRouteCallbacks* callbacks = nullptr)
{
    const AcpiPowerActionKind action = AcpiMapEcEventToPowerAction(ev.kind);
    if (stats != nullptr)
    {
        ++stats->total_routed;
        stats->last_query_code = ev.query_code;
        stats->last_action = action;
    }

    switch (action)
    {
    case AcpiPowerActionKind::RefreshBattery:
        if (stats != nullptr)
        {
            ++stats->battery_refreshes;
        }
        if (callbacks != nullptr && callbacks->on_battery != nullptr)
        {
            callbacks->on_battery(ev.query_code, callbacks->ctx);
        }
        break;
    case AcpiPowerActionKind::RefreshAcAdapter:
        if (stats != nullptr)
        {
            ++stats->ac_refreshes;
        }
        if (callbacks != nullptr && callbacks->on_ac != nullptr)
        {
            callbacks->on_ac(ev.query_code, callbacks->ctx);
        }
        break;
    case AcpiPowerActionKind::RefreshLidAndWake:
        if (stats != nullptr)
        {
            ++stats->lid_refreshes;
        }
        if (callbacks != nullptr && callbacks->on_lid != nullptr)
        {
            callbacks->on_lid(ev.query_code, callbacks->ctx);
        }
        break;
    case AcpiPowerActionKind::EvaluateThermalTrip:
        if (stats != nullptr)
        {
            ++stats->thermal_trips;
        }
        if (callbacks != nullptr && callbacks->on_thermal != nullptr)
        {
            callbacks->on_thermal(ev.query_code, callbacks->ctx);
        }
        break;
    case AcpiPowerActionKind::StepBrightnessUp:
        if (stats != nullptr)
        {
            ++stats->brightness_up;
        }
        if (callbacks != nullptr && callbacks->on_brightness != nullptr)
        {
            callbacks->on_brightness(1, ev.query_code, callbacks->ctx);
        }
        break;
    case AcpiPowerActionKind::StepBrightnessDown:
        if (stats != nullptr)
        {
            ++stats->brightness_down;
        }
        if (callbacks != nullptr && callbacks->on_brightness != nullptr)
        {
            callbacks->on_brightness(-1, ev.query_code, callbacks->ctx);
        }
        break;
    case AcpiPowerActionKind::DispatchHotkey:
        if (stats != nullptr)
        {
            ++stats->hotkeys;
        }
        if (callbacks != nullptr && callbacks->on_hotkey != nullptr)
        {
            callbacks->on_hotkey(ev.query_code, callbacks->ctx);
        }
        break;
    case AcpiPowerActionKind::None:
        if (stats != nullptr)
        {
            ++stats->unknown_events;
        }
        break;
    }

    const u32 wake_mask = AcpiEcEventToWakeSourceMask(ev.kind);
    if (wake_mask != kAcpiPowerWakeNone)
    {
        if (stats != nullptr)
        {
            ++stats->wake_causes_signaled;
            stats->last_wake_mask = wake_mask;
            stats->last_wake_query_code = ev.query_code;
        }
        if (callbacks != nullptr && callbacks->on_wake_cause != nullptr)
        {
            callbacks->on_wake_cause(ev.query_code, wake_mask, callbacks->ctx);
        }
    }
    return action;
}

/// Install the ACPI power-policy subscriber on `AcpiEcEventRouter()`. When
/// `callbacks == nullptr`, events are only counted. The kernel's callbacks are
/// in kernel/env/power_actions.cpp.
bool AcpiPowerInstallEcRouting(const AcpiPowerRouteCallbacks* callbacks = nullptr);
bool AcpiPowerUninstallEcRouting();
AcpiPowerEventRoutingStats AcpiPowerGetRoutingStats();

/// Drain pending EC `_Qxx` queries (hardware CMD_QUERY when EC is present plus
/// any queued router events) subject to storm protection and return the
/// combined S0ix-compatible wake-source bitmask (`kAcpiPowerWake*`).
u32 AcpiPowerDrainEcWakeSources(u32 max_events = 16u, u8* out_last_query_code = nullptr);

#if defined(DUETOS_HOST_TEST)
void AcpiPowerResetRoutingForHostTest();
#endif

/// Boot self-test: exercises the namespace scan + decode path and
/// asserts graceful "absent" behaviour on platforms (QEMU) with no
/// power AML. Emits one `[acpi/power] selftest PASS` line.
void AcpiPowerSelfTest();

} // namespace duetos::acpi
