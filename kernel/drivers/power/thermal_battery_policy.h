#pragma once

#include "util/types.h"

/*
 * DuetOS — Thermal & battery policy evaluator with hysteresis.
 *
 * FREESTANDING on purpose: pure state-machine transitions over normalized
 * thermal and ACPI/SMBIOS battery inputs. No MMIO, no locks, no kernel
 * globals, so `tests/host/test_thermal_battery_policy.cpp` exercises the
 * exact kernel state machine directly on host builds.
 *
 * Design principles:
 *   - Hysteresis on every escalation boundary prevents alert flapping when a
 *     sensor oscillates around a threshold (e.g. CPU hovering at 85 C, or
 *     discharging battery jittering around 20%).
 *   - Battery alerts are gated on AC offline / discharging: plugging into AC
 *     or entering Charging/Full immediately clears Low/Critical battery
 *     alerts without waiting for charge percentage hysteresis.
 *   - Hardware throttle flags (IA32_THERM_STATUS PROCHOT/log) immediately
 *     escalate thermal state to Critical regardless of raw temperature lag,
 *     and block step-down until both temperature clears hysteresis and the
 *     throttle condition clears.
 */

namespace duetos::drivers::power
{

enum class ThermalBand : u8
{
    Unknown = 0,
    Normal,
    Warm,
    Hot,
    Critical,
};

enum class BatteryBand : u8
{
    Unknown = 0,
    NotApplicable,
    Healthy,
    Low,
    Critical,
};

enum class BatterySampleState : u8
{
    NotPresent = 0,
    Unknown,
    Charging,
    Discharging,
    Full,
};

struct PolicyThresholds
{
    u8 thermal_warm_c = 70;
    u8 thermal_hot_c = 85;
    u8 thermal_critical_c = 95;
    u8 thermal_hysteresis_c = 4;
    u8 battery_low_enter_pct = 20;
    u8 battery_low_exit_pct = 25;
    u8 battery_critical_enter_pct = 7;
    u8 battery_critical_exit_pct = 12;
};

struct PolicyInput
{
    bool cpu_temp_valid;
    u8 cpu_temp_c;
    bool package_temp_valid;
    u8 package_temp_c;
    bool tj_max_valid;
    u8 tj_max_c;
    bool thermal_throttle_hit;
    bool ac_known;
    bool ac_online;
    BatterySampleState battery_state;
    u8 battery_percent; // 0..100 valid, 255 = unknown
};

struct PolicyState
{
    ThermalBand thermal_band = ThermalBand::Unknown;
    BatteryBand battery_band = BatteryBand::Unknown;
    u8 effective_temp_c = 0;
    u8 last_battery_pct = 255;
};

struct PolicyEvaluation
{
    ThermalBand thermal_band = ThermalBand::Unknown;
    ThermalBand prev_thermal_band = ThermalBand::Unknown;
    bool thermal_changed = false;
    u8 effective_temp_c = 0;
    BatteryBand battery_band = BatteryBand::Unknown;
    BatteryBand prev_battery_band = BatteryBand::Unknown;
    bool battery_changed = false;
};

constexpr u8 SubSatU8(u8 a, u8 b)
{
    return (a > b) ? static_cast<u8>(a - b) : 0;
}

/// Derive platform-aware thermal thresholds when TjMax is reported, keeping
/// strict ordering (`warm < hot < critical`) and safe fallbacks otherwise.
constexpr PolicyThresholds ResolvePolicyThresholds(const PolicyThresholds& base, bool tj_max_valid, u8 tj_max_c)
{
    PolicyThresholds out = base;
    if (tj_max_valid && tj_max_c >= 50)
    {
        out.thermal_critical_c = static_cast<u8>(tj_max_c - 3);
        out.thermal_hot_c = static_cast<u8>(tj_max_c - 12);
        out.thermal_warm_c = static_cast<u8>(tj_max_c - 22);
    }
    return out;
}

constexpr ThermalBand EvaluateThermalBand(ThermalBand prev, bool temp_valid, u8 temp_c, bool throttle_hit,
                                          const PolicyThresholds& t)
{
    if (!temp_valid)
        return throttle_hit ? ThermalBand::Critical : ThermalBand::Unknown;

    if (throttle_hit || temp_c >= t.thermal_critical_c)
        return ThermalBand::Critical;

    if (prev == ThermalBand::Critical && temp_c > SubSatU8(t.thermal_critical_c, t.thermal_hysteresis_c))
        return ThermalBand::Critical;

    if (temp_c >= t.thermal_hot_c)
        return ThermalBand::Hot;

    if ((prev == ThermalBand::Hot || prev == ThermalBand::Critical) &&
        temp_c > SubSatU8(t.thermal_hot_c, t.thermal_hysteresis_c))
        return ThermalBand::Hot;

    if (temp_c >= t.thermal_warm_c)
        return ThermalBand::Warm;

    if ((prev == ThermalBand::Warm || prev == ThermalBand::Hot || prev == ThermalBand::Critical) &&
        temp_c > SubSatU8(t.thermal_warm_c, t.thermal_hysteresis_c))
        return ThermalBand::Warm;

    return ThermalBand::Normal;
}

constexpr BatteryBand EvaluateBatteryBand(BatteryBand prev, bool ac_known, bool ac_online, BatterySampleState state,
                                          u8 percent, const PolicyThresholds& t)
{
    if (state == BatterySampleState::NotPresent)
        return BatteryBand::NotApplicable;

    // Plugged-in / charging / full immediately suppresses unplugged low-battery
    // warnings so transient AC transitions do not leave latched alerts behind.
    if ((ac_known && ac_online) || state == BatterySampleState::Charging || state == BatterySampleState::Full)
        return BatteryBand::Healthy;

    // Without a readable charger state (no _PSR) a discharging battery still
    // says that the machine runs on it.
    if (state == BatterySampleState::Unknown || (!ac_known && state != BatterySampleState::Discharging) ||
        percent > 100)
        return BatteryBand::Unknown;

    // On battery with a valid percentage (0..100).
    if (percent <= t.battery_critical_enter_pct)
        return BatteryBand::Critical;

    if (prev == BatteryBand::Critical && percent < t.battery_critical_exit_pct)
        return BatteryBand::Critical;

    if (percent <= t.battery_low_enter_pct)
        return BatteryBand::Low;

    if ((prev == BatteryBand::Low || prev == BatteryBand::Critical) && percent < t.battery_low_exit_pct)
        return BatteryBand::Low;

    return BatteryBand::Healthy;
}

constexpr PolicyEvaluation EvaluateThermalBatteryPolicy(PolicyState* state, const PolicyInput& input,
                                                        const PolicyThresholds& base_thresholds = PolicyThresholds{})
{
    PolicyEvaluation ev{};
    if (state == nullptr)
        return ev;

    ev.prev_thermal_band = state->thermal_band;
    ev.prev_battery_band = state->battery_band;

    const bool temp_valid = input.cpu_temp_valid || input.package_temp_valid;
    u8 effective_temp = 0;
    if (input.cpu_temp_valid && input.package_temp_valid)
        effective_temp = (input.cpu_temp_c >= input.package_temp_c) ? input.cpu_temp_c : input.package_temp_c;
    else if (input.cpu_temp_valid)
        effective_temp = input.cpu_temp_c;
    else if (input.package_temp_valid)
        effective_temp = input.package_temp_c;

    const PolicyThresholds t = ResolvePolicyThresholds(base_thresholds, input.tj_max_valid, input.tj_max_c);
    ev.effective_temp_c = effective_temp;
    ev.thermal_band =
        EvaluateThermalBand(state->thermal_band, temp_valid, effective_temp, input.thermal_throttle_hit, t);
    ev.battery_band = EvaluateBatteryBand(state->battery_band, input.ac_known, input.ac_online, input.battery_state,
                                          input.battery_percent, t);

    ev.thermal_changed = (ev.thermal_band != state->thermal_band);
    ev.battery_changed = (ev.battery_band != state->battery_band);

    state->thermal_band = ev.thermal_band;
    state->battery_band = ev.battery_band;
    state->effective_temp_c = effective_temp;
    state->last_battery_pct = input.battery_percent;
    return ev;
}

constexpr const char* ThermalBandName(ThermalBand b)
{
    switch (b)
    {
    case ThermalBand::Normal:
        return "normal";
    case ThermalBand::Warm:
        return "warm";
    case ThermalBand::Hot:
        return "hot";
    case ThermalBand::Critical:
        return "critical";
    case ThermalBand::Unknown:
        break;
    }
    return "unknown";
}

constexpr const char* BatteryBandName(BatteryBand b)
{
    switch (b)
    {
    case BatteryBand::NotApplicable:
        return "n/a";
    case BatteryBand::Healthy:
        return "healthy";
    case BatteryBand::Low:
        return "low";
    case BatteryBand::Critical:
        return "critical";
    case BatteryBand::Unknown:
        break;
    }
    return "unknown";
}

} // namespace duetos::drivers::power
