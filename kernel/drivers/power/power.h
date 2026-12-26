#pragma once

#include "drivers/power/thermal_battery_policy.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — Power / battery / thermal shell, v0.
 *
 * Umbrella for anything that isn't "CPU instruction" or "PCI
 * device" but still reports energy / thermal / presence state:
 *
 *   - AC adapter presence (plugged vs on-battery).
 *   - Battery state (present / charging / discharging / percent
 *     / rate / voltage).
 *   - Thermal zones (passive/active trip points, current temp).
 *   - Power buttons (power / sleep / lid).
 *   - PSU reachable (some server boards expose PSU over SMBus).
 *
 * Scope (v0):
 *   - Live ACPI power data via the AML interpreter: battery
 *     `_STA`/`_BIF`/`_BST`, AC `_PSR`, lid `_LID` — decoded by
 *     `kernel/acpi/acpi_power.cpp`, with the ACPI EC driver
 *     (`kernel/acpi/ec.cpp`) backing any EmbeddedControl
 *     FieldUnits those methods read. `backend_is_stub` is cleared
 *     whenever live data is present and re-polled each
 *     `PowerSnapshotRefresh`; if ACPI was unavailable at boot,
 *     `PowerSnapshotRefresh` / `PowerPolicyEvaluate` perform a
 *     rate-limited periodic EC + ACPI re-probe and transition out
 *     of stub mode once live AML answers.
 *   - UI code reads the published snapshot (`PowerSnapshotRead`),
 *     which never runs AML. The `env-monitor` task refreshes it
 *     every poll period (about 2 s) and on every power event.
 *   - On firmware with no power AML (QEMU) we fall back to the
 *     SMBIOS chassis heuristic for battery *presence* only.
 *   - MSR thermal reading (from arch::ThermalRead) folded in
 *     as the CPU thermal source.
 *
 * Not in scope (still):
 *   - SMBus master driver — some PSUs expose smart-battery data
 *     over SMBus.
 *   - S3/S0ix suspend-to-RAM wake plumbing.
 *   - Per-vendor register backlight (the ACPI `_BCM` path is
 *     handled by `kernel/acpi/acpi_power.cpp`).
 *
 * Context: kernel. `PowerInit` runs once at boot after SMBIOS
 * + thermal probes.
 */

namespace duetos::drivers::power
{

enum AcState : u8
{
    kAcUnknown = 0,
    kAcOnline,  // wall power present
    kAcOffline, // on battery
};

enum BatteryState : u8
{
    kBatNotPresent = 0,
    kBatUnknown,
    kBatCharging,
    kBatDischarging,
    kBatFull,
};

struct BatteryInfo
{
    BatteryState state;
    u8 percent;     // 0..100; 255 = unknown
    i32 rate_mw;    // charge/discharge rate in mW; negative = discharge
    u32 voltage_mv; // 0 = unknown
    u32 design_capacity_mwh;
    u32 full_capacity_mwh;
};

struct PowerSnapshot
{
    AcState ac;
    BatteryInfo battery;
    bool chassis_is_laptop; // from SMBIOS chassis type
    // Thermal, from arch::ThermalRead. The `*_valid` flags are the
    // honest answer to "does this machine have a temperature sensor" —
    // 0 C is a legal reading on a cold machine, so a zero-sentinel
    // cannot carry that fact. A UI must render the invalid case as
    // unsupported, never as a number.
    bool cpu_temp_valid;
    u8 cpu_temp_c;
    bool package_temp_valid;
    u8 package_temp_c;
    bool tj_max_valid;
    u8 tj_max_c;
    bool thermal_throttle_hit;
    bool backend_is_stub; // true only when no live ACPI power data
    bool lid_present;     // firmware declared a _LID method
    bool lid_open;        // valid iff lid_present
    ThermalBand thermal_band;
    BatteryBand battery_band;
};

/// Probe SMBIOS + MSR thermal, build the initial snapshot, evaluate
/// initial thermal/battery policy state, and log a summary. Safe
/// single-init until `PowerShutdown`.
void PowerInit();

/// Tear down the power domain so `RestartDriverDomain("drivers/power")`
/// can cleanly re-initialize snapshot and policy hysteresis state.
::duetos::core::Result<void> PowerShutdown();

/// Copy of the last published snapshot: a leaf spinlock and a copy, no AML,
/// no MSR read. Any context, including a compose pass.
PowerSnapshot PowerSnapshotRead();

/// Take a full sample (thermal MSRs + live ACPI battery/AC/lid, usually slow
/// embedded-controller port I/O), run the hysteresis policy and publish the
/// result. Process context only, never under CompositorLock.
PowerSnapshot PowerSnapshotRefresh();

/// Same sample as `PowerSnapshotRefresh`, returning the band transitions.
/// `env-monitor` calls it once per pass.
PolicyEvaluation PowerPolicyEvaluate();

/// Number of full samples taken since boot. It must follow the poll period,
/// not the frame rate.
u64 PowerRefreshCount();

const char* AcStateName(AcState s);
const char* BatteryStateName(BatteryState s);

} // namespace duetos::drivers::power
