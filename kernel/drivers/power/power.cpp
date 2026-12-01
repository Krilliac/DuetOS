#include "drivers/power/power.h"

#include "acpi/acpi.h"
#include "acpi/acpi_power.h"
#include "acpi/ec.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smbios.h"
#include "arch/x86_64/thermal.h"
#include "core/init.h"
#include "core/panic.h"
#include "log/klog.h"
#include "security/driver_domain.h"
#include "sync/spinlock.h"

namespace duetos::drivers::power
{

namespace
{

sync::SpinLock g_power_lock{};
constinit bool g_initialized = false;
PowerSnapshot g_snapshot = {};
PolicyState g_policy_state = {};

BatterySampleState ToPolicyBatteryState(BatteryState s)
{
    switch (s)
    {
    case kBatNotPresent:
        return BatterySampleState::NotPresent;
    case kBatCharging:
        return BatterySampleState::Charging;
    case kBatDischarging:
        return BatterySampleState::Discharging;
    case kBatFull:
        return BatterySampleState::Full;
    case kBatUnknown:
        break;
    }
    return BatterySampleState::Unknown;
}

PolicyInput BuildPolicyInput(const PowerSnapshot& s)
{
    PolicyInput in{};
    in.cpu_temp_valid = s.cpu_temp_valid;
    in.cpu_temp_c = s.cpu_temp_c;
    in.package_temp_valid = s.package_temp_valid;
    in.package_temp_c = s.package_temp_c;
    in.tj_max_valid = s.tj_max_valid;
    in.tj_max_c = s.tj_max_c;
    in.thermal_throttle_hit = s.thermal_throttle_hit;
    in.ac_known = (s.ac != kAcUnknown);
    in.ac_online = (s.ac == kAcOnline);
    in.battery_state = ToPolicyBatteryState(s.battery.state);
    in.battery_percent = s.battery.percent;
    return in;
}

void LogPolicyTransitions(const PolicyEvaluation& ev, u8 bat_pct)
{
    if (ev.thermal_changed)
    {
        if (ev.thermal_band == ThermalBand::Critical)
        {
            KLOG_ERROR_V("drivers/power", "thermal policy band -> critical, temp_c", ev.effective_temp_c);
        }
        else if (ev.thermal_band == ThermalBand::Hot)
        {
            KLOG_WARN_V("drivers/power", "thermal policy band -> hot, temp_c", ev.effective_temp_c);
        }
        else if (ev.thermal_band != ThermalBand::Unknown)
        {
            KLOG_INFO_2V("drivers/power", "thermal policy band transition", "band", static_cast<u64>(ev.thermal_band),
                         "temp_c", ev.effective_temp_c);
        }
    }
    if (ev.battery_changed)
    {
        if (ev.battery_band == BatteryBand::Critical)
        {
            KLOG_ERROR_V("drivers/power", "battery policy band -> critical, percent", bat_pct);
        }
        else if (ev.battery_band == BatteryBand::Low)
        {
            KLOG_WARN_V("drivers/power", "battery policy band -> low, percent", bat_pct);
        }
        else if (ev.battery_band == BatteryBand::Healthy &&
                 (ev.prev_battery_band == BatteryBand::Low || ev.prev_battery_band == BatteryBand::Critical))
        {
            KLOG_INFO_V("drivers/power", "battery policy recovered -> healthy, percent", bat_pct);
        }
    }
}

void PopulateThermal(PowerSnapshot& s)
{
    const arch::ThermalReading t = arch::ThermalRead();
    s.cpu_temp_valid = t.core_valid;
    s.cpu_temp_c = t.core_valid ? t.core_temp_c : 0;
    s.package_temp_valid = t.package_valid;
    s.package_temp_c = t.package_valid ? t.package_temp_c : 0;
    s.tj_max_valid = t.tj_max_valid;
    s.tj_max_c = t.tj_max_valid ? t.tj_max_c : 0;
    s.thermal_throttle_hit = t.thermal_throttle_hit;
}

BatteryState MapBatStatus(acpi::AcpiBatStatus s)
{
    switch (s)
    {
    case acpi::AcpiBatStatus::Charging:
        return kBatCharging;
    case acpi::AcpiBatStatus::Discharging:
        return kBatDischarging;
    case acpi::AcpiBatStatus::Full:
        return kBatFull;
    case acpi::AcpiBatStatus::NotPresent:
        return kBatNotPresent;
    default:
        return kBatUnknown;
    }
}

// Pull live battery / AC / lid state from ACPI via the AML
// interpreter. Returns true iff any real datum was obtained (so the
// caller can clear backend_is_stub). On a platform with no power
// AML (QEMU) this leaves the SMBIOS-derived fields untouched.
bool PopulateAcpiPower(PowerSnapshot& s)
{
    bool any = false;

    acpi::AcpiBatteryReading b{};
    if (acpi::AcpiReadBattery(&b))
    {
        s.battery.state = MapBatStatus(b.status);
        s.battery.percent = b.percent;
        s.battery.rate_mw = b.rate_mw;
        s.battery.voltage_mv = b.voltage_mv;
        s.battery.design_capacity_mwh = b.design_mwh;
        s.battery.full_capacity_mwh = b.full_mwh;
        any = true;
    }

    bool online = false;
    if (acpi::AcpiReadAcOnline(&online))
    {
        s.ac = online ? kAcOnline : kAcOffline;
        any = true;
    }

    bool lid_open = false;
    if (acpi::AcpiReadLid(&lid_open))
    {
        s.lid_present = true;
        s.lid_open = lid_open;
        any = true;
    }
    return any;
}

} // namespace

void PowerInit()
{
    KLOG_TRACE_SCOPE("drivers/power", "PowerInit");
    KASSERT(!g_initialized, "drivers/power", "PowerInit called twice");
    g_initialized = true;

    g_snapshot.chassis_is_laptop = arch::SmbiosIsLaptopChassis();

    // Sensible defaults; ACPI overrides what it can read.
    g_snapshot.ac = kAcUnknown;
    g_snapshot.battery.state = kBatUnknown;
    g_snapshot.battery.percent = 255;
    g_snapshot.battery.rate_mw = 0;
    g_snapshot.battery.voltage_mv = 0;
    g_snapshot.battery.design_capacity_mwh = 0;
    g_snapshot.battery.full_capacity_mwh = 0;
    g_snapshot.lid_present = false;
    g_snapshot.lid_open = true;

    // Bring up the ACPI EC first so battery `_BST` methods that read
    // EmbeddedControl FieldUnits resolve, then pull live state.
    acpi::AcpiEcInit();
    const bool acpi_live = PopulateAcpiPower(g_snapshot);

    if (!acpi_live)
    {
        // No ACPI power AML (e.g. QEMU). Fall back to the SMBIOS /
        // AML-name heuristic for battery *presence* only.
        const bool aml_bat = acpi::AmlContainsName("BAT0") || acpi::AmlContainsName("BAT1");
        if (aml_bat || g_snapshot.chassis_is_laptop)
        {
            g_snapshot.ac = kAcUnknown;
            g_snapshot.battery.state = kBatUnknown;
            g_snapshot.battery.percent = 255;
        }
        else
        {
            g_snapshot.ac = kAcOnline;
            g_snapshot.battery.state = kBatNotPresent;
            g_snapshot.battery.percent = 0;
        }
    }
    // "stub" now means: no live ACPI power backend on this platform.
    g_snapshot.backend_is_stub = !acpi_live;

    PopulateThermal(g_snapshot);
    const PolicyEvaluation init_ev = EvaluateThermalBatteryPolicy(&g_policy_state, BuildPolicyInput(g_snapshot));
    g_snapshot.thermal_band = init_ev.thermal_band;
    g_snapshot.battery_band = init_ev.battery_band;

    arch::SerialWrite("[power] chassis=");
    arch::SerialWrite(g_snapshot.chassis_is_laptop ? "laptop-like" : "desktop/server");
    arch::SerialWrite(" acpi=");
    arch::SerialWrite(acpi_live ? "live" : "absent");
    arch::SerialWrite(" ec=");
    arch::SerialWrite(acpi::AcpiEcPresent() ? "present" : "absent");
    arch::SerialWrite(" ac=");
    arch::SerialWrite(AcStateName(g_snapshot.ac));
    arch::SerialWrite(" battery=");
    arch::SerialWrite(BatteryStateName(g_snapshot.battery.state));
    arch::SerialWrite(" lid=");
    arch::SerialWrite(g_snapshot.lid_present ? (g_snapshot.lid_open ? "open" : "closed") : "n/a");
    arch::SerialWrite(" thermal_band=");
    arch::SerialWrite(ThermalBandName(g_snapshot.thermal_band));
    arch::SerialWrite(" battery_band=");
    arch::SerialWrite(BatteryBandName(g_snapshot.battery_band));
    arch::SerialWrite(" cpu_temp=");
    if (g_snapshot.cpu_temp_c != 0)
    {
        arch::SerialWriteHex(g_snapshot.cpu_temp_c);
        arch::SerialWrite("C");
    }
    else
    {
        arch::SerialWrite("?");
    }
    arch::SerialWrite("\n");

    if (g_snapshot.backend_is_stub)
        core::Log(core::LogLevel::Warn, "drivers/power",
                  "no live ACPI power backend on this platform — battery/AC unknown; thermal is real MSR data");
    else
        core::Log(core::LogLevel::Info, "drivers/power", "live ACPI power backend — battery/AC/lid from AML");
}

namespace
{

void SampleAndEvaluate(PowerSnapshot* out_snapshot, PolicyEvaluation* out_eval)
{
    PowerSnapshot sample{};
    {
        sync::SpinLockGuard guard(g_power_lock);
        sample = g_snapshot;
    }
    PopulateThermal(sample);
    // Re-poll ACPI so battery percent / AC / lid track changes.
    if (!sample.backend_is_stub)
        (void)PopulateAcpiPower(sample);

    PolicyEvaluation ev{};
    {
        sync::SpinLockGuard guard(g_power_lock);
        ev = EvaluateThermalBatteryPolicy(&g_policy_state, BuildPolicyInput(sample));
        sample.thermal_band = ev.thermal_band;
        sample.battery_band = ev.battery_band;
        g_snapshot = sample;
    }
    LogPolicyTransitions(ev, sample.battery.percent);
    if (out_snapshot != nullptr)
        *out_snapshot = sample;
    if (out_eval != nullptr)
        *out_eval = ev;
}

} // namespace

PowerSnapshot PowerSnapshotRead()
{
    PowerSnapshot sample{};
    SampleAndEvaluate(&sample, nullptr);
    return sample;
}

PolicyEvaluation PowerPolicyEvaluate()
{
    PolicyEvaluation ev{};
    SampleAndEvaluate(nullptr, &ev);
    return ev;
}

const char* AcStateName(AcState s)
{
    switch (s)
    {
    case kAcOnline:
        return "online";
    case kAcOffline:
        return "offline";
    default:
        return "unknown";
    }
}

const char* BatteryStateName(BatteryState s)
{
    switch (s)
    {
    case kBatCharging:
        return "charging";
    case kBatDischarging:
        return "discharging";
    case kBatFull:
        return "full";
    case kBatUnknown:
        return "unknown";
    default:
        return "not-present";
    }
}

::duetos::core::Result<void> PowerShutdown()
{
    {
        sync::SpinLockGuard guard(g_power_lock);
        g_policy_state = {};
        g_snapshot = {};
        g_initialized = false;
    }
    KLOG_INFO("drivers/power", "power fault domain torn down");
    return {};
}

namespace
{

::duetos::core::Result<void> RegisterPowerModule()
{
    ::duetos::security::RegisterDriverDomain(
        "drivers/power",
        []() -> ::duetos::core::Result<void>
        {
            PowerInit();
            return {};
        },
        []() -> ::duetos::core::Result<void> { return PowerShutdown(); });
    return {};
}

} // namespace

KERNEL_INITCALL(Drivers, "drivers/power.module", RegisterPowerModule)

} // namespace duetos::drivers::power
