// The taskbar and the tray flyout read the power snapshot while they compose a
// frame. A read must not evaluate ACPI methods (slow embedded-controller port
// I/O on a laptop); only an explicit refresh may. power.cpp is compiled
// verbatim here against a counting fake ACPI reader.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/acpi_power.h"
#include "acpi/ec.h"
#include "arch/x86_64/smbios.h"
#include "arch/x86_64/thermal.h"
#include "crypto_host_shims.h"
#include "drivers/power/power.h"
#include "time/timekeeper.h"

using namespace duetos;

namespace
{
u32 g_battery_evals = 0;
u32 g_ac_evals = 0;
u32 g_lid_evals = 0;
u32 g_thermal_reads = 0;
u8 g_percent = 80;
bool g_online = true;
u64 g_now_ns = 1000000000ULL;
} // namespace

namespace duetos::time
{
u64 MonotonicNs()
{
    return g_now_ns;
}
} // namespace duetos::time

namespace duetos::arch
{
bool IsEmulator()
{
    return false;
}
bool SmbiosIsLaptopChassis()
{
    return true;
}
ThermalReading ThermalRead()
{
    ++g_thermal_reads;
    ThermalReading r{};
    r.valid = true;
    r.core_valid = true;
    r.core_temp_c = 45u;
    return r;
}
} // namespace duetos::arch

namespace duetos::acpi
{
bool AmlContainsName(const char*)
{
    return true;
}
void AcpiEcInit() {}
bool AcpiEcPresent()
{
    return true;
}
bool AcpiReadBattery(AcpiBatteryReading* out)
{
    ++g_battery_evals;
    *out = {};
    out->status = g_online ? AcpiBatStatus::Charging : AcpiBatStatus::Discharging;
    out->percent = g_percent;
    return true;
}
bool AcpiReadAcOnline(bool* online)
{
    ++g_ac_evals;
    *online = g_online;
    return true;
}
bool AcpiReadLid(bool* open)
{
    ++g_lid_evals;
    *open = true;
    return true;
}
} // namespace duetos::acpi

int main()
{
    namespace power = duetos::drivers::power;

    power::PowerInit();
    EXPECT_EQ(g_battery_evals, 1u);

    // One hundred repaints: no ACPI evaluation and no sensor read.
    const u32 bat0 = g_battery_evals;
    const u32 ac0 = g_ac_evals;
    const u32 lid0 = g_lid_evals;
    const u32 thermal0 = g_thermal_reads;
    for (u32 i = 0; i < 100; ++i)
    {
        g_now_ns += 16000000ULL; // 60 Hz
        const power::PowerSnapshot s = power::PowerSnapshotRead();
        EXPECT_FALSE(s.backend_is_stub);
        EXPECT_EQ(s.battery.percent, 80u);
    }
    EXPECT_EQ(g_battery_evals - bat0, 0u);
    EXPECT_EQ(g_ac_evals - ac0, 0u);
    EXPECT_EQ(g_lid_evals - lid0, 0u);
    EXPECT_EQ(g_thermal_reads - thermal0, 0u);

    // The policy pass (env-monitor) samples once and publishes for readers.
    g_percent = 5;
    g_online = false;
    const power::PolicyEvaluation ev = power::PowerPolicyEvaluate();
    EXPECT_EQ(g_battery_evals - bat0, 1u);
    EXPECT_TRUE(ev.battery_changed);
    EXPECT_TRUE(ev.battery_band == power::BatteryBand::Critical);
    const power::PowerSnapshot after = power::PowerSnapshotRead();
    EXPECT_EQ(after.battery.percent, 5u);
    EXPECT_EQ(after.ac, power::kAcOffline);
    EXPECT_EQ(g_battery_evals - bat0, 1u);

    // An explicit refresh (shell `power`) samples every time and is counted.
    const u64 count0 = power::PowerRefreshCount();
    g_percent = 60;
    EXPECT_EQ(power::PowerSnapshotRefresh().battery.percent, 60u);
    EXPECT_EQ(power::PowerSnapshotRead().battery.percent, 60u);
    EXPECT_EQ(power::PowerRefreshCount() - count0, 1u);
    EXPECT_EQ(g_battery_evals - bat0, 2u);

    (void)power::PowerShutdown();
    return duetos_host_test::finish_main("power_snapshot_cache");
}
