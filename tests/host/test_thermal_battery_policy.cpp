// test_thermal_battery_policy.cpp — hosted unit test for thermal & battery
// hysteresis policy evaluation in kernel/drivers/power/thermal_battery_policy.h.

#include "host_test_helper.h"

#include "drivers/power/thermal_battery_policy.h"

using namespace duetos_host_test;
using namespace duetos::drivers::power;
using duetos::u8;

int main()
{
    // 1. Unknown/unpopulated sensors remain Unknown (never fake Normal/Healthy).
    {
        PolicyState st{};
        PolicyInput in{};
        in.battery_state = BatterySampleState::Unknown;
        in.battery_percent = 255;
        const PolicyEvaluation ev = EvaluateThermalBatteryPolicy(&st, in);
        EXPECT_EQ(static_cast<int>(ev.thermal_band), static_cast<int>(ThermalBand::Unknown));
        EXPECT_EQ(static_cast<int>(ev.battery_band), static_cast<int>(BatteryBand::Unknown));
    }

    // 2. Thermal hysteresis across Normal -> Warm -> Hot -> Critical and recovery.
    {
        PolicyState st{};
        PolicyInput in{};
        in.cpu_temp_valid = true;
        in.cpu_temp_c = 55;
        in.ac_known = true;
        in.ac_online = true;
        in.battery_state = BatterySampleState::NotPresent;

        // With TjMax=100: warm=78, hot=88, critical=97 (hysteresis=4).
        in.tj_max_valid = true;
        in.tj_max_c = 100;

        auto eval = [&](u8 cpu_c, u8 pkg_c, bool throttle)
        {
            in.cpu_temp_c = cpu_c;
            in.package_temp_c = pkg_c;
            in.package_temp_valid = (pkg_c != 0);
            in.thermal_throttle_hit = throttle;
            return EvaluateThermalBatteryPolicy(&st, in);
        };

        auto ev = eval(55, 0, false);
        EXPECT_EQ(static_cast<int>(ev.thermal_band), static_cast<int>(ThermalBand::Normal));
        EXPECT_EQ(static_cast<int>(ev.battery_band), static_cast<int>(BatteryBand::NotApplicable));
        EXPECT_TRUE(ev.thermal_changed);

        // Rising edge to 78C enters Warm.
        ev = eval(78, 0, false);
        EXPECT_EQ(static_cast<int>(ev.thermal_band), static_cast<int>(ThermalBand::Warm));
        EXPECT_TRUE(ev.thermal_changed);

        // Oscillating down to 75C stays Warm (exit is <= 74C).
        ev = eval(75, 0, false);
        EXPECT_EQ(static_cast<int>(ev.thermal_band), static_cast<int>(ThermalBand::Warm));
        EXPECT_FALSE(ev.thermal_changed);

        // Package temp exceeding core temp drives Hot (88C).
        ev = eval(75, 88, false);
        EXPECT_EQ(static_cast<int>(ev.thermal_band), static_cast<int>(ThermalBand::Hot));
        EXPECT_EQ(ev.effective_temp_c, u8(88));
        EXPECT_TRUE(ev.thermal_changed);

        // Dropping to 85C stays Hot (exit <= 84C).
        ev = eval(85, 84, false);
        EXPECT_EQ(static_cast<int>(ev.thermal_band), static_cast<int>(ThermalBand::Hot));

        // Hardware throttle flag forces Critical even at 80C, and holds Critical
        // until both throttle clears AND temp drops <= 93C.
        ev = eval(80, 0, true);
        EXPECT_EQ(static_cast<int>(ev.thermal_band), static_cast<int>(ThermalBand::Critical));
        ev = eval(94, 0, false);
        EXPECT_EQ(static_cast<int>(ev.thermal_band), static_cast<int>(ThermalBand::Critical));

        // Clearing throttle and dropping to 86C steps down from Critical (<=93) into
        // Hot (>84), then 70C steps cleanly back to Normal (<=74).
        ev = eval(86, 0, false);
        EXPECT_EQ(static_cast<int>(ev.thermal_band), static_cast<int>(ThermalBand::Hot));
        ev = eval(70, 0, false);
        EXPECT_EQ(static_cast<int>(ev.thermal_band), static_cast<int>(ThermalBand::Normal));
    }

    // 3. Battery bands with hysteresis and AC-plugged suppression.
    {
        PolicyState st{};
        PolicyInput in{};
        in.cpu_temp_valid = true;
        in.cpu_temp_c = 45;
        in.ac_known = true;
        in.ac_online = false;
        in.battery_state = BatterySampleState::Discharging;
        in.battery_percent = 50;

        auto ev = EvaluateThermalBatteryPolicy(&st, in);
        EXPECT_EQ(static_cast<int>(ev.battery_band), static_cast<int>(BatteryBand::Healthy));

        // 20% enters Low on AC offline.
        in.battery_percent = 20;
        ev = EvaluateThermalBatteryPolicy(&st, in);
        EXPECT_EQ(static_cast<int>(ev.battery_band), static_cast<int>(BatteryBand::Low));

        // Bouncing to 24% stays Low (must reach >= 25% or plug AC to exit).
        in.battery_percent = 24;
        ev = EvaluateThermalBatteryPolicy(&st, in);
        EXPECT_EQ(static_cast<int>(ev.battery_band), static_cast<int>(BatteryBand::Low));
        EXPECT_FALSE(ev.battery_changed);

        // 7% enters Critical; bouncing to 11% holds Critical (< 12%).
        in.battery_percent = 7;
        ev = EvaluateThermalBatteryPolicy(&st, in);
        EXPECT_EQ(static_cast<int>(ev.battery_band), static_cast<int>(BatteryBand::Critical));
        in.battery_percent = 11;
        ev = EvaluateThermalBatteryPolicy(&st, in);
        EXPECT_EQ(static_cast<int>(ev.battery_band), static_cast<int>(BatteryBand::Critical));

        // Rising to 12% steps back to Low (still < 25%).
        in.battery_percent = 12;
        ev = EvaluateThermalBatteryPolicy(&st, in);
        EXPECT_EQ(static_cast<int>(ev.battery_band), static_cast<int>(BatteryBand::Low));

        // Plugging in AC at 5% immediately clears Low/Critical alert -> Healthy.
        in.battery_percent = 5;
        in.ac_online = true;
        in.battery_state = BatterySampleState::Charging;
        ev = EvaluateThermalBatteryPolicy(&st, in);
        EXPECT_EQ(static_cast<int>(ev.battery_band), static_cast<int>(BatteryBand::Healthy));
        EXPECT_TRUE(ev.battery_changed);

        // Unplugging at 5% immediately re-arms Critical.
        in.ac_online = false;
        in.battery_state = BatterySampleState::Discharging;
        ev = EvaluateThermalBatteryPolicy(&st, in);
        EXPECT_EQ(static_cast<int>(ev.battery_band), static_cast<int>(BatteryBand::Critical));
    }

    // 4. The firmware has a battery but no readable charger state (_PSR).
    // Discharging means "on battery" by itself; anything else stays Unknown.
    {
        PolicyState st{};
        PolicyInput in{};
        in.ac_known = false;
        in.battery_state = BatterySampleState::Discharging;
        const struct
        {
            u8 percent;
            BatteryBand want;
        } rows[] = {
            {100, BatteryBand::Healthy}, {21, BatteryBand::Healthy},  {20, BatteryBand::Low},
            {24, BatteryBand::Low},      {7, BatteryBand::Critical},  {0, BatteryBand::Critical},
            {11, BatteryBand::Critical}, {25, BatteryBand::Healthy},  {101, BatteryBand::Unknown},
            {5, BatteryBand::Critical},  {255, BatteryBand::Unknown},
        };
        for (const auto& row : rows)
        {
            in.battery_percent = row.percent;
            const PolicyEvaluation ev = EvaluateThermalBatteryPolicy(&st, in);
            EXPECT_EQ(static_cast<int>(ev.battery_band), static_cast<int>(row.want));
        }
        in.battery_percent = 5;
        in.battery_state = BatterySampleState::Unknown;
        EXPECT_EQ(static_cast<int>(EvaluateThermalBatteryPolicy(&st, in).battery_band),
                  static_cast<int>(BatteryBand::Unknown));
        in.battery_state = BatterySampleState::Charging;
        EXPECT_EQ(static_cast<int>(EvaluateThermalBatteryPolicy(&st, in).battery_band),
                  static_cast<int>(BatteryBand::Healthy));
    }

    return finish_main("thermal_battery_policy");
}
