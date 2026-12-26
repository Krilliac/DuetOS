// Laptop power events: which device a Notify() belongs to, how a Notify storm
// is limited, and which user-visible action a change of battery, charger, lid
// or button state causes (kernel/drivers/power/power_events.h).

#include "host_test_helper.h"

#include "drivers/power/power_events.h"

#include <cstring>

using namespace duetos;
using namespace duetos::drivers::power;

namespace
{

PowerSnapshot Snap(BatteryBand band, AcState ac, bool lid_open = true)
{
    PowerSnapshot s{};
    s.battery_band = band;
    s.ac = ac;
    s.lid_present = true;
    s.lid_open = lid_open;
    return s;
}

void TestClassify()
{
    EXPECT_TRUE(PowerEventKindFromEisaId(0x0A0CD041ULL) == PowerEventKind::Battery);
    EXPECT_TRUE(PowerEventKindFromEisaId(0x0D0CD041ULL) == PowerEventKind::Lid);
    EXPECT_TRUE(PowerEventKindFromEisaId(0x0C0CD041ULL) == PowerEventKind::PowerButton);
    EXPECT_TRUE(PowerEventKindFromEisaId(0x090CD041ULL) == PowerEventKind::None); // the EC
    EXPECT_TRUE(PowerEventKindFromHid("ACPI0003") == PowerEventKind::AcAdapter);
    EXPECT_TRUE(PowerEventKindFromHid("PNP0C0A") == PowerEventKind::Battery);
    EXPECT_TRUE(PowerEventKindFromHid("PNP0C0D") == PowerEventKind::Lid);
    EXPECT_TRUE(PowerEventKindFromHid("PNP0C0C") == PowerEventKind::PowerButton);
    EXPECT_TRUE(PowerEventKindFromHid("PNP0C0") == PowerEventKind::None);
    EXPECT_TRUE(PowerEventKindFromHid(nullptr) == PowerEventKind::None);

    // 0x80 is a press; 0x02 says the button woke the machine and must not
    // shut it down again.
    EXPECT_TRUE(PowerEventIsRelevant(PowerEventKind::PowerButton, 0x80u));
    EXPECT_FALSE(PowerEventIsRelevant(PowerEventKind::PowerButton, 0x02u));
    EXPECT_TRUE(PowerEventIsRelevant(PowerEventKind::Battery, 0x81u));
    EXPECT_FALSE(PowerEventIsRelevant(PowerEventKind::None, 0x80u));
}

// The press that wakes the machine must not switch it off again. Some firmware
// sends the same Notify(0x80) for both.
void TestWakePressIsNotARequest()
{
    const u64 woke = 9000000000ULL;
    const u64 sec = 1000000000ULL;
    EXPECT_TRUE(PowerButtonIsRequest(false, 0, 0)); // never slept
    EXPECT_TRUE(PowerButtonIsRequest(false, 0, ~0ULL));
    EXPECT_FALSE(PowerButtonIsRequest(true, 0, woke));
    EXPECT_FALSE(PowerButtonIsRequest(true, 1, woke));
    EXPECT_FALSE(PowerButtonIsRequest(false, woke, woke));
    // The queue may be drained a whole 2 s poll period after the wake.
    EXPECT_FALSE(PowerButtonIsRequest(false, woke, woke + 2 * sec));
    // `now` was read before the wake was noted.
    EXPECT_FALSE(PowerButtonIsRequest(false, woke, woke - 1));
    EXPECT_FALSE(PowerButtonIsRequest(false, woke, woke + 3 * sec - 1));
    EXPECT_TRUE(PowerButtonIsRequest(false, woke, woke + 3 * sec));
    EXPECT_TRUE(PowerButtonIsRequest(false, woke, ~0ULL));
}

void TestStormLimit()
{
    PowerEventGate gate{};
    const u64 t0 = 5000000000ULL;
    u32 accepted = 0;
    for (u32 i = 0; i < 1000; ++i) // 1000 Notify calls inside one second
        accepted += PowerEventAccept(&gate, PowerEventKind::Battery, t0 + i * 999000ULL) ? 1u : 0u;
    EXPECT_EQ(accepted, 1u);
    EXPECT_EQ(gate.suppressed, 999u);
    // Another device is not held back by the noisy one.
    EXPECT_TRUE(PowerEventAccept(&gate, PowerEventKind::Lid, t0 + 1000ULL));
    EXPECT_TRUE(PowerEventAccept(&gate, PowerEventKind::Battery, t0 + kPowerEventMinGapNs));
    EXPECT_FALSE(PowerEventAccept(&gate, PowerEventKind::None, t0));
}

void TestBatteryNotifications()
{
    PowerActionState st{};
    // Already critical at boot: told once, and only when a desktop can show it.
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Critical, kAcOffline), false, false) == PowerActions{});
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Critical, kAcOffline), true, false).battery_critical);
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Critical, kAcOffline), true, false) == PowerActions{});
    // A failed read in between does not repeat it.
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Unknown, kAcOffline), true, false) == PowerActions{});
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Critical, kAcOffline), true, false) == PowerActions{});
    // Charged and drained again: Low, then Critical, once each; no shutdown.
    (void)PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOffline), true, false);
    const PowerActions low = PowerActionsStep(&st, Snap(BatteryBand::Low, kAcOffline), true, false);
    EXPECT_TRUE(low.battery_low);
    EXPECT_FALSE(low.battery_critical);
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Low, kAcOffline), true, false) == PowerActions{});
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Critical, kAcOffline), true, false).battery_critical);
    // Critical back to Low is not news.
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Low, kAcOffline), true, false) == PowerActions{});
}

void TestCharger()
{
    PowerActionState st{};
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOnline), true, false) == PowerActions{});
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOffline), true, false).charger_unplugged);
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcUnknown), true, false) == PowerActions{});
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOffline), true, false) == PowerActions{});
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOnline), true, false).charger_plugged);
}

void TestLid()
{
    PowerActionState st{};
    // Booting with the lid closed (docked) is not a lid-close event.
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOnline, false), true, false) == PowerActions{});
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOnline, true), true, false) == PowerActions{});

    // Closing locks and darkens, with or without a desktop on screen.
    const PowerActions closed = PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOnline, false), false, false);
    EXPECT_TRUE(closed.lock_screen);
    EXPECT_TRUE(closed.display_off);
    EXPECT_FALSE(closed.display_on);
    st.display_off_by_lid = true; // the caller switched the display off
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOnline, false), false, false) == PowerActions{});

    // Opening lights the display again, and keeps asking until it worked.
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOnline, true), false, false).display_on);
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOnline, true), false, false).display_on);
    st.display_off_by_lid = false;
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOnline, true), false, false) == PowerActions{});

    // A stuck lid sensor must not leave the screen dark while someone types.
    (void)PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOnline, false), false, false);
    st.display_off_by_lid = true;
    EXPECT_TRUE(PowerActionsStep(&st, Snap(BatteryBand::Healthy, kAcOnline, false), false, true).display_on);

    // No lid switch: nothing.
    PowerActionState none{};
    PowerSnapshot s = Snap(BatteryBand::Healthy, kAcOnline, true);
    s.lid_present = false;
    (void)PowerActionsStep(&none, s, true, false);
    s.lid_open = false;
    EXPECT_TRUE(PowerActionsStep(&none, s, true, false) == PowerActions{});
}

bool TextIs(BatteryNotice notice, u8 percent, const char* want)
{
    char text[96];
    BatteryNoticeText(notice, percent, text, sizeof(text));
    return std::strcmp(text, want) == 0;
}

void TestNoticeText()
{
    EXPECT_TRUE(TextIs(BatteryNotice::Unplugged, 60, "On battery power: 60%"));
    EXPECT_TRUE(TextIs(BatteryNotice::Unplugged, 100, "On battery power: 100%"));
    EXPECT_TRUE(TextIs(BatteryNotice::Low, 9, "Battery 9%. Connect the charger."));
    EXPECT_TRUE(TextIs(BatteryNotice::Critical, 255, "Battery low. Save your work and connect the charger now."));
    // No charge figure is not a low battery.
    EXPECT_TRUE(TextIs(BatteryNotice::Unplugged, 255, "On battery power"));
    char small[8];
    BatteryNoticeText(BatteryNotice::Critical, 5, small, sizeof(small));
    EXPECT_TRUE(std::strcmp(small, "Battery") == 0);
}

} // namespace

int main()
{
    TestClassify();
    TestWakePressIsNotARequest();
    TestStormLimit();
    TestBatteryNotifications();
    TestCharger();
    TestLid();
    TestNoticeText();
    return duetos_host_test::finish_main("power_event_actions");
}
