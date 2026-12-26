#pragma once

#include "drivers/power/power.h"
#include "util/types.h"

/*
 * DuetOS -- laptop power events: device classification, storm limit and the
 * event-to-action table.
 *
 * FREESTANDING on purpose: no locks, no AML, no UI calls, so
 * tests/host/test_power_event_actions.cpp runs the exact kernel decisions.
 * `kernel/env/environment.cpp` (the env-monitor task) owns the state objects
 * and carries the actions out; nothing here is shared between tasks.
 *
 * An event only says "look again": battery, charger and lid state always come
 * from a fresh PowerSnapshot, so a lost or suppressed event is made good by
 * the next poll. The power button is the exception, its Notify is the state.
 */

namespace duetos::drivers::power
{

enum class PowerEventKind : u8
{
    None = 0,
    Battery,
    AcAdapter,
    Lid,
    PowerButton,
};
inline constexpr u32 kPowerEventKindCount = 5u;

/// Device kind of an EISA-encoded `_HID` / `_CID` integer (the
/// encoding of "PNP0C0A" is 0x0A0CD041, ACPI 6.5 section 5.6.7).
constexpr PowerEventKind PowerEventKindFromEisaId(u64 id)
{
    switch (id)
    {
    case 0x0A0CD041ULL: // PNP0C0A control-method battery
        return PowerEventKind::Battery;
    case 0x0D0CD041ULL: // PNP0C0D lid
        return PowerEventKind::Lid;
    case 0x0C0CD041ULL: // PNP0C0C power button
        return PowerEventKind::PowerButton;
    default:
        return PowerEventKind::None;
    }
}

/// Device kind of a string `_HID` / `_CID`.
constexpr PowerEventKind PowerEventKindFromHid(const char* hid)
{
    if (hid == nullptr)
        return PowerEventKind::None;
    auto is = [hid](const char* want)
    {
        u32 i = 0;
        while (want[i] != '\0' && hid[i] == want[i])
            ++i;
        return want[i] == '\0' && hid[i] == '\0';
    };
    if (is("ACPI0003"))
        return PowerEventKind::AcAdapter;
    if (is("PNP0C0A"))
        return PowerEventKind::Battery;
    if (is("PNP0C0D"))
        return PowerEventKind::Lid;
    if (is("PNP0C0C"))
        return PowerEventKind::PowerButton;
    return PowerEventKind::None;
}

/// Does Notify(device, value) matter? Any code on a battery, charger or lid
/// means "sample again". On a power button only 0x80 is a press; 0x02 says
/// the button woke the machine.
constexpr bool PowerEventIsRelevant(PowerEventKind kind, u32 value)
{
    if (kind == PowerEventKind::None)
        return false;
    return kind != PowerEventKind::PowerButton || value == 0x80u;
}

/// At most one accepted event per device kind in this window.
inline constexpr u64 kPowerEventMinGapNs = 1000000000ULL;

struct PowerEventGate
{
    u64 last_ns[kPowerEventKindCount] = {};
    bool seen[kPowerEventKindCount] = {};
    u32 suppressed = 0;
};

/// Rate limit against firmware that sends Notify storms. False means "do not
/// sample for this one"; the poll period covers it.
constexpr bool PowerEventAccept(PowerEventGate* gate, PowerEventKind kind, u64 now_ns)
{
    const u32 i = static_cast<u32>(kind);
    if (gate == nullptr || kind == PowerEventKind::None || i >= kPowerEventKindCount)
        return false;
    if (gate->seen[i] && now_ns >= gate->last_ns[i] && now_ns - gate->last_ns[i] < kPowerEventMinGapNs)
    {
        ++gate->suppressed;
        return false;
    }
    gate->seen[i] = true;
    gate->last_ns[i] = now_ns;
    return true;
}

/// After a wake, presses are dropped for this long, counted from env-monitor's
/// first pass after the sleep: the press that woke the machine is queued when
/// that pass evaluates the GPE method, or one 2 s poll period later.
inline constexpr u64 kPowerButtonWakeGraceNs = 3000000000ULL;

/// Is a power button press now a request to shut down? `asleep`: a sleep
/// transition is in progress. `resumed_ns`: env-monitor's first pass after the
/// last one, 0 = none.
/// The press that wakes the machine is not one, and some firmware sends the
/// same Notify(0x80) for it instead of 0x02.
constexpr bool PowerButtonIsRequest(bool asleep, u64 resumed_ns, u64 now_ns)
{
    if (asleep)
        return false;
    if (resumed_ns == 0)
        return true;
    // A `now` from before the wake was noted is inside the window too.
    return now_ns >= resumed_ns && now_ns - resumed_ns >= kPowerButtonWakeGraceNs;
}

struct PowerActions
{
    bool battery_low = false;
    bool battery_critical = false;
    bool charger_plugged = false;
    bool charger_unplugged = false;
    bool lock_screen = false;
    bool display_off = false;
    bool display_on = false;

    constexpr bool operator==(const PowerActions&) const = default;
};

struct PowerActionState
{
    BatteryBand told_band = BatteryBand::Healthy; // last band the user was told about
    AcState ac = kAcUnknown;                      // last known charger state
    bool lid_seen = false;
    bool lid_open = true;
    bool display_off_by_lid = false; // set and cleared by the caller, by result
};

/// Compare a fresh snapshot with what was acted on before. `ui_ready`: an
/// unlocked desktop is on screen, so a notification will be seen; until then
/// a battery warning stays owed. `input_since_off`: the user touched an input
/// device after the lid switched the display off.
/// No automatic shutdown at Critical: that needs a save/hibernate policy.
constexpr PowerActions PowerActionsStep(PowerActionState* st, const PowerSnapshot& s, bool ui_ready,
                                        bool input_since_off)
{
    PowerActions a{};
    if (st == nullptr)
        return a;

    const bool alert = s.battery_band == BatteryBand::Low || s.battery_band == BatteryBand::Critical;
    if (alert)
    {
        if (ui_ready && static_cast<u8>(s.battery_band) > static_cast<u8>(st->told_band))
        {
            a.battery_low = s.battery_band == BatteryBand::Low;
            a.battery_critical = s.battery_band == BatteryBand::Critical;
            st->told_band = s.battery_band;
        }
    }
    else if (s.battery_band != BatteryBand::Unknown) // Unknown = a failed read, not a recovery
    {
        st->told_band = BatteryBand::Healthy;
    }

    if (s.ac != kAcUnknown)
    {
        if (st->ac != kAcUnknown && st->ac != s.ac)
        {
            a.charger_plugged = ui_ready && s.ac == kAcOnline;
            a.charger_unplugged = ui_ready && s.ac == kAcOffline;
        }
        st->ac = s.ac;
    }

    if (s.lid_present)
    {
        if (st->lid_seen && st->lid_open && !s.lid_open)
        {
            a.lock_screen = true;
            a.display_off = true;
        }
        st->lid_seen = true;
        st->lid_open = s.lid_open;
    }
    if (st->display_off_by_lid && !a.display_off && (st->lid_open || input_since_off))
        a.display_on = true;
    return a;
}

enum class BatteryNotice : u8
{
    Unplugged,
    Low,
    Critical,
};

/// Notification text, always terminated and cut at `cap`. `percent` above 100
/// means the firmware gave no charge figure.
constexpr void BatteryNoticeText(BatteryNotice notice, u8 percent, char* out, u32 cap)
{
    if (out == nullptr || cap == 0)
        return;
    u32 n = 0;
    auto put = [&](const char* s)
    {
        while (*s != '\0' && n + 1 < cap)
            out[n++] = *s++;
    };
    put(notice == BatteryNotice::Unplugged ? "On battery power" : "Battery ");
    if (percent <= 100)
    {
        if (notice == BatteryNotice::Unplugged)
            put(": ");
        char digits[5] = {};
        u32 d = 0;
        if (percent >= 100)
            digits[d++] = '1';
        if (percent >= 10)
            digits[d++] = static_cast<char>('0' + (percent / 10) % 10);
        digits[d++] = static_cast<char>('0' + percent % 10);
        digits[d++] = '%';
        put(digits);
    }
    else if (notice != BatteryNotice::Unplugged) // no figure, but the firmware says low
    {
        put("low");
    }
    if (notice == BatteryNotice::Low)
        put(". Connect the charger.");
    else if (notice == BatteryNotice::Critical)
        put(". Save your work and connect the charger now.");
    out[n] = '\0';
}

} // namespace duetos::drivers::power
