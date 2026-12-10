// test_backlight_drivers.cpp -- hosted ASan+UBSan unit tests for the display
// backlight framework and vendor drivers (pure halves):
//   - kernel/drivers/video/backlight/backlight_core.h (registry, percent<->raw
//     mapping, Linux video_detect policy summary, persistence helpers)
//   - kernel/drivers/video/backlight/acpi_video_bl.h (Linux acpi_video.c
//     _BCL parsing quirks, _BQC index quirk, next-level stepping, _DOS, _DOD)
//   - kernel/drivers/video/backlight/edp_aux_bl.h (VESA eDP DPCD caps and the
//     drm_edp_backlight_* sequence against a mock DPCD)
//   - kernel/drivers/video/backlight/intel_backlight.h (PCH table, variant
//     selection, SPT/BXT/CNP register decode, duty composition)
//   - kernel/drivers/video/backlight/apple_gmux_bl.h (EISAID, _CRS parsing,
//     PIO/indexed gmux protocol against a mock port space)

#include "host_test_helper.h"

#include "drivers/video/backlight/acpi_video_bl.h"
#include "drivers/video/backlight/apple_gmux_bl.h"
#include "drivers/video/backlight/backlight_core.h"
#include "drivers/video/backlight/edp_aux_bl.h"
#include "drivers/video/backlight/intel_backlight.h"

#include <cstring>

using namespace duetos_host_test;
using namespace duetos::drivers::video::backlight;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

// ---------------------------------------------------------------------------
// Core: mapping, registry, policy, persistence
// ---------------------------------------------------------------------------

bool NopSet(void*, u32)
{
    return true;
}

bool NopGet(void*, u32* raw)
{
    *raw = 0u;
    return true;
}

BacklightDeviceDesc ContinuousDesc(const char* name, BacklightProvider p, u32 max)
{
    BacklightDeviceDesc d{};
    d.name = name;
    d.type = BacklightType::Raw;
    d.provider = p;
    d.max_brightness = max;
    d.min_safe_raw = BacklightDefaultMinSafeRaw(max);
    d.ops = BacklightDeviceOps{NopGet, NopSet, nullptr};
    return d;
}

void TestCoreMapping()
{
    EXPECT_EQ(BacklightRescale(50u, 100u, 1000u), 500u);
    EXPECT_EQ(BacklightRescale(1u, 3u, 100u), 33u);
    EXPECT_EQ(BacklightRescale(2u, 3u, 100u), 67u);    // rounds
    EXPECT_EQ(BacklightRescale(500u, 100u, 10u), 10u); // saturates
    EXPECT_EQ(BacklightRescale(5u, 0u, 10u), 0u);

    // Continuous Intel-like PWM: max 0x2710 (10000), floor ceil(1%) = 100.
    const BacklightDeviceDesc pwm = ContinuousDesc("pwm", BacklightProvider::IntelPwm, 10000u);
    EXPECT_TRUE(BacklightDescValid(pwm));
    EXPECT_EQ(pwm.min_safe_raw, 100u);
    EXPECT_EQ(BacklightPercentToRaw(pwm, 0u), 100u); // never blank
    EXPECT_EQ(BacklightPercentToRaw(pwm, 50u), 5000u);
    EXPECT_EQ(BacklightPercentToRaw(pwm, 100u), 10000u);
    EXPECT_EQ(BacklightPercentToRaw(pwm, 250u), 10000u);
    EXPECT_EQ(BacklightRawToPercent(pwm, 5000u), u8(50));
    EXPECT_EQ(BacklightRawToPercent(pwm, 99999u), u8(100));
    u32 lv[128]{};
    const u32 n = BacklightPercentLevels(pwm, lv, 128u);
    EXPECT_EQ(n, 100u);
    EXPECT_EQ(lv[0], 1u);
    EXPECT_EQ(lv[99], 100u);

    // Tiny max (eDP 8-bit with pn = 3 -> max 7): floor 1 raw = 15%.
    const BacklightDeviceDesc tiny = ContinuousDesc("tiny", BacklightProvider::EdpDpcdAux, 7u);
    EXPECT_EQ(tiny.min_safe_raw, 1u);
    EXPECT_EQ(BacklightPercentLevels(tiny, lv, 128u), 86u); // 15..100
    EXPECT_EQ(lv[0], 15u);
    for (u32 p = 0u; p <= 100u; ++p)
    {
        const u32 raw = BacklightPercentToRaw(tiny, p);
        EXPECT_TRUE(raw >= 1u && raw <= 7u);
    }

    // Discrete ACPI-like device.
    static const u8 kPct[5] = {0u, 25u, 50u, 75u, 100u};
    BacklightDeviceDesc acpi{};
    acpi.name = "acpi";
    acpi.type = BacklightType::Firmware;
    acpi.provider = BacklightProvider::AcpiVideo;
    acpi.max_brightness = 4u;
    acpi.level_pct = kPct;
    acpi.level_count = 5u;
    acpi.ops = BacklightDeviceOps{NopGet, NopSet, nullptr};
    EXPECT_TRUE(BacklightDescValid(acpi));
    EXPECT_EQ(BacklightPercentToRaw(acpi, 30u), 1u);
    EXPECT_EQ(BacklightPercentToRaw(acpi, 63u), 3u); // 63 nearer 75
    EXPECT_EQ(BacklightPercentToRaw(acpi, 62u), 2u);
    EXPECT_EQ(BacklightPercentToRaw(acpi, 0u), 0u);
    EXPECT_EQ(BacklightRawToPercent(acpi, 3u), u8(75));
    EXPECT_EQ(BacklightRawToPercent(acpi, 99u), u8(100));
    EXPECT_EQ(BacklightPercentLevels(acpi, lv, 128u), 5u);

    // Invalid descriptors.
    BacklightDeviceDesc bad = acpi;
    bad.level_count = 4u; // != max + 1
    EXPECT_FALSE(BacklightDescValid(bad));
    static const u8 kUnsorted[3] = {10u, 5u, 20u};
    bad = acpi;
    bad.level_pct = kUnsorted;
    bad.level_count = 3u;
    bad.max_brightness = 2u;
    EXPECT_FALSE(BacklightDescValid(bad));
    bad = pwm;
    bad.ops.set = nullptr;
    EXPECT_FALSE(BacklightDescValid(bad));
    bad = pwm;
    bad.max_brightness = 0u;
    EXPECT_FALSE(BacklightDescValid(bad));
    bad = pwm;
    bad.min_safe_raw = 20000u;
    EXPECT_FALSE(BacklightDescValid(bad));
}

void TestCoreRegistry()
{
    BacklightRegistry reg{};
    reg.Reset();
    EXPECT_EQ(reg.Count(), 0u);
    const u32 a = reg.Register(ContinuousDesc("intel_backlight", BacklightProvider::IntelPwm, 1000u));
    const u32 b = reg.Register(ContinuousDesc("edp_aux", BacklightProvider::EdpDpcdAux, 255u));
    EXPECT_NE(a, kBacklightInvalidId);
    EXPECT_NE(b, kBacklightInvalidId);
    EXPECT_NE(a, b);
    // Duplicate provider + name is rejected.
    EXPECT_EQ(reg.Register(ContinuousDesc("intel_backlight", BacklightProvider::IntelPwm, 1000u)), kBacklightInvalidId);
    EXPECT_EQ(reg.Count(), 2u);
    EXPECT_TRUE(reg.FindByProvider(BacklightProvider::EdpDpcdAux) != nullptr);
    EXPECT_TRUE(reg.FindByProvider(BacklightProvider::AppleGmux) == nullptr);
    EXPECT_TRUE(reg.Nth(1u) != nullptr && reg.Nth(1u)->id == b);
    EXPECT_TRUE(reg.Nth(2u) == nullptr);

    EXPECT_TRUE(reg.NoteHwChange(a, 500u));
    EXPECT_FALSE(reg.NoteHwChange(a, 5000u)); // out of range
    EXPECT_FALSE(reg.NoteHwChange(999u, 1u));
    EXPECT_EQ(reg.Find(a)->last_raw, 500u);
    EXPECT_EQ(reg.Find(a)->hw_changes, 1ull);

    EXPECT_TRUE(reg.Unregister(a));
    EXPECT_FALSE(reg.Unregister(a));
    EXPECT_TRUE(reg.Find(a) == nullptr);
    EXPECT_EQ(reg.Count(), 1u);

    // Fill to capacity (one slot already used by `b`).
    static const char* const kNames[] = {"d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9"};
    u32 ok = 0u;
    for (u32 i = 0u; i < kBacklightMaxDevices + 2u; ++i)
    {
        if (reg.Register(ContinuousDesc(kNames[i], BacklightProvider::AppleGmux, 10u)) != kBacklightInvalidId)
            ++ok;
    }
    EXPECT_EQ(ok, kBacklightMaxDevices - 1u);
    EXPECT_EQ(reg.Count(), kBacklightMaxDevices);

    // Zero-initialised registry (constinit kernel instance) still works.
    BacklightRegistry z{};
    EXPECT_NE(z.Register(ContinuousDesc("x", BacklightProvider::IntelPwm, 10u)), kBacklightInvalidId);
}

void TestCorePolicy()
{
    BacklightPolicyInputs in{};
    EXPECT_EQ(static_cast<int>(BacklightSelectType(in)), static_cast<int>(BacklightSelection::None));

    // Desktop with ACPI video only -> firmware.
    in.acpi_video_backlight = true;
    EXPECT_EQ(static_cast<int>(BacklightSelectType(in)), static_cast<int>(BacklightSelection::AcpiVideo));

    // Desktop: a native probe without internal-panel evidence stays firmware
    // even on Win8 firmware.
    in.native_probed = true;
    in.prefer_native = true;
    EXPECT_EQ(static_cast<int>(BacklightSelectType(in)), static_cast<int>(BacklightSelection::AcpiVideo));

    // Laptop, Win8+ firmware -> native (Linux prefer_native_over_acpi_video).
    in.internal_panel = true;
    EXPECT_EQ(static_cast<int>(BacklightSelectType(in)), static_cast<int>(BacklightSelection::Native));

    // Laptop, pre-Win8 firmware -> ACPI video still wins.
    in.prefer_native = false;
    EXPECT_EQ(static_cast<int>(BacklightSelectType(in)), static_cast<int>(BacklightSelection::AcpiVideo));

    // Laptop without ACPI video -> native.
    in.acpi_video_backlight = false;
    EXPECT_EQ(static_cast<int>(BacklightSelectType(in)), static_cast<int>(BacklightSelection::Native));

    // gmux beats everything except an override.
    in.apple_gmux_present = true;
    in.acpi_video_backlight = true;
    EXPECT_EQ(static_cast<int>(BacklightSelectType(in)), static_cast<int>(BacklightSelection::AppleGmux));
    in.override_sel = BacklightSelection::AcpiVideo;
    EXPECT_EQ(static_cast<int>(BacklightSelectType(in)), static_cast<int>(BacklightSelection::AcpiVideo));

    // Win8 _OSI heuristic.
    {
        const char a[] = "\x10 _OSI\x0dWindows 2009\x00";
        const char b[] = "....\x0dWindows 2012\x00....";
        const char c[] = "\x0dWindows 2022\x00";
        const char d[] = "\x0dWindows 20";
        const char e[] = "Windows 2xx1 Windows 2001";
        EXPECT_FALSE(BacklightAmlMentionsWin8Osi(reinterpret_cast<const u8*>(a), sizeof(a) - 1u));
        EXPECT_TRUE(BacklightAmlMentionsWin8Osi(reinterpret_cast<const u8*>(b), sizeof(b) - 1u));
        EXPECT_TRUE(BacklightAmlMentionsWin8Osi(reinterpret_cast<const u8*>(c), sizeof(c) - 1u));
        EXPECT_FALSE(BacklightAmlMentionsWin8Osi(reinterpret_cast<const u8*>(d), sizeof(d) - 1u));
        EXPECT_FALSE(BacklightAmlMentionsWin8Osi(reinterpret_cast<const u8*>(e), sizeof(e) - 1u));
        EXPECT_FALSE(BacklightAmlMentionsWin8Osi(nullptr, 100u));
        // Truncated right after the prefix must not read past the end.
        EXPECT_FALSE(BacklightAmlMentionsWin8Osi(reinterpret_cast<const u8*>(b), 15u));
    }

    BacklightSelection s = BacklightSelection::Auto;
    EXPECT_TRUE(BacklightParseSelection("native", &s));
    EXPECT_EQ(static_cast<int>(s), static_cast<int>(BacklightSelection::Native));
    EXPECT_TRUE(BacklightParseSelection("apple_gmux", &s));
    EXPECT_EQ(static_cast<int>(s), static_cast<int>(BacklightSelection::AppleGmux));
    EXPECT_FALSE(BacklightParseSelection("nativ", &s));
    EXPECT_FALSE(BacklightParseSelection("native2", &s));
    EXPECT_FALSE(BacklightParseSelection(nullptr, &s));
}

void TestCorePersistence()
{
    u8 v = 0u;
    EXPECT_TRUE(BacklightParsePersistValue("0", &v));
    EXPECT_EQ(v, u8(0));
    EXPECT_TRUE(BacklightParsePersistValue("100", &v));
    EXPECT_EQ(v, u8(100));
    EXPECT_TRUE(BacklightParsePersistValue("42", &v));
    EXPECT_EQ(v, u8(42));
    EXPECT_FALSE(BacklightParsePersistValue("101", &v));
    EXPECT_FALSE(BacklightParsePersistValue("1000", &v));
    EXPECT_FALSE(BacklightParsePersistValue("-1", &v));
    EXPECT_FALSE(BacklightParsePersistValue("4 2", &v));
    EXPECT_FALSE(BacklightParsePersistValue("", &v));
    EXPECT_FALSE(BacklightParsePersistValue(nullptr, &v));

    char buf[8]{};
    EXPECT_EQ(BacklightFormatPersistValue(7u, buf, sizeof(buf)), 1u);
    EXPECT_STREQ(buf, "7");
    EXPECT_EQ(BacklightFormatPersistValue(100u, buf, sizeof(buf)), 3u);
    EXPECT_STREQ(buf, "100");
    EXPECT_EQ(BacklightFormatPersistValue(200u, buf, sizeof(buf)), 3u);
    EXPECT_STREQ(buf, "100");
    EXPECT_EQ(BacklightFormatPersistValue(55u, buf, 2u), 0u); // does not fit
    EXPECT_STREQ(buf, "");
    u8 rt = 0u;
    for (u32 p = 0u; p <= 100u; ++p)
    {
        BacklightFormatPersistValue(static_cast<u8>(p), buf, sizeof(buf));
        EXPECT_TRUE(BacklightParsePersistValue(buf, &rt));
        EXPECT_EQ(static_cast<u32>(rt), p);
    }

    EXPECT_EQ(BacklightRestorePercent(true, 0u, 80u), kBacklightRestoreFloorPct);
    EXPECT_EQ(BacklightRestorePercent(true, 60u, 80u), u8(60));
    EXPECT_EQ(BacklightRestorePercent(false, 60u, 80u), u8(80));
    EXPECT_EQ(BacklightRestorePercent(false, 0u, 0u), kBacklightRestoreFloorPct);
}

// ---------------------------------------------------------------------------
// ACPI video
// ---------------------------------------------------------------------------

void TestBclParse()
{
    // Well-formed: AC=100, battery=50, ascending 10..100.
    {
        const u64 raw[] = {100u, 50u, 10u, 20u, 30u, 40u, 50u, 60u, 70u, 80u, 90u, 100u};
        const AcpiBclTable t = AcpiVideoParseBcl(raw, 12u);
        EXPECT_TRUE(t.valid);
        EXPECT_EQ(t.count, 12u);
        EXPECT_EQ(t.max_level, 100u);
        EXPECT_FALSE(t.reversed);
        EXPECT_FALSE(t.no_ac_battery_levels);
        EXPECT_FALSE(t.unordered);
        const AcpiBclView v = AcpiVideoBuildView(t);
        EXPECT_EQ(v.count, 10u);
        EXPECT_EQ(v.value[0], 10u);
        EXPECT_EQ(v.pct[9], u8(100));
    }
    // Descending list: reversed flag + ascending sort of the selectable part.
    {
        const u64 raw[] = {100u, 40u, 100u, 80u, 60u, 40u, 20u, 0u};
        const AcpiBclTable t = AcpiVideoParseBcl(raw, 8u);
        EXPECT_TRUE(t.valid);
        EXPECT_TRUE(t.reversed);
        EXPECT_EQ(t.levels[2], 0u);
        EXPECT_EQ(t.levels[7], 100u);
        EXPECT_EQ(t.levels[0], 100u); // defaults untouched
        EXPECT_EQ(t.levels[1], 40u);
    }
    // Firmware without AC/battery defaults: every entry is a level.
    {
        const u64 raw[] = {5u, 10u, 30u, 60u, 100u};
        const AcpiBclTable t = AcpiVideoParseBcl(raw, 5u);
        EXPECT_TRUE(t.valid);
        EXPECT_TRUE(t.no_ac_battery_levels);
        EXPECT_EQ(t.count, 7u);
        EXPECT_EQ(t.levels[2], 5u);
        EXPECT_EQ(t.levels[3], 10u);
        EXPECT_EQ(t.levels[6], 100u);
        const AcpiBclView v = AcpiVideoBuildView(t);
        EXPECT_EQ(v.count, 5u);
        EXPECT_EQ(v.value[0], 5u);
    }
    // Only the battery default is missing from the list: Linux shifts by one,
    // so the battery value becomes a selectable level. Ends on max: ordered.
    {
        const u64 raw[] = {100u, 33u, 20u, 60u, 100u};
        const AcpiBclTable t = AcpiVideoParseBcl(raw, 5u);
        EXPECT_TRUE(t.no_ac_battery_levels);
        EXPECT_EQ(t.count, 6u);
        EXPECT_EQ(t.levels[2], 33u);
        EXPECT_EQ(t.levels[3], 20u);
        EXPECT_FALSE(t.unordered); // Linux only checks max == last
        const AcpiBclView v = AcpiVideoBuildView(t);
        EXPECT_EQ(v.count, 4u);
        EXPECT_EQ(v.value[0], 20u); // view is sorted
        EXPECT_EQ(v.value[1], 33u);
    }
    // Unordered package (max neither first nor last): flagged, left as-is,
    // the percent view is sorted.
    {
        const u64 raw[] = {100u, 60u, 20u, 100u, 60u};
        const AcpiBclTable t = AcpiVideoParseBcl(raw, 5u);
        EXPECT_FALSE(t.no_ac_battery_levels);
        EXPECT_TRUE(t.unordered);
        EXPECT_FALSE(t.reversed);
        EXPECT_EQ(t.levels[3], 100u);
        const AcpiBclView v = AcpiVideoBuildView(t);
        EXPECT_EQ(v.count, 3u);
        EXPECT_EQ(v.value[0], 20u);
        EXPECT_EQ(v.value[1], 60u);
        EXPECT_EQ(v.value[2], 100u);
    }
    // Consecutive duplicates in the selectable part are skipped.
    {
        const u64 raw[] = {50u, 50u, 10u, 10u, 50u, 50u, 100u};
        const AcpiBclTable t = AcpiVideoParseBcl(raw, 7u);
        EXPECT_EQ(t.count, 5u);
        EXPECT_EQ(t.levels[2], 10u);
        EXPECT_EQ(t.levels[3], 50u);
        EXPECT_EQ(t.levels[4], 100u);
    }
    // Too many duplicates of the defaults.
    {
        const u64 raw[] = {50u, 50u, 50u, 20u, 50u, 100u};
        const AcpiBclTable t = AcpiVideoParseBcl(raw, 6u);
        EXPECT_TRUE(t.too_many_dups);
    }
    // Non-compliant raw table (max > 100) is scaled in the percent view.
    {
        const u64 raw[] = {255u, 128u, 0u, 64u, 128u, 255u};
        const AcpiBclTable t = AcpiVideoParseBcl(raw, 6u);
        const AcpiBclView v = AcpiVideoBuildView(t);
        EXPECT_EQ(v.count, 4u);
        EXPECT_EQ(v.pct[0], u8(0));
        EXPECT_EQ(v.pct[1], u8(25));
        EXPECT_EQ(v.pct[2], u8(50));
        EXPECT_EQ(v.pct[3], u8(100));
        EXPECT_EQ(AcpiVideoViewIndexOf(v, 128u), 2u);
        EXPECT_EQ(AcpiVideoViewIndexOf(v, 130u), 2u);
    }
    // Garbage.
    EXPECT_FALSE(AcpiVideoParseBcl(nullptr, 5u).valid);
    {
        const u64 one[] = {7u};
        EXPECT_FALSE(AcpiVideoParseBcl(one, 1u).valid);
    }
    // Oversized package is truncated without overflow.
    {
        u64 big[300]{};
        for (u32 i = 0u; i < 300u; ++i)
            big[i] = i;
        const AcpiBclTable t = AcpiVideoParseBcl(big, 300u);
        EXPECT_TRUE(t.count <= kAcpiVideoMaxBclEntries + kAcpiVideoFirstLevel);
        const AcpiBclView v = AcpiVideoBuildView(t);
        EXPECT_TRUE(v.count <= kBacklightMaxDiscreteLevels);
    }
}

void TestBqcQuirk()
{
    const u64 raw[] = {100u, 50u, 0u, 25u, 50u, 75u, 100u};
    const AcpiBclTable t = AcpiVideoParseBcl(raw, 7u);
    // Test level: current == max -> second selectable level.
    EXPECT_EQ(AcpiVideoBqcTestLevel(t, 100u), 25u);
    EXPECT_EQ(AcpiVideoBqcTestLevel(t, 50u), 100u);
    // _BQC returns the value: OK.
    EXPECT_EQ(static_cast<int>(AcpiVideoClassifyBqc(t, 100u, 100u)), static_cast<int>(AcpiBqcQuirk::Ok));
    // _BQC returns the index (4 -> levels[6] = 100).
    EXPECT_EQ(static_cast<int>(AcpiVideoClassifyBqc(t, 100u, 4u)), static_cast<int>(AcpiBqcQuirk::UseIndex));
    // _BQC returns nonsense.
    EXPECT_EQ(static_cast<int>(AcpiVideoClassifyBqc(t, 100u, 3u)), static_cast<int>(AcpiBqcQuirk::Broken));
    EXPECT_EQ(static_cast<int>(AcpiVideoClassifyBqc(t, 100u, 0xFFFFFFFFFFull)), static_cast<int>(AcpiBqcQuirk::Broken));

    u32 lvl = 0u;
    EXPECT_TRUE(AcpiVideoBqcValueToLevel(t, 75u, false, &lvl));
    EXPECT_EQ(lvl, 75u);
    EXPECT_TRUE(AcpiVideoBqcValueToLevel(t, 1u, true, &lvl));
    EXPECT_EQ(lvl, 25u);
    EXPECT_FALSE(AcpiVideoBqcValueToLevel(t, 5u, true, &lvl)); // OOB index
    EXPECT_FALSE(AcpiVideoBqcValueToLevel(t, 0x1FFFFFFFFull, false, &lvl));

    // Reversed table indexes from the far end.
    const u64 rraw[] = {100u, 50u, 100u, 75u, 50u, 25u, 0u};
    const AcpiBclTable r = AcpiVideoParseBcl(rraw, 7u);
    EXPECT_TRUE(r.reversed);
    EXPECT_TRUE(AcpiVideoBqcValueToLevel(r, 0u, true, &lvl));
    EXPECT_EQ(lvl, 100u);
    EXPECT_TRUE(AcpiVideoBqcValueToLevel(r, 4u, true, &lvl));
    EXPECT_EQ(lvl, 0u);
    // Linux comment case: descending, set test level 25 (index 3 counting
    // from the far end), _BQC answers the descending index 3.
    EXPECT_EQ(static_cast<int>(AcpiVideoClassifyBqc(r, 25u, 3u)), static_cast<int>(AcpiBqcQuirk::UseIndex));
    EXPECT_EQ(static_cast<int>(AcpiVideoClassifyBqc(r, 25u, 6u)), static_cast<int>(AcpiBqcQuirk::Broken));

    EXPECT_TRUE(AcpiVideoLevelIsSelectable(t, 75u));
    EXPECT_FALSE(AcpiVideoLevelIsSelectable(t, 76u));
    EXPECT_TRUE(AcpiVideoLevelIsSelectable(t, 50u));
}

void TestNextLevel()
{
    const u64 raw[] = {100u, 40u, 10u, 40u, 70u, 100u};
    const AcpiBclTable t = AcpiVideoParseBcl(raw, 6u);
    EXPECT_FALSE(t.no_ac_battery_levels);
    EXPECT_EQ(AcpiVideoNextLevel(t, 40u, kAcpiVideoNotifyIncBrightness), 70u);
    EXPECT_EQ(AcpiVideoNextLevel(t, 100u, kAcpiVideoNotifyIncBrightness), 100u);
    EXPECT_EQ(AcpiVideoNextLevel(t, 40u, kAcpiVideoNotifyDecBrightness), 10u);
    EXPECT_EQ(AcpiVideoNextLevel(t, 10u, kAcpiVideoNotifyDecBrightness), 10u);
    EXPECT_EQ(AcpiVideoNextLevel(t, 100u, kAcpiVideoNotifyCycleBrightness), 10u);
    EXPECT_EQ(AcpiVideoNextLevel(t, 40u, kAcpiVideoNotifyCycleBrightness), 70u);
    EXPECT_EQ(AcpiVideoNextLevel(t, 70u, kAcpiVideoNotifyZeroBrightness), 0u);
    EXPECT_EQ(AcpiVideoNextLevel(t, 70u, kAcpiVideoNotifyDisplayOff), 0u);
    // Off-table current snaps first: 45 -> 40 -> inc -> 70.
    EXPECT_EQ(AcpiVideoNextLevel(t, 45u, kAcpiVideoNotifyIncBrightness), 70u);
    EXPECT_EQ(AcpiVideoNextLevel(t, 60u, kAcpiVideoNotifyDecBrightness), 40u);
    // Non-brightness event: snapped current.
    EXPECT_EQ(AcpiVideoNextLevel(t, 41u, kAcpiVideoNotifySwitch), 40u);
    // Raw table above 255 (Linux's 255 sentinel would break here).
    const u64 big[] = {1000u, 300u, 300u, 600u, 1000u};
    const AcpiBclTable b = AcpiVideoParseBcl(big, 5u);
    EXPECT_EQ(AcpiVideoNextLevel(b, 600u, kAcpiVideoNotifyIncBrightness), 1000u);
    EXPECT_EQ(AcpiVideoNextLevel(b, 600u, kAcpiVideoNotifyDecBrightness), 300u);

    EXPECT_TRUE(AcpiVideoIsBrightnessNotify(0x86u));
    EXPECT_TRUE(AcpiVideoIsBrightnessNotify(0x87u));
    EXPECT_FALSE(AcpiVideoIsBrightnessNotify(0x80u));
    EXPECT_FALSE(AcpiVideoIsBrightnessNotify(0x8Au));
}

void TestDosDod()
{
    EXPECT_EQ(AcpiVideoDosValue(0u, true), 4u);
    EXPECT_EQ(AcpiVideoDosValue(0u, false), 0u);
    EXPECT_EQ(AcpiVideoDosValue(1u, true), 5u);
    EXPECT_EQ(AcpiVideoDosValue(4u, false), 0xFFFFFFFFu);

    // _DOD with device-ID scheme: 0x80000400 -> LCD (type 4) at _ADR 0x400.
    const u64 dod[] = {0x80000100u, 0x80000400u, 0x80000300u};
    EXPECT_TRUE(AcpiVideoDodIsLcd(dod, 3u, 0x400u));
    EXPECT_FALSE(AcpiVideoDodIsLcd(dod, 3u, 0x100u));
    EXPECT_FALSE(AcpiVideoDodIsLcd(dod, 3u, 0x500u));
    // Legacy IDs: 0x110 panel (bits 16/18..20 ignored).
    const u64 legacy[] = {0x0100u, 0x0110u, 0x00010110u};
    EXPECT_TRUE(AcpiVideoDodIsLcd(legacy, 3u, 0x110u));
    EXPECT_FALSE(AcpiVideoDodIsLcd(legacy, 3u, 0x100u));
    EXPECT_FALSE(AcpiVideoDodIsLcd(nullptr, 3u, 0x110u));
}

// ---------------------------------------------------------------------------
// eDP DPCD AUX
// ---------------------------------------------------------------------------

struct MockDpcd
{
    u8 mem[0x800]{};
    u32 reads = 0u;
    u32 writes = 0u;
    bool fail_reads = false;
    u32 last_write_addr = 0u;
};

bool MockAuxRead(void* ctx, u32 addr, u8* buf, u32 len)
{
    auto* m = static_cast<MockDpcd*>(ctx);
    if (m->fail_reads || addr + len > sizeof(m->mem))
        return false;
    std::memcpy(buf, &m->mem[addr], len);
    ++m->reads;
    return true;
}

bool MockAuxWrite(void* ctx, u32 addr, const u8* buf, u32 len)
{
    auto* m = static_cast<MockDpcd*>(ctx);
    if (addr + len > sizeof(m->mem))
        return false;
    std::memcpy(&m->mem[addr], buf, len);
    ++m->writes;
    m->last_write_addr = addr;
    return true;
}

void SetupPanel(MockDpcd& m, bool lsb, u8 bit_count, u8 cmin, u8 cmax)
{
    std::memset(m.mem, 0, sizeof(m.mem));
    m.mem[kDpEdpDpcdRev] = 0x03u; // eDP 1.4
    m.mem[kDpEdpGeneralCap1] = static_cast<u8>(kDpEdpTconBacklightAdjustmentCap | kDpEdpBacklightAuxEnableCap);
    m.mem[kDpEdpBacklightAdjustmentCap] =
        static_cast<u8>(kDpEdpBrightnessAuxSetCap | (lsb ? kDpEdpBrightnessByteCount : 0u));
    m.mem[kDpEdpPwmgenBitCount] = bit_count;
    m.mem[kDpEdpPwmgenBitCountCapMin] = cmin;
    m.mem[kDpEdpPwmgenBitCountCapMax] = cmax;
    m.mem[kDpEdpBacklightModeSetRegister] = kDpEdpBacklightControlModePwm;
}

void TestEdpPure()
{
    const u8 caps_raw[5] = {0x06u, 0x05u, 0x07u, 0x00u, 0x00u};
    const EdpBacklightCaps c = EdpParseBacklightCaps(caps_raw);
    EXPECT_EQ(c.edp_rev, u8(0x06));
    EXPECT_TRUE(c.tcon_adjust);
    EXPECT_TRUE(c.aux_enable);
    EXPECT_TRUE(c.aux_set);
    EXPECT_TRUE(c.pwm_pin);
    EXPECT_TRUE(c.lsb_reg_used);
    EXPECT_TRUE(EdpBacklightSupported(c));
    EXPECT_TRUE(EdpVesaBacklightPossible(c, 1u, 16u));
    EXPECT_FALSE(EdpVesaBacklightPossible(c, 0u, 16u)); // bit_min < 1
    EXPECT_FALSE(EdpVesaBacklightPossible(c, 9u, 8u));  // max < min
    const u8 no_aux[5] = {0x03u, 0x01u, 0x01u, 0x00u, 0x00u};
    EXPECT_FALSE(EdpVesaBacklightPossible(EdpParseBacklightCaps(no_aux), 1u, 16u));

    EdpPwmgen pg = EdpResolvePwmgenBits(8u, 4u, 16u, true);
    EXPECT_TRUE(pg.valid);
    EXPECT_EQ(pg.pn, u8(8));
    EXPECT_EQ(pg.max, 255u);
    EXPECT_FALSE(pg.write_back);
    pg = EdpResolvePwmgenBits(2u, 6u, 16u, true); // below min -> clamp + write back
    EXPECT_EQ(pg.pn, u8(6));
    EXPECT_EQ(pg.max, 63u);
    EXPECT_TRUE(pg.write_back);
    pg = EdpResolvePwmgenBits(16u, 1u, 16u, false); // 8-bit register cap
    EXPECT_EQ(pg.max, 255u);
    pg = EdpResolvePwmgenBits(0xE0u | 12u, 1u, 16u, true); // mask 0x1f
    EXPECT_EQ(pg.pn, u8(12));
    EXPECT_EQ(pg.max, 4095u);
    pg = EdpResolvePwmgenBits(20u, 1u, 16u, true); // above cap max: Linux keeps it
    EXPECT_EQ(pg.pn, u8(20));
    EXPECT_EQ(pg.max, 0xFFFFu); // clamped to the 16-bit register
    EXPECT_FALSE(EdpResolvePwmgenBits(3u, 9u, 8u, true).valid);
    EXPECT_FALSE(EdpResolvePwmgenBits(0u, 0u, 4u, true).valid);

    u8 b[2]{};
    EXPECT_EQ(EdpEncodeLevel(0x1234u, true, b), 2u);
    EXPECT_EQ(b[0], u8(0x12));
    EXPECT_EQ(b[1], u8(0x34));
    EXPECT_EQ(EdpDecodeLevel(b, true), 0x1234u);
    EXPECT_EQ(EdpEncodeLevel(0xABu, false, b), 1u);
    EXPECT_EQ(EdpDecodeLevel(b, false), 0xABu);
    EXPECT_EQ(EdpModeSetValue(true), kDpEdpBacklightControlModeDpcd);
}

void TestEdpSequence()
{
    MockDpcd m{};
    SetupPanel(m, /*lsb=*/true, /*bit_count=*/10u, /*cmin=*/4u, /*cmax=*/12u);
    const DpAuxOps ops{MockAuxRead, MockAuxWrite, &m};

    EdpAuxBacklight bl{};
    EXPECT_TRUE(bl.Probe(ops));
    EXPECT_TRUE(bl.ready);
    EXPECT_EQ(bl.max, 1023u);
    EXPECT_FALSE(bl.enabled);
    EXPECT_EQ(m.writes, 0u); // probe in PWM mode writes nothing
    u32 cur = 0u;
    EXPECT_TRUE(bl.Get(&cur));
    EXPECT_EQ(cur, 1023u); // not in DPCD mode: assume max

    // First Set performs the enable sequence.
    EXPECT_TRUE(bl.Set(512u));
    EXPECT_TRUE(bl.enabled);
    EXPECT_EQ(m.mem[kDpEdpBacklightModeSetRegister], kDpEdpBacklightControlModeDpcd);
    EXPECT_EQ(m.mem[kDpEdpBacklightBrightnessMsb], u8(0x02));
    EXPECT_EQ(m.mem[kDpEdpBacklightBrightnessLsb], u8(0x00));
    EXPECT_EQ(m.mem[kDpEdpDisplayControlRegister] & kDpEdpBacklightEnable, kDpEdpBacklightEnable);
    EXPECT_TRUE(bl.Get(&cur));
    EXPECT_EQ(cur, 512u);
    // Subsequent Set only writes the level; clamps to max.
    const u32 w = m.writes;
    EXPECT_TRUE(bl.Set(5000u));
    EXPECT_EQ(m.writes, w + 1u);
    EXPECT_EQ(m.last_write_addr, kDpEdpBacklightBrightnessMsb);
    EXPECT_EQ(m.mem[kDpEdpBacklightBrightnessMsb], u8(0x03));
    EXPECT_EQ(m.mem[kDpEdpBacklightBrightnessLsb], u8(0xFF));

    // Review W5: a bit count below cap min is NOT written at probe (the
    // policy may select PWM/ACPI instead); the first Set writes it back
    // before the mode switch and level.
    SetupPanel(m, true, 2u, 6u, 12u);
    m.writes = 0u;
    EXPECT_TRUE(bl.Probe(ops));
    EXPECT_EQ(m.mem[kDpEdpPwmgenBitCount], u8(2));
    EXPECT_EQ(m.writes, 0u);
    EXPECT_EQ(bl.max, 63u);
    EXPECT_TRUE(bl.Set(10u));
    EXPECT_EQ(m.mem[kDpEdpPwmgenBitCount], u8(6));
    EXPECT_EQ(m.mem[kDpEdpBacklightModeSetRegister], kDpEdpBacklightControlModeDpcd);
    const u32 w_after_first = m.writes;
    EXPECT_TRUE(bl.Set(20u));
    EXPECT_EQ(m.writes, w_after_first + 1u); // bit count written once only

    // Already in DPCD mode at probe: current level is read.
    SetupPanel(m, false, 8u, 1u, 8u);
    m.mem[kDpEdpBacklightModeSetRegister] = kDpEdpBacklightControlModeDpcd;
    m.mem[kDpEdpBacklightBrightnessMsb] = 0x80u;
    EXPECT_TRUE(bl.Probe(ops));
    EXPECT_TRUE(bl.enabled);
    EXPECT_EQ(bl.current, 0x80u);

    // Panel without TCON adjustment, failing AUX, null ops.
    SetupPanel(m, true, 8u, 1u, 8u);
    m.mem[kDpEdpGeneralCap1] = 0u;
    EXPECT_FALSE(bl.Probe(ops));
    EXPECT_FALSE(bl.ready);
    EXPECT_FALSE(bl.Set(1u));
    SetupPanel(m, true, 8u, 1u, 8u);
    m.fail_reads = true;
    EXPECT_FALSE(bl.Probe(ops));
    EXPECT_FALSE(bl.Probe(DpAuxOps{nullptr, nullptr, nullptr}));
}

// ---------------------------------------------------------------------------
// Intel
// ---------------------------------------------------------------------------

void TestIntelPch()
{
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0xA14Eu)), static_cast<int>(IntelPchType::Spt)); // SPT-H
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0x9D4Eu)), static_cast<int>(IntelPchType::Spt)); // SPT-LP
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0xA2C8u)), static_cast<int>(IntelPchType::Spt)); // KBP
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0xA3C8u)), static_cast<int>(IntelPchType::Spt)); // CMP-V
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0xA305u)), static_cast<int>(IntelPchType::Cnp));
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0x9D84u)), static_cast<int>(IntelPchType::Cnp));
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0x0284u)), static_cast<int>(IntelPchType::Cnp));
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0x3482u)), static_cast<int>(IntelPchType::Icp));
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0x4D87u)), static_cast<int>(IntelPchType::Icp)); // JSP
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0x4B00u)), static_cast<int>(IntelPchType::Tgp)); // MCC
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0xA082u)), static_cast<int>(IntelPchType::Tgp));
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0x7A84u)), static_cast<int>(IntelPchType::Adp));
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0x5182u)), static_cast<int>(IntelPchType::Adp));
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0x8C4Fu)), static_cast<int>(IntelPchType::LptH));
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0x2918u)), static_cast<int>(IntelPchType::None)); // QEMU
    EXPECT_EQ(static_cast<int>(IntelPchTypeFromIsaDeviceId(0x7000u)), static_cast<int>(IntelPchType::None)); // P3X

    // Variant selection (intel_backlight_init_funcs).
    EXPECT_EQ(static_cast<int>(IntelSelectBlcVariant(0x5A85u, IntelPchType::None)),
              static_cast<int>(IntelBlcVariant::Bxt));
    EXPECT_EQ(static_cast<int>(IntelSelectBlcVariant(0x3185u, IntelPchType::None)),
              static_cast<int>(IntelBlcVariant::Bxt));
    EXPECT_EQ(static_cast<int>(IntelSelectBlcVariant(0x5916u, IntelPchType::Spt)),
              static_cast<int>(IntelBlcVariant::SptPch));
    EXPECT_EQ(static_cast<int>(IntelSelectBlcVariant(0x3EA0u, IntelPchType::Cnp)),
              static_cast<int>(IntelBlcVariant::Cnp));
    EXPECT_EQ(static_cast<int>(IntelSelectBlcVariant(0x9A49u, IntelPchType::Tgp)),
              static_cast<int>(IntelBlcVariant::Cnp));
    EXPECT_EQ(static_cast<int>(IntelSelectBlcVariant(0x7D45u, IntelPchType::Mtl)),
              static_cast<int>(IntelBlcVariant::Cnp));
    EXPECT_EQ(static_cast<int>(IntelSelectBlcVariant(0x56A0u, IntelPchType::Dg2)),
              static_cast<int>(IntelBlcVariant::None));
    EXPECT_EQ(static_cast<int>(IntelSelectBlcVariant(0x1616u, IntelPchType::LptLp)),
              static_cast<int>(IntelBlcVariant::None));
    EXPECT_EQ(static_cast<int>(IntelSelectBlcVariant(0x1916u, IntelPchType::None)),
              static_cast<int>(IntelBlcVariant::None));

    // Controllers.
    EXPECT_EQ(IntelCnpControllerCount(IntelPchType::Cnp), 1u);
    EXPECT_EQ(IntelCnpControllerCount(IntelPchType::Icp), 2u);
    EXPECT_EQ(IntelCnpControllerCount(IntelPchType::Adp), 2u);
    EXPECT_EQ(IntelCnpControllerCount(IntelPchType::Dg1), 1u);
    EXPECT_EQ(IntelCnpControllerCount(IntelPchType::Mtl), 2u);
    EXPECT_EQ(IntelCnpControllerCount(IntelPchType::Lnl), 2u);
    EXPECT_TRUE(IntelCnpControllerValid(IntelPchType::Cnp, 0u, 0u));
    EXPECT_FALSE(IntelCnpControllerValid(IntelPchType::Cnp, 1u, 0xFFFFFFFFu));
    EXPECT_FALSE(IntelCnpControllerValid(IntelPchType::Tgp, 1u, 0u));
    EXPECT_TRUE(IntelCnpControllerValid(IntelPchType::Tgp, 1u, kIntelIcpSecondPpsIoSelect));
    EXPECT_TRUE(IntelCnpControllerValid(IntelPchType::Mtl, 1u, 0u)); // MTL+ not gated by SCHICKEN1
}

void TestIntelRegs()
{
    const IntelBlcRegSet spt = IntelBlcRegs(IntelBlcVariant::SptPch, 0u);
    EXPECT_EQ(spt.ctl, 0xC8250u);
    EXPECT_EQ(spt.duty, 0xC8254u);
    EXPECT_EQ(IntelBlcRegs(IntelBlcVariant::SptPch, 1u).ctl, 0u);
    const IntelBlcRegSet c0 = IntelBlcRegs(IntelBlcVariant::Cnp, 0u);
    EXPECT_EQ(c0.ctl, 0xC8250u);
    EXPECT_EQ(c0.freq, 0xC8254u);
    EXPECT_EQ(c0.duty, 0xC8258u);
    const IntelBlcRegSet c1 = IntelBlcRegs(IntelBlcVariant::Bxt, 1u);
    EXPECT_EQ(c1.ctl, 0xC8350u);
    EXPECT_EQ(c1.freq, 0xC8354u);
    EXPECT_EQ(c1.duty, 0xC8358u);
    EXPECT_EQ(IntelBlcRegs(IntelBlcVariant::Cnp, 2u).ctl, 0u);

    // SPT decode: CTL2 = max<<16 | duty.
    IntelBlcState s = IntelDecodeSptPch(kIntelBlmPchPwmEnable | kIntelBlmPchPolarity, (0x1D4Cu << 16u) | 0x0EA6u);
    EXPECT_TRUE(s.usable);
    EXPECT_TRUE(s.active_low);
    EXPECT_EQ(s.max, 0x1D4Cu);
    EXPECT_EQ(s.duty, 0x0EA6u);
    EXPECT_FALSE(IntelDecodeSptPch(0u, (0x1000u << 16u) | 1u).usable);                     // disabled
    EXPECT_FALSE(IntelDecodeSptPch(kIntelBlmPchPwmEnable, 0x00000100u).usable);            // max 0
    EXPECT_FALSE(IntelDecodeSptPch(kIntelBlmPchPwmEnable, (0x10u << 16u) | 0x20u).usable); // duty > max
    EXPECT_FALSE(IntelDecodeSptPch(0xFFFFFFFFu, 0x10000u).usable);

    // BXT/CNP decode: 32-bit FREQ is the max.
    s = IntelDecodeBxt(kIntelBxtBlcPwmEnable, 0x00012C00u, 0x9600u);
    EXPECT_TRUE(s.usable);
    EXPECT_FALSE(s.active_low);
    EXPECT_EQ(s.max, 0x12C00u);
    EXPECT_FALSE(IntelDecodeBxt(0u, 1000u, 10u).usable);
    EXPECT_FALSE(IntelDecodeBxt(kIntelBxtBlcPwmEnable, 0u, 0u).usable);
    EXPECT_FALSE(IntelDecodeBxt(kIntelBxtBlcPwmEnable, 0xFFFFFFFFu, 0u).usable);

    EXPECT_TRUE(IntelUtilPinIsPwm(kIntelUtilPinEnable | kIntelUtilPinModePwm));
    EXPECT_FALSE(IntelUtilPinIsPwm(kIntelUtilPinModePwm));
    EXPECT_FALSE(IntelUtilPinIsPwm(kIntelUtilPinEnable | (4u << 24)));
    EXPECT_FALSE(IntelUtilPinIsPwm(0xFFFFFFFFu));

    // lpt_set_backlight duty-only composition preserves max.
    const u32 ctl2 = (0x1D4Cu << 16u) | 0x0EA6u;
    EXPECT_EQ(IntelSptComposeCtl2(ctl2, 0x0100u), (0x1D4Cu << 16u) | 0x0100u);
    EXPECT_EQ(IntelSptComposeCtl2(ctl2, 0x12345u) >> 16u, 0x1D4Cu);

    EXPECT_EQ(static_cast<int>(IntelPickNativeProvider(true, true, true)),
              static_cast<int>(BacklightProvider::EdpDpcdAux));
    EXPECT_EQ(static_cast<int>(IntelPickNativeProvider(true, true, false)),
              static_cast<int>(BacklightProvider::IntelPwm));
    EXPECT_EQ(static_cast<int>(IntelPickNativeProvider(false, true, false)),
              static_cast<int>(BacklightProvider::EdpDpcdAux));
    EXPECT_EQ(static_cast<int>(IntelPickNativeProvider(true, false, true)),
              static_cast<int>(BacklightProvider::IntelPwm));
    EXPECT_EQ(static_cast<int>(IntelPickNativeProvider(false, false, true)), static_cast<int>(BacklightProvider::None));

    EXPECT_EQ(IntelClampDuty(0u, 1000u, 10u), 10u);
    EXPECT_EQ(IntelClampDuty(5000u, 1000u, 10u), 1000u);
    EXPECT_EQ(IntelClampDuty(500u, 1000u, 10u), 500u);

    // Percent <-> duty through the core mapping (level <-> PWM duty).
    BacklightDeviceDesc d = ContinuousDesc("intel", BacklightProvider::IntelPwm, 0x1D4Cu);
    EXPECT_EQ(BacklightPercentToRaw(d, 50u), 3750u);
    EXPECT_EQ(BacklightRawToPercent(d, 0x0EA6u), u8(50));
    EXPECT_EQ(BacklightPercentToRaw(d, 0u), d.min_safe_raw);
}

// ---------------------------------------------------------------------------
// Apple gmux
// ---------------------------------------------------------------------------

struct MockGmux
{
    u8 ports[0x100]{};
    bool indexed = false;
    u32 regs[0x100]{}; // indexed register file (by port index)
    u32 value_latch = 0u;
    u32 writes = 0u;
    u32 delays = 0u;
    u16 base = 0x700u;
    bool floating = false; // nothing decodes the range: reads 0xff, writes dropped
};

u8 MockInb(void* ctx, u16 port)
{
    auto* m = static_cast<MockGmux*>(ctx);
    const u16 off = static_cast<u16>(port - m->base);
    if (m->floating)
        return 0xFFu;
    if (m->indexed && off == kGmuxPortWrite)
        return 0x01u; // always "complete", never busy-wait forever
    return m->ports[off & 0xFFu];
}

u32 MockInl(void* ctx, u16 port)
{
    auto* m = static_cast<MockGmux*>(ctx);
    const u16 off = static_cast<u16>(port - m->base);
    if (m->floating)
        return 0xFFFFFFFFu;
    u32 v = 0u;
    for (u32 i = 0u; i < 4u; ++i)
        v |= static_cast<u32>(m->ports[(off + i) & 0xFFu]) << (8u * i);
    return v;
}

void MockOutb(void* ctx, u16 port, u8 value)
{
    auto* m = static_cast<MockGmux*>(ctx);
    const u16 off = static_cast<u16>(port - m->base);
    ++m->writes;
    if (m->floating)
        return;
    if (m->indexed)
    {
        if (off == 0xCCu || off == 0xCDu)
        {
            m->ports[off] = value; // handshake echo
            return;
        }
        if (off == kGmuxPortRead)
        {
            const u32 v = m->regs[value];
            for (u32 i = 0u; i < 4u; ++i)
                m->ports[(kGmuxPortValue + i) & 0xFFu] = static_cast<u8>((v >> (8u * i)) & 0xFFu);
            return;
        }
        if (off == kGmuxPortWrite)
        {
            u32 v = 0u;
            for (u32 i = 0u; i < 4u; ++i)
                v |= static_cast<u32>(m->ports[(kGmuxPortValue + i) & 0xFFu]) << (8u * i);
            m->regs[value] = v;
            return;
        }
    }
    m->ports[off & 0xFFu] = value;
}

void MockUdelay(void* ctx, u32)
{
    ++static_cast<MockGmux*>(ctx)->delays;
}

void TestGmux()
{
    // EISAID: cross-checked against PNP0C09 = 0x090CD041 (kernel/acpi/ec.cpp).
    EXPECT_EQ(AcpiEisaIdEncode("PNP0C09"), 0x090CD041u);
    EXPECT_EQ(AcpiEisaIdEncode("APP000B"), 0x0B001006u);
    EXPECT_EQ(AcpiEisaIdEncode("APP00B"), 0u);
    EXPECT_EQ(AcpiEisaIdEncode("APP000BX"), 0u);
    EXPECT_EQ(AcpiEisaIdEncode("app000B"), 0u);

    // _CRS: IO(Decode16, 0x700, 0x700, 1, 0xFF) + End.
    const u8 crs_io[] = {0x47u, 0x01u, 0x00u, 0x07u, 0x00u, 0x07u, 0x01u, 0xFFu, 0x79u, 0x00u};
    GmuxCrsResources r{};
    EXPECT_TRUE(GmuxParseCrs(crs_io, sizeof(crs_io), &r));
    EXPECT_TRUE(r.has_io);
    EXPECT_EQ(r.io_base, u16(0x700));
    EXPECT_EQ(r.io_len, u16(0xFF));
    EXPECT_FALSE(r.has_mem);
    // Memory32Fixed(ReadWrite, 0xFE0B0200, 0x8) + End.
    const u8 crs_mem[] = {0x86u, 0x09u, 0x00u, 0x01u, 0x00u, 0x02u, 0x0Bu,
                          0xFEu, 0x08u, 0x00u, 0x00u, 0x00u, 0x79u, 0x00u};
    EXPECT_TRUE(GmuxParseCrs(crs_mem, sizeof(crs_mem), &r));
    EXPECT_FALSE(r.has_io);
    EXPECT_TRUE(r.has_mem);
    EXPECT_EQ(r.mem_base, 0xFE0B0200ull);
    EXPECT_EQ(r.mem_len, 8u);
    // Truncated / unterminated.
    EXPECT_FALSE(GmuxParseCrs(crs_io, 5u, &r));
    EXPECT_FALSE(GmuxParseCrs(crs_io, 8u, &r));
    const u8 crs_large_trunc[] = {0x86u, 0x09u, 0x00u, 0x01u};
    EXPECT_FALSE(GmuxParseCrs(crs_large_trunc, sizeof(crs_large_trunc), &r));

    EXPECT_EQ(GmuxSanitizeMax(0u), 0u);
    EXPECT_EQ(GmuxSanitizeMax(0xFFFFFFFFu), 0u);
    EXPECT_EQ(GmuxSanitizeMax(0x01000000u), kGmuxMaxBrightness);
    EXPECT_EQ(GmuxSanitizeMax(0x1D4Cu), 0x1D4Cu);

    // Classic PIO gmux.
    {
        MockGmux m{};
        m.ports[kGmuxPortVersionMajor] = 1u;
        m.ports[kGmuxPortVersionMinor] = 9u;
        m.ports[kGmuxPortVersionRelease] = 0x23u;
        m.ports[kGmuxPortMaxBrightness] = 0xF8u; // 0x1F8F8 little-endian
        m.ports[kGmuxPortMaxBrightness + 1u] = 0xF8u;
        m.ports[kGmuxPortMaxBrightness + 2u] = 0x01u;
        const GmuxIoOps ops{MockInb, MockInl, MockOutb, MockUdelay, &m};
        GmuxPort g{};
        EXPECT_EQ(static_cast<int>(g.Detect(ops, 0x700u, 0xFFu)), static_cast<int>(GmuxType::Pio));
        EXPECT_EQ(g.Read32(kGmuxPortMaxBrightness), 0x1F8F8u);
        g.Write32(kGmuxPortBrightness, 0x00ABCDEFu);
        EXPECT_EQ(m.ports[kGmuxPortBrightness], u8(0xEF));
        EXPECT_EQ(m.ports[kGmuxPortBrightness + 2u], u8(0xAB));
        EXPECT_EQ(g.Read32(kGmuxPortBrightness) & kGmuxBrightnessMask, 0x00ABCDEFu);
        // I/O window too small for GMUX_PORT_BRIGHTNESS.
        GmuxPort small{};
        EXPECT_EQ(static_cast<int>(small.Detect(ops, 0x700u, 0x77u)), static_cast<int>(GmuxType::None));
    }
    // Indexed gmux: version bytes read 0xff, handshake echoes 0x55aa.
    {
        MockGmux m{};
        m.indexed = true;
        m.ports[kGmuxPortVersionMajor] = 0xFFu;
        m.ports[kGmuxPortVersionMinor] = 0xFFu;
        m.ports[kGmuxPortVersionRelease] = 0xFFu;
        m.regs[kGmuxPortMaxBrightness] = 0x0000FFFFu;
        const GmuxIoOps ops{MockInb, MockInl, MockOutb, MockUdelay, &m};
        GmuxPort g{};
        EXPECT_EQ(static_cast<int>(g.Detect(ops, 0x700u, 0xFFu)), static_cast<int>(GmuxType::Indexed));
        EXPECT_EQ(g.Read32(kGmuxPortMaxBrightness), 0xFFFFu);
        g.Write32(kGmuxPortBrightness, 0x1234u);
        EXPECT_EQ(m.regs[kGmuxPortBrightness], 0x1234u);
        EXPECT_EQ(g.Read32(kGmuxPortBrightness), 0x1234u);
    }
    // Absent: an unclaimed port range floats to 0xff and ignores writes, so
    // the version bytes are 0xff and the indexed handshake reads 0xffff.
    {
        MockGmux m{};
        m.floating = true;
        const GmuxIoOps ops{MockInb, MockInl, MockOutb, MockUdelay, &m};
        GmuxPort g{};
        EXPECT_EQ(static_cast<int>(g.Detect(ops, 0x700u, 0xFFu)), static_cast<int>(GmuxType::None));
        EXPECT_EQ(g.Read32(kGmuxPortBrightness), 0xFFFFFFFFu);
    }
    // Null ops refused.
    {
        GmuxPort g{};
        EXPECT_EQ(static_cast<int>(g.Detect(GmuxIoOps{}, 0x700u, 0xFFu)), static_cast<int>(GmuxType::None));
    }
}

} // namespace

int main()
{
    TestCoreMapping();
    TestCoreRegistry();
    TestCorePolicy();
    TestCorePersistence();
    TestBclParse();
    TestBqcQuirk();
    TestNextLevel();
    TestDosDod();
    TestEdpPure();
    TestEdpSequence();
    TestIntelPch();
    TestIntelRegs();
    TestGmux();
    return finish_main("test_backlight_drivers");
}
