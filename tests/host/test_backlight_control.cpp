// test_backlight_control.cpp — hosted ASan+UBSan unit tests for:
//   - Freestanding ACPI backlight policy math in kernel/drivers/power/backlight.h
//   - Level table normalization (ACPI _BCL default skip, sorting, dedup, OOB filtering)
//   - Nearest-level snapping, coarse/dense stepping, clamping, bar-click mapping
//   - Honest message formatting & bounded buffer handling
//   - BacklightController roundtrips against mock ACPI _BCL/_BQC/_BCM backends

#include "host_test_helper.h"

#include "drivers/power/backlight.h"

#include <climits>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

#ifndef DUETOS_SOURCE_DIR
#define DUETOS_SOURCE_DIR "."
#endif

using namespace duetos_host_test;
using namespace duetos::drivers::power;
using duetos::i32;
using duetos::u32;
using duetos::u8;

namespace
{

std::string ReadRepoSource(const char* rel)
{
    std::ifstream in(std::string(DUETOS_SOURCE_DIR) + "/" + rel, std::ios::binary);
    EXPECT_TRUE(in.good());
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Lane B leftover (cycle 2): `brightness acpi` evaluated _BCL / _BQC as bare
// AML from the shell task, racing a provider's _BCM/_BQC on another task.
// Every ACPI video method call outside drivers/power/backlight.cpp must go
// through an API that holds BacklightIoGuard; the shell may not call the
// acpi::AcpiBacklight* AML wrappers directly.
void TestShellAcpiBacklightUnderIoGuard()
{
    const std::string shell = ReadRepoSource("kernel/shell/shell_power.cpp");
    EXPECT_TRUE(!shell.empty());
    for (const char* bare : {"AcpiBacklightLevels(", "AcpiBacklightGet(", "AcpiBacklightSet("})
    {
        if (shell.find(bare) != std::string::npos)
            std::fprintf(stderr, "shell_power.cpp calls %s outside the backlight I/O mutex\n", bare);
        EXPECT_TRUE(shell.find(bare) == std::string::npos);
    }
    EXPECT_TRUE(shell.find("BacklightAcpiRawRead(") != std::string::npos);
    // The raw read itself takes the guard before any AML.
    const std::string bl = ReadRepoSource("kernel/drivers/power/backlight.cpp");
    const size_t fn = bl.find("void BacklightAcpiRawRead(BacklightAcpiRawView* out)");
    EXPECT_TRUE(fn != std::string::npos);
    if (fn != std::string::npos)
    {
        const size_t guard = bl.find("BacklightIoGuard io_guard;", fn);
        const size_t aml = bl.find("acpi::AcpiBacklightLevels(", fn);
        const size_t bqc = bl.find("acpi::AcpiBacklightGet(", fn);
        const size_t end = bl.find("\n}\n", fn);
        EXPECT_TRUE(guard != std::string::npos && aml != std::string::npos && bqc != std::string::npos);
        EXPECT_TRUE(guard < aml && guard < bqc && aml < end && bqc < end);
    }
}

struct MockAcpiBacklight
{
    bool has_bcl = false;
    u32 raw_levels[128]{};
    u32 raw_count = 0u;
    bool report_bogus_count = false;

    bool has_bqc = true;
    u32 current_level = 50u;

    bool bcm_succeeds = true;
    u32 set_calls = 0u;
    u32 last_set_level = 0xFFFFFFFFu;
};

bool MockReadLevels(void* ctx, u32* levels, u32 cap, u32* count)
{
    auto* m = static_cast<MockAcpiBacklight*>(ctx);
    if (!m->has_bcl)
    {
        *count = 0u;
        return false;
    }
    const u32 n = (m->raw_count < cap) ? m->raw_count : cap;
    for (u32 i = 0u; i < n; ++i)
        levels[i] = m->raw_levels[i];
    *count = m->report_bogus_count ? 500u : n;
    return true;
}

bool MockGetLevel(void* ctx, u32* level)
{
    auto* m = static_cast<MockAcpiBacklight*>(ctx);
    if (!m->has_bqc)
        return false;
    *level = m->current_level;
    return true;
}

bool MockSetLevel(void* ctx, u32 level)
{
    auto* m = static_cast<MockAcpiBacklight*>(ctx);
    ++m->set_calls;
    m->last_set_level = level;
    if (!m->bcm_succeeds)
        return false;
    m->current_level = level;
    return true;
}

BacklightOps MakeMockOps(MockAcpiBacklight* m)
{
    return BacklightOps{MockReadLevels, MockGetLevel, MockSetLevel, m};
}

} // namespace

int main()
{
    TestShellAcpiBacklightUnderIoGuard();

    // 1. Clamping boundaries (signed & unsigned).
    {
        EXPECT_EQ(BacklightClampPercent(INT_MIN), u8(0));
        EXPECT_EQ(BacklightClampPercent(-100), u8(0));
        EXPECT_EQ(BacklightClampPercent(-1), u8(0));
        EXPECT_EQ(BacklightClampPercent(0), u8(0));
        EXPECT_EQ(BacklightClampPercent(42), u8(42));
        EXPECT_EQ(BacklightClampPercent(100), u8(100));
        EXPECT_EQ(BacklightClampPercent(101), u8(100));
        EXPECT_EQ(BacklightClampPercent(INT_MAX), u8(100));

        EXPECT_EQ(BacklightClampPercentU32(0u), u8(0));
        EXPECT_EQ(BacklightClampPercentU32(73u), u8(73));
        EXPECT_EQ(BacklightClampPercentU32(100u), u8(100));
        EXPECT_EQ(BacklightClampPercentU32(101u), u8(100));
        EXPECT_EQ(BacklightClampPercentU32(0xFFFFFFFFu), u8(100));
    }

    // 2. Table normalization: empty, null, ACPI _BCL default skip, sorting, dedup, overflow/garbage.
    {
        EXPECT_EQ(BacklightNormalizeLevels(nullptr, 0u, false).count, 0u);
        EXPECT_EQ(BacklightNormalizeLevels(nullptr, 10u, true).count, 0u);

        const u32 tiny_bcl[2] = {80u, 40u};
        EXPECT_EQ(BacklightNormalizeLevels(tiny_bcl, 0u, true).count, 0u);
        EXPECT_EQ(BacklightNormalizeLevels(tiny_bcl, 1u, true).count, 0u);
        EXPECT_EQ(BacklightNormalizeLevels(tiny_bcl, 2u, true).count, 0u);

        // Raw _BCL with [0]=AC default (80), [1]=battery default (40), followed by unsorted duplicates + garbage.
        const u32 raw_bcl[] = {80u, 40u, 100u, 25u, 75u, 25u, 0u, 50u, 101u, 0xFFFFFFFFu};
        const BacklightLevelTable t = BacklightNormalizeLevels(raw_bcl, 10u, true);
        EXPECT_EQ(t.count, 5u);
        EXPECT_EQ(t.levels[0], u8(0));
        EXPECT_EQ(t.levels[1], u8(25));
        EXPECT_EQ(t.levels[2], u8(50));
        EXPECT_EQ(t.levels[3], u8(75));
        EXPECT_EQ(t.levels[4], u8(100));

        // Already-stripped selectable levels (matching AcpiBacklightLevels() output).
        const u32 stripped[] = {90u, 10u, 50u, 10u, 90u, 150u, 0u};
        const BacklightLevelTable t2 = BacklightNormalizeLevels(stripped, 7u, false);
        EXPECT_EQ(t2.count, 4u);
        EXPECT_EQ(t2.levels[0], u8(0));
        EXPECT_EQ(t2.levels[1], u8(10));
        EXPECT_EQ(t2.levels[2], u8(50));
        EXPECT_EQ(t2.levels[3], u8(90));

        // All invalid entries -> empty table.
        const u32 all_bad[] = {101u, 255u, 0xFFFFFFFFu};
        EXPECT_EQ(BacklightNormalizeLevels(all_bad, 3u, false).count, 0u);

        // Full 101-level dense table (reversed + duplicated) fits without overflow.
        u32 dense_raw[202]{};
        for (u32 i = 0u; i <= 100u; ++i)
        {
            dense_raw[i] = 100u - i;
            dense_raw[101u + i] = i;
        }
        const BacklightLevelTable dense = BacklightNormalizeLevels(dense_raw, 202u, false);
        EXPECT_EQ(dense.count, 101u);
        for (u32 i = 0u; i <= 100u; ++i)
            EXPECT_EQ(dense.levels[i], static_cast<u8>(i));

        // Hostile BacklightLevelTable with corrupt count > kBacklightMaxLevels never reads OOB.
        BacklightLevelTable corrupt{};
        corrupt.count = 999999u;
        corrupt.levels[0] = 60u;
        corrupt.levels[1] = 20u;
        corrupt.levels[2] = 200u;
        const BacklightLevelTable sanitized = BacklightNormalizeTable(corrupt);
        EXPECT_TRUE(sanitized.count >= 2u);
        EXPECT_EQ(sanitized.levels[0], u8(0)); // zero-initialized remaining slots are valid 0%
        EXPECT_EQ(sanitized.levels[1], u8(20));
        EXPECT_EQ(sanitized.levels[2], u8(60));
    }

    // 3. Nearest-level snapping and tie-breaking.
    {
        const u32 raw[] = {10u, 30u, 60u, 100u};
        const BacklightLevelTable t = BacklightNormalizeLevels(raw, 4u, false);

        EXPECT_EQ(BacklightSnapToLevel(t, -50), u8(10));
        EXPECT_EQ(BacklightSnapToLevel(t, 0), u8(10));
        EXPECT_EQ(BacklightSnapToLevel(t, 10), u8(10));
        EXPECT_EQ(BacklightSnapToLevel(t, 19), u8(10));
        EXPECT_EQ(BacklightSnapToLevel(t, 20), u8(30)); // exact tie -> brighter wins
        EXPECT_EQ(BacklightSnapToLevel(t, 21), u8(30));
        EXPECT_EQ(BacklightSnapToLevel(t, 44), u8(30));
        EXPECT_EQ(BacklightSnapToLevel(t, 45), u8(60)); // exact tie -> brighter wins
        EXPECT_EQ(BacklightSnapToLevel(t, 79), u8(60));
        EXPECT_EQ(BacklightSnapToLevel(t, 80), u8(100)); // exact tie -> brighter wins
        EXPECT_EQ(BacklightSnapToLevel(t, 150), u8(100));
        EXPECT_EQ(BacklightSnapToLevel(t, INT_MAX), u8(100));

        // Empty table falls back to clamped requested percentage.
        const BacklightLevelTable empty{};
        EXPECT_EQ(BacklightSnapToLevel(empty, -5), u8(0));
        EXPECT_EQ(BacklightSnapToLevel(empty, 37), u8(37));
        EXPECT_EQ(BacklightSnapToLevel(empty, 250), u8(100));
    }

    // 4. Stepping up/down: coarse discrete, unsorted, single-entry, dense 10%, gap progress, empty.
    {
        // Coarse discrete table (<= 16 levels): walks one notch per step.
        const u32 coarse_raw[] = {10u, 25u, 50u, 75u, 100u};
        const BacklightLevelTable coarse = BacklightNormalizeLevels(coarse_raw, 5u, false);
        EXPECT_EQ(BacklightStepUp(coarse, 0), u8(10));
        EXPECT_EQ(BacklightStepUp(coarse, 10), u8(25));
        EXPECT_EQ(BacklightStepUp(coarse, 25), u8(50));
        EXPECT_EQ(BacklightStepUp(coarse, 30), u8(50));
        EXPECT_EQ(BacklightStepUp(coarse, 50), u8(75));
        EXPECT_EQ(BacklightStepUp(coarse, 75), u8(100));
        EXPECT_EQ(BacklightStepUp(coarse, 100), u8(100));
        EXPECT_EQ(BacklightStepUp(coarse, INT_MAX), u8(100));

        // 120 clamps to 100 first, then steps down one notch to 75.
        EXPECT_EQ(BacklightStepDown(coarse, 120), u8(75));
        EXPECT_EQ(BacklightStepDown(coarse, 100), u8(75));
        EXPECT_EQ(BacklightStepDown(coarse, 75), u8(50));
        EXPECT_EQ(BacklightStepDown(coarse, 60), u8(50));
        EXPECT_EQ(BacklightStepDown(coarse, 50), u8(25));
        EXPECT_EQ(BacklightStepDown(coarse, 25), u8(10));
        EXPECT_EQ(BacklightStepDown(coarse, 10), u8(10));
        EXPECT_EQ(BacklightStepDown(coarse, INT_MIN), u8(10));

        // When table max < 100, stepping down from >= 100 lands on table max.
        const u32 submax_raw[] = {10u, 50u, 90u};
        const BacklightLevelTable submax = BacklightNormalizeLevels(submax_raw, 3u, false);
        EXPECT_EQ(BacklightStepDown(submax, 120), u8(90));
        EXPECT_EQ(BacklightStepDown(submax, 90), u8(50));

        // Hand-built unsorted duplicate table still steps monotonically.
        BacklightLevelTable unsorted{};
        unsorted.levels[0] = 80u;
        unsorted.levels[1] = 20u;
        unsorted.levels[2] = 80u;
        unsorted.levels[3] = 50u;
        unsorted.count = 4u;
        EXPECT_EQ(BacklightStepUp(unsorted, 20), u8(50));
        EXPECT_EQ(BacklightStepUp(unsorted, 50), u8(80));
        EXPECT_EQ(BacklightStepDown(unsorted, 80), u8(50));
        EXPECT_EQ(BacklightStepDown(unsorted, 50), u8(20));

        // Single-level table saturates cleanly.
        const u32 single_raw[] = {42u};
        const BacklightLevelTable single = BacklightNormalizeLevels(single_raw, 1u, false);
        EXPECT_EQ(BacklightStepUp(single, 42), u8(42));
        EXPECT_EQ(BacklightStepDown(single, 42), u8(42));
        EXPECT_EQ(BacklightStepUp(single, 10), u8(42));
        EXPECT_EQ(BacklightStepDown(single, 90), u8(42));

        // Dense 101-level table (> 16 levels): advances by 10% increments.
        u32 dense_raw[101]{};
        for (u32 i = 0u; i <= 100u; ++i)
            dense_raw[i] = i;
        const BacklightLevelTable dense = BacklightNormalizeLevels(dense_raw, 101u, false);
        EXPECT_EQ(BacklightStepUp(dense, 0), u8(10));
        EXPECT_EQ(BacklightStepUp(dense, 50), u8(60));
        EXPECT_EQ(BacklightStepUp(dense, 95), u8(100));
        EXPECT_EQ(BacklightStepUp(dense, 100), u8(100));
        EXPECT_EQ(BacklightStepDown(dense, 100), u8(90));
        EXPECT_EQ(BacklightStepDown(dense, 50), u8(40));
        EXPECT_EQ(BacklightStepDown(dense, 5), u8(0));
        EXPECT_EQ(BacklightStepDown(dense, 0), u8(0));

        // Non-uniform dense table with huge gap {0..16, 100}: never stalls on either side.
        u32 gap_raw[18]{};
        for (u32 i = 0u; i <= 16u; ++i)
            gap_raw[i] = i;
        gap_raw[17] = 100u;
        const BacklightLevelTable gappy = BacklightNormalizeLevels(gap_raw, 18u, false);
        EXPECT_EQ(BacklightStepUp(gappy, 16), u8(100));
        EXPECT_EQ(BacklightStepDown(gappy, 100), u8(16));

        // Empty table falls back to 10% increments clamped to [0, 100].
        const BacklightLevelTable empty{};
        EXPECT_EQ(BacklightStepUp(empty, 50), u8(60));
        EXPECT_EQ(BacklightStepUp(empty, 95), u8(100));
        EXPECT_EQ(BacklightStepDown(empty, 50), u8(40));
        EXPECT_EQ(BacklightStepDown(empty, 5), u8(0));
    }

    // 5. Clickable bar mapping & action message formatting.
    {
        EXPECT_EQ(BacklightPercentFromBarX(50u, 10u, 0u), u8(0));
        EXPECT_EQ(BacklightPercentFromBarX(10u, 10u, 1u), u8(0));
        EXPECT_EQ(BacklightPercentFromBarX(11u, 10u, 1u), u8(100));
        EXPECT_EQ(BacklightPercentFromBarX(5u, 10u, 101u), u8(0));
        EXPECT_EQ(BacklightPercentFromBarX(10u, 10u, 101u), u8(0));
        EXPECT_EQ(BacklightPercentFromBarX(60u, 10u, 101u), u8(50));
        EXPECT_EQ(BacklightPercentFromBarX(110u, 10u, 101u), u8(100));
        EXPECT_EQ(BacklightPercentFromBarX(500u, 10u, 101u), u8(100));
        // Overflow-safe large bar_w.
        EXPECT_EQ(BacklightPercentFromBarX(0x20000000u, 0u, 0x40000001u), u8(50));

        char buf[64]{};
        EXPECT_TRUE(BacklightFormatActionMessage(BacklightOpResult::Ok, 75u, buf, sizeof(buf)) > 0u);
        EXPECT_EQ(std::strcmp(buf, "brightness: 75%"), 0);
        BacklightFormatActionMessage(BacklightOpResult::Ok, 0u, buf, sizeof(buf));
        EXPECT_EQ(std::strcmp(buf, "brightness: 0%"), 0);
        BacklightFormatActionMessage(BacklightOpResult::Ok, 100u, buf, sizeof(buf));
        EXPECT_EQ(std::strcmp(buf, "brightness: 100%"), 0);
        BacklightFormatActionMessage(BacklightOpResult::Unavailable, kBacklightLevelUnknown, buf, sizeof(buf));
        EXPECT_EQ(std::strcmp(buf, "backlight: unavailable (no ACPI _BCL)"), 0);
        BacklightFormatActionMessage(BacklightOpResult::HardwareError, kBacklightLevelUnknown, buf, sizeof(buf));
        EXPECT_EQ(std::strcmp(buf, "backlight: ACPI _BCM failed"), 0);

        char tiny[6]{};
        const u32 wrote = BacklightFormatActionMessage(BacklightOpResult::Unavailable, 255u, tiny, sizeof(tiny));
        EXPECT_EQ(wrote, 5u);
        EXPECT_EQ(tiny[5], '\0');
        EXPECT_EQ(BacklightFormatActionMessage(BacklightOpResult::Ok, 50u, nullptr, 0u), 0u);
    }

    // 6. Mock ACPI backend: QEMU / unavailable fallback (must NEVER fabricate success).
    {
        MockAcpiBacklight mock{};
        mock.has_bcl = false;
        BacklightController ctrl{};
        EXPECT_FALSE(ctrl.Probe(MakeMockOps(&mock)));
        const BacklightSnapshot snap = ctrl.Snapshot();
        EXPECT_EQ(static_cast<int>(snap.status), static_cast<int>(BacklightStatus::Unavailable));
        EXPECT_FALSE(snap.level_valid);
        EXPECT_EQ(snap.level_pct, kBacklightLevelUnknown);
        EXPECT_EQ(snap.table.count, 0u);

        u8 applied = 50u;
        EXPECT_EQ(static_cast<int>(ctrl.SetPercent(80, &applied)), static_cast<int>(BacklightOpResult::Unavailable));
        EXPECT_EQ(applied, kBacklightLevelUnknown);
        EXPECT_EQ(static_cast<int>(ctrl.StepUp(&applied)), static_cast<int>(BacklightOpResult::Unavailable));
        EXPECT_EQ(static_cast<int>(ctrl.StepDown(&applied)), static_cast<int>(BacklightOpResult::Unavailable));
        EXPECT_EQ(static_cast<int>(ctrl.Refresh(&applied)), static_cast<int>(BacklightOpResult::Unavailable));
        EXPECT_EQ(mock.set_calls, 0u);

        // Empty or all-invalid _BCL also stays honestly unavailable.
        mock.has_bcl = true;
        mock.raw_count = 0u;
        EXPECT_FALSE(ctrl.Probe(MakeMockOps(&mock)));
        EXPECT_EQ(static_cast<int>(ctrl.Snapshot().status), static_cast<int>(BacklightStatus::Unavailable));

        mock.raw_levels[0] = 0xFFFFFFFFu;
        mock.raw_count = 1u;
        EXPECT_FALSE(ctrl.Probe(MakeMockOps(&mock)));
        EXPECT_EQ(static_cast<int>(ctrl.Snapshot().status), static_cast<int>(BacklightStatus::Unavailable));
    }

    // 7. Mock ACPI backend: live _BCL/_BQC/_BCM roundtrips, snapping, external refresh, and _BCM failure.
    {
        MockAcpiBacklight mock{};
        mock.has_bcl = true;
        const u32 unsorted_bcl[] = {100u, 20u, 60u, 20u, 40u, 80u, 0u};
        for (u32 i = 0u; i < 7u; ++i)
            mock.raw_levels[i] = unsorted_bcl[i];
        mock.raw_count = 7u;
        mock.current_level = 60u;

        BacklightController ctrl{};
        EXPECT_TRUE(ctrl.Probe(MakeMockOps(&mock)));
        BacklightSnapshot snap = ctrl.Snapshot();
        EXPECT_EQ(static_cast<int>(snap.status), static_cast<int>(BacklightStatus::AvailableAcpi));
        EXPECT_TRUE(snap.level_valid);
        EXPECT_EQ(snap.level_pct, u8(60));
        EXPECT_EQ(snap.table.count, 6u);
        EXPECT_EQ(snap.table.levels[0], u8(0));
        EXPECT_EQ(snap.table.levels[5], u8(100));

        // StepUp walks 60 -> 80 -> 100 -> 100.
        u8 applied = 0u;
        EXPECT_EQ(static_cast<int>(ctrl.StepUp(&applied)), static_cast<int>(BacklightOpResult::Ok));
        EXPECT_EQ(applied, u8(80));
        EXPECT_EQ(mock.last_set_level, 80u);
        EXPECT_EQ(static_cast<int>(ctrl.StepUp(&applied)), static_cast<int>(BacklightOpResult::Ok));
        EXPECT_EQ(applied, u8(100));
        EXPECT_EQ(static_cast<int>(ctrl.StepUp(&applied)), static_cast<int>(BacklightOpResult::Ok));
        EXPECT_EQ(applied, u8(100));

        // StepDown walks 100 -> 80, SetPercent snaps 35 -> 40.
        EXPECT_EQ(static_cast<int>(ctrl.StepDown(&applied)), static_cast<int>(BacklightOpResult::Ok));
        EXPECT_EQ(applied, u8(80));
        EXPECT_EQ(static_cast<int>(ctrl.SetPercent(35, &applied)), static_cast<int>(BacklightOpResult::Ok));
        EXPECT_EQ(applied, u8(40));
        EXPECT_EQ(mock.last_set_level, 40u);
        EXPECT_EQ(ctrl.Snapshot().level_pct, u8(40));

        // External firmware change (e.g. EC hotkey) observed via Refresh().
        mock.current_level = 20u;
        u8 refreshed = 0u;
        EXPECT_EQ(static_cast<int>(ctrl.Refresh(&refreshed)), static_cast<int>(BacklightOpResult::Ok));
        EXPECT_EQ(refreshed, u8(20));
        EXPECT_EQ(ctrl.Snapshot().level_pct, u8(20));

        // Hardware _BCM failure returns HardwareError and does NOT fake cached level update.
        mock.bcm_succeeds = false;
        EXPECT_EQ(static_cast<int>(ctrl.SetPercent(80, &applied)), static_cast<int>(BacklightOpResult::HardwareError));
        EXPECT_EQ(applied, u8(20));
        EXPECT_EQ(ctrl.Snapshot().level_pct, u8(20));

        // Reset restores clean unavailable state.
        ctrl.Reset();
        EXPECT_EQ(static_cast<int>(ctrl.Snapshot().status), static_cast<int>(BacklightStatus::Unavailable));
        EXPECT_FALSE(ctrl.Snapshot().level_valid);
    }

    // 8. Mock ACPI backend: missing _BQC, bogus raw_count clamp, and null set_level.
    {
        MockAcpiBacklight mock{};
        mock.has_bcl = true;
        mock.raw_levels[0] = 20u;
        mock.raw_levels[1] = 50u;
        mock.raw_levels[2] = 100u;
        mock.raw_count = 3u;
        mock.report_bogus_count = true; // claims 500 > kBacklightMaxLevels; Probe must clamp safely
        mock.has_bqc = false;

        BacklightController ctrl{};
        EXPECT_TRUE(ctrl.Probe(MakeMockOps(&mock)));
        EXPECT_EQ(static_cast<int>(ctrl.Snapshot().status), static_cast<int>(BacklightStatus::AvailableAcpi));
        EXPECT_FALSE(ctrl.Snapshot().level_valid);
        EXPECT_EQ(ctrl.Snapshot().level_pct, kBacklightLevelUnknown);

        // Refresh reports HardwareError when _BQC fails, without corrupting state.
        u8 pct = 99u;
        EXPECT_EQ(static_cast<int>(ctrl.Refresh(&pct)), static_cast<int>(BacklightOpResult::HardwareError));
        EXPECT_EQ(pct, kBacklightLevelUnknown);

        // StepUp still works from table midpoint when _BQC is absent, and populates valid level.
        u8 applied = 0u;
        EXPECT_EQ(static_cast<int>(ctrl.StepUp(&applied)), static_cast<int>(BacklightOpResult::Ok));
        EXPECT_TRUE(ctrl.Snapshot().level_valid);
        EXPECT_EQ(ctrl.Snapshot().level_pct, applied);

        // Read-only backend (set_level == nullptr) fails writes honestly with Unavailable.
        BacklightOps ro_ops{MockReadLevels, MockGetLevel, nullptr, &mock};
        mock.report_bogus_count = false;
        mock.has_bqc = true;
        mock.current_level = 50u;
        EXPECT_TRUE(ctrl.Probe(ro_ops));
        EXPECT_EQ(static_cast<int>(ctrl.SetPercent(100, &applied)), static_cast<int>(BacklightOpResult::Unavailable));
        EXPECT_EQ(static_cast<int>(ctrl.StepUp(&applied)), static_cast<int>(BacklightOpResult::Unavailable));
        EXPECT_EQ(static_cast<int>(ctrl.StepDown(&applied)), static_cast<int>(BacklightOpResult::Unavailable));
    }

    // Review W4: raw ACPI _BCM writes honour _BCL and the never-blank floor.
    {
        // Linux layout: [AC default, battery default, selectable...].
        const u32 bcl[] = {80u, 50u, 0u, 3u, 10u, 50u, 80u, 100u};
        const u32 n = static_cast<u32>(sizeof(bcl) / sizeof(bcl[0]));
        EXPECT_TRUE(BacklightAcpiRawBelowFloor(0u, 100u));
        EXPECT_TRUE(BacklightAcpiRawBelowFloor(4u, 100u)); // 4% < 5%
        EXPECT_FALSE(BacklightAcpiRawBelowFloor(5u, 100u));
        EXPECT_TRUE(BacklightAcpiRawBelowFloor(12u, 255u)); // 1200 < 1275
        EXPECT_FALSE(BacklightAcpiRawBelowFloor(13u, 255u));
        EXPECT_TRUE(BacklightAcpiRawBelowFloor(1u, 0u));
        EXPECT_EQ(static_cast<u8>(BacklightAcpiRawSetCheck(bcl, n, 50u, false)),
                  static_cast<u8>(BacklightAcpiRawSetResult::Ok));
        // Blanking / near-blank levels are refused without --force...
        EXPECT_EQ(static_cast<u8>(BacklightAcpiRawSetCheck(bcl, n, 0u, false)),
                  static_cast<u8>(BacklightAcpiRawSetResult::BelowFloor));
        EXPECT_EQ(static_cast<u8>(BacklightAcpiRawSetCheck(bcl, n, 3u, false)),
                  static_cast<u8>(BacklightAcpiRawSetResult::BelowFloor));
        // ...and allowed with it.
        EXPECT_EQ(static_cast<u8>(BacklightAcpiRawSetCheck(bcl, n, 0u, true)),
                  static_cast<u8>(BacklightAcpiRawSetResult::Ok));
        EXPECT_EQ(static_cast<u8>(BacklightAcpiRawSetCheck(bcl, n, 10u, false)),
                  static_cast<u8>(BacklightAcpiRawSetResult::Ok));
        // --force never admits a value the firmware does not advertise.
        EXPECT_EQ(static_cast<u8>(BacklightAcpiRawSetCheck(bcl, n, 7u, true)),
                  static_cast<u8>(BacklightAcpiRawSetResult::NotAdvertised));
        EXPECT_EQ(static_cast<u8>(BacklightAcpiRawSetCheck(nullptr, 0u, 50u, true)),
                  static_cast<u8>(BacklightAcpiRawSetResult::NoFirmwareLevels));
    }

    return finish_main("backlight_control");
}
