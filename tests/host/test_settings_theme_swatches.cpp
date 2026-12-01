// test_settings_theme_swatches.cpp — hosted ASan+UBSan unit tests for:
//   - Universal Aurora Dark / Aurora Light / Flat Theme AppThemeSurface contrast
//   - Settings Display interactive theme swatch catalog, 2x3 layout & hit-test
//   - Smooth mouse-wheel tab stepping & panel scrolling across Settings tabs
//   - Calculator completed binary/unary expression tape formatting bounds
//   - Firewall read-only toolbar button & section tab geometry invariants

#include "host_test_helper.h"

#include "apps/calculator.h"
#include "apps/firewall.h"
#include "apps/settings.h"
#include "drivers/video/theme.h"

#include <cstdint>
#include <cstring>

using namespace duetos_host_test;

using duetos::i32;
using duetos::u32;
using duetos::u8;
using duetos::apps::calculator::FormatCompletedBinaryExpr;
using duetos::apps::calculator::FormatCompletedUnaryExpr;
using duetos::apps::firewall::FirewallTab;
using duetos::apps::firewall::FirewallToolbarButtonX;
using duetos::apps::firewall::kFwBtnWidths;
using duetos::apps::firewall::kFwToolbarTabCount;
using duetos::apps::settings::AbsLumaDiff;
using duetos::apps::settings::AppThemeSurface;
using duetos::apps::settings::ComputeSwatchCardRect;
using duetos::apps::settings::kThemeSwatchCols;
using duetos::apps::settings::kThemeSwatchCount;
using duetos::apps::settings::kThemeSwatches;
using duetos::apps::settings::kThemeSwatchScrollBarReserve;
using duetos::apps::settings::Panel;
using duetos::apps::settings::PickContrastingInk;
using duetos::apps::settings::ResolveAppThemeSurface;
using duetos::apps::settings::StepSettingsPanelScrollY;
using duetos::apps::settings::StepSettingsTabByWheel;
using duetos::apps::settings::SwatchCardHitTest;
using duetos::apps::settings::SwatchCardPlacement;
using duetos::apps::settings::SwatchGridTotalHeight;
using duetos::apps::settings::SwatchIndexForThemeId;
using duetos::drivers::video::ThemeId;

static_assert(kThemeSwatches[0].theme_id == static_cast<u8>(ThemeId::Duet), "Swatch 0 must map to Duet");
static_assert(kThemeSwatches[1].theme_id == static_cast<u8>(ThemeId::DuetLight), "Swatch 1 must map to DuetLight");
static_assert(kThemeSwatches[2].theme_id == static_cast<u8>(ThemeId::DuetClassic), "Swatch 2 must map to DuetClassic");
static_assert(kThemeSwatches[3].theme_id == static_cast<u8>(ThemeId::Slate10), "Swatch 3 must map to Slate10");
static_assert(kThemeSwatches[4].theme_id == static_cast<u8>(ThemeId::Amber), "Swatch 4 must map to Amber");
static_assert(kThemeSwatches[5].theme_id == static_cast<u8>(ThemeId::HighContrast),
              "Swatch 5 must map to HighContrast");

namespace
{

void AssertSurfaceContrast(const AppThemeSurface& s)
{
    EXPECT_TRUE(AbsLumaDiff(s.fg, s.bg) >= 90U);
    EXPECT_TRUE(AbsLumaDiff(s.fg_muted, s.bg) >= 64U);
    EXPECT_TRUE(AbsLumaDiff(s.header_fg, s.bg) >= 72U);
    EXPECT_TRUE(AbsLumaDiff(s.ok_fg, s.bg) >= 72U);
    EXPECT_TRUE(AbsLumaDiff(s.warn_fg, s.bg) >= 72U);
    EXPECT_TRUE(AbsLumaDiff(s.danger_fg, s.bg) >= 64U);
    EXPECT_TRUE(AbsLumaDiff(s.sel_fg, s.sel_bg) >= 64U);
    EXPECT_TRUE(s.surface_recess != s.bg);
}

} // namespace

int main()
{
    // 1. Aurora Dark surface cohesion (Settings / Firewall / NetStatus / Calculator).
    {
        const AppThemeSurface dark = ResolveAppThemeSurface(0x00141A22U, 0x000B0E13U, 0x00E8EDF2U, 0x002DD4BFU,
                                                            0x00FFC046U, 0x001C222BU, 148U, true);
        EXPECT_TRUE(dark.aurora);
        EXPECT_FALSE(dark.is_light);
        AssertSurfaceContrast(dark);
    }

    // 2. Aurora Light surface cohesion (Settings / Firewall / NetStatus / Clock).
    {
        const AppThemeSurface light = ResolveAppThemeSurface(0x00ECEEF1U, 0x00EDEFF2U, 0x00161A20U, 0x000F8C80U,
                                                             0x00FFC046U, 0x00DDE1E6U, 148U, true);
        EXPECT_TRUE(light.aurora);
        EXPECT_TRUE(light.is_light);
        AssertSurfaceContrast(light);

        const AppThemeSurface clock_light = ResolveAppThemeSurface(0x00E5E8ECU, 0x00EDEFF2U, 0x00161A20U, 0x000F8C80U,
                                                                   0x00FFC046U, 0x00DDE1E6U, 148U, true);
        EXPECT_TRUE(clock_light.is_light);
        AssertSurfaceContrast(clock_light);
    }

    // 3. Flat / retro themes: DuetClassic, Classic, Slate10, Amber, HighContrast.
    {
        const AppThemeSurface duet_classic =
            ResolveAppThemeSurface(0x00C0C0C0U, 0x00008080U, 0x00000000U, 0x002DD4BFU, 0U, 0x00C0C0C0U, 0U, false);
        EXPECT_FALSE(duet_classic.aurora);
        EXPECT_TRUE(duet_classic.is_light);
        // Header falls back off washed mint-on-grey to crisp high-contrast dark ink.
        AssertSurfaceContrast(duet_classic);

        const AppThemeSurface classic =
            ResolveAppThemeSurface(0x00181828U, 0x00204868U, 0x0080F088U, 0x00406090U, 0U, 0x00202838U, 0U, false);
        AssertSurfaceContrast(classic);

        const AppThemeSurface slate =
            ResolveAppThemeSurface(0x00252529U, 0x001F1F28U, 0x00D4D4D4U, 0x000078D7U, 0U, 0x0017171CU, 0U, false);
        AssertSurfaceContrast(slate);

        const AppThemeSurface amber =
            ResolveAppThemeSurface(0x00100800U, 0x000A0500U, 0x00FFA830U, 0x00FF9020U, 0U, 0x00140A00U, 0U, false);
        AssertSurfaceContrast(amber);

        const AppThemeSurface hc =
            ResolveAppThemeSurface(0x00000000U, 0x00000000U, 0x00FFFFFFU, 0x00FFFF00U, 0U, 0x00000000U, 0U, false);
        AssertSurfaceContrast(hc);

        EXPECT_EQ(PickContrastingInk(0x00C0C0C0U, 0x00FFFFFFU), 0x00111A24U);
    }

    // 4. Settings theme swatch catalog, 2x3 layout, clipping, and hit-testing.
    {
        EXPECT_EQ(SwatchIndexForThemeId(static_cast<u8>(ThemeId::Duet)), 0U);
        EXPECT_EQ(SwatchIndexForThemeId(static_cast<u8>(ThemeId::DuetLight)), 1U);
        EXPECT_EQ(SwatchIndexForThemeId(static_cast<u8>(ThemeId::DuetClassic)), 2U);
        EXPECT_EQ(SwatchIndexForThemeId(static_cast<u8>(ThemeId::Slate10)), 3U);
        EXPECT_EQ(SwatchIndexForThemeId(static_cast<u8>(ThemeId::Amber)), 4U);
        EXPECT_EQ(SwatchIndexForThemeId(static_cast<u8>(ThemeId::HighContrast)), 5U);
        EXPECT_EQ(SwatchIndexForThemeId(static_cast<u8>(ThemeId::Classic)), kThemeSwatchCount);

        constexpr u32 grid_x = 120U;
        constexpr u32 grid_y = 90U;
        constexpr u32 avail_w = 264U;
        constexpr u32 clip_y0 = 40U;
        constexpr u32 clip_y1 = 300U;

        EXPECT_EQ(SwatchGridTotalHeight(), 3U * 46U + 2U * 6U);

        // Verify all 6 swatch cards fit inside usable width and never overlap horizontally/vertically.
        SwatchCardPlacement cards[kThemeSwatchCount]{};
        for (u32 i = 0; i < kThemeSwatchCount; ++i)
        {
            cards[i] = ComputeSwatchCardRect(grid_x, grid_y, avail_w, i, 0U);
            EXPECT_TRUE(cards[i].valid);
            EXPECT_TRUE(cards[i].x >= static_cast<i32>(grid_x));
            EXPECT_TRUE(cards[i].x + static_cast<i32>(cards[i].w) <=
                        static_cast<i32>(grid_x + avail_w - kThemeSwatchScrollBarReserve));
            const u32 hit = SwatchCardHitTest(grid_x, grid_y, avail_w, clip_y0, clip_y1, 0U,
                                              static_cast<u32>(cards[i].x) + cards[i].w / 2U,
                                              static_cast<u32>(cards[i].y) + cards[i].h / 2U);
            EXPECT_EQ(hit, i);
        }
        // Horizontal and vertical separation between neighbors.
        EXPECT_TRUE(cards[0].x + static_cast<i32>(cards[0].w) < cards[1].x);
        EXPECT_TRUE(cards[0].y + static_cast<i32>(cards[0].h) < cards[kThemeSwatchCols].y);

        // Scrolling shifts cards upward and clip_y0 protects above-viewport clicks from false hits.
        const u32 scrolled_hit = SwatchCardHitTest(grid_x, grid_y, avail_w, clip_y0, clip_y1, 70U,
                                                   static_cast<u32>(cards[0].x) + 10U, clip_y0 - 2U);
        EXPECT_EQ(scrolled_hit, kThemeSwatchCount);

        // Tiny / zero width fails closed cleanly.
        EXPECT_FALSE(ComputeSwatchCardRect(0U, 0U, 8U, 0U, 0U).valid);
        EXPECT_EQ(SwatchCardHitTest(0U, 0U, 0U, 0U, 100U, 0U, 10U, 10U), kThemeSwatchCount);
    }

    // 5. Smooth Settings tab-wheel and panel scrolling (including INT32_MIN safety).
    {
        EXPECT_EQ(StepSettingsTabByWheel(Panel::General, -1), Panel::Display);
        EXPECT_EQ(StepSettingsTabByWheel(Panel::Display, -1), Panel::Sound);
        EXPECT_EQ(StepSettingsTabByWheel(Panel::DateTime, -1), Panel::DateTime);
        EXPECT_EQ(StepSettingsTabByWheel(Panel::General, 1), Panel::General);
        EXPECT_EQ(StepSettingsTabByWheel(Panel::General, INT32_MIN), Panel::DateTime);

        u32 scroll = 0U;
        scroll = StepSettingsPanelScrollY(scroll, 320U, 240U, -1, false);
        EXPECT_EQ(scroll, 42U); // 3 * 14 px
        scroll = StepSettingsPanelScrollY(scroll, 320U, 240U, -1, true);
        EXPECT_EQ(scroll, 56U); // + 1 * 14 px fine step
        scroll = StepSettingsPanelScrollY(scroll, 320U, 240U, INT32_MIN, false);
        EXPECT_EQ(scroll, 80U); // clamped max_top = 320 - 240
        scroll = StepSettingsPanelScrollY(scroll, 320U, 240U, 2, false);
        EXPECT_EQ(scroll, 0U);
        EXPECT_EQ(StepSettingsPanelScrollY(10U, 120U, 240U, -1, false), 0U);
    }

    // 6. Calculator expression tape formatting.
    {
        char tape[40]{};
        FormatCompletedBinaryExpr("12.5", '+', "3.25", tape, sizeof(tape));
        EXPECT_EQ(std::strcmp(tape, "12.5 + 3.25 ="), 0);

        FormatCompletedUnaryExpr("sqrt", "144", tape, sizeof(tape));
        EXPECT_EQ(std::strcmp(tape, "sqrt(144) ="), 0);

        char tiny[8]{};
        FormatCompletedBinaryExpr("123456", '*', "789", tiny, sizeof(tiny));
        EXPECT_EQ(std::strlen(tiny), size_t(7));
        FormatCompletedBinaryExpr("1", '+', "2", nullptr, 0U);
        FormatCompletedUnaryExpr("abs", "-5", nullptr, 0U);
    }

    // 7. Firewall read-only toolbar tabs fit within 440px window and keep RFRSH at x=4, w=52.
    {
        EXPECT_EQ(kFwToolbarTabCount, 4U);
        const u32 rfrsh_x = FirewallToolbarButtonX(0U, 4U, 0U);
        EXPECT_EQ(rfrsh_x, 4U);
        EXPECT_EQ(kFwBtnWidths[0], 52U);

        u32 prev_end = 0U;
        for (u32 i = 0U; i < 1U + kFwToolbarTabCount; ++i)
        {
            const u32 bx = FirewallToolbarButtonX(0U, 4U, i);
            EXPECT_TRUE(bx >= prev_end);
            prev_end = bx + kFwBtnWidths[i];
        }
        EXPECT_TRUE(prev_end <= 440U);
    }

    return finish_main(__FILE__);
}
