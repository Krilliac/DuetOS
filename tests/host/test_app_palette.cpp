// tests/host/test_app_palette.cpp
//
// Hosted unit tests for the Aurora app-interior palette math in
// kernel/drivers/video/app_widgets/app_palette.h (AppPaletteMake).
//
// The math is pure — it takes a client fill plus the theme's accent
// pair and resolves the design's rgba() tokens to opaque colours — so
// it tests without a kernel boot. The invariants that matter for the
// restyle are:
//
//   * the ink ramp flips on a light client fill (Notes' cream paper,
//     the DuetLight family) so dark-on-light still reads;
//   * every surface token stays distinguishable from the body it sits
//     on, and the wash / hover / recess ordering never collapses;
//   * a palette with no second accent channel collapses `accent_peer`
//     onto `accent` rather than publishing black;
//   * `aurora` is carried through untouched — it is the flat-theme
//     opt-out every restyled app branches on.

#include "host_test_helper.h"

#include "ui_theme_host.h"

#include "drivers/video/app_widgets/app_palette.h"

#include <cstdio>

using duetos::u32;
using duetos::drivers::video::app_widgets::AppPalette;
using duetos::drivers::video::app_widgets::AppPaletteMake;
using duetos::drivers::video::app_widgets::kAppInk3Dark;
using duetos::drivers::video::app_widgets::kAppInkDark;
using duetos::drivers::video::app_widgets::kAppInkLight;

namespace
{

constexpr u32 kTeal = 0x002DD4BF;  // Duet's native-ABI accent
constexpr u32 kAmber = 0x00FFC046; // Duet's Win32 PE peer accent

// Dark slate client fill — role_client[TaskManager] in the Duet family.
constexpr u32 kDarkBody = 0x00141A22;
// Notes' cream paper — the one light client in an otherwise dark theme.
constexpr u32 kLightBody = 0x00F3F0E6;

u32 Luma(u32 rgb)
{
    return duetos::drivers::video::app_widgets::AppLuma(rgb);
}

} // namespace

int main()
{
    // ----- dark client: dark-mode ink ramp, descending contrast -----
    {
        const AppPalette p = AppPaletteMake(kDarkBody, kTeal, kAmber, /*aurora=*/true);
        EXPECT_TRUE(p.aurora);
        EXPECT_EQ(p.body, kDarkBody);
        EXPECT_EQ(p.ink, kAppInkDark);
        EXPECT_EQ(p.ink_3, kAppInk3Dark);
        // ink > ink_2 > ink_3 in luminance: the three-step ramp is what
        // lets a table put its values above its labels without colour.
        EXPECT_TRUE(Luma(p.ink) > Luma(p.ink_2));
        EXPECT_TRUE(Luma(p.ink_2) > Luma(p.ink_3));
        // ...and every ink still out-contrasts the surface it lands on.
        EXPECT_TRUE(Luma(p.ink_3) > Luma(p.body));
    }

    // ----- light client flips the ramp -----
    {
        const AppPalette p = AppPaletteMake(kLightBody, kTeal, kAmber, /*aurora=*/true);
        EXPECT_EQ(p.ink, kAppInkLight);
        EXPECT_TRUE(Luma(p.ink) < Luma(p.body));
        EXPECT_TRUE(Luma(p.ink) < Luma(p.ink_2));
        EXPECT_TRUE(Luma(p.ink_2) < Luma(p.ink_3));
    }

    // ----- surface ordering: recess < body < wash < line (dark) -----
    {
        const AppPalette p = AppPaletteMake(kDarkBody, kTeal, kAmber, /*aurora=*/true);
        EXPECT_TRUE(Luma(p.recess) < Luma(p.body));
        EXPECT_TRUE(Luma(p.wash) > Luma(p.body));
        EXPECT_TRUE(Luma(p.line) > Luma(p.wash));
        // A zebra row that equals the body is a zebra row nobody sees.
        EXPECT_TRUE(p.wash != p.body);
        EXPECT_TRUE(p.recess != p.body);
    }

    // ----- surface ordering inverts on a light client -----
    {
        const AppPalette p = AppPaletteMake(kLightBody, kTeal, kAmber, /*aurora=*/true);
        EXPECT_TRUE(Luma(p.recess) < Luma(p.body));
        EXPECT_TRUE(Luma(p.wash) < Luma(p.body));
        EXPECT_TRUE(Luma(p.line) < Luma(p.wash));
    }

    // ----- selection tint leans toward the accent, not past it -----
    {
        const AppPalette p = AppPaletteMake(kDarkBody, kTeal, kAmber, /*aurora=*/true);
        EXPECT_TRUE(p.sel != p.body);
        // 14 % of the accent: closer to the body than to the accent, so
        // the row text (still ink) keeps its contrast.
        EXPECT_TRUE(Luma(p.sel) > Luma(p.body));
        EXPECT_TRUE(Luma(p.sel) < Luma(p.accent));
    }

    // ----- accent pair passthrough + single-channel collapse -----
    {
        const AppPalette pair = AppPaletteMake(kDarkBody, kTeal, kAmber, /*aurora=*/true);
        EXPECT_EQ(pair.accent, kTeal);
        EXPECT_EQ(pair.accent_peer, kAmber);

        const AppPalette solo = AppPaletteMake(kDarkBody, kTeal, /*accent_peer=*/0, /*aurora=*/true);
        EXPECT_EQ(solo.accent_peer, kTeal);
    }

    // ----- the flat-theme opt-out is carried, not inferred -----
    {
        const AppPalette flat = AppPaletteMake(kDarkBody, kTeal, /*accent_peer=*/0, /*aurora=*/false);
        EXPECT_FALSE(flat.aurora);
        // The tokens are still resolved — an app that opts out simply
        // never reads them — so a caller can't trip over garbage.
        EXPECT_EQ(flat.ink, kAppInkDark);
    }

    // ----- constexpr-usable: the whole resolve folds at compile time --
    {
        constexpr AppPalette p = AppPaletteMake(kDarkBody, kTeal, kAmber, true);
        static_assert(p.aurora, "AppPaletteMake must be usable in a constant expression");
        static_assert(p.ink == kAppInkDark, "dark client fill must select the dark ink ramp");
        EXPECT_EQ(p.danger, 0x00FF5F57u);
    }

    // ----- every ink level is readable on every shipped client fill -----
    // The fills come from the real theme tables (theme.cpp is linked in).
    // 4.5:1 is the WCAG minimum for body-size text; the muted level is
    // what 11 px captions, units and column heads are drawn in.
    {
        using namespace duetos::drivers::video;
        for (u32 id = 0; id < static_cast<u32>(ThemeId::kCount); ++id)
        {
            ThemeSet(static_cast<ThemeId>(id));
            const Theme& theme = ThemeCurrent();
            if (!theme.aurora_wallpaper)
            {
                // Bitmap themes do not paint from these tokens (AppPalette::aurora).
                continue;
            }
            for (u32 role = 0; role < static_cast<u32>(ThemeRole::kCount); ++role)
            {
                const u32 fill = theme.role_client[role] & 0x00FFFFFFU;
                const AppPalette pal = AppPaletteMake(fill, theme.taskbar_accent, theme.accent_peer, true);
                const double muted = ui_theme_host::WcagContrast(pal.ink_3, fill);
                if (muted < 4.5)
                    std::fprintf(stderr, "%s role %u fill %06X: muted ink %06X is %.2f:1, needs 4.5:1\n", theme.name,
                                 role, fill, pal.ink_3, muted);
                EXPECT_TRUE(muted >= 4.5);
                // Muted text is also drawn on the surfaces an app lays over
                // its fill: toolbar and zebra wash, sunken panes, and the
                // selected row (size and date columns of a selected file).
                const struct
                {
                    const char* name;
                    u32 rgb;
                } surfaces[] = {{"wash", pal.wash}, {"recess", pal.recess}, {"selection", pal.sel}};
                for (const auto& surface : surfaces)
                {
                    const double on_surface = ui_theme_host::WcagContrast(pal.ink_3, surface.rgb);
                    if (on_surface < 4.5)
                        std::fprintf(stderr, "%s role %u %s %06X: muted ink %06X is %.2f:1, needs 4.5:1\n", theme.name,
                                     role, surface.name, surface.rgb & 0x00FFFFFFU, pal.ink_3, on_surface);
                    EXPECT_TRUE(on_surface >= 4.5);
                }
                EXPECT_TRUE(ui_theme_host::WcagContrast(pal.ink_2, fill) >= 4.5);
                EXPECT_TRUE(ui_theme_host::WcagContrast(pal.ink, fill) >= 7.0);
                // Still a hierarchy: muted is dimmer than secondary.
                EXPECT_TRUE(ui_theme_host::WcagContrast(pal.ink_3, fill) <
                            ui_theme_host::WcagContrast(pal.ink_2, fill));
            }
        }
    }

    // ----- High Contrast: every text level is at least 7:1 -----
    {
        using namespace duetos::drivers::video;
        ThemeSet(ThemeId::HighContrast);
        const Theme& theme = ThemeCurrent();
        for (u32 role = 0; role < static_cast<u32>(ThemeRole::kCount); ++role)
        {
            const u32 fill = theme.role_client[role] & 0x00FFFFFFU;
            const AppPalette pal = duetos::drivers::video::app_widgets::AppPaletteFor(fill);
            for (const u32 ink : {pal.ink, pal.ink_2, pal.ink_3})
            {
                const double ratio = ui_theme_host::WcagContrast(ink, pal.body);
                if (ratio < 7.0)
                    std::fprintf(stderr, "High Contrast role %u: text %06X on %06X is %.2f:1, needs 7:1\n", role, ink,
                                 pal.body, ratio);
                EXPECT_TRUE(ratio >= 7.0);
            }
        }
        ThemeSet(ThemeId::Duet);
    }

    return ::duetos_host_test::finish_main(__FILE__);
}
