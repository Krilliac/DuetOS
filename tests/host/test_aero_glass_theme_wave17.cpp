// tests/host/test_aero_glass_theme_wave17.cpp
//
// Hosted ASan+UBSan unit tests for Wave 17 Track 1 (Duet Aero Studio Theme,
// ShellStyleConfig, Triple-ABI Accents, Pre-blurred Glass Blending, 1-px
// Specular Edge Highlight, and Deep Soft Shadow Profiles).
//
// Pure header-only standalone test — zero kernel global linkage required.

#include "drivers/video/backdrop_blur.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/shadow.h"
#include "drivers/video/theme.h"
#include "drivers/video/wallpaper.h"
#include "host_test_helper.h"

namespace
{

using duetos::u32;
using duetos::u8;
using duetos::drivers::video::AeroGlassBlendRow;
using duetos::drivers::video::AeroGlassTokens;
using duetos::drivers::video::AeroGlassTokensForTheme;
using duetos::drivers::video::BlendOver;
using duetos::drivers::video::BlendPreblurredTintPixel;
using duetos::drivers::video::ComputeAeroSpecularAlpha;
using duetos::drivers::video::DefaultShellStyleForTheme;
using duetos::drivers::video::IsDuetAeroTheme;
using duetos::drivers::video::IsDuetFamilyTheme;
using duetos::drivers::video::kAeroActiveShadowProfile;
using duetos::drivers::video::kAeroInactiveShadowProfile;
using duetos::drivers::video::kAeroLightActiveShadowProfile;
using duetos::drivers::video::kAeroLightInactiveShadowProfile;
using duetos::drivers::video::RenderAeroSpecularTopEdge;
using duetos::drivers::video::RoundedCornerRowInset;
using duetos::drivers::video::SelectAeroShadowProfile;
using duetos::drivers::video::ShadowProfile;
using duetos::drivers::video::ShellAbiAccentColor;
using duetos::drivers::video::ShellAbiKind;
using duetos::drivers::video::ShellGlassMode;
using duetos::drivers::video::ShellStyleApplyCycleGlassMode;
using duetos::drivers::video::ShellStyleApplyToggleTaskbarAlign;
using duetos::drivers::video::ShellStyleApplyToggleTilingMode;
using duetos::drivers::video::ShellStyleApplyToggleTopStrip;
using duetos::drivers::video::ShellStyleConfig;
using duetos::drivers::video::ShellTaskbarAlign;
using duetos::drivers::video::ShellTilingMode;
using duetos::drivers::video::ShellTopStripReservedHeight;
using duetos::drivers::video::ThemeDisplayName;
using duetos::drivers::video::ThemeId;
using duetos::drivers::video::WallpaperIsLightAurora;
using duetos::drivers::video::WallpaperUsesAuroraBackdrop;

void TestThemeIdStabilityAndHelpers()
{
    // Legacy ThemeId indices 0..9 MUST remain bit-for-bit stable.
    EXPECT_EQ(static_cast<u32>(ThemeId::Classic), 0U);
    EXPECT_EQ(static_cast<u32>(ThemeId::Slate10), 1U);
    EXPECT_EQ(static_cast<u32>(ThemeId::Amber), 2U);
    EXPECT_EQ(static_cast<u32>(ThemeId::Duet), 3U);
    EXPECT_EQ(static_cast<u32>(ThemeId::DuetLight), 4U);
    EXPECT_EQ(static_cast<u32>(ThemeId::DuetBlue), 5U);
    EXPECT_EQ(static_cast<u32>(ThemeId::DuetViolet), 6U);
    EXPECT_EQ(static_cast<u32>(ThemeId::DuetGreen), 7U);
    EXPECT_EQ(static_cast<u32>(ThemeId::DuetClassic), 8U);
    EXPECT_EQ(static_cast<u32>(ThemeId::HighContrast), 9U);

    // Wave 17 Aero themes appended cleanly at 10 and 11.
    EXPECT_EQ(static_cast<u32>(ThemeId::DuetAero), 10U);
    EXPECT_EQ(static_cast<u32>(ThemeId::DuetAeroLight), 11U);
    EXPECT_EQ(static_cast<u32>(ThemeId::kCount), 12U);

    // Theme classification predicates.
    for (u32 i = 0U; i <= 9U; ++i)
    {
        EXPECT_FALSE(IsDuetAeroTheme(static_cast<ThemeId>(i)));
    }
    EXPECT_TRUE(IsDuetAeroTheme(ThemeId::DuetAero));
    EXPECT_TRUE(IsDuetAeroTheme(ThemeId::DuetAeroLight));

    EXPECT_FALSE(IsDuetFamilyTheme(ThemeId::Classic));
    EXPECT_FALSE(IsDuetFamilyTheme(ThemeId::Slate10));
    EXPECT_FALSE(IsDuetFamilyTheme(ThemeId::Amber));
    EXPECT_FALSE(IsDuetFamilyTheme(ThemeId::HighContrast));
    EXPECT_TRUE(IsDuetFamilyTheme(ThemeId::Duet));
    EXPECT_TRUE(IsDuetFamilyTheme(ThemeId::DuetLight));
    EXPECT_TRUE(IsDuetFamilyTheme(ThemeId::DuetBlue));
    EXPECT_TRUE(IsDuetFamilyTheme(ThemeId::DuetViolet));
    EXPECT_TRUE(IsDuetFamilyTheme(ThemeId::DuetGreen));
    EXPECT_TRUE(IsDuetFamilyTheme(ThemeId::DuetClassic));
    EXPECT_TRUE(IsDuetFamilyTheme(ThemeId::DuetAero));
    EXPECT_TRUE(IsDuetFamilyTheme(ThemeId::DuetAeroLight));

    EXPECT_STREQ(ThemeDisplayName(ThemeId::DuetAero), "Duet Aero");
    EXPECT_STREQ(ThemeDisplayName(ThemeId::DuetAeroLight), "Duet Aero Light");
}

void TestShellStyleConfigDefaultsAndToggles()
{
    // Legacy themes 0..9 default to classic/Aurora shell style (top strip off, live frosted).
    for (u32 i = 0U; i <= 9U; ++i)
    {
        const auto id = static_cast<ThemeId>(i);
        const ShellStyleConfig cfg = DefaultShellStyleForTheme(id);
        EXPECT_FALSE(cfg.top_strip_enabled);
        EXPECT_EQ(cfg.taskbar_align, ShellTaskbarAlign::Left);
        EXPECT_EQ(cfg.tiling_mode, ShellTilingMode::Floating);
        EXPECT_EQ(cfg.glass_refraction, ShellGlassMode::LiveFrosted);
        EXPECT_FALSE(cfg.snap_grid_hover_enabled);
        EXPECT_FALSE(cfg.abi_accents_enabled);
        EXPECT_FALSE(cfg.workspace_strip_visible);
        EXPECT_EQ(ShellTopStripReservedHeight(id, cfg), 0U);
    }

    // DuetAero and DuetAeroLight default to full Aero Studio shell style.
    const ThemeId aero_ids[] = {ThemeId::DuetAero, ThemeId::DuetAeroLight};
    for (const ThemeId id : aero_ids)
    {
        const ShellStyleConfig cfg = DefaultShellStyleForTheme(id);
        EXPECT_TRUE(cfg.top_strip_enabled);
        EXPECT_EQ(cfg.taskbar_align, ShellTaskbarAlign::Left);
        EXPECT_EQ(cfg.tiling_mode, ShellTilingMode::Floating);
        EXPECT_EQ(cfg.glass_refraction, ShellGlassMode::Preblurred);
        EXPECT_TRUE(cfg.snap_grid_hover_enabled);
        EXPECT_TRUE(cfg.abi_accents_enabled);
        EXPECT_TRUE(cfg.workspace_strip_visible);
        EXPECT_EQ(ShellTopStripReservedHeight(id, cfg), 26U);
    }

    // Verify all four pure toggle/cycle helpers.
    ShellStyleConfig live = DefaultShellStyleForTheme(ThemeId::DuetAero);
    ShellStyleApplyToggleTopStrip(live);
    EXPECT_FALSE(live.top_strip_enabled);
    EXPECT_EQ(ShellTopStripReservedHeight(ThemeId::DuetAero, live), 0U);
    ShellStyleApplyToggleTopStrip(live);
    EXPECT_TRUE(live.top_strip_enabled);
    EXPECT_EQ(ShellTopStripReservedHeight(ThemeId::DuetAero, live), 26U);

    ShellStyleApplyToggleTaskbarAlign(live);
    EXPECT_EQ(live.taskbar_align, ShellTaskbarAlign::Centered);
    ShellStyleApplyToggleTaskbarAlign(live);
    EXPECT_EQ(live.taskbar_align, ShellTaskbarAlign::Left);

    ShellStyleApplyToggleTilingMode(live);
    EXPECT_EQ(live.tiling_mode, ShellTilingMode::AutoBsp);
    ShellStyleApplyToggleTilingMode(live);
    EXPECT_EQ(live.tiling_mode, ShellTilingMode::Floating);

    EXPECT_EQ(live.glass_refraction, ShellGlassMode::Preblurred);
    ShellStyleApplyCycleGlassMode(live);
    EXPECT_EQ(live.glass_refraction, ShellGlassMode::LiveFrosted);
    ShellStyleApplyCycleGlassMode(live);
    EXPECT_EQ(live.glass_refraction, ShellGlassMode::Solid);
    ShellStyleApplyCycleGlassMode(live);
    EXPECT_EQ(live.glass_refraction, ShellGlassMode::Preblurred);
}

void TestTripleAbiAccentsAndAeroTokens()
{
    // Dark surface ABI colors (exact frozen contract).
    EXPECT_EQ(ShellAbiAccentColor(ShellAbiKind::Duet, false), 0xFF2DD4BFU);
    EXPECT_EQ(ShellAbiAccentColor(ShellAbiKind::Pe64, false), 0xFFF59E0BU);
    EXPECT_EQ(ShellAbiAccentColor(ShellAbiKind::Elf, false), 0xFFA78BFAU);
    // Default parameter is dark surface.
    EXPECT_EQ(ShellAbiAccentColor(ShellAbiKind::Duet), 0xFF2DD4BFU);

    // Light surface ABI colors (exact frozen contract).
    EXPECT_EQ(ShellAbiAccentColor(ShellAbiKind::Duet, true), 0xFF0D9488U);
    EXPECT_EQ(ShellAbiAccentColor(ShellAbiKind::Pe64, true), 0xFFD97706U);
    EXPECT_EQ(ShellAbiAccentColor(ShellAbiKind::Elf, true), 0xFF7C3AEDU);

    // Aero dark & light glass tokens.
    const AeroGlassTokens dark = AeroGlassTokensForTheme(ThemeId::DuetAero);
    EXPECT_FALSE(dark.light_surface);
    EXPECT_EQ(dark.window_bg_argb, 0xE60B1120U);
    EXPECT_EQ(dark.titlebar_active_top_rgb, 0x001E3A5FU);
    EXPECT_EQ(dark.titlebar_active_bot_rgb, 0x000F172AU);
    EXPECT_EQ(dark.titlebar_inactive_top_rgb, 0x00111827U);
    EXPECT_EQ(dark.titlebar_inactive_bot_rgb, 0x000B101BU);
    EXPECT_EQ(dark.specular_top_argb, 0x38FFFFFFU);
    EXPECT_EQ(dark.border_active_argb, 0x6638BDF8U);
    EXPECT_EQ(dark.accent_primary_rgb, 0x0038BDF8U);
    EXPECT_EQ(dark.accent_peer_rgb, 0x002DD4BFU);
    EXPECT_EQ(dark.glass_alpha, 230U);
    EXPECT_NE(dark.accent_primary_rgb, dark.accent_peer_rgb);

    const AeroGlassTokens light = AeroGlassTokensForTheme(ThemeId::DuetAeroLight);
    EXPECT_TRUE(light.light_surface);
    EXPECT_EQ(light.window_bg_argb, 0xE0DCEAF8U);
    EXPECT_EQ(light.specular_top_argb, 0xF2FFFFFFU);
    EXPECT_EQ(light.glass_alpha, 224U);
    EXPECT_NE(light.accent_primary_rgb, light.accent_peer_rgb);
}

void TestPreblurredGlassBlending()
{
    constexpr u32 kBackdrop = 0x0038BDF8U;
    constexpr u32 kTintRgb = 0x000B1120U;

    // tint_alpha == 0 returns blurred backdrop unchanged (masked to 24-bit RGB).
    EXPECT_EQ(BlendPreblurredTintPixel(0xFF38BDF8U, 0xE60B1120U, 0U), kBackdrop);

    // 0x00RRGGBB uses tint_alpha directly.
    EXPECT_EQ(BlendPreblurredTintPixel(kBackdrop, kTintRgb, 255U), kTintRgb);
    EXPECT_EQ(BlendPreblurredTintPixel(kBackdrop, kTintRgb, 230U), BlendOver(kBackdrop, kTintRgb, 230U));

    // 0xFFRRGGBB also uses tint_alpha directly.
    EXPECT_EQ(BlendPreblurredTintPixel(kBackdrop, 0xFF000000U | kTintRgb, 230U), BlendOver(kBackdrop, kTintRgb, 230U));

    // 0xAARRGGBB with non-opaque alpha modulates cleanly by tint_alpha / 255.
    EXPECT_EQ(BlendPreblurredTintPixel(kBackdrop, 0xE60B1120U, 255U), BlendOver(kBackdrop, kTintRgb, 0xE6U));
    EXPECT_EQ(BlendPreblurredTintPixel(kBackdrop, 0x800B1120U, 128U), BlendOver(kBackdrop, kTintRgb, 64U));

    // AeroGlassBlendRow matches per-pixel BlendPreblurredTintPixel across a scanline.
    constexpr u32 kCount = 8U;
    const u32 src[kCount] = {0x00000000U, 0x00FFFFFFU, 0x002DD4BFU, 0x0038BDF8U,
                             0x00F59E0BU, 0x00A78BFAU, 0x001E3A5FU, 0x00070D19U};
    u32 dst[kCount]{};
    AeroGlassBlendRow(dst, src, kCount, 0x000B1120U, 230U);
    for (u32 i = 0U; i < kCount; ++i)
    {
        EXPECT_EQ(dst[i], BlendPreblurredTintPixel(src[i], 0x000B1120U, 230U));
    }

    // Null / zero-length calls are safe no-ops.
    AeroGlassBlendRow(nullptr, src, kCount, 0x000B1120U, 230U);
    AeroGlassBlendRow(dst, nullptr, kCount, 0x000B1120U, 230U);
    AeroGlassBlendRow(dst, src, 0U, 0x000B1120U, 230U);
}

void TestAeroSpecularHelpers()
{
    constexpr u32 kW = 64U;
    constexpr u32 kRadius = 10U;
    constexpr u8 kBaseAlpha = 0x38U;

    // Square corners (radius == 0): uniform base_alpha across all dx < kW.
    for (u32 dx = 0U; dx < kW; ++dx)
    {
        EXPECT_EQ(ComputeAeroSpecularAlpha(dx, kW, 0U, kBaseAlpha), kBaseAlpha);
    }
    EXPECT_EQ(ComputeAeroSpecularAlpha(kW, kW, 0U, kBaseAlpha), 0U);
    EXPECT_EQ(ComputeAeroSpecularAlpha(0U, 0U, 0U, kBaseAlpha), 0U);
    EXPECT_EQ(ComputeAeroSpecularAlpha(10U, kW, kRadius, 0U), 0U);

    // Rounded corners: 0 outside inset, symmetric, monotonic into flat interior.
    const u32 inset = RoundedCornerRowInset(kRadius, 0U);
    EXPECT_TRUE(inset > 0U);
    for (u32 dx = 0U; dx < kW; ++dx)
    {
        const u8 a_left = ComputeAeroSpecularAlpha(dx, kW, kRadius, kBaseAlpha);
        const u8 a_right = ComputeAeroSpecularAlpha(kW - 1U - dx, kW, kRadius, kBaseAlpha);
        EXPECT_EQ(a_left, a_right);
        if (dx < inset || dx >= kW - inset)
        {
            EXPECT_EQ(a_left, 0U);
        }
        else if (dx >= inset + 4U && dx < kW - inset - 4U)
        {
            EXPECT_EQ(a_left, kBaseAlpha);
        }
        else
        {
            EXPECT_TRUE(a_left > 0U && a_left <= kBaseAlpha);
        }
    }

    // RenderAeroSpecularTopEdge onto a surface buffer.
    constexpr u32 kSurfW = 80U;
    constexpr u32 kSurfH = 8U;
    constexpr u32 kBaseBg = 0x001E3A5FU;
    u32 surface[kSurfW * kSurfH];
    for (u32 i = 0U; i < kSurfW * kSurfH; ++i)
    {
        surface[i] = kBaseBg;
    }

    EXPECT_TRUE(RenderAeroSpecularTopEdge(surface, kSurfW, kSurfH, kSurfW, 8U, 2U, kW, kRadius, 0x38FFFFFFU));

    // Pixels outside top corner inset on row 2 must remain untouched.
    EXPECT_EQ(surface[2U * kSurfW + 8U], kBaseBg);
    EXPECT_EQ(surface[2U * kSurfW + 8U + kW - 1U], kBaseBg);
    // Neighboring rows untouched.
    EXPECT_EQ(surface[1U * kSurfW + 40U], kBaseBg);
    EXPECT_EQ(surface[3U * kSurfW + 40U], kBaseBg);
    // Flat interior pixel matches BlendOver(kBaseBg, white, 0x38).
    EXPECT_EQ(surface[2U * kSurfW + 40U], BlendOver(kBaseBg, 0x00FFFFFFU, 0x38U));

    // Right-edge clipping and invalid inputs fail closed cleanly.
    EXPECT_TRUE(RenderAeroSpecularTopEdge(surface, kSurfW, kSurfH, kSurfW, 70U, 2U, 40U, 0U, 0x38FFFFFFU));
    EXPECT_FALSE(RenderAeroSpecularTopEdge(nullptr, kSurfW, kSurfH, kSurfW, 0U, 0U, 10U, 0U, 0x38FFFFFFU));
    EXPECT_FALSE(RenderAeroSpecularTopEdge(surface, kSurfW, kSurfH, kSurfW, kSurfW, 0U, 10U, 0U, 0x38FFFFFFU));
    EXPECT_FALSE(RenderAeroSpecularTopEdge(surface, kSurfW, kSurfH, kSurfW, 0U, 0U, 10U, 0U, 0x00FFFFFFU));
}

void TestAeroShadowProfiles()
{
    // Dark Aero deep soft shadow profiles (18px..28px range).
    EXPECT_TRUE(kAeroActiveShadowProfile.radius >= 18U && kAeroActiveShadowProfile.radius <= 28U);
    EXPECT_TRUE(kAeroInactiveShadowProfile.radius >= 18U && kAeroInactiveShadowProfile.radius <= 28U);
    EXPECT_TRUE(kAeroActiveShadowProfile.radius > kAeroInactiveShadowProfile.radius);
    EXPECT_TRUE(kAeroActiveShadowProfile.opacity > kAeroInactiveShadowProfile.opacity);
    EXPECT_TRUE(kAeroActiveShadowProfile.offset_y > 0);
    EXPECT_EQ(kAeroActiveShadowProfile.corner_radius, 10U);
    EXPECT_EQ(kAeroInactiveShadowProfile.corner_radius, 10U);

    // Light Aero deep soft shadow profiles.
    EXPECT_TRUE(kAeroLightActiveShadowProfile.radius >= 18U && kAeroLightActiveShadowProfile.radius <= 28U);
    EXPECT_TRUE(kAeroLightInactiveShadowProfile.radius >= 18U && kAeroLightInactiveShadowProfile.radius <= 28U);
    EXPECT_TRUE(kAeroLightActiveShadowProfile.opacity > kAeroLightInactiveShadowProfile.opacity);
    EXPECT_TRUE(kAeroLightActiveShadowProfile.opacity < kAeroActiveShadowProfile.opacity);

    // Selector dispatches cleanly across all 4 states.
    const ShadowProfile da = SelectAeroShadowProfile(true, false);
    const ShadowProfile di = SelectAeroShadowProfile(false, false);
    const ShadowProfile la = SelectAeroShadowProfile(true, true);
    const ShadowProfile li = SelectAeroShadowProfile(false, true);
    EXPECT_EQ(da.radius, kAeroActiveShadowProfile.radius);
    EXPECT_EQ(di.radius, kAeroInactiveShadowProfile.radius);
    EXPECT_EQ(la.radius, kAeroLightActiveShadowProfile.radius);
    EXPECT_EQ(li.radius, kAeroLightInactiveShadowProfile.radius);
}

void TestAeroWallpaperDispatchAndLightPalette()
{
    // Both Wave 17 Aero themes declare aurora_wallpaper=true and MUST be
    // dispatched through the Aurora/Aero full-screen backdrop path so
    // DesktopCompose never leaves the shadow buffer un-cleared (which caused
    // black backgrounds, un-erased windows, and infinite cursor trails).
    EXPECT_TRUE(WallpaperUsesAuroraBackdrop(ThemeId::Duet));
    EXPECT_TRUE(WallpaperUsesAuroraBackdrop(ThemeId::DuetLight));
    EXPECT_TRUE(WallpaperUsesAuroraBackdrop(ThemeId::DuetBlue));
    EXPECT_TRUE(WallpaperUsesAuroraBackdrop(ThemeId::DuetViolet));
    EXPECT_TRUE(WallpaperUsesAuroraBackdrop(ThemeId::DuetGreen));
    EXPECT_TRUE(WallpaperUsesAuroraBackdrop(ThemeId::DuetClassic));
    EXPECT_TRUE(WallpaperUsesAuroraBackdrop(ThemeId::DuetAero));
    EXPECT_TRUE(WallpaperUsesAuroraBackdrop(ThemeId::DuetAeroLight));

    EXPECT_FALSE(WallpaperUsesAuroraBackdrop(ThemeId::Classic));
    EXPECT_FALSE(WallpaperUsesAuroraBackdrop(ThemeId::Slate10));
    EXPECT_FALSE(WallpaperUsesAuroraBackdrop(ThemeId::Amber));
    EXPECT_FALSE(WallpaperUsesAuroraBackdrop(ThemeId::HighContrast));

    // Light backdrop palette selection covers BOTH DuetLight and DuetAeroLight.
    EXPECT_TRUE(WallpaperIsLightAurora(ThemeId::DuetLight));
    EXPECT_TRUE(WallpaperIsLightAurora(ThemeId::DuetAeroLight));
    EXPECT_FALSE(WallpaperIsLightAurora(ThemeId::Duet));
    EXPECT_FALSE(WallpaperIsLightAurora(ThemeId::DuetAero));
    EXPECT_FALSE(WallpaperIsLightAurora(ThemeId::HighContrast));
}

} // namespace

int main()
{
    TestThemeIdStabilityAndHelpers();
    TestShellStyleConfigDefaultsAndToggles();
    TestTripleAbiAccentsAndAeroTokens();
    TestPreblurredGlassBlending();
    TestAeroSpecularHelpers();
    TestAeroShadowProfiles();
    TestAeroWallpaperDispatchAndLightPalette();
    return ::duetos_host_test::finish_main(__FILE__);
}
