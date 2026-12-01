// tests/host/test_overlay_frosted_layout.cpp
//
// Hosted ASan+UBSan unit tests for Phase 3 Aurora frosted shell overlays:
//   - kernel/drivers/video/notify.h        (OverlayFrostedPalette, contrast, toast layout)
//   - kernel/drivers/video/calendar.h      (month nav math, header hit-test rects)
//   - kernel/drivers/video/volume_flyout.h (slider mapping, thumb clamp, wheel stepping)
//   - kernel/drivers/video/tray_flyout.h   (framebuffer-clamped anchor origin)
//   - kernel/drivers/video/dialog.h        (dialog layout, input/button non-overlap & hit-test)
//   - kernel/drivers/video/modal_input.h   (floating gesture HUD pill layout)

#include "drivers/video/calendar.h"
#include "drivers/video/dialog.h"
#include "drivers/video/modal_input.h"
#include "drivers/video/notify.h"
#include "drivers/video/tray_flyout.h"
#include "drivers/video/volume_flyout.h"
#include "host_test_helper.h"

namespace
{

using duetos::i32;
using duetos::u32;
using duetos::u8;
using duetos::drivers::video::CalendarComputeNavRects;
using duetos::drivers::video::CalendarNavRects;
using duetos::drivers::video::CalendarStepMonth;
using duetos::drivers::video::CalendarViewMonth;
using duetos::drivers::video::ComputeNotifyToastLayout;
using duetos::drivers::video::ComputeOverlayFrostedPalette;
using duetos::drivers::video::DialogComputeLayout;
using duetos::drivers::video::DialogHitTestButton;
using duetos::drivers::video::DialogLayout;
using duetos::drivers::video::kCalendarPanelH;
using duetos::drivers::video::kCalendarPanelW;
using duetos::drivers::video::kTrayFlyoutH;
using duetos::drivers::video::kTrayFlyoutW;
using duetos::drivers::video::kVolumeFlyoutH;
using duetos::drivers::video::kVolumeFlyoutThumbW;
using duetos::drivers::video::kVolumeFlyoutW;
using duetos::drivers::video::ModalInputComputeHudRect;
using duetos::drivers::video::ModalInputHudRect;
using duetos::drivers::video::NotifyCategoryAccentRgb;
using duetos::drivers::video::NotifyKind;
using duetos::drivers::video::NotifyToastLayout;
using duetos::drivers::video::OverlayContrastInk;
using duetos::drivers::video::OverlayFrostedPalette;
using duetos::drivers::video::OverlayFrostedThemeInput;
using duetos::drivers::video::OverlayRgbLuma;
using duetos::drivers::video::TrayFlyoutComputeOrigin;
using duetos::drivers::video::TrayFlyoutOrigin;
using duetos::drivers::video::VolumeFlyoutComputeLayout;
using duetos::drivers::video::VolumeFlyoutLayout;
using duetos::drivers::video::VolumeFlyoutPercentFromX;
using duetos::drivers::video::VolumeFlyoutStepWheel;
using duetos::drivers::video::VolumeFlyoutThumbX;

u32 AbsLumaDiff(u32 a, u32 b)
{
    const u32 la = OverlayRgbLuma(a);
    const u32 lb = OverlayRgbLuma(b);
    return (la >= lb) ? (la - lb) : (lb - la);
}

OverlayFrostedThemeInput MakeDuetDarkInput()
{
    return OverlayFrostedThemeInput{
        .tactility_enabled = true,
        .surface_radius = 12u,
        .glass_alpha = 148u,
        .sheen_alpha = 87u,
        .hover_lift_alpha = 255u,
        .shadow_intensity_active = 255u,
        .surface_bg = 0x001C222Bu,
        .surface_border = 0x001E2530u,
        .surface_fg = 0x00E8EDF2u,
        .accent = 0x002DD4BFu,
        .accent_peer = 0x00FFC046u,
    };
}

OverlayFrostedThemeInput MakeDuetLightInput()
{
    return OverlayFrostedThemeInput{
        .tactility_enabled = true,
        .surface_radius = 12u,
        .glass_alpha = 148u,
        .sheen_alpha = 140u,
        .hover_lift_alpha = 200u,
        .shadow_intensity_active = 100u,
        .surface_bg = 0x00DDE1E6u,
        .surface_border = 0x00BCC2C9u,
        .surface_fg = 0x00161A20u,
        .accent = 0x000F8C80u,
        .accent_peer = 0x00FFC046u,
    };
}

void TestFrostedPalettesAndContrast()
{
    // 1. Aurora Dark palette: frosted glass enabled, high Rec. 601 contrast.
    const OverlayFrostedPalette dark = ComputeOverlayFrostedPalette(MakeDuetDarkInput());
    EXPECT_TRUE(dark.aurora_glass);
    EXPECT_FALSE(dark.is_light);
    EXPECT_EQ(dark.corner_radius, 12u);
    EXPECT_TRUE(dark.glass_alpha >= 204u);
    EXPECT_TRUE(AbsLumaDiff(dark.ink_rgb, dark.surface_rgb) >= 160u);
    EXPECT_TRUE(AbsLumaDiff(dark.muted_ink_rgb, dark.surface_rgb) >= 100u);
    // Bright teal accent (#2DD4BF, luma ~165) gets dark contrast ink.
    EXPECT_TRUE(OverlayRgbLuma(dark.accent_ink_rgb) < 40u);

    // 2. Aurora Light palette: frosted light pearl glass, crisp dark ink & muted ink.
    const OverlayFrostedPalette light = ComputeOverlayFrostedPalette(MakeDuetLightInput());
    EXPECT_TRUE(light.aurora_glass);
    EXPECT_TRUE(light.is_light);
    EXPECT_EQ(light.corner_radius, 12u);
    EXPECT_TRUE(light.glass_alpha >= 218u);
    EXPECT_TRUE(AbsLumaDiff(light.ink_rgb, light.surface_rgb) >= 180u);
    // Secondary/dim labels (desktop_gadgets date/metrics, calendar weekdays) must stay crisp dark slate on Aurora Light.
    EXPECT_TRUE(AbsLumaDiff(light.muted_ink_rgb, light.surface_rgb) >= 150u);
    EXPECT_TRUE(OverlayRgbLuma(light.muted_ink_rgb) < 85u);
    // Deep teal accent (#0F8C80, luma ~101) gets light contrast ink.
    EXPECT_TRUE(OverlayRgbLuma(light.accent_ink_rgb) > 220u);
    // Peer accent on Light shifts to rich readable amber instead of pale yellow.
    EXPECT_TRUE(OverlayRgbLuma(light.accent_peer_rgb) < 120u);

    // 3. Flat / Classic / Amber / HighContrast / tactility=off opt out cleanly.
    OverlayFrostedThemeInput flat = MakeDuetDarkInput();
    flat.surface_radius = 0u;
    flat.glass_alpha = 0u;
    const OverlayFrostedPalette flat_pal = ComputeOverlayFrostedPalette(flat);
    EXPECT_FALSE(flat_pal.aurora_glass);
    EXPECT_EQ(flat_pal.corner_radius, 0u);

    OverlayFrostedThemeInput tactility_off = MakeDuetDarkInput();
    tactility_off.tactility_enabled = false;
    EXPECT_FALSE(ComputeOverlayFrostedPalette(tactility_off).aurora_glass);

    OverlayFrostedThemeInput opaque = MakeDuetLightInput();
    opaque.glass_alpha = 255u;
    EXPECT_FALSE(ComputeOverlayFrostedPalette(opaque).aurora_glass);

    // 4. Rec. 601 OverlayContrastInk sanity.
    EXPECT_TRUE(OverlayRgbLuma(OverlayContrastInk(0x00000000u)) > 220u);
    EXPECT_TRUE(OverlayRgbLuma(OverlayContrastInk(0x00FFFFFFu)) < 40u);
    EXPECT_TRUE(OverlayRgbLuma(OverlayContrastInk(0x00F05252u)) > 220u);
    EXPECT_TRUE(OverlayRgbLuma(OverlayContrastInk(0x00FFC046u)) < 40u);

    // 5. Notify category accents are distinct across all four kinds.
    EXPECT_NE(NotifyCategoryAccentRgb(NotifyKind::Info, dark), NotifyCategoryAccentRgb(NotifyKind::Error, dark));
    EXPECT_NE(NotifyCategoryAccentRgb(NotifyKind::Success, dark), NotifyCategoryAccentRgb(NotifyKind::Warning, dark));
    EXPECT_NE(NotifyCategoryAccentRgb(NotifyKind::Success, light), NotifyCategoryAccentRgb(NotifyKind::Error, light));
}

void TestNotifyToastLayout()
{
    const NotifyToastLayout a = ComputeNotifyToastLayout(1024u, 768u, 44u, 180u, 14u, true);
    EXPECT_TRUE(a.valid);
    EXPECT_EQ(a.box_x + a.box_w + 12u, 1024u);
    EXPECT_TRUE(a.box_y + a.box_h <= 768u - 44u);
    EXPECT_EQ(a.stripe_w, 4u);
    EXPECT_TRUE(a.stripe_x > a.box_x);
    EXPECT_TRUE(a.stripe_x + a.stripe_w < a.text_x);
    EXPECT_TRUE(a.text_x + a.text_w < a.box_x + a.box_w);

    // Extremely wide message clamps cleanly inside framebuffer margins.
    const NotifyToastLayout clamped = ComputeNotifyToastLayout(640u, 480u, 44u, 2000u, 14u, true);
    EXPECT_TRUE(clamped.valid);
    EXPECT_EQ(clamped.box_x, 12u);
    EXPECT_EQ(clamped.box_w, 640u - 24u);
    EXPECT_TRUE(clamped.text_w > 0u);

    // Degenerate / headless framebuffers return valid=false cleanly.
    EXPECT_FALSE(ComputeNotifyToastLayout(0u, 768u, 44u, 100u, 14u, true).valid);
    EXPECT_FALSE(ComputeNotifyToastLayout(1024u, 0u, 44u, 100u, 14u, true).valid);
    EXPECT_FALSE(ComputeNotifyToastLayout(1024u, 768u, 44u, 0u, 14u, true).valid);
    EXPECT_FALSE(ComputeNotifyToastLayout(20u, 20u, 0u, 100u, 14u, true).valid);
}

void TestCalendarNavigationAndRects()
{
    // Year rollovers forward & backward.
    const CalendarViewMonth dec_next = CalendarStepMonth(2026u, 12u, 1);
    EXPECT_EQ(dec_next.year, 2027u);
    EXPECT_EQ(dec_next.month, 1u);

    const CalendarViewMonth jan_prev = CalendarStepMonth(2026u, 1u, -1);
    EXPECT_EQ(jan_prev.year, 2025u);
    EXPECT_EQ(jan_prev.month, 12u);

    // Multi-year step + invalid input normalization + extreme clamping without UB.
    const CalendarViewMonth jump = CalendarStepMonth(2026u, 6u, 25);
    EXPECT_EQ(jump.year, 2028u);
    EXPECT_EQ(jump.month, 7u);

    const CalendarViewMonth low = CalendarStepMonth(1970u, 1u, -2147483647 - 1);
    EXPECT_EQ(low.year, 1970u);
    EXPECT_EQ(low.month, 1u);

    const CalendarViewMonth high = CalendarStepMonth(9999u, 12u, 2147483647);
    EXPECT_EQ(high.year, 9999u);
    EXPECT_EQ(high.month, 12u);

    const CalendarViewMonth norm = CalendarStepMonth(0u, 99u, 0);
    EXPECT_EQ(norm.year, 1970u);
    EXPECT_EQ(norm.month, 1u);

    // Header nav rects are strictly inside the popup and pairwise disjoint.
    const u32 ax = 800u;
    const u32 ay = 500u;
    const CalendarNavRects nav = CalendarComputeNavRects(ax, ay);
    EXPECT_TRUE(nav.prev.x >= ax);
    EXPECT_TRUE(nav.prev.x + nav.prev.w < nav.title.x);
    EXPECT_TRUE(nav.title.x + nav.title.w < nav.next.x);
    EXPECT_TRUE(nav.next.x + nav.next.w <= ax + kCalendarPanelW);
    EXPECT_TRUE(nav.prev.y >= ay && nav.prev.y + nav.prev.h < ay + kCalendarPanelH);
    EXPECT_TRUE(nav.prev.Contains(nav.prev.x + 2u, nav.prev.y + 2u));
    EXPECT_FALSE(nav.next.Contains(nav.prev.x + 2u, nav.prev.y + 2u));
}

void TestVolumeFlyoutMathAndLayout()
{
    const VolumeFlyoutLayout lay = VolumeFlyoutComputeLayout(760u, 640u);
    EXPECT_EQ(lay.panel_w, kVolumeFlyoutW);
    EXPECT_EQ(lay.panel_h, kVolumeFlyoutH);
    EXPECT_TRUE(lay.mute_x >= lay.panel_x);
    EXPECT_TRUE(lay.mute_x + lay.mute_w < lay.track_x);
    EXPECT_TRUE(lay.track_x + lay.track_w <= lay.panel_x + lay.panel_w);

    // Percent mapping & clamping.
    EXPECT_EQ(VolumeFlyoutPercentFromX(0u, lay.track_x, lay.track_w), 0u);
    EXPECT_EQ(VolumeFlyoutPercentFromX(lay.track_x, lay.track_x, lay.track_w), 0u);
    EXPECT_EQ(VolumeFlyoutPercentFromX(lay.track_x + lay.track_w / 2u, lay.track_x, lay.track_w), 50u);
    EXPECT_EQ(VolumeFlyoutPercentFromX(lay.track_x + lay.track_w, lay.track_x, lay.track_w), 100u);
    EXPECT_EQ(VolumeFlyoutPercentFromX(lay.track_x + lay.track_w + 500u, lay.track_x, lay.track_w), 100u);
    EXPECT_EQ(VolumeFlyoutPercentFromX(100u, 50u, 0u), 0u);

    // Thumb never overflows left or right track edge across [0..150].
    for (u32 pct = 0u; pct <= 150u; ++pct)
    {
        const u32 tx = VolumeFlyoutThumbX(lay.track_x, lay.track_w, pct, kVolumeFlyoutThumbW);
        EXPECT_TRUE(tx >= lay.track_x);
        EXPECT_TRUE(tx + kVolumeFlyoutThumbW <= lay.track_x + lay.track_w);
    }

    // Wheel stepping with extreme deltas.
    EXPECT_EQ(VolumeFlyoutStepWheel(50u, 1), 55u);
    EXPECT_EQ(VolumeFlyoutStepWheel(50u, -1), 45u);
    EXPECT_EQ(VolumeFlyoutStepWheel(98u, 1), 100u);
    EXPECT_EQ(VolumeFlyoutStepWheel(2u, -1), 0u);
    EXPECT_EQ(VolumeFlyoutStepWheel(50u, 2147483647), 100u);
    EXPECT_EQ(VolumeFlyoutStepWheel(50u, -2147483647 - 1), 0u);
}

void TestTrayFlyoutAndDialogAndModalHud()
{
    // Tray flyout clamps cleanly to right and top edges.
    const TrayFlyoutOrigin near_right = TrayFlyoutComputeOrigin(950u, 724u, 1024u, 768u);
    EXPECT_EQ(near_right.x, 1024u - kTrayFlyoutW);
    EXPECT_EQ(near_right.y, 724u - kTrayFlyoutH - 4u);

    const TrayFlyoutOrigin near_top = TrayFlyoutComputeOrigin(100u, 50u, 1024u, 768u);
    EXPECT_EQ(near_top.x, 100u);
    EXPECT_EQ(near_top.y, 0u);

    // Dialog layout centered, strictly contained, and hit-tests match button rects.
    const DialogLayout d = DialogComputeLayout(1024u, 768u);
    EXPECT_EQ(d.panel.x, (1024u - d.panel.w) / 2u);
    EXPECT_EQ(d.panel.y, (768u - d.panel.h) / 2u);
    EXPECT_TRUE(d.title_bar.y + d.title_bar.h < d.input_box.y);
    EXPECT_TRUE(d.input_box.y + d.input_box.h < d.ok_btn.y);
    EXPECT_TRUE(d.ok_btn.x + d.ok_btn.w < d.cancel_btn.x);
    EXPECT_TRUE(d.cancel_btn.x + d.cancel_btn.w <= d.panel.x + d.panel.w);
    EXPECT_TRUE(d.ok_btn.y + d.ok_btn.h <= d.panel.y + d.panel.h);

    EXPECT_EQ(DialogHitTestButton(d, d.ok_btn.x + 4u, d.ok_btn.y + 4u), 1u);
    EXPECT_EQ(DialogHitTestButton(d, d.cancel_btn.x + 4u, d.cancel_btn.y + 4u), 2u);
    EXPECT_EQ(DialogHitTestButton(d, d.ok_btn.x + d.ok_btn.w + 2u, d.ok_btn.y + 4u), 0u);
    EXPECT_EQ(DialogHitTestButton(d, 0u, 0u), 0u);

    // Narrow framebuffer clamp never underflows.
    const DialogLayout narrow_d = DialogComputeLayout(300u, 120u);
    EXPECT_EQ(narrow_d.panel.w, 300u);
    EXPECT_EQ(narrow_d.panel.h, 120u);

    // ModalInput floating gesture pill layout.
    const ModalInputHudRect hud = ModalInputComputeHudRect(1024u, 768u, 44u, 260u, 14u);
    EXPECT_TRUE(hud.valid);
    EXPECT_EQ(hud.x, (1024u - hud.w) / 2u);
    EXPECT_TRUE(hud.y + hud.h <= 768u - 44u);

    const ModalInputHudRect clamped_hud = ModalInputComputeHudRect(320u, 240u, 44u, 900u, 14u);
    EXPECT_TRUE(clamped_hud.valid);
    EXPECT_EQ(clamped_hud.w, 320u - 28u);
    EXPECT_FALSE(ModalInputComputeHudRect(0u, 768u, 44u, 200u, 14u).valid);
}

} // namespace

int main()
{
    TestFrostedPalettesAndContrast();
    TestNotifyToastLayout();
    TestCalendarNavigationAndRects();
    TestVolumeFlyoutMathAndLayout();
    TestTrayFlyoutAndDialogAndModalHud();
    return ::duetos_host_test::finish_main(__FILE__);
}
