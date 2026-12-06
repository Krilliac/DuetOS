/*
 * Standalone host-side unit tests for Wave 17 Track 3 deliverables:
 *   1. Concept D 36px Circular Aero Start Orb & 44px Grounded Glass Taskbar
 *      (`taskbar_start.h`, `taskbar.h` — Left & Centered dock, Show Desktop
 *      sliver, ABI classification, hover thumbnail preview clamping).
 *   2. Two-Column Aero-Fluent Start Menu (`aero_start_menu.h` — pinned vs all
 *      apps split, ABI chip filtering, search, keyboard nav, power actions).
 *   3. 26px Cobalt Studio Top Utility & Global Menu Strip (`top_strip.h` —
 *      non-overlapping Left/Center/Right layout and hit-testing across
 *      1024x768, 1280x720, and 1920x1080, plus global menu dropdowns).
 */

#include "drivers/video/aero_start_menu.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/taskbar_start.h"
#include "drivers/video/top_strip.h"
#include "host_test_helper.h"

namespace
{

using namespace duetos;
using namespace duetos::drivers::video;

constexpr bool RectsOverlap(u32 ax, u32 ay, u32 aw, u32 ah, u32 bx, u32 by, u32 bw, u32 bh) noexcept
{
    if (aw == 0u || ah == 0u || bw == 0u || bh == 0u)
    {
        return false;
    }
    return ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah;
}

void TestConceptDStartOrbStyleAndLegacyCompat()
{
    // Legacy constants tested by test_taskbar_start.cpp must stay untouched.
    EXPECT_EQ(kTaskbarStartIslandW, 44u);
    EXPECT_EQ(kTaskbarStartIslandRadius, 10u);

    // Concept D idle orb (dark surface).
    const AeroStartOrbStyle idle_dark = ComputeAeroStartOrbStyle(false, false, false);
    EXPECT_EQ(idle_dark.diameter_px, 36u);
    EXPECT_EQ(idle_dark.glow_radius_px, 16u);
    EXPECT_EQ(idle_dark.grad_top_argb, 0xFF5EEAD4u);
    EXPECT_EQ(idle_dark.grad_mid_argb, 0xFF0EA5E9u);
    EXPECT_EQ(idle_dark.grad_bot_argb, 0xFF1D4ED8u);
    EXPECT_EQ(idle_dark.rim_argb, 0x99FFFFFFu);
    EXPECT_EQ(idle_dark.specular_argb, 0xBFFFFFFFu);
    EXPECT_EQ(idle_dark.emblem_argb, 0xFFFFFFFFu);
    EXPECT_EQ(idle_dark.halo_argb & 0x00FFFFFFu, 0x0038BDF8u);

    // Light surface keeps exact orb gradient and softer halo alpha.
    const AeroStartOrbStyle idle_light = ComputeAeroStartOrbStyle(false, false, true);
    EXPECT_EQ(idle_light.diameter_px, 36u);
    EXPECT_EQ(idle_light.glow_radius_px, 16u);
    EXPECT_EQ(idle_light.grad_top_argb, 0xFF5EEAD4u);
    EXPECT_TRUE(((idle_light.halo_argb >> 24) & 0xFFu) < ((idle_dark.halo_argb >> 24) & 0xFFu));

    // Hovered & open states expand halo to 22px and lift rim/specular.
    const AeroStartOrbStyle hov = ComputeAeroStartOrbStyle(true, false, false);
    const AeroStartOrbStyle open = ComputeAeroStartOrbStyle(false, true, false);
    EXPECT_EQ(hov.diameter_px, 36u);
    EXPECT_EQ(hov.glow_radius_px, 22u);
    EXPECT_EQ(open.glow_radius_px, 22u);
    EXPECT_EQ(hov.rim_argb, 0xCCFFFFFFu);
    EXPECT_EQ(open.emblem_argb, 0xFFFFFFFFu);
    EXPECT_NE(hov.grad_mid_argb, idle_dark.grad_mid_argb);
    EXPECT_TRUE(((open.halo_argb >> 24) & 0xFFu) >= ((hov.halo_argb >> 24) & 0xFFu));
}

void TestGroundedAeroTaskbarLeftAndCentered()
{
    constexpr u32 kWidths[3] = {1024u, 1280u, 1920u};
    constexpr u32 kHeights[3] = {768u, 720u, 1080u};

    for (u32 r = 0u; r < 3u; ++r)
    {
        const u32 fb_w = kWidths[r];
        const u32 fb_h = kHeights[r];

        const AeroRect bar = ComputeAeroTaskbarBarRect(fb_w, fb_h);
        EXPECT_EQ(bar.x, 0u);
        EXPECT_EQ(bar.y, fb_h - 44u);
        EXPECT_EQ(bar.w, fb_w);
        EXPECT_EQ(bar.h, 44u);

        // Left-aligned dock (Aero default).
        const AeroTaskbarButtonsLayout left = ComputeAeroTaskbarButtonsLayout(fb_w, fb_h, 44u, false, 4u, true);
        EXPECT_EQ(left.orb.x, 10u);
        EXPECT_EQ(left.orb.diameter, 36u);
        EXPECT_EQ(left.orb.y, bar.y + 4u);
        EXPECT_TRUE(left.orb.Contains(static_cast<u32>(left.orb.cx), static_cast<u32>(left.orb.cy)));
        // Top-left corner of bounding box is outside the circular radius (18^2 + 18^2 > 18^2).
        EXPECT_TRUE(left.orb.ContainsBox(left.orb.x, left.orb.y));
        EXPECT_FALSE(left.orb.Contains(left.orb.x, left.orb.y));

        EXPECT_EQ(left.pill_count, 4u);
        EXPECT_EQ(left.show_desktop_sliver.w, 6u);
        EXPECT_TRUE(left.show_desktop_sliver.x + left.show_desktop_sliver.w <= fb_w);
        EXPECT_TRUE(left.clock_pill.x + left.clock_pill.w < left.show_desktop_sliver.x);
        EXPECT_TRUE(left.control_center_pill.x + left.control_center_pill.w < left.clock_pill.x);

        for (u32 i = 0u; i < left.pill_count; ++i)
        {
            EXPECT_TRUE(left.pills[i].w >= kAeroTaskbarPillMinW);
            EXPECT_TRUE(left.pills[i].w <= kAeroTaskbarPillMaxW);
            EXPECT_TRUE(left.pills[i].x + left.pills[i].w <= left.control_center_pill.x);
            if (i > 0u)
            {
                EXPECT_TRUE(left.pills[i - 1u].x + left.pills[i - 1u].w < left.pills[i].x);
            }
        }

        // Centered dock (Fluent option): Orb leads the centered cluster cleanly.
        const AeroTaskbarButtonsLayout ctr = ComputeAeroTaskbarButtonsLayout(fb_w, fb_h, 44u, true, 3u, true);
        EXPECT_EQ(ctr.pill_count, 3u);
        EXPECT_TRUE(ctr.orb.x > left.orb.x);
        const AeroStartOrbRect direct_orb = ComputeAeroStartOrbRect(fb_w, fb_h, 44u, true, ctr.pill_strip_w);
        EXPECT_EQ(direct_orb.x, ctr.orb.x);
        EXPECT_EQ(direct_orb.y, ctr.orb.y);
        EXPECT_TRUE(ctr.pills[ctr.pill_count - 1u].x + ctr.pills[ctr.pill_count - 1u].w <= ctr.control_center_pill.x);

        // Hover preview card stays strictly on-screen above every pill, and the
        // 8-px bridge keeps hover alive between pill and card.
        for (u32 i = 0u; i < left.pill_count; ++i)
        {
            const AeroHoverPreviewLayout pv = ComputeAeroHoverPreviewLayout(left.pills[i], fb_w, fb_h, 26u);
            EXPECT_TRUE(pv.card.w > 0u && pv.card.h > 0u);
            EXPECT_TRUE(pv.card.x + pv.card.w <= fb_w);
            EXPECT_TRUE(pv.card.y >= 26u);
            EXPECT_TRUE(pv.card.y + pv.card.h < left.pills[i].y);
            EXPECT_TRUE(pv.card.Contains(pv.close_btn.x + 1u, pv.close_btn.y + 1u));
            const u32 gap_mid_y = pv.card.y + pv.card.h + 4u;
            const u32 gap_mid_x = left.pills[i].x + left.pills[i].w / 2u;
            EXPECT_TRUE(AeroHoverCardHasPointerOrBridge(left.pills[i], pv.card, gap_mid_x, gap_mid_y));
        }

        // Top-docked Aero taskbar anchors bar, orb, pills, CC, clock & sliver at bar_y_override (26).
        const bool kCenteredOpts[2] = {false, true};
        for (u32 ci = 0u; ci < 2u; ++ci)
        {
            const bool centered_opt = kCenteredOpts[ci];
            const AeroTaskbarButtonsLayout top_lay =
                ComputeAeroTaskbarButtonsLayout(fb_w, fb_h, 44u, centered_opt, 2u, true, 26u);
            EXPECT_EQ(top_lay.bar.y, 26u);
            EXPECT_TRUE(top_lay.orb.y >= 26u && top_lay.orb.y + top_lay.orb.diameter <= 70u);
            EXPECT_TRUE(top_lay.control_center_pill.y >= 26u && top_lay.control_center_pill.y < 70u);
            EXPECT_TRUE(top_lay.clock_pill.y >= 26u && top_lay.clock_pill.y < 70u);
            EXPECT_TRUE(top_lay.show_desktop_sliver.y >= 26u && top_lay.show_desktop_sliver.y < 70u);
            const AeroHoverPreviewLayout top_pv = ComputeAeroHoverPreviewLayout(top_lay.pills[0], fb_w, fb_h, 26u);
            EXPECT_TRUE(top_pv.card.y > top_lay.pills[0].y + top_lay.pills[0].h);
            EXPECT_TRUE(AeroHoverCardHasPointerOrBridge(top_lay.pills[0], top_pv.card, top_lay.pills[0].x + 8u,
                                                        top_lay.pills[0].y + top_lay.pills[0].h + 4u));
        }
    }

    // ABI classification helper.
    EXPECT_EQ(TaskbarClassifyTitleAbi("Files - /duetfs", 0u), 0u);
    EXPECT_EQ(TaskbarClassifyTitleAbi("Studio3D.exe (D3D11)", 0u), 1u);
    EXPECT_EQ(TaskbarClassifyTitleAbi("Win32 Calculator", 0u), 1u);
    EXPECT_EQ(TaskbarClassifyTitleAbi("Ring3 App", 42u), 1u);
    EXPECT_EQ(TaskbarClassifyTitleAbi("Linux Bash Shell", 0u), 2u);
    EXPECT_EQ(TaskbarClassifyTitleAbi("io_uring_bench [ELF]", 99u), 2u);
}

void TestAeroStartMenuStateAndFiltering()
{
    AeroStartMenuState menu{};
    EXPECT_FALSE(menu.IsOpen());
    EXPECT_FALSE(menu.FeedKey(kAeroStartKeyArrowDown));
    EXPECT_FALSE(menu.FeedChar('t'));

    menu.Open();
    EXPECT_TRUE(menu.IsOpen());
    EXPECT_EQ(menu.AbiFilter(), AeroStartAbiFilter::All);
    EXPECT_EQ(menu.FocusColumn(), 0u);
    EXPECT_STREQ(menu.UserLabel(), "nathan@duet");

    // Verify all 8 pinned apps exist in the pinned spec.
    EXPECT_STREQ(kAeroStartPinnedApps[0].label, "Terminal");
    EXPECT_STREQ(kAeroStartPinnedApps[1].label, "Files");
    EXPECT_STREQ(kAeroStartPinnedApps[2].label, "Browser");
    EXPECT_STREQ(kAeroStartPinnedApps[3].label, "Editor");
    EXPECT_STREQ(kAeroStartPinnedApps[4].label, "Calculator");
    EXPECT_STREQ(kAeroStartPinnedApps[5].label, "Settings");
    EXPECT_STREQ(kAeroStartPinnedApps[6].label, "SysMon");
    EXPECT_STREQ(kAeroStartPinnedApps[7].label, "Help");

    // Built-in PE64/ELF entries use non-colliding action band (>= 9000, separate from /APPS 200+).
    menu.SetUserLabel("custom@duet");
    menu.ResetDefaults();
    EXPECT_STREQ(menu.UserLabel(), "custom@duet");
    EXPECT_TRUE(kAeroStartActionPe64Prompt >= 9000u && kAeroStartActionElfShell >= 9000u);

    // Add extra PE64 & ELF user apps and verify ABI chip filtering.
    EXPECT_TRUE(menu.AddInstalledMenuApp("Studio3D.exe", "pe64 d3d11 shader", 205u, kAeroStartAbiPe64));
    EXPECT_TRUE(menu.AddInstalledMenuApp("io_uring_bench", "elf linux bench", 206u, kAeroStartAbiElf));
    menu.RebuildFiltered();
    const u32 all_count = menu.FilteredCount();
    EXPECT_TRUE(all_count >= 24u);

    menu.SetAbiFilter(AeroStartAbiFilter::Duet);
    const u32 duet_count = menu.FilteredCount();
    EXPECT_TRUE(duet_count >= 16u && duet_count < all_count);
    for (u32 i = 0u; i < duet_count; ++i)
    {
        EXPECT_EQ(menu.FilteredEntryAt(i)->abi_kind, kAeroStartAbiDuet);
    }

    menu.SetAbiFilter(AeroStartAbiFilter::Pe64);
    const u32 pe_count = menu.FilteredCount();
    EXPECT_TRUE(pe_count >= 2u);
    for (u32 i = 0u; i < pe_count; ++i)
    {
        EXPECT_EQ(menu.FilteredEntryAt(i)->abi_kind, kAeroStartAbiPe64);
    }

    menu.SetAbiFilter(AeroStartAbiFilter::Elf);
    const u32 elf_count = menu.FilteredCount();
    EXPECT_TRUE(elf_count >= 2u);
    for (u32 i = 0u; i < elf_count; ++i)
    {
        EXPECT_EQ(menu.FilteredEntryAt(i)->abi_kind, kAeroStartAbiElf);
    }
    EXPECT_EQ(duet_count + pe_count + elf_count, all_count);

    // Search filtering + Enter launch + one-shot TakePendingAction.
    menu.SetAbiFilter(AeroStartAbiFilter::All);
    EXPECT_TRUE(menu.FeedChar('s'));
    EXPECT_TRUE(menu.FeedChar('t'));
    EXPECT_TRUE(menu.FeedChar('u'));
    EXPECT_TRUE(menu.FeedChar('d'));
    EXPECT_STREQ(menu.Query(), "stud");
    EXPECT_EQ(menu.FilteredCount(), 1u);
    EXPECT_STREQ(menu.FilteredEntryAt(0)->label, "Studio3D.exe");

    EXPECT_TRUE(menu.FeedKey(kAeroStartKeyEnter));
    EXPECT_FALSE(menu.IsOpen());
    const AeroStartAction act = menu.TakePendingAction();
    EXPECT_TRUE(act.IsValid());
    EXPECT_EQ(act.kind, AeroStartActionKind::DispatchMenuAction);
    EXPECT_EQ(act.target, 205u);
    EXPECT_EQ(act.abi_kind, kAeroStartAbiPe64);
    EXPECT_FALSE(menu.TakePendingAction().IsValid());

    // Unmatched search + Enter escalates to Command Palette.
    menu.Open();
    menu.SetQuery("2+2*10");
    EXPECT_EQ(menu.FilteredCount(), 0u);
    EXPECT_TRUE(menu.FeedKey(kAeroStartKeyEnter));
    const AeroStartAction pal = menu.TakePendingAction();
    EXPECT_EQ(pal.kind, AeroStartActionKind::OpenCommandPalette);
    EXPECT_STREQ(pal.label, "2+2*10");

    // Keyboard navigation on pinned grid & layout hit-test + power actions.
    menu.Open();
    EXPECT_EQ(menu.SelectedPinnedIndex(), 0u);
    EXPECT_TRUE(menu.FeedKey(kAeroStartKeyArrowRight)); // tile 1 (Files)
    EXPECT_EQ(menu.SelectedPinnedIndex(), 1u);
    EXPECT_TRUE(menu.FeedKey(kAeroStartKeyArrowDown)); // tile 3 (Editor)
    EXPECT_EQ(menu.SelectedPinnedIndex(), 3u);
    EXPECT_TRUE(menu.FeedKey(kAeroStartKeyEnter));
    const AeroStartAction ed = menu.TakePendingAction();
    EXPECT_EQ(ed.kind, AeroStartActionKind::LaunchRoleApp);
    EXPECT_EQ(ed.target, 1u); // ThemeRole::Notes (Editor)

    // Mouse clicks on ABI chip, Power Sleep S3, Shutdown, and Outside.
    const AeroStartMenuLayout lay = ComputeAeroStartMenuLayout(1280u, 720u, 10u, 44u, 26u, false);
    EXPECT_TRUE(lay.panel.w > 0u && lay.panel.h > 0u);
    EXPECT_TRUE(lay.panel.y >= 26u);
    EXPECT_TRUE(lay.panel.y + lay.panel.h <= 720u - 44u);

    menu.Open();
    EXPECT_TRUE(menu.HandleClick(lay.abi_chips[2].x + 2u, lay.abi_chips[2].y + 2u, lay));
    EXPECT_TRUE(menu.IsOpen());
    EXPECT_EQ(menu.AbiFilter(), AeroStartAbiFilter::Pe64);

    EXPECT_TRUE(menu.HandleClick(lay.btn_sleep.x + 2u, lay.btn_sleep.y + 2u, lay));
    EXPECT_FALSE(menu.IsOpen());
    EXPECT_EQ(menu.TakePendingAction().kind, AeroStartActionKind::SleepS3);

    menu.Open();
    EXPECT_TRUE(menu.HandleClick(lay.btn_lock.x + 2u, lay.btn_lock.y + 2u, lay));
    EXPECT_EQ(menu.TakePendingAction().kind, AeroStartActionKind::LockScreen);

    menu.Open();
    EXPECT_TRUE(menu.HandleClick(lay.btn_restart.x + 2u, lay.btn_restart.y + 2u, lay));
    EXPECT_EQ(menu.TakePendingAction().kind, AeroStartActionKind::Restart);

    menu.Open();
    EXPECT_TRUE(menu.HandleClick(lay.btn_shutdown.x + 2u, lay.btn_shutdown.y + 2u, lay));
    EXPECT_EQ(menu.TakePendingAction().kind, AeroStartActionKind::Shutdown);

    menu.Open();
    EXPECT_TRUE(menu.HandleClick(1200u, 40u, lay)); // outside panel
    EXPECT_FALSE(menu.IsOpen());
    EXPECT_FALSE(menu.TakePendingAction().IsValid());
}

void TestTopStripLayoutAndHitTesting()
{
    // Hidden top strip yields empty layout and no hits.
    const TopStripLayout hidden = TopStripComputeLayout(1280u, false);
    EXPECT_FALSE(hidden.visible);
    EXPECT_EQ(hidden.bar.h, 0u);
    EXPECT_EQ(TopStripHitTest(hidden, 10u, 10u).kind, TopStripHitKind::None);

    constexpr u32 kWidths[3] = {1024u, 1280u, 1920u};
    constexpr u32 kHeights[3] = {768u, 720u, 1080u};

    for (u32 r = 0u; r < 3u; ++r)
    {
        const u32 fb_w = kWidths[r];
        const u32 fb_h = kHeights[r];
        const TopStripLayout lay = TopStripComputeLayout(fb_w, true);
        EXPECT_TRUE(lay.visible);
        EXPECT_EQ(lay.bar.x, 0u);
        EXPECT_EQ(lay.bar.y, 0u);
        EXPECT_EQ(lay.bar.w, fb_w);
        EXPECT_EQ(lay.bar.h, 26u);
        EXPECT_TRUE(lay.show_global_menus);
        EXPECT_TRUE(lay.show_telemetry);

        // Verify strict non-overlap between Left, Center, and Right clusters.
        const TopStripRect& last_menu = lay.menu_triggers[kTopStripGlobalMenuCount - 1u];
        EXPECT_TRUE(last_menu.x + last_menu.w < lay.workspace_well.x);
        EXPECT_TRUE(lay.workspace_well.x + lay.workspace_well.w < lay.tiling_pill.x);
        EXPECT_TRUE(lay.tiling_pill.x + lay.tiling_pill.w < lay.telemetry_cpu.x);
        EXPECT_TRUE(lay.telemetry_cpu.x + lay.telemetry_cpu.w < lay.telemetry_ram.x);
        EXPECT_TRUE(lay.telemetry_ram.x + lay.telemetry_ram.w < lay.telemetry_vtd.x);
        EXPECT_TRUE(lay.telemetry_vtd.x + lay.telemetry_vtd.w < lay.telemetry_wg0.x);
        EXPECT_TRUE(lay.telemetry_wg0.x + lay.telemetry_wg0.w < lay.control_center_btn.x);
        EXPECT_TRUE(lay.control_center_btn.x + lay.control_center_btn.w < lay.clock_btn.x);
        EXPECT_TRUE(lay.clock_btn.x + lay.clock_btn.w <= fb_w);

        // Hit-test Duet logo, App Title, all 5 Global Menus, Workspaces 1..4, Float/BSP, Telemetry, CC, Clock.
        EXPECT_EQ(TopStripHitTest(lay, lay.logo_btn.x + 2u, lay.logo_btn.y + 2u).kind, TopStripHitKind::DuetLogo);
        EXPECT_EQ(TopStripHitTest(lay, lay.app_title.x + 2u, lay.app_title.y + 2u).kind, TopStripHitKind::AppTitle);

        for (u32 m = 0u; m < kTopStripGlobalMenuCount; ++m)
        {
            const TopStripHitResult h = TopStripHitTest(lay, lay.menu_triggers[m].x + 2u, lay.menu_triggers[m].y + 2u);
            EXPECT_EQ(h.kind, TopStripHitKind::GlobalMenu);
            EXPECT_EQ(h.index, m);
        }

        for (u32 ws = 0u; ws < kTopStripWorkspaceCount; ++ws)
        {
            const TopStripHitResult h =
                TopStripHitTest(lay, lay.workspace_pills[ws].x + 2u, lay.workspace_pills[ws].y + 2u);
            EXPECT_EQ(h.kind, TopStripHitKind::Workspace);
            EXPECT_EQ(h.index, ws);
            if (ws > 0u)
            {
                EXPECT_FALSE(RectsOverlap(lay.workspace_pills[ws - 1u].x, lay.workspace_pills[ws - 1u].y,
                                          lay.workspace_pills[ws - 1u].w, lay.workspace_pills[ws - 1u].h,
                                          lay.workspace_pills[ws].x, lay.workspace_pills[ws].y,
                                          lay.workspace_pills[ws].w, lay.workspace_pills[ws].h));
            }
        }

        EXPECT_EQ(TopStripHitTest(lay, lay.tiling_pill.x + 2u, lay.tiling_pill.y + 2u).kind,
                  TopStripHitKind::TilingToggle);
        EXPECT_EQ(TopStripHitTest(lay, lay.telemetry_cpu.x + 2u, lay.telemetry_cpu.y + 2u).kind,
                  TopStripHitKind::TelemetryChip);
        EXPECT_EQ(TopStripHitTest(lay, lay.telemetry_wg0.x + 2u, lay.telemetry_wg0.y + 2u).index, 3u);
        EXPECT_EQ(TopStripHitTest(lay, lay.control_center_btn.x + 2u, lay.control_center_btn.y + 2u).kind,
                  TopStripHitKind::ControlCenter);
        EXPECT_EQ(TopStripHitTest(lay, lay.clock_btn.x + 2u, lay.clock_btn.y + 2u).kind, TopStripHitKind::Clock);
        // Point below 26px bar does not hit top strip.
        EXPECT_EQ(TopStripHitTest(lay, 100u, 30u).kind, TopStripHitKind::None);

        // Global menu dropdown layout + hit-test.
        const TopStripDropdownLayout dd = TopStripComputeDropdownLayout(lay, 0u, 4u, fb_w, fb_h);
        EXPECT_EQ(dd.item_count, 4u);
        EXPECT_TRUE(dd.panel.y >= 26u);
        EXPECT_TRUE(dd.panel.x + dd.panel.w <= fb_w);
        const TopStripHitResult ddh =
            TopStripHitTestWithDropdown(lay, true, 0u, 4u, fb_w, fb_h, dd.items[2].x + 4u, dd.items[2].y + 4u);
        EXPECT_EQ(ddh.kind, TopStripHitKind::DropdownItem);
        EXPECT_EQ(ddh.index, 2u);
    }

    EXPECT_STREQ(TopStripGlobalMenuLabel(0u), "File");
    EXPECT_STREQ(TopStripGlobalMenuLabel(1u), "Edit");
    EXPECT_STREQ(TopStripGlobalMenuLabel(2u), "View");
    EXPECT_STREQ(TopStripGlobalMenuLabel(3u), "Window");
    EXPECT_STREQ(TopStripGlobalMenuLabel(4u), "Help");
    EXPECT_STREQ(TopStripAbiBadgeText(kTopStripAbiDuet), "DUET");
    EXPECT_STREQ(TopStripAbiBadgeText(kTopStripAbiPe64), "PE64");
    EXPECT_STREQ(TopStripAbiBadgeText(kTopStripAbiElf), "ELF");

    // Workspace pills hidden when show_workspaces == false; tiling pill still hit-tested.
    const TopStripLayout no_ws = TopStripComputeLayout(1280u, true, false);
    EXPECT_FALSE(no_ws.show_workspaces);
    EXPECT_EQ(no_ws.workspace_pills[0].w, 0u);
    EXPECT_EQ(TopStripHitTest(no_ws, no_ws.workspace_pills[0].x, 10u).kind, TopStripHitKind::None);
    EXPECT_EQ(TopStripHitTest(no_ws, no_ws.tiling_pill.x + 2u, no_ws.tiling_pill.y + 2u).kind,
              TopStripHitKind::TilingToggle);
}

} // namespace

int main()
{
    TestConceptDStartOrbStyleAndLegacyCompat();
    TestGroundedAeroTaskbarLeftAndCentered();
    TestAeroStartMenuStateAndFiltering();
    TestTopStripLayoutAndHitTesting();
    return duetos_host_test::finish_main("taskbar_orb_topstrip_wave17");
}
