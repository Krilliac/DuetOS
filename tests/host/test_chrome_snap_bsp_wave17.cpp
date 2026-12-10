// tests/host/test_chrome_snap_bsp_wave17.cpp
//
// Hosted standalone unit tests for Wave 17 Track 2:
//   - Aero Titlebar Controls + 2px ABI Accent Bar + Maximize Hover Hit-Test
//   - Hover Snap 6-Grid Popover Layout, Clamping, Hit-Testing, & Target Rects
//   - ComputeAeroWorkArea (top_strip=26, taskbar=44)
//   - Cross-ABI Titlebar Tab-Stacking (DUET / PE64 / ELF), Strip Layout & Hit-Test
//   - Dynamic BSP Auto-Tiling (1..8 & 16 windows) + 4 Virtual Workspaces (Win+1..4)
//   - Alt+Tab Aero Dark / Light Palette & 2px ABI Stripe Tokens

#include "drivers/video/alt_tab_hud_core.h"
#include "drivers/video/bsp_tiling.h"
#include "drivers/video/snap_zone_core.h"
#include "drivers/video/titlebar_buttons.h"
#include "drivers/video/window_tabs.h"
#include "host_test_helper.h"

#include <cstring>

using duetos::u32;
using duetos::u8;
using namespace duetos::drivers::video;

namespace
{

bool RectsOverlap(u32 ax, u32 ay, u32 aw, u32 ah, u32 bx, u32 by, u32 bw, u32 bh)
{
    if (aw == 0u || ah == 0u || bw == 0u || bh == 0u)
    {
        return false;
    }
    return ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah;
}

void TestAeroTitlebarChrome()
{
    // Standard 30px Aero titlebar: 34x26 tab_add/min/max + 40x26 close.
    const AeroTitlebarButtonRects btns = ComputeAeroTitlebarButtons(100u, 50u, 500u, 30u, false);
    EXPECT_TRUE(btns.present);
    EXPECT_TRUE(btns.tab_add_present);
    EXPECT_EQ(btns.tab_add.w, 34u);
    EXPECT_EQ(btns.tab_add.h, 26u);
    EXPECT_EQ(btns.min.w, 34u);
    EXPECT_EQ(btns.min.h, 26u);
    EXPECT_EQ(btns.max.w, 34u);
    EXPECT_EQ(btns.max.h, 26u);
    EXPECT_EQ(btns.close.w, 40u);
    EXPECT_EQ(btns.close.h, 26u);

    // Vertically centred below 2px ABI accent bar: y = 50 + (30 - 26)/2 = 52.
    EXPECT_EQ(btns.abi_accent_bar.x, 100u);
    EXPECT_EQ(btns.abi_accent_bar.y, 50u);
    EXPECT_EQ(btns.abi_accent_bar.w, 500u);
    EXPECT_EQ(btns.abi_accent_bar.h, 2u);
    EXPECT_EQ(btns.close.y, 52u);
    EXPECT_EQ(btns.max.y, 52u);
    EXPECT_EQ(btns.min.y, 52u);
    EXPECT_EQ(btns.tab_add.y, 52u);

    // Right alignment & 2px gaps: tab_add < min < max < close.
    EXPECT_EQ(btns.close.x + btns.close.w + kAeroTitlebarPad, 600u);
    EXPECT_EQ(btns.max.x + btns.max.w + kAeroTitlebarGap, btns.close.x);
    EXPECT_EQ(btns.min.x + btns.min.w + kAeroTitlebarGap, btns.max.x);
    EXPECT_EQ(btns.tab_add.x + btns.tab_add.w + kAeroTitlebarGap, btns.min.x);
    EXPECT_EQ(btns.controls_left_x, btns.tab_add.x);

    // Hit-testing and Maximize hover check.
    EXPECT_EQ(HitTestAeroTitlebarButtons(btns.close.x + 5u, btns.close.y + 5u, btns), AeroTitlebarHit::Close);
    EXPECT_EQ(HitTestAeroTitlebarButtons(btns.max.x + 5u, btns.max.y + 5u, btns), AeroTitlebarHit::Maximize);
    EXPECT_EQ(HitTestAeroTitlebarButtons(btns.min.x + 5u, btns.min.y + 5u, btns), AeroTitlebarHit::Minimize);
    EXPECT_EQ(HitTestAeroTitlebarButtons(btns.tab_add.x + 5u, btns.tab_add.y + 5u, btns), AeroTitlebarHit::TabAdd);
    EXPECT_EQ(HitTestAeroTitlebarButtons(110u, 60u, btns), AeroTitlebarHit::None);

    EXPECT_TRUE(IsPointInMaximizeButton(btns.max.x + 17u, btns.max.y + 13u, btns));
    EXPECT_TRUE(IsPointInMaximizeButton(btns.max.x + 17u, btns.max.y + 13u, 100u, 50u, 500u, 30u, false));
    EXPECT_FALSE(IsPointInMaximizeButton(btns.close.x + 5u, btns.close.y + 5u, btns));
    EXPECT_FALSE(IsPointInMaximizeButton(btns.min.x + 5u, btns.min.y + 5u, btns));

    // Compact mode: 28x22 + 34x22 close.
    const AeroTitlebarButtonRects compact = ComputeAeroTitlebarButtons(20u, 30u, 300u, 26u, true);
    EXPECT_TRUE(compact.present);
    EXPECT_TRUE(compact.tab_add_present);
    EXPECT_EQ(compact.min.w, 28u);
    EXPECT_EQ(compact.close.w, 34u);
    EXPECT_EQ(compact.close.h, 22u);

    // Narrow window keeps min/max/close (116px) and cleanly hides tab_add (needs 152px).
    const AeroTitlebarButtonRects narrow = ComputeAeroTitlebarButtons(10u, 10u, 130u, 30u, false);
    EXPECT_TRUE(narrow.present);
    EXPECT_FALSE(narrow.tab_add_present);
    EXPECT_EQ(narrow.controls_left_x, narrow.min.x);

    // Too narrow or overflow rejects cleanly.
    const AeroTitlebarButtonRects too_narrow = ComputeAeroTitlebarButtons(10u, 10u, 100u, 30u, false);
    EXPECT_FALSE(too_narrow.present);
    const AeroTitlebarButtonRects overflow = ComputeAeroTitlebarButtons(0xFFFFFF00u, 10u, 400u, 30u, false);
    EXPECT_FALSE(overflow.present);
}

void TestAeroWorkAreaAndSnap6Grid()
{
    // Aero Work Area: top_strip=26, taskbar=44.
    const SnapRect wa_1024 = ComputeAeroWorkArea(1024u, 768u, 26u, 44u);
    EXPECT_EQ(wa_1024.x, 0u);
    EXPECT_EQ(wa_1024.y, 26u);
    EXPECT_EQ(wa_1024.w, 1024u);
    EXPECT_EQ(wa_1024.h, 698u);

    const SnapRect wa_1080 = ComputeAeroWorkArea(1920u, 1080u, 26u, 44u);
    EXPECT_EQ(wa_1080.y, 26u);
    EXPECT_EQ(wa_1080.w, 1920u);
    EXPECT_EQ(wa_1080.h, 1010u);

    const SnapRect wa_no_top = ComputeAeroWorkArea(1024u, 768u, 0u, 44u);
    EXPECT_EQ(wa_no_top.y, 0u);
    EXPECT_EQ(wa_no_top.h, 724u);

    const SnapRect wa_tiny = ComputeAeroWorkArea(320u, 50u, 26u, 44u);
    EXPECT_EQ(wa_tiny.y, 0u);
    EXPECT_EQ(wa_tiny.h, 50u);

    // Snap 6-Grid Popover positioning & screen clamping.
    {
        const SnapRect pop = ComputeSnapGridPopoverRect(520u, 52u, 34u, 26u, 1024u, 768u);
        EXPECT_EQ(pop.w, kSnapGridPopoverW);
        EXPECT_EQ(pop.h, kSnapGridPopoverH);
        EXPECT_EQ(pop.y, 52u + 26u + kSnapGridAnchorGap);
        EXPECT_TRUE(pop.x + pop.w <= 1024u);
        EXPECT_TRUE(pop.y + pop.h <= 768u);

        // Near left edge: clamps to screen margin instead of underflowing.
        const SnapRect pop_left = ComputeSnapGridPopoverRect(20u, 40u, 34u, 26u, 1024u, 768u);
        EXPECT_EQ(pop_left.x, kSnapGridScreenMargin);
        EXPECT_TRUE(pop_left.x + pop_left.w <= 1024u);

        // Near right edge: clamps cleanly inside right margin.
        const SnapRect pop_right = ComputeSnapGridPopoverRect(990u, 40u, 34u, 26u, 1024u, 768u);
        EXPECT_TRUE(pop_right.x + pop_right.w <= 1024u - kSnapGridScreenMargin);

        // Near bottom edge: flips ABOVE Maximize button without clipping off bottom.
        const SnapRect pop_bot = ComputeSnapGridPopoverRect(600u, 700u, 34u, 26u, 1024u, 768u);
        EXPECT_TRUE(pop_bot.y + pop_bot.h <= 700u);
        EXPECT_TRUE(pop_bot.y >= kSnapGridScreenMargin);

        // Bridge across the 4-px anchor gap keeps hover alive between Maximize and Popover.
        const SnapRect max_btn{600u, 52u, 34u, 26u};
        const SnapRect pop_top = ComputeSnapGridPopoverRect(max_btn.x, max_btn.y, max_btn.w, max_btn.h, 1024u, 768u);
        EXPECT_TRUE(SnapGridKeepOpenForPointer(max_btn, pop_top, 610u, max_btn.y + max_btn.h + 2u));
        EXPECT_TRUE(SnapGridKeepOpenForPointer(max_btn, pop_bot, 610u, max_btn.y - 2u) ||
                    SnapGridKeepOpenForPointer(SnapRect{600u, 700u, 34u, 26u}, pop_bot, 610u, 698u));
        EXPECT_FALSE(SnapGridKeepOpenForPointer(max_btn, pop_top, 10u, 10u));

        // Top-docked work area shifts top down by top_strip_h + taskbar_h cleanly.
        const SnapRect wa_top_dock = ComputeAeroWorkArea(1024u, 768u, 26u, 44u, true);
        EXPECT_EQ(wa_top_dock.y, 70u);
        EXPECT_EQ(wa_top_dock.h, 698u);
    }

    // All 6 templates and 14 mini-cells non-overlapping & accurately hit-tested.
    {
        const SnapRect pop = ComputeSnapGridPopoverRect(600u, 52u, 34u, 26u, 1024u, 768u);
        const SnapGridPopoverLayout layout = ComputeSnapGridCellRects(pop);
        EXPECT_EQ(layout.cell_count, kSnapGridCellCount);

        for (u32 i = 0u; i < layout.cell_count; ++i)
        {
            const SnapRect& r = layout.cells[i].rect;
            EXPECT_TRUE(r.w > 0u);
            EXPECT_TRUE(r.h > 0u);
            EXPECT_TRUE(r.x >= pop.x && r.x + r.w <= pop.x + pop.w);
            EXPECT_TRUE(r.y >= pop.y && r.y + r.h <= pop.y + pop.h);

            // Center pixel must hit this exact cell.
            const SnapGridCell hit = HitTestSnapGridPopover(layout, r.x + r.w / 2u, r.y + r.h / 2u);
            EXPECT_EQ(hit, layout.cells[i].cell);

            // Pairwise zero overlap across all 14 cells.
            for (u32 j = i + 1u; j < layout.cell_count; ++j)
            {
                const SnapRect& o = layout.cells[j].rect;
                EXPECT_FALSE(RectsOverlap(r.x, r.y, r.w, r.h, o.x, o.y, o.w, o.h));
            }
        }

        // Header strip & outside popover return SnapGridCell::None.
        EXPECT_EQ(HitTestSnapGridPopover(layout, pop.x + 8u, pop.y + 8u), SnapGridCell::None);
        EXPECT_EQ(HitTestSnapGridPopover(layout, 0u, 0u), SnapGridCell::None);
    }

    // Exact target tiling on both even (1024x698) and odd (1025x699) work areas.
    const SnapRect areas[2] = {wa_1024, SnapRect{0u, 26u, 1025u, 699u}};
    for (const SnapRect& wa : areas)
    {
        // 50 / 50
        const SnapRect hl = ComputeSnapGridTargetRect(SnapGridCell::HalfLeft, wa);
        const SnapRect hr = ComputeSnapGridTargetRect(SnapGridCell::HalfRight, wa);
        EXPECT_EQ(hl.x, wa.x);
        EXPECT_EQ(hl.y, wa.y);
        EXPECT_EQ(hl.x + hl.w, hr.x);
        EXPECT_EQ(hl.w + hr.w, wa.w);
        EXPECT_EQ(hl.h, wa.h);
        EXPECT_EQ(hr.h, wa.h);

        // 66 / 33
        const SnapRect s66 = ComputeSnapGridTargetRect(SnapGridCell::Split66Left, wa);
        const SnapRect s33 = ComputeSnapGridTargetRect(SnapGridCell::Split33Right, wa);
        EXPECT_EQ(s66.x, wa.x);
        EXPECT_EQ(s66.x + s66.w, s33.x);
        EXPECT_EQ(s66.w + s33.w, wa.w);
        EXPECT_TRUE(s66.w > s33.w);
        EXPECT_EQ(s66.h, wa.h);
        EXPECT_EQ(s33.h, wa.h);

        // 33 / 33 / 33
        const SnapRect t1 = ComputeSnapGridTargetRect(SnapGridCell::ThirdLeft, wa);
        const SnapRect t2 = ComputeSnapGridTargetRect(SnapGridCell::ThirdCenter, wa);
        const SnapRect t3 = ComputeSnapGridTargetRect(SnapGridCell::ThirdRight, wa);
        EXPECT_EQ(t1.x + t1.w, t2.x);
        EXPECT_EQ(t2.x + t2.w, t3.x);
        EXPECT_EQ(t1.w + t2.w + t3.w, wa.w);

        // 4 quadrants
        const SnapRect tl = ComputeSnapGridTargetRect(SnapGridCell::QuarterTopLeft, wa);
        const SnapRect tr = ComputeSnapGridTargetRect(SnapGridCell::QuarterTopRight, wa);
        const SnapRect bl = ComputeSnapGridTargetRect(SnapGridCell::QuarterBottomLeft, wa);
        const SnapRect br = ComputeSnapGridTargetRect(SnapGridCell::QuarterBottomRight, wa);
        EXPECT_EQ(tl.w + tr.w, wa.w);
        EXPECT_EQ(bl.w + br.w, wa.w);
        EXPECT_EQ(tl.h + bl.h, wa.h);
        EXPECT_EQ(tr.h + br.h, wa.h);
        EXPECT_EQ(bl.y, tl.y + tl.h);
        EXPECT_EQ(br.x, bl.x + bl.w);

        // Top / Bottom 50/50
        const SnapRect ht = ComputeSnapGridTargetRect(SnapGridCell::HalfTop, wa);
        const SnapRect hb = ComputeSnapGridTargetRect(SnapGridCell::HalfBottom, wa);
        EXPECT_EQ(ht.h + hb.h, wa.h);
        EXPECT_EQ(hb.y, ht.y + ht.h);

        // Full & None
        EXPECT_TRUE(SnapRectEquals(ComputeSnapGridTargetRect(SnapGridCell::MaximizeFull, wa), wa));
        EXPECT_TRUE(SnapRectEquals(ComputeSnapGridTargetRect(SnapGridCell::None, wa), SnapRect{0u, 0u, 0u, 0u}));
    }
}

void TestCrossAbiWindowTabs()
{
    WindowTabsCore tabs{};
    tabs.Reset();

    // Ungrouped window is active by default and its own leader.
    EXPECT_FALSE(tabs.IsGrouped(10u));
    EXPECT_TRUE(tabs.IsActiveTab(10u));
    EXPECT_EQ(tabs.GroupLeader(10u), 10u);

    // Self-attach and invalid handle are rejected.
    EXPECT_FALSE(tabs.Attach(10u, 10u, "Self", 0u));
    EXPECT_FALSE(tabs.Attach(kWindowTabInvalidHandle, 11u, "Bad", 0u));

    // Stack DUET (10) + PE64 (20) + ELF (30) into one Cross-ABI frame.
    EXPECT_TRUE(tabs.Attach(10u, 20u, "Studio3D.exe", static_cast<u8>(WindowAbiKind::Pe64), "Files",
                            static_cast<u8>(WindowAbiKind::Duet)));
    EXPECT_TRUE(tabs.Attach(10u, 30u, "build-shell", static_cast<u8>(WindowAbiKind::Elf)));

    EXPECT_EQ(tabs.GroupCount(), 1u);
    EXPECT_TRUE(tabs.IsGrouped(10u));
    EXPECT_TRUE(tabs.IsGrouped(20u));
    EXPECT_TRUE(tabs.IsGrouped(30u));
    EXPECT_EQ(tabs.GroupLeader(10u), 10u);
    EXPECT_EQ(tabs.GroupLeader(20u), 10u);
    EXPECT_EQ(tabs.GroupLeader(30u), 10u);

    // Most recently attached tab (30, ELF) is active.
    EXPECT_TRUE(tabs.IsActiveTab(30u));
    EXPECT_FALSE(tabs.IsActiveTab(10u));
    EXPECT_FALSE(tabs.IsActiveTab(20u));
    EXPECT_EQ(tabs.ActiveHandle(10u), 30u);

    // Switch active tab to PE64 (20) and rename it.
    EXPECT_TRUE(tabs.ActivateTab(20u));
    EXPECT_TRUE(tabs.IsActiveTab(20u));
    EXPECT_FALSE(tabs.IsActiveTab(30u));
    EXPECT_TRUE(tabs.UpdateTitle(20u, "Studio3D — Viewport"));

    WindowTabItem strip[kMaxTabsPerGroup]{};
    u32 count = 0u;
    EXPECT_TRUE(tabs.GetTabStrip(20u, strip, kMaxTabsPerGroup, count));
    EXPECT_EQ(count, 3u);
    EXPECT_EQ(strip[0].handle, 10u);
    EXPECT_EQ(strip[0].abi_kind, static_cast<u8>(WindowAbiKind::Duet));
    EXPECT_STREQ(strip[0].title, "Files");
    EXPECT_EQ(strip[1].handle, 20u);
    EXPECT_EQ(strip[1].abi_kind, static_cast<u8>(WindowAbiKind::Pe64));
    EXPECT_TRUE(strip[1].active);
    EXPECT_STREQ(strip[1].title, "Studio3D — Viewport");
    EXPECT_EQ(strip[2].handle, 30u);
    EXPECT_EQ(strip[2].abi_kind, static_cast<u8>(WindowAbiKind::Elf));

    // Titlebar tab strip layout & hit-testing (pill click vs close/detach `x`).
    const AeroTitlebarButtonRects btns = ComputeAeroTitlebarButtons(100u, 40u, 600u, 30u, false);
    const TitlebarTabStripLayout layout =
        ComputeTitlebarTabStripLayout(100u, 40u, 600u, 30u, btns.controls_left_x, strip, count);
    EXPECT_EQ(layout.visible_count, 3u);
    for (u32 i = 0u; i < layout.visible_count; ++i)
    {
        const TitlebarTabPillRect& p = layout.pills[i];
        EXPECT_TRUE(p.pill.x >= layout.strip_bounds.x);
        EXPECT_TRUE(p.pill.x + p.pill.w <= layout.strip_bounds.x + layout.strip_bounds.w);
        EXPECT_TRUE(p.has_close_btn);

        // Left side of pill selects the tab.
        const TitlebarTabHit sel_hit = HitTestTitlebarTabStrip(layout, p.pill.x + 8u, p.pill.y + p.pill.h / 2u);
        EXPECT_EQ(sel_hit.kind, TitlebarTabHitKind::SelectTab);
        EXPECT_EQ(sel_hit.handle, strip[i].handle);
        EXPECT_EQ(sel_hit.tab_index, i);

        // Close box on right side detaches the tab.
        const TitlebarTabHit det_hit =
            HitTestTitlebarTabStrip(layout, p.close_btn.x + p.close_btn.w / 2u, p.close_btn.y + p.close_btn.h / 2u);
        EXPECT_EQ(det_hit.kind, TitlebarTabHitKind::DetachTab);
        EXPECT_EQ(det_hit.handle, strip[i].handle);

        for (u32 j = i + 1u; j < layout.visible_count; ++j)
        {
            const TitlebarRect& o = layout.pills[j].pill;
            EXPECT_FALSE(RectsOverlap(p.pill.x, p.pill.y, p.pill.w, p.pill.h, o.x, o.y, o.w, o.h));
        }
    }

    // Drag-merge proximity detector: titlebar body merges, control buttons do not.
    EXPECT_TRUE(ShouldMergeDraggedTitlebars(120u, 45u, 400u, 100u, 40u, 600u, 30u, 220u, 52u));
    EXPECT_FALSE(ShouldMergeDraggedTitlebars(120u, 45u, 400u, 100u, 40u, 600u, 30u, btns.close.x + 5u, 52u));
    EXPECT_FALSE(ShouldMergeDraggedTitlebars(120u, 45u, 400u, 100u, 40u, 600u, 30u, 220u, 100u));

    // Detaching leader (10) promotes next tab (20) to leader cleanly.
    EXPECT_TRUE(tabs.Detach(10u));
    EXPECT_FALSE(tabs.IsGrouped(10u));
    EXPECT_TRUE(tabs.IsGrouped(20u));
    EXPECT_TRUE(tabs.IsGrouped(30u));
    EXPECT_EQ(tabs.GroupLeader(20u), 20u);
    EXPECT_EQ(tabs.GroupLeader(30u), 20u);

    // Closing one of the last two tabs dissolves the group safely.
    tabs.RemoveWindow(30u);
    EXPECT_EQ(tabs.GroupCount(), 0u);
    EXPECT_FALSE(tabs.IsGrouped(20u));
    EXPECT_TRUE(tabs.IsActiveTab(20u));
    // Removing an already-ungrouped window is a safe no-op.
    tabs.RemoveWindow(999u);

    // Capacity cap (kMaxTabsPerGroup = 8).
    for (u32 h = 101u; h < 100u + kMaxTabsPerGroup; ++h)
    {
        EXPECT_TRUE(tabs.Attach(100u, h, "Tab", 0u));
    }
    EXPECT_FALSE(tabs.Attach(100u, 200u, "Overflow", 0u));
}

void TestBspTilingAndVirtualWorkspaces()
{
    const BspWorkArea wa{0u, 26u, 1024u, 698u};
    constexpr u32 kGap = kBspDefaultGapPx; // 6px

    // Verify BSP layouts for n = 1..8 and n = 16:
    //   - exact count
    //   - every rect positive & inside work area
    //   - pairwise zero overlap
    const u32 test_counts[] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 16u};
    for (u32 n : test_counts)
    {
        u32 handles[kBspMaxTiledWindows]{};
        for (u32 i = 0u; i < n; ++i)
        {
            handles[i] = 100u + i;
        }
        BspSlotOut slots[kBspMaxTiledWindows]{};
        const u32 written = ComputeBspLayout(wa, handles, n, kGap, slots, kBspMaxTiledWindows);
        EXPECT_EQ(written, n);

        for (u32 i = 0u; i < written; ++i)
        {
            EXPECT_EQ(slots[i].handle, handles[i]);
            const BspRect& r = slots[i].rect;
            EXPECT_TRUE(r.w > 0u);
            EXPECT_TRUE(r.h > 0u);
            EXPECT_TRUE(r.x >= wa.x);
            EXPECT_TRUE(r.y >= wa.y);
            EXPECT_TRUE(r.x + r.w <= wa.x + wa.w);
            EXPECT_TRUE(r.y + r.h <= wa.y + wa.h);

            for (u32 j = i + 1u; j < written; ++j)
            {
                const BspRect& o = slots[j].rect;
                EXPECT_FALSE(RectsOverlap(r.x, r.y, r.w, r.h, o.x, o.y, o.w, o.h));
            }
        }

        // Exact pixel conservation checks for key cardinalities.
        if (n == 1u)
        {
            EXPECT_EQ(slots[0].rect.x, wa.x);
            EXPECT_EQ(slots[0].rect.y, wa.y);
            EXPECT_EQ(slots[0].rect.w, wa.w);
            EXPECT_EQ(slots[0].rect.h, wa.h);
        }
        else if (n == 2u)
        {
            EXPECT_EQ(slots[0].rect.w + kGap + slots[1].rect.w, wa.w);
            EXPECT_EQ(slots[0].rect.x + slots[0].rect.w + kGap, slots[1].rect.x);
            EXPECT_EQ(slots[0].rect.h, wa.h);
            EXPECT_EQ(slots[1].rect.h, wa.h);
        }
        else if (n == 3u)
        {
            // Left master + right column split horizontally.
            EXPECT_EQ(slots[0].rect.w + kGap + slots[1].rect.w, wa.w);
            EXPECT_EQ(slots[1].rect.w, slots[2].rect.w);
            EXPECT_EQ(slots[1].rect.h + kGap + slots[2].rect.h, wa.h);
            EXPECT_EQ(slots[1].rect.y + slots[1].rect.h + kGap, slots[2].rect.y);
        }
        else if (n == 4u)
        {
            // 2x2 grid covering entire work area minus 6px inner gaps.
            EXPECT_EQ(slots[0].rect.w + kGap + slots[2].rect.w, wa.w);
            EXPECT_EQ(slots[0].rect.h + kGap + slots[1].rect.h, wa.h);
            EXPECT_EQ(slots[2].rect.h + kGap + slots[3].rect.h, wa.h);
        }
    }

    // Virtual Workspaces 1..4 (0..3) & Win+T Auto-BSP toggle + ratio/swap/focus.
    BspWorkspaceManager mgr{};
    mgr.Reset();
    EXPECT_EQ(mgr.ActiveWorkspace(), 0u);
    EXPECT_FALSE(mgr.IsAutoBspEnabled());

    // Win+T toggle on workspace 0 does not alter workspace 1.
    EXPECT_TRUE(mgr.ToggleAutoBsp());
    EXPECT_TRUE(mgr.IsAutoBspEnabled(0u));
    EXPECT_FALSE(mgr.IsAutoBspEnabled(1u));

    // Assign windows across workspaces 0..3 plus one pinned window.
    EXPECT_TRUE(mgr.SetWindowWorkspace(10u, 0u));
    EXPECT_TRUE(mgr.SetWindowWorkspace(11u, 0u));
    EXPECT_TRUE(mgr.SetWindowWorkspace(20u, 1u));
    EXPECT_TRUE(mgr.SetWindowWorkspace(30u, 2u));
    EXPECT_TRUE(mgr.SetWindowWorkspace(40u, 3u));
    EXPECT_TRUE(mgr.SetWindowPinned(50u, true));
    EXPECT_FALSE(mgr.SetWindowWorkspace(60u, 4u)); // invalid workspace index

    EXPECT_EQ(mgr.GetWindowWorkspace(20u), 1u);
    EXPECT_EQ(mgr.GetWindowWorkspace(999u), 0u); // untracked defaults to ws 0

    // Workspace 0 sees 10, 11, pinned 50, and untracked 999.
    EXPECT_TRUE(mgr.IsWindowVisibleOnActiveWorkspace(10u));
    EXPECT_TRUE(mgr.IsWindowVisibleOnActiveWorkspace(11u));
    EXPECT_FALSE(mgr.IsWindowVisibleOnActiveWorkspace(20u));
    EXPECT_TRUE(mgr.IsWindowVisibleOnActiveWorkspace(50u));
    EXPECT_TRUE(mgr.IsWindowVisibleOnActiveWorkspace(999u));
    EXPECT_TRUE(mgr.IsWindowVisibleOnActiveWorkspace(20u, true)); // caller-pinned override

    // Focus cycle & swap on Workspace 0.
    EXPECT_EQ(mgr.NextFocusHandle(10u, 1), 11u);
    EXPECT_EQ(mgr.NextFocusHandle(50u, 1), 10u);
    EXPECT_EQ(mgr.NextFocusHandle(10u, -1), 50u);
    EXPECT_TRUE(mgr.SwapWindows(10u, 11u));
    EXPECT_EQ(mgr.NextFocusHandle(11u, 1), 10u);

    // Master split ratio adjustment & clamping.
    EXPECT_EQ(mgr.AdjustRatio(120), 620u);
    EXPECT_EQ(mgr.AdjustRatio(500), kBspMaxSplitPermille);
    EXPECT_EQ(mgr.AdjustRatio(-900), kBspMinSplitPermille);
    EXPECT_EQ(mgr.AdjustRatio(250), 500u);

    // Managed layout on Workspace 0 yields 3 slots (11, 10, 50 after swap).
    BspSlotOut ws0_slots[8]{};
    const u32 ws0_n = mgr.ComputeActiveManagedLayout(wa, ws0_slots, 8u);
    EXPECT_EQ(ws0_n, 3u);
    EXPECT_EQ(ws0_slots[0].handle, 11u);
    EXPECT_EQ(ws0_slots[1].handle, 10u);
    EXPECT_EQ(ws0_slots[2].handle, 50u);

    // Switch through Workspaces 1, 2, 3 (Win+2..4) and reject invalid 4.
    EXPECT_TRUE(mgr.SwitchWorkspace(1u));
    EXPECT_EQ(mgr.ActiveWorkspace(), 1u);
    EXPECT_TRUE(mgr.IsWindowVisibleOnActiveWorkspace(20u));
    EXPECT_FALSE(mgr.IsWindowVisibleOnActiveWorkspace(10u));
    EXPECT_TRUE(mgr.IsWindowVisibleOnActiveWorkspace(50u));   // pinned stays visible
    EXPECT_FALSE(mgr.IsWindowVisibleOnActiveWorkspace(999u)); // untracked stays on ws 0

    EXPECT_TRUE(mgr.SwitchWorkspace(3u));
    EXPECT_TRUE(mgr.IsWindowVisibleOnActiveWorkspace(40u));
    EXPECT_FALSE(mgr.SwitchWorkspace(4u));
    EXPECT_EQ(mgr.ActiveWorkspace(), 3u);

    // Removing a window cleans up cleanly; capacity covers >= 40 windows (kBspMaxWindows = 64).
    static_assert(kBspMaxWindows >= 64u);
    EXPECT_TRUE(mgr.RemoveWindow(40u));
    EXPECT_FALSE(mgr.RemoveWindow(40u));
}

void TestAltTabAeroTokens()
{
    const AltTabAeroPalette dark = ResolveAltTabAeroPalette(false);
    const AltTabAeroPalette light = ResolveAltTabAeroPalette(true);
    EXPECT_EQ(dark.abi_stripe_height, 2u);
    EXPECT_EQ(light.abi_stripe_height, 2u);
    EXPECT_NE(dark.panel_bg, light.panel_bg);
    EXPECT_NE(dark.card_fill_selected, dark.card_fill);
    EXPECT_NE(light.card_fill_selected, light.card_fill);

    // Triple-ABI colors match duetos_aero_studio_spec.md §2.
    EXPECT_EQ(AltTabAeroAbiAccentRgb(AltTabAbi::Native, false), 0x002DD4BFu);
    EXPECT_EQ(AltTabAeroAbiAccentRgb(AltTabAbi::Win32, false), 0x00F59E0Bu);
    EXPECT_EQ(AltTabAeroAbiAccentRgb(AltTabAbi::Linux, false), 0x00A78BFAu);
    EXPECT_EQ(AltTabAeroAbiAccentRgb(AltTabAbi::Native, true), 0x000D9488u);
    EXPECT_EQ(AltTabAeroAbiAccentRgb(AltTabAbi::Win32, true), 0x00D97706u);
    EXPECT_EQ(AltTabAeroAbiAccentRgb(AltTabAbi::Linux, true), 0x007C3AEDu);
}

} // namespace

int main()
{
    TestAeroTitlebarChrome();
    TestAeroWorkAreaAndSnap6Grid();
    TestCrossAbiWindowTabs();
    TestBspTilingAndVirtualWorkspaces();
    TestAltTabAeroTokens();

    return duetos_host_test::finish_main("chrome_snap_bsp_wave17");
}
