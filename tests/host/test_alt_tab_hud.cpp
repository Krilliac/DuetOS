// tests/host/test_alt_tab_hud.cpp
//
// Hosted unit tests for kernel/drivers/video/alt_tab_hud_core.h:
//   - ABI badge classification (Native / Win32 / Linux)
//   - Centered grid layout, paging, hit-testing, and hover change detection
//   - MRU selection rules (active -> previous MRU, minimized head -> 0, Shift+Tab wrap)
//   - Drag-off-maximized jitter threshold + proportional titlebar restore placement
//   - Bounded same-button PS/2 mouse coalescing that stops strictly at button edges

#include "drivers/video/alt_tab_hud_core.h"
#include "host_test_helper.h"

#include <cstring>

using duetos::i32;
using duetos::u32;
using duetos::u8;
using duetos::drivers::video::AltTabAbi;
using duetos::drivers::video::AltTabAbiBadge;
using duetos::drivers::video::AltTabHudCardRect;
using duetos::drivers::video::AltTabHudComputeLayout;
using duetos::drivers::video::AltTabHudCore;
using duetos::drivers::video::AltTabHudHitTestLayout;
using duetos::drivers::video::AltTabHudItem;
using duetos::drivers::video::AltTabHudLayout;
using duetos::drivers::video::AltTabHudPanelContains;
using duetos::drivers::video::ClassifyWindowAbi;
using duetos::drivers::video::CoalesceSameButtonPackets;
using duetos::drivers::video::ComputeDragRestorePlacement;
using duetos::drivers::video::DragExceedsThreshold;
using duetos::drivers::video::DragRestorePlacement;
using duetos::drivers::video::kAltTabInvalidWindow;
using duetos::drivers::video::kAltTabMaxCoalesceDrain;
using duetos::drivers::video::kAltTabMaxEntries;

namespace
{

struct TestMousePacket
{
    i32 dx;
    i32 dy;
    i32 dz;
    u8 buttons;
};

AltTabHudItem MakeItem(u32 win, u32 pub_hwnd, AltTabAbi abi, bool minimized, const char* title)
{
    AltTabHudItem item{};
    item.window = win;
    item.public_hwnd = pub_hwnd;
    item.abi = abi;
    item.minimized = minimized;
    u32 i = 0;
    while (title[i] != '\0' && i + 1u < sizeof(item.title))
    {
        item.title[i] = title[i];
        ++i;
    }
    item.title[i] = '\0';
    return item;
}

} // namespace

int main()
{
    // ----- ABI classification & pill badges -----
    {
        EXPECT_EQ(ClassifyWindowAbi(0, true, true), AltTabAbi::Native);
        EXPECT_EQ(ClassifyWindowAbi(42, true, false), AltTabAbi::Win32);
        EXPECT_EQ(ClassifyWindowAbi(43, false, true), AltTabAbi::Linux);
        EXPECT_EQ(ClassifyWindowAbi(44, false, false), AltTabAbi::Native);

        EXPECT_TRUE(std::strcmp(AltTabAbiBadge(AltTabAbi::Native), "NATIVE") == 0);
        EXPECT_TRUE(std::strcmp(AltTabAbiBadge(AltTabAbi::Win32), "WIN32") == 0);
        EXPECT_TRUE(std::strcmp(AltTabAbiBadge(AltTabAbi::Linux), "LINUX") == 0);
    }

    // ----- Layout geometry & responsive clamping -----
    {
        const AltTabHudLayout empty = AltTabHudComputeLayout(1024, 768, 36, 0, 0);
        EXPECT_EQ(empty.panel_w, 0u);
        EXPECT_EQ(empty.panel_h, 0u);
        EXPECT_FALSE(AltTabHudPanelContains(empty, 10, 10));

        const AltTabHudLayout two = AltTabHudComputeLayout(1024, 768, 36, 2, 0);
        EXPECT_EQ(two.cols, 2u);
        EXPECT_EQ(two.visible_rows, 1u);
        EXPECT_EQ(two.visible_start, 0u);
        EXPECT_EQ(two.visible_count, 2u);
        EXPECT_TRUE(two.panel_x > 0u);
        EXPECT_TRUE(two.panel_y > 0u);
        EXPECT_TRUE(two.panel_y + two.panel_h <= 768u - 36u);

        // Centered 3x3 page for >9 entries on 1024x768.
        const AltTabHudLayout paged = AltTabHudComputeLayout(1024, 768, 36, 14, 4);
        EXPECT_EQ(paged.cols, 3u);
        EXPECT_EQ(paged.visible_rows, 3u);
        EXPECT_EQ(paged.visible_start, 3u); // aligned down to row boundary
        EXPECT_EQ(paged.visible_count, 9u);

        // Narrow display collapses columns cleanly without horizontal overflow.
        const AltTabHudLayout narrow = AltTabHudComputeLayout(320, 240, 36, 5, 0);
        EXPECT_EQ(narrow.cols, 1u);
        EXPECT_TRUE(narrow.panel_w <= 320u);
        EXPECT_TRUE(narrow.panel_y + narrow.panel_h <= 240u - 36u);

        // Degenerate tiny viewport still shrinks card width to fit inside fb_w.
        const AltTabHudLayout tiny = AltTabHudComputeLayout(96, 120, 36, 3, 0);
        EXPECT_EQ(tiny.cols, 1u);
        EXPECT_TRUE(tiny.panel_w <= 96u);
        EXPECT_TRUE(tiny.card_w > 0u);
    }

    // ----- Card rects & hit-testing -----
    {
        const AltTabHudLayout layout = AltTabHudComputeLayout(1024, 768, 36, 5, 0);
        u32 cx = 0;
        u32 cy = 0;
        u32 cw = 0;
        u32 ch = 0;
        EXPECT_TRUE(AltTabHudCardRect(layout, 0, &cx, &cy, &cw, &ch));
        EXPECT_TRUE(AltTabHudPanelContains(layout, cx, cy));
        EXPECT_EQ(AltTabHudHitTestLayout(layout, cx + cw / 2u, cy + ch / 2u), 0);

        EXPECT_TRUE(AltTabHudCardRect(layout, 4, &cx, &cy, &cw, &ch));
        EXPECT_EQ(AltTabHudHitTestLayout(layout, cx + 1u, cy + 1u), 4);

        // Header strip inside panel is NOT a card hit.
        EXPECT_TRUE(AltTabHudPanelContains(layout, layout.panel_x + 4u, layout.panel_y + 4u));
        EXPECT_EQ(AltTabHudHitTestLayout(layout, layout.panel_x + 4u, layout.panel_y + 4u), -1);

        // Out-of-range item returns false cleanly.
        EXPECT_FALSE(AltTabHudCardRect(layout, 5, &cx, &cy, &cw, &ch));
    }

    // ----- Selection transitions, wrapping, paging, and hover gates -----
    {
        AltTabHudItem items[14]{};
        for (u32 i = 0; i < 14; ++i)
        {
            const AltTabAbi abi = (i % 3u == 0u)   ? AltTabAbi::Native
                                  : (i % 3u == 1u) ? AltTabAbi::Win32
                                                   : AltTabAbi::Linux;
            items[i] = MakeItem(10u + i, (1u << 6) | (10u + i + 1u), abi, false, "Win");
        }

        AltTabHudCore hud{};
        EXPECT_FALSE(hud.open);
        EXPECT_EQ(hud.SelectedWindow(), kAltTabInvalidWindow);

        // Null / zero open leaves HUD closed.
        hud.Open(nullptr, 3, 1);
        EXPECT_FALSE(hud.open);
        hud.Open(items, 0, 1);
        EXPECT_FALSE(hud.open);

        // Single-entry HUD targets index 0.
        hud.Open(items, 1, 1);
        EXPECT_TRUE(hud.open);
        EXPECT_EQ(hud.selected, 0u);

        // Minimized top entry also starts at index 0.
        AltTabHudItem min_head[2] = {
            MakeItem(1u, 0x41u, AltTabAbi::Native, true, "Minimized Top"),
            MakeItem(2u, 0x82u, AltTabAbi::Win32, false, "Background"),
        };
        hud.Open(min_head, 2, 1);
        EXPECT_EQ(hud.selected, 0u);

        // Multi-entry forward Tab starts at index 1 (previous MRU); backward Shift+Tab starts at last.
        hud.Open(items, 14, 1);
        EXPECT_TRUE(hud.open);
        EXPECT_EQ(hud.count, 14u);
        EXPECT_EQ(hud.selected, 1u);
        EXPECT_EQ(hud.SelectedWindow(), 11u);
        EXPECT_EQ(hud.SelectedPublicHwnd(), (1u << 6) | 12u);

        hud.Step(-1);
        EXPECT_EQ(hud.selected, 0u);
        hud.Step(-1);
        EXPECT_EQ(hud.selected, 13u);
        EXPECT_TRUE(hud.scroll_first > 0u); // Paged to keep row 4 visible in 3x3 grid.
        EXPECT_EQ(hud.scroll_first % 3u, 0u);

        hud.Step(1);
        EXPECT_EQ(hud.selected, 0u);
        EXPECT_EQ(hud.scroll_first, 0u);

        EXPECT_TRUE(hud.SelectIndex(11));
        EXPECT_EQ(hud.selected, 11u);
        EXPECT_FALSE(hud.SelectIndex(14));

        // Backward initial open starts on last item.
        hud.Open(items, 5, -1);
        EXPECT_EQ(hud.selected, 4u);

        // Hover tracking returns true ONLY when visual hovered card index changes.
        const AltTabHudLayout layout = AltTabHudComputeLayout(1024, 768, 36, hud.count, hud.scroll_first);
        u32 cx = 0;
        u32 cy = 0;
        u32 cw = 0;
        u32 ch = 0;
        EXPECT_TRUE(AltTabHudCardRect(layout, 2, &cx, &cy, &cw, &ch));
        EXPECT_TRUE(hud.TrackHover(layout, cx + 5u, cy + 5u));
        EXPECT_EQ(hud.hovered, 2);
        EXPECT_FALSE(hud.TrackHover(layout, cx + 10u, cy + 10u)); // same card -> no compose needed
        EXPECT_TRUE(hud.TrackHover(layout, 0u, 0u));              // left card -> changed to -1
        EXPECT_EQ(hud.hovered, -1);
        EXPECT_FALSE(hud.TrackHover(layout, 1u, 1u));

        // Clamping beyond kAltTabMaxEntries.
        AltTabHudItem huge[kAltTabMaxEntries + 8u]{};
        for (u32 i = 0; i < kAltTabMaxEntries + 8u; ++i)
        {
            huge[i] = MakeItem(i, i + 100u, AltTabAbi::Native, false, "Cap");
        }
        hud.Open(huge, kAltTabMaxEntries + 8u, 1);
        EXPECT_EQ(hud.count, kAltTabMaxEntries);

        hud.Reset();
        EXPECT_FALSE(hud.open);
        EXPECT_EQ(hud.SelectedWindow(), kAltTabInvalidWindow);
    }

    // ----- Drag-off-maximized threshold + proportional anchor placement -----
    {
        EXPECT_FALSE(DragExceedsThreshold(100, 10, 103, 13, 4));
        EXPECT_TRUE(DragExceedsThreshold(100, 10, 104, 13, 4));
        EXPECT_TRUE(DragExceedsThreshold(100, 10, 96, 10, 4));
        EXPECT_TRUE(DragExceedsThreshold(100, 10, 100, 14, 4));

        // Proportional center drag: cursor at 512 on 1024px maximized bar restoring to 400x300
        // places restored window around x = 512 - 200 = 312.
        const DragRestorePlacement mid = ComputeDragRestorePlacement(512, 12, 0, 0, 1024, 400, 300, 1024, 768, 30);
        EXPECT_EQ(mid.grab_offset_x, 200u);
        EXPECT_EQ(mid.grab_offset_y, 12u);
        EXPECT_EQ(mid.x, 312u);
        EXPECT_EQ(mid.y, 0u);

        // Far-right grab near close button clamps to right edge cleanly.
        const DragRestorePlacement right = ComputeDragRestorePlacement(980, 20, 0, 0, 1024, 400, 300, 1024, 768, 30);
        EXPECT_TRUE(right.x + 400u <= 1024u);
        EXPECT_TRUE(right.grab_offset_x < 400u);
        EXPECT_EQ(right.grab_offset_y, 20u);

        // Excess cursor y clamps grab_offset_y within titlebar height.
        const DragRestorePlacement low_y = ComputeDragRestorePlacement(200, 50, 0, 0, 1024, 400, 300, 1024, 768, 28);
        EXPECT_TRUE(low_y.grab_offset_y < 28u);
        EXPECT_EQ(low_y.y, 50u - low_y.grab_offset_y);
    }

    // ----- Mouse motion coalescing across discrete button edges -----
    {
        TestMousePacket ring[8] = {
            {3, -2, 1, 0x01},  // same left-held motion
            {5, 4, 0, 0x01},   // same left-held motion
            {-2, 1, 2, 0x01},  // same left-held motion
            {1, 0, 0, 0x00},   // BUTTON RELEASE EDGE — must park, NOT fold!
            {10, 10, 0, 0x00}, // follows release edge, stays untouched
        };
        u32 idx = 0;
        const u32 count = 5;
        auto try_read = [&](TestMousePacket* out) -> bool
        {
            if (idx >= count)
            {
                return false;
            }
            *out = ring[idx++];
            return true;
        };

        TestMousePacket acc{2, 1, 0, 0x01};
        bool pending_valid = false;
        TestMousePacket pending_pkt{};
        const u32 merged = CoalesceSameButtonPackets(acc, pending_valid, pending_pkt, try_read);
        EXPECT_EQ(merged, 3u);
        EXPECT_EQ(acc.dx, 8);
        EXPECT_EQ(acc.dy, 4);
        EXPECT_EQ(acc.dz, 3);
        EXPECT_EQ(acc.buttons, static_cast<u8>(0x01));
        EXPECT_TRUE(pending_valid);
        EXPECT_EQ(pending_pkt.buttons, static_cast<u8>(0x00));
        EXPECT_EQ(pending_pkt.dx, 1);
        EXPECT_EQ(idx, 4u);

        // While a parked edge is pending, CoalesceSameButtonPackets must NOT drain behind it.
        TestMousePacket dummy{};
        EXPECT_EQ(CoalesceSameButtonPackets(dummy, pending_valid, pending_pkt, try_read), 0u);
        EXPECT_EQ(idx, 4u);

        // Next iteration replays pending release, then folds trailing unpressed motion.
        TestMousePacket next_acc = pending_pkt;
        pending_valid = false;
        const u32 merged2 = CoalesceSameButtonPackets(next_acc, pending_valid, pending_pkt, try_read);
        EXPECT_EQ(merged2, 1u);
        EXPECT_FALSE(pending_valid);
        EXPECT_EQ(next_acc.dx, 11);
        EXPECT_EQ(next_acc.dy, 10);
        EXPECT_EQ(next_acc.buttons, static_cast<u8>(0x00));

        // Infinite same-button stream is strictly capped by kAltTabMaxCoalesceDrain.
        auto endless = [](TestMousePacket* out) -> bool
        {
            *out = TestMousePacket{1, 0, 0, 0x01};
            return true;
        };
        TestMousePacket flood{0, 0, 0, 0x01};
        bool flood_pending = false;
        TestMousePacket flood_pkt{};
        const u32 capped = CoalesceSameButtonPackets(flood, flood_pending, flood_pkt, endless);
        EXPECT_EQ(capped, kAltTabMaxCoalesceDrain);
        EXPECT_FALSE(flood_pending);
        EXPECT_EQ(flood.dx, static_cast<i32>(kAltTabMaxCoalesceDrain));

        // Signed INT32_MAX / INT32_MIN deltas saturate without UBSan overflow.
        TestMousePacket extreme[4] = {
            {2147483640, -2147483640, 2147483645, 0x01},
            {100, -100, 100, 0x01},
            {5, -5, 5, 0x01},
            {0, 0, 0, 0x00},
        };
        u32 eidx = 0;
        auto try_extreme = [&](TestMousePacket* out) -> bool
        {
            if (eidx >= 4u)
            {
                return false;
            }
            *out = extreme[eidx++];
            return true;
        };
        TestMousePacket sat{2147483600, -2147483600, 0, 0x01};
        bool sat_pending = false;
        TestMousePacket sat_pkt{};
        const u32 smerged = CoalesceSameButtonPackets(sat, sat_pending, sat_pkt, try_extreme);
        EXPECT_EQ(smerged, 3u);
        EXPECT_TRUE(sat_pending);
        EXPECT_EQ(sat.dx, 2147483647);
        EXPECT_EQ(sat.dy, -2147483647 - 1);
        EXPECT_EQ(sat.dz, 2147483647);

        // Positive delta after saturation steps back cleanly without underflow.
        EXPECT_EQ(duetos::drivers::video::SaturatingAddI32(-2147483647 - 1, 5), -2147483643);
    }

    return ::duetos_host_test::finish_main("test_alt_tab_hud");
}
