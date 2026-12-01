// tests/host/test_snap_zone_geometry.cpp
//
// Hosted ASan+UBSan unit tests for kernel/drivers/video/snap_zone_core.h and
// drag-off half-snapped proportional restore (kernel/drivers/video/alt_tab_hud_core.h):
//   - Work-area calculation and fallback taskbar reserve
//   - Edge/corner drag-snap hit-testing (left x <= 12, right x >= fb_w - 13, top y <= 10)
//   - Odd-dimension half/quarter tiling without gaps or overlaps
//   - Inset frosted-glass preview geometry bounds
//   - Proportional drag-off restore from left/right/corner snapped bounds
//   - Work-area centered window placement (`Ctrl+Alt+C`)

#include "drivers/video/alt_tab_hud_core.h"
#include "drivers/video/snap_zone_core.h"
#include "host_test_helper.h"

using duetos::u32;
using duetos::drivers::video::ComputeCenteredWindowRect;
using duetos::drivers::video::ComputeDragRestorePlacement;
using duetos::drivers::video::ComputeSnapBottomHalfRect;
using duetos::drivers::video::ComputeSnapPreviewVisualRect;
using duetos::drivers::video::ComputeSnapTopHalfRect;
using duetos::drivers::video::ComputeSnapWorkArea;
using duetos::drivers::video::ComputeSnapZoneRect;
using duetos::drivers::video::DragExceedsThreshold;
using duetos::drivers::video::DragRestorePlacement;
using duetos::drivers::video::HitTestSnapZone;
using duetos::drivers::video::kSnapPreviewInsetPx;
using duetos::drivers::video::SnapRect;
using duetos::drivers::video::SnapRectEquals;
using duetos::drivers::video::SnapTargetZone;

int main()
{
    // ----- Work-area geometry & fallback reserve -----
    {
        const SnapRect aurora_wa = ComputeSnapWorkArea(1024u, 768u, 68u);
        EXPECT_EQ(aurora_wa.x, 0u);
        EXPECT_EQ(aurora_wa.y, 0u);
        EXPECT_EQ(aurora_wa.w, 1024u);
        EXPECT_EQ(aurora_wa.h, 700u);

        const SnapRect fallback_wa = ComputeSnapWorkArea(1024u, 768u, 0u);
        EXPECT_EQ(fallback_wa.h, 740u); // 768 - 28 fallback

        const SnapRect tiny_wa = ComputeSnapWorkArea(320u, 20u, 40u);
        EXPECT_EQ(tiny_wa.h, 20u); // no unsigned underflow when fb_h <= reserve
    }

    // ----- Tight edge & corner hit-testing (x <= 12, x >= fb_w - 13, y <= 10) -----
    {
        const SnapRect wa{0u, 0u, 1024u, 700u};

        // Left edge [0..12] outside top/bottom corner bands.
        EXPECT_EQ(HitTestSnapZone(0u, 350u, wa), SnapTargetZone::Left);
        EXPECT_EQ(HitTestSnapZone(12u, 350u, wa), SnapTargetZone::Left);
        EXPECT_EQ(HitTestSnapZone(13u, 350u, wa), SnapTargetZone::None);

        // Right edge [1011..1023] = [fb_w - 13 .. fb_w - 1].
        EXPECT_EQ(HitTestSnapZone(1010u, 350u, wa), SnapTargetZone::None);
        EXPECT_EQ(HitTestSnapZone(1011u, 350u, wa), SnapTargetZone::Right);
        EXPECT_EQ(HitTestSnapZone(1023u, 350u, wa), SnapTargetZone::Right);

        // Top edge [0..10]; normal titlebar grabs at y=11..30 must NOT arm Maximize.
        EXPECT_EQ(HitTestSnapZone(512u, 0u, wa), SnapTargetZone::Maximize);
        EXPECT_EQ(HitTestSnapZone(512u, 10u, wa), SnapTargetZone::Maximize);
        EXPECT_EQ(HitTestSnapZone(512u, 11u, wa), SnapTargetZone::None);
        EXPECT_EQ(HitTestSnapZone(512u, 22u, wa), SnapTargetZone::None);

        // Bare bottom edge belongs to taskbar drag-snap -> None.
        EXPECT_EQ(HitTestSnapZone(512u, 699u, wa), SnapTargetZone::None);
        EXPECT_EQ(HitTestSnapZone(512u, 690u, wa), SnapTargetZone::None);

        // Corners take precedence cleanly over bare edges.
        EXPECT_EQ(HitTestSnapZone(0u, 0u, wa), SnapTargetZone::TopLeft);
        EXPECT_EQ(HitTestSnapZone(12u, 10u, wa), SnapTargetZone::TopLeft);
        EXPECT_EQ(HitTestSnapZone(1011u, 10u, wa), SnapTargetZone::TopRight);
        EXPECT_EQ(HitTestSnapZone(1023u, 0u, wa), SnapTargetZone::TopRight);
        EXPECT_EQ(HitTestSnapZone(12u, 699u, wa), SnapTargetZone::BottomLeft);
        EXPECT_EQ(HitTestSnapZone(12u, 687u, wa), SnapTargetZone::BottomLeft);
        EXPECT_EQ(HitTestSnapZone(1011u, 699u, wa), SnapTargetZone::BottomRight);
        EXPECT_EQ(HitTestSnapZone(1023u, 687u, wa), SnapTargetZone::BottomRight);

        // Out-of-bounds cursor (over bottom taskbar or off-screen) returns None safely.
        EXPECT_EQ(HitTestSnapZone(5u, 700u, wa), SnapTargetZone::None);
        EXPECT_EQ(HitTestSnapZone(5u, 767u, wa), SnapTargetZone::None);
        EXPECT_EQ(HitTestSnapZone(1024u, 350u, wa), SnapTargetZone::None);

        // Offset work area (e.g. top-docked future offset wa.y > 0) must not underflow.
        const SnapRect offset_wa{20u, 40u, 1000u, 700u};
        EXPECT_EQ(HitTestSnapZone(10u, 100u, offset_wa), SnapTargetZone::None);
        EXPECT_EQ(HitTestSnapZone(100u, 10u, offset_wa), SnapTargetZone::None);
        EXPECT_EQ(HitTestSnapZone(32u, 200u, offset_wa), SnapTargetZone::Left);
        EXPECT_EQ(HitTestSnapZone(33u, 200u, offset_wa), SnapTargetZone::None);
        EXPECT_EQ(HitTestSnapZone(500u, 50u, offset_wa), SnapTargetZone::Maximize);
        EXPECT_EQ(HitTestSnapZone(500u, 51u, offset_wa), SnapTargetZone::None);

        // Degenerate / empty / tiny work areas stay safe without overlap.
        EXPECT_EQ(HitTestSnapZone(0u, 0u, SnapRect{0u, 0u, 0u, 0u}), SnapTargetZone::None);
        EXPECT_EQ(HitTestSnapZone(5u, 15u, SnapRect{0u, 0u, 20u, 20u}), SnapTargetZone::BottomLeft);
        EXPECT_EQ(HitTestSnapZone(5u, 20u, SnapRect{0u, 0u, 40u, 40u}), SnapTargetZone::Left);
    }

    // ----- Snap zone tiling math & inset Aurora visual preview rects -----
    {
        const SnapRect odd_wa{0u, 0u, 1025u, 701u};
        const SnapRect max_r = ComputeSnapZoneRect(SnapTargetZone::Maximize, odd_wa);
        EXPECT_TRUE(SnapRectEquals(max_r, odd_wa));

        const SnapRect left_r = ComputeSnapZoneRect(SnapTargetZone::Left, odd_wa);
        const SnapRect right_r = ComputeSnapZoneRect(SnapTargetZone::Right, odd_wa);
        EXPECT_EQ(left_r.x, 0u);
        EXPECT_EQ(left_r.w, 512u);
        EXPECT_EQ(right_r.x, 512u);
        EXPECT_EQ(right_r.w, 513u);
        EXPECT_EQ(left_r.w + right_r.w, odd_wa.w);
        EXPECT_EQ(left_r.h, odd_wa.h);
        EXPECT_EQ(right_r.h, odd_wa.h);

        const SnapRect tl = ComputeSnapZoneRect(SnapTargetZone::TopLeft, odd_wa);
        const SnapRect tr = ComputeSnapZoneRect(SnapTargetZone::TopRight, odd_wa);
        const SnapRect bl = ComputeSnapZoneRect(SnapTargetZone::BottomLeft, odd_wa);
        const SnapRect br = ComputeSnapZoneRect(SnapTargetZone::BottomRight, odd_wa);
        EXPECT_EQ(tl.w + tr.w, odd_wa.w);
        EXPECT_EQ(bl.w + br.w, odd_wa.w);
        EXPECT_EQ(tl.h + bl.h, odd_wa.h);
        EXPECT_EQ(tr.h + br.h, odd_wa.h);
        EXPECT_EQ(bl.y, tl.h);
        EXPECT_EQ(br.x, bl.w);

        EXPECT_TRUE(SnapRectEquals(ComputeSnapZoneRect(SnapTargetZone::None, odd_wa), SnapRect{0u, 0u, 0u, 0u}));

        const SnapRect top_half = ComputeSnapTopHalfRect(odd_wa);
        const SnapRect bot_half = ComputeSnapBottomHalfRect(odd_wa);
        EXPECT_EQ(top_half.x, 0u);
        EXPECT_EQ(top_half.y, 0u);
        EXPECT_EQ(top_half.w, odd_wa.w);
        EXPECT_EQ(top_half.h, 350u);
        EXPECT_EQ(bot_half.x, 0u);
        EXPECT_EQ(bot_half.y, 350u);
        EXPECT_EQ(bot_half.w, odd_wa.w);
        EXPECT_EQ(bot_half.h, 351u);
        EXPECT_EQ(top_half.h + bot_half.h, odd_wa.h);
        EXPECT_TRUE(SnapRectEquals(ComputeSnapTopHalfRect(SnapRect{0u, 0u, 0u, 0u}), SnapRect{0u, 0u, 0u, 0u}));
        EXPECT_TRUE(SnapRectEquals(ComputeSnapBottomHalfRect(SnapRect{0u, 0u, 0u, 0u}), SnapRect{0u, 0u, 0u, 0u}));

        // Frosted-glass preview inset keeps border & corner rounding inside work area.
        const SnapRect vis_left = ComputeSnapPreviewVisualRect(left_r, kSnapPreviewInsetPx);
        EXPECT_EQ(vis_left.x, kSnapPreviewInsetPx);
        EXPECT_EQ(vis_left.y, kSnapPreviewInsetPx);
        EXPECT_EQ(vis_left.w, left_r.w - kSnapPreviewInsetPx * 2u);
        EXPECT_EQ(vis_left.h, left_r.h - kSnapPreviewInsetPx * 2u);

        const SnapRect tiny_rect{10u, 10u, 20u, 20u};
        EXPECT_TRUE(SnapRectEquals(ComputeSnapPreviewVisualRect(tiny_rect, 6u), tiny_rect));
        EXPECT_TRUE(
            SnapRectEquals(ComputeSnapPreviewVisualRect(SnapRect{0u, 0u, 0u, 0u}, 6u), SnapRect{0u, 0u, 0u, 0u}));
    }

    // ----- Proportional drag-off restore from half-snapped & corner-snapped windows -----
    {
        EXPECT_FALSE(DragExceedsThreshold(256u, 14u, 259u, 17u, 4u));
        EXPECT_TRUE(DragExceedsThreshold(256u, 14u, 260u, 14u, 4u));

        // Left-half snapped (0, 0, 512, 700), restored pre-snap 400x300.
        // Cursor in center of left titlebar (256, 15) stays centered at grab_offset_x=200.
        const DragRestorePlacement from_left =
            ComputeDragRestorePlacement(256u, 15u, 0u, 0u, 512u, 400u, 300u, 1024u, 768u, 30u);
        EXPECT_EQ(from_left.grab_offset_x, 200u);
        EXPECT_EQ(from_left.grab_offset_y, 15u);
        EXPECT_EQ(from_left.x, 56u);
        EXPECT_EQ(from_left.y, 0u);

        // Right-half snapped (512, 0, 512, 700), restored pre-snap 400x300.
        // Cursor at middle of right-half titlebar (768, 12) places restored window at x=568.
        const DragRestorePlacement from_right =
            ComputeDragRestorePlacement(768u, 12u, 512u, 0u, 512u, 400u, 300u, 1024u, 768u, 30u);
        EXPECT_EQ(from_right.grab_offset_x, 200u);
        EXPECT_EQ(from_right.grab_offset_y, 12u);
        EXPECT_EQ(from_right.x, 568u);
        EXPECT_EQ(from_right.y, 0u);

        // Drag near far-right edge of right-half keeps restored window inside screen bounds.
        const DragRestorePlacement from_right_edge =
            ComputeDragRestorePlacement(1000u, 20u, 512u, 0u, 512u, 400u, 300u, 1024u, 768u, 30u);
        EXPECT_TRUE(from_right_edge.x + 400u <= 1024u);
        EXPECT_TRUE(from_right_edge.grab_offset_x < 400u);
        EXPECT_EQ(from_right_edge.grab_offset_y, 20u);

        // Bottom-right quarter snapped (512, 350, 512, 350): keeps cursor inside restored titlebar.
        const DragRestorePlacement from_br =
            ComputeDragRestorePlacement(768u, 366u, 512u, 350u, 512u, 400u, 300u, 1024u, 768u, 30u);
        EXPECT_EQ(from_br.grab_offset_x, 200u);
        EXPECT_EQ(from_br.grab_offset_y, 16u);
        EXPECT_EQ(from_br.x, 568u);
        EXPECT_EQ(from_br.y, 350u);
    }

    // ----- Work-area centered window placement (Ctrl+Alt+C) -----
    {
        const SnapRect wa{0u, 0u, 1024u, 700u};
        const SnapRect c1 = ComputeCenteredWindowRect(wa, 400u, 300u, 1024u, 768u);
        EXPECT_EQ(c1.x, 312u);
        EXPECT_EQ(c1.y, 200u);
        EXPECT_EQ(c1.w, 400u);
        EXPECT_EQ(c1.h, 300u);

        // Unsnapping/centering a 512x700 window horizontally centers it cleanly.
        const SnapRect c2 = ComputeCenteredWindowRect(wa, 512u, 700u, 1024u, 768u);
        EXPECT_EQ(c2.x, 256u);
        EXPECT_EQ(c2.y, 0u);

        // Oversized window clamps to work-area origin without unsigned wrap.
        const SnapRect c3 = ComputeCenteredWindowRect(wa, 1400u, 900u, 1024u, 768u);
        EXPECT_EQ(c3.x, 0u);
        EXPECT_EQ(c3.y, 0u);
        EXPECT_EQ(c3.w, 1400u);
        EXPECT_EQ(c3.h, 900u);
    }

    return duetos_host_test::finish_main("snap_zone_geometry");
}
