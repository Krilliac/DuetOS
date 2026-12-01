/*
 * Host-side unit tests for `kernel/drivers/video/taskbar_start.h` —
 * the single-source-of-truth geometry and palette/state helper for
 * the taskbar START button across Aurora island and classic strip
 * themes.
 */

#include "drivers/video/taskbar_start.h"

#include <cstdio>

namespace
{

int g_failures = 0;

void Check(bool cond, const char* expr, int line)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL [test_taskbar_start.cpp:%d]: %s\n", line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

using duetos::u32;
using duetos::u8;
using duetos::drivers::video::BlendStartRgbOver;
using duetos::drivers::video::ComputeTaskbarClockRows;
using duetos::drivers::video::ComputeTaskbarStartRect;
using duetos::drivers::video::ComputeTaskbarStartStyle;
using duetos::drivers::video::kTaskbarEdgePad;
using duetos::drivers::video::kTaskbarStartClassicRadius;
using duetos::drivers::video::kTaskbarStartClassicW;
using duetos::drivers::video::kTaskbarStartIdleWellAlpha;
using duetos::drivers::video::kTaskbarStartIslandRadius;
using duetos::drivers::video::kTaskbarStartIslandW;
using duetos::drivers::video::kTaskbarStartOpenBorderAlpha;
using duetos::drivers::video::kTaskbarStartOpenFillAlpha;
using duetos::drivers::video::TaskbarClockRows;
using duetos::drivers::video::TaskbarStartRect;
using duetos::drivers::video::TaskbarStartStyle;

void TestStartRectGeometry()
{
    // Aurora island layout (surface_radius = 12, bar_h = 44, bar_x = 120, bar_y = 712).
    {
        const TaskbarStartRect r = ComputeTaskbarStartRect(120, 712, 44, 12);
        CHECK(r.x == 120u + kTaskbarEdgePad + 12u);
        CHECK(r.y == 712u + 4u);
        CHECK(r.w == kTaskbarStartIslandW);
        CHECK(r.h == 36u);
        CHECK(r.radius == kTaskbarStartIslandRadius);
        CHECK(r.mark_cx == static_cast<duetos::i32>(r.x + 22u));
        CHECK(r.mark_cy == 712 + 22);
        CHECK(r.arc_left_cx == r.mark_cx - 4);
        CHECK(r.arc_right_cx == r.mark_cx + 4);
        CHECK(r.arc_radius == 7u);
        CHECK(r.arc_sweep_deg == 189);
        CHECK(r.arc_stroke == 2u);

        // Hit-test parity across bounds.
        CHECK(r.Contains(r.x, r.y));
        CHECK(r.Contains(r.x + r.w - 1u, r.y + r.h - 1u));
        CHECK(!r.Contains(r.x - 1u, r.y));
        CHECK(!r.Contains(r.x + r.w, r.y));
        CHECK(!r.Contains(r.x, r.y - 1u));
        CHECK(!r.Contains(r.x, r.y + r.h));
    }

    // Classic full-width strip layout (bar_radius = 0, bar_h = 28, bar_x = 0, bar_y = 740).
    {
        const TaskbarStartRect r = ComputeTaskbarStartRect(0, 740, 28, 0);
        CHECK(r.x == kTaskbarEdgePad);
        CHECK(r.y == 744u);
        CHECK(r.w == kTaskbarStartClassicW);
        CHECK(r.h == 20u);
        CHECK(r.radius == kTaskbarStartClassicRadius);
    }
}

void TestAuroraSheerStates()
{
    constexpr u32 kDuetBarBg = 0x001C222Bu;
    constexpr u32 kDuetTeal = 0x002DD4BFu;
    constexpr u32 kDuetAmber = 0x00FFC046u;
    constexpr u32 kDuetBorder = 0x001E2530u;
    constexpr u8 kFullHover = 255u;

    // 1. Idle state: sheer dark cell (never a solid teal fill!), subtle border,
    //    crisp teal + amber arcs with strong contrast against the cell fill.
    const TaskbarStartStyle idle =
        ComputeTaskbarStartStyle(true, true, false, false, kDuetBarBg, kDuetTeal, kDuetAmber, kDuetBorder, kFullHover);
    CHECK(idle.sheer_cell);
    CHECK(!idle.show_top_ridge);
    CHECK(idle.icon_only_arcs);
    CHECK(idle.solid_fill_rgb == 0u);
    CHECK(((idle.blend_argb >> 24) & 0xFFu) == kTaskbarStartIdleWellAlpha);
    CHECK((idle.blend_argb & 0x00FFFFFFu) == 0x00000000u);
    CHECK(idle.border_rgb == kDuetBorder);
    CHECK(idle.primary_arc_rgb == kDuetTeal);
    CHECK(idle.peer_arc_rgb == kDuetAmber);
    // Primary arc must never equal the cell background colour!
    CHECK(idle.primary_arc_rgb != (idle.blend_argb & 0x00FFFFFFu));

    // 2. Hovered state (menu closed): white hover-lift wash + lifted border.
    const TaskbarStartStyle hov =
        ComputeTaskbarStartStyle(true, true, true, false, kDuetBarBg, kDuetTeal, kDuetAmber, kDuetBorder, kFullHover);
    CHECK(hov.sheer_cell);
    CHECK(!hov.show_top_ridge);
    CHECK(hov.icon_only_arcs);
    CHECK(hov.blend_argb != idle.blend_argb);
    CHECK((hov.blend_argb & 0x00FFFFFFu) == 0x00FFFFFFu);
    CHECK(((hov.blend_argb >> 24) & 0xFFu) == 0x1Au);
    CHECK(hov.border_rgb != idle.border_rgb);
    CHECK(hov.primary_arc_rgb == kDuetTeal);
    CHECK(hov.peer_arc_rgb == kDuetAmber);

    // 3. Open state (Start Menu open): 22% accent wash + 44% accent border.
    //    Open state takes precedence even when the cursor is hovering START.
    const TaskbarStartStyle open_idle =
        ComputeTaskbarStartStyle(true, true, false, true, kDuetBarBg, kDuetTeal, kDuetAmber, kDuetBorder, kFullHover);
    const TaskbarStartStyle open_hov =
        ComputeTaskbarStartStyle(true, true, true, true, kDuetBarBg, kDuetTeal, kDuetAmber, kDuetBorder, kFullHover);
    CHECK(open_idle.sheer_cell);
    CHECK(open_idle.blend_argb == ((kTaskbarStartOpenFillAlpha << 24) | kDuetTeal));
    CHECK(open_idle.border_rgb == BlendStartRgbOver(kDuetBarBg, kDuetTeal, kTaskbarStartOpenBorderAlpha));
    CHECK(open_idle.blend_argb != idle.blend_argb);
    CHECK(open_idle.blend_argb != hov.blend_argb);
    CHECK(open_hov.blend_argb == open_idle.blend_argb);
    CHECK(open_hov.border_rgb == open_idle.border_rgb);
}

void TestClassicAndFlatThemesRemainSolid()
{
    // Classic, Slate10, Amber, DuetClassic, HighContrast (and Duet with island=false
    // when tactility is forced off) keep their solid accent fill and top ridge.
    constexpr u32 kClassicBg = 0x00202838u;
    constexpr u32 kClassicAccent = 0x00406090u;
    constexpr u32 kClassicBorder = 0x00101828u;

    const TaskbarStartStyle classic =
        ComputeTaskbarStartStyle(false, false, true, false, kClassicBg, kClassicAccent, 0u, kClassicBorder, 100u);
    CHECK(!classic.sheer_cell);
    CHECK(classic.show_top_ridge);
    CHECK(!classic.icon_only_arcs);
    CHECK(classic.solid_fill_rgb == kClassicAccent);
    CHECK(classic.blend_argb == 0u);
    CHECK(classic.border_rgb == kClassicBorder);

    // DuetClassic (is_duet_family = true, is_island = false) keeps solid teal fill + "DUET" text mode.
    const TaskbarStartStyle duet_classic =
        ComputeTaskbarStartStyle(true, false, false, false, 0x00C0C0C0u, 0x002DD4BFu, 0u, 0x00404040u, 200u);
    CHECK(!duet_classic.sheer_cell);
    CHECK(duet_classic.show_top_ridge);
    CHECK(!duet_classic.icon_only_arcs);
    CHECK(duet_classic.solid_fill_rgb == 0x002DD4BFu);
}

void TestClockRowVerticalSpacing()
{
    // Aurora TTF taskbar (bar_y = 712, bar_h = 44, Title = 13 px, Caption = 11 px):
    // top row baseline (top_y + 13) must not overlap bottom row box (bot_y).
    const TaskbarClockRows ttf_rows = ComputeTaskbarClockRows(712u, 44u, true);
    CHECK(ttf_rows.top_y == 721u);
    CHECK(ttf_rows.bot_y == 734u);
    CHECK(ttf_rows.top_y + 13u <= ttf_rows.bot_y);
    CHECK(ttf_rows.bot_y + 11u <= 712u + 44u);

    // Classic/Slate10/Amber bitmap taskbar (bar_y = 740, bar_h = 28, 8x8 glyphs):
    // preserves historical midline - 8 / midline + 1 spacing.
    const TaskbarClockRows bmp_rows = ComputeTaskbarClockRows(740u, 28u, false);
    CHECK(bmp_rows.top_y == 746u);
    CHECK(bmp_rows.bot_y == 755u);
    CHECK(bmp_rows.top_y + 8u < bmp_rows.bot_y);
}

} // namespace

int main()
{
    TestStartRectGeometry();
    TestAuroraSheerStates();
    TestClassicAndFlatThemesRemainSolid();
    TestClockRowVerticalSpacing();

    if (g_failures != 0)
    {
        std::fprintf(stderr, "test_taskbar_start: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_taskbar_start: all checks passed\n");
    return 0;
}
