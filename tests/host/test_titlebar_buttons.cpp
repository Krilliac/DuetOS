/*
 * Host-side unit tests for `kernel/drivers/video/titlebar_buttons.h` —
 * the single-source-of-truth geometry helper shared by title-bar
 * control button painting and hit-testing.
 */

#include "drivers/video/titlebar_buttons.h"

#include <cstdio>

namespace
{

int g_failures = 0;

void Check(bool cond, const char* expr, int line)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL [test_titlebar_buttons.cpp:%d]: %s\n", line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

using duetos::u32;
using duetos::drivers::video::ComputeTitlebarButtonRects;
using duetos::drivers::video::ComputeTitlebarGlyphBox;
using duetos::drivers::video::ComputeWindowClientRect;
using duetos::drivers::video::kTitlebarButtonGap;
using duetos::drivers::video::kTitlebarButtonPad;
using duetos::drivers::video::kTitlebarDefaultHeight;
using duetos::drivers::video::kWindowBorderThickness;
using duetos::drivers::video::ResolveTitlebarButtonWidth;
using duetos::drivers::video::ResolveTitlebarCloseButtonWidth;
using duetos::drivers::video::ResolveTitlebarHeight;
using duetos::drivers::video::TitlebarButtonRects;
using duetos::drivers::video::TitlebarGlyphBox;
using duetos::drivers::video::TitlebarRect;

struct ThemeButtonConfig
{
    const char* name;
    u32 title_bar_height;
    u32 title_button_width;
    u32 title_close_button_width;
    u32 expected_reg_w;
    u32 expected_close_w;
    u32 expected_btn_h;
};

constexpr ThemeButtonConfig kThemes[] = {
    {"classic", 22, 0, 0, 14, 14, 14},      {"slate10", 22, 0, 0, 14, 14, 14},
    {"amber", 22, 0, 0, 14, 14, 14},        {"duet", 30, 46, 52, 46, 52, 22},
    {"duetlight", 30, 46, 52, 46, 52, 22},  {"duetblue", 30, 46, 52, 46, 52, 22},
    {"duetviolet", 30, 46, 52, 46, 52, 22}, {"duetgreen", 30, 46, 52, 46, 52, 22},
    {"duetclassic", 22, 0, 0, 14, 14, 14},  {"highcontrast", 22, 0, 0, 14, 14, 14},
};

void TestResolveHelpers()
{
    // Per-window explicit override beats theme height; 0 falls back to theme,
    // and both 0 falls back to kTitlebarDefaultHeight (22).
    CHECK(ResolveTitlebarHeight(26, 30) == 26u);
    CHECK(ResolveTitlebarHeight(0, 30) == 30u);
    CHECK(ResolveTitlebarHeight(0, 22) == 22u);
    CHECK(ResolveTitlebarHeight(0, 0) == kTitlebarDefaultHeight);

    // Regular width: 0 derives square from height; non-zero uses theme width.
    CHECK(ResolveTitlebarButtonWidth(14, 0) == 14u);
    CHECK(ResolveTitlebarButtonWidth(22, 46) == 46u);

    // Close width: 0 uses regular width (symmetric); non-zero uses asymmetric close width.
    CHECK(ResolveTitlebarCloseButtonWidth(14, 0) == 14u);
    CHECK(ResolveTitlebarCloseButtonWidth(46, 0) == 46u);
    CHECK(ResolveTitlebarCloseButtonWidth(46, 52) == 52u);
}

void TestAllThemesGeometryAndParity()
{
    for (const auto& t : kThemes)
    {
        const u32 win_x = 100;
        const u32 win_y = 80;
        const u32 win_w = 400;
        const u32 win_h = 260;
        const u32 eff_h = ResolveTitlebarHeight(0, t.title_bar_height);

        const TitlebarButtonRects r = ComputeTitlebarButtonRects(win_x, win_y, win_w, win_h, eff_h,
                                                                 t.title_button_width, t.title_close_button_width);

        CHECK(r.present);
        CHECK(r.min.w == t.expected_reg_w);
        CHECK(r.max.w == t.expected_reg_w);
        CHECK(r.close.w == t.expected_close_w);
        CHECK(r.min.h == t.expected_btn_h);
        CHECK(r.max.h == t.expected_btn_h);
        CHECK(r.close.h == t.expected_btn_h);

        // Top and bottom inset margins inside the titlebar strip.
        CHECK(r.min.y == win_y + kTitlebarButtonPad);
        CHECK(r.max.y == win_y + kTitlebarButtonPad);
        CHECK(r.close.y == win_y + kTitlebarButtonPad);
        CHECK(r.close.y + r.close.h + kTitlebarButtonPad == win_y + eff_h);

        // Right inset margin and exact 2-px gaps (non-overlapping order: min < max < close).
        CHECK(r.close.x + r.close.w + kTitlebarButtonPad == win_x + win_w);
        CHECK(r.max.x + r.max.w + kTitlebarButtonGap == r.close.x);
        CHECK(r.min.x + r.min.w + kTitlebarButtonGap == r.max.x);
        CHECK(r.min.x >= win_x + kTitlebarButtonPad);

        // Aurora themes have asymmetric close > regular; flat themes are symmetric.
        if (t.title_close_button_width != 0)
        {
            CHECK(r.close.w == 52u);
            CHECK(r.min.w == 46u);
            CHECK(r.close.w > r.min.w);
        }
        else
        {
            CHECK(r.close.w == r.min.w);
            CHECK(r.close.w == r.max.w);
        }

        // Exact pixel-by-pixel paint-vs-hit-test parity across the entire titlebar.
        for (u32 py = win_y; py < win_y + eff_h; ++py)
        {
            for (u32 px = win_x; px < win_x + win_w; ++px)
            {
                const bool in_min = r.min.Contains(px, py);
                const bool in_max = r.max.Contains(px, py);
                const bool in_close = r.close.Contains(px, py);

                // Mutual exclusion: a pixel can belong to at most one button.
                const u32 hits = static_cast<u32>(in_min) + static_cast<u32>(in_max) + static_cast<u32>(in_close);
                CHECK(hits <= 1u);

                const bool manual_min =
                    (px >= r.min.x && px < r.min.x + r.min.w && py >= r.min.y && py < r.min.y + r.min.h);
                const bool manual_max =
                    (px >= r.max.x && px < r.max.x + r.max.w && py >= r.max.y && py < r.max.y + r.max.h);
                const bool manual_close =
                    (px >= r.close.x && px < r.close.x + r.close.w && py >= r.close.y && py < r.close.y + r.close.h);

                CHECK(in_min == manual_min);
                CHECK(in_max == manual_max);
                CHECK(in_close == manual_close);
            }
        }
    }
}

void TestMinWidthAndHeightClamping()
{
    // Aurora trio requires: 46 + 2 + 46 + 2 + 52 + 2*4 = 156 px minimum width.
    const u32 aurora_min_w = 46u * 2u + 52u + kTitlebarButtonGap * 2u + kTitlebarButtonPad * 2u;
    CHECK(aurora_min_w == 156u);

    // At exact minimum width, trio is present and min.x lands right at win_x + pad.
    // Test with a large win_x (500) to verify position-independence (regression test
    // for the old `close_x > btn_w + 2` bug that compared screen X to relative width).
    {
        const TitlebarButtonRects exact = ComputeTitlebarButtonRects(500, 40, aurora_min_w, 200, 30, 46, 52);
        CHECK(exact.present);
        CHECK(exact.min.x == 500u + kTitlebarButtonPad);
        CHECK(exact.max.x == exact.min.x + 46u + kTitlebarButtonGap);
        CHECK(exact.close.x == exact.max.x + 46u + kTitlebarButtonGap);
        CHECK(exact.close.x + 52u + kTitlebarButtonPad == 500u + aurora_min_w);
    }

    // 1 px narrower than minimum width must reject cleanly even when win_x is large.
    {
        const TitlebarButtonRects narrow = ComputeTitlebarButtonRects(500, 40, aurora_min_w - 1u, 200, 30, 46, 52);
        CHECK(!narrow.present);
        CHECK(!narrow.min.Contains(510, 50));
        CHECK(!narrow.max.Contains(560, 50));
        CHECK(!narrow.close.Contains(610, 50));
    }

    // Classic trio (22-px titlebar -> 14x14 buttons) requires: 14*3 + 2*2 + 4*2 = 54 px.
    const u32 classic_min_w = 14u * 3u + kTitlebarButtonGap * 2u + kTitlebarButtonPad * 2u;
    CHECK(classic_min_w == 54u);
    {
        const TitlebarButtonRects exact = ComputeTitlebarButtonRects(0, 0, classic_min_w, 100, 22, 0, 0);
        CHECK(exact.present);
        CHECK(exact.min.x == kTitlebarButtonPad);
        const TitlebarButtonRects narrow = ComputeTitlebarButtonRects(0, 0, classic_min_w - 1u, 100, 22, 0, 0);
        CHECK(!narrow.present);
    }

    // Vertical clamping: when win_h < eff_title_h, tbh_eff clamps to win_h.
    // btn_h = tbh_eff - 8. Minimum btn_h is 5 (tbh_eff == 13).
    {
        const TitlebarButtonRects tall_enough = ComputeTitlebarButtonRects(10, 10, 200, 13, 30, 46, 52);
        CHECK(tall_enough.present);
        CHECK(tall_enough.close.h == 5u);

        const TitlebarButtonRects too_short = ComputeTitlebarButtonRects(10, 10, 200, 12, 30, 46, 52);
        CHECK(!too_short.present);
    }

    // 32-bit overflow protection.
    {
        const TitlebarButtonRects ovf_x = ComputeTitlebarButtonRects(0xFFFFFF00u, 10, 300, 100, 30, 46, 52);
        CHECK(!ovf_x.present);
        const TitlebarButtonRects ovf_y = ComputeTitlebarButtonRects(10, 0xFFFFFFF0u, 300, 100, 30, 46, 52);
        CHECK(!ovf_y.present);
    }
}

void TestGlyphBoxCentring()
{
    // Classic 14x14 button -> glyph_side = 14, gx_pad = 0, inset = 3 -> inner 8x8.
    {
        const TitlebarRect btn{100, 20, 14, 14};
        const TitlebarGlyphBox g = ComputeTitlebarGlyphBox(btn);
        CHECK(g.drawable);
        CHECK(g.glyph_side == 14u);
        CHECK(g.x == 103u);
        CHECK(g.y == 23u);
        CHECK(g.w == 8u);
        CHECK(g.h == 8u);
    }

    // Aurora 46x22 regular button -> glyph_side = 22, gx_pad = (46-22)/2 = 12, inset = 3 -> inner 16x16.
    {
        const TitlebarRect btn{200, 30, 46, 22};
        const TitlebarGlyphBox g = ComputeTitlebarGlyphBox(btn);
        CHECK(g.drawable);
        CHECK(g.glyph_side == 22u);
        CHECK(g.x == 200u + 12u + 3u);
        CHECK(g.y == 30u + 3u);
        CHECK(g.w == 16u);
        CHECK(g.h == 16u);
    }

    // Aurora 52x22 asymmetric close button -> glyph_side = 22, gx_pad = (52-22)/2 = 15, inset = 3 -> inner 16x16.
    {
        const TitlebarRect btn{300, 30, 52, 22};
        const TitlebarGlyphBox g = ComputeTitlebarGlyphBox(btn);
        CHECK(g.drawable);
        CHECK(g.glyph_side == 22u);
        CHECK(g.x == 300u + 15u + 3u);
        CHECK(g.y == 30u + 3u);
        CHECK(g.w == 16u);
        CHECK(g.h == 16u);
        // Verify horizontal symmetry inside the 52-px button:
        const u32 left_margin = g.x - btn.x;
        const u32 right_margin = (btn.x + btn.w) - (g.x + g.w);
        CHECK(left_margin == right_margin);
    }

    // Button with glyph_side < 8 is not drawable.
    {
        const TitlebarRect tiny{10, 10, 46, 7};
        const TitlebarGlyphBox g = ComputeTitlebarGlyphBox(tiny);
        CHECK(!g.drawable);
    }
}

void TestWindowClientRectParity()
{
    // Flat theme (22-px titlebar) vs Aurora theme (30-px titlebar):
    // Client rect sits inside the 2-px border on all sides and below
    // the theme-specific titlebar. Hardcoding 22 px on Aurora would put
    // client_y 8 px higher (and forgetting the 2-px border puts it 10 px
    // higher and 2 px left).
    const TitlebarRect flat_cr = ComputeWindowClientRect(50, 60, 400, 300, ResolveTitlebarHeight(0, 22));
    CHECK(flat_cr.x == 50u + kWindowBorderThickness);
    CHECK(flat_cr.y == 60u + 22u + kWindowBorderThickness);
    CHECK(flat_cr.w == 400u - 2u * kWindowBorderThickness);
    CHECK(flat_cr.h == 300u - 22u - 2u * kWindowBorderThickness);

    const TitlebarRect aurora_cr = ComputeWindowClientRect(50, 60, 400, 300, ResolveTitlebarHeight(0, 30));
    CHECK(aurora_cr.x == 50u + kWindowBorderThickness);
    CHECK(aurora_cr.y == 60u + 30u + kWindowBorderThickness);
    CHECK(aurora_cr.w == 400u - 2u * kWindowBorderThickness);
    CHECK(aurora_cr.h == 300u - 30u - 2u * kWindowBorderThickness);
    CHECK(aurora_cr.y - flat_cr.y == 8u);
    CHECK(flat_cr.h - aurora_cr.h == 8u);

    // Degenerate tiny window clamps client w/h to 0 without underflow.
    const TitlebarRect tiny_cr = ComputeWindowClientRect(10, 20, 3, 25, 30);
    CHECK(tiny_cr.w == 0u);
    CHECK(tiny_cr.h == 0u);
}

} // namespace

int main()
{
    TestResolveHelpers();
    TestAllThemesGeometryAndParity();
    TestMinWidthAndHeightClamping();
    TestGlyphBoxCentring();
    TestWindowClientRectParity();

    if (g_failures != 0)
    {
        std::fprintf(stderr, "test_titlebar_buttons: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_titlebar_buttons: all checks passed\n");
    return 0;
}
