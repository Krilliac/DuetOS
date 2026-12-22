// Covers kernel/drivers/video/widget.cpp: PaintButton and WidgetRethemeAll,
// lifted verbatim (widget_paint_fixture.h), driven with the colours
// ThemeApplyToAll hands to buttons (the real call line of theme.cpp) for
// every theme of the real table.
//
// A button label reads at 4.5:1 or better against the face it is painted on:
// both ends of the gradient in the normal and hovered states, the flat fill
// when pressed. A theme label that already reaches 4.5:1 is kept as it is.
// Also covers kernel/drivers/video/contrast.h, the integer helper PaintButton
// picks the ink with, against the same oracle.

#include "widget_paint_fixture.h"

using namespace duetos::drivers::video;
using duetos::u32;

namespace
{

constexpr double kMinRatio = 4.5;

struct Painted
{
    bool has_ink;
    u32 ink;
    std::vector<u32> faces;
};

void SetUpButton(ThemeId id)
{
    FixSetTheme(id);
    const Theme& t = ThemeCurrent();
    g_windows[0] = {};
    g_windows[0].chrome =
        WindowChrome{40, 30, 320, 220, t.window_border, t.role_title[0], t.role_client[0], t.window_close, 0};
    g_windows[0].alive = true;
    g_windows[0].visible = true;
    g_widgets[0] = ButtonWidget{};
    g_widgets[0].id = 1;
    g_widgets[0].x = 8;
    g_widgets[0].y = 8;
    g_widgets[0].w = 96;
    g_widgets[0].h = 22;
    g_widgets[0].label = "THEME PREV";
    g_widgets[0].owner = 0;
    g_widget_count = 1;
    // The colours a window-owned button gets on a theme switch.
#include "wpf_theme_retheme_call.inc"
}

Painted PaintState(bool pressed, bool hovered)
{
    const ButtonWidget& b = g_widgets[0];
    u32 bx = 0;
    u32 by = 0;
    EXPECT_TRUE(EffectiveButtonPos(b, &bx, &by));
    g_widgets[0].pressed = pressed;
    g_fix_cursor_x = hovered ? bx + 1 : 100000;
    g_fix_cursor_y = hovered ? by + 1 : 100000;
    g_fix_topmost = hovered ? b.owner : kWindowInvalid;
    FixStripes();
    PaintButton(b);

    Painted p{};
    for (const PaintCall& c : g_calls)
    {
        const bool whole = c.x == bx && c.y == by && c.w == b.w && c.h == b.h;
        if (c.kind == PaintKind::Text)
        {
            p.has_ink = true;
            p.ink = c.c0;
        }
        else if (whole && (c.kind == PaintKind::FillRect || c.kind == PaintKind::FillRoundRect))
        {
            p.faces.push_back(c.c0);
        }
        else if (whole && c.kind == PaintKind::Gradient)
        {
            p.faces.push_back(c.c0);
            p.faces.push_back(c.c1);
        }
    }
    return p;
}

void TestEveryThemeEveryState()
{
    struct State
    {
        const char* name;
        bool pressed;
        bool hovered;
    };
    const State states[] = {{"normal", false, false}, {"hovered", false, true}, {"pressed", true, false}};
    u32 gradient_faces = 0;
    for (u32 i = 0; i < static_cast<u32>(ThemeId::kCount); ++i)
    {
        SetUpButton(static_cast<ThemeId>(i));
        const u32 theme_label = g_widgets[0].colour_label & 0x00FFFFFFU;
        for (const State& s : states)
        {
            const Painted p = PaintState(s.pressed, s.hovered);
            const Painted idle = PaintState(false, false);
            if (s.hovered)
            {
                // The hover fill is a different colour, or hover was not reached.
                EXPECT_TRUE(p.faces != idle.faces);
            }
            EXPECT_TRUE(p.has_ink);
            EXPECT_FALSE(p.faces.empty());
            if (p.faces.size() > 1)
            {
                ++gradient_faces;
            }
            bool theme_label_reads = true;
            for (const u32 face : p.faces)
            {
                const double ratio = FixContrast(p.ink, face);
                if (ratio < kMinRatio)
                {
                    std::fprintf(stderr, "unreadable label: theme %s, %s: ink %06X on face %06X is %.2f:1\n",
                                 FixThemeName(i), s.name, p.ink & 0x00FFFFFFU, face & 0x00FFFFFFU, ratio);
                }
                EXPECT_TRUE(ratio >= kMinRatio);
                // A hair above the threshold, so the integer helper and this
                // oracle cannot disagree about a label that sits exactly on it.
                theme_label_reads = theme_label_reads && FixContrast(theme_label, face) >= kMinRatio + 0.01;
            }
            if (theme_label_reads)
            {
                if ((p.ink & 0x00FFFFFFU) != theme_label)
                {
                    std::fprintf(stderr, "label changed needlessly: theme %s, %s: %06X became %06X\n", FixThemeName(i),
                                 s.name, theme_label, p.ink & 0x00FFFFFFU);
                }
                EXPECT_TRUE((p.ink & 0x00FFFFFFU) == theme_label);
            }
        }
    }
    // Flat themes paint a two-ended gradient; the loop must have seen some.
    EXPECT_TRUE(gradient_faces > 0);
}

// Minimize, maximize and close on the flat themes: a graphic needs 3:1 on its
// own box (WCAG 2.x, 1.4.11). White stays wherever it reaches that.
void TestFlatTitlebarGlyphs()
{
    constexpr double kMinGraphic = 3.0;
    u32 flat_themes = 0;
    for (u32 i = 0; i < static_cast<u32>(ThemeId::kCount); ++i)
    {
        FixSetTheme(static_cast<ThemeId>(i));
        const Theme& t = ThemeCurrent();
        if (ThemeTactilityEffective() && t.glass_alpha != 0 && t.glass_alpha != 255)
        {
            continue;
        }
        ++flat_themes;
        for (const u32 title : t.role_title)
        {
            for (const auto kind :
                 {TitlebarButtonKind::Minimize, TitlebarButtonKind::Maximize, TitlebarButtonKind::Close})
            {
                for (const bool hovered : {false, true})
                {
                    const TitlebarButtonVisual v =
                        ComputeAuroraTitlebarButtonVisual(kind, false, hovered, title, t.window_close, 0);
                    EXPECT_TRUE(v.paint_fill);
                    EXPECT_FALSE(v.alpha_blend_fill);
                    const double ratio = FixContrast(v.glyph_rgb, v.fill_color);
                    if (ratio < kMinGraphic)
                    {
                        std::fprintf(stderr,
                                     "unreadable title bar button: theme %s, kind %u%s: %06X on %06X is %.2f:1\n",
                                     FixThemeName(i), static_cast<u32>(kind), hovered ? ", hovered" : "",
                                     v.glyph_rgb & 0x00FFFFFFU, v.fill_color & 0x00FFFFFFU, ratio);
                    }
                    EXPECT_TRUE(ratio >= kMinGraphic);
                    if (FixContrast(0x00FFFFFF, v.fill_color) >= kMinGraphic + 0.01)
                    {
                        EXPECT_TRUE((v.glyph_rgb & 0x00FFFFFFU) == 0x00FFFFFFU);
                    }
                }
            }
        }
    }
    EXPECT_TRUE(flat_themes >= 4);
}

// The small text beside a window title (Kernel Log: "/syslog | live") on the
// title bars of the flat themes.
void TestFlatSubtitle()
{
    u32 seen = 0;
    for (u32 i = 0; i < static_cast<u32>(ThemeId::kCount); ++i)
    {
        FixSetTheme(static_cast<ThemeId>(i));
        const Theme& t = ThemeCurrent();
        if (ThemeTactilityEffective() && t.glass_alpha != 0 && t.glass_alpha != 255)
        {
            continue;
        }
        for (const u32 title : t.role_title)
        {
            g_windows[0] = {};
            g_windows[0].chrome =
                WindowChrome{20, 20, 360, 200, t.window_border, title, t.role_client[0], t.window_close, 0};
            g_windows[0].title = "Log";
            g_windows[0].mut_subtitle[0] = 's';
            g_windows[0].alive = true;
            g_windows[0].visible = true;
            g_windows[0].opacity = 255;
            g_z_order[0] = 0;
            g_z_order_count = 1;
            g_active_window = 0;
            g_widget_count = 0;
            FixStripes();
            WindowDrawAllOrdered();
            u32 texts = 0;
            u32 ink = 0;
            for (const PaintCall& c : g_calls)
            {
                if (c.kind == PaintKind::Text)
                {
                    ++texts;
                    ink = c.c0; // the subtitle comes after the title
                }
            }
            EXPECT_TRUE(texts == 2);
            const double ratio = FixContrast(ink, title);
            if (ratio < kMinRatio)
            {
                std::fprintf(stderr, "unreadable subtitle: theme %s: %06X on %06X is %.2f:1\n", FixThemeName(i),
                             ink & 0x00FFFFFFU, title & 0x00FFFFFFU, ratio);
            }
            EXPECT_TRUE(ratio >= kMinRatio);
            ++seen;
        }
    }
    EXPECT_TRUE(seen > 0);
}

// contrast.h (ContrastRatioX1000, PickReadableInk) against the floating-point oracle.
static_assert(ContrastRatioX1000(0x00000000, 0x00FFFFFF) == 21000);
static_assert(ContrastRatioX1000(0x00FFFFFF, 0x00000000) == 21000);
static_assert(ContrastRatioX1000(0x00336699, 0xFF336699) == 1000);
static_assert(PickReadableInk(0x00FFFFFF, 0x00BEBEBE, 0x00A8A8A8) == kReadableInkDark);
static_assert(PickReadableInk(0xFFE8EDF2, 0x000F1319, 0x000F1319) == 0x00E8EDF2);

double FixFaceContrast(u32 ink, u32 face_a, u32 face_b)
{
    const double a = FixContrast(ink, face_a);
    const double b = FixContrast(ink, face_b);
    return (a < b) ? a : b;
}

void TestContrastHelper()
{
    for (u32 c = 0; c < 256; ++c)
    {
        EXPECT_TRUE(detail::kSrgbToLinear16[c] == static_cast<u32>(std::lround(65535.0 * FixLinear(c))));
    }

    // Ratios: a fixed pseudo-random sample plus every grey against every 5th grey.
    u32 state = 0x2F6E2B1U;
    u32 checked = 0;
    const auto check = [&checked](u32 a, u32 b)
    {
        const double want = 1000.0 * FixContrast(a, b);
        const double got = static_cast<double>(ContrastRatioX1000(a, b));
        if (std::fabs(got - want) > 8.0)
        {
            std::fprintf(stderr, "ratio %06X / %06X: helper %.0f, oracle %.1f\n", a, b, got, want);
        }
        EXPECT_TRUE(std::fabs(got - want) <= 8.0);
        EXPECT_TRUE(ContrastRatioX1000(a, b) == ContrastRatioX1000(b, a));
        ++checked;
    };
    for (u32 i = 0; i < 20000; ++i)
    {
        state = state * 1664525U + 1013904223U;
        const u32 a = (state >> 8) & 0x00FFFFFFU;
        state = state * 1664525U + 1013904223U;
        const u32 b = (state >> 8) & 0x00FFFFFFU;
        check(a, b);
    }
    for (u32 g = 0; g < 256; ++g)
    {
        for (u32 h = 0; h < 256; h += 5)
        {
            check(g * 0x010101U, h * 0x010101U);
        }
    }
    EXPECT_TRUE(checked > 30000);

    // The pick, on every grey face with the gradient the flat themes paint.
    u32 kept = 0;
    u32 replaced = 0;
    for (u32 g = 0; g < 256; ++g)
    {
        const u32 face = g * 0x010101U;
        const u32 top = ((g + 22 > 255) ? 255U : g + 22) * 0x010101U;
        for (const u32 preferred : {0x00FFFFFFU, 0x00E8EDF2U, 0x00161A20U, 0x00FFB040U})
        {
            const u32 ink = PickReadableInk(preferred, top, face);
            const double got = FixFaceContrast(ink, top, face);
            const double had = FixFaceContrast(preferred, top, face);
            if (had >= 4.51)
            {
                EXPECT_TRUE(ink == preferred);
                ++kept;
                continue;
            }
            if (ink != preferred)
            {
                ++replaced;
            }
            // Never worse than the label it replaces or than any fallback ink.
            EXPECT_TRUE(got >= had - 0.01);
            EXPECT_TRUE(got >= FixFaceContrast(kReadableInkDark, top, face) - 0.01);
            EXPECT_TRUE(got >= FixFaceContrast(kReadableInkLight, top, face) - 0.01);
            const bool reachable = FixFaceContrast(kReadableInkBlack, top, face) >= 4.51 ||
                                   FixFaceContrast(kReadableInkLight, top, face) >= 4.51;
            if (reachable)
            {
                EXPECT_TRUE(got >= 4.5);
            }
        }
    }
    EXPECT_TRUE(kept > 100);
    EXPECT_TRUE(replaced > 100);

    // White stops just short of 4.5:1 on this accent; black reaches it.
    EXPECT_TRUE(FixContrast(0x00FFFFFF, 0x000078D7) < 4.5);
    EXPECT_TRUE(PickReadableInk(0x00DDDDE2, 0x000078D7, 0x000078D7) == kReadableInkBlack);
    // A lower bar keeps a label the default bar replaces.
    EXPECT_TRUE(PickReadableInk(0x00FFFFFF, 0x000078D7, 0x000078D7, 3000) == 0x00FFFFFFU);
}

} // namespace

int main()
{
    TestEveryThemeEveryState();
    TestFlatTitlebarGlyphs();
    TestFlatSubtitle();
    TestContrastHelper();
    return ::duetos_host_test::finish_main("button_ink_contrast");
}
