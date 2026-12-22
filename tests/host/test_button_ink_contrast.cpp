// Covers kernel/drivers/video/widget.cpp: PaintButton and WidgetRethemeAll,
// lifted verbatim (widget_paint_fixture.h), driven with the colours
// ThemeApplyToAll hands to buttons (the real call line of theme.cpp) for
// every theme of the real table.
//
// A button label reads at 4.5:1 or better against the face it is painted on:
// both ends of the gradient in the normal and hovered states, the flat fill
// when pressed. A theme label that already reaches 4.5:1 is kept as it is.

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

} // namespace

int main()
{
    TestEveryThemeEveryState();
    return ::duetos_host_test::finish_main("button_ink_contrast");
}
