// tests/host/test_ui_metrics.cpp
//
// The shared UI pieces every app and shell surface builds on
// (kernel/drivers/video/ui_metrics.h, chrome_text.*, app_widgets/app_label,
// app_button, theme.cpp colour roles).
//
// Part 1, text placement, drawn with the real chrome font through the real
// label and button painters into a framebuffer made of memory:
//   - a 13 px label in a 28 px row has its capitals on rows 9..17 (baseline
//     row 18), i.e. the capital band is centred, not the em box;
//   - a label never draws outside its own bounds, whatever the band height
//     or the text width.
//
// Part 2, the tokens (design DIRECTION sections 1, 5, 6, 8):
//   - the two rows of the metrics table and which screens get which;
//   - every contrast figure of the colour-roles table, recomputed from the
//     shipped theme tables (theme.cpp is linked in);
//   - accent_text / accent_fill / on_accent reach their targets;
//   - the state alphas, the ease-out table and CornerSafeInset.

#include "host_test_helper.h"

#include "ui_theme_host.h"

#include "drivers/video/app_widgets/app_button.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/ttf.h"
#include "drivers/video/ui_metrics.h"

#include <cstdio>
#include <fstream>
#include <vector>

#ifndef DUETOS_SOURCE_DIR
#error "DUETOS_SOURCE_DIR must name the repository root"
#endif

namespace duetos::drivers::video
{
// The button painter's shadow is not what this test looks at.
void RenderSoftShadow(i32, i32, u32, u32, u32, u8, u32) {}
} // namespace duetos::drivers::video

namespace
{

using namespace duetos::drivers::video;
using namespace duetos::drivers::video::app_widgets;
using ui_theme_host::Canvas;

constexpr duetos::u32 kCanvasW = 400;
constexpr duetos::u32 kCanvasH = 200;
constexpr duetos::u32 kBackdrop = 0x00000000;

std::vector<duetos::u8> ReadFile(const char* path)
{
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file.is_open())
        return {};
    const std::streamsize size = file.tellg();
    file.seekg(0, std::ios::beg);
    std::vector<duetos::u8> bytes(static_cast<std::size_t>(size));
    file.read(reinterpret_cast<char*>(bytes.data()), size);
    return bytes;
}

struct InkRows
{
    int top;
    int bottom;
};

// First and last canvas row holding clearly visible white ink (at least a
// quarter coverage), the threshold test_ttf_raster_alignment.cpp uses.
InkRows VisibleInkRows()
{
    InkRows rows{-1, -1};
    for (duetos::u32 y = 0; y < Canvas().height; ++y)
    {
        for (duetos::u32 x = 0; x < Canvas().width; ++x)
        {
            if ((Canvas().At(x, y) & 0xFFU) < 64U)
                continue;
            if (rows.top < 0)
                rows.top = static_cast<int>(y);
            rows.bottom = static_cast<int>(y);
        }
    }
    return rows;
}

// Number of touched pixels outside the rectangle.
duetos::u32 TouchedOutside(const Rect& r)
{
    duetos::u32 count = 0;
    for (duetos::u32 y = 0; y < Canvas().height; ++y)
        for (duetos::u32 x = 0; x < Canvas().width; ++x)
            if (Canvas().Touched(x, y) && !r.Contains(x, y))
                ++count;
    return count;
}

void TestLabelCapitalBand()
{
    Canvas().Reset(kCanvasW, kCanvasH, kBackdrop);
    AppLabel label;
    label.bounds = Rect{20, 100, 200, 28};
    label.text = "HEX EDIT";
    label.role = ChromeTextRole::Body;
    label.fg_rgb = 0x00FFFFFF;
    label.align_left = true;
    Compose compose;
    label.Paint(compose);

    const InkRows rows = VisibleInkRows();
    if (rows.top != 109 || rows.bottom != 117)
        std::fprintf(stderr, "13 px label in a 28 px row at y=100: capitals on rows %d..%d, expected 109..117\n",
                     rows.top, rows.bottom);
    EXPECT_EQ(rows.top, 109);
    EXPECT_EQ(rows.bottom, 117);
}

void TestButtonCapitalBand()
{
    Canvas().Reset(kCanvasW, kCanvasH, kBackdrop);
    AppButton button;
    button.bounds = Rect{20, 100, 120, 28};
    button.label = "OK";
    button.bg_rgb = 0x00000001; // explicit near-black fill so only the label is bright
    button.fg_rgb = 0x00FFFFFF;
    Compose compose;
    button.Paint(compose);

    const InkRows rows = VisibleInkRows();
    if (rows.top != 109 || rows.bottom != 117)
        std::fprintf(stderr, "13 px button label in a 28 px button at y=100: capitals on rows %d..%d\n", rows.top,
                     rows.bottom);
    EXPECT_EQ(rows.top, 109);
    EXPECT_EQ(rows.bottom, 117);
}

// A key too narrow for its word at the body size shows the whole word at
// the caption size (8 px capitals, rows 110..117 of a 28 px key at y=100)
// and stays inside the key; a key too narrow even for that is clipped.
void TestButtonLabelThatDoesNotFit()
{
    for (const duetos::u32 width : {52U, 20U})
    {
        Canvas().Reset(kCanvasW, kCanvasH, kBackdrop);
        AppButton button;
        button.bounds = Rect{150, 100, width, 28};
        button.label = "REFRESH";
        button.bg_rgb = 0x00000001;
        button.fg_rgb = 0x00FFFFFF;
        Compose compose;
        button.Paint(compose);

        EXPECT_EQ(TouchedOutside(button.bounds), 0U);
        const InkRows rows = VisibleInkRows();
        if (rows.top != 110 || rows.bottom != 117)
            std::fprintf(stderr, "%u px key: label capitals on rows %d..%d, expected the caption size's 110..117\n",
                         width, rows.top, rows.bottom);
        EXPECT_EQ(rows.top, 110);
        EXPECT_EQ(rows.bottom, 117);
    }
}

void TestLabelStaysInsideItsBand()
{
    struct Case
    {
        const char* what;
        Rect bounds;
        ChromeTextRole role;
        const char* text;
        bool align_left;
    };
    const Case cases[] = {
        // Status strips are 11 px bands today; descenders used to land on
        // the row below and on the window border.
        {"caption in an 11 px band", Rect{20, 100, 300, 11}, ChromeTextRole::Caption, "Ready (gjpqy)", true},
        {"body in an 11 px band", Rect{20, 100, 300, 11}, ChromeTextRole::Body, "Jumping gypsy", true},
        {"body in a 16 px band", Rect{20, 100, 300, 16}, ChromeTextRole::Body, "RESOLUTION / PITCH (gy)", true},
        {"centred text wider than its box", Rect{150, 100, 40, 28}, ChromeTextRole::Body,
         "A label much wider than forty pixels", false},
        {"left text wider than its box", Rect{150, 100, 40, 28}, ChromeTextRole::Body,
         "A label much wider than forty pixels", true},
    };
    for (const Case& c : cases)
    {
        Canvas().Reset(kCanvasW, kCanvasH, kBackdrop);
        AppLabel label;
        label.bounds = c.bounds;
        label.text = c.text;
        label.role = c.role;
        label.fg_rgb = 0x00FFFFFF;
        label.align_left = c.align_left;
        Compose compose;
        label.Paint(compose);

        const duetos::u32 outside = TouchedOutside(c.bounds);
        if (outside != 0)
            std::fprintf(stderr, "%s: %u pixels drawn outside the label's bounds\n", c.what, outside);
        EXPECT_EQ(outside, 0U);
        // And it still draws something inside.
        const InkRows rows = VisibleInkRows();
        EXPECT_TRUE(rows.top >= static_cast<int>(c.bounds.y));
    }
}

void TestMetricsTable()
{
    // Step 0 below 1600 px wide, step 1 from there.
    EXPECT_EQ(UiMetricsStepForWidth(1024), 0U);
    EXPECT_EQ(UiMetricsStepForWidth(1280), 0U);
    EXPECT_EQ(UiMetricsStepForWidth(1599), 0U);
    EXPECT_EQ(UiMetricsStepForWidth(1600), 1U);
    EXPECT_EQ(UiMetricsStepForWidth(1920), 1U);

    const UiMetricsRow& small = UiMetricsForWidth(1024);
    const UiMetricsRow& large = UiMetricsForWidth(1920);
    EXPECT_EQ(small.text_heading, 16U);
    EXPECT_EQ(small.text_title, 13U);
    EXPECT_EQ(small.text_body, 13U);
    EXPECT_EQ(small.text_caption, 11U);
    EXPECT_EQ(large.text_heading, 18U);
    EXPECT_EQ(large.text_body, 14U);
    EXPECT_EQ(large.text_caption, 12U);
    EXPECT_EQ(small.control_h, 28U);
    EXPECT_EQ(large.control_h, 32U);
    EXPECT_EQ(small.row_h_menu, 28U);
    EXPECT_EQ(small.row_h_list, 32U);
    EXPECT_EQ(small.title_bar_h, 30U);
    EXPECT_EQ(small.dock_h, 44U);
    EXPECT_EQ(small.scrollbar_w, 10U);
    EXPECT_EQ(small.scrollbar_thumb_w, 6U);
    EXPECT_EQ(small.scrollbar_thumb_min, 24U);
    EXPECT_EQ(large.scrollbar_w, 12U);

    // Everything sits on the 4 px grid, and step 1 is never smaller.
    for (const UiMetricsRow& row : kUiMetricsRows)
    {
        for (const duetos::u32 v :
             {row.pad_surface, row.pad_control_x, row.gap, row.control_h, row.control_h_compact, row.row_h_menu,
              row.row_h_list, row.search_field_h, row.icon_sm, row.icon_md, row.icon_lg})
            EXPECT_EQ(v % row.grid, 0U);
    }
    EXPECT_TRUE(large.control_h >= small.control_h && large.icon_md >= small.icon_md);

    // The live accessor follows the framebuffer.
    Canvas().Reset(1024, 8, 0);
    EXPECT_EQ(UiMetrics().text_body, 13U);
    EXPECT_EQ(ChromeTextRoleHeight(ChromeTextRole::Body), 13U);
    EXPECT_EQ(ChromeTextRoleHeight(ChromeTextRole::Heading), 16U);
    EXPECT_EQ(ChromeTextRoleHeight(ChromeTextRole::Caption), 11U);
    Canvas().Reset(1920, 8, 0);
    EXPECT_EQ(UiMetrics().text_body, 14U);
    EXPECT_EQ(UiMetrics().control_h, 32U);
    // The text roles do not take the step-1 sizes yet. Settings, About and
    // System Monitor stack body lines 12 px apart, and other apps have row
    // heights of their own: 14 px text printed their lines into each other
    // at 1920x1080 (seen live). Until those layouts read their pitch from
    // the table, text is drawn at the step-0 sizes on every screen.
    EXPECT_EQ(ChromeTextRoleHeight(ChromeTextRole::Title), 13U);
    EXPECT_EQ(ChromeTextRoleHeight(ChromeTextRole::Body), 13U);
    EXPECT_EQ(ChromeTextRoleHeight(ChromeTextRole::Heading), 16U);
    EXPECT_EQ(ChromeTextRoleHeight(ChromeTextRole::Caption), 11U);
    EXPECT_EQ(ChromeTextRoleHeight(ChromeTextRole::Display), 72U);
    Canvas().Reset(kCanvasW, kCanvasH, kBackdrop);
}

bool Near(double got, double want)
{
    return got > want - 0.006 && got < want + 0.006;
}

void TestColourRoles()
{
    using ui_theme_host::WcagContrast;

    // DIRECTION section 5, one row per TrueType theme: ink on surface, bar
    // ink on menu, muted ink (alpha 166) on surface, accent on surface.
    struct Row
    {
        ThemeId id;
        double ink_on_surface;
        double bar_ink_on_menu;
        double muted_on_surface;
        double accent_on_surface;
    };
    const Row rows[] = {
        {ThemeId::Duet, 14.85, 9.18, 6.88, 9.40},           {ThemeId::DuetViolet, 14.85, 9.18, 6.88, 4.13},
        {ThemeId::DuetBlue, 14.85, 9.18, 6.88, 3.89},       {ThemeId::DuetGreen, 14.85, 9.18, 6.88, 7.88},
        {ThemeId::DuetLight, 15.02, 11.71, 5.11, 3.55},     {ThemeId::DuetAero, 15.98, 14.48, 7.17, 8.79},
        {ThemeId::DuetAeroLight, 16.74, 13.48, 5.41, 3.84},
    };
    for (const Row& row : rows)
    {
        ThemeSet(row.id);
        const Theme& t = ThemeCurrent();
        const duetos::u32 ink = UiInk(t);
        const duetos::u32 surface = UiSurface(t);
        const double got[4] = {WcagContrast(ink, surface), WcagContrast(t.taskbar_fg, t.taskbar_tab_inactive),
                               WcagContrast(UiMutedInk(ink, surface), surface),
                               WcagContrast(t.taskbar_accent, surface)};
        const double want[4] = {row.ink_on_surface, row.bar_ink_on_menu, row.muted_on_surface, row.accent_on_surface};
        for (int i = 0; i < 4; ++i)
        {
            if (!Near(got[i], want[i]))
                std::fprintf(stderr, "%s column %d: %.2f, the direction table says %.2f\n", t.name, i, got[i], want[i]);
            EXPECT_TRUE(Near(got[i], want[i]));
        }

        // What the roles promise, on every one of these themes.
        const duetos::u32 accent_text = UiAccentText(t);
        const duetos::u32 fill = UiAccentFill(t);
        const double accent_text_ratio = WcagContrast(accent_text, surface);
        const double on_fill_ratio = WcagContrast(UiOnAccent(fill), fill);
        // Violet and Blue fills carry white text at 4.23 and 4.50:1; the
        // direction has their filled buttons set in bold, for which the
        // minimum is 3:1. Every other theme reaches 4.5:1.
        const bool bold_fill = row.id == ThemeId::DuetViolet || row.id == ThemeId::DuetBlue;
        const double on_fill_min = bold_fill ? 4.2 : 4.5;
        if (accent_text_ratio < 4.5 || on_fill_ratio < on_fill_min)
            std::fprintf(stderr, "%s: accent_text %06X is %.2f:1 on the surface, text on the accent fill %.2f:1\n",
                         t.name, accent_text, accent_text_ratio, on_fill_ratio);
        EXPECT_TRUE(accent_text_ratio >= 4.5);
        EXPECT_TRUE(on_fill_ratio >= on_fill_min);
        EXPECT_TRUE(WcagContrast(UiMutedInk(ink, surface), surface) >= 4.5);
        EXPECT_TRUE(WcagContrast(UiBorderStrong(ink, surface), surface) >= 3.0);
        // Disabled text is exempt from 4.5:1 but must stay visible.
        EXPECT_TRUE(WcagContrast(UiDisabledInk(ink, surface), surface) >= 2.0);
        // Text keeps its ink on a hovered, pressed and selected row.
        EXPECT_TRUE(WcagContrast(ink, UiStateWash(t, surface, kUiHoverAlpha)) >= 7.0);
        EXPECT_TRUE(WcagContrast(ink, UiStateWash(t, surface, kUiPressedAlpha)) >= 4.5);
        EXPECT_TRUE(WcagContrast(ink, UiStateWash(t, surface, kUiSelectedAlpha)) >= 4.5);
    }

    // The four named accent_text values and what the table gives for them.
    ThemeSet(ThemeId::DuetViolet);
    EXPECT_EQ(UiAccentText(ThemeCurrent()), 0x00A78BFAU);
    EXPECT_TRUE(Near(WcagContrast(UiAccentText(ThemeCurrent()), UiSurface(ThemeCurrent())), 6.43));
    ThemeSet(ThemeId::DuetBlue);
    EXPECT_EQ(UiAccentText(ThemeCurrent()), 0x004AA3F0U);
    EXPECT_TRUE(Near(WcagContrast(UiAccentText(ThemeCurrent()), UiSurface(ThemeCurrent())), 6.49));
    ThemeSet(ThemeId::DuetLight);
    EXPECT_EQ(UiAccentText(ThemeCurrent()), 0x000A665EU);
    EXPECT_TRUE(Near(WcagContrast(UiAccentText(ThemeCurrent()), UiSurface(ThemeCurrent())), 5.88));
    // Light themes fill a button with accent_text and write on it in white.
    EXPECT_EQ(UiAccentFill(ThemeCurrent()), 0x000A665EU);
    EXPECT_EQ(UiOnAccent(UiAccentFill(ThemeCurrent())), 0x00FFFFFFU);
    EXPECT_TRUE(Near(WcagContrast(0x00FFFFFF, UiAccentFill(ThemeCurrent())), 6.83));
    ThemeSet(ThemeId::DuetAeroLight);
    EXPECT_EQ(UiAccentText(ThemeCurrent()), 0x000369A1U);
    EXPECT_TRUE(Near(WcagContrast(UiAccentText(ThemeCurrent()), UiSurface(ThemeCurrent())), 5.56));
    EXPECT_TRUE(Near(WcagContrast(0x00FFFFFF, UiAccentFill(ThemeCurrent())), 5.93));
    // The others reuse their accent, and Duet's teal carries dark text.
    ThemeSet(ThemeId::Duet);
    EXPECT_EQ(UiAccentText(ThemeCurrent()), ThemeCurrent().taskbar_accent & 0x00FFFFFFU);
    EXPECT_EQ(UiOnAccent(UiAccentFill(ThemeCurrent())), 0x000B0E13U);
    EXPECT_TRUE(Near(WcagContrast(0x000B0E13, ThemeCurrent().taskbar_accent), 10.38));
}

void TestStatesMotionCorners()
{
    EXPECT_EQ(kUiHoverAlpha, 32);
    EXPECT_EQ(kUiPressedAlpha, 56);
    EXPECT_EQ(kUiSelectedAlpha, 72);
    EXPECT_EQ(kUiMutedAlpha, 166);
    EXPECT_EQ(kUiDisabledAlpha, 96);

    // Ease-out: 17 entries, 0..256, rising, fast first.
    EXPECT_EQ(kEaseOut16[0], 0);
    EXPECT_EQ(kEaseOut16[16], 256);
    for (int i = 1; i < 17; ++i)
        EXPECT_TRUE(kEaseOut16[i] >= kEaseOut16[i - 1]);
    EXPECT_TRUE(kEaseOut16[8] > 128);
    EXPECT_EQ(UiEaseOut(0), 0U);
    EXPECT_EQ(UiEaseOut(256), 256U);
    EXPECT_EQ(UiEaseOut(9999), 256U);
    duetos::u32 last = 0;
    for (duetos::u32 t = 0; t <= 256; ++t)
    {
        EXPECT_TRUE(UiEaseOut(t) >= last);
        last = UiEaseOut(t);
    }
    EXPECT_EQ(UiEaseOut(16), 45U);
    EXPECT_EQ(UiEaseOut(8), 22U); // halfway between entries 0 and 1

    // CornerSafeInset agrees with the rounded rectangle it protects: at
    // that inset the pixel is inside the shape, one pixel earlier it is
    // not (or the inset is 0).
    for (const duetos::u32 radius : {0U, 1U, 4U, 6U, 8U, 10U, 12U, 20U})
    {
        for (duetos::u32 row = 0; row < radius + 3U; ++row)
        {
            const duetos::u32 inset = CornerSafeInset(radius, row);
            EXPECT_TRUE(ui_theme_host::InRoundRect(inset, row, 0, 0, 200, 100, radius));
            if (inset > 0)
                EXPECT_FALSE(ui_theme_host::InRoundRect(inset - 1, row, 0, 0, 200, 100, radius));
        }
        EXPECT_EQ(CornerSafeInset(radius, radius), 0U);
    }
    EXPECT_EQ(CornerSafeInset(8, 0), 5U);
}

} // namespace

int main()
{
    // Duet is a TrueType theme; the chrome faces are the shipped ones.
    ThemeSet(ThemeId::Duet);
    ASSERT_TRUE(ThemeCurrent().font_kind == Theme::FontKind::Ttf);

    static std::vector<duetos::u8> regular_bytes = ReadFile(DUETOS_SOURCE_DIR "/userland/assets/fonts/duet-chrome.ttf");
    ASSERT_TRUE(!regular_bytes.empty());
    auto regular = TtfLoad(regular_bytes.data(), static_cast<duetos::u32>(regular_bytes.size()));
    ASSERT_TRUE(regular.has_value());
    static TtfFont regular_font = regular.value();
    TtfChromeFontSet(&regular_font);

    // 1024 px wide: the small row of the metrics table (13 px body text).
    Canvas().Reset(kCanvasW, kCanvasH, kBackdrop);

    TestLabelCapitalBand();
    TestButtonCapitalBand();
    TestButtonLabelThatDoesNotFit();
    TestLabelStaysInsideItsBand();
    TestMetricsTable();
    TestColourRoles();
    TestStatesMotionCorners();

    return ::duetos_host_test::finish_main("tests/host/test_ui_metrics.cpp");
}
