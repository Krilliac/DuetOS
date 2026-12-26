// tests/host/test_scrollbar_theme.cpp
//
// Scrollbars follow the theme (kernel/drivers/video/scrollbar.cpp and
// app_widgets/app_scrollbar.cpp, one painter for both).
//
// Painted into a framebuffer made of memory, over each theme's own window
// surface, with the real theme tables:
//   - no fixed grey track: on a light theme the bar's background is the
//     surface, not 0x00606878;
//   - the thumb reads against what is beside it (at least 3:1);
//   - the thumb is a pill: the corner of its box and the inset beside it
//     keep the surface colour;
//   - the shared primitive and the widget draw the same bar;
//   - the bitmap themes keep the square slab they always had.

#include "host_test_helper.h"

#include "ui_theme_host.h"

#include "drivers/video/app_widgets/app_palette.h"
#include "drivers/video/app_widgets/app_scrollbar.h"
#include "drivers/video/app_widgets/app_widget_math.h"
#include "drivers/video/scrollbar.h"
#include "drivers/video/ui_metrics.h"

#include <cstdio>

namespace
{

using namespace duetos::drivers::video;
using namespace duetos::drivers::video::app_widgets;
using ui_theme_host::Canvas;
using ui_theme_host::WcagContrast;

constexpr duetos::u32 kCanvasW = 1024;
constexpr duetos::u32 kCanvasH = 300;
constexpr duetos::u32 kBarX = 100;
constexpr duetos::u32 kBarY = 20;
constexpr duetos::u32 kBarW = 10;
constexpr duetos::u32 kBarH = 200;
constexpr duetos::u32 kLegacyTrack = 0x00606878;

constexpr ScrollbarState kState{100, 25, 30};

duetos::u32 Surface()
{
    return ThemeCurrent().role_client[static_cast<duetos::u32>(ThemeRole::Settings)] & 0x00FFFFFFU;
}

struct BarSample
{
    duetos::u32 track;      // middle of the bar, above the thumb
    duetos::u32 thumb;      // middle of the thumb
    duetos::u32 box_corner; // top-left pixel of the thumb's box
    duetos::u32 edge;       // bar's first column, beside the thumb's middle
};

BarSample PaintShared()
{
    Canvas().Reset(kCanvasW, kCanvasH, Surface());
    ScrollbarPaint(kBarX, kBarY, kBarW, kBarH, kState);
    const duetos::u32 thumb_y = kBarY + ScrollbarThumbY(kBarH, kState);
    const duetos::u32 thumb_h = ScrollbarThumbH(kBarH, kState);
    EXPECT_TRUE(thumb_y > kBarY + 4); // there is track above the thumb
    // The first column that holds thumb ink in the thumb's middle row.
    duetos::u32 first_ink = kBarX;
    const duetos::u32 mid_row = thumb_y + thumb_h / 2;
    const duetos::u32 track = Canvas().At(kBarX + kBarW / 2, kBarY + 2);
    while (first_ink < kBarX + kBarW && Canvas().At(first_ink, mid_row) == track)
        ++first_ink;
    BarSample s{};
    s.track = track;
    s.thumb = Canvas().At(kBarX + kBarW / 2, mid_row);
    s.box_corner = Canvas().At(first_ink < kBarX + kBarW ? first_ink : kBarX, thumb_y);
    s.edge = Canvas().At(kBarX, mid_row);
    return s;
}

BarSample PaintWidget()
{
    Canvas().Reset(kCanvasW, kCanvasH, Surface());
    AppScrollbar bar;
    bar.bounds = Rect{kBarX, kBarY, kBarW, kBarH};
    bar.content_size = 1000;
    bar.viewport_size = 250;
    bar.scroll_offset = 300;
    Compose compose;
    bar.Paint(compose);
    const AppScrollbarMetrics m = ComputeAppScrollbarMetrics(kBarH, 1000, 250, 300);
    EXPECT_TRUE(m.thumb_visible);
    BarSample s{};
    s.track = Canvas().At(kBarX + kBarW / 2, kBarY + 2);
    s.thumb = Canvas().At(kBarX + kBarW / 2, kBarY + m.thumb_offset + m.thumb_extent / 2);
    s.edge = Canvas().At(kBarX, kBarY + m.thumb_offset + m.thumb_extent / 2);
    s.box_corner = s.edge;
    return s;
}

// Rows of thumb in the bar's middle column, for a list far longer than the
// view (the proportional length would be a fraction of a pixel).
constexpr duetos::u32 kLongTotal = 100000;
constexpr duetos::u32 kLongVisible = 10;

duetos::u32 ThumbRows()
{
    duetos::u32 rows = 0;
    for (duetos::u32 y = kBarY; y < kBarY + kBarH; ++y)
    {
        if (Canvas().At(kBarX + kBarW / 2, y) != Surface())
            ++rows;
    }
    return rows;
}

duetos::u32 LongListThumbRowsShared()
{
    Canvas().Reset(kCanvasW, kCanvasH, Surface());
    ScrollbarPaint(kBarX, kBarY, kBarW, kBarH, ScrollbarState{kLongTotal, kLongVisible, 0});
    return ThumbRows();
}

duetos::u32 LongListThumbRowsWidget()
{
    Canvas().Reset(kCanvasW, kCanvasH, Surface());
    AppScrollbar bar;
    bar.bounds = Rect{kBarX, kBarY, kBarW, kBarH};
    bar.content_size = kLongTotal;
    bar.viewport_size = kLongVisible;
    bar.scroll_offset = 0;
    Compose compose;
    bar.Paint(compose);
    return ThumbRows();
}

} // namespace

int main()
{
    struct ThemeCase
    {
        ThemeId id;
        const char* name;
        bool light;
    };
    const ThemeCase main_themes[] = {
        {ThemeId::Duet, "Duet", false},
        {ThemeId::DuetLight, "Duet Light", true},
        {ThemeId::DuetAero, "Duet Aero", false},
        {ThemeId::DuetAeroLight, "Duet Aero Light", true},
    };

    for (const ThemeCase& tc : main_themes)
    {
        ThemeSet(tc.id);
        const BarSample shared = PaintShared();
        const BarSample widget = PaintWidget();

        if (tc.light)
        {
            // A dark slab beside white content is the defect.
            if (shared.track == kLegacyTrack)
                std::fprintf(stderr, "%s: track is still the fixed grey 0x00606878\n", tc.name);
            EXPECT_NE(shared.track, kLegacyTrack);
        }
        // No track fill at all: the surface shows through.
        EXPECT_EQ(shared.track, Surface());
        EXPECT_EQ(widget.track, Surface());

        const double contrast = WcagContrast(shared.thumb, shared.track);
        if (contrast < 3.0)
            std::fprintf(stderr, "%s: thumb %06X on track %06X is %.2f:1, needs 3:1\n", tc.name, shared.thumb,
                         shared.track, contrast);
        EXPECT_TRUE(contrast >= 3.0);
        // The same thumb over a zebra row, with room for antialiased edges.
        const Theme& theme = ThemeCurrent();
        const duetos::u32 row = AppPaletteMake(UiSurface(theme), theme.taskbar_accent, theme.accent_peer, true).wash;
        EXPECT_TRUE(WcagContrast(BlendOver(row, UiInk(theme), kUiScrollThumbAlpha), row) >= 3.3);

        // Pill, inset from the bar's edge.
        if (shared.box_corner != shared.track)
            std::fprintf(stderr, "%s: the thumb box's corner pixel is %06X, not the track's %06X (square thumb)\n",
                         tc.name, shared.box_corner, shared.track);
        EXPECT_EQ(shared.box_corner, shared.track);
        EXPECT_EQ(shared.edge, shared.track);

        // One painter: the widget's bar is the same colours.
        EXPECT_EQ(widget.thumb, shared.thumb);
        EXPECT_EQ(widget.edge, shared.track);

        // One geometry: a very long list leaves a pill of the table's
        // minimum length from either entry point, not an 8 px dot.
        const duetos::u32 min_rows = UiMetrics().scrollbar_thumb_min;
        EXPECT_TRUE(min_rows >= 24U);
        const duetos::u32 shared_rows = LongListThumbRowsShared();
        const duetos::u32 widget_rows = LongListThumbRowsWidget();
        if (shared_rows < min_rows || widget_rows != shared_rows)
            std::fprintf(stderr, "%s: long list thumb is %u px (ScrollbarPaint) and %u px (AppScrollbar), minimum %u\n",
                         tc.name, shared_rows, widget_rows, min_rows);
        EXPECT_TRUE(shared_rows >= min_rows);
        EXPECT_EQ(widget_rows, shared_rows);
    }

    // Bitmap themes keep their look exactly: square accent slab with a
    // dark outline on the fixed grey track.
    for (const ThemeId id : {ThemeId::Classic, ThemeId::Slate10, ThemeId::Amber, ThemeId::DuetClassic})
    {
        ThemeSet(id);
        const BarSample shared = PaintShared();
        EXPECT_EQ(shared.track, kLegacyTrack);
        EXPECT_EQ(shared.thumb, ThemeCurrent().taskbar_accent & 0x00FFFFFFU);
        EXPECT_EQ(shared.edge, 0x00202830U);
    }

    return ::duetos_host_test::finish_main("tests/host/test_scrollbar_theme.cpp");
}
