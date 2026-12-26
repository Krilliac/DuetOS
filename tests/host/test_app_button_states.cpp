// tests/host/test_app_button_states.cpp
//
// Hover and pressed fills of the shared app key
// (kernel/drivers/video/app_widgets/app_button.cpp), with the real theme
// tables.
//
// On the TrueType themes a hovered key is the accent at the UI metrics
// table's hover alpha over the key's own fill, and a pressed key the same at
// the pressed alpha (ui_metrics.h, "states"). The old hover was white at 7 %
// over the sunken key fill, which came out as the toolbar's own colour: the
// key lost its shape under the pointer.

#include "host_test_helper.h"

#include "ui_theme_host.h"

#include "drivers/video/app_widgets/app_button.h"
#include "drivers/video/app_widgets/app_palette.h"
#include "drivers/video/ttf.h"
#include "drivers/video/ui_metrics.h"

#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace duetos::drivers::video
{
// Bitmap-theme keys cast a soft shadow; nothing here looks at it.
void RenderSoftShadow(i32, i32, u32, u32, u32, u8, u32) {}
} // namespace duetos::drivers::video

namespace
{

using namespace duetos::drivers::video;
using namespace duetos::drivers::video::app_widgets;
using ui_theme_host::Canvas;
using ui_theme_host::WcagContrast;

constexpr duetos::u32 kBackdrop = 0x00123456;

// Fill of a key in the given state: the pixel in its middle. `bg_rgb` 0 is
// the theme's default key.
duetos::u32 KeyFill(WidgetStateFlags flags, duetos::u32 bg_rgb)
{
    Canvas().Reset(400, 200, kBackdrop);
    AppButton key;
    key.bounds = Rect{100, 50, 80, 28};
    key.label = "";
    key.bg_rgb = bg_rgb;
    key.state.flags = flags;
    Compose compose;
    key.Paint(compose);
    return Canvas().At(140, 64);
}

// A key with a label, as it was painted: its fill and the ink the label got.
struct KeyPaint
{
    duetos::u32 fill;
    duetos::u32 ink;
};

KeyPaint PaintKey(WidgetStateFlags flags, duetos::u32 bg_rgb, duetos::u32 fg_rgb)
{
    Canvas().Reset(400, 200, kBackdrop);
    ui_theme_host::TextDraws().clear();
    AppButton key;
    key.bounds = Rect{100, 50, 80, 28};
    key.label = "Open";
    key.bg_rgb = bg_rgb;
    key.fg_rgb = fg_rgb;
    key.state.flags = flags;
    Compose compose;
    key.Paint(compose);
    const duetos::u32 fill = Canvas().At(104, 54); // inside the border, beside the text
    return {fill, ui_theme_host::TextDraws().empty() ? fill : ui_theme_host::TextDraws().back().fg};
}

// First and last column with ink of a key 58 px wide at x = 100 with this
// label. The key's fill is flat, so ink is every pixel that differs from it.
struct InkColumns
{
    duetos::u32 first = 0xFFFFFFFFU;
    duetos::u32 last = 0;
};

InkColumns LabelColumns(const char* label)
{
    constexpr duetos::u32 kFill = 0x00405060;
    Canvas().Reset(400, 200, kFill); // the same outside the key, to see an overrun
    AppButton key;
    key.bounds = Rect{100, 50, 58, 22};
    key.label = label;
    key.bg_rgb = kFill;
    key.fg_rgb = 0x00FFFFFF;
    Compose compose;
    key.Paint(compose);
    InkColumns ink;
    for (duetos::u32 y = 54; y < 68; ++y) // inside the bitmap themes' border
        for (duetos::u32 x = 0; x < 400; ++x)
            if (Canvas().At(x, y) != kFill && x != 100 && x != 157)
            {
                ink.first = (x < ink.first) ? x : ink.first;
                ink.last = (x > ink.last) ? x : ink.last;
            }
    return ink;
}

// Notes put "Open File" on a 58 px key: 55 px of text at body size, 72 px in
// 8x8 cells.
void TestALongLabelStaysInsideItsKey()
{
    ThemeSet(ThemeId::Classic);
    const InkColumns bitmap = LabelColumns("Open File");
    EXPECT_TRUE(bitmap.first >= 100 && bitmap.first < 158);
    EXPECT_TRUE(bitmap.last < 158);
    // Seven cells fit; a word that fits is not cut.
    const InkColumns whole = LabelColumns("REFRESH");
    EXPECT_EQ(whole.last + 1 - whole.first, 56U);
    // A key made for its word shows all of it, and is never under the minimum.
    EXPECT_EQ(AppButtonWidthFor("Open File", ChromeTextWeight::Regular, 58), 72U + 2U * UiMetrics().pad_control_x);
    EXPECT_EQ(AppButtonWidthFor("NEW", ChromeTextWeight::Regular, 58), 58U);
    EXPECT_EQ(AppButtonWidthFor("", ChromeTextWeight::Regular, 58), 58U);

    std::ifstream in(std::string(DUETOS_SOURCE_DIR) + "/userland/assets/fonts/duet-chrome.ttf", std::ios::binary);
    const std::vector<duetos::u8> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    EXPECT_FALSE(bytes.empty());
    const auto font = TtfLoad(bytes.data(), static_cast<duetos::u32>(bytes.size()));
    EXPECT_TRUE(font.has_value());
    if (!font.has_value())
        return;
    const TtfFont face = font.value();
    TtfChromeFontSet(&face);
    ThemeSet(ThemeId::Duet);
    const InkColumns ttf = LabelColumns("Open File");
    std::fprintf(stderr, "Open File on a key at 100..157: ink %u..%u\n", ttf.first, ttf.last);
    EXPECT_TRUE(ttf.first >= 100 + UiMetrics().grid && ttf.first < 158);
    EXPECT_TRUE(ttf.last < 158 - UiMetrics().grid);
    // The four Notes keys fit its 380 px window on both kinds of theme.
    for (const ThemeId id : {ThemeId::Duet, ThemeId::Classic})
    {
        ThemeSet(id);
        duetos::u32 total = 2U * 6U + 3U * 6U;
        for (const char* label : {"NEW", "Open File", "Save File", "FIND"})
            total += AppButtonWidthFor(label, ChromeTextWeight::Regular, 58);
        EXPECT_TRUE(total <= 378U);
    }
    TtfChromeFontSet(nullptr);
}

} // namespace

int main()
{
    TestALongLabelStaysInsideItsKey();

    struct ThemeCase
    {
        ThemeId id;
        const char* name;
    };
    const ThemeCase aurora_themes[] = {
        {ThemeId::Duet, "Duet"},
        {ThemeId::DuetLight, "Duet Light"},
        {ThemeId::DuetAero, "Duet Aero"},
        {ThemeId::DuetAeroLight, "Duet Aero Light"},
    };

    for (const ThemeCase& tc : aurora_themes)
    {
        ThemeSet(tc.id);
        const Theme& theme = ThemeCurrent();
        const AppPalette pal = AppPaletteFor(theme.role_client[0]);

        const duetos::u32 rest = KeyFill(WidgetStateFlags::None, 0);
        const duetos::u32 hover = KeyFill(WidgetStateFlags::Hover, 0);
        const duetos::u32 pressed = KeyFill(WidgetStateFlags::Pressed, 0);
        EXPECT_EQ(rest, pal.recess);

        const duetos::u32 want_hover = UiStateWash(theme, pal.recess, kUiHoverAlpha);
        const duetos::u32 want_pressed = UiStateWash(theme, pal.recess, kUiPressedAlpha);
        if (hover != want_hover || pressed != want_pressed)
            std::fprintf(stderr, "%s: key %06X hovers as %06X (want %06X), pressed %06X (want %06X); bar is %06X\n",
                         tc.name, rest, hover, want_hover, pressed, want_pressed, pal.wash);
        EXPECT_EQ(hover, want_hover);
        EXPECT_EQ(pressed, want_pressed);

        // The states can be told from the key at rest, from each other and
        // from the toolbar the key sits on.
        EXPECT_NE(hover, rest);
        EXPECT_NE(pressed, hover);
        EXPECT_NE(hover, pal.wash);
        // Hover never changes the text colour, so the label must still read.
        EXPECT_TRUE(WcagContrast(pal.ink_2, hover) >= 4.5);
        EXPECT_TRUE(WcagContrast(pal.ink_2, pressed) >= 4.5);

        // The selected key: the accent as text on its own wash at rest, the
        // body's ink once the state wash darkens the fill under it. That is
        // how Files paints the active view (ApplyFilesPalette).
        EXPECT_TRUE(WcagContrast(UiAccentText(theme), pal.sel) >= 4.5);
        EXPECT_TRUE(WcagContrast(pal.ink, KeyFill(WidgetStateFlags::Hover, pal.sel)) >= 4.5);
        EXPECT_TRUE(WcagContrast(pal.ink, KeyFill(WidgetStateFlags::Pressed, pal.sel)) >= 4.5);

        // A key that is already the accent would not change under an accent
        // wash; it still has to answer the pointer.
        const duetos::u32 accent = theme.taskbar_accent & 0x00FFFFFFU;
        EXPECT_EQ(KeyFill(WidgetStateFlags::None, accent), accent);
        EXPECT_NE(KeyFill(WidgetStateFlags::Hover, accent), accent);
        EXPECT_NE(KeyFill(WidgetStateFlags::Pressed, accent), accent);
    }

    // Bitmap themes keep their look: lighter on hover, darker when pressed.
    ThemeSet(ThemeId::Classic);
    const duetos::u32 base = 0x00405060;
    EXPECT_EQ(KeyFill(WidgetStateFlags::None, base), base);
    EXPECT_EQ(KeyFill(WidgetStateFlags::Hover, base), base | 0x00202020U);
    EXPECT_EQ(KeyFill(WidgetStateFlags::Pressed, base), base & 0x00C0C0C0U);

    // High Contrast: a label reads on its own key, whatever ink the app asked
    // for. Notes asked for the toolbar's ink, near white, and got the default
    // key in the title bar's yellow under it: 1.1:1.
    ThemeSet(ThemeId::HighContrast);
    const duetos::u32 hc_fills[] = {0U, 0x00B03A3AU, 0x00C8C8C8U, 0x00101010U};
    const duetos::u32 hc_inks[] = {0x00FFFFFFU, kAppInkDark, kAppInkLight, 0x00101828U};
    const WidgetStateFlags hc_states[] = {WidgetStateFlags::None, WidgetStateFlags::Hover, WidgetStateFlags::Pressed};
    for (const duetos::u32 fill : hc_fills)
    {
        for (const duetos::u32 ink : hc_inks)
        {
            for (const WidgetStateFlags state : hc_states)
            {
                const KeyPaint key = PaintKey(state, fill, ink);
                const double contrast = WcagContrast(key.ink, key.fill);
                if (contrast < 4.5)
                    std::fprintf(stderr, "High Contrast key %06X, asked ink %06X: label %06X on %06X is %.2f:1\n", fill,
                                 ink, key.ink, key.fill, contrast);
                EXPECT_TRUE(contrast >= 4.5);
            }
        }
    }
    // The other bitmap themes keep the ink the app chose.
    ThemeSet(ThemeId::Classic);
    EXPECT_EQ(PaintKey(WidgetStateFlags::None, 0x00405060U, 0x00ABCDEFU).ink, 0x00ABCDEFU);

    return ::duetos_host_test::finish_main("tests/host/test_app_button_states.cpp");
}
