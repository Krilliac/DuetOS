// Every piece of the Quick Launcher can be read, on all twelve themes
// (lane fx-toolbar-launcher, picture review of 2026-12-21).
//
// QuickLauncherRender and its helpers are lifted out of quick_launcher.cpp
// and run against a recorder: every text draw arrives with the ink and the
// fill it is drawn on, every fill, outline, shadow and icon is listed. The
// palettes are theme.cpp's own. Text is measured at 8 px per character, the
// widest case (the 8x8 font of the bitmap themes).
//
// Properties, per theme:
//   - every text reaches 4.5:1 on its fill: the selected row's title and its
//     right-hand text on the row fill (white on yellow was 1.07:1 on High
//     Contrast), muted text on the panel and in the search field,
//   - the selected row's marker bar reaches 3:1 on a solid accent row,
//   - a row starts with a 16 px icon in the row's ink, never a text tag,
//   - the field's outline and magnifier reach 3:1 on the field,
//   - the hint is whole, plain words, and starts right of the caret,
//   - the result count is not shown twice and the footer is no key legend,
//   - a bitmap theme casts no shadow; a glass theme casts one soft shadow
//     from the panel's own rect and radius,
//   - the wash painted on a glass row, blended over the panel, is the fill
//     its text is given, on the selected row and on a hovered one,
//   - a TTF theme with tactility off (solid accent row) reads as well,
//   - the footer says what Enter does to the selected row, and says nothing
//     when there is no row.
//
// Ratios are WCAG 2.x, rounded to two decimals as in DIRECTION.md (white on
// Slate 10's #0078D7 is 4.499).

#include "host_test_helper.h"

#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/chrome_text_layout.h"
#include "drivers/video/duet_start_menu_core.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/quick_launcher_index.h"
#include "drivers/video/shadow.h"
#include "drivers/video/shell_icons.h"
#include "drivers/video/theme.h"
#if __has_include("drivers/video/quick_launcher_ink.h")
#include "drivers/video/quick_launcher_ink.h"
#endif

#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace
{

using duetos::i32;
using duetos::u32;
using duetos::u8;

constexpr u32 kScreenW = 1024;
constexpr u32 kScreenH = 768;

struct TextDraw
{
    std::string text;
    u32 x, y, fg, bg;
};
struct Box
{
    u32 x, y, w, h, rgb;
};
struct ShadowCall
{
    i32 x, y;
    u32 w, h, blur, opacity, corner;
    i32 offset_y;
    bool soft; // false: the hard FramebufferDropShadow
};
struct IconDraw
{
    u32 x, y, size, ink;
};
struct Blend
{
    u32 x, y, w, h, argb;
};

std::vector<TextDraw> g_text;
std::vector<Box> g_fills;    // opaque fills
std::vector<Box> g_outlines; // rect and round-rect outlines
std::vector<ShadowCall> g_shadows;
std::vector<IconDraw> g_icons;
std::vector<u32> g_circles;   // colours of circle outlines (the magnifier)
std::vector<Blend> g_blends;  // translucent round-rect washes, alpha in the top byte
bool g_tactility_off = false; // the user's "reduce effects" override

void ResetRecords()
{
    g_text.clear();
    g_fills.clear();
    g_outlines.clear();
    g_shadows.clear();
    g_icons.clear();
    g_circles.clear();
    g_blends.clear();
}

} // namespace

namespace duetos::drivers::video
{

bool FramebufferAvailable()
{
    return true;
}

FramebufferInfo FramebufferGet()
{
    FramebufferInfo info{};
    info.width = kScreenW;
    info.height = kScreenH;
    info.pitch = kScreenW * 4u;
    info.bpp = 32;
    return info;
}

void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32 rgb)
{
    g_fills.push_back({x, y, w, h, rgb & 0x00FFFFFFu});
}

void FramebufferFillRoundRect(u32 x, u32 y, u32 w, u32 h, u32 /*radius*/, u32 rgb)
{
    g_fills.push_back({x, y, w, h, rgb & 0x00FFFFFFu});
}

void FramebufferDrawRect(u32 x, u32 y, u32 w, u32 h, u32 rgb, u32 /*thickness*/)
{
    g_outlines.push_back({x, y, w, h, rgb & 0x00FFFFFFu});
}

void FramebufferDrawRoundRect(u32 x, u32 y, u32 w, u32 h, u32 /*radius*/, u32 rgb)
{
    g_outlines.push_back({x, y, w, h, rgb & 0x00FFFFFFu});
}

void FramebufferDrawCircle(i32 /*cx*/, i32 /*cy*/, u32 /*radius*/, u32 rgb)
{
    g_circles.push_back(rgb & 0x00FFFFFFu);
}

// A translucent wash is recorded with its alpha: the text drawn on it is
// handed a resolved fill, and the two must be the same colour. Lines and the
// glass backdrop carry no claim here.
void FramebufferBlendRoundRect(u32 x, u32 y, u32 w, u32 h, u32 /*radius*/, u32 argb)
{
    g_blends.push_back({x, y, w, h, argb});
}
void FramebufferDrawLine(i32 /*x0*/, i32 /*y0*/, i32 /*x1*/, i32 /*y1*/, u32 /*rgb*/) {}
bool FramebufferApplyBackdropBlur(u32 /*x*/, u32 /*y*/, u32 /*w*/, u32 /*h*/, u32 /*radius*/, u32 /*passes*/,
                                  u32 /*tint_argb*/, u32 /*corner_radius*/)
{
    return true;
}

void FramebufferDropShadow(u32 x, u32 y, u32 w, u32 h, u32 depth, u8 start_alpha)
{
    g_shadows.push_back({static_cast<i32>(x), static_cast<i32>(y), w, h, depth, start_alpha, 0u, 0, false});
}

void RenderSoftShadow(i32 x, i32 y, u32 w, u32 h, u32 radius, u8 opacity, u32 /*colour*/)
{
    g_shadows.push_back({x, y, w, h, radius, opacity, 0u, 0, true});
}

void RenderSoftShadowRounded(i32 x, i32 y, u32 w, u32 h, u32 radius, u8 opacity, u32 /*colour*/, u32 corner_radius)
{
    g_shadows.push_back({x, y, w, h, radius, opacity, corner_radius, 0, true});
}

void RenderShadowProfile(i32 x, i32 y, u32 w, u32 h, const ShadowProfile& profile, u8 theme_intensity,
                         u32 /*stroke_colour*/) noexcept
{
    const u32 opacity = (static_cast<u32>(profile.opacity) * theme_intensity + 127u) / 255u;
    g_shadows.push_back({x, y, w, h, profile.radius, opacity, profile.corner_radius, profile.offset_y, true});
}

void ShellIconDraw(ShellIconId /*icon*/, u32 x, u32 y, u32 size, u32 ink)
{
    g_icons.push_back({x, y, size, ink & 0x00FFFFFFu});
}

// 8 px per character for every role and weight: the widest font the launcher
// has to fit.
u32 ChromeTextMeasure(ChromeTextRole /*role*/, const char* text, ChromeTextWeight /*weight*/)
{
    return (text == nullptr) ? 0u : static_cast<u32>(std::strlen(text)) * 8u;
}

u32 ChromeTextRoleHeight(ChromeTextRole /*role*/)
{
    return 8u;
}

u32 ChromeTextCenterY(ChromeTextRole /*role*/, u32 box_y, u32 box_h)
{
    return box_y + ((box_h > 8u) ? (box_h - 8u) / 2u : 0u);
}

void ChromeTextDraw(ChromeTextRole /*role*/, u32 x, u32 y, const char* text, u32 fg, u32 bg,
                    ChromeTextWeight /*weight*/)
{
    if (text != nullptr && text[0] != '\0')
    {
        g_text.push_back({text, x, y, fg & 0x00FFFFFFu, bg & 0x00FFFFFFu});
    }
}

// The kernel's clipping rule: a string wider than max_w is shortened and
// ends in "..".
void ChromeTextDrawClipped(ChromeTextRole role, u32 x, u32 y, u32 max_w, const char* text, u32 fg, u32 bg,
                           ChromeTextWeight weight)
{
    if (text == nullptr || text[0] == '\0')
    {
        return;
    }
    std::string s = text;
    if (s.size() * 8u > max_w)
    {
        const size_t keep = (max_w / 8u > 2u) ? (max_w / 8u - 2u) : 0u;
        if (keep == 0u)
        {
            return;
        }
        s = s.substr(0, keep) + "..";
    }
    ChromeTextDraw(role, x, y, s.c_str(), fg, bg, weight);
}

namespace
{

// The twelve palettes, the kThemes table and g_current, as theme.cpp has them.
#include "qli_theme_tables.inc"

// Launcher state and the file-local helpers of quick_launcher.cpp. A helper
// the tree no longer has lifts as an empty fragment.
constinit QuickLauncherCoreState g_launcher{};
#include "qli_is_light.inc"
#include "qli_format_uint.inc"
#include "qli_append_str.inc"
#include "qli_draw_clipped.inc"
#include "qli_fill_panel.inc"
#include "qli_draw_outline.inc"
#include "qli_kind_tag.inc"
#include "qli_enter_hint.inc"

} // namespace

const Theme& ThemeCurrent()
{
    return *kThemes[static_cast<u32>(g_current)];
}

ThemeId ThemeCurrentId()
{
    return g_current;
}

bool ThemeTactilityEffective()
{
    return !g_tactility_off && ThemeCurrent().tactility_enabled;
}

u8 ThemeIntensityEffective(u8 raw)
{
    return raw;
}

#include "qli_render.inc"

} // namespace duetos::drivers::video

namespace
{

using namespace duetos::drivers::video;

double Linear(u32 c8)
{
    const double c = static_cast<double>(c8) / 255.0;
    return (c <= 0.04045) ? c / 12.92 : std::pow((c + 0.055) / 1.055, 2.4);
}

double Luminance(u32 rgb)
{
    return 0.2126 * Linear((rgb >> 16) & 0xFFu) + 0.7152 * Linear((rgb >> 8) & 0xFFu) + 0.0722 * Linear(rgb & 0xFFu);
}

// WCAG contrast ratio times 100, rounded: 450 is 4.50:1.
long Ratio100(u32 a, u32 b)
{
    double hi = Luminance(a);
    double lo = Luminance(b);
    if (hi < lo)
    {
        const double t = hi;
        hi = lo;
        lo = t;
    }
    return std::lround((hi + 0.05) / (lo + 0.05) * 100.0);
}

const char* g_theme_name = "";

void Need(bool ok, const char* what, const char* detail, long ratio100)
{
    if (!ok)
    {
        std::fprintf(stderr, "theme %s: %s [%s] %ld.%02ld:1\n", g_theme_name, what, detail, ratio100 / 100,
                     ratio100 % 100);
    }
    EXPECT_TRUE(ok);
}

void OpenLauncher(ThemeId id, const char* query)
{
    g_current = id;
    g_theme_name = ThemeCurrent().name;
    ResetRecords();
    g_launcher = QuickLauncherCoreState{};
    g_launcher.ResetCatalog();
    (void)g_launcher.AddWindowEntry("Quarterly report", 0x2001u, false, false); // a minimized window
    g_launcher.AddCommandPaletteExtras();
    g_launcher.FinalizeOpen();
    if (query != nullptr)
    {
        g_launcher.SetQuery(query);
    }
    QuickLauncherRender();
}

// Every text the launcher drew can be read on the fill it was given.
u32 CheckEveryText()
{
    for (const TextDraw& t : g_text)
    {
        const long r = Ratio100(t.fg, t.bg);
        Need(r >= 450, "text under 4.5:1", t.text.c_str(), r);
    }
    return static_cast<u32>(g_text.size());
}

const TextDraw* FindText(const char* text, u32 y0, u32 y1)
{
    for (const TextDraw& t : g_text)
    {
        if (t.y >= y0 && t.y < y1 && (text == nullptr || t.text == text))
        {
            return &t;
        }
    }
    return nullptr;
}

bool AnyTextContains(const char* needle)
{
    for (const TextDraw& t : g_text)
    {
        if (t.text.find(needle) != std::string::npos)
        {
            return true;
        }
    }
    return false;
}

// The colour of the bare panel, as the footer's range text is given it.
u32 PanelColour()
{
    for (const TextDraw& t : g_text)
    {
        if (t.text.find(" of ") != std::string::npos)
        {
            return t.bg;
        }
    }
    EXPECT_TRUE(false);
    return 0u;
}

// The wash painted across row `row_y`, blended over the panel: the fill the
// row's text really stands on. False when no such wash was painted.
bool RowWash(const QuickLauncherLayout& l, u32 row_y, u32* out_rgb)
{
    for (const Blend& b : g_blends)
    {
        if (b.w == l.list_w && b.y >= row_y && b.y + b.h <= row_y + l.row_h)
        {
            *out_rgb = BlendOver(PanelColour(), b.argb & 0x00FFFFFFu, static_cast<u8>(b.argb >> 24));
            return true;
        }
    }
    return false;
}

// The selected row: title and right-hand text in one ink on the fill that is
// really painted (a solid accent row, or an accent wash on glass), and a
// marker bar that shows on it.
void CheckSelectedRow(const QuickLauncherLayout& l, const TextDraw& title, const TextDraw& sub, bool solid)
{
    const u32 sel_y = l.list_y + (g_launcher.SelectedIndex() - g_launcher.ScrollOffset()) * l.row_h;
    Need(sub.fg == title.fg, "selected row: right-hand text is not the row's ink", sub.text.c_str(),
         Ratio100(sub.fg, sub.bg));
    EXPECT_EQ(sub.bg, title.bg);

    bool fill_found = false;
    bool marker_found = false;
    for (const Box& f : g_fills)
    {
        const bool in_row = f.y >= sel_y && f.y + f.h <= sel_y + l.row_h;
        if (in_row && f.w == l.list_w && f.rgb == title.bg)
        {
            fill_found = true;
        }
        if (in_row && f.w == 3u)
        {
            marker_found = true;
            const long r = Ratio100(f.rgb, title.bg);
            Need(r >= 300, "selected row: marker bar under 3:1", "marker", r);
        }
    }
    EXPECT_TRUE(marker_found);

    u32 wash = 0u;
    const bool wash_found = RowWash(l, sel_y, &wash);
    if (solid)
    {
        EXPECT_TRUE(fill_found);
        EXPECT_TRUE(!wash_found);
    }
    else
    {
        EXPECT_TRUE(wash_found);
        if (wash_found && wash != title.bg)
        {
            std::fprintf(stderr, "theme %s: selected row is washed to %06X, its text is drawn for %06X\n", g_theme_name,
                         wash, title.bg);
        }
        EXPECT_TRUE(wash_found && wash == title.bg);
    }
}

void CheckTheme(ThemeId id)
{
    OpenLauncher(id, nullptr);
    const Theme& theme = ThemeCurrent();
    const bool bitmap = theme.font_kind == Theme::FontKind::Bitmap8x8 || theme.surface_radius == 0u;
    const bool light = (id == ThemeId::DuetLight || id == ThemeId::DuetAeroLight);
    const QuickLauncherLayout l =
        ComputeCommandPaletteLayout(kScreenW, kScreenH, g_launcher.VisibleRowCount(), IsDuetAeroTheme(id));
    EXPECT_TRUE(l.visible_count >= 4u);
    EXPECT_TRUE(g_launcher.MatchCount() > l.visible_count); // so the footer shows a range
    EXPECT_TRUE(CheckEveryText() >= l.visible_count + 2u);

    // The selected row: title and right-hand text in one ink, on the row fill.
    const QuickLaunchItem* sel = g_launcher.MatchedItem(g_launcher.SelectedIndex());
    EXPECT_TRUE(sel != nullptr);
    const u32 sel_y = l.list_y + (g_launcher.SelectedIndex() - g_launcher.ScrollOffset()) * l.row_h;
    const TextDraw* title = FindText(sel->title, sel_y, sel_y + l.row_h);
    const TextDraw* sub = FindText(sel->subtitle, sel_y, sel_y + l.row_h);
    EXPECT_TRUE(title != nullptr && sub != nullptr);
    if (title == nullptr || sub == nullptr)
    {
        return;
    }
    CheckSelectedRow(l, *title, *sub, bitmap);

    // A row starts with a 16 px icon in the row's ink, never a text tag.
    EXPECT_EQ(static_cast<u32>(g_icons.size()), l.visible_count);
    for (const IconDraw& icon : g_icons)
    {
        EXPECT_EQ(icon.size, 16u);
        const u32 row = (icon.y - l.list_y) / l.row_h;
        const QuickLaunchItem* it = g_launcher.MatchedItem(g_launcher.ScrollOffset() + row);
        const TextDraw* row_title =
            (it != nullptr) ? FindText(it->title, l.list_y + row * l.row_h, l.list_y + (row + 1u) * l.row_h) : nullptr;
        EXPECT_TRUE(row_title != nullptr && icon.ink == row_title->fg && icon.x + icon.size <= row_title->x);
    }
    for (const char* tag : {"WIN", "APP", "CMD", "PATH", "CALC"})
    {
        EXPECT_TRUE(FindText(tag, 0u, kScreenH) == nullptr);
    }

    // The search field: whole plain hint right of the caret, visible outline.
    const TextDraw* hint = FindText(nullptr, l.input_y, l.input_y + l.input_h);
    EXPECT_TRUE(hint != nullptr);
    if (hint == nullptr)
    {
        return;
    }
    const u32 field = hint->bg;
    if (hint->text != "Search apps, windows, files and settings")
    {
        std::fprintf(stderr, "theme %s: hint is '%s'\n", g_theme_name, hint->text.c_str());
    }
    EXPECT_TRUE(hint->text == "Search apps, windows, files and settings");
    bool caret_found = false;
    for (const Box& f : g_fills)
    {
        if (f.w == 2u && f.y >= l.input_y && f.y + f.h <= l.input_y + l.input_h)
        {
            caret_found = true;
            EXPECT_TRUE(hint->x >= f.x + f.w + 3u);
        }
    }
    EXPECT_TRUE(caret_found);
    bool outline_found = false;
    for (const Box& o : g_outlines)
    {
        if (o.x == l.input_x && o.y == l.input_y && o.w == l.input_w && o.h == l.input_h)
        {
            outline_found = true;
            const long r = Ratio100(o.rgb, field);
            Need(r >= 300, "search field outline under 3:1", "outline", r);
        }
    }
    EXPECT_TRUE(outline_found);
    EXPECT_EQ(static_cast<u32>(g_circles.size()), 1u);
    for (const u32 rgb : g_circles)
    {
        const long r = Ratio100(rgb, field);
        Need(r >= 300, "magnifier under 3:1", "magnifier", r);
    }

    // One count, no key legend; muted ink reads on the panel and in the field.
    EXPECT_TRUE(!AnyTextContains("match"));
    EXPECT_TRUE(!AnyTextContains("Up/Down"));
    EXPECT_TRUE(AnyTextContains(" of "));
    const TextDraw* footer = FindText("Enter to switch", l.footer_y, kScreenH); // the top row is a window
    EXPECT_TRUE(footer != nullptr);
    const TextDraw* any_footer = FindText(nullptr, l.footer_y, kScreenH);
    if (any_footer != nullptr)
    {
        const long on_panel = Ratio100(any_footer->fg, any_footer->bg);
        const long in_field = Ratio100(any_footer->fg, field);
        Need(on_panel >= 450, "muted ink on the panel under 4.5:1", any_footer->text.c_str(), on_panel);
        Need(in_field >= 450, "muted ink in the field under 4.5:1", any_footer->text.c_str(), in_field);
    }

    // Elevation: none on a bitmap theme, one soft shadow of the panel itself on glass.
    if (bitmap)
    {
        EXPECT_EQ(static_cast<u32>(g_shadows.size()), 0u);
    }
    else
    {
        EXPECT_EQ(static_cast<u32>(g_shadows.size()), 1u);
        if (g_shadows.size() == 1u)
        {
            const ShadowCall& s = g_shadows[0];
            const u32 radius = IsDuetAeroTheme(id) ? 10u : theme.surface_radius;
            EXPECT_TRUE(s.soft && s.x == static_cast<i32>(l.panel_x) && s.y == static_cast<i32>(l.panel_y) &&
                        s.w == l.panel_w && s.h == l.panel_h);
            EXPECT_EQ(s.corner, radius);
            EXPECT_EQ(s.blur, 16u);
            EXPECT_EQ(s.offset_y, 4);
            EXPECT_EQ(s.opacity, light ? 44u : 112u);
        }
    }

    // A typed query and an empty result list read as well.
    OpenLauncher(id, "ca");
    EXPECT_TRUE(CheckEveryText() >= 3u);
    OpenLauncher(id, "zzzzzz");
    EXPECT_TRUE(g_launcher.MatchCount() == 0u);
    EXPECT_TRUE(CheckEveryText() >= 1u);
    // Enter does nothing here, so the footer does not promise anything.
    EXPECT_TRUE(AnyTextContains("No matching"));
    EXPECT_TRUE(!AnyTextContains("Enter"));
    // Nor is there an empty footer: no rule under the message, and the panel
    // ends right below it.
    const QuickLauncherLayout none = ComputeCommandPaletteLayout(kScreenW, kScreenH, 0u, IsDuetAeroTheme(id));
    const TextDraw* message = FindText(nullptr, none.list_y, kScreenH);
    EXPECT_TRUE(message != nullptr);
    if (message != nullptr)
    {
        EXPECT_TRUE(none.panel_y + none.panel_h - message->y <= 48u);
        u32 rules_below = 0;
        for (const Box& f : g_fills)
        {
            rules_below += (f.h == 1u && f.y > message->y) ? 1u : 0u;
        }
        EXPECT_EQ(rules_below, 0u);
    }

    if (bitmap)
    {
        return;
    }

    // A hovered row that is not the selected one: the pointer rests on the
    // third row, then Home takes the selection back to the top (the arrow
    // keys drop the hover, Home and End keep it). Its wash is the fill its
    // text is drawn for, and the right-hand text still reads on it (muted
    // ink was 4.17:1 there on Duet Aero Light).
    OpenLauncher(id, nullptr);
    const u32 hover_y = l.list_y + 2u * l.row_h;
    (void)g_launcher.FeedMouse(l.list_x + 40u, hover_y + l.row_h / 2u, false, kScreenW, kScreenH, IsDuetAeroTheme(id));
    (void)g_launcher.FeedKey(kQuickKeyHome);
    EXPECT_EQ(g_launcher.HoverVisibleRow(), 2);
    EXPECT_TRUE(g_launcher.SelectedIndex() != g_launcher.ScrollOffset() + 2u);
    ResetRecords();
    QuickLauncherRender();
    EXPECT_TRUE(CheckEveryText() >= l.visible_count + 2u);
    const QuickLaunchItem* hovered = g_launcher.MatchedItem(g_launcher.ScrollOffset() + 2u);
    const TextDraw* hovered_title =
        (hovered != nullptr) ? FindText(hovered->title, hover_y, hover_y + l.row_h) : nullptr;
    const TextDraw* hovered_sub =
        (hovered != nullptr) ? FindText(hovered->subtitle, hover_y, hover_y + l.row_h) : nullptr;
    u32 hover_wash = 0u;
    EXPECT_TRUE(hovered_title != nullptr && hovered_sub != nullptr && RowWash(l, hover_y, &hover_wash));
    if (hovered_title != nullptr && hovered_sub != nullptr)
    {
        EXPECT_EQ(hovered_title->bg, hover_wash);
        EXPECT_EQ(hovered_sub->bg, hover_wash);
    }

    // Tactility off: the glass goes, the selected row is a solid accent
    // fill, and its text is the ink that reads on that accent (white was
    // 4.13:1 on Duet Light and 4.23:1 on Duet Violet).
    g_tactility_off = true;
    OpenLauncher(id, nullptr);
    g_tactility_off = false;
    EXPECT_TRUE(CheckEveryText() >= l.visible_count + 2u);
    EXPECT_EQ(static_cast<u32>(g_shadows.size()), 0u);
    EXPECT_EQ(static_cast<u32>(g_blends.size()), 0u);
    const QuickLaunchItem* flat_sel = g_launcher.MatchedItem(g_launcher.SelectedIndex());
    const TextDraw* flat_title = (flat_sel != nullptr) ? FindText(flat_sel->title, sel_y, sel_y + l.row_h) : nullptr;
    const TextDraw* flat_sub = (flat_sel != nullptr) ? FindText(flat_sel->subtitle, sel_y, sel_y + l.row_h) : nullptr;
    EXPECT_TRUE(flat_title != nullptr && flat_sub != nullptr);
    if (flat_title != nullptr && flat_sub != nullptr)
    {
        EXPECT_EQ(flat_title->bg, theme.taskbar_accent & 0x00FFFFFFu);
        CheckSelectedRow(l, *flat_title, *flat_sub, true);
    }
}

} // namespace

int main()
{
    u32 themes_checked = 0;
    for (u32 i = 0; i < static_cast<u32>(ThemeId::kCount); ++i)
    {
        CheckTheme(static_cast<ThemeId>(i));
        ++themes_checked;
    }
    EXPECT_EQ(themes_checked, 12u);

    // One name per app: the launcher lists Notes, found as "notepad" and "editor" too.
    for (const char* query : {"notes", "notepad", "editor"})
    {
        OpenLauncher(ThemeId::Duet, query);
        const QuickLaunchItem* first = g_launcher.MatchedItem(0);
        EXPECT_TRUE(first != nullptr && std::strcmp(first->title, "Notes") == 0);
    }
    EXPECT_TRUE(!AnyTextContains("Notepad"));

    // The footer names what Enter does to the selected row.
    struct
    {
        const char* query;
        const char* hint;
    } const kEnterHints[] = {
        {"calc", "Enter to open"},        // an app
        {"quarterly", "Enter to switch"}, // a window
        {"screenshot", "Enter to run"},   // an action
        {">uname", "Enter to run"},       // a shell command
        {"6*7", "Enter to copy"},         // a calculation
    };
    for (const auto& c : kEnterHints)
    {
        OpenLauncher(ThemeId::Duet, c.query);
        EXPECT_TRUE(g_launcher.MatchCount() > 0u);
        const QuickLauncherLayout fl =
            ComputeCommandPaletteLayout(kScreenW, kScreenH, g_launcher.VisibleRowCount(), false);
        const TextDraw* hint = FindText(c.hint, fl.footer_y, kScreenH);
        if (hint == nullptr)
        {
            std::fprintf(stderr, "query '%s': the footer does not say '%s'\n", c.query, c.hint);
        }
        EXPECT_TRUE(hint != nullptr);
    }

    // Right-hand texts are sentence case and whole words: a capital only
    // starts the text or a proper name (the Files app, Aero Studio, ACPI).
    OpenLauncher(ThemeId::Duet, nullptr);
    u32 subtitles_checked = 0;
    for (u32 i = 0; i < g_launcher.ItemCount(); ++i)
    {
        const std::string sub = g_launcher.ItemAt(i).subtitle;
        ++subtitles_checked;
        const bool proper_name = (sub == "Aero Studio");
        bool ok = !sub.empty();
        for (size_t k = 1; !proper_name && k < sub.size(); ++k)
        {
            if (sub[k - 1] == ' ' && sub[k] >= 'A' && sub[k] <= 'Z' && sub.compare(k, 5, "Files") != 0)
            {
                ok = false;
            }
        }
        if (!ok)
        {
            std::fprintf(stderr, "right-hand text '%s' of '%s' is not sentence case\n", sub.c_str(),
                         g_launcher.ItemAt(i).title);
        }
        EXPECT_TRUE(ok);
        EXPECT_TRUE(sub.find("Cmd") == std::string::npos && sub.find("Built-in") == std::string::npos);
    }
    EXPECT_TRUE(subtitles_checked > 40u);
    struct
    {
        const char* query;
        const char* subtitle;
    } const kTypedRows[] = {
        {"6*7", "Result"},              // was "Inline Math - Enter to Copy"
        {">frobnicate", "Run command"}, // was "Run Kernel Shell Cmd"
        {"/duetfs/nowhere", "Open in Files"},
        {"calc", "App"}, // was "Built-in App"
    };
    for (const auto& c : kTypedRows)
    {
        OpenLauncher(ThemeId::Duet, c.query);
        const QuickLaunchItem* top = g_launcher.MatchedItem(0);
        if (top == nullptr || std::strcmp(top->subtitle, c.subtitle) != 0)
        {
            std::fprintf(stderr, "query '%s': right-hand text is '%s', not '%s'\n", c.query,
                         (top != nullptr) ? top->subtitle : "(no row)", c.subtitle);
        }
        EXPECT_TRUE(top != nullptr && std::strcmp(top->subtitle, c.subtitle) == 0);
    }

    // A minimized window says so in one word.
    OpenLauncher(ThemeId::Duet, "quarterly");
    const QuickLaunchItem* window = g_launcher.MatchedItem(0);
    EXPECT_TRUE(window != nullptr && std::strcmp(window->subtitle, "Minimized") == 0);

    return ::duetos_host_test::finish_main("tests/host/test_quick_launcher_ink.cpp");
}
