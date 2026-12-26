#pragma once

// Hosted fixture for the real paint functions of
// kernel/drivers/video/widget.cpp (PaintButton, WindowDrawInternal,
// WindowDrawAllOrdered) over the real theme table of
// kernel/drivers/video/theme.cpp. tests/host/CMakeLists.txt lifts the bodies
// verbatim (wpf_*.inc); this header gives them a RAM framebuffer, records
// what they draw, and carries a floating-point WCAG oracle that does not
// share code with the kernel's integer helper.

#include "host_test_helper.h"

#include "drivers/video/backdrop_blur.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/shadow.h"
#include "drivers/video/theme.h"
#include "drivers/video/titlebar_buttons.h"
#include "drivers/video/wallpaper_aurora.h"
#include "drivers/video/widget.h"
#include "drivers/video/window_tabs.h"

#if __has_include("drivers/video/contrast.h")
#include "drivers/video/contrast.h"
#endif

#include <cmath>
#include <cstring>
#include <vector>

namespace duetos::drivers::video
{

// ---------------------------------------------------------------
// RAM framebuffer and call log.
// ---------------------------------------------------------------

inline constexpr u32 kFixW = 400;
inline constexpr u32 kFixH = 300;
// What a blur leaves of the black/white stripes: their mean.
inline constexpr u32 kFixBlurredRgb = 0x00808080U;

enum class PaintKind
{
    FillRect,
    BlendFill,
    BackdropBlur,
    FillRoundRect,
    Gradient,
    PreblurGlass,
    Text,
};

struct PaintCall
{
    PaintKind kind;
    u32 x, y, w, h;
    u32 c0; // rgb / argb / gradient top / text ink
    u32 c1; // gradient bottom / text background
};

inline std::vector<PaintCall> g_calls;
inline u32 g_fb[kFixW * kFixH];
inline u32 g_fix_cursor_x = 100000;
inline u32 g_fix_cursor_y = 100000;
inline bool g_fix_preblurred = false;
// What WindowTopmostAt answers: the window the cursor is over.
inline u32 g_fix_topmost = 0xFFFFFFFFU;

inline void FixStripes()
{
    for (u32 y = 0; y < kFixH; ++y)
    {
        for (u32 x = 0; x < kFixW; ++x)
        {
            g_fb[y * kFixW + x] = ((x / 4U) % 2U == 0U) ? 0x00FFFFFFU : 0x00000000U;
        }
    }
    g_calls.clear();
}

template <typename Fn> void FixEachPixel(u32 x, u32 y, u32 w, u32 h, Fn fn)
{
    for (u64 py = y; py < u64{y} + h && py < kFixH; ++py)
    {
        for (u64 px = x; px < u64{x} + w && px < kFixW; ++px)
        {
            fn(g_fb[py * kFixW + px]);
        }
    }
}

inline u8 FixAlpha(u32 argb)
{
    return static_cast<u8>((argb >> 24) & 0xFFU);
}

void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32 rgb)
{
    g_calls.push_back({PaintKind::FillRect, x, y, w, h, rgb, 0});
    FixEachPixel(x, y, w, h, [rgb](u32& px) { px = rgb & 0x00FFFFFFU; });
}

void FramebufferBlendFill(u32 x, u32 y, u32 w, u32 h, u32 argb)
{
    g_calls.push_back({PaintKind::BlendFill, x, y, w, h, argb, 0});
    FixEachPixel(x, y, w, h, [argb](u32& px) { px = BlendOver(px, argb & 0x00FFFFFFU, FixAlpha(argb)); });
}

bool FramebufferApplyBackdropBlur(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 passes, u32 tint_argb, u32)
{
    g_calls.push_back({PaintKind::BackdropBlur, x, y, w, h, tint_argb, (radius << 8) | passes});
    FixEachPixel(x, y, w, h, [tint_argb](u32& px)
                 { px = BlendOver(kFixBlurredRgb, tint_argb & 0x00FFFFFFU, FixAlpha(tint_argb)); });
    return true;
}

// Corners are not cut: the tests leave the corner squares out of their checks.
void FramebufferFillRoundRect(u32 x, u32 y, u32 w, u32 h, u32, u32 rgb)
{
    g_calls.push_back({PaintKind::FillRoundRect, x, y, w, h, rgb, 0});
    FixEachPixel(x, y, w, h, [rgb](u32& px) { px = rgb & 0x00FFFFFFU; });
}

void FramebufferFillRectGradient(u32 x, u32 y, u32 w, u32 h, u32 top_rgb, u32 bot_rgb)
{
    g_calls.push_back({PaintKind::Gradient, x, y, w, h, top_rgb, bot_rgb});
    FixEachPixel(x, y, w, h, [bot_rgb](u32& px) { px = bot_rgb & 0x00FFFFFFU; });
}

void FramebufferBlendRoundRect(u32 x, u32 y, u32 w, u32 h, u32, u32 argb)
{
    FixEachPixel(x, y, w, h, [argb](u32& px) { px = BlendOver(px, argb & 0x00FFFFFFU, FixAlpha(argb)); });
}

void FramebufferDrawRect(u32 x, u32 y, u32 w, u32 h, u32 rgb, u32 thickness)
{
    const auto put = [rgb](u32& px) { px = rgb & 0x00FFFFFFU; };
    const u32 t = (thickness < h) ? thickness : h;
    FixEachPixel(x, y, w, t, put);
    FixEachPixel(x, y + h - t, w, t, put);
    FixEachPixel(x, y, (thickness < w) ? thickness : w, h, put);
    FixEachPixel(x + w - ((thickness < w) ? thickness : w), y, (thickness < w) ? thickness : w, h, put);
}

void FramebufferDrawRoundRect(u32 x, u32 y, u32 w, u32 h, u32, u32 rgb)
{
    if (w == 0 || h == 0)
    {
        return;
    }
    const auto put = [rgb](u32& px) { px = rgb & 0x00FFFFFFU; };
    FixEachPixel(x, y, w, 1, put);
    FixEachPixel(x, y + h - 1, w, 1, put);
    FixEachPixel(x, y, 1, h, put);
    FixEachPixel(x + w - 1, y, 1, h, put);
}

void FramebufferDrawLine(i32, i32, i32, i32, u32) {}
void FramebufferDropShadow(u32, u32, u32, u32, u32, u8) {}
void FramebufferPunchCorners(u32, u32, u32, u32, u32, u32) {}
void FramebufferBlit(u32, u32, const u32*, u32, u32, u32) {}
void FramebufferRestoreCornerUnderlay(const RoundedCornerUnderlay&) {}

bool FramebufferCaptureCornerUnderlay(u32, u32, u32, u32, u32, RoundedCornerUnderlay*)
{
    return false;
}

bool AuroraWallpaperHasPreblurred() noexcept
{
    return g_fix_preblurred;
}

void AuroraWallpaperBlitPreblurredGlass(u32 x, u32 y, u32 w, u32 h, u32 tint_argb, u8 glass_alpha,
                                        u32 /*corner_radius*/) noexcept
{
    g_calls.push_back({PaintKind::PreblurGlass, x, y, w, h, tint_argb, glass_alpha});
    FixEachPixel(x, y, w, h,
                 [tint_argb, glass_alpha](u32& px) { px = BlendOver(kFixBlurredRgb, tint_argb, glass_alpha); });
}

void AuroraWallpaperRestoreCorners(u32, u32, u32, u32, u32) {}
void RenderAeroSpecularTopEdge(u32, u32, u32, u32, u32) noexcept {}
void RenderSoftShadowRounded(i32, i32, u32, u32, u32, u8, u32, u32) {}
void RenderShadowProfile(i32, i32, u32, u32, const ShadowProfile&, u8, u32) noexcept {}
void WindowTabsRenderStrip(u32, u32, u32, u32, u32, bool, bool) {}
void WindowChromeRenderAeroAccent(u32, u32, u32, u32, u8, bool, bool) {}
void WindowPaintFocusGlow(u32, u32, u32, u32, bool) {}

bool WindowTabsIsGrouped(u32)
{
    return false;
}

bool WindowTabsIsActiveTab(u32)
{
    return true;
}

WindowHandle WindowTopmostAt(u32, u32)
{
    return g_fix_topmost;
}

void CursorPosition(u32* x_out, u32* y_out)
{
    *x_out = g_fix_cursor_x;
    *y_out = g_fix_cursor_y;
}
// Nothing lies over the windows here.
void OverlayCursorFor(OverlaySurface, u32* x_out, u32* y_out)
{
    CursorPosition(x_out, y_out);
}

void ChromeTextDraw(ChromeTextRole, u32 x, u32 y, const char*, u32 fg, u32 bg, ChromeTextWeight)
{
    g_calls.push_back({PaintKind::Text, x, y, 0, 0, fg, bg});
}

u32 ChromeTextMeasure(ChromeTextRole, const char* text, ChromeTextWeight)
{
    return 8U * static_cast<u32>(std::strlen(text));
}

u32 ChromeTextRoleHeight(ChromeTextRole)
{
    return 8U;
}

// ---------------------------------------------------------------
// The real theme table, and the theme state it is read through.
// ---------------------------------------------------------------

#include "wpf_theme_table.inc"

inline ThemeId g_current = ThemeId::Duet;
inline i8 g_tactility_override = -1;
inline ShellStyleConfig g_fix_shell_style = DefaultShellStyleForTheme(ThemeId::Duet);

const Theme& ThemeCurrent()
{
    return *kThemes[static_cast<u32>(g_current)];
}

ThemeId ThemeCurrentId()
{
    return g_current;
}

const ShellStyleConfig& ShellStyleCurrent() noexcept
{
    return g_fix_shell_style;
}

inline void FixSetTheme(ThemeId id)
{
    g_current = id;
    g_fix_shell_style = DefaultShellStyleForTheme(id);
}

#include "wpf_theme_tactility.inc"

#include "wpf_theme_intensity.inc"

// ---------------------------------------------------------------
// Window and widget state the lifted widget.cpp bodies read. Only the
// members they touch; the kernel's RegisteredWindow carries far more.
// ---------------------------------------------------------------

struct RegisteredWindow
{
    WindowChrome chrome;
    const char* title;
    char mut_subtitle[kWindowSubtitleStorage];
    WindowContentFn content_fn;
    void* content_cookie;
    u64 owner_pid;
    int prims[1];
    u32 prim_count;
    bool alive;
    bool visible;
    bool maximized;
    u8 opacity;
    u32* present_pixels;
    u32 present_w;
    u32 present_h;
};

struct FbGdiSink
{
    u32 ox;
    u32 oy;
};

template <typename Sink, typename Prim> void ReplayGdiPrim(Sink&, const RegisteredWindow&, const Prim&, u32, u32, u64*)
{
}

inline constexpr u32 kMaxWidgets = 32;
inline constexpr u64 kGdiWindowWorkBudget = 1ULL << 24;
inline constexpr u64 kGdiComposeWorkBudget = 1ULL << 26;
inline constexpr u32 kInactiveTitleRgb = 0x00506070;
inline ButtonWidget g_widgets[kMaxWidgets] = {};
inline u32 g_widget_count = 0;
inline RegisteredWindow g_windows[kMaxWindows] = {};
inline u32 g_z_order[kMaxWindows] = {};
inline u32 g_z_order_count = 0;
inline WindowHandle g_active_window = kWindowInvalid;
inline u32 g_compose_desktop_rgb = 0;
inline RoundedCornerUnderlay g_window_corner_underlay = {};

inline bool BspWindowVisibleOnCurrentWorkspace(WindowHandle)
{
    return true;
}

inline u8 ClassifyWindowAbiLocked(WindowHandle)
{
    return 0;
}

bool WindowGetClientRect(WindowHandle h, u32* x_out, u32* y_out, u32* w_out, u32* h_out)
{
    if (h >= kMaxWindows || !g_windows[h].alive)
    {
        return false;
    }
    const WindowChrome& c = g_windows[h].chrome;
    const u32 title_h = ResolveTitlebarHeight(c.title_height, ThemeCurrent().title_bar_height);
    const TitlebarRect r = ComputeWindowClientRect(c.x, c.y, c.w, c.h, title_h);
    if (x_out != nullptr)
        *x_out = r.x;
    if (y_out != nullptr)
        *y_out = r.y;
    if (w_out != nullptr)
        *w_out = r.w;
    if (h_out != nullptr)
        *h_out = r.h;
    return true;
}

// ---------------------------------------------------------------
// The real widget.cpp bodies, in their source order.
// ---------------------------------------------------------------

#include "wpf_effective_button_pos.inc"

#include "wpf_point_in_button.inc"

#include "wpf_lighten_rgb.inc"

#include "wpf_darken_rgb.inc"

#include "wpf_effective_title_height.inc"

#include "wpf_effective_titlebar_buttons.inc"

#include "wpf_paint_button.inc"

#include "wpf_widget_retheme_all.inc"

#include "wpf_paint_title_specular.inc"

#include "wpf_paint_sheen_hairline.inc"

#include "wpf_window_draw_internal.inc"

#include "wpf_window_draw_all_ordered.inc"

// ---------------------------------------------------------------
// WCAG 2.x contrast in floating point (the oracle).
// ---------------------------------------------------------------

inline double FixLinear(u32 channel)
{
    const double c = static_cast<double>(channel & 0xFFU) / 255.0;
    return (c <= 0.04045) ? c / 12.92 : std::pow((c + 0.055) / 1.055, 2.4);
}

inline double FixLuminance(u32 rgb)
{
    return 0.2126 * FixLinear(rgb >> 16) + 0.7152 * FixLinear(rgb >> 8) + 0.0722 * FixLinear(rgb);
}

inline double FixContrast(u32 a_rgb, u32 b_rgb)
{
    const double la = FixLuminance(a_rgb);
    const double lb = FixLuminance(b_rgb);
    return (la >= lb) ? (la + 0.05) / (lb + 0.05) : (lb + 0.05) / (la + 0.05);
}

inline const char* FixThemeName(u32 index)
{
    return kThemes[index]->name;
}

} // namespace duetos::drivers::video
