#pragma once

// Shared fixture for the UI-core host tests (test_ui_metrics,
// test_scrollbar_theme, test_splash_layout, test_app_palette).
//
// It lets a test link the real kernel/drivers/video/theme.cpp, so colours
// are read from the shipped theme tables and not from a copy, and it gives
// the painters a framebuffer made of plain memory to draw into.
//
//   - Every function theme.cpp calls outside itself is defined here as a
//     no-op (ThemeApplyToAll pushes colours into the shell; no test needs
//     the shell).
//   - The framebuffer primitives the painters use write into `Canvas()`.
//   - WcagContrast() is the WCAG 2.x contrast ratio.
//
// Include it from exactly one translation unit per test: the definitions
// below are ordinary external functions.

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/calendar.h"
#include "drivers/video/console.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/menu.h"
#include "drivers/video/netpanel.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/tray_flyout.h"
#include "drivers/video/wallpaper_aurora.h"
#include "drivers/video/widget.h"

#include <cmath>
#include <cstdint>
#include <vector>

namespace ui_theme_host
{

struct HostCanvas
{
    duetos::u32 width = 0;
    duetos::u32 height = 0;
    std::vector<duetos::u32> pixels;
    // Every pixel a draw call touched since the last Reset, whatever the
    // colour; lets a test ask "was anything drawn outside this band".
    std::vector<std::uint8_t> touched;

    void Reset(duetos::u32 w, duetos::u32 h, duetos::u32 rgb)
    {
        width = w;
        height = h;
        pixels.assign(static_cast<std::size_t>(w) * h, rgb & 0x00FFFFFFU);
        touched.assign(static_cast<std::size_t>(w) * h, 0);
    }
    duetos::u32 At(duetos::u32 x, duetos::u32 y) const { return pixels[static_cast<std::size_t>(y) * width + x]; }
    duetos::u32 AtOr(duetos::u32 x, duetos::u32 y, duetos::u32 fallback) const
    {
        return (x < width && y < height) ? At(x, y) : fallback;
    }
    bool Touched(duetos::u32 x, duetos::u32 y) const { return touched[static_cast<std::size_t>(y) * width + x] != 0; }
    void Put(duetos::u32 x, duetos::u32 y, duetos::u32 rgb)
    {
        if (x >= width || y >= height)
            return;
        pixels[static_cast<std::size_t>(y) * width + x] = rgb & 0x00FFFFFFU;
        touched[static_cast<std::size_t>(y) * width + x] = 1;
    }
    void Blend(duetos::u32 x, duetos::u32 y, duetos::u32 argb)
    {
        if (x >= width || y >= height)
            return;
        const duetos::u8 a = static_cast<duetos::u8>(argb >> 24);
        if (a == 0)
            return;
        Put(x, y, duetos::drivers::video::BlendOver(At(x, y), argb & 0x00FFFFFFU, a));
    }
};

inline HostCanvas& Canvas()
{
    static HostCanvas canvas;
    return canvas;
}

// One bitmap-font text draw: where, in which ink, and what the canvas held
// at its origin just before (what the text is read against).
struct TextDraw
{
    duetos::u32 x;
    duetos::u32 y;
    duetos::u32 fg;
    duetos::u32 backdrop;
};

inline std::vector<TextDraw>& TextDraws()
{
    static std::vector<TextDraw> draws;
    return draws;
}

// True when (px, py) lies inside the rounded rectangle. The corner is a
// plain circle test at pixel centres, close enough to the kernel's arc for
// "is this corner pixel filled" questions.
inline bool InRoundRect(duetos::u32 px, duetos::u32 py, duetos::u32 x, duetos::u32 y, duetos::u32 w, duetos::u32 h,
                        duetos::u32 radius)
{
    if (px < x || py < y || px >= x + w || py >= y + h)
        return false;
    duetos::u32 r = radius;
    if (r > w / 2)
        r = w / 2;
    if (r > h / 2)
        r = h / 2;
    const duetos::u32 lx = px - x;
    const duetos::u32 ly = py - y;
    const bool left = lx < r;
    const bool right = lx >= w - r;
    const bool top = ly < r;
    const bool bottom = ly >= h - r;
    if (!((left || right) && (top || bottom)))
        return true;
    // Distance from the corner circle's centre, in half pixels.
    const std::int64_t cx2 = left ? (2 * static_cast<std::int64_t>(r) - 1) : (2 * static_cast<std::int64_t>(w - r) - 1);
    const std::int64_t cy2 = top ? (2 * static_cast<std::int64_t>(r) - 1) : (2 * static_cast<std::int64_t>(h - r) - 1);
    const std::int64_t dx = 2 * static_cast<std::int64_t>(lx) - cx2;
    const std::int64_t dy = 2 * static_cast<std::int64_t>(ly) - cy2;
    return dx * dx + dy * dy <= 4 * static_cast<std::int64_t>(r) * r;
}

inline double SrgbToLinear(duetos::u32 channel)
{
    const double c = static_cast<double>(channel) / 255.0;
    return (c <= 0.04045) ? c / 12.92 : std::pow((c + 0.055) / 1.055, 2.4);
}

inline double RelativeLuminance(duetos::u32 rgb)
{
    return 0.2126 * SrgbToLinear((rgb >> 16) & 0xFFU) + 0.7152 * SrgbToLinear((rgb >> 8) & 0xFFU) +
           0.0722 * SrgbToLinear(rgb & 0xFFU);
}

// WCAG 2.x contrast ratio of two opaque colours, 1.0 .. 21.0.
inline double WcagContrast(duetos::u32 a, duetos::u32 b)
{
    const double la = RelativeLuminance(a);
    const double lb = RelativeLuminance(b);
    const double hi = la > lb ? la : lb;
    const double lo = la > lb ? lb : la;
    return (hi + 0.05) / (lo + 0.05);
}

} // namespace ui_theme_host

namespace duetos::arch
{
void SerialWrite(const char* /*str*/) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId /*id*/, u64 /*caller_rip*/, u64 /*value*/) {}
} // namespace duetos::debug

namespace duetos::drivers::video
{

// ---- what theme.cpp pushes colours into ---------------------------------
void WidgetRethemeAll(u32, u32, u32, u32) {}
void WindowSetColours(WindowHandle, u32, u32, u32, u32) {}
bool WindowIsAlive(WindowHandle)
{
    return false;
}
void WindowSetPinned(WindowHandle, bool) {}
void TrayFlyoutSetColours(u32, u32, u32, u32, u32, u32) {}
void TaskbarSetColours(u32, u32, u32, u32, u32) {}
void NetPanelSetColours(u32, u32, u32, u32, u32) {}
void MenuSetColours(u32, u32, u32, u32) {}
void FramebufferDropSnapshot() {}
void CursorSetDesktopBackground(u32) {}
void CursorSetColours(u32, u32) {}
void ConsoleSetColours(u32, u32) {}
void CalendarSetColours(u32, u32, u32, u32) {}
DisplayMode GetDisplayMode()
{
    return DisplayMode::Desktop;
}

// ---- framebuffer made of memory -----------------------------------------
bool FramebufferAvailable()
{
    return ui_theme_host::Canvas().width != 0;
}

FramebufferInfo FramebufferGet()
{
    FramebufferInfo info{};
    info.width = ui_theme_host::Canvas().width;
    info.height = ui_theme_host::Canvas().height;
    info.pitch = info.width * 4U;
    info.bpp = 32;
    return info;
}

void FramebufferPutPixel(u32 x, u32 y, u32 rgb)
{
    ui_theme_host::Canvas().Put(x, y, rgb);
}

void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32 rgb)
{
    for (u32 py = y; py < y + h; ++py)
        for (u32 px = x; px < x + w; ++px)
            ui_theme_host::Canvas().Put(px, py, rgb);
}

void FramebufferBlendFill(u32 x, u32 y, u32 w, u32 h, u32 argb)
{
    for (u32 py = y; py < y + h; ++py)
        for (u32 px = x; px < x + w; ++px)
            ui_theme_host::Canvas().Blend(px, py, argb);
}

void FramebufferFillRoundRect(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 rgb)
{
    for (u32 py = y; py < y + h; ++py)
        for (u32 px = x; px < x + w; ++px)
            if (ui_theme_host::InRoundRect(px, py, x, y, w, h, radius))
                ui_theme_host::Canvas().Put(px, py, rgb);
}

void FramebufferBlendRoundRect(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 argb)
{
    for (u32 py = y; py < y + h; ++py)
        for (u32 px = x; px < x + w; ++px)
            if (ui_theme_host::InRoundRect(px, py, x, y, w, h, radius))
                ui_theme_host::Canvas().Blend(px, py, argb);
}

void FramebufferDrawRect(u32 x, u32 y, u32 w, u32 h, u32 rgb, u32 thickness)
{
    for (u32 py = y; py < y + h; ++py)
        for (u32 px = x; px < x + w; ++px)
            if (px - x < thickness || py - y < thickness || x + w - 1 - px < thickness || y + h - 1 - py < thickness)
                ui_theme_host::Canvas().Put(px, py, rgb);
}

void FramebufferDrawStringScaled(u32 x, u32 y, const char* text, u32 fg, u32 /*bg*/, u32 scale)
{
    // One solid cell per byte: enough to see where bitmap text lands.
    ui_theme_host::TextDraws().push_back({x, y, fg & 0x00FFFFFFU, ui_theme_host::Canvas().AtOr(x, y, 0)});
    u32 pen = x;
    for (const char* p = text; p != nullptr && *p != '\0'; ++p)
    {
        FramebufferFillRect(pen, y, 8U * scale, 8U * scale, fg);
        pen += 8U * scale;
    }
}

void FramebufferDrawStringTransparent(u32 x, u32 y, const char* text, u32 fg)
{
    FramebufferDrawStringScaled(x, y, text, fg, 0, 1);
}

void FramebufferDrawStringScaledTransparent(u32 x, u32 y, const char* text, u32 fg, u32 scale)
{
    FramebufferDrawStringScaled(x, y, text, fg, 0, scale);
}

void FramebufferFillCircle(i32 cx, i32 cy, u32 radius, u32 rgb)
{
    const i32 r = static_cast<i32>(radius);
    for (i32 dy = -r; dy <= r; ++dy)
        for (i32 dx = -r; dx <= r; ++dx)
            if (dx * dx + dy * dy <= r * r && cx + dx >= 0 && cy + dy >= 0)
                ui_theme_host::Canvas().Put(static_cast<u32>(cx + dx), static_cast<u32>(cy + dy), rgb);
}

void FramebufferStrokeArc(i32 cx, i32 cy, i32 radius, i32 /*start_deg*/, i32 /*sweep_deg*/, u32 thickness, u32 rgb)
{
    // The whole ring, whatever the sweep: the tests only ask where ink is.
    const i32 outer = radius + static_cast<i32>(thickness);
    for (i32 dy = -outer; dy <= outer; ++dy)
        for (i32 dx = -outer; dx <= outer; ++dx)
        {
            const i32 d2 = dx * dx + dy * dy;
            const i32 inner = radius - static_cast<i32>(thickness) / 2;
            const i32 edge = radius + static_cast<i32>(thickness + 1) / 2;
            if (d2 >= inner * inner && d2 < edge * edge && cx + dx >= 0 && cy + dy >= 0)
                ui_theme_host::Canvas().Put(static_cast<u32>(cx + dx), static_cast<u32>(cy + dy), rgb);
        }
}

} // namespace duetos::drivers::video
