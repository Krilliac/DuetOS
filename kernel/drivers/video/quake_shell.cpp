#include "drivers/video/quake_shell.h"

#include "apps/terminal.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/shadow.h"
#include "drivers/video/theme.h"

namespace duetos::drivers::video
{

namespace
{

constinit QuakeShellCoreState g_quake{};
constinit char g_quake_lines[kQuakeMaxSnapLines * kQuakeLineStride] = {};

void DrawMonoClipped(u32 x, u32 y, u32 max_cols, const char* line, u32 fg, u32 bg)
{
    if (line == nullptr || max_cols == 0u)
    {
        return;
    }
    for (u32 i = 0u; i < max_cols && line[i] != '\0'; ++i)
    {
        FramebufferDrawChar(x + i * kQuakeCellW, y, line[i], fg, bg);
    }
}

void FormatQuakePromptMeta(char* dst, u32 cap, u32 cmd_count)
{
    if (dst == nullptr || cap < 2u)
    {
        return;
    }
    const char prefix[] = "duet@workstation:~$   cmds:";
    u32 o = 0u;
    for (u32 i = 0u; prefix[i] != '\0' && o + 1u < cap; ++i)
    {
        dst[o++] = prefix[i];
    }
    char digits[16] = {};
    u32 n = 0u;
    if (cmd_count == 0u)
    {
        digits[n++] = '0';
    }
    else
    {
        while (cmd_count > 0u && n < sizeof(digits))
        {
            digits[n++] = static_cast<char>('0' + (cmd_count % 10u));
            cmd_count /= 10u;
        }
    }
    while (n > 0u && o + 1u < cap)
    {
        dst[o++] = digits[--n];
    }
    const char tail[] = "   [Esc / Win+` to hide]";
    for (u32 i = 0u; tail[i] != '\0' && o + 1u < cap; ++i)
    {
        dst[o++] = tail[i];
    }
    dst[o] = '\0';
}

} // namespace

void QuakeShellToggle()
{
    g_quake.Toggle();
    if (g_quake.IsTargetOpen() && g_quake.AnimProgress() == 0u)
    {
        // Kick off first visible frame immediately so toggle feels instantaneous.
        (void)g_quake.StepAnim();
    }
}

void QuakeShellOpen()
{
    g_quake.Open();
    if (g_quake.AnimProgress() == 0u)
    {
        (void)g_quake.StepAnim();
    }
}

void QuakeShellClose()
{
    g_quake.Close();
}

bool QuakeShellIsOpen()
{
    return g_quake.IsVisible();
}

bool QuakeShellIsTargetOpen()
{
    return g_quake.IsTargetOpen();
}

u8 QuakeShellAnimProgress()
{
    return g_quake.AnimProgress();
}

bool QuakeShellStepAnim()
{
    const bool was_visible = g_quake.IsVisible();
    const bool changed = g_quake.StepAnim();
    if (was_visible && !g_quake.IsVisible())
    {
        FramebufferDropSnapshot();
    }
    return changed;
}

bool QuakeShellFeedKey(u16 key_code, u8 /*modifiers*/)
{
    if (!g_quake.IsTargetOpen())
    {
        return false;
    }
    if (key_code == input::kKeyEsc)
    {
        QuakeShellClose();
        return true;
    }
    if (key_code == input::kKeyArrowUp || key_code == input::kKeyArrowDown || key_code == input::kKeyPageUp ||
        key_code == input::kKeyPageDown || key_code == input::kKeyHome || key_code == input::kKeyEnd)
    {
        return duetos::apps::terminal::TerminalFeedKeyDirect(key_code);
    }
    return false;
}

bool QuakeShellFeedChar(char c)
{
    if (!g_quake.IsTargetOpen())
    {
        return false;
    }
    if (c == 0x1B)
    {
        QuakeShellClose();
        return true;
    }
    return duetos::apps::terminal::TerminalFeedCharDirect(c);
}

bool QuakeShellFeedMouse(u32 x, u32 y, bool press_edge)
{
    if (!g_quake.IsVisible() || !FramebufferAvailable())
    {
        return false;
    }
    const FramebufferInfo fb = FramebufferGet();
    const u32 top_h = ShellTopStripHeight();
    const QuakeShellCoreLayout lay = g_quake.Layout(fb.width, fb.height, top_h);
    if (!lay.valid)
    {
        return false;
    }
    if (!press_edge)
    {
        return lay.panel.Contains(x, y);
    }
    if (lay.close_btn.Contains(x, y) || !lay.panel.Contains(x, y))
    {
        QuakeShellClose();
        return true;
    }
    return true;
}

void QuakeShellRedraw()
{
    if (!g_quake.IsVisible() || !FramebufferAvailable())
    {
        return;
    }
    const FramebufferInfo fb = FramebufferGet();
    const u32 top_h = ShellTopStripHeight();
    const QuakeShellCoreLayout lay = g_quake.Layout(fb.width, fb.height, top_h);
    if (!lay.valid)
    {
        return;
    }

    const Theme& th = ThemeCurrent();
    const bool glass = ThemeTactilityEffective() && (th.surface_radius > 0u || IsDuetAeroTheme(ThemeCurrentId()));
    const u32 radius = glass ? 10u : 0u;

    // Translucent deep cobalt glass palette (always high-contrast dark terminal readability).
    constexpr u32 kCobaltBg = 0x000B1222U;
    constexpr u32 kHeaderBg = 0x00132038U;
    constexpr u32 kPromptBg = 0x00080D18U;
    constexpr u32 kInk = 0x00E6EDF7U;
    constexpr u32 kMuted = 0x008FA3BFU;
    constexpr u32 kTeal = 0x002DD4BFU;
    constexpr u32 kSky = 0x0038BDF8U;
    constexpr u32 kViolet = 0x00A78BFAU;
    constexpr u32 kBorder = 0x002D4A73U;

    const u8 shadow_opacity = ThemeTactilityEffective() ? ThemeIntensityEffective(th.shadow_intensity_active) : u8{0};
    if (shadow_opacity > 0u)
    {
        RenderSoftShadow(static_cast<i32>(lay.panel.x), static_cast<i32>(lay.panel.y), lay.panel.w, lay.panel.h, 20u,
                         shadow_opacity, 0x00000000U);
    }
    else
    {
        FramebufferDropShadow(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, 5u, 0x70u);
    }

    if (glass)
    {
        constexpr u32 kCobaltGlassArgb = (232u << 24) | kCobaltBg;
        FramebufferApplyBackdropBlur(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, 5u, 2u, kCobaltGlassArgb,
                                     radius);
    }
    else
    {
        FramebufferFillRect(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, kCobaltBg);
    }

    // Header strip with badge `QUAKE SHELL  [Win+`]` and Hide button.
    FramebufferFillRect(lay.header.x, lay.header.y, lay.header.w, lay.header.h, kHeaderBg);
    if (glass && lay.header.w > 4u)
    {
        FramebufferBlendFill(lay.header.x + 2u, lay.header.y + 1u, lay.header.w - 4u, 1u, 0x47FFFFFFU);
    }
    // Left ABI / shell pill (`ELF` / `SH`).
    constexpr u32 kPillW = 30u;
    constexpr u32 kPillH = 16u;
    const u32 pill_x = lay.header.x + 10u;
    const u32 pill_y = lay.header.y + ((lay.header.h > kPillH) ? (lay.header.h - kPillH) / 2u : 2u);
    const u32 pill_bg = BlendOver(kHeaderBg, kViolet, 64u);
    FramebufferFillRoundRect(pill_x, pill_y, kPillW, kPillH, 4u, pill_bg);
    FramebufferDrawRoundRect(pill_x, pill_y, kPillW, kPillH, 4u, kViolet);
    ChromeTextDraw(ChromeTextRole::Caption, pill_x + 5u, pill_y + 2u, "SH", kInk, pill_bg, ChromeTextWeight::Bold);

    ChromeTextDraw(ChromeTextRole::Caption, pill_x + kPillW + 8u, pill_y + 2u, "QUAKE SHELL  [Win+`]", kInk, kHeaderBg,
                   ChromeTextWeight::Bold);

    if (lay.close_btn.w > 0u)
    {
        u32 cx = 0u;
        u32 cy = 0u;
        OverlayCursorFor(OverlaySurface::QuakeShell, &cx, &cy);
        const bool hov = lay.close_btn.Contains(cx, cy);
        const u32 cbg = hov ? BlendOver(kHeaderBg, kSky, 80u) : BlendOver(kHeaderBg, kInk, 24u);
        FramebufferFillRoundRect(lay.close_btn.x, lay.close_btn.y, lay.close_btn.w, lay.close_btn.h, 4u, cbg);
        FramebufferDrawRoundRect(lay.close_btn.x, lay.close_btn.y, lay.close_btn.w, lay.close_btn.h, 4u,
                                 hov ? kSky : kBorder);
        ChromeTextDraw(ChromeTextRole::Caption, lay.close_btn.x + 12u, lay.close_btn.y + 3u, "Hide", kInk, cbg,
                       ChromeTextWeight::Bold);
    }

    FramebufferFillRect(lay.header.x, lay.header.y + lay.header.h - 1u, lay.header.w, 1u, kBorder);

    // Terminal output rows.
    if (lay.visible_rows > 0u && lay.visible_cols > 0u)
    {
        const u32 got =
            duetos::apps::terminal::TerminalSnapshotRecentLines(g_quake_lines, lay.visible_rows, kQuakeLineStride);
        if (got == 0u)
        {
            DrawMonoClipped(lay.body.x, lay.body.y, lay.visible_cols, "DuetOS Quake Shell ready. Type help + Enter.",
                            kMuted, kCobaltBg);
        }
        else
        {
            for (u32 r = 0u; r < got; ++r)
            {
                const char* line = &g_quake_lines[r * kQuakeLineStride];
                const u32 row_y = lay.body.y + r * kQuakeCellH;
                const bool is_last = (r + 1u == got);
                DrawMonoClipped(lay.body.x, row_y, lay.visible_cols, line, is_last ? kTeal : kInk, kCobaltBg);
                if (is_last && g_quake.IsTargetOpen())
                {
                    u32 len = 0u;
                    while (len < lay.visible_cols && line[len] != '\0')
                    {
                        ++len;
                    }
                    if (len < lay.visible_cols)
                    {
                        FramebufferFillRect(lay.body.x + len * kQuakeCellW, row_y, kQuakeCellW, kQuakeCellH - 2u,
                                            kTeal);
                    }
                }
            }
        }
    }

    // Bottom prompt/status bar.
    if (lay.prompt_bar.h > 0u)
    {
        FramebufferFillRect(lay.prompt_bar.x, lay.prompt_bar.y, lay.prompt_bar.w, lay.prompt_bar.h, kPromptBg);
        FramebufferFillRect(lay.prompt_bar.x, lay.prompt_bar.y, lay.prompt_bar.w, 1u, kBorder);
        char meta[88] = {};
        FormatQuakePromptMeta(meta, sizeof(meta), duetos::apps::terminal::TerminalCommandCount());
        ChromeTextDraw(ChromeTextRole::Caption, lay.prompt_bar.x + 12u, lay.prompt_bar.y + 5u, meta, kMuted, kPromptBg);
    }

    // Outer border & bottom teal accent hairline.
    if (radius > 0u)
    {
        FramebufferDrawRoundRect(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, radius, kBorder);
    }
    else
    {
        FramebufferDrawRect(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, kBorder, 1u);
    }
    if (lay.panel.w > 24u && lay.panel.h > 2u)
    {
        FramebufferFillRect(lay.panel.x + 12u, lay.panel.y + lay.panel.h - 2u, lay.panel.w - 24u, 2u, kTeal);
    }
}

} // namespace duetos::drivers::video
