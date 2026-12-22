#include "drivers/video/volume_flyout.h"

#include "drivers/video/chrome_text.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/shadow.h"
#include "drivers/video/theme.h"
#include "drivers/video/tray_flyout.h"
#include "subsystems/audio/audio_backend.h"

namespace duetos::drivers::video
{

namespace
{

namespace audio = duetos::subsystems::audio;

constinit bool g_open = false;
constinit bool g_dragging = false;
constinit u32 g_x = 0;
constinit u32 g_y = 0;

constexpr u32 kW = kVolumeFlyoutW;
constexpr u32 kH = kVolumeFlyoutH;
constexpr u32 kPad = kVolumeFlyoutPad;
constexpr u32 kThumbW = kVolumeFlyoutThumbW;
constexpr u32 kThumbH = kVolumeFlyoutThumbH;

constexpr u32 kWhite = 0x00FFFFFFu;
constexpr u32 kTrack = 0x00303A46u;
constexpr u32 kMutedRed = 0x00C04848u;

OverlayFrostedThemeInput BuildVolumeThemeInput(const Theme& th)
{
    return OverlayFrostedThemeInput{
        .tactility_enabled = ThemeTactilityEffective(),
        .surface_radius = th.surface_radius,
        .glass_alpha = th.glass_alpha,
        .sheen_alpha = th.sheen_alpha,
        .hover_lift_alpha = th.hover_lift_alpha,
        .shadow_intensity_active = th.shadow_intensity_active,
        .surface_bg = th.taskbar_bg,
        .surface_border = th.taskbar_border,
        .surface_fg = th.taskbar_fg,
        .accent = th.taskbar_accent,
        .accent_peer = th.accent_peer,
    };
}

// Append a 0..100 percent value (e.g. "80%") to `out`.
void FormatPct(u32 v, char* out)
{
    char tmp[4];
    int n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    while (v > 0)
    {
        tmp[n++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    int j = 0;
    while (n > 0)
    {
        out[j++] = tmp[--n];
    }
    out[j++] = '%';
    out[j] = '\0';
}

} // namespace

void VolumeFlyoutOpen(u32 ax, u32 ay)
{
    g_x = ax;
    g_y = ay;
    g_open = true;
    g_dragging = false;
}

void VolumeFlyoutOpenOrControlCenter(u32 ax, u32 ay)
{
    if (IsDuetAeroTheme(ThemeCurrentId()))
    {
        VolumeFlyoutClose();
        ControlCenterOpen(ax, ay + kH, false);
        return;
    }
    VolumeFlyoutOpen(ax, ay);
}

void VolumeFlyoutClose()
{
    const bool was_open = g_open;
    g_open = false;
    g_dragging = false;
    if (was_open)
    {
        FramebufferDropSnapshot();
    }
}

bool VolumeFlyoutIsOpen()
{
    return g_open;
}

u32 VolumeFlyoutWidth()
{
    return kW;
}

u32 VolumeFlyoutHeight()
{
    return kH;
}

void VolumeFlyoutRedraw()
{
    if (!g_open)
    {
        return;
    }
    const Theme& t = ThemeCurrent();
    const OverlayFrostedPalette pal = ComputeOverlayFrostedPalette(BuildVolumeThemeInput(t));
    const VolumeFlyoutLayout lay = VolumeFlyoutComputeLayout(g_x, g_y);

    const u32 stored = audio::AudioGetMasterVolume();
    const bool muted = audio::AudioIsMuted();
    const u32 shown = muted ? 0u : stored;

    u32 cur_x = 0u;
    u32 cur_y = 0u;
    OverlayCursorFor(OverlaySurface::VolumeFlyout, &cur_x, &cur_y);
    const bool hover_mute = VolumeFlyoutMuteContains(cur_x, cur_y);
    const bool hover_slider = g_dragging || VolumeFlyoutSliderContains(cur_x, cur_y);

    if (pal.aurora_glass)
    {
        const bool aero = IsDuetAeroTheme(ThemeCurrentId());
        const u32 radius = aero ? 10u : ((pal.corner_radius > 10u) ? 10u : pal.corner_radius);
        const u8 atlas_opacity = ThemeIntensityEffective(t.shadow_intensity_active);
        if (atlas_opacity > 0u)
        {
            RenderSoftShadow(static_cast<i32>(lay.panel_x), static_cast<i32>(lay.panel_y), lay.panel_w, lay.panel_h,
                             aero ? 18U : 12U, atlas_opacity, 0x00000000U);
        }
        const u32 glass_argb =
            aero ? (((pal.is_light ? 228u : 236u) << 24) | (pal.is_light ? 0x00DCEAF8u : 0x000F1624u)) : pal.glass_argb;
        FramebufferApplyBackdropBlur(lay.panel_x, lay.panel_y, lay.panel_w, lay.panel_h, 5u, 2u, glass_argb, radius);
        FramebufferDrawRoundRect(lay.panel_x, lay.panel_y, lay.panel_w, lay.panel_h, radius,
                                 aero ? (pal.is_light ? 0x00FFFFFFu : pal.border_rgb) : pal.border_rgb);
        if (lay.panel_w > 2u * radius)
        {
            const u32 sheen_argb = aero ? (((pal.is_light ? 0xF2u : 0x47u) << 24) | 0x00FFFFFFu) : pal.sheen_argb;
            FramebufferBlendFill(lay.panel_x + radius, lay.panel_y + 1u, lay.panel_w - 2u * radius, 1u, sheen_argb);
        }

        // Title + live percent in contrast-guaranteed Aurora ink.
        ChromeTextDraw(ChromeTextRole::Caption, lay.panel_x + kPad, lay.panel_y + 10u, "VOLUME", pal.muted_ink_rgb,
                       pal.surface_rgb, ChromeTextWeight::Bold);
        char pct[8];
        FormatPct(shown, pct);
        const u32 pw = ChromeTextMeasure(ChromeTextRole::Caption, pct, ChromeTextWeight::Bold);
        ChromeTextDraw(ChromeTextRole::Caption, lay.panel_x + lay.panel_w - kPad - pw, lay.panel_y + 10u, pct,
                       muted ? pal.danger_rgb : pal.ink_rgb, pal.surface_rgb, ChromeTextWeight::Bold);

        // Mute toggle pill with hover + muted state feedback.
        u32 mbg = muted ? pal.danger_rgb : (hover_mute ? pal.control_hover_rgb : pal.control_fill_rgb);
        if (muted && hover_mute)
        {
            mbg = BlendOver(pal.danger_rgb, 0x00FFFFFFu, 28u);
        }
        const u32 mfg = muted ? OverlayContrastInk(mbg) : pal.ink_rgb;
        FramebufferFillRoundRect(lay.mute_x, lay.mute_y, lay.mute_w, lay.mute_h, 6u, mbg);
        FramebufferDrawRoundRect(lay.mute_x, lay.mute_y, lay.mute_w, lay.mute_h, 6u,
                                 muted ? pal.danger_rgb : (hover_mute ? pal.accent_rgb : pal.border_rgb));
        const char* ml = muted ? "MUTED" : "MUTE";
        const u32 mlw = ChromeTextMeasure(ChromeTextRole::Caption, ml, ChromeTextWeight::Bold);
        const u32 mlh = ChromeTextRoleHeight(ChromeTextRole::Caption);
        ChromeTextDraw(ChromeTextRole::Caption, lay.mute_x + (lay.mute_w > mlw ? (lay.mute_w - mlw) / 2u : 2u),
                       lay.mute_y + (lay.mute_h > mlh ? (lay.mute_h - mlh) / 2u : 2u), ml, mfg, mbg,
                       ChromeTextWeight::Bold);

        // Slider: rounded trough, active fill (dimmed ghost when muted), thumb with hover halo.
        FramebufferFillRoundRect(lay.track_x, lay.track_y, lay.track_w, lay.track_h, 3u, pal.control_fill_rgb);
        const u32 bar_pct = muted ? stored : shown;
        const u32 fillw = (bar_pct >= 100u) ? lay.track_w : (lay.track_w * bar_pct) / 100u;
        if (fillw > 0u)
        {
            const u32 fill_rgb = muted ? pal.muted_ink_rgb : pal.accent_rgb;
            FramebufferFillRoundRect(lay.track_x, lay.track_y, fillw, lay.track_h, 3u, fill_rgb);
        }
        const u32 thumb_x = VolumeFlyoutThumbX(lay.track_x, lay.track_w, bar_pct, kThumbW);
        const u32 thumb_y = (lay.track_y + lay.track_h / 2u > kThumbH / 2u)
                                ? (lay.track_y + lay.track_h / 2u - kThumbH / 2u)
                                : lay.panel_y;
        if (hover_slider && thumb_x >= 2u && thumb_y >= 2u)
        {
            FramebufferBlendRoundRect(thumb_x - 2u, thumb_y - 2u, kThumbW + 4u, kThumbH + 4u, 6u,
                                      (0x48u << 24) | (pal.accent_rgb & 0x00FFFFFFu));
        }
        const u32 thumb_fill = pal.is_light ? 0x00FFFFFFu : 0x00F4F7FAu;
        FramebufferFillRoundRect(thumb_x, thumb_y, kThumbW, kThumbH, 5u, thumb_fill);
        FramebufferDrawRoundRect(thumb_x, thumb_y, kThumbW, kThumbH, 5u, muted ? pal.muted_ink_rgb : pal.accent_rgb);
        return;
    }

    // Flat / Classic theme path — preserves original visual language while
    // guaranteeing contrast-safe ink against light or dark desktop_bg.
    const u32 flat_ink = OverlayContrastInk(t.desktop_bg);
    FramebufferFillRoundRect(lay.panel_x, lay.panel_y, lay.panel_w, lay.panel_h, 6u, t.desktop_bg);
    FramebufferDrawRoundRect(lay.panel_x, lay.panel_y, lay.panel_w, lay.panel_h, 6u, t.taskbar_accent);

    ChromeTextDraw(ChromeTextRole::Caption, lay.panel_x + kPad, lay.panel_y + 8u, "VOLUME", flat_ink, t.desktop_bg);
    char pct[8];
    FormatPct(shown, pct);
    const u32 pw = ChromeTextMeasure(ChromeTextRole::Caption, pct);
    ChromeTextDraw(ChromeTextRole::Caption, lay.panel_x + lay.panel_w - kPad - pw, lay.panel_y + 8u, pct, flat_ink,
                   t.desktop_bg);

    const u32 mbg = muted ? kMutedRed : t.taskbar_accent;
    const u32 mfg = OverlayContrastInk(mbg);
    FramebufferFillRoundRect(lay.mute_x, lay.mute_y, lay.mute_w, lay.mute_h, 4u, mbg);
    const char* ml = muted ? "MUTED" : "MUTE";
    const u32 mlw = ChromeTextMeasure(ChromeTextRole::Caption, ml);
    const u32 mlh = ChromeTextRoleHeight(ChromeTextRole::Caption);
    ChromeTextDraw(ChromeTextRole::Caption, lay.mute_x + (lay.mute_w > mlw ? (lay.mute_w - mlw) / 2u : 2u),
                   lay.mute_y + (lay.mute_h > mlh ? (lay.mute_h - mlh) / 2u : 2u), ml, mfg, mbg,
                   ChromeTextWeight::Bold);

    FramebufferFillRect(lay.track_x, lay.track_y, lay.track_w, lay.track_h, kTrack);
    const u32 fillw = (shown >= 100u) ? lay.track_w : (lay.track_w * shown) / 100u;
    if (fillw > 0u)
    {
        FramebufferFillRect(lay.track_x, lay.track_y, fillw, lay.track_h, t.taskbar_accent);
    }
    const u32 thumb_x = VolumeFlyoutThumbX(lay.track_x, lay.track_w, shown, 8u);
    FramebufferFillRoundRect(thumb_x, lay.track_y - 5u, 8u, lay.track_h + 10u, 3u, kWhite);
}

bool VolumeFlyoutContains(u32 x, u32 y)
{
    return g_open && x >= g_x && x < g_x + kW && y >= g_y && y < g_y + kH;
}

bool VolumeFlyoutSliderContains(u32 x, u32 y)
{
    if (!g_open)
    {
        return false;
    }
    const VolumeFlyoutLayout lay = VolumeFlyoutComputeLayout(g_x, g_y);
    return x >= lay.track_x && x <= lay.track_x + lay.track_w && y + 8u >= lay.track_y &&
           y <= lay.track_y + lay.track_h + 8u;
}

void VolumeFlyoutSetFromX(u32 x)
{
    if (!g_open)
    {
        return;
    }
    const VolumeFlyoutLayout lay = VolumeFlyoutComputeLayout(g_x, g_y);
    const u32 v = VolumeFlyoutPercentFromX(x, lay.track_x, lay.track_w);
    audio::AudioSetMasterVolume(static_cast<u8>(v));
    audio::AudioSetMuted(false);
}

void VolumeFlyoutBeginDrag(u32 x)
{
    if (!g_open)
    {
        return;
    }
    g_dragging = true;
    VolumeFlyoutSetFromX(x);
}

void VolumeFlyoutUpdateDrag(u32 x)
{
    if (!g_open || !g_dragging)
    {
        return;
    }
    VolumeFlyoutSetFromX(x);
}

void VolumeFlyoutEndDrag()
{
    g_dragging = false;
}

bool VolumeFlyoutIsDragging()
{
    return g_open && g_dragging;
}

bool VolumeFlyoutOnWheel(i32 dz)
{
    if (!g_open || dz == 0)
    {
        return false;
    }
    const u32 cur = audio::AudioGetMasterVolume();
    const u32 next = VolumeFlyoutStepWheel(cur, dz);
    audio::AudioSetMasterVolume(static_cast<u8>(next));
    audio::AudioSetMuted(false);
    return true;
}

bool VolumeFlyoutMuteContains(u32 x, u32 y)
{
    if (!g_open)
    {
        return false;
    }
    const VolumeFlyoutLayout lay = VolumeFlyoutComputeLayout(g_x, g_y);
    return x >= lay.mute_x && x < lay.mute_x + lay.mute_w && y >= lay.mute_y && y < lay.mute_y + lay.mute_h;
}

} // namespace duetos::drivers::video
