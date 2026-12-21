#pragma once

#include "util/types.h"

/*
 * DuetOS browser — shell design tokens (the "DuetOS touch"). The motif
 * set the redesign applies across the new chrome: corner radii, soft-
 * shadow elevation tiers, dual-accent identity colours, and dynamic
 * Aurora Dark / Aurora Light palette resolution. See
 * docs/superpowers/specs/2026-06-04-browser-ui-redesign-design.md §5.
 *
 * Colours are 0x00RRGGBB (the framebuffer's packed format). Pure
 * freestanding C++23 with zero kernel dependencies so host unit tests
 * exercise the exact same palette resolution.
 */

namespace duetos::apps::browser::tokens
{
using duetos::u32;

// Corner radii (FramebufferFillRoundRect).
constexpr u32 kRadPill = 13;  // omnibox, Ask AI, citation chips
constexpr u32 kRadTab = 7;    // tab top corners
constexpr u32 kRadPanel = 10; // dock surfaces, cards
constexpr u32 kRadTile = 13;  // start-page tiles
constexpr u32 kRadBtn = 6;    // toolbar buttons

// Soft-shadow elevation tiers (RenderSoftShadow radius).
constexpr u32 kShadowChrome = 8; // tab strip / toolbar
constexpr u32 kShadowCard = 10;  // tiles / cards
constexpr u32 kShadowFloat = 16; // a floating dock surface (elevated)

// Dual-accent identity + danger (dark Duet defaults — preserved verbatim).
constexpr u32 kAccentTeal = 0x002DD4BF;   // interactive · AI · native · focus · CTA
constexpr u32 kAccentAmber = 0x00E0A33A;  // secondary identity (docs/bookmarks) — never a CTA
constexpr u32 kAccentDanger = 0x00E0564A; // Privileged-Origin armed state (Phase 2)

// Neutrals (dark Duet — the default theme, pixel-identical on dark themes).
constexpr u32 kCanvas = 0x000B0E13;
constexpr u32 kPanel = 0x00141A22;
constexpr u32 kPanelHi = 0x001A212A;
constexpr u32 kBorder = 0x002B3440;
constexpr u32 kInk = 0x00C2CCD6;
constexpr u32 kInkMute = 0x009AA6B2;
constexpr u32 kInkDim = 0x006B7682;

// Dark-mode auxiliary chrome tones (preserving exact historical literals).
constexpr u32 kDarkTabHover = 0x0018202A;
constexpr u32 kDarkPromptBg = 0x000D131A;
constexpr u32 kDarkAskActiveBg = 0x001E2936;
constexpr u32 kDarkScrim = 0x00050709;
constexpr u32 kDarkInkBright = 0x00E3E9EF;
constexpr u32 kDarkInkHover = 0x00FFFFFF;
constexpr u32 kDarkRowHover = 0x001E2733;
constexpr u32 kDarkRowSel = 0x001B3238;
constexpr u32 kDarkFocusHalo = 0x442DD4BF; // ARGB 27% teal halo

// Aurora Light palette (for DuetLight and other light-canvas themes).
constexpr u32 kLightCanvas = 0x00E6E9EE;
constexpr u32 kLightPanel = 0x00F4F6F9;
constexpr u32 kLightPanelHi = 0x00FFFFFF;
constexpr u32 kLightTabHover = 0x00EBF0F5;
constexpr u32 kLightPromptBg = 0x00FFFFFF;
constexpr u32 kLightAskActiveBg = 0x00DCEFEB;
constexpr u32 kLightScrim = 0x00C8D0DA;
constexpr u32 kLightBorder = 0x00C4CBD4;
constexpr u32 kLightInk = 0x00161F2B;
constexpr u32 kLightInkBright = 0x000D141C;
constexpr u32 kLightInkHover = 0x000B1118;
constexpr u32 kLightInkMute = 0x004B5765;
constexpr u32 kLightInkDim = 0x006A7684;
constexpr u32 kLightAccentTeal = 0x000F8C80;
constexpr u32 kLightAccentAmber = 0x00B5751A;
constexpr u32 kLightAccentDanger = 0x00D93832;
constexpr u32 kLightRowHover = 0x00E4ECF4;
constexpr u32 kLightRowSel = 0x00D5EFEA;
constexpr u32 kLightFocusHalo = 0x440F8C80; // ARGB 27% deep-teal halo

// Duet Aero Dark palette (Deep Cobalt Studio glass — matches ThemeId::DuetAero 0x000B1120).
constexpr u32 kAeroDarkCanvas = 0x00070D19;
constexpr u32 kAeroDarkPanel = 0x000E182B;
constexpr u32 kAeroDarkPanelHi = 0x0014223B;
constexpr u32 kAeroDarkTabHover = 0x00182946;
constexpr u32 kAeroDarkPromptBg = 0x000A1222;
constexpr u32 kAeroDarkAskActiveBg = 0x00162D4C;
constexpr u32 kAeroDarkScrim = 0x00040812;
constexpr u32 kAeroDarkBorder = 0x00243C61;
constexpr u32 kAeroDarkInk = 0x00D8E4F2;
constexpr u32 kAeroDarkInkBright = 0x00F0F6FC;
constexpr u32 kAeroDarkInkHover = 0x00FFFFFF;
constexpr u32 kAeroDarkInkMute = 0x0096ACC8;
constexpr u32 kAeroDarkInkDim = 0x0068809E;
constexpr u32 kAeroDarkAccentSky = 0x0038BDF8;
constexpr u32 kAeroDarkAccentAmber = 0x00F59E0B;
constexpr u32 kAeroDarkAccentDanger = 0x00EF4444;
constexpr u32 kAeroDarkRowHover = 0x00182B49;
constexpr u32 kAeroDarkRowSel = 0x00163452;
constexpr u32 kAeroDarkFocusHalo = 0x4438BDF8; // ARGB 27% sky-cobalt halo

// Duet Aero Light palette (Alabaster Frosted glass — matches ThemeId::DuetAeroLight 0x00F4F8FD).
constexpr u32 kAeroLightCanvas = 0x00E4EEF9;
constexpr u32 kAeroLightPanel = 0x00F2F7FD;
constexpr u32 kAeroLightPanelHi = 0x00FFFFFF;
constexpr u32 kAeroLightTabHover = 0x00E6F0FB;
constexpr u32 kAeroLightPromptBg = 0x00FFFFFF;
constexpr u32 kAeroLightAskActiveBg = 0x00D8ECFC;
constexpr u32 kAeroLightScrim = 0x00C2D4E8;
constexpr u32 kAeroLightBorder = 0x00B4CBE4;
constexpr u32 kAeroLightInk = 0x000F172A;
constexpr u32 kAeroLightInkBright = 0x00080E1A;
constexpr u32 kAeroLightInkHover = 0x00050912;
constexpr u32 kAeroLightInkMute = 0x003E5068;
constexpr u32 kAeroLightInkDim = 0x005C708A;
constexpr u32 kAeroLightAccentSky = 0x000284C7;
constexpr u32 kAeroLightAccentAmber = 0x00B4690E;
constexpr u32 kAeroLightAccentDanger = 0x00DC2626;
constexpr u32 kAeroLightRowHover = 0x00E0EEFC;
constexpr u32 kAeroLightRowSel = 0x00D2E7FB;
constexpr u32 kAeroLightFocusHalo = 0x440284C7; // ARGB 27% deep-cobalt halo

/// Rec. 601 perceived luma in [0, 255].
constexpr u32 RgbLuma(u32 rgb)
{
    const u32 r = (rgb >> 16) & 0xFFU;
    const u32 g = (rgb >> 8) & 0xFFU;
    const u32 b = rgb & 0xFFU;
    return (r * 77U + g * 150U + b * 29U) >> 8U;
}

/// True when `rgb` is a light surface (e.g. DuetLight 0xECEEF1 or white).
constexpr bool IsLightSurface(u32 rgb)
{
    return RgbLuma(rgb) > 128U;
}

/// Resolved browser chrome palette for either Aurora Dark or Aurora Light.
struct BrowserPalette
{
    bool light;
    u32 canvas;
    u32 panel;
    u32 panel_hi;
    u32 tab_hover;
    u32 prompt_bg;
    u32 ask_active_bg;
    u32 scrim;
    u32 border;
    u32 ink;
    u32 ink_bright;
    u32 ink_hover;
    u32 ink_mute;
    u32 ink_dim;
    u32 accent_teal;
    u32 accent_amber;
    u32 accent_danger;
    u32 row_hover;
    u32 row_sel;
    u32 focus_halo_argb;
};

constexpr BrowserPalette DarkPalette()
{
    return BrowserPalette{
        false,       kCanvas,      kPanel,        kPanelHi,       kDarkTabHover, kDarkPromptBg,  kDarkAskActiveBg,
        kDarkScrim,  kBorder,      kInk,          kDarkInkBright, kDarkInkHover, kInkMute,       kInkDim,
        kAccentTeal, kAccentAmber, kAccentDanger, kDarkRowHover,  kDarkRowSel,   kDarkFocusHalo,
    };
}

constexpr BrowserPalette LightPalette()
{
    return BrowserPalette{
        true,
        kLightCanvas,
        kLightPanel,
        kLightPanelHi,
        kLightTabHover,
        kLightPromptBg,
        kLightAskActiveBg,
        kLightScrim,
        kLightBorder,
        kLightInk,
        kLightInkBright,
        kLightInkHover,
        kLightInkMute,
        kLightInkDim,
        kLightAccentTeal,
        kLightAccentAmber,
        kLightAccentDanger,
        kLightRowHover,
        kLightRowSel,
        kLightFocusHalo,
    };
}

/// Duet Aero Dark palette (Deep Cobalt Studio glass).
constexpr BrowserPalette AeroDarkPalette()
{
    return BrowserPalette{
        false,
        kAeroDarkCanvas,
        kAeroDarkPanel,
        kAeroDarkPanelHi,
        kAeroDarkTabHover,
        kAeroDarkPromptBg,
        kAeroDarkAskActiveBg,
        kAeroDarkScrim,
        kAeroDarkBorder,
        kAeroDarkInk,
        kAeroDarkInkBright,
        kAeroDarkInkHover,
        kAeroDarkInkMute,
        kAeroDarkInkDim,
        kAeroDarkAccentSky,
        kAeroDarkAccentAmber,
        kAeroDarkAccentDanger,
        kAeroDarkRowHover,
        kAeroDarkRowSel,
        kAeroDarkFocusHalo,
    };
}

/// Duet Aero Light palette (Alabaster Frosted glass).
constexpr BrowserPalette AeroLightPalette()
{
    return BrowserPalette{
        true,
        kAeroLightCanvas,
        kAeroLightPanel,
        kAeroLightPanelHi,
        kAeroLightTabHover,
        kAeroLightPromptBg,
        kAeroLightAskActiveBg,
        kAeroLightScrim,
        kAeroLightBorder,
        kAeroLightInk,
        kAeroLightInkBright,
        kAeroLightInkHover,
        kAeroLightInkMute,
        kAeroLightInkDim,
        kAeroLightAccentSky,
        kAeroLightAccentAmber,
        kAeroLightAccentDanger,
        kAeroLightRowHover,
        kAeroLightRowSel,
        kAeroLightFocusHalo,
    };
}

/// Resolve the dynamic browser palette from the active theme's browser client
/// background colour. Dark Duet themes stay pixel-identical to DarkPalette(),
/// DuetLight/Classic stay LightPalette(), and DuetAero/DuetAeroLight resolve
/// their cobalt/alabaster glass palettes.
constexpr BrowserPalette ResolvePalette(u32 client_bg_rgb)
{
    if (client_bg_rgb == 0x000B1120U)
    {
        return AeroDarkPalette();
    }
    if (client_bg_rgb == 0x00F4F8FDU)
    {
        return AeroLightPalette();
    }
    return IsLightSurface(client_bg_rgb) ? LightPalette() : DarkPalette();
}

/// Adapt a dark-token accent colour for the active palette (identity in dark
/// Duet mode; maps teal/amber/danger/dim/tile accents to crisp equivalents on
/// Aurora Light and Duet Aero Dark/Light).
constexpr u32 AdaptAccent(u32 accent_rgb, const BrowserPalette& pal)
{
    if (!pal.light && pal.accent_teal == kAccentTeal)
    {
        return accent_rgb;
    }
    if (accent_rgb == kAccentTeal)
    {
        return pal.accent_teal;
    }
    if (accent_rgb == kAccentAmber)
    {
        return pal.accent_amber;
    }
    if (accent_rgb == kAccentDanger)
    {
        return pal.accent_danger;
    }
    if (accent_rgb == kInkDim)
    {
        return pal.ink_dim;
    }
    if (accent_rgb == kInkMute)
    {
        return pal.ink_mute;
    }
    if (accent_rgb == kInk)
    {
        return pal.ink;
    }
    if (pal.light)
    {
        if (accent_rgb == 0x005B8DEFU)
        {
            return 0x002563EBU; // GitHub royal cobalt on light panels
        }
        if (accent_rgb == 0x002F9E78U)
        {
            return 0x0015805DU; // Wiki deep emerald on light panels
        }
    }
    return accent_rgb;
}

} // namespace duetos::apps::browser::tokens
