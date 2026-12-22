#include "drivers/video/netpanel.h"

#include "drivers/net/net.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/shadow.h"
#include "drivers/video/theme.h"
#include "net/stack.h"

namespace duetos::drivers::video
{

namespace
{

// --- Geometry ---
//
// Two layouts: a small Preview pill, a tall Full panel. Both
// anchor at (g_ax, g_ay) — caller positions them above the
// taskbar tray cell.
constexpr u32 kPreviewW = 220;
constexpr u32 kPreviewH = 56;
constexpr u32 kFullW = 320;
// Height grows with content but is capped to avoid going past the
// top of the framebuffer on small modes. Computed dynamically;
// see ComputeFullHeight().
constexpr u32 kFullHMin = 200;
constexpr u32 kFullHMax = 460;

constexpr u32 kMargin = 10;
constexpr u32 kRowH = 14;
constexpr u32 kSectionGap = 8;

// Theme-driven chrome palette — overridable via NetPanelSetColours.
// Defaults match the original v0 hardcoded slate-blue look so a
// kernel that never calls the setter sees the panel unchanged.
constinit u32 g_body_rgb = 0x00303848;
constinit u32 g_border_rgb = 0x00101828;
constinit u32 g_header_rgb = 0x00406090;
constinit u32 g_ink_rgb = 0x00FFFFFF;
constinit u32 g_button_rgb = 0x00406090;

// Semantic indicators — kept hardcoded since they encode link
// state, not theme identity. Online == green, pending == amber,
// disconnected == dim slate.
constexpr u32 kAccentRgb = 0x0054C06A; // green: connected
constexpr u32 kWarnRgb = 0x00C0A040;   // amber: pending
constexpr u32 kDimRgb = 0x00707884;

// Saturating per-channel lighten — file-local copy.
u32 LightenRgb(u32 rgb, u32 amount)
{
    u32 r = ((rgb >> 16) & 0xFFU) + amount;
    u32 g = ((rgb >> 8) & 0xFFU) + amount;
    u32 b = (rgb & 0xFFU) + amount;
    if (r > 0xFFU)
        r = 0xFFU;
    if (g > 0xFFU)
        g = 0xFFU;
    if (b > 0xFFU)
        b = 0xFFU;
    return (r << 16) | (g << 8) | b;
}

constinit NetPanelMode g_mode = NetPanelMode::Closed;
constinit u32 g_ax = 0;
constinit u32 g_ay = 0;
constinit u32 g_height = 0;
constinit u32 g_renew_x = 0;
constinit u32 g_renew_y = 0;
constinit u32 g_renew_w = 0;
constinit u32 g_renew_h = 0;

// --- Tiny string helpers ---

OverlayFrostedThemeInput BuildNetPanelThemeInput(const Theme& th)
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

void WriteAt(u32 x, u32 y, const char* s, u32 fg, u32 bg, bool use_chrome = false,
             ChromeTextWeight weight = ChromeTextWeight::Regular)
{
    if (use_chrome)
    {
        ChromeTextDraw(ChromeTextRole::Caption, x, y, s, fg, bg, weight);
    }
    else
    {
        FramebufferDrawString(x, y, s, fg, bg);
    }
}

u32 FormatU64Dec(u64 v, char* buf, u32 cap)
{
    if (cap < 2)
    {
        if (cap == 1)
            buf[0] = '\0';
        return 0;
    }
    char tmp[24];
    u32 n = 0;
    if (v == 0)
        tmp[n++] = '0';
    else
        while (v > 0 && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
    if (n > cap - 1)
        n = cap - 1;
    for (u32 i = 0; i < n; ++i)
        buf[i] = tmp[n - 1 - i];
    buf[n] = '\0';
    return n;
}

// "10.0.2.15" — 4 dotted-quad octets into `buf`. Returns chars
// written (excluding NUL).
u32 FormatIpv4(duetos::net::Ipv4Address ip, char* buf, u32 cap)
{
    u32 off = 0;
    for (u32 i = 0; i < 4; ++i)
    {
        if (i != 0)
        {
            if (off + 1 >= cap)
                break;
            buf[off++] = '.';
        }
        char tmp[4];
        const u32 n = FormatU64Dec(ip.octets[i], tmp, sizeof(tmp));
        for (u32 j = 0; j < n && off + 1 < cap; ++j)
            buf[off++] = tmp[j];
    }
    if (off < cap)
        buf[off] = '\0';
    return off;
}

// Place an "IP: a.b.c.d" line.
void DrawLabelValue(u32 x, u32 y, const char* label, const char* value, u32 bg, u32 dim_rgb, u32 ink_rgb,
                    bool use_chrome)
{
    WriteAt(x, y, label, dim_rgb, bg, use_chrome);
    u32 offset = 0u;
    if (use_chrome)
    {
        offset = ChromeTextMeasure(ChromeTextRole::Caption, label) + 8u;
        if (offset < 32u)
        {
            offset = 32u;
        }
    }
    else
    {
        u32 i = 0u;
        while (label[i] != '\0')
            ++i;
        offset = i * 8u + 8u;
    }
    WriteAt(x + offset, y, value, ink_rgb, bg, use_chrome);
}

bool Ipv4IsZero(duetos::net::Ipv4Address ip)
{
    for (u32 i = 0; i < 4; ++i)
        if (ip.octets[i] != 0)
            return false;
    return true;
}

duetos::net::Ipv4InterfaceConfig ActiveIpv4Config()
{
    u32 iface_index = duetos::net::kInvalidNetInterfaceIndex;
    duetos::net::Ipv4InterfaceConfig config{};
    (void)duetos::net::ActiveIpv4ConfigRead(&iface_index, &config);
    return config;
}

struct NicPanelPresence
{
    bool discovered;
    bool driver_online;
    bool link_up;
};

NicPanelPresence ReadNicPanelPresence()
{
    NicPanelPresence presence{};
    const u64 count = duetos::drivers::net::NicCount();
    for (u64 i = 0; i < count; ++i)
    {
        duetos::drivers::net::NicInfo nic{};
        if (!duetos::drivers::net::NicSnapshot(i, &nic))
            break;
        presence.discovered = true;
        presence.driver_online = presence.driver_online || nic.driver_online;
        presence.link_up = presence.link_up || (nic.driver_online && nic.link_up);
    }
    return presence;
}

u32 ComputeFullHeight()
{
    // Header (24) + connection summary (28) + section gap.
    u32 h = kMargin + 24 + 4 + 28 + kSectionGap;
    // Wireless section header + up to 3 lines (count + shell-status +
    // firmware-pending hint when a driver shell bound).
    h += 12 + kRowH * 3 + kSectionGap;
    // Wired section header + per-NIC: 1 chrome line + 3 detail lines.
    h += 12; // section header
    const u64 nics = duetos::drivers::net::NicCount();
    if (nics == 0)
    {
        h += kRowH;
    }
    else
    {
        for (u64 i = 0; i < nics; ++i)
        {
            if (duetos::drivers::net::NicIsWireless(i))
                continue;
            // Heading + ip + gateway + dns = 4 rows per wired NIC.
            h += kRowH * 4 + 4;
        }
    }
    h += kSectionGap;
    // Renew button row.
    h += 28 + kMargin;
    if (h < kFullHMin)
        h = kFullHMin;
    if (h > kFullHMax)
        h = kFullHMax;
    return h;
}

void DrawHeader(u32 ax, u32 ay, u32 w, const char* title, const OverlayFrostedPalette& pal)
{
    const u32 hx = ax + kMargin;
    const u32 hy = ay + kMargin;
    const u32 hw = w - kMargin * 2;
    if (pal.aurora_glass)
    {
        const u32 hdr_bg = BlendOver(pal.surface_rgb, pal.accent_rgb, pal.is_light ? 36u : 52u);
        FramebufferFillRoundRect(hx, hy, hw, 22u, 6u, hdr_bg);
        const u32 th = ChromeTextRoleHeight(ChromeTextRole::Caption);
        const u32 ty = hy + (22u > th ? (22u - th) / 2u : 0u);
        WriteAt(hx + 8u, ty, title, pal.ink_rgb, hdr_bg, true, ChromeTextWeight::Bold);
        return;
    }
    FramebufferFillRect(hx, hy, hw, 22u, g_header_rgb);
    const u32 tx = hx + 6u;
    const u32 ty = hy + (22u - 8u) / 2u;
    // On High Contrast the header is the yellow accent: white on it is 1.07:1.
    WriteAt(tx, ty, title, OverlayContrastInk(g_header_rgb), g_header_rgb);
}

void DrawPreview()
{
    const Theme& th = ThemeCurrent();
    const OverlayFrostedPalette pal = ComputeOverlayFrostedPalette(BuildNetPanelThemeInput(th));
    const u8 atlas_opacity = ThemeTactilityEffective() ? ThemeIntensityEffective(th.shadow_intensity_active) : u8{0};
    if (atlas_opacity > 0)
    {
        RenderSoftShadow(static_cast<i32>(g_ax), static_cast<i32>(g_ay), kPreviewW, kPreviewH, 12U, atlas_opacity,
                         0x00000000U);
    }
    else
    {
        FramebufferDropShadow(g_ax, g_ay, kPreviewW, kPreviewH, 4, 0x60);
    }

    const u32 text_bg = pal.aurora_glass ? pal.surface_rgb : g_body_rgb;
    const u32 ink = pal.aurora_glass ? pal.ink_rgb : g_ink_rgb;
    const u32 dim = pal.aurora_glass ? pal.muted_ink_rgb : kDimRgb;
    const u32 online_rgb = pal.aurora_glass ? pal.success_rgb : kAccentRgb;
    const u32 warn_rgb = pal.aurora_glass ? pal.warning_rgb : kWarnRgb;

    if (pal.aurora_glass)
    {
        const u32 radius = (pal.corner_radius > 10u) ? 10u : pal.corner_radius;
        FramebufferApplyBackdropBlur(g_ax, g_ay, kPreviewW, kPreviewH, 5u, 2u, pal.glass_argb, radius);
        FramebufferDrawRoundRect(g_ax, g_ay, kPreviewW, kPreviewH, radius, pal.border_rgb);
        if (kPreviewW > 2u * radius)
        {
            FramebufferBlendFill(g_ax + radius, g_ay + 1u, kPreviewW - 2u * radius, 1u, pal.sheen_argb);
        }
    }
    else
    {
        FramebufferFillRectGradient(g_ax, g_ay, kPreviewW, kPreviewH, LightenRgb(g_body_rgb, 14), g_body_rgb);
        if (kPreviewW > 4)
        {
            FramebufferFillRect(g_ax + 2, g_ay + 1, kPreviewW - 4, 1, LightenRgb(g_body_rgb, 36));
        }
        FramebufferDrawRect(g_ax, g_ay, kPreviewW, kPreviewH, g_border_rgb, 1);
    }

    const auto ipv4 = ActiveIpv4Config();
    const NicPanelPresence presence = ReadNicPanelPresence();
    const bool online = presence.link_up && ipv4.source != duetos::net::Ipv4ConfigSource::None;

    // Status pip.
    const u32 dot = 8;
    const u32 dot_x = g_ax + 10;
    const u32 dot_y = g_ay + 10;
    const u32 dot_rgb = !presence.discovered || !presence.driver_online ? dim : (online ? online_rgb : warn_rgb);
    if (pal.aurora_glass)
    {
        FramebufferFillRoundRect(dot_x, dot_y, dot, dot, 4u, dot_rgb);
    }
    else
    {
        FramebufferFillRect(dot_x, dot_y, dot, dot, dot_rgb);
    }

    const char* status = !presence.discovered      ? "OFFLINE (no NIC)"
                         : !presence.driver_online ? "OFFLINE (no driver)"
                         : !presence.link_up       ? "OFFLINE (link down)"
                         : online                  ? "CONNECTED"
                                                   : "PENDING (DHCP)";
    WriteAt(g_ax + 26, g_ay + 9, status, ink, text_bg, pal.aurora_glass,
            pal.aurora_glass ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);

    // IP line below.
    char buf[24];
    if (online)
    {
        char ipbuf[20];
        FormatIpv4(ipv4.address, ipbuf, sizeof(ipbuf));
        u32 off = 0;
        const char* lab = "IP ";
        while (lab[off] != '\0')
        {
            buf[off] = lab[off];
            ++off;
        }
        for (u32 i = 0; ipbuf[i] != '\0' && off + 1 < sizeof(buf); ++i)
            buf[off++] = ipbuf[i];
        buf[off] = '\0';
        WriteAt(g_ax + 10, g_ay + 26, buf, ink, text_bg, pal.aurora_glass);
    }
    else
    {
        WriteAt(g_ax + 10, g_ay + 26, "click for details", dim, text_bg, pal.aurora_glass);
    }

    // Hint at the bottom that clicking expands.
    WriteAt(g_ax + 10, g_ay + 40, "click to expand", dim, text_bg, pal.aurora_glass);
}

void DrawWirelessSection(u32 ax, u32& y, u32 w, const OverlayFrostedPalette& pal)
{
    const bool use_chrome = pal.aurora_glass;
    const u32 bg = use_chrome ? pal.surface_rgb : g_body_rgb;
    const u32 ink = use_chrome ? pal.ink_rgb : g_ink_rgb;
    const u32 dim = use_chrome ? pal.muted_ink_rgb : kDimRgb;
    const u32 accent = use_chrome ? pal.accent_rgb : kAccentRgb;
    const u32 ok_rgb = use_chrome ? pal.success_rgb : kAccentRgb;
    const u32 warn_rgb = use_chrome ? pal.warning_rgb : kWarnRgb;

    WriteAt(ax + kMargin, y, "WIRELESS", accent, bg, use_chrome,
            use_chrome ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
    y += 12;
    const auto wifi = duetos::drivers::net::WirelessStatusRead();
    if (wifi.adapters_detected == 0)
    {
        WriteAt(ax + kMargin, y, "  no wireless adapter", dim, bg, use_chrome);
        y += kRowH;
        WriteAt(ax + kMargin, y, "  (use wired below)", dim, bg, use_chrome);
        y += kRowH;
        (void)w;
        return;
    }
    char line[40];
    u32 off = 0;
    const char* p = "  ";
    while (*p != '\0')
        line[off++] = *p++;
    char nbuf[8];
    FormatU64Dec(wifi.adapters_detected, nbuf, sizeof(nbuf));
    for (u32 i = 0; nbuf[i] != '\0' && off + 1 < sizeof(line); ++i)
        line[off++] = nbuf[i];
    p = " adapter(s) detected";
    while (*p != '\0' && off + 1 < sizeof(line))
        line[off++] = *p++;
    line[off] = '\0';
    WriteAt(ax + kMargin, y, line, ink, bg, use_chrome);
    y += kRowH;
    if (wifi.drivers_online > 0)
    {
        WriteAt(ax + kMargin, y, "  driver shell online", ok_rgb, bg, use_chrome);
        y += kRowH;
        WriteAt(ax + kMargin, y, "  (firmware loader pending)", dim, bg, use_chrome);
        y += kRowH;
    }
    else
    {
        WriteAt(ax + kMargin, y, "  no wireless driver online", warn_rgb, bg, use_chrome);
        y += kRowH;
    }
}

void DrawWiredSection(u32 ax, u32& y, const OverlayFrostedPalette& pal)
{
    const bool use_chrome = pal.aurora_glass;
    const u32 bg = use_chrome ? pal.surface_rgb : g_body_rgb;
    const u32 ink = use_chrome ? pal.ink_rgb : g_ink_rgb;
    const u32 dim = use_chrome ? pal.muted_ink_rgb : kDimRgb;
    const u32 accent = use_chrome ? pal.accent_rgb : kAccentRgb;
    const u32 ok_rgb = use_chrome ? pal.success_rgb : kAccentRgb;
    const u32 warn_rgb = use_chrome ? pal.warning_rgb : kWarnRgb;

    WriteAt(ax + kMargin, y, "WIRED", accent, bg, use_chrome,
            use_chrome ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
    y += 12;
    const u64 nics = duetos::drivers::net::NicCount();
    bool printed = false;
    char buf[40];
    for (u64 i = 0; i < nics; ++i)
    {
        duetos::drivers::net::NicInfo nic{};
        if (!duetos::drivers::net::NicSnapshot(i, &nic))
            break;
        if (nic.subclass == duetos::drivers::net::kPciSubclassOther ||
            duetos::drivers::net::nic_ids::NicFamilyLooksWireless(nic.family))
            continue;
        printed = true;
        u32 off = 0;
        const char* p = "  net";
        while (*p != '\0' && off + 1 < sizeof(buf))
            buf[off++] = *p++;
        char nbuf[4];
        FormatU64Dec(i, nbuf, sizeof(nbuf));
        for (u32 j = 0; nbuf[j] != '\0' && off + 1 < sizeof(buf); ++j)
            buf[off++] = nbuf[j];
        if (off + 1 < sizeof(buf))
            buf[off++] = ' ';
        if (nic.vendor != nullptr)
            for (u32 j = 0; nic.vendor[j] != '\0' && off + 1 < sizeof(buf); ++j)
                buf[off++] = nic.vendor[j];
        buf[off] = '\0';
        WriteAt(ax + kMargin, y, buf, ink, bg, use_chrome);
        const char* link = nic.link_up ? "UP" : "DOWN";
        const u32 link_w = use_chrome ? ChromeTextMeasure(ChromeTextRole::Caption, link, ChromeTextWeight::Bold)
                                      : ((nic.link_up ? 2u : 4u) * 8u);
        const u32 link_x = ax + kFullW - kMargin - link_w;
        WriteAt(link_x, y, link, nic.link_up ? ok_rgb : dim, bg, use_chrome,
                use_chrome ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
        y += kRowH;

        const auto ipv4 = duetos::net::InterfaceIpv4ConfigRead(static_cast<u32>(i));
        char ipbuf[20];
        FormatIpv4(ipv4.address, ipbuf, sizeof(ipbuf));
        if (Ipv4IsZero(ipv4.address))
            DrawLabelValue(ax + kMargin + 16, y, "ip ", "(no lease yet)", bg, dim, ink, use_chrome);
        else
            DrawLabelValue(ax + kMargin + 16, y, "ip ", ipbuf, bg, dim, ink, use_chrome);
        y += kRowH;

        if (ipv4.source != duetos::net::Ipv4ConfigSource::None)
        {
            if (Ipv4IsZero(ipv4.gateway))
                DrawLabelValue(ax + kMargin + 16, y, "gw ", "(none)", bg, dim, ink, use_chrome);
            else
            {
                FormatIpv4(ipv4.gateway, ipbuf, sizeof(ipbuf));
                DrawLabelValue(ax + kMargin + 16, y, "gw ", ipbuf, bg, dim, ink, use_chrome);
            }
            y += kRowH;
            if (Ipv4IsZero(ipv4.dns))
                DrawLabelValue(ax + kMargin + 16, y, "dns", "(none)", bg, dim, ink, use_chrome);
            else
            {
                FormatIpv4(ipv4.dns, ipbuf, sizeof(ipbuf));
                DrawLabelValue(ax + kMargin + 16, y, "dns", ipbuf, bg, dim, ink, use_chrome);
            }
            y += kRowH;
        }
        else
        {
            WriteAt(ax + kMargin + 16, y, "no DHCP lease - try RENEW", warn_rgb, bg, use_chrome);
            y += kRowH;
            y += kRowH;
        }
        y += 4;
    }
    if (!printed)
    {
        WriteAt(ax + kMargin, y, "  no wired adapter", dim, bg, use_chrome);
        y += kRowH;
    }
}

void DrawFull()
{
    g_height = ComputeFullHeight();
    const Theme& th = ThemeCurrent();
    const OverlayFrostedPalette pal = ComputeOverlayFrostedPalette(BuildNetPanelThemeInput(th));
    const u8 atlas_opacity = ThemeTactilityEffective() ? ThemeIntensityEffective(th.shadow_intensity_active) : u8{0};
    if (atlas_opacity > 0)
    {
        RenderSoftShadow(static_cast<i32>(g_ax), static_cast<i32>(g_ay), kFullW, g_height, 16U, atlas_opacity,
                         0x00000000U);
    }
    else
    {
        FramebufferDropShadow(g_ax, g_ay, kFullW, g_height, 4, 0x60);
    }

    const bool use_chrome = pal.aurora_glass;
    const u32 text_bg = use_chrome ? pal.surface_rgb : g_body_rgb;
    const u32 ink = use_chrome ? pal.ink_rgb : g_ink_rgb;
    const u32 dim = use_chrome ? pal.muted_ink_rgb : kDimRgb;
    const u32 ok_rgb = use_chrome ? pal.success_rgb : kAccentRgb;
    const u32 warn_rgb = use_chrome ? pal.warning_rgb : kWarnRgb;

    if (pal.aurora_glass)
    {
        const u32 radius = pal.corner_radius;
        FramebufferApplyBackdropBlur(g_ax, g_ay, kFullW, g_height, 5u, 2u, pal.glass_argb, radius);
        FramebufferDrawRoundRect(g_ax, g_ay, kFullW, g_height, radius, pal.border_rgb);
        if (kFullW > 2u * radius)
        {
            FramebufferBlendFill(g_ax + radius, g_ay + 1u, kFullW - 2u * radius, 1u, pal.sheen_argb);
        }
    }
    else
    {
        FramebufferFillRectGradient(g_ax, g_ay, kFullW, g_height, LightenRgb(g_body_rgb, 14), g_body_rgb);
        if (kFullW > 4)
        {
            FramebufferFillRect(g_ax + 2, g_ay + 1, kFullW - 4, 1, LightenRgb(g_body_rgb, 36));
        }
        FramebufferDrawRect(g_ax, g_ay, kFullW, g_height, g_border_rgb, 1);
    }

    DrawHeader(g_ax, g_ay, kFullW, "NETWORK", pal);
    u32 y = g_ay + kMargin + 22 + 6;

    // Connection summary line.
    const auto ipv4 = ActiveIpv4Config();
    const NicPanelPresence presence = ReadNicPanelPresence();
    const bool online = presence.link_up && ipv4.source != duetos::net::Ipv4ConfigSource::None;
    const u32 dot = 10;
    const u32 dot_rgb = !presence.discovered || !presence.driver_online ? dim : (online ? ok_rgb : warn_rgb);
    if (pal.aurora_glass)
    {
        FramebufferFillRoundRect(g_ax + kMargin, y + 2, dot, dot, 5u, dot_rgb);
    }
    else
    {
        FramebufferFillRect(g_ax + kMargin, y + 2, dot, dot, dot_rgb);
    }
    const char* status = !presence.discovered      ? "OFFLINE - no NIC discovered"
                         : !presence.driver_online ? "OFFLINE - no driver online"
                         : !presence.link_up       ? "OFFLINE - link down"
                         : online                  ? "CONNECTED"
                                                   : "PENDING - waiting for DHCP";
    WriteAt(g_ax + kMargin + dot + 6, y + 1, status, ink, text_bg, use_chrome,
            use_chrome ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
    y += kRowH + 4;
    if (online)
    {
        char ipbuf[20];
        FormatIpv4(ipv4.address, ipbuf, sizeof(ipbuf));
        DrawLabelValue(g_ax + kMargin + dot + 6, y, "IP ", ipbuf, text_bg, dim, ink, use_chrome);
        y += kRowH;
    }
    else
    {
        y += kRowH;
    }
    y += kSectionGap;

    DrawWirelessSection(g_ax, y, kFullW, pal);
    y += kSectionGap;

    DrawWiredSection(g_ax, y, pal);
    y += kSectionGap;

    // Renew button anchored to the bottom-right.
    const u32 btn_w = 100;
    const u32 btn_h = 22;
    g_renew_x = g_ax + kFullW - kMargin - btn_w;
    g_renew_y = g_ay + g_height - kMargin - btn_h;
    g_renew_w = btn_w;
    g_renew_h = btn_h;
    if (pal.aurora_glass)
    {
        u32 cur_x = 0u;
        u32 cur_y = 0u;
        OverlayCursorFor(OverlaySurface::NetPanel, &cur_x, &cur_y);
        const bool hov = NetPanelRenewButtonContains(cur_x, cur_y);
        const u32 btn_bg = hov ? BlendOver(pal.accent_rgb, 0x00FFFFFFu, 28u) : pal.accent_rgb;
        const u32 btn_fg = OverlayContrastInk(btn_bg);
        FramebufferFillRoundRect(g_renew_x, g_renew_y, btn_w, btn_h, 6u, btn_bg);
        FramebufferDrawRoundRect(g_renew_x, g_renew_y, btn_w, btn_h, 6u, hov ? pal.ink_rgb : pal.border_rgb);
        const u32 lbl_w = ChromeTextMeasure(ChromeTextRole::Caption, "RENEW", ChromeTextWeight::Bold);
        const u32 lbl_h = ChromeTextRoleHeight(ChromeTextRole::Caption);
        WriteAt(g_renew_x + (btn_w > lbl_w ? (btn_w - lbl_w) / 2u : 4u),
                g_renew_y + (btn_h > lbl_h ? (btn_h - lbl_h) / 2u : 2u), "RENEW", btn_fg, btn_bg, true,
                ChromeTextWeight::Bold);
        WriteAt(g_ax + kMargin, g_renew_y + (btn_h > lbl_h ? (btn_h - lbl_h) / 2u : 2u), "click outside to close", dim,
                text_bg, true);
    }
    else
    {
        FramebufferFillRect(g_renew_x, g_renew_y, btn_w, btn_h, g_button_rgb);
        FramebufferDrawRect(g_renew_x, g_renew_y, btn_w, btn_h, g_border_rgb, 1);
        const u32 lbl_w = 5 * 8; // "RENEW"
        WriteAt(g_renew_x + (btn_w - lbl_w) / 2, g_renew_y + (btn_h - 8) / 2, "RENEW", OverlayContrastInk(g_button_rgb),
                g_button_rgb);
        WriteAt(g_ax + kMargin, g_renew_y + (btn_h - 8) / 2, "click outside to close", kDimRgb, g_body_rgb);
    }
}

} // namespace

void NetPanelSetColours(u32 body_rgb, u32 border_rgb, u32 header_rgb, u32 ink_rgb, u32 button_rgb)
{
    g_body_rgb = body_rgb;
    g_border_rgb = border_rgb;
    g_header_rgb = header_rgb;
    g_ink_rgb = ink_rgb;
    g_button_rgb = button_rgb;
}

void NetPanelOpen(u32 ax, u32 ay, NetPanelMode mode)
{
    g_ax = ax;
    g_ay = ay;
    g_mode = mode;
    if (mode == NetPanelMode::Preview)
        g_height = kPreviewH;
    else if (mode == NetPanelMode::Full)
        g_height = ComputeFullHeight();
    else
        g_height = 0;
}

void NetPanelClose()
{
    const bool was_open = (g_mode != NetPanelMode::Closed);
    g_mode = NetPanelMode::Closed;
    g_height = 0;
    g_renew_x = g_renew_y = g_renew_w = g_renew_h = 0;
    if (was_open)
    {
        FramebufferDropSnapshot();
    }
}

NetPanelMode NetPanelCurrentMode()
{
    return g_mode;
}

bool NetPanelIsOpen()
{
    return g_mode != NetPanelMode::Closed;
}

void NetPanelRedraw()
{
    if (g_mode == NetPanelMode::Closed)
        return;
    if (g_mode == NetPanelMode::Preview)
        DrawPreview();
    else
        DrawFull();
}

bool NetPanelContains(u32 x, u32 y)
{
    if (g_mode == NetPanelMode::Closed)
        return false;
    const u32 w = (g_mode == NetPanelMode::Preview) ? kPreviewW : kFullW;
    const u32 h = (g_mode == NetPanelMode::Preview) ? kPreviewH : g_height;
    return x >= g_ax && x < g_ax + w && y >= g_ay && y < g_ay + h;
}

bool NetPanelRenewButtonContains(u32 x, u32 y)
{
    if (g_mode != NetPanelMode::Full || g_renew_w == 0)
        return false;
    return x >= g_renew_x && x < g_renew_x + g_renew_w && y >= g_renew_y && y < g_renew_y + g_renew_h;
}

bool NetPanelDoRenew()
{
    const u64 count = duetos::net::InterfaceCount();
    for (u32 i = 0; i < count; ++i)
    {
        if (!duetos::net::InterfaceIsBound(i))
            continue;
        if (duetos::net::InterfaceIpv4ConfigRead(i).source == duetos::net::Ipv4ConfigSource::Static)
            continue;
        return duetos::net::DhcpStart(i);
    }
    return false;
}

u32 NetPanelWidth()
{
    if (g_mode == NetPanelMode::Preview)
        return kPreviewW;
    return kFullW;
}

u32 NetPanelHeight()
{
    if (g_mode == NetPanelMode::Preview)
        return kPreviewH;
    if (g_mode == NetPanelMode::Full)
        return g_height ? g_height : ComputeFullHeight();
    return 0;
}

} // namespace duetos::drivers::video
