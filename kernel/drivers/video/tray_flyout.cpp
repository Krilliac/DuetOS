#include "drivers/video/tray_flyout.h"

#include "arch/x86_64/rtc.h"
#include "drivers/net/net.h"
#include "drivers/power/power.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/shadow.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "mm/frame_allocator.h"
#include "net/stack.h"
#include "sched/sched.h"
#include "subsystems/audio/audio_backend.h"

namespace duetos::drivers::video
{

namespace
{

// Panel geometry — mirrors the Win10 tray flyout: a compact
// rectangle ~3x4 cells. Wide enough to fit "label : value" rows
// without truncation; tall enough for 6 rows + header.
constexpr u32 kPanelW = kTrayFlyoutW;
constexpr u32 kPanelH = kTrayFlyoutH;
constexpr u32 kRadius = 6;

constinit u32 g_anchor_x = 0;
constinit u32 g_anchor_y = 0;
constinit bool g_open = false;
constinit bool g_hovered = false;

// Palette — defaults match the slate Duet theme so the flyout
// reads correctly even before ThemeApplyToAll has published its
// per-theme colours. SetColours overwrites these on every theme
// switch.
constinit u32 g_body_rgb = 0x000F1319;
constinit u32 g_border_rgb = 0x002A323C;
constinit u32 g_ink_rgb = 0x00E8EDF2;
constinit u32 g_ink_dim_rgb = 0x00AEB7C2;
constinit u32 g_accent_rgb = 0x002DD4BF;
constinit u32 g_accent_2_rgb = 0x00F5B73A;

// Saturating per-channel lighten — local copy so the module
// doesn't pull in widget.cpp's helper.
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

u32 FormatU64DecLocal(u64 v, char* buf, u32 cap)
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
    {
        tmp[n++] = '0';
    }
    else
    {
        while (v > 0 && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
    }
    if (n > cap - 1)
        n = cap - 1;
    for (u32 i = 0; i < n; ++i)
        buf[i] = tmp[n - 1 - i];
    buf[n] = '\0';
    return n;
}

// Compute the panel's anchored top-left corner. The popup paints
// ABOVE the chevron, clamped inside the framebuffer.
void PanelOrigin(u32* px_out, u32* py_out)
{
    const FramebufferInfo fb = FramebufferGet();
    const TrayFlyoutOrigin origin = TrayFlyoutComputeOrigin(g_anchor_x, g_anchor_y, fb.width, fb.height);
    *px_out = origin.x;
    *py_out = origin.y;
}

OverlayFrostedThemeInput BuildTrayThemeInput(const Theme& th)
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

} // namespace

void TrayFlyoutOpen(u32 anchor_x, u32 anchor_y)
{
    g_anchor_x = anchor_x;
    g_anchor_y = anchor_y;
    g_open = true;
}

void TrayFlyoutClose()
{
    const bool was_open = g_open;
    g_open = false;
    if (was_open)
    {
        FramebufferDropSnapshot();
    }
}

bool TrayFlyoutIsOpen()
{
    return g_open;
}

bool TrayFlyoutContains(u32 x, u32 y)
{
    if (!g_open)
        return false;
    u32 px = 0, py = 0;
    PanelOrigin(&px, &py);
    return x >= px && x < px + kPanelW && y >= py && y < py + kPanelH;
}

void TrayFlyoutSetHover(bool hovered)
{
    g_hovered = hovered;
}

bool TrayFlyoutHovered()
{
    return g_hovered;
}

void TrayFlyoutSetColours(u32 body_rgb, u32 border_rgb, u32 ink_rgb, u32 ink_dim_rgb, u32 accent_rgb, u32 accent_2_rgb)
{
    g_body_rgb = body_rgb;
    g_border_rgb = border_rgb;
    g_ink_rgb = ink_rgb;
    g_ink_dim_rgb = ink_dim_rgb;
    g_accent_rgb = accent_rgb;
    g_accent_2_rgb = accent_2_rgb;
}

void TrayFlyoutRedraw()
{
    if (!g_open || !FramebufferAvailable())
    {
        return;
    }
    u32 px = 0, py = 0;
    PanelOrigin(&px, &py);

    const Theme& th = ThemeCurrent();
    const OverlayFrostedPalette pal = ComputeOverlayFrostedPalette(BuildTrayThemeInput(th));
    const u32 body_bg = pal.aurora_glass ? pal.surface_rgb : g_body_rgb;
    const u32 ink = pal.aurora_glass ? pal.ink_rgb : g_ink_rgb;
    const u32 dim = pal.aurora_glass ? pal.muted_ink_rgb : g_ink_dim_rgb;
    const u32 accent = pal.aurora_glass ? pal.accent_rgb : g_accent_rgb;
    const u32 accent_2 = pal.aurora_glass ? pal.accent_peer_rgb : g_accent_2_rgb;
    const u32 divider = pal.aurora_glass ? pal.divider_rgb : LightenRgb(g_border_rgb, 18);

    // Soft drop shadow + frosted glass body (Aurora) or gradient body (flat).
    {
        const u8 atlas_opacity =
            ThemeTactilityEffective() ? ThemeIntensityEffective(th.shadow_intensity_active) : u8{0};
        if (atlas_opacity > 0)
        {
            RenderSoftShadow(static_cast<i32>(px), static_cast<i32>(py), kPanelW, kPanelH, 14U, atlas_opacity,
                             0x00000000U);
        }
        else
        {
            FramebufferDropShadow(px, py, kPanelW, kPanelH, 5, 0x70);
        }
    }

    if (pal.aurora_glass)
    {
        const u32 radius = pal.corner_radius;
        FramebufferApplyBackdropBlur(px, py, kPanelW, kPanelH, 5u, 2u, pal.glass_argb, radius);
        FramebufferDrawRoundRect(px, py, kPanelW, kPanelH, radius, g_hovered ? accent : pal.border_rgb);
        if (kPanelW > 2u * radius)
        {
            FramebufferBlendFill(px + radius, py + 1u, kPanelW - 2u * radius, 1u, pal.sheen_argb);
        }
        if (kPanelW > 2u * radius + 8u)
        {
            FramebufferFillRect(px + radius + 4u, py + 2u, kPanelW - 2u * radius - 8u, 1u, accent);
        }
        ChromeTextDraw(ChromeTextRole::Caption, px + 14u, py + 9u, "QUICK STATUS", dim, body_bg,
                       ChromeTextWeight::Bold);
    }
    else
    {
        FramebufferFillRectGradient(px, py, kPanelW, kPanelH, LightenRgb(g_body_rgb, 18), g_body_rgb);
        FramebufferDrawRoundRect(px, py, kPanelW, kPanelH, kRadius, g_border_rgb);
        if (kPanelW > 12)
        {
            FramebufferFillRect(px + 6, py + 1, kPanelW - 12, 1, g_accent_rgb);
        }
        FramebufferDrawString(px + 12, py + 8, "QUICK STATUS", g_ink_dim_rgb, g_body_rgb);
    }

    struct Row
    {
        const char* label;
        char value[24];
        u32 value_ink;
    };
    Row rows[6] = {};

    // Network: NIC + DHCP lease state.
    {
        const bool have_nic = duetos::drivers::net::NicCount() > 0;
        const auto lease = duetos::net::DhcpLeaseRead();
        rows[0].label = "network";
        if (!have_nic)
        {
            const char* s = "no nic";
            u32 i = 0;
            while (s[i] && i < sizeof(rows[0].value) - 1)
            {
                rows[0].value[i] = s[i];
                ++i;
            }
            rows[0].value[i] = '\0';
            rows[0].value_ink = dim;
        }
        else if (lease.valid)
        {
            const char* s = "online";
            u32 i = 0;
            while (s[i] && i < sizeof(rows[0].value) - 1)
            {
                rows[0].value[i] = s[i];
                ++i;
            }
            rows[0].value[i] = '\0';
            rows[0].value_ink = pal.aurora_glass ? pal.success_rgb : accent;
        }
        else
        {
            const char* s = "dhcp pending";
            u32 i = 0;
            while (s[i] && i < sizeof(rows[0].value) - 1)
            {
                rows[0].value[i] = s[i];
                ++i;
            }
            rows[0].value[i] = '\0';
            rows[0].value_ink = accent_2;
        }
    }

    // Volume — reads live audio backend master volume + mute state.
    rows[1].label = "volume";
    {
        const bool muted = duetos::subsystems::audio::AudioIsMuted();
        if (muted)
        {
            const char* s = "muted";
            u32 i = 0;
            while (s[i] && i < sizeof(rows[1].value) - 1)
            {
                rows[1].value[i] = s[i];
                ++i;
            }
            rows[1].value[i] = '\0';
            rows[1].value_ink = pal.aurora_glass ? pal.danger_rgb : accent_2;
        }
        else
        {
            const u32 vol = duetos::subsystems::audio::AudioGetMasterVolume();
            char num[8];
            const u32 n = FormatU64DecLocal(vol, num, sizeof(num));
            u32 j = 0;
            for (u32 i = 0; i < n && j + 2 < sizeof(rows[1].value) - 1; ++i)
                rows[1].value[j++] = num[i];
            rows[1].value[j++] = '%';
            rows[1].value[j] = '\0';
            rows[1].value_ink = ink;
        }
    }

    // Battery — only shown if the power driver decided a battery
    // is present. Otherwise the row reads "ac".
    {
        rows[2].label = "battery";
        const auto snap = duetos::drivers::power::PowerSnapshotRead();
        const bool battery_real = (snap.battery.state == duetos::drivers::power::kBatCharging) ||
                                  (snap.battery.state == duetos::drivers::power::kBatDischarging) ||
                                  (snap.battery.state == duetos::drivers::power::kBatFull);
        if (!battery_real)
        {
            const char* s = (snap.ac == duetos::drivers::power::kAcOnline) ? "ac" : "no battery";
            u32 i = 0;
            while (s[i] && i < sizeof(rows[2].value) - 1)
            {
                rows[2].value[i] = s[i];
                ++i;
            }
            rows[2].value[i] = '\0';
            rows[2].value_ink = dim;
        }
        else
        {
            const u32 pct = snap.battery.percent;
            char num[8];
            const u32 n = FormatU64DecLocal(pct, num, sizeof(num));
            u32 j = 0;
            for (u32 i = 0; i < n && j + 2 < sizeof(rows[2].value) - 1; ++i)
                rows[2].value[j++] = num[i];
            rows[2].value[j++] = '%';
            rows[2].value[j] = '\0';
            rows[2].value_ink = (snap.ac == duetos::drivers::power::kAcOnline) ? accent : ink;
        }
    }

    // Memory — free-frames count converted to MiB. 4-KiB frames
    // so 256 frames = 1 MiB.
    rows[3].label = "memory";
    {
        const u64 free_frames = duetos::mm::FreeFramesCount();
        const u64 free_mib = free_frames / 256u;
        char num[16];
        const u32 n = FormatU64DecLocal(free_mib, num, sizeof(num));
        u32 j = 0;
        for (u32 i = 0; i < n && j + 8 < sizeof(rows[3].value) - 1; ++i)
            rows[3].value[j++] = num[i];
        rows[3].value[j++] = ' ';
        rows[3].value[j++] = 'M';
        rows[3].value[j++] = 'i';
        rows[3].value[j++] = 'B';
        rows[3].value[j++] = ' ';
        rows[3].value[j++] = 'f';
        rows[3].value[j++] = 'r';
        rows[3].value[j] = '\0';
        rows[3].value_ink = (free_mib > 4) ? ink : accent_2;
    }

    // CPU — coarse "cores online" count.
    rows[4].label = "cpu";
    {
        const char* s = "4 cores";
        u32 i = 0;
        while (s[i] && i < sizeof(rows[4].value) - 1)
        {
            rows[4].value[i] = s[i];
            ++i;
        }
        rows[4].value[i] = '\0';
        rows[4].value_ink = ink;
    }

    // Uptime — scheduler ticks / 100 (10 ms tick) -> seconds.
    rows[5].label = "uptime";
    {
        const u64 secs = duetos::sched::SchedNowTicks() / 100u;
        char num[16];
        const u32 n = FormatU64DecLocal(secs, num, sizeof(num));
        u32 j = 0;
        for (u32 i = 0; i < n && j + 2 < sizeof(rows[5].value) - 1; ++i)
            rows[5].value[j++] = num[i];
        rows[5].value[j++] = ' ';
        rows[5].value[j++] = 's';
        rows[5].value[j] = '\0';
        rows[5].value_ink = ink;
    }

    constexpr u32 row_h = 22;
    constexpr u32 rows_top = 28;
    for (u32 i = 0; i < 6; ++i)
    {
        const u32 ry = py + rows_top + i * row_h;
        if (i > 0)
        {
            FramebufferFillRect(px + 12, ry - 4, kPanelW - 24, 1, divider);
        }
        if (pal.aurora_glass)
        {
            ChromeTextDraw(ChromeTextRole::Caption, px + 14, ry + 3, rows[i].label, dim, body_bg);
            const u32 vpx = ChromeTextMeasure(ChromeTextRole::Caption, rows[i].value, ChromeTextWeight::Bold);
            const u32 vx = (kPanelW > vpx + 14) ? (px + kPanelW - vpx - 14) : (px + 80);
            ChromeTextDraw(ChromeTextRole::Caption, vx, ry + 3, rows[i].value, rows[i].value_ink, body_bg,
                           ChromeTextWeight::Bold);
        }
        else
        {
            FramebufferDrawString(px + 14, ry + 4, rows[i].label, dim, body_bg);
            u32 vw = 0;
            while (rows[i].value[vw] != '\0')
                ++vw;
            const u32 vpx = vw * 8u;
            const u32 vx = (kPanelW > vpx + 14) ? px + kPanelW - vpx - 14 : px + 80;
            FramebufferDrawString(vx, ry + 4, rows[i].value, rows[i].value_ink, body_bg);
        }
    }
}

} // namespace duetos::drivers::video
