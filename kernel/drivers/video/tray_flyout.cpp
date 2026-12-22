#include "drivers/video/tray_flyout.h"

#include "arch/x86_64/rtc.h"
#include "drivers/net/net.h"
#include "drivers/power/backlight.h"
#include "drivers/power/power.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/overlay_order.h"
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

constinit ControlCenterCoreState g_cc{};
constinit ControlCenterAction g_last_cc_action{};
constinit ControlCenterListStreamsFn g_cc_list_fn = nullptr;
constinit ControlCenterSetStreamVolFn g_cc_set_vol_fn = nullptr;
constinit ControlCenterToggleStreamMuteFn g_cc_toggle_mute_fn = nullptr;

void SyncControlCenterLiveState()
{
    g_cc.SetMasterAudio(static_cast<u8>(duetos::subsystems::audio::AudioGetMasterVolume()),
                        duetos::subsystems::audio::AudioIsMuted());

    const auto bl = duetos::drivers::power::BacklightSnapshotRead();
    const bool bl_avail = duetos::drivers::power::BacklightIsAvailable(bl.status);
    if (bl_avail && bl.level_valid)
    {
        g_cc.SetBrightness(bl.level_pct, true);
    }
    else
    {
        g_cc.SetBrightness(g_cc.Brightness(), bl_avail);
    }

    const ShellStyleConfig& style = ShellStyleCurrent();
    g_cc.SetToggleState(ControlCenterToggleId::AutoBsp, style.tiling_mode == ShellTilingMode::AutoBsp);
    g_cc.SetToggleState(ControlCenterToggleId::AeroTheme, ThemeCurrentId() == ThemeId::DuetAero);

    if (g_cc_list_fn != nullptr)
    {
        ControlCenterAudioStream tmp[kControlCenterMaxStreams] = {};
        const u32 n = g_cc_list_fn(tmp, kControlCenterMaxStreams);
        g_cc.SetStreams(tmp, n);
    }
}

void DrawControlCenterSlider(const ControlCenterRect& tr, u8 pct, bool muted, u32 track_bg, u32 fill_rgb,
                             u32 thumb_fill, u32 border_rgb)
{
    FramebufferFillRoundRect(tr.x, tr.y, tr.w, tr.h, 3u, track_bg);
    const u32 clamped = (pct > 100u) ? 100u : static_cast<u32>(pct);
    const u32 fill_w = (clamped >= 100u) ? tr.w : (tr.w * clamped) / 100u;
    if (fill_w > 0u)
    {
        FramebufferFillRoundRect(tr.x, tr.y, fill_w, tr.h, 3u, muted ? border_rgb : fill_rgb);
    }
    constexpr u32 kThumbW = 10u;
    constexpr u32 kThumbH = 14u;
    const u32 travel = (tr.w > kThumbW) ? (tr.w - kThumbW) : 0u;
    const u32 tx = tr.x + static_cast<u32>((static_cast<u64>(travel) * clamped + 50ULL) / 100ULL);
    const u32 ty = (tr.y + tr.h / 2u > kThumbH / 2u) ? (tr.y + tr.h / 2u - kThumbH / 2u) : tr.y;
    FramebufferFillRoundRect(tx, ty, kThumbW, kThumbH, 5u, thumb_fill);
    FramebufferDrawRoundRect(tx, ty, kThumbW, kThumbH, 5u, muted ? border_rgb : fill_rgb);
}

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

void FormatPercentLabel(u8 pct, char* out, u32 cap)
{
    if (out == nullptr || cap < 2u)
    {
        return;
    }
    char num[8] = {};
    const u32 n = FormatU64DecLocal(pct, num, sizeof(num));
    u32 j = 0u;
    for (u32 i = 0u; i < n && j + 2u < cap; ++i)
    {
        out[j++] = num[i];
    }
    if (j + 1u < cap)
    {
        out[j++] = '%';
    }
    out[j] = '\0';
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
    if (IsDuetAeroTheme(ThemeCurrentId()))
    {
        g_open = false;
        ControlCenterOpen(anchor_x, anchor_y, false);
        return;
    }
    g_cc.Close();
    g_anchor_x = anchor_x;
    g_anchor_y = anchor_y;
    g_open = true;
}

void TrayFlyoutClose()
{
    const bool was_open = g_open || g_cc.IsOpen();
    g_open = false;
    g_cc.Close();
    if (was_open)
    {
        FramebufferDropSnapshot();
    }
}

bool TrayFlyoutIsOpen()
{
    return g_open || g_cc.IsOpen();
}

bool TrayFlyoutContains(u32 x, u32 y)
{
    if (g_cc.IsOpen())
    {
        return ControlCenterContains(x, y);
    }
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
    if (g_cc.IsOpen())
    {
        ControlCenterRedraw();
        return;
    }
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

void ControlCenterSetAudioCallbacks(ControlCenterListStreamsFn list_fn, ControlCenterSetStreamVolFn set_vol_fn,
                                    ControlCenterToggleStreamMuteFn toggle_mute_fn)
{
    g_cc_list_fn = list_fn;
    g_cc_set_vol_fn = set_vol_fn;
    g_cc_toggle_mute_fn = toggle_mute_fn;
}

void ControlCenterOpen(u32 anchor_x, u32 anchor_y, bool anchor_top)
{
    g_open = false;
    g_last_cc_action = {};
    g_cc.Open(anchor_x, anchor_y, anchor_top);
    SyncControlCenterLiveState();
}

void ControlCenterClose()
{
    const bool was_open = g_cc.IsOpen();
    g_last_cc_action = {};
    g_cc.Close();
    if (was_open)
    {
        FramebufferDropSnapshot();
    }
}

bool ControlCenterIsOpen()
{
    return g_cc.IsOpen();
}

bool ControlCenterContains(u32 x, u32 y)
{
    if (!g_cc.IsOpen() || !FramebufferAvailable())
    {
        return false;
    }
    const FramebufferInfo fb = FramebufferGet();
    return g_cc.Contains(x, y, fb.width, fb.height);
}

void ControlCenterSetToggleState(ControlCenterToggleId id, bool enabled)
{
    g_cc.SetToggleState(id, enabled);
}

void ControlCenterSyncStatus(bool guard_on, bool wg_on, bool vtd_on, bool bsp_on, bool aero_dark)
{
    g_cc.SetToggleState(ControlCenterToggleId::Guard, guard_on);
    g_cc.SetToggleState(ControlCenterToggleId::WireGuard, wg_on);
    g_cc.SetToggleState(ControlCenterToggleId::Vtd, vtd_on);
    g_cc.SetToggleState(ControlCenterToggleId::AutoBsp, bsp_on);
    g_cc.SetToggleState(ControlCenterToggleId::AeroTheme, aero_dark);
}

bool ControlCenterFeedMouse(u32 x, u32 y, bool press_edge, bool release_edge, bool left_down)
{
    if (!g_cc.IsOpen() || !FramebufferAvailable())
    {
        return false;
    }
    const FramebufferInfo fb = FramebufferGet();
    const bool was_open = g_cc.IsOpen();
    const bool consumed = g_cc.FeedMouse(x, y, press_edge, release_edge, left_down, fb.width, fb.height);

    // Capture the one-shot pending action ONLY — do NOT apply audio/backlight
    // side effects synchronously inside CompositorLock (Coordinator runs them
    // exactly once outside the lock in ExecuteControlCenterAction).
    if (consumed)
    {
        const ControlCenterAction peek = g_cc.TakePendingAction();
        if (peek.IsValid())
        {
            g_last_cc_action = peek;
        }
    }

    if (was_open && !g_cc.IsOpen())
    {
        FramebufferDropSnapshot();
    }
    return consumed;
}

ControlCenterAction ControlCenterTakePendingAction()
{
    ControlCenterAction out = g_last_cc_action;
    g_last_cc_action = {};
    if (!out.IsValid())
    {
        out = g_cc.TakePendingAction();
    }
    return out;
}

void ControlCenterRedraw()
{
    if (!g_cc.IsOpen() || !FramebufferAvailable())
    {
        return;
    }
    if (!g_last_cc_action.IsValid())
    {
        SyncControlCenterLiveState();
    }
    const FramebufferInfo fb = FramebufferGet();
    const ControlCenterLayout lay = g_cc.Layout(fb.width, fb.height);
    if (!lay.valid)
    {
        return;
    }

    const Theme& th = ThemeCurrent();
    const bool aero = IsDuetAeroTheme(ThemeCurrentId());
    const OverlayFrostedPalette pal = ComputeOverlayFrostedPalette(BuildTrayThemeInput(th));
    const bool light = pal.is_light;
    const u32 radius = aero ? 10u : (pal.aurora_glass ? pal.corner_radius : 6u);

    const u32 body_bg = aero ? (light ? 0x00DCEAF8U : 0x000F1624U) : (pal.aurora_glass ? pal.surface_rgb : g_body_rgb);
    const u32 ink = pal.aurora_glass ? pal.ink_rgb : g_ink_rgb;
    const u32 dim = pal.aurora_glass ? pal.muted_ink_rgb : g_ink_dim_rgb;
    const u32 accent = pal.aurora_glass ? pal.accent_rgb : g_accent_rgb;
    const u32 border = aero ? (light ? 0x00FFFFFFU : BlendOver(body_bg, accent, 96u)) : pal.border_rgb;
    const u32 card_off = aero ? (light ? 0x00CBE0F4U : 0x00182234U) : pal.control_fill_rgb;
    const u32 track_bg = aero ? (light ? 0x00B8CFE8U : 0x001C283CU) : pal.control_fill_rgb;
    const u32 thumb_fill = light ? 0x00FFFFFFU : 0x00F4F7FAU;

    const u8 shadow_opacity = ThemeTactilityEffective() ? ThemeIntensityEffective(th.shadow_intensity_active) : u8{0};
    if (shadow_opacity > 0u)
    {
        RenderSoftShadow(static_cast<i32>(lay.panel.x), static_cast<i32>(lay.panel.y), lay.panel.w, lay.panel.h,
                         aero ? 22u : 14u, shadow_opacity, 0x00000000U);
    }
    else
    {
        FramebufferDropShadow(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, 5u, 0x70u);
    }

    if (pal.aurora_glass || aero)
    {
        const u32 glass_argb = ((aero ? (light ? 228u : 236u) : pal.glass_alpha) << 24) | (body_bg & 0x00FFFFFFU);
        FramebufferApplyBackdropBlur(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, 5u, 2u, glass_argb, radius);
        FramebufferDrawRoundRect(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, radius, border);
        if (lay.panel.w > 2u * radius)
        {
            const u32 spec = ((aero ? (light ? 0xF2u : 0x47u) : th.sheen_alpha) << 24) | 0x00FFFFFFU;
            FramebufferBlendFill(lay.panel.x + radius, lay.panel.y + 1u, lay.panel.w - 2u * radius, 1u, spec);
        }
    }
    else
    {
        FramebufferFillRoundRect(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, radius, body_bg);
        FramebufferDrawRoundRect(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, radius, g_border_rgb);
    }

    u32 cur_x = 0u;
    u32 cur_y = 0u;
    CursorPosition(&cur_x, &cur_y);
    // A tile under something painted over the panel (the on-screen keyboard,
    // the console, a dialog) is not under the pointer: no hover highlight
    // shows through (overlay_order.h; presses are withheld by the reader).
    if (OverlayCoveredAt(OverlayLayer::Flyouts, cur_x, cur_y))
    {
        cur_x = ~0u;
        cur_y = ~0u;
    }

    // Header.
    ChromeTextDraw(ChromeTextRole::Body, lay.panel.x + 12u, lay.panel.y + 12u, "Control Center", ink, body_bg,
                   ChromeTextWeight::Bold);
    const char* sub = "DuetOS Audio & Hardware";
    const u32 sub_w = ChromeTextMeasure(ChromeTextRole::Caption, sub);
    if (lay.panel.w > sub_w + 132u)
    {
        ChromeTextDraw(ChromeTextRole::Caption, lay.panel.x + lay.panel.w - 12u - sub_w, lay.panel.y + 14u, sub, dim,
                       body_bg);
    }

    // 5 Quick Toggle tiles.
    static constexpr const char* kToggleNames[kControlCenterToggleCount] = {"Guard", "WireGuard", "VT-d", "Auto BSP",
                                                                            "Aero Theme"};
    static constexpr const char* kToggleOnSub[kControlCenterToggleCount] = {"Enforcing", "wg0 Up", "Active", "BSP Tile",
                                                                            "Dark Glass"};
    static constexpr const char* kToggleOffSub[kControlCenterToggleCount] = {"Off", "Down", "Off", "Floating",
                                                                             "Daylight"};
    const u32 toggle_accents[kControlCenterToggleCount] = {
        ShellAbiAccentColor(ShellAbiKind::Duet, light) & 0x00FFFFFFU,
        light ? 0x000284C7U : 0x0038BDF8U,
        light ? 0x00059669U : 0x0034D399U,
        ShellAbiAccentColor(ShellAbiKind::Elf, light) & 0x00FFFFFFU,
        accent,
    };

    for (u32 i = 0u; i < kControlCenterToggleCount; ++i)
    {
        const ControlCenterRect& r = lay.toggles[i];
        const bool on = g_cc.ToggleState(static_cast<ControlCenterToggleId>(i));
        const bool hov = r.Contains(cur_x, cur_y);
        const u32 t_acc = toggle_accents[i];
        u32 tile_bg = on ? BlendOver(body_bg, t_acc, light ? 64u : 72u) : card_off;
        if (hov)
        {
            tile_bg = BlendOver(tile_bg, ink, 22u);
        }
        const u32 tile_border = on ? t_acc : (hov ? accent : border);
        FramebufferFillRoundRect(r.x, r.y, r.w, r.h, 6u, tile_bg);
        FramebufferDrawRoundRect(r.x, r.y, r.w, r.h, 6u, tile_border);
        ChromeTextDraw(ChromeTextRole::Caption, r.x + 7u, r.y + 5u, kToggleNames[i], on ? t_acc : ink, tile_bg,
                       ChromeTextWeight::Bold);
        ChromeTextDraw(ChromeTextRole::Caption, r.x + 7u, r.y + 18u, on ? kToggleOnSub[i] : kToggleOffSub[i], dim,
                       tile_bg);
    }

    // Brightness slider.
    {
        const u32 by = (lay.brightness_track.y >= 16u) ? (lay.brightness_track.y - 16u) : lay.panel.y;
        ChromeTextDraw(ChromeTextRole::Caption, lay.brightness_track.x, by, "Brightness", ink, body_bg,
                       ChromeTextWeight::Bold);
        char b_pct[8] = {};
        FormatPercentLabel(g_cc.Brightness(), b_pct, sizeof(b_pct));
        const u32 bw = ChromeTextMeasure(ChromeTextRole::Caption, b_pct);
        if (lay.brightness_track.w > bw + 60u)
        {
            ChromeTextDraw(ChromeTextRole::Caption, lay.brightness_track.x + lay.brightness_track.w - bw, by, b_pct,
                           dim, body_bg);
        }
        DrawControlCenterSlider(lay.brightness_track, g_cc.Brightness(), !g_cc.BrightnessAvailable(), track_bg, accent,
                                thumb_fill, dim);
    }

    // Per-PID HDA Audio Mixer header.
    {
        const u32 my = (lay.master_mute_btn.y >= 22u) ? (lay.master_mute_btn.y - 22u) : lay.panel.y;
        ChromeTextDraw(ChromeTextRole::Caption, lay.panel.x + 12u, my, "Per-PID HDA Audio Mixer", dim, body_bg,
                       ChromeTextWeight::Bold);
    }

    // Master Volume row.
    {
        const bool muted = g_cc.MasterMuted();
        const u8 vol = g_cc.MasterVolume();
        const u32 mbg = muted ? pal.danger_rgb : card_off;
        const u32 mfg = muted ? OverlayContrastInk(mbg) : ink;
        FramebufferFillRoundRect(lay.master_mute_btn.x, lay.master_mute_btn.y, lay.master_mute_btn.w,
                                 lay.master_mute_btn.h, 4u, mbg);
        FramebufferDrawRoundRect(lay.master_mute_btn.x, lay.master_mute_btn.y, lay.master_mute_btn.w,
                                 lay.master_mute_btn.h, 4u, muted ? pal.danger_rgb : border);
        ChromeTextDraw(ChromeTextRole::Caption, lay.master_mute_btn.x + 6u, lay.master_mute_btn.y + 3u,
                       muted ? "MUTE" : "MSTR", mfg, mbg, ChromeTextWeight::Bold);

        const u32 lbl_y = (lay.master_track.y >= 13u) ? (lay.master_track.y - 13u) : lay.master_mute_btn.y;
        ChromeTextDraw(ChromeTextRole::Caption, lay.master_track.x, lbl_y, "Master Output", ink, body_bg);
        char v_pct[8] = {};
        FormatPercentLabel(muted ? 0u : vol, v_pct, sizeof(v_pct));
        const u32 vw = ChromeTextMeasure(ChromeTextRole::Caption, v_pct);
        if (lay.master_track.w > vw + 60u)
        {
            ChromeTextDraw(ChromeTextRole::Caption, lay.master_track.x + lay.master_track.w - vw, lbl_y, v_pct, dim,
                           body_bg);
        }
        DrawControlCenterSlider(lay.master_track, vol, muted, track_bg, accent, thumb_fill, dim);
    }

    // Per-PID stream rows (up to 4).
    for (u32 i = 0u; i < lay.visible_streams && i < g_cc.StreamCount(); ++i)
    {
        const ControlCenterAudioStream* st = g_cc.StreamAt(i);
        if (st == nullptr)
        {
            continue;
        }
        const ControlCenterRect& mb = lay.stream_mute_btn[i];
        const ControlCenterRect& tr = lay.stream_track[i];
        const ShellAbiKind abi = (st->abi_kind <= static_cast<u8>(ShellAbiKind::Elf))
                                     ? static_cast<ShellAbiKind>(st->abi_kind)
                                     : ShellAbiKind::Duet;
        const u32 abi_rgb = ShellAbiAccentColor(abi, light) & 0x00FFFFFFU;

        const u32 mbg = st->muted ? pal.danger_rgb : card_off;
        const u32 mfg = st->muted ? OverlayContrastInk(mbg) : abi_rgb;
        FramebufferFillRoundRect(mb.x, mb.y, mb.w, mb.h, 4u, mbg);
        FramebufferDrawRoundRect(mb.x, mb.y, mb.w, mb.h, 4u, st->muted ? pal.danger_rgb : border);
        ChromeTextDraw(ChromeTextRole::Caption, mb.x + 6u, mb.y + 3u, st->muted ? "MUTE" : "VOL", mfg, mbg,
                       ChromeTextWeight::Bold);

        const u32 lbl_y = (tr.y >= 13u) ? (tr.y - 13u) : mb.y;
        const char* sname = (st->name[0] != '\0') ? st->name : "audio-stream";
        ChromeTextDraw(ChromeTextRole::Caption, tr.x, lbl_y, sname, ink, body_bg);
        char spct[8] = {};
        FormatPercentLabel(st->muted ? 0u : st->volume, spct, sizeof(spct));
        const u32 sw = ChromeTextMeasure(ChromeTextRole::Caption, spct);
        if (tr.w > sw + 40u)
        {
            ChromeTextDraw(ChromeTextRole::Caption, tr.x + tr.w - sw, lbl_y, spct, dim, body_bg);
        }
        DrawControlCenterSlider(tr, st->volume, st->muted, track_bg, abi_rgb, thumb_fill, dim);
    }

    // Footer: Shell Style label + S3 Sleep button.
    {
        const u32 fy = lay.s3_sleep_btn.y;
        if (fy > lay.panel.y + 6u)
        {
            FramebufferFillRect(lay.panel.x + 12u, fy - 5u, lay.panel.w - 24u, 1u, BlendOver(body_bg, ink, 32u));
        }
        ChromeTextDraw(ChromeTextRole::Caption, lay.panel.x + 12u, fy + 8u, aero ? "Aero Studio" : "Duet Shell", dim,
                       body_bg);

        const bool hov_s3 = lay.s3_sleep_btn.Contains(cur_x, cur_y);
        const u32 s3_bg = hov_s3 ? BlendOver(card_off, accent, 80u) : card_off;
        FramebufferFillRoundRect(lay.s3_sleep_btn.x, lay.s3_sleep_btn.y, lay.s3_sleep_btn.w, lay.s3_sleep_btn.h, 6u,
                                 s3_bg);
        FramebufferDrawRoundRect(lay.s3_sleep_btn.x, lay.s3_sleep_btn.y, lay.s3_sleep_btn.w, lay.s3_sleep_btn.h, 6u,
                                 hov_s3 ? accent : border);
        const char* s3_lbl = "Sleep (S3)";
        const u32 s3_w = ChromeTextMeasure(ChromeTextRole::Caption, s3_lbl, ChromeTextWeight::Bold);
        const u32 s3_x = lay.s3_sleep_btn.x + ((lay.s3_sleep_btn.w > s3_w) ? (lay.s3_sleep_btn.w - s3_w) / 2u : 4u);
        ChromeTextDraw(ChromeTextRole::Caption, s3_x, lay.s3_sleep_btn.y + 8u, s3_lbl, ink, s3_bg,
                       ChromeTextWeight::Bold);
    }
}

} // namespace duetos::drivers::video
