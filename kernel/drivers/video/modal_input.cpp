#include "drivers/video/modal_input.h"

#include "arch/x86_64/serial.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/shadow.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"

namespace duetos::drivers::video
{

namespace
{

constinit ModalInputCallbacks g_cb = {};
constinit bool g_active = false;
constinit CursorShape g_pre_session_shape = CursorShape::Arrow;
constinit u32 g_cursor_x = 0u;
constinit u32 g_cursor_y = 0u;

void AppendStr(char* dst, u32* at, u32 cap, const char* s)
{
    if (s == nullptr)
    {
        return;
    }
    while (*s != '\0' && *at + 1u < cap)
    {
        dst[(*at)++] = *s++;
    }
    dst[*at] = '\0';
}

void AppendU32Dec(char* dst, u32* at, u32 cap, u32 v)
{
    char tmp[12];
    u32 n = 0u;
    do
    {
        tmp[n++] = static_cast<char>('0' + (v % 10u));
        v /= 10u;
    } while (v != 0u && n < sizeof(tmp));
    while (n > 0u && *at + 1u < cap)
    {
        dst[(*at)++] = tmp[--n];
    }
    dst[*at] = '\0';
}

const char* ModeLabelForCursor(CursorShape shape)
{
    switch (shape)
    {
    case CursorShape::ResizeEW:
    case CursorShape::ResizeNS:
    case CursorShape::ResizeNESW:
    case CursorShape::ResizeNWSE:
        return "SIZE";
    case CursorShape::Hand:
    default:
        return "MOVE";
    }
}

OverlayFrostedThemeInput BuildModalThemeInput(const Theme& th)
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

bool ModalInputBegin(const ModalInputCallbacks& cb)
{
    if (g_active)
        return false;
    g_cb = cb;
    g_active = true;
    g_pre_session_shape = CursorGetShape();
    CursorPosition(&g_cursor_x, &g_cursor_y);
    CursorSetShape(cb.cursor);
    duetos::arch::SerialWrite("[modal] begin\n");
    return true;
}

bool ModalInputIsActive()
{
    return g_active;
}

void ModalInputOnMotion(u32 cx, u32 cy)
{
    if (!g_active)
        return;
    g_cursor_x = cx;
    g_cursor_y = cy;
    if (g_cb.motion == nullptr)
        return;
    g_cb.motion(cx, cy, g_cb.user);
}

void ModalInputOnPress(u32 cx, u32 cy)
{
    if (!g_active)
        return;
    auto cb = g_cb.commit;
    void* user = g_cb.user;
    g_active = false;
    CursorSetShape(g_pre_session_shape);
    FramebufferDropSnapshot();
    if (cb != nullptr)
        cb(cx, cy, user);
    duetos::arch::SerialWrite("[modal] commit\n");
}

void ModalInputOnCancel()
{
    if (!g_active)
        return;
    auto cb = g_cb.cancel;
    void* user = g_cb.user;
    g_active = false;
    CursorSetShape(g_pre_session_shape);
    FramebufferDropSnapshot();
    if (cb != nullptr)
        cb(user);
    duetos::arch::SerialWrite("[modal] cancel\n");
}

void ModalInputCompose()
{
    if (!g_active || !FramebufferAvailable())
    {
        return;
    }
    const FramebufferInfo fb = FramebufferGet();
    if (fb.width == 0u || fb.height == 0u)
    {
        return;
    }

    char label[72];
    u32 at = 0u;
    label[0] = '\0';
    AppendStr(label, &at, sizeof(label), ModeLabelForCursor(g_cb.cursor));
    AppendStr(label, &at, sizeof(label), ": click to place, Esc to cancel (");
    AppendU32Dec(label, &at, sizeof(label), g_cursor_x);
    AppendStr(label, &at, sizeof(label), ", ");
    AppendU32Dec(label, &at, sizeof(label), g_cursor_y);
    AppendStr(label, &at, sizeof(label), ")");

    const u32 tw = ChromeTextMeasure(ChromeTextRole::Caption, label, ChromeTextWeight::Bold);
    const u32 th_px = ChromeTextRoleHeight(ChromeTextRole::Caption);
    const ModalInputHudRect hud = ModalInputComputeHudRect(fb.width, fb.height, TaskbarHeight(), tw, th_px);
    if (!hud.valid)
    {
        return;
    }

    const Theme& th = ThemeCurrent();
    const OverlayFrostedPalette pal = ComputeOverlayFrostedPalette(BuildModalThemeInput(th));
    const u32 tx = hud.x + ((hud.w > tw) ? (hud.w - tw) / 2u : 8u);
    const u32 ty = hud.y + ((hud.h > th_px) ? (hud.h - th_px) / 2u : 4u);

    if (pal.aurora_glass)
    {
        const u32 max_r = ((hud.w < hud.h) ? hud.w : hud.h) / 2u;
        const u32 r_want = (pal.corner_radius > 10u) ? 10u : pal.corner_radius;
        const u32 radius = (r_want > max_r) ? max_r : r_want;
        const u8 shadow_op = ThemeIntensityEffective(th.shadow_intensity_active);
        if (shadow_op > 0u)
        {
            RenderSoftShadow(static_cast<i32>(hud.x), static_cast<i32>(hud.y), hud.w, hud.h, 12U, shadow_op,
                             0x00000000U);
        }
        FramebufferApplyBackdropBlur(hud.x, hud.y, hud.w, hud.h, 5u, 2u, pal.glass_argb, radius);
        FramebufferDrawRoundRect(hud.x, hud.y, hud.w, hud.h, radius, pal.accent_rgb);
        if (hud.w > 2u * radius)
        {
            FramebufferBlendFill(hud.x + radius, hud.y + 1u, hud.w - 2u * radius, 1u, pal.sheen_argb);
        }
        WindowPaintFocusGlow(hud.x, hud.y, hud.w, hud.h, false);
        ChromeTextDraw(ChromeTextRole::Caption, tx, ty, label, pal.ink_rgb, pal.surface_rgb, ChromeTextWeight::Bold);
        return;
    }

    const u32 bg = th.taskbar_bg;
    const u32 fg = OverlayContrastInk(bg);
    FramebufferFillRect(hud.x, hud.y, hud.w, hud.h, bg);
    FramebufferDrawRect(hud.x, hud.y, hud.w, hud.h, th.taskbar_accent, 1u);
    ChromeTextDraw(ChromeTextRole::Caption, tx, ty, label, fg, bg, ChromeTextWeight::Bold);
}

} // namespace duetos::drivers::video
