#include "drivers/video/dnd.h"

#include "arch/x86_64/serial.h"
#include "drivers/input/input_source.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "sync/spinlock.h"

namespace duetos::drivers::video
{

namespace
{

constexpr u32 kMaxTargets = 16;

struct TargetSlot
{
    bool in_use;
    u8 _pad[3];
    WindowHandle hwnd;
    DndDropFn cb;
    u32 accepted_mask;
};

constinit TargetSlot g_targets[kMaxTargets] = {};

struct DndState
{
    bool active;
    WindowHandle source;
    DndPayload payload;
    u32 cur_x, cur_y;
    // A non-Local input line (drsh desktop client) began this drag. The drop
    // callback then never runs on the Local line (DndDrainResolved), whoever
    // drops it.
    bool remote;
};

constinit DndState g_state = {};

bool CalledFromRemoteLine()
{
    return duetos::drivers::input::CurrentDesktopInputSource() != duetos::drivers::input::InputSource::Local;
}

struct PendingDrop
{
    bool pending;
    WindowHandle target;
    DndDropFn cb;
    DndPayload payload;
    u32 cx;
    u32 cy;
    bool remote; // the drag began, or was dropped, on a non-Local line
};

constinit sync::SpinLock g_pending_lock{};
constinit PendingDrop g_pending_drop = {};

u32 Rec601Luma(u32 rgb)
{
    const u32 r = (rgb >> 16) & 0xFFu;
    const u32 g = (rgb >> 8) & 0xFFu;
    const u32 b = rgb & 0xFFu;
    return (299u * r + 587u * g + 114u * b) / 1000u;
}

void StorePayload(DndPayload& dst, const DndPayload& src)
{
    dst.kind = src.kind;
    u32 i = 0;
    while (i < kDndPayloadMax && src.text[i] != '\0')
    {
        dst.text[i] = src.text[i];
        ++i;
    }
    dst.text[i] = '\0';
}

} // namespace

void DndRegisterDropTarget(WindowHandle h, DndDropFn cb, u32 accepted_mask)
{
    if (h == kWindowInvalid)
        return;
    // Replace or unregister if already registered for the same hwnd.
    for (u32 i = 0; i < kMaxTargets; ++i)
    {
        if (g_targets[i].in_use && g_targets[i].hwnd == h)
        {
            if (cb == nullptr)
            {
                g_targets[i] = TargetSlot{};
            }
            else
            {
                g_targets[i].cb = cb;
                g_targets[i].accepted_mask = accepted_mask;
            }
            return;
        }
    }
    if (cb == nullptr)
        return;
    for (u32 i = 0; i < kMaxTargets; ++i)
    {
        if (!g_targets[i].in_use)
        {
            g_targets[i].in_use = true;
            g_targets[i].hwnd = h;
            g_targets[i].cb = cb;
            g_targets[i].accepted_mask = accepted_mask;
            return;
        }
    }
    duetos::arch::SerialWrite("[dnd] register: target table full\n");
}

bool DndBegin(WindowHandle source_hwnd, const DndPayload& payload, u32 grab_x, u32 grab_y)
{
    const u32 kind_idx = static_cast<u32>(payload.kind);
    if (g_state.active || payload.kind == DndKind::None || kind_idx >= 32u)
        return false;
    g_state.active = true;
    g_state.source = source_hwnd;
    StorePayload(g_state.payload, payload);
    g_state.cur_x = grab_x;
    g_state.cur_y = grab_y;
    g_state.remote = CalledFromRemoteLine();
    WindowSetCapture(source_hwnd);
    duetos::arch::SerialWrite("[dnd] begin source=");
    duetos::arch::SerialWriteHex(source_hwnd);
    duetos::arch::SerialWrite(" kind=");
    duetos::arch::SerialWriteHex(static_cast<u64>(payload.kind));
    duetos::arch::SerialWrite("\n");
    return true;
}

bool DndIsActive()
{
    return g_state.active;
}

const DndPayload& DndCurrentPayload()
{
    return g_state.payload;
}

void DndUpdateCursor(u32 cx, u32 cy)
{
    if (!g_state.active)
        return;
    g_state.cur_x = cx;
    g_state.cur_y = cy;
}

bool DndResolveAt(u32 cx, u32 cy)
{
    if (!g_state.active)
        return false;
    // Read before g_pending_lock: the probe takes the auth lock.
    const bool dropped_remote = g_state.remote || CalledFromRemoteLine();

    bool queued = false;
    // Consult WindowTopmostAt so occluded windows underneath a foreground
    // window (e.g. Files underneath ImageView or Browser) can never steal drops.
    const WindowHandle top = WindowTopmostAt(cx, cy);
    const u32 kind_idx = static_cast<u32>(g_state.payload.kind);
    if (top != kWindowInvalid && WindowIsAlive(top) && WindowIsVisible(top) && kind_idx < 32u)
    {
        const u32 mask_bit = 1u << kind_idx;
        for (u32 i = 0; i < kMaxTargets; ++i)
        {
            const TargetSlot& s = g_targets[i];
            if (!s.in_use || s.cb == nullptr || s.hwnd != top)
                continue;
            if ((s.accepted_mask & mask_bit) == 0)
                break;
            u32 wx = 0, wy = 0, ww = 0, wh = 0;
            if (!WindowGetBounds(s.hwnd, &wx, &wy, &ww, &wh))
                break;
            if (cx < wx || cx >= wx + ww || cy < wy || cy >= wy + wh)
                break;
            {
                sync::SpinLockGuard guard(g_pending_lock);
                g_pending_drop.pending = true;
                g_pending_drop.target = s.hwnd;
                g_pending_drop.cb = s.cb;
                StorePayload(g_pending_drop.payload, g_state.payload);
                g_pending_drop.cx = cx;
                g_pending_drop.cy = cy;
                g_pending_drop.remote = dropped_remote;
            }
            queued = true;
            break;
        }
    }

    g_state.active = false;
    g_state.remote = false;
    g_state.payload.kind = DndKind::None;
    WindowReleaseCapture();
    return queued;
}

bool DndPendingNeedsRemoteLine()
{
    sync::SpinLockGuard guard(g_pending_lock);
    return g_pending_drop.pending && g_pending_drop.cb != nullptr && g_pending_drop.remote;
}

bool DndDrainResolved()
{
    const bool on_remote_line = CalledFromRemoteLine();
    PendingDrop drop{};
    {
        sync::SpinLockGuard guard(g_pending_lock);
        if (!g_pending_drop.pending || g_pending_drop.cb == nullptr)
        {
            g_pending_drop.pending = false;
            return false;
        }
        // Fail closed: a drop a Remote line began or made is left pending
        // until a caller bound to the Remote line drains it.
        if (g_pending_drop.remote && !on_remote_line)
            return false;
        drop = g_pending_drop;
        g_pending_drop = PendingDrop{};
    }
    const bool consumed = drop.cb(drop.payload, drop.cx, drop.cy);
    duetos::arch::SerialWrite("[dnd] drop target=");
    duetos::arch::SerialWriteHex(drop.target);
    duetos::arch::SerialWrite(consumed ? " accepted\n" : " rejected\n");
    return consumed;
}

void DndCancel()
{
    if (!g_state.active)
        return;
    g_state.active = false;
    g_state.remote = false;
    g_state.payload.kind = DndKind::None;
    WindowReleaseCapture();
    duetos::arch::SerialWrite("[dnd] cancel\n");
}

void DndCompose()
{
    if (!g_state.active)
        return;
    const auto fb = FramebufferGet();
    if (fb.width == 0 || fb.height == 0)
        return;

    const auto& th = ThemeCurrent();
    const bool aurora = th.surface_radius != 0 && ThemeTactilityEffective();
    constexpr u32 kPadX = 8;
    constexpr u32 kPadY = 4;
    const char* label = (g_state.payload.text[0] != '\0') ? g_state.payload.text : "item";
    const u32 text_w = ChromeTextMeasure(ChromeTextRole::Caption, label, ChromeTextWeight::Bold);
    const u32 text_h = ChromeTextRoleHeight(ChromeTextRole::Caption);
    const u32 panel_w = text_w + 2u * kPadX;
    const u32 panel_h = text_h + 2u * kPadY;

    u32 px = (g_state.cur_x <= ~u32{0} - 14u) ? (g_state.cur_x + 14u) : fb.width;
    u32 py = (g_state.cur_y <= ~u32{0} - 16u) ? (g_state.cur_y + 16u) : fb.height;
    if (px > fb.width || panel_w > fb.width || px > fb.width - panel_w)
        px = (fb.width > panel_w) ? (fb.width - panel_w) : 0;
    if (py > fb.height || panel_h > fb.height || py > fb.height - panel_h)
        py = (g_state.cur_y > panel_h + 10u) ? (g_state.cur_y - panel_h - 10u) : 0;

    if (aurora)
    {
        const bool light = Rec601Luma(th.desktop_bg) > 128u;
        const u32 tint = light ? 0xD4F2F5F9u : 0xD4131B25u;
        const u32 fg = light ? 0x00111A24u : 0x00EEF3F9u;
        constexpr u32 kRadius = 6u;
        FramebufferApplyBackdropBlur(px, py, panel_w, panel_h, 4u, 2u, tint, kRadius);
        FramebufferDrawRoundRect(px, py, panel_w, panel_h, kRadius, th.taskbar_accent);
        ChromeTextDraw(ChromeTextRole::Caption, px + kPadX, py + kPadY, label, fg, tint & 0x00FFFFFFu,
                       ChromeTextWeight::Bold);
        return;
    }

    const u32 panel_bg = th.taskbar_accent;
    const u32 ink = (Rec601Luma(panel_bg) > 128u) ? 0x00101418u : 0x00F4F8FCu;
    const u32 border = th.window_border;
    FramebufferFillRect(px, py, panel_w, panel_h, panel_bg);
    FramebufferDrawRect(px, py, panel_w, panel_h, border, 1);
    ChromeTextDraw(ChromeTextRole::Caption, px + kPadX, py + kPadY, label, ink, panel_bg, ChromeTextWeight::Bold);
}

} // namespace duetos::drivers::video
